//go:build linux

package main

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	solNetlink = 270

	nflogCopyRange    = 128
	nflogReadTimeout  = 500 * time.Millisecond
	nflogAckTimeout   = 2 * time.Second
	nflogReadBuffer   = 1 << 16
	nflogSocketRcvBuf = 1 << 20
)

type NFLOGListener struct {
	fd         atomic.Int32
	group      int
	onPacket   func(netip.Addr)
	packetSeen atomic.Uint64
	seq        atomic.Uint32
}

func OpenNFLOG(group int, onPacket func(netip.Addr)) (*NFLOGListener, error) {
	if err := validateNFLOGGroup(group); err != nil {
		return nil, err
	}
	if onPacket == nil {
		return nil, errors.New("nflog observer requires a packet callback")
	}

	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.NETLINK_NETFILTER)
	if err != nil {
		return nil, fmt.Errorf("open nflog socket: %w", err)
	}
	fail := func(err error) (*NFLOGListener, error) {
		_ = syscall.Close(fd)
		return nil, err
	}

	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return fail(fmt.Errorf("bind nflog socket: %w", err))
	}

	timeout := syscall.NsecToTimeval(int64(nflogReadTimeout))
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &timeout); err != nil {
		return fail(fmt.Errorf("set nflog receive timeout: %w", err))
	}
	if err := syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, nflogSocketRcvBuf); err != nil {
		return fail(fmt.Errorf("set nflog receive buffer: %w", err))
	}
	if err := syscall.SetsockoptInt(fd, solNetlink, syscall.NETLINK_NO_ENOBUFS, 1); err != nil {
		return fail(fmt.Errorf("disable nflog enobufs: %w", err))
	}

	listener := &NFLOGListener{group: group, onPacket: onPacket}
	listener.fd.Store(int32(fd))
	if err := listener.configure(); err != nil {
		return fail(err)
	}
	return listener, nil
}

func (l *NFLOGListener) Group() int { return l.group }

func (l *NFLOGListener) PacketsSeen() uint64 { return l.packetSeen.Load() }

func (l *NFLOGListener) Run(ctx context.Context) error {
	defer l.Close()

	buf := make([]byte, nflogReadBuffer)
	for {
		if ctx.Err() != nil {
			return nil
		}
		fd := int(l.fd.Load())
		if fd < 0 {
			return nil
		}
		n, _, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			switch {
			case errors.Is(err, syscall.EINTR), errors.Is(err, syscall.EAGAIN),
				errors.Is(err, syscall.EWOULDBLOCK), errors.Is(err, syscall.ENOBUFS):
				continue
			default:
				return fmt.Errorf("receive nflog packet: %w", err)
			}
		}
		for _, payload := range ParseNFLOGPackets(buf[:n]) {
			dst, ok := ExtractICMPEchoDstIP(payload)
			if !ok {
				continue
			}
			l.packetSeen.Add(1)
			l.onPacket(dst)
		}
	}
}

func (l *NFLOGListener) Close() error {
	fd := l.fd.Swap(-1)
	if fd < 0 {
		return nil
	}
	err := syscall.Close(int(fd))
	if errors.Is(err, syscall.EBADF) {
		return nil
	}
	return err
}

func (l *NFLOGListener) configure() error {
	fd := int(l.fd.Load())
	if fd < 0 {
		return fmt.Errorf("configure nflog (group %d): socket already closed", l.group)
	}

	type step struct {
		name string
		msg  []byte
		seq  uint32
	}
	build := func(name string, msg func(seq uint32) []byte) step {
		seq := l.nextSeq()
		return step{name: name, msg: msg(seq), seq: seq}
	}
	steps := []step{
		build("unbind pf", func(seq uint32) []byte {
			return buildNFLOGConfigCmdMessage(seq, syscall.AF_INET, 0, nfulnlCfgCmdPFUnbind)
		}),
		build("bind pf", func(seq uint32) []byte {
			return buildNFLOGConfigCmdMessage(seq, syscall.AF_INET, 0, nfulnlCfgCmdPFBind)
		}),
		build("bind group", func(seq uint32) []byte {
			return buildNFLOGConfigCmdMessage(seq, 0, uint16(l.group), nfulnlCfgCmdBind)
		}),
		build("copy packet", func(seq uint32) []byte {
			return buildNFLOGConfigModeMessage(seq, uint16(l.group), nflogCopyRange)
		}),
	}
	for _, step := range steps {
		if err := syscall.Sendto(fd, step.msg, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
			return fmt.Errorf("configure nflog (%s, group %d): %w", step.name, l.group, err)
		}
		if err := l.waitAck(fd, step.seq); err != nil {
			return fmt.Errorf("configure nflog (%s, group %d): %w", step.name, l.group, err)
		}
	}
	return nil
}

func (l *NFLOGListener) waitAck(fd int, seq uint32) error {
	deadline := time.Now().Add(nflogAckTimeout)
	buf := make([]byte, nflogReadBuffer)
	for {
		if time.Now().After(deadline) {
			return fmt.Errorf("no netlink ack for request %d", seq)
		}
		n, _, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil {
			if errors.Is(err, syscall.EINTR) || errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EWOULDBLOCK) {
				continue
			}
			return err
		}
		for _, msg := range SplitNLMessages(buf[:n]) {
			ackSeq, errno, ok := ParseNLMSGError(msg)
			if !ok || ackSeq != seq {
				continue
			}
			if errno == 0 {
				return nil
			}
			return syscall.Errno(-errno)
		}
	}
}

func (l *NFLOGListener) nextSeq() uint32 {
	return l.seq.Add(1)
}
