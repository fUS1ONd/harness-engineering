//go:build linux

package main

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"syscall"
	"time"
	"unsafe"
)

const soOriginalDst = 80

type linuxOrigDstResolver struct{}

func (linuxOrigDstResolver) Resolve(conn net.Conn) (netip.AddrPort, error) {
	sc, ok := conn.(syscall.Conn)
	if !ok {
		return netip.AddrPort{}, fmt.Errorf("conn %T does not implement syscall.Conn", conn)
	}
	rawConn, err := sc.SyscallConn()
	if err != nil {
		return netip.AddrPort{}, err
	}

	var (
		raw     [16]byte
		size    uint32 = uint32(len(raw))
		sockErr error
	)
	if err := rawConn.Control(func(fd uintptr) {
		_, _, errno := syscall.Syscall6(
			syscall.SYS_GETSOCKOPT,
			fd,
			syscall.SOL_IP,
			soOriginalDst,
			uintptr(unsafe.Pointer(&raw[0])),
			uintptr(unsafe.Pointer(&size)),
			0,
		)
		if errno != 0 {
			sockErr = errno
		}
	}); err != nil {
		return netip.AddrPort{}, err
	}
	if sockErr != nil {
		return netip.AddrPort{}, sockErr
	}
	if int(size) > len(raw) {
		return netip.AddrPort{}, fmt.Errorf("SO_ORIGINAL_DST sockaddr too large: %d > %d", size, len(raw))
	}
	return parseSockaddrIn(raw[:size])
}

func parseSockaddrIn(raw []byte) (netip.AddrPort, error) {
	if len(raw) < 8 {
		return netip.AddrPort{}, fmt.Errorf("short sockaddr_in: %d bytes", len(raw))
	}
	family := binary.NativeEndian.Uint16(raw[0:2])
	if family != syscall.AF_INET {
		return netip.AddrPort{}, fmt.Errorf("unexpected sockaddr family: %d", family)
	}
	port := binary.BigEndian.Uint16(raw[2:4])
	ip := netip.AddrFrom4([4]byte{raw[4], raw[5], raw[6], raw[7]})
	return netip.AddrPortFrom(ip, port), nil
}

func newMarkedDialer(timeout time.Duration, soMark int, iface string) *net.Dialer {
	return &net.Dialer{
		Timeout: timeout,
		Control: func(_, _ string, c syscall.RawConn) error {
			var sockErr error
			if err := c.Control(func(fd uintptr) {
				if soMark != 0 {
					if err := syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK, soMark); err != nil {
						sockErr = fmt.Errorf("SO_MARK(%d): %w", soMark, err)
						return
					}
				}
				if iface != "" {
					if err := syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, iface); err != nil {
						sockErr = fmt.Errorf("SO_BINDTODEVICE(%q): %w", iface, err)
						return
					}
				}
			}); err != nil {
				return err
			}
			return sockErr
		},
	}
}
