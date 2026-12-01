package main

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultDialTimeout      = 10 * time.Second
	defaultBlackholeTimeout = 60 * time.Second
)

type OrigDstResolver interface {
	Resolve(conn net.Conn) (netip.AddrPort, error)
}

type ServerConfig struct {
	Policy           *Policy
	Resolver         OrigDstResolver
	DialContext      func(ctx context.Context, network, addr string) (net.Conn, error)
	DialTimeout      time.Duration
	BlackholeTimeout time.Duration
}

type Server struct {
	policy           *Policy
	resolver         OrigDstResolver
	dialContext      func(ctx context.Context, network, addr string) (net.Conn, error)
	dialTimeout      time.Duration
	blackholeTimeout time.Duration

	activeConns atomic.Int64
	wg          sync.WaitGroup
}

func NewServer(cfg ServerConfig) *Server {
	dialTimeout := cfg.DialTimeout
	if dialTimeout <= 0 {
		dialTimeout = defaultDialTimeout
	}
	blackholeTimeout := cfg.BlackholeTimeout
	if blackholeTimeout <= 0 {
		blackholeTimeout = defaultBlackholeTimeout
	}
	dialFn := cfg.DialContext
	if dialFn == nil {
		d := &net.Dialer{Timeout: dialTimeout}
		dialFn = d.DialContext
	}
	return &Server{
		policy:           cfg.Policy,
		resolver:         cfg.Resolver,
		dialContext:      dialFn,
		dialTimeout:      dialTimeout,
		blackholeTimeout: blackholeTimeout,
	}
}

func (s *Server) ActiveConns() int64 {
	return s.activeConns.Load()
}

func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	stopListener := context.AfterFunc(ctx, func() {
		_ = ln.Close()
	})
	defer stopListener()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				s.wg.Wait()
				return nil
			}
			continue
		}
		s.wg.Add(1)
		s.activeConns.Add(1)
		go func(c net.Conn) {
			defer s.wg.Done()
			defer s.activeConns.Add(-1)
			s.handleConn(ctx, c)
		}(conn)
	}
}

func (s *Server) handleConn(ctx context.Context, client net.Conn) {
	defer client.Close()

	dst, err := s.resolver.Resolve(client)
	if err != nil {
		return
	}

	_ = client.SetReadDeadline(time.Now().Add(s.blackholeTimeout))
	stopInit := context.AfterFunc(ctx, func() {
		_ = client.SetReadDeadline(time.Now())
	})
	initial, info, err := ReadAndInspectFirstMessage(client)
	stopInit()
	if err != nil && len(initial) == 0 {
		return
	}
	_ = client.SetReadDeadline(time.Time{})

	switch s.policy.Decide(dst.Addr(), info) {
	case DecisionAllow:
		s.proxyFull(ctx, client, dst, initial)
	case DecisionPassRound1ThenBlackhole:
		s.proxyRound1ThenBlackhole(ctx, client, dst, initial)
	default:
		s.holdBlackhole(ctx, client)
	}
}

func (s *Server) dialUpstream(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
	dialCtx, cancel := context.WithTimeout(ctx, s.dialTimeout)
	defer cancel()
	return s.dialContext(dialCtx, "tcp", dst.String())
}

func (s *Server) proxyFull(ctx context.Context, client net.Conn, dst netip.AddrPort, initial []byte) {
	upstream, err := s.dialUpstream(ctx, dst)
	if err != nil {
		return
	}
	defer upstream.Close()

	stop := context.AfterFunc(ctx, func() {
		_ = client.Close()
		_ = upstream.Close()
	})
	defer stop()

	if _, err := upstream.Write(initial); err != nil {
		return
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(upstream, client)
		if tc, ok := upstream.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(client, upstream)
		if tc, ok := client.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	wg.Wait()
}

func (s *Server) proxyRound1ThenBlackhole(ctx context.Context, client net.Conn, dst netip.AddrPort, initial []byte) {
	upstream, err := s.dialUpstream(ctx, dst)
	if err != nil {
		return
	}
	defer upstream.Close()

	stop := context.AfterFunc(ctx, func() {
		_ = client.SetDeadline(time.Now())
		_ = upstream.Close()
	})
	defer stop()

	if _, err := upstream.Write(initial); err != nil {
		return
	}

	// Защищаем запись в client мьютексом: как только пришёл 2-й раунд от клиента,
	// в клиентский сокет не должно уйти ни одного дополнительного байта.
	var mu sync.Mutex
	blocked := false
	u2cDone := make(chan struct{})
	go func() {
		defer close(u2cDone)
		buf := make([]byte, 32*1024)
		for {
			n, rerr := upstream.Read(buf)
			if n > 0 {
				mu.Lock()
				if blocked {
					mu.Unlock()
					return
				}
				_, werr := client.Write(buf[:n])
				mu.Unlock()
				if werr != nil {
					return
				}
			}
			if rerr != nil {
				return
			}
		}
	}()

	_ = client.SetReadDeadline(time.Now().Add(s.blackholeTimeout))
	var round2 [4096]byte
	n, _ := client.Read(round2[:])

	// Прерываем возможную блокирующую запись в client из u2c до захвата мьютекса,
	// не закрывая при этом клиентский сокет.
	_ = client.SetWriteDeadline(time.Now())
	mu.Lock()
	blocked = true
	mu.Unlock()
	_ = upstream.Close()
	<-u2cDone

	stop()
	if n > 0 && ctx.Err() == nil {
		s.holdBlackhole(ctx, client)
	}
}

func (s *Server) holdBlackhole(ctx context.Context, client net.Conn) {
	_ = client.SetReadDeadline(time.Now().Add(s.blackholeTimeout))
	stop := context.AfterFunc(ctx, func() {
		_ = client.SetReadDeadline(time.Now())
	})
	defer stop()

	buf := make([]byte, 4096)
	for {
		if _, err := client.Read(buf); err != nil {
			return
		}
	}
}
