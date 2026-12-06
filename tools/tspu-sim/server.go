package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultDialTimeout      = 10 * time.Second
	defaultBlackholeTimeout = 60 * time.Second
	finDrainTimeout         = 100 * time.Millisecond
	finDrainLimit           = 64 * 1024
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
	RateLimiter      *TCPPenaltyBox
	Shaper           *Shaper
	CGNAT            *CGNATTable
}

type Server struct {
	policy           *Policy
	resolver         OrigDstResolver
	dialContext      func(ctx context.Context, network, addr string) (net.Conn, error)
	dialTimeout      time.Duration
	blackholeTimeout time.Duration
	rateLimiter      *TCPPenaltyBox
	shaper           *Shaper
	cgnat            *CGNATTable

	activeConns atomic.Int64
	resetConns  atomic.Int64
	wg          sync.WaitGroup
}

type lingerSetter interface {
	SetLinger(sec int) error
}

type writeCloser interface {
	CloseWrite() error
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
		rateLimiter:      cfg.RateLimiter,
		shaper:           cfg.Shaper,
		cgnat:            cfg.CGNAT,
	}
}

func (s *Server) ActiveConns() int64 {
	return s.activeConns.Load()
}

func (s *Server) ResetConns() int64 {
	return s.resetConns.Load()
}

func (s *Server) resetConn(client net.Conn) {
	s.resetConns.Add(1)
	if ls, ok := client.(lingerSetter); ok {
		_ = ls.SetLinger(0)
	}
	_ = client.Close()
}

func (s *Server) finConn(ctx context.Context, client net.Conn) {
	_ = client.SetWriteDeadline(time.Time{})
	if wc, ok := client.(writeCloser); ok {
		_ = wc.CloseWrite()
	}
	deadline := time.Now().Add(finDrainTimeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	_ = client.SetReadDeadline(deadline)
	stop := context.AfterFunc(ctx, func() {
		_ = client.SetReadDeadline(time.Now())
	})
	defer stop()

	buf := make([]byte, 4096)
	drained := 0
	for drained < finDrainLimit {
		n, err := client.Read(buf)
		drained += n
		if err != nil {
			break
		}
	}
	_ = client.Close()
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
			timer := time.NewTimer(50 * time.Millisecond)
			select {
			case <-ctx.Done():
				timer.Stop()
				s.wg.Wait()
				return nil
			case <-timer.C:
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

	if s.policy != nil && s.policy.InstantReset() && !s.policy.IsWhiteIP(dst.Addr()) {
		decision := DecisionReset
		if s.rateLimiter != nil {
			decision = s.rateLimiter.Evaluate(decision)
		}
		if decision == DecisionReset {
			s.resetConn(client)
		} else {
			s.holdBlackhole(ctx, client)
		}
		return
	}

	if s.cgnat != nil && s.cgnat.Enabled() {
		tuple := connectionTuple(client, dst)
		if !s.cgnat.Acquire(tuple) {
			switch s.cgnat.OverAction() {
			case CGNATOverRST:
				s.resetConn(client)
				return
			case CGNATOverFIN:
				s.finConn(ctx, client)
				return
			case CGNATOverDelay:
				if err := sleepContext(ctx, s.cgnat.OverDelay()); err != nil {
					return
				}
			default:
				s.holdBlackhole(ctx, client)
				return
			}
		} else {
			defer s.cgnat.Release(tuple)
		}
	}

	_ = client.SetReadDeadline(time.Now().Add(s.blackholeTimeout))
	stopInit := context.AfterFunc(ctx, func() {
		_ = client.SetReadDeadline(time.Now())
	})
	initial, trailing, info, err := ReadAndInspectFirstMessage(client)
	stopInit()
	if ctx.Err() != nil {
		return
	}
	if err != nil && len(initial) == 0 && len(trailing) == 0 {
		return
	}
	_ = client.SetReadDeadline(time.Time{})

	decision := s.policy.Decide(dst.Addr(), info)
	if s.rateLimiter != nil {
		decision = s.rateLimiter.Evaluate(decision)
	}
	switch decision {
	case DecisionAllow:
		s.proxyFull(ctx, client, dst, initial, trailing)
	case DecisionPassRound1ThenBlackhole:
		s.proxyRound1ThenBlackhole(ctx, client, dst, initial, trailing)
	case DecisionReset:
		s.resetConn(client)
	case DecisionPassRound1ThenReset:
		s.proxyRound1ThenReset(ctx, client, dst, initial, trailing)
	case DecisionFIN:
		s.finConn(ctx, client)
	case DecisionPassRound1ThenFIN:
		s.proxyRound1ThenFIN(ctx, client, dst, initial, trailing)
	default:
		s.holdBlackhole(ctx, client)
	}
}

func (s *Server) dialUpstream(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
	dialCtx, cancel := context.WithTimeout(ctx, s.dialTimeout)
	defer cancel()
	return s.dialContext(dialCtx, "tcp", dst.String())
}

func (s *Server) proxyFull(ctx context.Context, client net.Conn, dst netip.AddrPort, initial, trailing []byte) {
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

	if s.shaper != nil && s.shaper.Enabled() {
		if err := s.shaper.WaitLatency(ctx); err != nil {
			return
		}
	}

	c2uPacer := s.shaper.NewDirectionPacer()
	u2cPacer := s.shaper.NewDirectionPacer()

	if _, err := c2uPacer.Write(ctx, upstream, initial); err != nil {
		return
	}
	if len(trailing) > 0 {
		if _, err := c2uPacer.Write(ctx, upstream, trailing); err != nil {
			return
		}
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = c2uPacer.Copy(ctx, upstream, client)
		if tc, ok := upstream.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = u2cPacer.Copy(ctx, client, upstream)
		if tc, ok := client.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	wg.Wait()
}

func (s *Server) proxyRound1ThenBlackhole(ctx context.Context, client net.Conn, dst netip.AddrPort, initial, trailing []byte) {
	s.proxyRound1Then(ctx, client, dst, initial, trailing, true, func() {
		s.holdBlackhole(ctx, client)
	})
}

func (s *Server) proxyRound1ThenReset(ctx context.Context, client net.Conn, dst netip.AddrPort, initial, trailing []byte) {
	s.proxyRound1Then(ctx, client, dst, initial, trailing, false, func() {
		s.resetConn(client)
	})
}

func (s *Server) proxyRound1ThenFIN(ctx context.Context, client net.Conn, dst netip.AddrPort, initial, trailing []byte) {
	s.proxyRound1Then(ctx, client, dst, initial, trailing, false, func() {
		s.finConn(ctx, client)
	})
}

func (s *Server) proxyRound1Then(ctx context.Context, client net.Conn, dst netip.AddrPort, initial, trailing []byte, waitTrailing bool, onBlock func()) {
	upstream, err := s.dialUpstream(ctx, dst)
	if err != nil {
		return
	}
	defer upstream.Close()

	hasTrailing := len(trailing) > 0
	if !(hasTrailing && !waitTrailing) {
		_ = client.SetReadDeadline(time.Now().Add(s.blackholeTimeout))
	}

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
	var clientWriteErr atomic.Bool
	var gotUpstreamData atomic.Bool
	if hasTrailing && !waitTrailing {
		_ = upstream.SetReadDeadline(time.Now().Add(s.blackholeTimeout))
	}
	u2cDone := make(chan struct{})
	go func() {
		defer close(u2cDone)
		defer upstream.Close()
		defer func() {
			if !(hasTrailing && !waitTrailing) && ((!hasTrailing && !gotUpstreamData.Load()) || clientWriteErr.Load()) {
				_ = client.SetReadDeadline(time.Now())
			}
		}()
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
				if werr != nil {
					clientWriteErr.Store(true)
					mu.Unlock()
					return
				}
				gotUpstreamData.Store(true)
				mu.Unlock()
				// Если клиент уже склеил 2-й раунд в первый TCP-пакет, отдаём ему
				// ответ 1-го раунда от upstream и закрываем upstream после короткой паузы,
				// не пересылая trailing в upstream.
				if hasTrailing {
					_ = upstream.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
				}
			}
			if rerr != nil {
				return
			}
		}
	}()

	triggered := false
	if hasTrailing && !waitTrailing {
		<-u2cDone
		triggered = ctx.Err() == nil && !clientWriteErr.Load()
	} else {
		var round2 [4096]byte
		n, _ := client.Read(round2[:])
		triggered = n > 0 && ctx.Err() == nil
	}

	// Прерываем возможную блокирующую запись в client из u2c до захвата мьютекса,
	// не закрывая при этом клиентский сокет.
	_ = client.SetWriteDeadline(time.Now())
	mu.Lock()
	blocked = true
	mu.Unlock()
	_ = upstream.Close()
	<-u2cDone

	stop()
	_ = client.SetWriteDeadline(time.Time{})
	if triggered {
		onBlock()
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
