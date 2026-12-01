package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"
)

const icmpTickInterval = 500 * time.Millisecond

type exitCodeError struct {
	code int
	err  error
}

func (e *exitCodeError) Error() string { return e.err.Error() }

func (e *exitCodeError) Unwrap() error { return e.err }

func main() {
	if err := run(); err != nil {
		log.Printf("tspu-sim: %v", err)
		code := 1
		var coded *exitCodeError
		if errors.As(err, &coded) {
			code = coded.code
		}
		os.Exit(code)
	}
}

func run() error {
	listenAddr := flag.String("listen", ":18443", "TCP listen address")
	allowIPsFlag := flag.String("allow-ips", "", "comma-separated allowlisted IPv4 addresses and/or CIDRs")
	sniPolicyFlag := flag.String("sni-policy", string(SNIPolicyIPOnly), "white-IP SNI policy: ip-only or strict-sni")
	allowSNIFlag := flag.String("allow-sni", "", "comma-separated allowlisted domains for strict-sni")
	soMark := flag.Int("so-mark", 0x55, "SO_MARK for upstream connections to bypass iptables REDIRECT")
	iface := flag.String("iface", "", "optional network interface for SO_BINDTODEVICE on upstream connections")
	blackholeTimeout := flag.Duration("blackhole-timeout", defaultBlackholeTimeout, "maximum duration to hold blackholed client sockets")
	dialTimeout := flag.Duration("dial-timeout", defaultDialTimeout, "upstream dial timeout")
	controlListen := flag.String("control-listen", defaultControlListen, "loopback listen address for the control HTTP API (empty disables it)")
	controlCmd := flag.String("control-cmd", "", "run a control client command against --control-listen: status or reset")
	rateLimit := registerRateLimitFlags(flag.CommandLine)
	flag.Parse()

	if *controlListen != "" {
		if err := validateControlListen(*controlListen); err != nil {
			return &exitCodeError{code: 2, err: err}
		}
	}
	if *controlCmd != "" {
		if *controlListen == "" {
			return &exitCodeError{code: 2, err: fmt.Errorf("--control-cmd requires --control-listen")}
		}
		if err := validateControlTarget(*controlListen); err != nil {
			return &exitCodeError{code: 2, err: err}
		}
		body, err := runControlCommand(*controlCmd, controlBaseURL(*controlListen), controlCommandTimeout)
		if err != nil {
			return err
		}
		if len(body) > 0 {
			if _, err := os.Stdout.Write(body); err != nil {
				return fmt.Errorf("write control response: %w", err)
			}
			if body[len(body)-1] != '\n' {
				fmt.Println()
			}
		}
		return nil
	}

	rateLimitConfig, err := rateLimit.resolve()
	if err != nil {
		return fmt.Errorf("invalid rate-limit configuration: %w", err)
	}
	icmpRuntime, err := rateLimit.icmpRuntime()
	if err != nil {
		return fmt.Errorf("invalid icmp configuration: %w", err)
	}
	rateLimiter, err := NewTCPPenaltyBox(rateLimitConfig.TCP, nil)
	if err != nil {
		return fmt.Errorf("tcp penalty-box error: %w", err)
	}

	allowIPs, err := ParseAllowIPs(*allowIPsFlag)
	if err != nil {
		return fmt.Errorf("invalid --allow-ips: %w", err)
	}
	sniPolicy, err := ParseSNIPolicy(*sniPolicyFlag)
	if err != nil {
		return fmt.Errorf("invalid --sni-policy: %w", err)
	}
	policy, err := NewPolicy(allowIPs, sniPolicy, ParseAllowSNI(*allowSNIFlag))
	if err != nil {
		return fmt.Errorf("policy error: %w", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	var icmpWindow *ICMPWindow
	if rateLimitConfig.ICMP.Enabled() {
		driver, err := NewIptablesICMPDriver(icmpRuntime.MuteChain, *iface)
		if err != nil {
			return fmt.Errorf("icmp mute driver error: %w", err)
		}
		icmpWindow, err = NewICMPWindow(ICMPWindowOptions{
			Config:    rateLimitConfig.ICMP,
			IsWhiteIP: policy.IsWhiteIP,
			Driver:    driver,
		})
		if err != nil {
			return fmt.Errorf("icmp window error: %w", err)
		}
		var icmpWG sync.WaitGroup
		defer func() {
			// Сначала останавливаем тикер и наблюдатель, иначе их Record/Tick
			// может вернуть правило уже после Cleanup.
			stop()
			icmpWG.Wait()
			if err := driver.Cleanup(); err != nil {
				log.Printf("icmp mute cleanup: %v", err)
			}
		}()

		// Немота снимается по таймеру окна даже когда новых ICMP-пакетов нет,
		// поэтому Tick должен идти независимо от наблюдателя.
		icmpWG.Add(1)
		go func() {
			defer icmpWG.Done()
			runICMPWindowTicker(ctx, icmpWindow)
		}()

		if icmpRuntime.NFLogGroup > 0 {
			observer, err := OpenNFLOG(icmpRuntime.NFLogGroup, func(dst netip.Addr) {
				if err := icmpWindow.Record(dst); err != nil {
					log.Printf("icmp window record %s: %v", dst, err)
				}
			})
			if err != nil {
				log.Printf("icmp nflog observer disabled (group %d): %v (root/CAP_NET_ADMIN is required; pass --icmp-nflog-group=0 to run without the observer)", icmpRuntime.NFLogGroup, err)
			} else {
				icmpWG.Add(1)
				go func() {
					defer icmpWG.Done()
					if err := observer.Run(ctx); err != nil {
						log.Printf("icmp nflog observer stopped: %v", err)
					}
				}()
			}
		}
	}

	ln, err := net.Listen("tcp", *listenAddr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", *listenAddr, err)
	}
	defer ln.Close()

	dialer := newMarkedDialer(*dialTimeout, *soMark, *iface)
	srv := NewServer(ServerConfig{
		Policy:           policy,
		Resolver:         linuxOrigDstResolver{},
		DialContext:      dialer.DialContext,
		DialTimeout:      *dialTimeout,
		BlackholeTimeout: *blackholeTimeout,
		RateLimiter:      rateLimiter,
	})

	log.Printf("tspu-sim listening on %s (sni-policy=%s, allow-ips=%d, so-mark=0x%x, iface=%q, rate-limit=%s: cap=%d lag=%s block=%s window=%s, icmp: cap=%d window=%s quiet=%s drop=%.2f nflog-group=%d mute-chain=%s)",
		ln.Addr(), sniPolicy, len(allowIPs), *soMark, *iface,
		rateLimitConfig.Preset, rateLimitConfig.TCP.Cap, rateLimitConfig.TCP.ReactionLag,
		rateLimitConfig.TCP.Block, rateLimitConfig.TCP.Window,
		rateLimitConfig.ICMP.Cap, rateLimitConfig.ICMP.Window, rateLimitConfig.ICMP.QuietRecovery,
		rateLimitConfig.ICMP.MuteDropRate, icmpRuntime.NFLogGroup, icmpRuntime.MuteChain)

	if *controlListen != "" {
		controlLn, err := net.Listen("tcp", *controlListen)
		if err != nil {
			return fmt.Errorf("control listen %s: %w", *controlListen, err)
		}
		controlSrv := &http.Server{
			Handler:           newControlHandler(rateLimitConfig.Preset, rateLimiter, icmpWindow, rateLimitConfig.ICMP),
			ReadHeaderTimeout: controlReadHeaderTimeout,
			ReadTimeout:       controlReadTimeout,
			WriteTimeout:      controlWriteTimeout,
		}
		controlDone := make(chan struct{})
		go func() {
			defer close(controlDone)
			if err := controlSrv.Serve(controlLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Printf("control http server stopped: %v", err)
			}
		}()
		// LIFO: этот defer зарегистрирован позже ICMP-очистки, поэтому HTTP-сервер
		// гасится раньше остановки тикера/драйвера, которым он отдаёт статус.
		defer func() {
			shutdownCtx, cancel := context.WithTimeout(context.Background(), controlShutdownTimeout)
			defer cancel()
			if err := controlSrv.Shutdown(shutdownCtx); err != nil {
				log.Printf("control http shutdown: %v", err)
				_ = controlSrv.Close()
			}
			<-controlDone
		}()
		log.Printf("control http listening on %s", controlLn.Addr())
	}

	if err := srv.Serve(ctx, ln); err != nil {
		return fmt.Errorf("serve: %w", err)
	}
	return nil
}

func runICMPWindowTicker(ctx context.Context, window *ICMPWindow) {
	ticker := time.NewTicker(icmpTickInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := window.Tick(); err != nil {
				log.Printf("icmp mute tick: %v", err)
			}
		}
	}
}
