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

type nflogObserver interface {
	Run(ctx context.Context) error
	Close() error
}

type icmpCleanupDriver interface {
	ICMPRuleDriver
	Cleanup() error
}

type runDeps struct {
	openNFLOG     func(group int, onPacket func(netip.Addr)) (nflogObserver, error)
	newICMPDriver func(chain, iface string) (icmpCleanupDriver, error)
}

func defaultRunDeps() runDeps {
	return runDeps{
		openNFLOG: func(group int, onPacket func(netip.Addr)) (nflogObserver, error) {
			return OpenNFLOG(group, onPacket)
		},
		newICMPDriver: func(chain, iface string) (icmpCleanupDriver, error) {
			return NewIptablesICMPDriver(chain, iface)
		},
	}
}

func main() {
	if err := run(os.Args[1:], defaultRunDeps()); err != nil {
		log.Printf("tspu-sim: %v", err)
		code := 1
		var coded *exitCodeError
		if errors.As(err, &coded) {
			code = coded.code
		}
		os.Exit(code)
	}
}

func run(args []string, deps runDeps) error {
	fs := flag.NewFlagSet("tspu-sim", flag.ContinueOnError)
	listenAddr := fs.String("listen", ":18443", "TCP listen address")
	allowIPsFlag := fs.String("allow-ips", "", "comma-separated allowlisted IPv4 addresses and/or CIDRs")
	sniPolicyFlag := fs.String("sni-policy", string(SNIPolicyIPOnly), "white-IP SNI policy: ip-only or strict-sni")
	allowSNIFlag := fs.String("allow-sni", "", "comma-separated allowlisted domains for strict-sni")
	blockActionFlag := fs.String("block-action", string(BlockActionBlackhole), "action on blocked TCP connections: blackhole, rst or fin")
	passRound1WithSNI := fs.Bool("pass-round1-with-sni", false, "allow round 1 TLS ClientHello even when SNI is present before applying block-action on round 2")
	instantReset := fs.Bool("instant-reset", false, "immediately reset non-white TCP connections after resolving destination without waiting for payload")
	soMark := fs.Int("so-mark", 0x55, "SO_MARK for upstream connections to bypass iptables REDIRECT")
	iface := fs.String("iface", "", "optional network interface for SO_BINDTODEVICE on upstream connections")
	blackholeTimeout := fs.Duration("blackhole-timeout", defaultBlackholeTimeout, "maximum duration to hold blackholed client sockets")
	dialTimeout := fs.Duration("dial-timeout", defaultDialTimeout, "upstream dial timeout")
	controlListen := fs.String("control-listen", defaultControlListen, "loopback listen address for the control HTTP API (empty disables it)")
	controlCmd := fs.String("control-cmd", "", "run a control client command against --control-listen: status or reset")
	shapeRateBps := fs.Int64("shape-rate-bps", 0, "optional proxy throughput limit in bytes/sec (0 = unlimited)")
	shapeDelay := fs.Duration("shape-delay", 0, "optional base proxy latency (0 = disabled)")
	shapeJitter := fs.Duration("shape-jitter", 0, "optional proxy latency jitter (0 = disabled)")
	cgnatMaxTuples := fs.Int("cgnat-max-tuples", 0, "optional maximum active+cooldown 4-tuples (0 = disabled)")
	cgnatCooldown := fs.Duration("cgnat-cooldown", 0, "cooldown duration for closed 4-tuples in CGNAT table")
	cgnatOverActionFlag := fs.String("cgnat-over-action", string(CGNATOverBlackhole), "action when CGNAT 4-tuple limit is exceeded: blackhole, rst, fin or delay")
	cgnatOverDelay := fs.Duration("cgnat-over-delay", defaultCGNATOverDelay, "degradation delay applied when --cgnat-over-action=delay")
	rateLimit := registerRateLimitFlags(fs)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return &exitCodeError{code: 2, err: err}
	}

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
		return &exitCodeError{code: 2, err: fmt.Errorf("invalid rate-limit configuration: %w", err)}
	}
	icmpRuntime, err := rateLimit.icmpRuntime()
	if err != nil {
		return &exitCodeError{code: 2, err: fmt.Errorf("invalid icmp configuration: %w", err)}
	}
	rateLimiter, err := NewTCPPenaltyBox(rateLimitConfig.TCP, nil)
	if err != nil {
		return fmt.Errorf("tcp penalty-box error: %w", err)
	}

	allowIPs, err := ParseAllowIPs(*allowIPsFlag)
	if err != nil {
		return &exitCodeError{code: 2, err: fmt.Errorf("invalid --allow-ips: %w", err)}
	}
	sniPolicy, err := ParseSNIPolicy(*sniPolicyFlag)
	if err != nil {
		return &exitCodeError{code: 2, err: fmt.Errorf("invalid --sni-policy: %w", err)}
	}
	blockAction, err := ParseBlockAction(*blockActionFlag)
	if err != nil {
		return &exitCodeError{code: 2, err: fmt.Errorf("invalid --block-action: %w", err)}
	}
	policy, err := NewPolicyWithOptions(allowIPs, sniPolicy, ParseAllowSNI(*allowSNIFlag), PolicyOptions{
		BlockAction:       blockAction,
		PassRound1WithSNI: *passRound1WithSNI,
		InstantReset:      *instantReset,
	})
	if err != nil {
		return &exitCodeError{code: 2, err: fmt.Errorf("policy error: %w", err)}
	}
	shaperCfg := ShaperConfig{
		RateBps: *shapeRateBps,
		Delay:   *shapeDelay,
		Jitter:  *shapeJitter,
	}
	shaper, err := NewShaper(shaperCfg)
	if err != nil {
		return &exitCodeError{code: 2, err: fmt.Errorf("invalid shaper configuration: %w", err)}
	}
	cgnatOverAction, err := ParseCGNATOverAction(*cgnatOverActionFlag)
	if err != nil {
		return &exitCodeError{code: 2, err: fmt.Errorf("invalid --cgnat-over-action: %w", err)}
	}
	cgnatCfg := CGNATConfig{
		MaxTuples:  *cgnatMaxTuples,
		Cooldown:   *cgnatCooldown,
		OverAction: cgnatOverAction,
		OverDelay:  *cgnatOverDelay,
	}
	cgnatTable, err := NewCGNATTable(cgnatCfg, nil)
	if err != nil {
		return &exitCodeError{code: 2, err: fmt.Errorf("invalid cgnat configuration: %w", err)}
	}

	sigCtx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithCancel(sigCtx)
	defer cancel()

	observerErrCh := make(chan error, 1)
	var icmpWindow *ICMPWindow
	if rateLimitConfig.ICMP.Enabled() {
		newDriver := deps.newICMPDriver
		if newDriver == nil {
			newDriver = defaultRunDeps().newICMPDriver
		}
		driver, err := newDriver(icmpRuntime.MuteChain, *iface)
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

		var observer nflogObserver
		if icmpRuntime.NFLogGroup > 0 {
			openNFLOG := deps.openNFLOG
			if openNFLOG == nil {
				openNFLOG = defaultRunDeps().openNFLOG
			}
			observer, err = openNFLOG(icmpRuntime.NFLogGroup, func(dst netip.Addr) {
				if err := icmpWindow.Record(dst); err != nil {
					log.Printf("icmp window record %s: %v", dst, err)
				}
			})
			if err != nil {
				return fmt.Errorf("open icmp nflog observer (group %d): %w (root/CAP_NET_ADMIN is required; pass --icmp-nflog-group=0 to run without the observer)", icmpRuntime.NFLogGroup, err)
			}
		}

		var icmpWG sync.WaitGroup
		defer func() {
			// Сначала останавливаем тикер и наблюдатель, иначе их Record/Tick
			// может вернуть правило уже после Cleanup.
			cancel()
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

		if observer != nil {
			icmpWG.Add(1)
			go func() {
				defer icmpWG.Done()
				if err := observer.Run(ctx); err != nil {
					if ctx.Err() == nil {
						log.Printf("icmp nflog observer failed: %v", err)
						select {
						case observerErrCh <- fmt.Errorf("icmp nflog observer: %w", err):
						default:
						}
						cancel()
					}
				}
			}()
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
		Shaper:           shaper,
		CGNAT:            cgnatTable,
	})

	log.Printf("tspu-sim listening on %s (sni-policy=%s, block-action=%s, pass-round1-with-sni=%t, instant-reset=%t, allow-ips=%d, so-mark=0x%x, iface=%q, rate-limit=%s: cap=%d lag=%s block=%s window=%s, icmp: cap=%d window=%s quiet=%s drop=%.2f nflog-group=%d mute-chain=%s, shaper: rate-bps=%d delay=%s jitter=%s, cgnat: max-tuples=%d cooldown=%s over-action=%s)",
		ln.Addr(), sniPolicy, blockAction, *passRound1WithSNI, *instantReset, len(allowIPs), *soMark, *iface,
		rateLimitConfig.Preset, rateLimitConfig.TCP.Cap, rateLimitConfig.TCP.ReactionLag,
		rateLimitConfig.TCP.Block, rateLimitConfig.TCP.Window,
		rateLimitConfig.ICMP.Cap, rateLimitConfig.ICMP.Window, rateLimitConfig.ICMP.QuietRecovery,
		rateLimitConfig.ICMP.MuteDropRate, icmpRuntime.NFLogGroup, icmpRuntime.MuteChain,
		shaperCfg.RateBps, shaperCfg.Delay, shaperCfg.Jitter,
		cgnatCfg.MaxTuples, cgnatCfg.Cooldown, cgnatCfg.OverAction)

	if *controlListen != "" {
		controlLn, err := net.Listen("tcp", *controlListen)
		if err != nil {
			return fmt.Errorf("control listen %s: %w", *controlListen, err)
		}
		controlSrv := &http.Server{
			Handler: newControlHandlerWithOptions(controlHandlerOptions{
				Preset:       rateLimitConfig.Preset,
				BlockAction:  blockAction,
				InstantReset: *instantReset,
				Server:       srv,
				TCP:          rateLimiter,
				ICMP:         icmpWindow,
				ICMPConfig:   rateLimitConfig.ICMP,
				ShaperConfig: shaperCfg,
				CGNAT:        cgnatTable,
				CGNATConfig:  cgnatTable.Config(),
			}),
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
	select {
	case err := <-observerErrCh:
		return err
	default:
		return nil
	}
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
