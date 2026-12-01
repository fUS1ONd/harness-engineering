package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"
)

const icmpTickInterval = 500 * time.Millisecond

func main() {
	listenAddr := flag.String("listen", ":18443", "TCP listen address")
	allowIPsFlag := flag.String("allow-ips", "", "comma-separated allowlisted IPv4 addresses and/or CIDRs")
	sniPolicyFlag := flag.String("sni-policy", string(SNIPolicyIPOnly), "white-IP SNI policy: ip-only or strict-sni")
	allowSNIFlag := flag.String("allow-sni", "", "comma-separated allowlisted domains for strict-sni")
	soMark := flag.Int("so-mark", 0x55, "SO_MARK for upstream connections to bypass iptables REDIRECT")
	iface := flag.String("iface", "", "optional network interface for SO_BINDTODEVICE on upstream connections")
	blackholeTimeout := flag.Duration("blackhole-timeout", defaultBlackholeTimeout, "maximum duration to hold blackholed client sockets")
	dialTimeout := flag.Duration("dial-timeout", defaultDialTimeout, "upstream dial timeout")
	rateLimit := registerRateLimitFlags(flag.CommandLine)
	flag.Parse()

	rateLimitConfig, err := rateLimit.resolve()
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid rate-limit configuration: %v\n", err)
		os.Exit(2)
	}
	icmpRuntime, err := rateLimit.icmpRuntime()
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid icmp configuration: %v\n", err)
		os.Exit(2)
	}
	rateLimiter, err := NewTCPPenaltyBox(rateLimitConfig.TCP, nil)
	if err != nil {
		fmt.Fprintf(os.Stderr, "tcp penalty-box error: %v\n", err)
		os.Exit(2)
	}

	allowIPs, err := ParseAllowIPs(*allowIPsFlag)
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid --allow-ips: %v\n", err)
		os.Exit(2)
	}
	sniPolicy, err := ParseSNIPolicy(*sniPolicyFlag)
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid --sni-policy: %v\n", err)
		os.Exit(2)
	}
	policy, err := NewPolicy(allowIPs, sniPolicy, ParseAllowSNI(*allowSNIFlag))
	if err != nil {
		fmt.Fprintf(os.Stderr, "policy error: %v\n", err)
		os.Exit(2)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if rateLimitConfig.ICMP.Enabled() {
		driver, err := NewIptablesICMPDriver(icmpRuntime.MuteChain, *iface)
		if err != nil {
			fmt.Fprintf(os.Stderr, "icmp mute driver error: %v\n", err)
			os.Exit(2)
		}
		icmpWindow, err := NewICMPWindow(ICMPWindowOptions{
			Config:    rateLimitConfig.ICMP,
			IsWhiteIP: policy.IsWhiteIP,
			Driver:    driver,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "icmp window error: %v\n", err)
			os.Exit(2)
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
		log.Printf("listen %s: %v", *listenAddr, err)
		return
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

	if err := srv.Serve(ctx, ln); err != nil {
		log.Printf("serve: %v", err)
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
