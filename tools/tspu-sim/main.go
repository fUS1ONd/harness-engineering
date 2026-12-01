package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"syscall"
)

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

	ln, err := net.Listen("tcp", *listenAddr)
	if err != nil {
		log.Fatalf("listen %s: %v", *listenAddr, err)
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

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	log.Printf("tspu-sim listening on %s (sni-policy=%s, allow-ips=%d, so-mark=0x%x, iface=%q, rate-limit=%s: cap=%d lag=%s block=%s window=%s)",
		ln.Addr(), sniPolicy, len(allowIPs), *soMark, *iface,
		rateLimitConfig.Preset, rateLimitConfig.TCP.Cap, rateLimitConfig.TCP.ReactionLag,
		rateLimitConfig.TCP.Block, rateLimitConfig.TCP.Window)

	if err := srv.Serve(ctx, ln); err != nil {
		log.Fatalf("serve: %v", err)
	}
}
