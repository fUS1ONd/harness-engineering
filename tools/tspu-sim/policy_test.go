package main

import (
	"net/netip"
	"testing"
)

func TestPolicyDecide(t *testing.T) {
	allowIPs, err := ParseAllowIPs("87.250.250.242, 77.88.55.0/24")
	if err != nil {
		t.Fatalf("ParseAllowIPs: %v", err)
	}
	allowSNI := ParseAllowSNI("ya.ru, VK.COM")

	whiteExact := netip.MustParseAddr("87.250.250.242")
	whiteCIDR := netip.MustParseAddr("77.88.55.88")
	whiteMapped := netip.MustParseAddr("::ffff:87.250.250.242")
	nonWhite := netip.MustParseAddr("1.1.1.1")

	ipOnly, err := NewPolicy(allowIPs, SNIPolicyIPOnly, allowSNI)
	if err != nil {
		t.Fatalf("NewPolicy ip-only: %v", err)
	}
	strictSNI, err := NewPolicy(allowIPs, SNIPolicyStrictSNI, allowSNI)
	if err != nil {
		t.Fatalf("NewPolicy strict-sni: %v", err)
	}

	cases := []struct {
		name   string
		policy *Policy
		dst    netip.Addr
		info   InspectResult
		want   Decision
	}{
		{
			name:   "non-white IP + ClientHello without SNI passes round 1 then blackhole",
			policy: ipOnly,
			dst:    nonWhite,
			info:   InspectResult{Kind: TrafficTLSClientHello, HasSNI: false},
			want:   DecisionPassRound1ThenBlackhole,
		},
		{
			name:   "non-white IP + ClientHello with non-white SNI blackholes",
			policy: ipOnly,
			dst:    nonWhite,
			info:   InspectResult{Kind: TrafficTLSClientHello, HasSNI: true, SNI: "a.invalid"},
			want:   DecisionBlackhole,
		},
		{
			name:   "non-white IP + ClientHello with white SNI blackholes",
			policy: ipOnly,
			dst:    nonWhite,
			info:   InspectResult{Kind: TrafficTLSClientHello, HasSNI: true, SNI: "ya.ru"},
			want:   DecisionBlackhole,
		},
		{
			name:   "non-white IP + HTTP with white Host blackholes",
			policy: ipOnly,
			dst:    nonWhite,
			info:   InspectResult{Kind: TrafficHTTP, Host: "ya.ru"},
			want:   DecisionBlackhole,
		},
		{
			name:   "non-white IP + unknown traffic blackholes",
			policy: ipOnly,
			dst:    nonWhite,
			info:   InspectResult{Kind: TrafficUnknown},
			want:   DecisionBlackhole,
		},
		{
			name:   "white IP ip-only allows non-white SNI",
			policy: ipOnly,
			dst:    whiteExact,
			info:   InspectResult{Kind: TrafficTLSClientHello, HasSNI: true, SNI: "a.invalid"},
			want:   DecisionAllow,
		},
		{
			name:   "white IP CIDR ip-only allows no SNI",
			policy: ipOnly,
			dst:    whiteCIDR,
			info:   InspectResult{Kind: TrafficTLSClientHello, HasSNI: false},
			want:   DecisionAllow,
		},
		{
			name:   "white IPv4-mapped IPv6 ip-only allows HTTP",
			policy: ipOnly,
			dst:    whiteMapped,
			info:   InspectResult{Kind: TrafficHTTP, Host: "example.com"},
			want:   DecisionAllow,
		},
		{
			name:   "white IP strict-sni allows exact white SNI case-insensitively",
			policy: strictSNI,
			dst:    whiteExact,
			info:   InspectResult{Kind: TrafficTLSClientHello, HasSNI: true, SNI: "YA.RU"},
			want:   DecisionAllow,
		},
		{
			name:   "white IP strict-sni allows subdomain of white SNI",
			policy: strictSNI,
			dst:    whiteCIDR,
			info:   InspectResult{Kind: TrafficTLSClientHello, HasSNI: true, SNI: "mail.ya.ru"},
			want:   DecisionAllow,
		},
		{
			name:   "white IP strict-sni rejects suffix lookalike domain",
			policy: strictSNI,
			dst:    whiteExact,
			info:   InspectResult{Kind: TrafficTLSClientHello, HasSNI: true, SNI: "notya.ru"},
			want:   DecisionBlackhole,
		},
		{
			name:   "white IP strict-sni rejects non-white SNI",
			policy: strictSNI,
			dst:    whiteExact,
			info:   InspectResult{Kind: TrafficTLSClientHello, HasSNI: true, SNI: "a.invalid"},
			want:   DecisionBlackhole,
		},
		{
			name:   "white IP strict-sni rejects ClientHello without SNI",
			policy: strictSNI,
			dst:    whiteExact,
			info:   InspectResult{Kind: TrafficTLSClientHello, HasSNI: false},
			want:   DecisionBlackhole,
		},
		{
			name:   "white IP strict-sni allows HTTP with white Host",
			policy: strictSNI,
			dst:    whiteExact,
			info:   InspectResult{Kind: TrafficHTTP, Host: "api.vk.com"},
			want:   DecisionAllow,
		},
		{
			name:   "white IP strict-sni rejects HTTP with non-white Host",
			policy: strictSNI,
			dst:    whiteExact,
			info:   InspectResult{Kind: TrafficHTTP, Host: "example.com"},
			want:   DecisionBlackhole,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := tc.policy.Decide(tc.dst, tc.info)
			if got != tc.want {
				t.Fatalf("Decide(%v, %+v) = %v, want %v", tc.dst, tc.info, got, tc.want)
			}
		})
	}
}

func TestParseSNIPolicyValidation(t *testing.T) {
	if p, err := ParseSNIPolicy("ip-only"); err != nil || p != SNIPolicyIPOnly {
		t.Fatalf("ParseSNIPolicy(ip-only) = (%q, %v)", p, err)
	}
	if p, err := ParseSNIPolicy("strict-sni"); err != nil || p != SNIPolicyStrictSNI {
		t.Fatalf("ParseSNIPolicy(strict-sni) = (%q, %v)", p, err)
	}
	if _, err := ParseSNIPolicy("invalid"); err == nil {
		t.Fatalf("expected error for invalid sni-policy")
	}
}
