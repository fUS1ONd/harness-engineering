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
	cases := []struct {
		raw  string
		want SNIPolicy
	}{
		{"ip-only", SNIPolicyIPOnly},
		{"IP-ONLY", SNIPolicyIPOnly},
		{"  Ip-Only \t", SNIPolicyIPOnly},
		{"strict-sni", SNIPolicyStrictSNI},
		{"STRICT-SNI", SNIPolicyStrictSNI},
		{"  Strict-SNI  ", SNIPolicyStrictSNI},
	}
	for _, tc := range cases {
		if p, err := ParseSNIPolicy(tc.raw); err != nil || p != tc.want {
			t.Fatalf("ParseSNIPolicy(%q) = (%q, %v), want (%q, nil)", tc.raw, p, err, tc.want)
		}
	}
	if _, err := ParseSNIPolicy("invalid"); err == nil {
		t.Fatalf("expected error for invalid sni-policy")
	}
}

func TestNormalizeDomain(t *testing.T) {
	cases := []struct {
		raw  string
		want string
	}{
		{"Example.COM", "example.com"},
		{".ya.ru.", "ya.ru"},
		{"...Ya.Ru...", "ya.ru"},
		{"  ..sub.VK.COM..  ", "sub.vk.com"},
		{"...", ""},
		{"   ", ""},
	}
	for _, tc := range cases {
		if got := normalizeDomain(tc.raw); got != tc.want {
			t.Fatalf("normalizeDomain(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}
}

func TestParseBlockActionValidation(t *testing.T) {
	cases := []struct {
		raw  string
		want BlockAction
	}{
		{"blackhole", BlockActionBlackhole},
		{"BLACKHOLE", BlockActionBlackhole},
		{" rst ", BlockActionRST},
		{"RST", BlockActionRST},
		{"fin", BlockActionFIN},
		{"  FiN\t", BlockActionFIN},
	}
	for _, tc := range cases {
		if got, err := ParseBlockAction(tc.raw); err != nil || got != tc.want {
			t.Fatalf("ParseBlockAction(%q) = (%q, %v), want (%q, nil)", tc.raw, got, err, tc.want)
		}
	}
	if _, err := ParseBlockAction("drop"); err == nil {
		t.Fatalf("expected error for invalid block-action")
	}
}

func TestDecisionString(t *testing.T) {
	cases := []struct {
		d    Decision
		want string
	}{
		{DecisionBlackhole, "blackhole"},
		{DecisionAllow, "allow"},
		{DecisionPassRound1ThenBlackhole, "pass-round1-then-blackhole"},
		{DecisionReset, "reset"},
		{DecisionPassRound1ThenReset, "pass-round1-then-reset"},
		{DecisionFIN, "fin"},
		{DecisionPassRound1ThenFIN, "pass-round1-then-fin"},
	}
	for _, tc := range cases {
		if got := tc.d.String(); got != tc.want {
			t.Fatalf("Decision(%d).String() = %q, want %q", tc.d, got, tc.want)
		}
	}
}

func TestPolicyDecideBlockActionsAndPassRound1WithSNI(t *testing.T) {
	allowIPs, err := ParseAllowIPs("87.250.250.242")
	if err != nil {
		t.Fatalf("ParseAllowIPs: %v", err)
	}
	allowSNI := ParseAllowSNI("ya.ru")
	white := netip.MustParseAddr("87.250.250.242")
	nonWhite := netip.MustParseAddr("1.1.1.1")

	rstPolicy, err := NewPolicyWithOptions(allowIPs, SNIPolicyStrictSNI, allowSNI, PolicyOptions{
		BlockAction: BlockActionRST,
	})
	if err != nil {
		t.Fatalf("NewPolicyWithOptions rst: %v", err)
	}
	finPolicy, err := NewPolicyWithOptions(allowIPs, SNIPolicyIPOnly, allowSNI, PolicyOptions{
		BlockAction: BlockActionFIN,
	})
	if err != nil {
		t.Fatalf("NewPolicyWithOptions fin: %v", err)
	}
	round1SNIPolicy, err := NewPolicyWithOptions(allowIPs, SNIPolicyIPOnly, allowSNI, PolicyOptions{
		BlockAction:       BlockActionRST,
		PassRound1WithSNI: true,
	})
	if err != nil {
		t.Fatalf("NewPolicyWithOptions pass-round1-with-sni: %v", err)
	}
	instantResetPolicy, err := NewPolicyWithOptions(allowIPs, SNIPolicyIPOnly, allowSNI, PolicyOptions{
		InstantReset: true,
	})
	if err != nil {
		t.Fatalf("NewPolicyWithOptions instant-reset: %v", err)
	}

	cases := []struct {
		name   string
		policy *Policy
		dst    netip.Addr
		info   InspectResult
		want   Decision
	}{
		{
			name:   "rst non-white SNI resets immediately",
			policy: rstPolicy,
			dst:    nonWhite,
			info:   InspectResult{Kind: TrafficTLSClientHello, HasSNI: true, SNI: "a.invalid"},
			want:   DecisionReset,
		},
		{
			name:   "rst non-white HTTP resets immediately",
			policy: rstPolicy,
			dst:    nonWhite,
			info:   InspectResult{Kind: TrafficHTTP, Host: "a.invalid"},
			want:   DecisionReset,
		},
		{
			name:   "rst non-white ClientHello without SNI passes round 1 then resets",
			policy: rstPolicy,
			dst:    nonWhite,
			info:   InspectResult{Kind: TrafficTLSClientHello, HasSNI: false},
			want:   DecisionPassRound1ThenReset,
		},
		{
			name:   "rst white IP strict-sni rejects non-white SNI with reset",
			policy: rstPolicy,
			dst:    white,
			info:   InspectResult{Kind: TrafficTLSClientHello, HasSNI: true, SNI: "a.invalid"},
			want:   DecisionReset,
		},
		{
			name:   "rst white IP strict-sni allows white SNI",
			policy: rstPolicy,
			dst:    white,
			info:   InspectResult{Kind: TrafficTLSClientHello, HasSNI: true, SNI: "ya.ru"},
			want:   DecisionAllow,
		},
		{
			name:   "fin non-white SNI closes with FIN",
			policy: finPolicy,
			dst:    nonWhite,
			info:   InspectResult{Kind: TrafficTLSClientHello, HasSNI: true, SNI: "a.invalid"},
			want:   DecisionFIN,
		},
		{
			name:   "fin non-white ClientHello without SNI passes round 1 then FIN",
			policy: finPolicy,
			dst:    nonWhite,
			info:   InspectResult{Kind: TrafficTLSClientHello, HasSNI: false},
			want:   DecisionPassRound1ThenFIN,
		},
		{
			name:   "pass-round1-with-sni allows round 1 even with SNI on non-white IP",
			policy: round1SNIPolicy,
			dst:    nonWhite,
			info:   InspectResult{Kind: TrafficTLSClientHello, HasSNI: true, SNI: "a.invalid"},
			want:   DecisionPassRound1ThenReset,
		},
		{
			name:   "pass-round1-with-sni still resets HTTP on non-white IP",
			policy: round1SNIPolicy,
			dst:    nonWhite,
			info:   InspectResult{Kind: TrafficHTTP, Host: "a.invalid"},
			want:   DecisionReset,
		},
		{
			name:   "instant-reset resets non-white ClientHello without SNI immediately",
			policy: instantResetPolicy,
			dst:    nonWhite,
			info:   InspectResult{Kind: TrafficTLSClientHello, HasSNI: false},
			want:   DecisionReset,
		},
		{
			name:   "instant-reset resets non-white unknown traffic immediately",
			policy: instantResetPolicy,
			dst:    nonWhite,
			info:   InspectResult{Kind: TrafficUnknown},
			want:   DecisionReset,
		},
		{
			name:   "instant-reset still allows white IP",
			policy: instantResetPolicy,
			dst:    white,
			info:   InspectResult{Kind: TrafficTLSClientHello, HasSNI: false},
			want:   DecisionAllow,
		},
	}

	if !instantResetPolicy.InstantReset() {
		t.Fatalf("InstantReset() = false, want true")
	}
	if rstPolicy.InstantReset() {
		t.Fatalf("rstPolicy.InstantReset() = true, want false")
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.policy.Decide(tc.dst, tc.info); got != tc.want {
				t.Fatalf("Decide(%v, %+v) = %v, want %v", tc.dst, tc.info, got, tc.want)
			}
		})
	}
}
