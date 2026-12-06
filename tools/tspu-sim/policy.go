package main

import (
	"fmt"
	"net/netip"
	"strings"
)

type SNIPolicy string

const (
	SNIPolicyIPOnly    SNIPolicy = "ip-only"
	SNIPolicyStrictSNI SNIPolicy = "strict-sni"
)

func ParseSNIPolicy(raw string) (SNIPolicy, error) {
	switch SNIPolicy(strings.ToLower(strings.TrimSpace(raw))) {
	case SNIPolicyIPOnly:
		return SNIPolicyIPOnly, nil
	case SNIPolicyStrictSNI:
		return SNIPolicyStrictSNI, nil
	default:
		return "", fmt.Errorf("invalid sni-policy %q: expected %q or %q", raw, SNIPolicyIPOnly, SNIPolicyStrictSNI)
	}
}

type TrafficKind int

const (
	TrafficUnknown TrafficKind = iota
	TrafficTLSClientHello
	TrafficHTTP
)

type InspectResult struct {
	Kind   TrafficKind
	SNI    string
	HasSNI bool
	Host   string
}

type BlockAction string

const (
	BlockActionBlackhole BlockAction = "blackhole"
	BlockActionRST       BlockAction = "rst"
	BlockActionFIN       BlockAction = "fin"
)

func ParseBlockAction(raw string) (BlockAction, error) {
	switch BlockAction(strings.ToLower(strings.TrimSpace(raw))) {
	case BlockActionBlackhole:
		return BlockActionBlackhole, nil
	case BlockActionRST:
		return BlockActionRST, nil
	case BlockActionFIN:
		return BlockActionFIN, nil
	default:
		return "", fmt.Errorf("invalid block-action %q: expected %q, %q or %q", raw, BlockActionBlackhole, BlockActionRST, BlockActionFIN)
	}
}

type Decision int

const (
	DecisionBlackhole Decision = iota
	DecisionAllow
	DecisionPassRound1ThenBlackhole
	DecisionReset
	DecisionPassRound1ThenReset
	DecisionFIN
	DecisionPassRound1ThenFIN
)

func (d Decision) String() string {
	switch d {
	case DecisionAllow:
		return "allow"
	case DecisionPassRound1ThenBlackhole:
		return "pass-round1-then-blackhole"
	case DecisionReset:
		return "reset"
	case DecisionPassRound1ThenReset:
		return "pass-round1-then-reset"
	case DecisionFIN:
		return "fin"
	case DecisionPassRound1ThenFIN:
		return "pass-round1-then-fin"
	default:
		return "blackhole"
	}
}

type PolicyOptions struct {
	BlockAction       BlockAction
	PassRound1WithSNI bool
	InstantReset      bool
}

type Policy struct {
	allowIPs          []netip.Prefix
	sniPolicy         SNIPolicy
	allowSNI          []string
	blockAction       BlockAction
	passRound1WithSNI bool
	instantReset      bool
}

func NewPolicy(allowIPs []netip.Prefix, sniPolicy SNIPolicy, allowSNI []string) (*Policy, error) {
	return NewPolicyWithOptions(allowIPs, sniPolicy, allowSNI, PolicyOptions{})
}

func NewPolicyWithOptions(allowIPs []netip.Prefix, sniPolicy SNIPolicy, allowSNI []string, opts PolicyOptions) (*Policy, error) {
	parsedPolicy, err := ParseSNIPolicy(string(sniPolicy))
	if err != nil {
		return nil, err
	}
	rawAction := opts.BlockAction
	if rawAction == "" {
		rawAction = BlockActionBlackhole
	}
	parsedAction, err := ParseBlockAction(string(rawAction))
	if err != nil {
		return nil, err
	}
	normalizedSNI := make([]string, 0, len(allowSNI))
	for _, d := range allowSNI {
		if norm := normalizeDomain(d); norm != "" {
			normalizedSNI = append(normalizedSNI, norm)
		}
	}
	return &Policy{
		allowIPs:          append([]netip.Prefix(nil), allowIPs...),
		sniPolicy:         parsedPolicy,
		allowSNI:          normalizedSNI,
		blockAction:       parsedAction,
		passRound1WithSNI: opts.PassRound1WithSNI,
		instantReset:      opts.InstantReset,
	}, nil
}

func (p *Policy) BlockAction() BlockAction {
	if p == nil || p.blockAction == "" {
		return BlockActionBlackhole
	}
	return p.blockAction
}

func (p *Policy) InstantReset() bool {
	return p != nil && p.instantReset
}

func ParseAllowIPs(csv string) ([]netip.Prefix, error) {
	if strings.TrimSpace(csv) == "" {
		return nil, nil
	}
	parts := strings.Split(csv, ",")
	prefixes := make([]netip.Prefix, 0, len(parts))
	for _, part := range parts {
		token := strings.TrimSpace(part)
		if token == "" {
			continue
		}
		if strings.Contains(token, "/") {
			pfx, err := netip.ParsePrefix(token)
			if err != nil {
				return nil, fmt.Errorf("invalid CIDR %q: %w", token, err)
			}
			prefixes = append(prefixes, pfx.Masked())
			continue
		}
		addr, err := netip.ParseAddr(token)
		if err != nil {
			return nil, fmt.Errorf("invalid IP %q: %w", token, err)
		}
		addr = addr.Unmap()
		prefixes = append(prefixes, netip.PrefixFrom(addr, addr.BitLen()))
	}
	return prefixes, nil
}

func ParseAllowSNI(csv string) []string {
	if strings.TrimSpace(csv) == "" {
		return nil
	}
	parts := strings.Split(csv, ",")
	domains := make([]string, 0, len(parts))
	for _, part := range parts {
		if norm := normalizeDomain(part); norm != "" {
			domains = append(domains, norm)
		}
	}
	return domains
}

func (p *Policy) IsWhiteIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	ip := addr.Unmap()
	for _, pfx := range p.allowIPs {
		if pfx.Contains(ip) {
			return true
		}
	}
	return false
}

func (p *Policy) IsWhiteDomain(domain string) bool {
	norm := normalizeDomain(domain)
	if norm == "" {
		return false
	}
	for _, allowed := range p.allowSNI {
		if norm == allowed || strings.HasSuffix(norm, "."+allowed) {
			return true
		}
	}
	return false
}

func (p *Policy) blockDecision() Decision {
	switch p.BlockAction() {
	case BlockActionRST:
		return DecisionReset
	case BlockActionFIN:
		return DecisionFIN
	default:
		return DecisionBlackhole
	}
}

func (p *Policy) passRound1Decision() Decision {
	switch p.BlockAction() {
	case BlockActionRST:
		return DecisionPassRound1ThenReset
	case BlockActionFIN:
		return DecisionPassRound1ThenFIN
	default:
		return DecisionPassRound1ThenBlackhole
	}
}

func (p *Policy) Decide(dstIP netip.Addr, info InspectResult) Decision {
	if p.IsWhiteIP(dstIP) {
		if p.sniPolicy == SNIPolicyIPOnly {
			return DecisionAllow
		}
		switch info.Kind {
		case TrafficTLSClientHello:
			if info.HasSNI && p.IsWhiteDomain(info.SNI) {
				return DecisionAllow
			}
		case TrafficHTTP:
			if p.IsWhiteDomain(info.Host) {
				return DecisionAllow
			}
		}
		return p.blockDecision()
	}

	if p.instantReset {
		return DecisionReset
	}

	if info.Kind == TrafficTLSClientHello && (!info.HasSNI || p.passRound1WithSNI) {
		return p.passRound1Decision()
	}
	return p.blockDecision()
}

func normalizeDomain(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	return strings.Trim(s, ".")
}
