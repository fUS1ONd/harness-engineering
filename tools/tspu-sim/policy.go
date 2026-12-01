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
	switch SNIPolicy(strings.TrimSpace(raw)) {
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

type Decision int

const (
	DecisionBlackhole Decision = iota
	DecisionAllow
	DecisionPassRound1ThenBlackhole
)

func (d Decision) String() string {
	switch d {
	case DecisionAllow:
		return "allow"
	case DecisionPassRound1ThenBlackhole:
		return "pass-round1-then-blackhole"
	default:
		return "blackhole"
	}
}

type Policy struct {
	allowIPs  []netip.Prefix
	sniPolicy SNIPolicy
	allowSNI  []string
}

func NewPolicy(allowIPs []netip.Prefix, sniPolicy SNIPolicy, allowSNI []string) (*Policy, error) {
	parsedPolicy, err := ParseSNIPolicy(string(sniPolicy))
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
		allowIPs:  append([]netip.Prefix(nil), allowIPs...),
		sniPolicy: parsedPolicy,
		allowSNI:  normalizedSNI,
	}, nil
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
		return DecisionBlackhole
	}

	if info.Kind == TrafficTLSClientHello && !info.HasSNI {
		return DecisionPassRound1ThenBlackhole
	}
	return DecisionBlackhole
}

func normalizeDomain(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.TrimPrefix(s, ".")
	s = strings.TrimSuffix(s, ".")
	return s
}
