package main

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

type CGNATOverAction string

const (
	CGNATOverBlackhole CGNATOverAction = "blackhole"
	CGNATOverRST       CGNATOverAction = "rst"
	CGNATOverFIN       CGNATOverAction = "fin"
	CGNATOverDelay     CGNATOverAction = "delay"
)

const defaultCGNATOverDelay = 2 * time.Second

func ParseCGNATOverAction(raw string) (CGNATOverAction, error) {
	switch CGNATOverAction(strings.ToLower(strings.TrimSpace(raw))) {
	case CGNATOverBlackhole:
		return CGNATOverBlackhole, nil
	case CGNATOverRST:
		return CGNATOverRST, nil
	case CGNATOverFIN:
		return CGNATOverFIN, nil
	case CGNATOverDelay:
		return CGNATOverDelay, nil
	default:
		return "", fmt.Errorf(
			"invalid cgnat-over-action %q: expected %q, %q, %q or %q",
			raw, CGNATOverBlackhole, CGNATOverRST, CGNATOverFIN, CGNATOverDelay,
		)
	}
}

type CGNATConfig struct {
	MaxTuples  int
	Cooldown   time.Duration
	OverAction CGNATOverAction
	OverDelay  time.Duration
}

func (c CGNATConfig) Enabled() bool {
	return c.MaxTuples > 0
}

func normalizeCGNATConfig(cfg CGNATConfig) (CGNATConfig, error) {
	if cfg.MaxTuples < 0 {
		return CGNATConfig{}, fmt.Errorf("cgnat-max-tuples must be >= 0, got %d", cfg.MaxTuples)
	}
	if cfg.Cooldown < 0 {
		return CGNATConfig{}, fmt.Errorf("cgnat-cooldown must be >= 0, got %s", cfg.Cooldown)
	}
	if cfg.OverDelay < 0 {
		return CGNATConfig{}, fmt.Errorf("cgnat-over-delay must be >= 0, got %s", cfg.OverDelay)
	}
	rawAction := cfg.OverAction
	if rawAction == "" {
		rawAction = CGNATOverBlackhole
	}
	parsedAction, err := ParseCGNATOverAction(string(rawAction))
	if err != nil {
		return CGNATConfig{}, err
	}
	cfg.OverAction = parsedAction
	if cfg.MaxTuples > 0 && cfg.OverAction == CGNATOverDelay && cfg.OverDelay <= 0 {
		return CGNATConfig{}, fmt.Errorf("cgnat-over-delay must be > 0 when cgnat-over-action=delay")
	}
	return cfg, nil
}

type CGNATTuple struct {
	SrcIP   netip.Addr
	SrcPort uint16
	DstIP   netip.Addr
	DstPort uint16
}

func normalizeCGNATTuple(tuple CGNATTuple) CGNATTuple {
	if tuple.SrcIP.IsValid() {
		tuple.SrcIP = tuple.SrcIP.Unmap()
	}
	if tuple.DstIP.IsValid() {
		tuple.DstIP = tuple.DstIP.Unmap()
	}
	return tuple
}

func connectionTuple(client net.Conn, dst netip.AddrPort) CGNATTuple {
	var srcIP netip.Addr
	var srcPort uint16
	if client != nil {
		if tcpAddr, ok := client.RemoteAddr().(*net.TCPAddr); ok {
			ap := tcpAddr.AddrPort()
			srcIP = ap.Addr().Unmap()
			srcPort = ap.Port()
		} else if ap, err := netip.ParseAddrPort(client.RemoteAddr().String()); err == nil {
			srcIP = ap.Addr().Unmap()
			srcPort = ap.Port()
		}
	}
	return CGNATTuple{
		SrcIP:   srcIP,
		SrcPort: srcPort,
		DstIP:   dst.Addr().Unmap(),
		DstPort: dst.Port(),
	}
}

type CGNATSnapshot struct {
	Enabled        bool
	MaxTuples      int
	ActiveTuples   int
	CooldownTuples int
	OccupiedTuples int
	Drops          int64
	Config         CGNATConfig
}

type CGNATTable struct {
	mu       sync.Mutex
	cfg      CGNATConfig
	clock    Clock
	active   map[CGNATTuple]int
	cooldown map[CGNATTuple]time.Time
	drops    int64
}

func NewCGNATTable(cfg CGNATConfig, clock Clock) (*CGNATTable, error) {
	normalized, err := normalizeCGNATConfig(cfg)
	if err != nil {
		return nil, err
	}
	if clock == nil {
		clock = systemClock{}
	}
	return &CGNATTable{
		cfg:      normalized,
		clock:    clock,
		active:   make(map[CGNATTuple]int),
		cooldown: make(map[CGNATTuple]time.Time),
	}, nil
}

func (t *CGNATTable) Enabled() bool {
	return t != nil && t.cfg.Enabled()
}

func (t *CGNATTable) Config() CGNATConfig {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.cfg
}

func (t *CGNATTable) OverAction() CGNATOverAction {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.cfg.OverAction
}

func (t *CGNATTable) OverDelay() time.Duration {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.cfg.OverDelay
}

func (t *CGNATTable) Acquire(tuple CGNATTuple) bool {
	t.mu.Lock()
	defer t.mu.Unlock()

	if !t.cfg.Enabled() {
		return true
	}
	now := t.clock.Now()
	t.pruneCooldownLocked(now)
	norm := normalizeCGNATTuple(tuple)

	if t.active[norm] > 0 {
		t.active[norm]++
		return true
	}
	if _, inCooldown := t.cooldown[norm]; inCooldown {
		delete(t.cooldown, norm)
		t.active[norm] = 1
		return true
	}
	if len(t.active)+len(t.cooldown) >= t.cfg.MaxTuples {
		t.drops++
		return false
	}
	t.active[norm] = 1
	return true
}

func (t *CGNATTable) Release(tuple CGNATTuple) {
	t.mu.Lock()
	defer t.mu.Unlock()

	norm := normalizeCGNATTuple(tuple)
	count := t.active[norm]
	if count <= 0 {
		return
	}
	if count > 1 {
		t.active[norm] = count - 1
		return
	}
	delete(t.active, norm)
	now := t.clock.Now()
	t.pruneCooldownLocked(now)
	if t.cfg.Cooldown > 0 {
		t.cooldown[norm] = now.Add(t.cfg.Cooldown)
	}
}

func (t *CGNATTable) Snapshot() CGNATSnapshot {
	t.mu.Lock()
	defer t.mu.Unlock()

	now := t.clock.Now()
	t.pruneCooldownLocked(now)
	activeCount := len(t.active)
	cooldownCount := len(t.cooldown)
	return CGNATSnapshot{
		Enabled:        t.cfg.Enabled(),
		MaxTuples:      t.cfg.MaxTuples,
		ActiveTuples:   activeCount,
		CooldownTuples: cooldownCount,
		OccupiedTuples: activeCount + cooldownCount,
		Drops:          t.drops,
		Config:         t.cfg,
	}
}

func (t *CGNATTable) Reset() {
	t.mu.Lock()
	defer t.mu.Unlock()

	clear(t.cooldown)
	t.drops = 0
}

func (t *CGNATTable) pruneCooldownLocked(now time.Time) {
	for tuple, expiry := range t.cooldown {
		if !now.Before(expiry) {
			delete(t.cooldown, tuple)
		}
	}
}
