package main

import (
	"flag"
	"fmt"
	"strings"
	"sync"
	"time"
)

type Clock interface {
	Now() time.Time
}

type systemClock struct{}

func (systemClock) Now() time.Time { return time.Now() }

type RateLimitPreset string

const (
	RateLimitPresetMTS  RateLimitPreset = "mts"
	RateLimitPresetFast RateLimitPreset = "fast"
	RateLimitPresetOff  RateLimitPreset = "off"
)

type TCPLimitConfig struct {
	Cap         int
	ReactionLag time.Duration
	Block       time.Duration
	Window      time.Duration
}

func (c TCPLimitConfig) Enabled() bool { return c.Cap > 0 }

type RateLimitConfig struct {
	Preset RateLimitPreset
	TCP    TCPLimitConfig
}

type TCPLimitOverrides struct {
	Cap         *int
	ReactionLag *time.Duration
	Block       *time.Duration
	Window      *time.Duration
}

func presetTCPLimit(preset RateLimitPreset) TCPLimitConfig {
	switch preset {
	case RateLimitPresetFast:
		return TCPLimitConfig{
			Cap:         150,
			ReactionLag: 3 * time.Second,
			Block:       20 * time.Second,
			Window:      45 * time.Second,
		}
	case RateLimitPresetOff:
		return TCPLimitConfig{}
	default:
		return TCPLimitConfig{
			Cap:         1080,
			ReactionLag: 19 * time.Second,
			Block:       140 * time.Second,
			Window:      240 * time.Second,
		}
	}
}

func ParseRateLimitPreset(raw string) (RateLimitPreset, error) {
	switch RateLimitPreset(strings.ToLower(strings.TrimSpace(raw))) {
	case RateLimitPresetMTS:
		return RateLimitPresetMTS, nil
	case RateLimitPresetFast:
		return RateLimitPresetFast, nil
	case RateLimitPresetOff:
		return RateLimitPresetOff, nil
	default:
		return "", fmt.Errorf("invalid rate-limit %q: expected %q, %q or %q", raw, RateLimitPresetMTS, RateLimitPresetFast, RateLimitPresetOff)
	}
}

func validateTCPLimit(c TCPLimitConfig) error {
	if c.Cap < 0 {
		return fmt.Errorf("tcp cap must be >= 0, got %d", c.Cap)
	}
	if c.ReactionLag < 0 {
		return fmt.Errorf("tcp reaction lag must be >= 0, got %s", c.ReactionLag)
	}
	if c.Block < 0 {
		return fmt.Errorf("tcp block must be >= 0, got %s", c.Block)
	}
	if c.Window < 0 {
		return fmt.Errorf("tcp window must be >= 0, got %s", c.Window)
	}
	if c.Cap == 0 {
		return nil
	}
	if c.Block == 0 {
		return fmt.Errorf("tcp block must be > 0 with tcp cap %d", c.Cap)
	}
	if c.Window == 0 {
		return fmt.Errorf("tcp window must be > 0 with tcp cap %d", c.Cap)
	}
	if c.Window < c.Block {
		return fmt.Errorf("tcp window must be >= tcp block with tcp cap %d, got window=%s block=%s", c.Cap, c.Window, c.Block)
	}
	return nil
}

func ResolveRateLimitConfig(presetRaw string, overrides TCPLimitOverrides) (RateLimitConfig, error) {
	preset, err := ParseRateLimitPreset(presetRaw)
	if err != nil {
		return RateLimitConfig{}, err
	}

	tcp := presetTCPLimit(preset)
	if overrides.Cap != nil {
		tcp.Cap = *overrides.Cap
	}
	if overrides.ReactionLag != nil {
		tcp.ReactionLag = *overrides.ReactionLag
	}
	if overrides.Block != nil {
		tcp.Block = *overrides.Block
	}
	if overrides.Window != nil {
		tcp.Window = *overrides.Window
	}
	if err := validateTCPLimit(tcp); err != nil {
		return RateLimitConfig{}, err
	}
	return RateLimitConfig{Preset: preset, TCP: tcp}, nil
}

type rateLimitFlags struct {
	fs        *flag.FlagSet
	preset    *string
	tcpCap    *int
	tcpLag    *time.Duration
	tcpBlock  *time.Duration
	tcpWindow *time.Duration
}

func registerRateLimitFlags(fs *flag.FlagSet) *rateLimitFlags {
	return &rateLimitFlags{
		fs:        fs,
		preset:    fs.String("rate-limit", string(RateLimitPresetMTS), "rate-limit preset: mts, fast or off"),
		tcpCap:    fs.Int("tcp-cap", 0, "override TCP penalty-box threshold (unset keeps preset, 0 = disable TCP window)"),
		tcpLag:    fs.Duration("tcp-lag", 0, "override TCP reaction lag (unset keeps preset)"),
		tcpBlock:  fs.Duration("tcp-block", 0, "override TCP HARD block duration (unset keeps preset)"),
		tcpWindow: fs.Duration("tcp-window", 0, "override TCP sliding window (unset keeps preset)"),
	}
}

func (f *rateLimitFlags) resolve() (RateLimitConfig, error) {
	var overrides TCPLimitOverrides
	f.fs.Visit(func(fl *flag.Flag) {
		switch fl.Name {
		case "tcp-cap":
			overrides.Cap = f.tcpCap
		case "tcp-lag":
			overrides.ReactionLag = f.tcpLag
		case "tcp-block":
			overrides.Block = f.tcpBlock
		case "tcp-window":
			overrides.Window = f.tcpWindow
		}
	})
	return ResolveRateLimitConfig(*f.preset, overrides)
}

type TCPPenaltySnapshot struct {
	Enabled       bool
	Cap           int
	Entries       int
	OldestEntry   time.Time
	HardScheduled bool
	HardPending   bool
	HardStart     time.Time
	HardUntil     time.Time
	HardActive    bool
}

type TCPPenaltyBox struct {
	mu    sync.Mutex
	cfg   TCPLimitConfig
	clock Clock

	entries   []time.Time
	head      int
	hardSet   bool
	hardStart time.Time
	hardUntil time.Time
}

func NewTCPPenaltyBox(cfg TCPLimitConfig, clock Clock) (*TCPPenaltyBox, error) {
	if err := validateTCPLimit(cfg); err != nil {
		return nil, err
	}
	if clock == nil {
		clock = systemClock{}
	}
	return &TCPPenaltyBox{cfg: cfg, clock: clock}, nil
}

func (b *TCPPenaltyBox) Config() TCPLimitConfig {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.cfg
}

func (b *TCPPenaltyBox) Evaluate(base Decision) Decision {
	b.mu.Lock()
	defer b.mu.Unlock()

	now := b.clock.Now()
	b.refreshLocked(now)
	if !b.cfg.Enabled() {
		return base
	}
	b.pruneLocked(now)
	if base != DecisionAllow {
		b.entries = append(b.entries, now)
		if !b.hardSet && b.activeLenLocked() >= b.cfg.Cap {
			b.hardStart = now.Add(b.cfg.ReactionLag)
			b.hardUntil = b.hardStart.Add(b.cfg.Block)
			b.hardSet = true
		}
	}
	if b.hardSet && !now.Before(b.hardStart) && now.Before(b.hardUntil) {
		return DecisionBlackhole
	}
	return base
}

func (b *TCPPenaltyBox) Snapshot() TCPPenaltySnapshot {
	b.mu.Lock()
	defer b.mu.Unlock()

	now := b.clock.Now()
	b.refreshLocked(now)
	if b.cfg.Enabled() {
		b.pruneLocked(now)
	}
	active := b.activeLenLocked()
	snap := TCPPenaltySnapshot{
		Enabled:       b.cfg.Enabled(),
		Cap:           b.cfg.Cap,
		Entries:       active,
		HardScheduled: b.hardSet,
	}
	if active > 0 {
		snap.OldestEntry = b.entries[b.head]
	}
	if b.hardSet {
		snap.HardStart = b.hardStart
		snap.HardUntil = b.hardUntil
		snap.HardPending = now.Before(b.hardStart)
		snap.HardActive = !now.Before(b.hardStart)
	}
	return snap
}

func (b *TCPPenaltyBox) Reset() {
	b.mu.Lock()
	defer b.mu.Unlock()

	b.entries = nil
	b.head = 0
	b.hardSet = false
	b.hardStart = time.Time{}
	b.hardUntil = time.Time{}
}

func (b *TCPPenaltyBox) activeLenLocked() int {
	return len(b.entries) - b.head
}

func (b *TCPPenaltyBox) refreshLocked(now time.Time) {
	if b.hardSet && !now.Before(b.hardUntil) {
		b.hardSet = false
		b.hardStart = time.Time{}
		b.hardUntil = time.Time{}
	}
}

func (b *TCPPenaltyBox) pruneLocked(now time.Time) {
	cutoff := now.Add(-b.cfg.Window)
	head := b.head
	for head < len(b.entries) && !b.entries[head].After(cutoff) {
		head++
	}
	if head != b.head {
		clear(b.entries[b.head:head])
		b.head = head
	}
	if b.head == len(b.entries) {
		b.entries = nil
		b.head = 0
		return
	}
	b.compactLocked()
}

func (b *TCPPenaltyBox) compactLocked() {
	if b.head == 0 {
		return
	}
	total := len(b.entries)
	active := total - b.head
	if b.head < total/2 {
		return
	}
	spillLimit := 2 * b.cfg.Cap
	if spillLimit < 1024 {
		spillLimit = 1024
	}
	if cap(b.entries) > spillLimit && active < cap(b.entries)/4 {
		buf := make([]time.Time, active)
		copy(buf, b.entries[b.head:])
		b.entries = buf
		b.head = 0
		return
	}
	copy(b.entries, b.entries[b.head:])
	clear(b.entries[active:])
	b.entries = b.entries[:active]
	b.head = 0
}
