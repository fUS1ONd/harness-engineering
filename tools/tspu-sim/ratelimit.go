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
	Cap         int
	ReactionLag time.Duration
	Block       time.Duration
	Window      time.Duration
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
	if c.Cap == 0 {
		return nil
	}
	if c.ReactionLag < 0 {
		return fmt.Errorf("tcp reaction lag must be >= 0 with tcp cap %d, got %s", c.Cap, c.ReactionLag)
	}
	if c.Block <= 0 {
		return fmt.Errorf("tcp block must be > 0 with tcp cap %d, got %s", c.Cap, c.Block)
	}
	if c.Window <= 0 {
		return fmt.Errorf("tcp window must be > 0 with tcp cap %d, got %s", c.Cap, c.Window)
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
	if overrides.Cap < -1 {
		return RateLimitConfig{}, fmt.Errorf("tcp cap override must be >= -1 (-1 disables the override), got %d", overrides.Cap)
	}

	tcp := presetTCPLimit(preset)
	if overrides.Cap >= 0 {
		tcp.Cap = overrides.Cap
	}
	if overrides.ReactionLag >= 0 {
		tcp.ReactionLag = overrides.ReactionLag
	}
	if overrides.Block >= 0 {
		tcp.Block = overrides.Block
	}
	if overrides.Window >= 0 {
		tcp.Window = overrides.Window
	}
	if err := validateTCPLimit(tcp); err != nil {
		return RateLimitConfig{}, err
	}
	return RateLimitConfig{Preset: preset, TCP: tcp}, nil
}

type rateLimitFlags struct {
	preset    *string
	tcpCap    *int
	tcpLag    *time.Duration
	tcpBlock  *time.Duration
	tcpWindow *time.Duration
}

func registerRateLimitFlags(fs *flag.FlagSet) *rateLimitFlags {
	return &rateLimitFlags{
		preset:    fs.String("rate-limit", string(RateLimitPresetMTS), "rate-limit preset: mts, fast or off"),
		tcpCap:    fs.Int("tcp-cap", -1, "override TCP penalty-box threshold (-1 = keep preset, 0 = disable TCP window)"),
		tcpLag:    fs.Duration("tcp-lag", -1, "override TCP reaction lag (negative = keep preset)"),
		tcpBlock:  fs.Duration("tcp-block", -1, "override TCP HARD block duration (negative = keep preset)"),
		tcpWindow: fs.Duration("tcp-window", -1, "override TCP sliding window (negative = keep preset)"),
	}
}

func (f *rateLimitFlags) resolve() (RateLimitConfig, error) {
	return ResolveRateLimitConfig(*f.preset, TCPLimitOverrides{
		Cap:         *f.tcpCap,
		ReactionLag: *f.tcpLag,
		Block:       *f.tcpBlock,
		Window:      *f.tcpWindow,
	})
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
		if !b.hardSet && len(b.entries) >= b.cfg.Cap {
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
	snap := TCPPenaltySnapshot{
		Enabled:       b.cfg.Enabled(),
		Cap:           b.cfg.Cap,
		Entries:       len(b.entries),
		HardScheduled: b.hardSet,
	}
	if len(b.entries) > 0 {
		snap.OldestEntry = b.entries[0]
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
	b.hardSet = false
	b.hardStart = time.Time{}
	b.hardUntil = time.Time{}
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
	first := 0
	for first < len(b.entries) && !b.entries[first].After(cutoff) {
		first++
	}
	if first == 0 {
		return
	}
	b.entries = append(b.entries[:0], b.entries[first:]...)
}
