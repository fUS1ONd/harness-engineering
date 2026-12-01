package main

import (
	"flag"
	"fmt"
	"math"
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

type ICMPLimitConfig struct {
	Cap           int
	Window        time.Duration
	QuietRecovery time.Duration
	MuteDropRate  float64
}

func (c ICMPLimitConfig) Enabled() bool { return c.Cap > 0 }

type RateLimitConfig struct {
	Preset RateLimitPreset
	TCP    TCPLimitConfig
	ICMP   ICMPLimitConfig
}

type TCPLimitOverrides struct {
	Cap         *int
	ReactionLag *time.Duration
	Block       *time.Duration
	Window      *time.Duration
}

type ICMPLimitOverrides struct {
	Cap           *int
	Window        *time.Duration
	QuietRecovery *time.Duration
	MuteDropRate  *float64
}

type RateLimitOverrides struct {
	TCP  TCPLimitOverrides
	ICMP ICMPLimitOverrides
}

type ICMPRuntimeConfig struct {
	NFLogGroup int
	MuteChain  string
}

func presetTCPLimit(preset RateLimitPreset) TCPLimitConfig {
	switch preset {
	case RateLimitPresetFast:
		return TCPLimitConfig{
			Cap:         120,
			ReactionLag: 3 * time.Second,
			Block:       30 * time.Second,
			Window:      150 * time.Second,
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

func presetICMPLimit(preset RateLimitPreset) ICMPLimitConfig {
	switch preset {
	case RateLimitPresetFast:
		return ICMPLimitConfig{
			Cap:           120,
			Window:        150 * time.Second,
			QuietRecovery: 10 * time.Second,
			MuteDropRate:  0.85,
		}
	case RateLimitPresetOff:
		return ICMPLimitConfig{}
	default:
		return ICMPLimitConfig{
			Cap:           1500,
			Window:        300 * time.Second,
			QuietRecovery: 30 * time.Second,
			MuteDropRate:  0.85,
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

func validateICMPLimit(c ICMPLimitConfig) error {
	if c.Cap < 0 {
		return fmt.Errorf("icmp cap must be >= 0, got %d", c.Cap)
	}
	if c.Window < 0 {
		return fmt.Errorf("icmp window must be >= 0, got %s", c.Window)
	}
	if c.QuietRecovery < 0 {
		return fmt.Errorf("icmp quiet recovery must be >= 0, got %s", c.QuietRecovery)
	}
	if math.IsNaN(c.MuteDropRate) || math.IsInf(c.MuteDropRate, 0) {
		return fmt.Errorf("icmp mute drop rate must be a finite number, got %v", c.MuteDropRate)
	}
	if c.MuteDropRate < 0 || c.MuteDropRate > 1 {
		return fmt.Errorf("icmp mute drop rate must be in [0, 1], got %v", c.MuteDropRate)
	}
	if c.Cap == 0 {
		return nil
	}
	if c.Window == 0 {
		return fmt.Errorf("icmp window must be > 0 with icmp cap %d", c.Cap)
	}
	if c.QuietRecovery > c.Window {
		return fmt.Errorf("icmp quiet recovery must be <= icmp window with icmp cap %d, got quiet=%s window=%s", c.Cap, c.QuietRecovery, c.Window)
	}
	if c.MuteDropRate <= 0 {
		return fmt.Errorf("icmp mute drop rate must be > 0 with icmp cap %d, got %v", c.Cap, c.MuteDropRate)
	}
	return nil
}

func validateICMPChainName(name string) error {
	if name == "" {
		return fmt.Errorf("icmp mute chain must not be empty")
	}
	if len(name) > 28 {
		return fmt.Errorf("icmp mute chain %q must be at most 28 characters", name)
	}
	for _, r := range name {
		valid := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-' || r == '.'
		if !valid {
			return fmt.Errorf("icmp mute chain %q contains invalid character %q", name, r)
		}
	}
	return nil
}

func ResolveRateLimitConfig(presetRaw string, overrides RateLimitOverrides) (RateLimitConfig, error) {
	preset, err := ParseRateLimitPreset(presetRaw)
	if err != nil {
		return RateLimitConfig{}, err
	}

	tcp := presetTCPLimit(preset)
	if overrides.TCP.Cap != nil {
		tcp.Cap = *overrides.TCP.Cap
	}
	if overrides.TCP.ReactionLag != nil {
		tcp.ReactionLag = *overrides.TCP.ReactionLag
	}
	if overrides.TCP.Block != nil {
		tcp.Block = *overrides.TCP.Block
	}
	if overrides.TCP.Window != nil {
		tcp.Window = *overrides.TCP.Window
	}
	if err := validateTCPLimit(tcp); err != nil {
		return RateLimitConfig{}, err
	}

	icmp := presetICMPLimit(preset)
	if overrides.ICMP.Cap != nil {
		icmp.Cap = *overrides.ICMP.Cap
	}
	if overrides.ICMP.Window != nil {
		icmp.Window = *overrides.ICMP.Window
	}
	if overrides.ICMP.QuietRecovery != nil {
		icmp.QuietRecovery = *overrides.ICMP.QuietRecovery
	}
	if overrides.ICMP.MuteDropRate != nil {
		icmp.MuteDropRate = *overrides.ICMP.MuteDropRate
	}
	if err := validateICMPLimit(icmp); err != nil {
		return RateLimitConfig{}, err
	}
	return RateLimitConfig{Preset: preset, TCP: tcp, ICMP: icmp}, nil
}

type rateLimitFlags struct {
	fs        *flag.FlagSet
	preset    *string
	tcpCap    *int
	tcpLag    *time.Duration
	tcpBlock  *time.Duration
	tcpWindow *time.Duration

	icmpCap           *int
	icmpWindow        *time.Duration
	icmpQuietRecovery *time.Duration
	icmpMuteDropRate  *float64
	icmpNFLogGroup    *int
	icmpMuteChain     *string
}

func registerRateLimitFlags(fs *flag.FlagSet) *rateLimitFlags {
	return &rateLimitFlags{
		fs:        fs,
		preset:    fs.String("rate-limit", string(RateLimitPresetMTS), "rate-limit preset: mts, fast or off"),
		tcpCap:    fs.Int("tcp-cap", 0, "override TCP penalty-box threshold (unset keeps preset, 0 = disable TCP window)"),
		tcpLag:    fs.Duration("tcp-lag", 0, "override TCP reaction lag (unset keeps preset)"),
		tcpBlock:  fs.Duration("tcp-block", 0, "override TCP HARD block duration (unset keeps preset)"),
		tcpWindow: fs.Duration("tcp-window", 0, "override TCP sliding window (unset keeps preset)"),

		icmpCap:           fs.Int("icmp-cap", 0, "override ICMP unique-IP threshold (unset keeps preset, 0 = disable ICMP window)"),
		icmpWindow:        fs.Duration("icmp-window", 0, "override ICMP window (unset keeps preset)"),
		icmpQuietRecovery: fs.Duration("icmp-quiet-recovery", 0, "override ICMP quiet recovery (unset keeps preset)"),
		icmpMuteDropRate:  fs.Float64("icmp-mute-drop-rate", 0, "override ICMP mute drop probability in [0, 1] (unset keeps preset)"),
		icmpNFLogGroup:    fs.Int("icmp-nflog-group", 42, "NFLOG group used to observe outgoing ICMP echo requests (0 = disable observer)"),
		icmpMuteChain:     fs.String("icmp-mute-chain", "RUMAP_WL_ICMP_MUTE", "iptables chain driven by the ICMP mute state"),
	}
}

func (f *rateLimitFlags) resolve() (RateLimitConfig, error) {
	var overrides RateLimitOverrides
	f.fs.Visit(func(fl *flag.Flag) {
		switch fl.Name {
		case "tcp-cap":
			overrides.TCP.Cap = f.tcpCap
		case "tcp-lag":
			overrides.TCP.ReactionLag = f.tcpLag
		case "tcp-block":
			overrides.TCP.Block = f.tcpBlock
		case "tcp-window":
			overrides.TCP.Window = f.tcpWindow
		case "icmp-cap":
			overrides.ICMP.Cap = f.icmpCap
		case "icmp-window":
			overrides.ICMP.Window = f.icmpWindow
		case "icmp-quiet-recovery":
			overrides.ICMP.QuietRecovery = f.icmpQuietRecovery
		case "icmp-mute-drop-rate":
			overrides.ICMP.MuteDropRate = f.icmpMuteDropRate
		}
	})
	return ResolveRateLimitConfig(*f.preset, overrides)
}

func (f *rateLimitFlags) icmpRuntime() (ICMPRuntimeConfig, error) {
	if *f.icmpNFLogGroup < 0 || *f.icmpNFLogGroup > 65535 {
		return ICMPRuntimeConfig{}, fmt.Errorf("icmp nflog group must be in [0, 65535], got %d", *f.icmpNFLogGroup)
	}
	chain := strings.TrimSpace(*f.icmpMuteChain)
	if err := validateICMPChainName(chain); err != nil {
		return ICMPRuntimeConfig{}, err
	}
	return ICMPRuntimeConfig{NFLogGroup: *f.icmpNFLogGroup, MuteChain: chain}, nil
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

	entries            []time.Time
	head               int
	hardSet            bool
	hardStart          time.Time
	hardUntil          time.Time
	retriggerRemaining int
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
		if !b.hardSet {
			if b.retriggerRemaining > 0 {
				b.retriggerRemaining--
			}
			if b.retriggerRemaining == 0 && b.activeLenLocked() >= b.cfg.Cap {
				b.hardStart = now.Add(b.cfg.ReactionLag)
				b.hardUntil = b.hardStart.Add(b.cfg.Block)
				b.hardSet = true
			}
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
	b.retriggerRemaining = 0
}

func (b *TCPPenaltyBox) activeLenLocked() int {
	return len(b.entries) - b.head
}

func (b *TCPPenaltyBox) retriggerThresholdLocked() int {
	threshold := b.cfg.Cap / 4
	if threshold < 1 {
		return 1
	}
	return threshold
}

func (b *TCPPenaltyBox) refreshLocked(now time.Time) {
	if b.hardSet && !now.Before(b.hardUntil) {
		b.hardSet = false
		b.hardStart = time.Time{}
		b.hardUntil = time.Time{}
		b.retriggerRemaining = b.retriggerThresholdLocked()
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
		b.retriggerRemaining = 0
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
