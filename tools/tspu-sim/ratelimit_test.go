package main

import (
	"flag"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock() *fakeClock {
	return &fakeClock{now: time.Date(2026, time.December, 1, 12, 0, 0, 0, time.UTC)}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func ptr[T any](v T) *T { return &v }

func mustPenaltyBox(t *testing.T, cfg TCPLimitConfig, clock Clock) *TCPPenaltyBox {
	t.Helper()
	box, err := NewTCPPenaltyBox(cfg, clock)
	if err != nil {
		t.Fatalf("NewTCPPenaltyBox: %v", err)
	}
	return box
}

func penaltyEntriesState(box *TCPPenaltyBox) (active, capacity int) {
	box.mu.Lock()
	defer box.mu.Unlock()
	return box.activeLenLocked(), cap(box.entries)
}

func TestResolveRateLimitConfigPresets(t *testing.T) {
	cases := []struct {
		preset string
		want   RateLimitConfig
	}{
		{
			preset: "mts",
			want: RateLimitConfig{
				Preset: RateLimitPresetMTS,
				TCP:    TCPLimitConfig{Cap: 1080, ReactionLag: 19 * time.Second, Block: 140 * time.Second, Window: 240 * time.Second},
			},
		},
		{
			preset: "  MTS ",
			want: RateLimitConfig{
				Preset: RateLimitPresetMTS,
				TCP:    TCPLimitConfig{Cap: 1080, ReactionLag: 19 * time.Second, Block: 140 * time.Second, Window: 240 * time.Second},
			},
		},
		{
			preset: "fast",
			want: RateLimitConfig{
				Preset: RateLimitPresetFast,
				TCP:    TCPLimitConfig{Cap: 150, ReactionLag: 3 * time.Second, Block: 20 * time.Second, Window: 45 * time.Second},
			},
		},
		{
			preset: "Fast",
			want: RateLimitConfig{
				Preset: RateLimitPresetFast,
				TCP:    TCPLimitConfig{Cap: 150, ReactionLag: 3 * time.Second, Block: 20 * time.Second, Window: 45 * time.Second},
			},
		},
		{
			preset: "off",
			want: RateLimitConfig{
				Preset: RateLimitPresetOff,
				TCP:    TCPLimitConfig{},
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.preset, func(t *testing.T) {
			got, err := ResolveRateLimitConfig(tc.preset, TCPLimitOverrides{})
			if err != nil {
				t.Fatalf("ResolveRateLimitConfig(%q): %v", tc.preset, err)
			}
			if got != tc.want {
				t.Fatalf("ResolveRateLimitConfig(%q) = %+v, want %+v", tc.preset, got, tc.want)
			}
		})
	}

	for _, raw := range []string{"", "bogus", "mts2", "mtss"} {
		if _, err := ResolveRateLimitConfig(raw, TCPLimitOverrides{}); err == nil {
			t.Fatalf("ResolveRateLimitConfig(%q): expected error", raw)
		}
	}
}

func TestResolveRateLimitConfigOverrides(t *testing.T) {
	t.Run("zero value keeps preset", func(t *testing.T) {
		got, err := ResolveRateLimitConfig("fast", TCPLimitOverrides{})
		if err != nil {
			t.Fatalf("ResolveRateLimitConfig: %v", err)
		}
		want := TCPLimitConfig{Cap: 150, ReactionLag: 3 * time.Second, Block: 20 * time.Second, Window: 45 * time.Second}
		if got.TCP != want {
			t.Fatalf("got %+v, want %+v", got.TCP, want)
		}
	})

	t.Run("all fields overridden", func(t *testing.T) {
		got, err := ResolveRateLimitConfig("fast", TCPLimitOverrides{
			Cap:         ptr(1081),
			ReactionLag: ptr(19 * time.Second),
			Block:       ptr(140 * time.Second),
			Window:      ptr(240 * time.Second),
		})
		if err != nil {
			t.Fatalf("ResolveRateLimitConfig: %v", err)
		}
		want := TCPLimitConfig{Cap: 1081, ReactionLag: 19 * time.Second, Block: 140 * time.Second, Window: 240 * time.Second}
		if got.TCP != want {
			t.Fatalf("got %+v, want %+v", got.TCP, want)
		}
		if got.Preset != RateLimitPresetFast {
			t.Fatalf("preset = %q, want %q", got.Preset, RateLimitPresetFast)
		}
	})

	t.Run("partial override keeps preset values", func(t *testing.T) {
		got, err := ResolveRateLimitConfig("mts", TCPLimitOverrides{Window: ptr(300 * time.Second)})
		if err != nil {
			t.Fatalf("ResolveRateLimitConfig: %v", err)
		}
		want := TCPLimitConfig{Cap: 1080, ReactionLag: 19 * time.Second, Block: 140 * time.Second, Window: 300 * time.Second}
		if got.TCP != want {
			t.Fatalf("got %+v, want %+v", got.TCP, want)
		}
	})

	t.Run("cap zero disables window and ignores timings", func(t *testing.T) {
		got, err := ResolveRateLimitConfig("mts", TCPLimitOverrides{Cap: ptr(0)})
		if err != nil {
			t.Fatalf("ResolveRateLimitConfig: %v", err)
		}
		if got.TCP.Cap != 0 || got.TCP.Enabled() {
			t.Fatalf("expected disabled TCP window, got %+v", got.TCP)
		}
	})

	t.Run("off preset can be re-enabled by full override", func(t *testing.T) {
		got, err := ResolveRateLimitConfig("off", TCPLimitOverrides{
			Cap:         ptr(5),
			ReactionLag: ptr(time.Duration(0)),
			Block:       ptr(time.Second),
			Window:      ptr(2 * time.Second),
		})
		if err != nil {
			t.Fatalf("ResolveRateLimitConfig: %v", err)
		}
		if !got.TCP.Enabled() || got.TCP.ReactionLag != 0 {
			t.Fatalf("unexpected config: %+v", got.TCP)
		}
	})

	t.Run("negative overrides are rejected", func(t *testing.T) {
		cases := []struct {
			name string
			ov   TCPLimitOverrides
		}{
			{name: "negative cap", ov: TCPLimitOverrides{Cap: ptr(-1)}},
			{name: "cap below sentinel", ov: TCPLimitOverrides{Cap: ptr(-2)}},
			{name: "negative reaction lag", ov: TCPLimitOverrides{ReactionLag: ptr(-5 * time.Second)}},
			{name: "negative block", ov: TCPLimitOverrides{Block: ptr(-10 * time.Second)}},
			{name: "negative window", ov: TCPLimitOverrides{Window: ptr(-time.Minute)}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				if cfg, err := ResolveRateLimitConfig("mts", tc.ov); err == nil {
					t.Fatalf("expected error, got config %+v", cfg.TCP)
				}
			})
		}
	})

	errorCases := []struct {
		name string
		ov   TCPLimitOverrides
	}{
		{name: "block not set while enabled", ov: TCPLimitOverrides{Cap: ptr(5)}},
		{name: "zero block while enabled", ov: TCPLimitOverrides{Cap: ptr(5), Block: ptr(time.Duration(0)), Window: ptr(2 * time.Second)}},
		{name: "zero window while enabled", ov: TCPLimitOverrides{Cap: ptr(5), Block: ptr(time.Second), Window: ptr(time.Duration(0))}},
		{name: "window shorter than block", ov: TCPLimitOverrides{Cap: ptr(5), Block: ptr(10 * time.Second), Window: ptr(5 * time.Second)}},
	}
	for _, tc := range errorCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ResolveRateLimitConfig("off", tc.ov); err == nil {
				t.Fatalf("expected error for overrides %+v", tc.ov)
			}
		})
	}

	if _, err := ResolveRateLimitConfig("fast", TCPLimitOverrides{}); err != nil {
		t.Fatalf("baseline resolve: %v", err)
	}
}

func TestRateLimitFlags(t *testing.T) {
	cases := []struct {
		name    string
		args    []string
		wantTCP TCPLimitConfig
		wantErr bool
	}{
		{
			name:    "defaults to mts",
			args:    nil,
			wantTCP: TCPLimitConfig{Cap: 1080, ReactionLag: 19 * time.Second, Block: 140 * time.Second, Window: 240 * time.Second},
		},
		{
			name:    "fast preset",
			args:    []string{"--rate-limit", "fast"},
			wantTCP: TCPLimitConfig{Cap: 150, ReactionLag: 3 * time.Second, Block: 20 * time.Second, Window: 45 * time.Second},
		},
		{
			name:    "off preset",
			args:    []string{"--rate-limit", "off"},
			wantTCP: TCPLimitConfig{},
		},
		{
			name: "point overrides",
			args: []string{"--rate-limit", "fast", "--tcp-cap", "7", "--tcp-lag", "1s", "--tcp-block", "2s", "--tcp-window", "3s"},
			wantTCP: TCPLimitConfig{
				Cap:         7,
				ReactionLag: time.Second,
				Block:       2 * time.Second,
				Window:      3 * time.Second,
			},
		},
		{
			name:    "zero cap disables preset window",
			args:    []string{"--rate-limit", "mts", "--tcp-cap", "0"},
			wantTCP: TCPLimitConfig{Cap: 0, ReactionLag: 19 * time.Second, Block: 140 * time.Second, Window: 240 * time.Second},
		},
		{
			name:    "off preset re-enabled through flags",
			args:    []string{"--rate-limit", "off", "--tcp-cap", "5", "--tcp-lag", "0s", "--tcp-block", "1s", "--tcp-window", "2s"},
			wantTCP: TCPLimitConfig{Cap: 5, ReactionLag: 0, Block: time.Second, Window: 2 * time.Second},
		},
		{name: "invalid preset", args: []string{"--rate-limit", "bogus"}, wantErr: true},
		{name: "negative cap", args: []string{"--tcp-cap", "-1"}, wantErr: true},
		{name: "cap below sentinel", args: []string{"--tcp-cap", "-2"}, wantErr: true},
		{name: "negative lag", args: []string{"--tcp-lag", "-5s"}, wantErr: true},
		{name: "negative block", args: []string{"--tcp-block", "-10s"}, wantErr: true},
		{name: "negative window", args: []string{"--tcp-window", "-1m"}, wantErr: true},
		{name: "window shorter than block", args: []string{"--rate-limit", "fast", "--tcp-block", "5s", "--tcp-window", "1s"}, wantErr: true},
		{name: "off preset without timings", args: []string{"--rate-limit", "off", "--tcp-cap", "5"}, wantErr: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fs := flag.NewFlagSet("tspu-sim", flag.ContinueOnError)
			rf := registerRateLimitFlags(fs)
			if err := fs.Parse(tc.args); err != nil {
				t.Fatalf("Parse(%v): %v", tc.args, err)
			}
			cfg, err := rf.resolve()
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got config %+v", cfg)
				}
				return
			}
			if err != nil {
				t.Fatalf("resolve(%v): %v", tc.args, err)
			}
			if cfg.TCP != tc.wantTCP {
				t.Fatalf("resolve(%v) = %+v, want %+v", tc.args, cfg.TCP, tc.wantTCP)
			}
		})
	}

	t.Run("unset flags produce zero overrides", func(t *testing.T) {
		fs := flag.NewFlagSet("tspu-sim", flag.ContinueOnError)
		rf := registerRateLimitFlags(fs)
		if err := fs.Parse([]string{"--rate-limit", "fast"}); err != nil {
			t.Fatalf("Parse: %v", err)
		}
		cfg, err := rf.resolve()
		if err != nil {
			t.Fatalf("resolve: %v", err)
		}
		want := TCPLimitConfig{Cap: 150, ReactionLag: 3 * time.Second, Block: 20 * time.Second, Window: 45 * time.Second}
		if cfg.TCP != want {
			t.Fatalf("resolve = %+v, want %+v", cfg.TCP, want)
		}
	})
}

func TestPenaltyBoxConfig(t *testing.T) {
	cfg := TCPLimitConfig{Cap: 7, ReactionLag: 2 * time.Second, Block: 3 * time.Second, Window: 4 * time.Second}
	box := mustPenaltyBox(t, cfg, newFakeClock())
	if got := box.Config(); got != cfg {
		t.Fatalf("Config() = %+v, want %+v", got, cfg)
	}
}

func TestPenaltyBoxDisabledPassesDecisionsThrough(t *testing.T) {
	clock := newFakeClock()
	box := mustPenaltyBox(t, TCPLimitConfig{}, clock)

	for _, base := range []Decision{DecisionAllow, DecisionBlackhole, DecisionPassRound1ThenBlackhole} {
		for i := 0; i < 5; i++ {
			if got := box.Evaluate(base); got != base {
				t.Fatalf("disabled box returned %v for base %v", got, base)
			}
		}
	}
	snap := box.Snapshot()
	if snap.Enabled || snap.Entries != 0 || snap.HardScheduled || snap.HardActive {
		t.Fatalf("disabled box snapshot = %+v", snap)
	}
}

func TestPenaltyBoxAllowDoesNotSpendBudget(t *testing.T) {
	clock := newFakeClock()
	box := mustPenaltyBox(t, TCPLimitConfig{Cap: 3, ReactionLag: time.Second, Block: 2 * time.Second, Window: 10 * time.Second}, clock)

	for i := 0; i < 20; i++ {
		clock.Advance(100 * time.Millisecond)
		if got := box.Evaluate(DecisionAllow); got != DecisionAllow {
			t.Fatalf("allow #%d returned %v", i, got)
		}
	}
	snap := box.Snapshot()
	if snap.Entries != 0 || snap.HardScheduled {
		t.Fatalf("allows spent budget: %+v", snap)
	}
}

func TestPenaltyBoxBlockedDecisionsFillWindow(t *testing.T) {
	clock := newFakeClock()
	box := mustPenaltyBox(t, TCPLimitConfig{Cap: 10, ReactionLag: time.Second, Block: 5 * time.Second, Window: 30 * time.Second}, clock)

	if got := box.Evaluate(DecisionBlackhole); got != DecisionBlackhole {
		t.Fatalf("first blackhole returned %v", got)
	}
	if got := box.Evaluate(DecisionPassRound1ThenBlackhole); got != DecisionPassRound1ThenBlackhole {
		t.Fatalf("pass-round1 returned %v", got)
	}
	if got := box.Snapshot().Entries; got != 2 {
		t.Fatalf("entries after two blocked attempts = %d, want 2", got)
	}

	for i := 0; i < 3; i++ {
		clock.Advance(time.Second)
		box.Evaluate(DecisionBlackhole)
	}
	snap := box.Snapshot()
	if snap.Entries != 5 {
		t.Fatalf("repeat blocked attempts did not add rows: entries = %d, want 5", snap.Entries)
	}
	if snap.HardScheduled {
		t.Fatalf("HARD scheduled below cap: %+v", snap)
	}
}

func TestPenaltyBoxHardStartsAfterReactionLag(t *testing.T) {
	clock := newFakeClock()
	start := clock.Now()
	box := mustPenaltyBox(t, TCPLimitConfig{Cap: 3, ReactionLag: 5 * time.Second, Block: 10 * time.Second, Window: 60 * time.Second}, clock)

	for i := 0; i < 3; i++ {
		box.Evaluate(DecisionBlackhole)
	}

	snap := box.Snapshot()
	if !snap.HardScheduled || snap.HardActive {
		t.Fatalf("after reaching cap: %+v", snap)
	}
	if !snap.HardPending {
		t.Fatalf("expected pending HARD after reaching cap: %+v", snap)
	}
	if want := start.Add(5 * time.Second); !snap.HardStart.Equal(want) {
		t.Fatalf("hardStart = %s, want %s", snap.HardStart, want)
	}
	if want := start.Add(15 * time.Second); !snap.HardUntil.Equal(want) {
		t.Fatalf("hardUntil = %s, want %s", snap.HardUntil, want)
	}
	if got := box.Evaluate(DecisionAllow); got != DecisionAllow {
		t.Fatalf("white IP blocked before reaction lag: %v", got)
	}

	clock.Advance(4999 * time.Millisecond)
	if got := box.Evaluate(DecisionAllow); got != DecisionAllow {
		t.Fatalf("white IP blocked before reaction lag: %v", got)
	}
	if box.Snapshot().HardActive {
		t.Fatalf("HARD active before reaction lag")
	}

	clock.Advance(time.Millisecond)
	if got := box.Evaluate(DecisionAllow); got != DecisionBlackhole {
		t.Fatalf("white IP not blocked at reaction lag: %v", got)
	}
	if !box.Snapshot().HardActive {
		t.Fatalf("HARD not active at reaction lag")
	}
}

func TestPenaltyBoxHardForcesAllTCPToBlackhole(t *testing.T) {
	clock := newFakeClock()
	box := mustPenaltyBox(t, TCPLimitConfig{Cap: 2, ReactionLag: time.Second, Block: 4 * time.Second, Window: 30 * time.Second}, clock)

	box.Evaluate(DecisionBlackhole)
	box.Evaluate(DecisionBlackhole)
	clock.Advance(time.Second)

	if got := box.Evaluate(DecisionAllow); got != DecisionBlackhole {
		t.Fatalf("allow inside HARD = %v, want blackhole", got)
	}
	if got := box.Evaluate(DecisionPassRound1ThenBlackhole); got != DecisionBlackhole {
		t.Fatalf("pass-round1 inside HARD = %v, want blackhole", got)
	}

	clock.Advance(3999 * time.Millisecond)
	if got := box.Evaluate(DecisionAllow); got != DecisionBlackhole {
		t.Fatalf("allow at end of HARD = %v, want blackhole", got)
	}

	clock.Advance(time.Millisecond)
	if got := box.Evaluate(DecisionAllow); got != DecisionAllow {
		t.Fatalf("allow right after HARD = %v, want allow", got)
	}
}

func TestPenaltyBoxHardNotExtendedBySubThresholdTraffic(t *testing.T) {
	clock := newFakeClock()
	box := mustPenaltyBox(t, TCPLimitConfig{Cap: 2, ReactionLag: time.Second, Block: 5 * time.Second, Window: 60 * time.Second}, clock)

	box.Evaluate(DecisionBlackhole)
	box.Evaluate(DecisionBlackhole)
	clock.Advance(time.Second)
	snap := box.Snapshot()
	hardUntil := snap.HardUntil
	entriesBefore := snap.Entries

	for i := 0; i < 10; i++ {
		clock.Advance(200 * time.Millisecond)
		box.Evaluate(DecisionAllow)
	}
	for i := 0; i < 3; i++ {
		clock.Advance(200 * time.Millisecond)
		box.Evaluate(DecisionBlackhole)
	}

	snap = box.Snapshot()
	if !snap.HardUntil.Equal(hardUntil) {
		t.Fatalf("sub-threshold traffic extended hardUntil from %s to %s", hardUntil, snap.HardUntil)
	}
	if snap.Entries != entriesBefore+3 {
		t.Fatalf("entries = %d, want %d (allows must not add rows)", snap.Entries, entriesBefore+3)
	}
}

func TestPenaltyBoxWhiteIPAllowedAfterBlockWhileBudgetNotRestored(t *testing.T) {
	clock := newFakeClock()
	box := mustPenaltyBox(t, TCPLimitConfig{Cap: 3, ReactionLag: time.Second, Block: 5 * time.Second, Window: 60 * time.Second}, clock)

	for i := 0; i < 3; i++ {
		box.Evaluate(DecisionBlackhole)
	}
	clock.Advance(6 * time.Second)

	snap := box.Snapshot()
	if snap.HardActive || snap.HardScheduled {
		t.Fatalf("HARD still active after block_sec: %+v", snap)
	}
	if snap.Entries != 3 {
		t.Fatalf("entries = %d, want 3 (window is longer than block)", snap.Entries)
	}
	if got := box.Evaluate(DecisionAllow); got != DecisionAllow {
		t.Fatalf("white IP after block = %v, want allow", got)
	}
}

func TestPenaltyBoxRetriggersAfterBlockWhileEntriesRemain(t *testing.T) {
	clock := newFakeClock()
	box := mustPenaltyBox(t, TCPLimitConfig{Cap: 3, ReactionLag: time.Second, Block: 5 * time.Second, Window: 60 * time.Second}, clock)

	for i := 0; i < 3; i++ {
		box.Evaluate(DecisionBlackhole)
	}
	clock.Advance(6 * time.Second)

	for i := 0; i < 5; i++ {
		clock.Advance(time.Second)
		if got := box.Evaluate(DecisionAllow); got != DecisionAllow {
			t.Fatalf("allow-only traffic re-triggered HARD: %v", got)
		}
	}
	if snap := box.Snapshot(); snap.HardScheduled {
		t.Fatalf("HARD re-scheduled without new blocked attempt: %+v", snap)
	}

	if got := box.Evaluate(DecisionBlackhole); got != DecisionBlackhole {
		t.Fatalf("blocked attempt after HARD = %v", got)
	}
	snap := box.Snapshot()
	if !snap.HardScheduled || snap.HardActive {
		t.Fatalf("expected new scheduled HARD while old entries remain: %+v", snap)
	}
	if got := box.Evaluate(DecisionAllow); got != DecisionAllow {
		t.Fatalf("HARD forced too early during new reaction lag: %v", got)
	}
	clock.Advance(time.Second)
	if got := box.Evaluate(DecisionAllow); got != DecisionBlackhole {
		t.Fatalf("second HARD did not start after reaction lag: %v", got)
	}
}

func TestPenaltyBoxWindowExpiryRestoresBudget(t *testing.T) {
	clock := newFakeClock()
	box := mustPenaltyBox(t, TCPLimitConfig{Cap: 100, ReactionLag: time.Second, Block: 5 * time.Second, Window: 10 * time.Second}, clock)

	for i := 0; i < 3; i++ {
		box.Evaluate(DecisionBlackhole)
	}
	clock.Advance(9999 * time.Millisecond)
	if got := box.Snapshot().Entries; got != 3 {
		t.Fatalf("entries before window expiry = %d, want 3", got)
	}

	clock.Advance(time.Millisecond)
	if got := box.Snapshot().Entries; got != 0 {
		t.Fatalf("entries at window expiry = %d, want 0", got)
	}

	box2 := mustPenaltyBox(t, TCPLimitConfig{Cap: 2, ReactionLag: 0, Block: time.Second, Window: 5 * time.Second}, clock)
	box2.Evaluate(DecisionBlackhole)
	clock.Advance(6 * time.Second)
	box2.Evaluate(DecisionBlackhole)
	if snap := box2.Snapshot(); snap.HardScheduled || snap.Entries != 1 {
		t.Fatalf("expired entries still count: %+v", snap)
	}
}

func TestPenaltyBoxReleasesCapacityAfterWindowExpiry(t *testing.T) {
	clock := newFakeClock()
	box := mustPenaltyBox(t, TCPLimitConfig{Cap: 1_000_000, ReactionLag: time.Second, Block: time.Second, Window: 2 * time.Second}, clock)

	const burst = 4096
	for i := 0; i < burst; i++ {
		box.Evaluate(DecisionBlackhole)
	}
	active, capacity := penaltyEntriesState(box)
	if active != burst {
		t.Fatalf("active entries after burst = %d, want %d", active, burst)
	}
	if capacity < burst {
		t.Fatalf("capacity after burst = %d, want at least %d", capacity, burst)
	}

	clock.Advance(3 * time.Second)
	if got := box.Snapshot().Entries; got != 0 {
		t.Fatalf("entries after window expiry = %d, want 0", got)
	}
	active, capacity = penaltyEntriesState(box)
	if active != 0 {
		t.Fatalf("active entries after window expiry = %d, want 0", active)
	}
	if capacity != 0 {
		t.Fatalf("capacity retained after empty window: %d, want 0", capacity)
	}
}

func TestPenaltyBoxCompactsAndShrinksConsumedPrefix(t *testing.T) {
	clock := newFakeClock()
	start := clock.Now()
	box := mustPenaltyBox(t, TCPLimitConfig{Cap: 10, ReactionLag: 10 * time.Millisecond, Block: 500 * time.Millisecond, Window: time.Second}, clock)

	const oldBurst = 4096
	const liveBurst = 100
	for i := 0; i < oldBurst; i++ {
		box.Evaluate(DecisionBlackhole)
	}
	clock.Advance(400 * time.Millisecond)
	for i := 0; i < liveBurst; i++ {
		box.Evaluate(DecisionBlackhole)
	}

	clock.Advance(700 * time.Millisecond)
	snap := box.Snapshot()
	if snap.Entries != liveBurst {
		t.Fatalf("entries after old burst expiry = %d, want %d", snap.Entries, liveBurst)
	}
	if want := start.Add(400 * time.Millisecond); !snap.OldestEntry.Equal(want) {
		t.Fatalf("oldest entry = %s, want %s", snap.OldestEntry, want)
	}
	active, capacity := penaltyEntriesState(box)
	if active != liveBurst {
		t.Fatalf("active entries after compaction = %d, want %d", active, liveBurst)
	}
	if capacity >= oldBurst {
		t.Fatalf("consumed prefix not released: capacity = %d, want less than %d", capacity, oldBurst)
	}
}

func TestPenaltyBoxReset(t *testing.T) {
	clock := newFakeClock()
	box := mustPenaltyBox(t, TCPLimitConfig{Cap: 2, ReactionLag: time.Second, Block: 10 * time.Second, Window: 60 * time.Second}, clock)

	box.Evaluate(DecisionBlackhole)
	box.Evaluate(DecisionBlackhole)
	clock.Advance(time.Second)
	if !box.Snapshot().HardActive {
		t.Fatalf("HARD not active before reset")
	}

	box.Reset()
	snap := box.Snapshot()
	if snap.Entries != 0 || snap.HardScheduled || snap.HardActive || !snap.HardUntil.IsZero() {
		t.Fatalf("reset left state behind: %+v", snap)
	}
	if active, capacity := penaltyEntriesState(box); active != 0 || capacity != 0 {
		t.Fatalf("reset kept storage: active=%d capacity=%d", active, capacity)
	}
	if got := box.Evaluate(DecisionAllow); got != DecisionAllow {
		t.Fatalf("allow after reset = %v", got)
	}

	box.Reset()
	box.Evaluate(DecisionBlackhole)
	if snap := box.Snapshot(); snap.HardScheduled || snap.Entries != 1 {
		t.Fatalf("reset did not clear window: %+v", snap)
	}
}

func TestPenaltyBoxConcurrentAccess(t *testing.T) {
	clock := newFakeClock()
	const capLimit = 32
	box := mustPenaltyBox(t, TCPLimitConfig{
		Cap:         capLimit,
		ReactionLag: 5 * time.Millisecond,
		Block:       20 * time.Millisecond,
		Window:      50 * time.Millisecond,
	}, clock)

	for i := 0; i < capLimit; i++ {
		box.Evaluate(DecisionBlackhole)
	}

	bases := []Decision{DecisionAllow, DecisionBlackhole, DecisionPassRound1ThenBlackhole}
	var sawHard atomic.Bool
	const workers = 8
	const iterations = 300

	var wg sync.WaitGroup
	wg.Add(workers)
	for w := 0; w < workers; w++ {
		go func(w int) {
			defer wg.Done()
			for j := 0; j < iterations; j++ {
				clock.Advance(time.Duration((w*7+j)%13) * 7 * time.Millisecond)
				if box.Evaluate(bases[(w+j)%len(bases)]) == DecisionBlackhole {
					sawHard.Store(true)
				}
				if j%17 == 0 {
					snap := box.Snapshot()
					if snap.Cap != capLimit {
						t.Errorf("snapshot cap = %d, want %d", snap.Cap, capLimit)
					}
					if snap.HardPending && snap.HardActive {
						t.Errorf("HARD is both pending and active: %+v", snap)
					}
					if snap.HardScheduled && snap.HardUntil.IsZero() {
						t.Errorf("scheduled HARD without deadline: %+v", snap)
					}
					if snap.HardScheduled || snap.HardActive {
						sawHard.Store(true)
					}
				}
				if j%29 == 0 {
					if cfg := box.Config(); cfg.Cap != capLimit {
						t.Errorf("Config().Cap = %d, want %d", cfg.Cap, capLimit)
					}
				}
				if j%53 == 0 {
					box.Reset()
				}
			}
		}(w)
	}
	wg.Wait()

	if !sawHard.Load() {
		t.Fatalf("concurrent traffic never engaged HARD")
	}

	box.Reset()
	snap := box.Snapshot()
	if snap.Entries != 0 || snap.HardScheduled || snap.HardActive || !snap.HardUntil.IsZero() {
		t.Fatalf("reset left state behind: %+v", snap)
	}
}
