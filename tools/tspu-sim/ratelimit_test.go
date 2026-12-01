package main

import (
	"flag"
	"sync"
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

func mustPenaltyBox(t *testing.T, cfg TCPLimitConfig, clock Clock) *TCPPenaltyBox {
	t.Helper()
	box, err := NewTCPPenaltyBox(cfg, clock)
	if err != nil {
		t.Fatalf("NewTCPPenaltyBox: %v", err)
	}
	return box
}

func mustEvaluate(t *testing.T, box *TCPPenaltyBox, base Decision) Decision {
	t.Helper()
	return box.Evaluate(base)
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
			got, err := ResolveRateLimitConfig(tc.preset, TCPLimitOverrides{Cap: -1, ReactionLag: -1, Block: -1, Window: -1})
			if err != nil {
				t.Fatalf("ResolveRateLimitConfig(%q): %v", tc.preset, err)
			}
			if got != tc.want {
				t.Fatalf("ResolveRateLimitConfig(%q) = %+v, want %+v", tc.preset, got, tc.want)
			}
		})
	}

	for _, raw := range []string{"", "bogus", "mts2", "mtss"} {
		if _, err := ResolveRateLimitConfig(raw, TCPLimitOverrides{Cap: -1, ReactionLag: -1, Block: -1, Window: -1}); err == nil {
			t.Fatalf("ResolveRateLimitConfig(%q): expected error", raw)
		}
	}
}

func TestResolveRateLimitConfigOverrides(t *testing.T) {
	t.Run("all fields overridden", func(t *testing.T) {
		got, err := ResolveRateLimitConfig("fast", TCPLimitOverrides{
			Cap:         1081,
			ReactionLag: 19 * time.Second,
			Block:       140 * time.Second,
			Window:      240 * time.Second,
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
		got, err := ResolveRateLimitConfig("mts", TCPLimitOverrides{Cap: -1, ReactionLag: -1, Block: -1, Window: 300 * time.Second})
		if err != nil {
			t.Fatalf("ResolveRateLimitConfig: %v", err)
		}
		want := TCPLimitConfig{Cap: 1080, ReactionLag: 19 * time.Second, Block: 140 * time.Second, Window: 300 * time.Second}
		if got.TCP != want {
			t.Fatalf("got %+v, want %+v", got.TCP, want)
		}
	})

	t.Run("cap zero disables window and ignores timings", func(t *testing.T) {
		got, err := ResolveRateLimitConfig("mts", TCPLimitOverrides{Cap: 0, ReactionLag: -1, Block: -1, Window: -1})
		if err != nil {
			t.Fatalf("ResolveRateLimitConfig: %v", err)
		}
		if got.TCP.Cap != 0 || got.TCP.Enabled() {
			t.Fatalf("expected disabled TCP window, got %+v", got.TCP)
		}
	})

	t.Run("off preset can be re-enabled by full override", func(t *testing.T) {
		got, err := ResolveRateLimitConfig("off", TCPLimitOverrides{
			Cap:         5,
			ReactionLag: 0,
			Block:       time.Second,
			Window:      2 * time.Second,
		})
		if err != nil {
			t.Fatalf("ResolveRateLimitConfig: %v", err)
		}
		if !got.TCP.Enabled() || got.TCP.ReactionLag != 0 {
			t.Fatalf("unexpected config: %+v", got.TCP)
		}
	})

	errorCases := []struct {
		name string
		ov   TCPLimitOverrides
	}{
		{name: "cap below sentinel", ov: TCPLimitOverrides{Cap: -2, ReactionLag: -1, Block: -1, Window: -1}},
		{name: "block not set while enabled", ov: TCPLimitOverrides{Cap: 5, ReactionLag: 0, Block: -1, Window: 2 * time.Second}},
		{name: "zero block while enabled", ov: TCPLimitOverrides{Cap: 5, ReactionLag: 0, Block: 0, Window: 2 * time.Second}},
		{name: "zero window while enabled", ov: TCPLimitOverrides{Cap: 5, ReactionLag: 0, Block: time.Second, Window: 0}},
		{name: "window shorter than block", ov: TCPLimitOverrides{Cap: 5, ReactionLag: 0, Block: 10 * time.Second, Window: 5 * time.Second}},
	}
	for _, tc := range errorCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ResolveRateLimitConfig("off", tc.ov); err == nil {
				t.Fatalf("expected error for overrides %+v", tc.ov)
			}
		})
	}

	if _, err := ResolveRateLimitConfig("fast", TCPLimitOverrides{Cap: -1, ReactionLag: -1, Block: -1, Window: -1}); err != nil {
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
		{name: "cap below sentinel", args: []string{"--tcp-cap", "-2"}, wantErr: true},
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
}

func TestPenaltyBoxDisabledPassesDecisionsThrough(t *testing.T) {
	clock := newFakeClock()
	box := mustPenaltyBox(t, TCPLimitConfig{}, clock)

	for _, base := range []Decision{DecisionAllow, DecisionBlackhole, DecisionPassRound1ThenBlackhole} {
		for i := 0; i < 5; i++ {
			if got := mustEvaluate(t, box, base); got != base {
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
		if got := mustEvaluate(t, box, DecisionAllow); got != DecisionAllow {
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

	if got := mustEvaluate(t, box, DecisionBlackhole); got != DecisionBlackhole {
		t.Fatalf("first blackhole returned %v", got)
	}
	if got := mustEvaluate(t, box, DecisionPassRound1ThenBlackhole); got != DecisionPassRound1ThenBlackhole {
		t.Fatalf("pass-round1 returned %v", got)
	}
	if got := box.Snapshot().Entries; got != 2 {
		t.Fatalf("entries after two blocked attempts = %d, want 2", got)
	}

	for i := 0; i < 3; i++ {
		clock.Advance(time.Second)
		mustEvaluate(t, box, DecisionBlackhole)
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
		mustEvaluate(t, box, DecisionBlackhole)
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
	if got := mustEvaluate(t, box, DecisionAllow); got != DecisionAllow {
		t.Fatalf("white IP blocked before reaction lag: %v", got)
	}

	clock.Advance(4999 * time.Millisecond)
	if got := mustEvaluate(t, box, DecisionAllow); got != DecisionAllow {
		t.Fatalf("white IP blocked before reaction lag: %v", got)
	}
	if box.Snapshot().HardActive {
		t.Fatalf("HARD active before reaction lag")
	}

	clock.Advance(time.Millisecond)
	if got := mustEvaluate(t, box, DecisionAllow); got != DecisionBlackhole {
		t.Fatalf("white IP not blocked at reaction lag: %v", got)
	}
	if !box.Snapshot().HardActive {
		t.Fatalf("HARD not active at reaction lag")
	}
}

func TestPenaltyBoxHardForcesAllTCPToBlackhole(t *testing.T) {
	clock := newFakeClock()
	box := mustPenaltyBox(t, TCPLimitConfig{Cap: 2, ReactionLag: time.Second, Block: 4 * time.Second, Window: 30 * time.Second}, clock)

	mustEvaluate(t, box, DecisionBlackhole)
	mustEvaluate(t, box, DecisionBlackhole)
	clock.Advance(time.Second)

	if got := mustEvaluate(t, box, DecisionAllow); got != DecisionBlackhole {
		t.Fatalf("allow inside HARD = %v, want blackhole", got)
	}
	if got := mustEvaluate(t, box, DecisionPassRound1ThenBlackhole); got != DecisionBlackhole {
		t.Fatalf("pass-round1 inside HARD = %v, want blackhole", got)
	}

	clock.Advance(3999 * time.Millisecond)
	if got := mustEvaluate(t, box, DecisionAllow); got != DecisionBlackhole {
		t.Fatalf("allow at end of HARD = %v, want blackhole", got)
	}

	clock.Advance(time.Millisecond)
	if got := mustEvaluate(t, box, DecisionAllow); got != DecisionAllow {
		t.Fatalf("allow right after HARD = %v, want allow", got)
	}
}

func TestPenaltyBoxHardNotExtendedBySubThresholdTraffic(t *testing.T) {
	clock := newFakeClock()
	box := mustPenaltyBox(t, TCPLimitConfig{Cap: 2, ReactionLag: time.Second, Block: 5 * time.Second, Window: 60 * time.Second}, clock)

	mustEvaluate(t, box, DecisionBlackhole)
	mustEvaluate(t, box, DecisionBlackhole)
	clock.Advance(time.Second)
	snap := box.Snapshot()
	hardUntil := snap.HardUntil
	entriesBefore := snap.Entries

	for i := 0; i < 10; i++ {
		clock.Advance(200 * time.Millisecond)
		mustEvaluate(t, box, DecisionAllow)
	}
	for i := 0; i < 3; i++ {
		clock.Advance(200 * time.Millisecond)
		mustEvaluate(t, box, DecisionBlackhole)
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
		mustEvaluate(t, box, DecisionBlackhole)
	}
	clock.Advance(6 * time.Second)

	snap := box.Snapshot()
	if snap.HardActive || snap.HardScheduled {
		t.Fatalf("HARD still active after block_sec: %+v", snap)
	}
	if snap.Entries != 3 {
		t.Fatalf("entries = %d, want 3 (window is longer than block)", snap.Entries)
	}
	if got := mustEvaluate(t, box, DecisionAllow); got != DecisionAllow {
		t.Fatalf("white IP after block = %v, want allow", got)
	}
}

func TestPenaltyBoxRetriggersAfterBlockWhileEntriesRemain(t *testing.T) {
	clock := newFakeClock()
	box := mustPenaltyBox(t, TCPLimitConfig{Cap: 3, ReactionLag: time.Second, Block: 5 * time.Second, Window: 60 * time.Second}, clock)

	for i := 0; i < 3; i++ {
		mustEvaluate(t, box, DecisionBlackhole)
	}
	clock.Advance(6 * time.Second)

	for i := 0; i < 5; i++ {
		clock.Advance(time.Second)
		if got := mustEvaluate(t, box, DecisionAllow); got != DecisionAllow {
			t.Fatalf("allow-only traffic re-triggered HARD: %v", got)
		}
	}
	if snap := box.Snapshot(); snap.HardScheduled {
		t.Fatalf("HARD re-scheduled without new blocked attempt: %+v", snap)
	}

	if got := mustEvaluate(t, box, DecisionBlackhole); got != DecisionBlackhole {
		t.Fatalf("blocked attempt after HARD = %v", got)
	}
	snap := box.Snapshot()
	if !snap.HardScheduled || snap.HardActive {
		t.Fatalf("expected new scheduled HARD while old entries remain: %+v", snap)
	}
	if got := mustEvaluate(t, box, DecisionAllow); got != DecisionAllow {
		t.Fatalf("HARD forced too early during new reaction lag: %v", got)
	}
	clock.Advance(time.Second)
	if got := mustEvaluate(t, box, DecisionAllow); got != DecisionBlackhole {
		t.Fatalf("second HARD did not start after reaction lag: %v", got)
	}
}

func TestPenaltyBoxWindowExpiryRestoresBudget(t *testing.T) {
	clock := newFakeClock()
	box := mustPenaltyBox(t, TCPLimitConfig{Cap: 100, ReactionLag: time.Second, Block: 5 * time.Second, Window: 10 * time.Second}, clock)

	for i := 0; i < 3; i++ {
		mustEvaluate(t, box, DecisionBlackhole)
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
	mustEvaluate(t, box2, DecisionBlackhole)
	clock.Advance(6 * time.Second)
	mustEvaluate(t, box2, DecisionBlackhole)
	if snap := box2.Snapshot(); snap.HardScheduled || snap.Entries != 1 {
		t.Fatalf("expired entries still count: %+v", snap)
	}
}

func TestPenaltyBoxReset(t *testing.T) {
	clock := newFakeClock()
	box := mustPenaltyBox(t, TCPLimitConfig{Cap: 2, ReactionLag: time.Second, Block: 10 * time.Second, Window: 60 * time.Second}, clock)

	mustEvaluate(t, box, DecisionBlackhole)
	mustEvaluate(t, box, DecisionBlackhole)
	clock.Advance(time.Second)
	if !box.Snapshot().HardActive {
		t.Fatalf("HARD not active before reset")
	}

	box.Reset()
	snap := box.Snapshot()
	if snap.Entries != 0 || snap.HardScheduled || snap.HardActive || !snap.HardUntil.IsZero() {
		t.Fatalf("reset left state behind: %+v", snap)
	}
	if got := mustEvaluate(t, box, DecisionAllow); got != DecisionAllow {
		t.Fatalf("allow after reset = %v", got)
	}

	box.Reset()
	mustEvaluate(t, box, DecisionBlackhole)
	if snap := box.Snapshot(); snap.HardScheduled || snap.Entries != 1 {
		t.Fatalf("reset did not clear window: %+v", snap)
	}
}

func TestPenaltyBoxConcurrentAccess(t *testing.T) {
	clock := newFakeClock()
	box := mustPenaltyBox(t, TCPLimitConfig{Cap: 1_000_000, ReactionLag: time.Second, Block: time.Hour, Window: 24 * time.Hour}, clock)

	const workers = 8
	const perWorker = 100

	var wg sync.WaitGroup
	wg.Add(workers + 1)
	for i := 0; i < workers; i++ {
		go func() {
			defer wg.Done()
			for j := 0; j < perWorker; j++ {
				box.Evaluate(DecisionBlackhole)
				box.Evaluate(DecisionAllow)
			}
		}()
	}
	go func() {
		defer wg.Done()
		for j := 0; j < perWorker; j++ {
			_ = box.Snapshot()
		}
	}()
	wg.Wait()

	snap := box.Snapshot()
	if want := workers * perWorker; snap.Entries != want {
		t.Fatalf("entries = %d, want %d", snap.Entries, want)
	}
	if snap.HardScheduled {
		t.Fatalf("HARD scheduled below cap: %+v", snap)
	}
}
