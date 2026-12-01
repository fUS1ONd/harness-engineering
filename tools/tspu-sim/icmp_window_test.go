package main

import (
	"errors"
	"math"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type fakeICMPDriver struct {
	mu           sync.Mutex
	enableCalls  int
	disableCalls int
	lastDropRate float64
	active       bool
	inFlight     int
	maxInFlight  int
	failEnable   bool
	failDisable  bool
}

func (d *fakeICMPDriver) EnableMute(dropRate float64) error {
	d.mu.Lock()
	d.inFlight++
	if d.inFlight > d.maxInFlight {
		d.maxInFlight = d.inFlight
	}
	d.enableCalls++
	d.lastDropRate = dropRate
	fail := d.failEnable
	d.mu.Unlock()

	time.Sleep(time.Millisecond)

	d.mu.Lock()
	d.inFlight--
	if fail {
		d.mu.Unlock()
		return errors.New("enable mute failed")
	}
	d.active = true
	d.mu.Unlock()
	return nil
}

func (d *fakeICMPDriver) DisableMute() error {
	d.mu.Lock()
	d.inFlight++
	if d.inFlight > d.maxInFlight {
		d.maxInFlight = d.inFlight
	}
	d.disableCalls++
	fail := d.failDisable
	d.mu.Unlock()

	time.Sleep(time.Millisecond)

	d.mu.Lock()
	d.inFlight--
	if fail {
		d.mu.Unlock()
		return errors.New("disable mute failed")
	}
	d.active = false
	d.mu.Unlock()
	return nil
}

func (d *fakeICMPDriver) stats() (enable, disable int, rate float64, active bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.enableCalls, d.disableCalls, d.lastDropRate, d.active
}

func (d *fakeICMPDriver) setFailEnable(fail bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.failEnable = fail
}

func (d *fakeICMPDriver) peakInFlight() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.maxInFlight
}

func mustICMPWindow(t *testing.T, cfg ICMPLimitConfig, clock Clock, isWhite func(netip.Addr) bool, driver ICMPRuleDriver) *ICMPWindow {
	t.Helper()
	window, err := NewICMPWindow(ICMPWindowOptions{
		Config:    cfg,
		Clock:     clock,
		IsWhiteIP: isWhite,
		Driver:    driver,
	})
	if err != nil {
		t.Fatalf("NewICMPWindow: %v", err)
	}
	return window
}

func ip(s string) netip.Addr {
	return netip.MustParseAddr(s)
}

func recordIPs(t *testing.T, window *ICMPWindow, addrs ...string) {
	t.Helper()
	for _, addr := range addrs {
		if err := window.Record(ip(addr)); err != nil {
			t.Fatalf("Record(%s): %v", addr, err)
		}
	}
}

func TestICMPWindowConfigValidation(t *testing.T) {
	cases := []struct {
		name string
		cfg  ICMPLimitConfig
	}{
		{name: "negative cap", cfg: ICMPLimitConfig{Cap: -1}},
		{name: "negative window", cfg: ICMPLimitConfig{Cap: 1, Window: -time.Second, MuteDropRate: 0.5}},
		{name: "negative quiet recovery", cfg: ICMPLimitConfig{Cap: 1, Window: time.Second, QuietRecovery: -time.Second, MuteDropRate: 0.5}},
		{name: "zero window with cap", cfg: ICMPLimitConfig{Cap: 1, MuteDropRate: 0.5}},
		{name: "quiet above window", cfg: ICMPLimitConfig{Cap: 1, Window: time.Second, QuietRecovery: 2 * time.Second, MuteDropRate: 0.5}},
		{name: "drop rate above one", cfg: ICMPLimitConfig{Cap: 1, Window: time.Second, MuteDropRate: 1.1}},
		{name: "zero drop rate with cap", cfg: ICMPLimitConfig{Cap: 1, Window: time.Second, MuteDropRate: 0}},
		{name: "nan drop rate", cfg: ICMPLimitConfig{Cap: 1, Window: time.Second, MuteDropRate: math.NaN()}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NewICMPWindow(ICMPWindowOptions{Config: tc.cfg}); err == nil {
				t.Fatalf("expected validation error for %+v", tc.cfg)
			}
		})
	}

	cfg := ICMPLimitConfig{Cap: 7, Window: time.Minute, QuietRecovery: 10 * time.Second, MuteDropRate: 0.85}
	window := mustICMPWindow(t, cfg, newFakeClock(), nil, nil)
	if got := window.Config(); got != cfg {
		t.Fatalf("Config() = %+v, want %+v", got, cfg)
	}
}

func TestICMPWindowIgnoresWhiteAndNonIPv4(t *testing.T) {
	clock := newFakeClock()
	driver := &fakeICMPDriver{}
	whiteIP := ip("203.0.113.10")
	window := mustICMPWindow(t, ICMPLimitConfig{Cap: 2, Window: time.Minute, QuietRecovery: 10 * time.Second, MuteDropRate: 0.85}, clock, func(addr netip.Addr) bool {
		return addr == whiteIP
	}, driver)

	for i := 0; i < 5; i++ {
		recordIPs(t, window, whiteIP.String())
	}
	if err := window.Record(netip.Addr{}); err != nil {
		t.Fatalf("Record(invalid): %v", err)
	}
	if err := window.Record(ip("2001:db8::1")); err != nil {
		t.Fatalf("Record(ipv6): %v", err)
	}

	snap := window.Snapshot()
	if snap.UniqueCount != 0 || !snap.WindowStart.IsZero() || snap.MuteActive {
		t.Fatalf("white/invalid traffic opened window: %+v", snap)
	}
	if enable, disable, _, _ := driver.stats(); enable != 0 || disable != 0 {
		t.Fatalf("driver called for white traffic: enable=%d disable=%d", enable, disable)
	}

	recordIPs(t, window, "198.51.100.7")
	if got := window.Snapshot().UniqueCount; got != 1 {
		t.Fatalf("non-white IP was not counted: %d", got)
	}
}

func TestICMPWindowRepeatIsFreeAndDoesNotResetOpenWindow(t *testing.T) {
	clock := newFakeClock()
	driver := &fakeICMPDriver{}
	start := clock.Now()
	window := mustICMPWindow(t, ICMPLimitConfig{Cap: 3, Window: 10 * time.Second, QuietRecovery: 5 * time.Second, MuteDropRate: 0.85}, clock, nil, driver)

	recordIPs(t, window, "192.0.2.1", "192.0.2.2")
	clock.Advance(3 * time.Second)
	recordIPs(t, window, "192.0.2.1")

	snap := window.Snapshot()
	if snap.UniqueCount != 2 {
		t.Fatalf("repeat consumed budget: count = %d, want 2", snap.UniqueCount)
	}
	if want := start.Add(3 * time.Second); !snap.LastForbiddenAt.Equal(want) {
		t.Fatalf("last forbidden = %s, want %s", snap.LastForbiddenAt, want)
	}

	clock.Advance(3 * time.Second)
	if err := window.Tick(); err != nil {
		t.Fatalf("Tick: %v", err)
	}
	if snap := window.Snapshot(); snap.UniqueCount != 2 {
		t.Fatalf("window closed below cap before it expired: %+v", snap)
	}
	if enable, _, _, _ := driver.stats(); enable != 0 {
		t.Fatalf("mute enabled below cap: %d", enable)
	}

	clock.Advance(4 * time.Second)
	if err := window.Tick(); err != nil {
		t.Fatalf("Tick: %v", err)
	}
	snap = window.Snapshot()
	if snap.UniqueCount != 0 || !snap.WindowStart.IsZero() {
		t.Fatalf("window survived expiry: %+v", snap)
	}
}

func TestICMPWindowQuietPauseBelowCapKeepsAccumulating(t *testing.T) {
	clock := newFakeClock()
	driver := &fakeICMPDriver{}
	window := mustICMPWindow(t, ICMPLimitConfig{Cap: 3, Window: 30 * time.Second, QuietRecovery: 5 * time.Second, MuteDropRate: 0.85}, clock, nil, driver)

	recordIPs(t, window, "192.0.2.1", "192.0.2.2")
	clock.Advance(6 * time.Second)
	if err := window.Tick(); err != nil {
		t.Fatalf("Tick: %v", err)
	}
	if snap := window.Snapshot(); snap.UniqueCount != 2 || snap.MuteActive {
		t.Fatalf("quiet pause below cap reset the window: %+v", snap)
	}

	recordIPs(t, window, "192.0.2.3")
	if enable, _, _, active := driver.stats(); enable != 1 || !active {
		t.Fatalf("batches did not sum up to the cap: enable=%d active=%v", enable, active)
	}
	snap := window.Snapshot()
	if snap.UniqueCount != 3 || !snap.MuteActive {
		t.Fatalf("expected mute at cap after two batches: %+v", snap)
	}
}

func TestICMPWindowRepeatDuringMutePostponesQuietRecovery(t *testing.T) {
	clock := newFakeClock()
	driver := &fakeICMPDriver{}
	window := mustICMPWindow(t, ICMPLimitConfig{Cap: 2, Window: time.Minute, QuietRecovery: 10 * time.Second, MuteDropRate: 0.85}, clock, nil, driver)

	recordIPs(t, window, "192.0.2.1", "192.0.2.2")
	if !window.Snapshot().MuteActive {
		t.Fatalf("mute not active at cap")
	}

	clock.Advance(5 * time.Second)
	recordIPs(t, window, "192.0.2.1")
	if snap := window.Snapshot(); !snap.LastForbiddenAt.Equal(clock.Now()) {
		t.Fatalf("repeat did not refresh last forbidden: %s", snap.LastForbiddenAt)
	}

	clock.Advance(9 * time.Second)
	if err := window.Tick(); err != nil {
		t.Fatalf("Tick: %v", err)
	}
	if !window.Snapshot().MuteActive {
		t.Fatalf("mute lifted before quiet recovery measured from the repeat")
	}
	if _, disable, _, active := driver.stats(); disable != 0 || !active {
		t.Fatalf("driver muted state changed early: disable=%d active=%v", disable, active)
	}

	clock.Advance(time.Second)
	if err := window.Tick(); err != nil {
		t.Fatalf("Tick: %v", err)
	}
	snap := window.Snapshot()
	if snap.MuteActive || snap.UniqueCount != 0 {
		t.Fatalf("quiet recovery did not clear the window after the shifted deadline: %+v", snap)
	}
	if _, disable, _, active := driver.stats(); disable != 1 || active {
		t.Fatalf("quiet recovery did not disable mute: disable=%d active=%v", disable, active)
	}
}

func TestICMPWindowCapEnablesMuteOnce(t *testing.T) {
	clock := newFakeClock()
	driver := &fakeICMPDriver{}
	start := clock.Now()
	window := mustICMPWindow(t, ICMPLimitConfig{Cap: 3, Window: 10 * time.Second, QuietRecovery: 5 * time.Second, MuteDropRate: 0.85}, clock, nil, driver)

	recordIPs(t, window, "192.0.2.1", "192.0.2.2")
	if enable, _, _, _ := driver.stats(); enable != 0 {
		t.Fatalf("mute enabled below cap")
	}

	recordIPs(t, window, "192.0.2.3")
	enable, _, rate, active := driver.stats()
	if enable != 1 || !active {
		t.Fatalf("mute not enabled at cap: enable=%d active=%v", enable, active)
	}
	if rate != 0.85 {
		t.Fatalf("drop rate = %v, want 0.85", rate)
	}

	snap := window.Snapshot()
	if !snap.MuteActive {
		t.Fatalf("snapshot does not report mute: %+v", snap)
	}
	if want := start.Add(10 * time.Second); !snap.MuteUntil.Equal(want) {
		t.Fatalf("mute until = %s, want %s", snap.MuteUntil, want)
	}

	clock.Advance(time.Second)
	recordIPs(t, window, "192.0.2.4", "192.0.2.5", "192.0.2.1")
	if enable, _, _, _ := driver.stats(); enable != 1 {
		t.Fatalf("EnableMute called more than once: %d", enable)
	}
	if got := window.Snapshot().UniqueCount; got != 5 {
		t.Fatalf("unique count = %d, want 5", got)
	}
}

func TestICMPWindowExpiresWindowUnderContinuousTraffic(t *testing.T) {
	clock := newFakeClock()
	driver := &fakeICMPDriver{}
	start := clock.Now()
	window := mustICMPWindow(t, ICMPLimitConfig{Cap: 2, Window: 10 * time.Second, MuteDropRate: 0.85}, clock, nil, driver)

	recordIPs(t, window, "192.0.2.1", "192.0.2.2")
	if enable, _, _, active := driver.stats(); enable != 1 || !active {
		t.Fatalf("mute not enabled at cap: enable=%d active=%v", enable, active)
	}

	for i := 0; i < 9; i++ {
		clock.Advance(time.Second)
		recordIPs(t, window, "192.0.2.1")
	}
	enableNow, disableNow, _, activeNow := driver.stats()
	if disableNow != 0 {
		t.Fatalf("mute removed before window expiry: enable=%d disable=%d active=%v", enableNow, disableNow, activeNow)
	}

	clock.Advance(time.Second)
	recordIPs(t, window, "192.0.2.1")

	snap := window.Snapshot()
	if snap.MuteActive {
		t.Fatalf("mute still active after window expiry: %+v", snap)
	}
	if snap.UniqueCount != 1 {
		t.Fatalf("expired IP was not charged again: count = %d, want 1", snap.UniqueCount)
	}
	if want := start.Add(10 * time.Second); !snap.WindowStart.Equal(want) {
		t.Fatalf("new window start = %s, want %s", snap.WindowStart, want)
	}
	if _, disable, _, active := driver.stats(); disable != 1 || active {
		t.Fatalf("DisableMute not called on window expiry: disable=%d active=%v", disable, active)
	}

	recordIPs(t, window, "192.0.2.2")
	if enable, _, _, active := driver.stats(); enable != 2 || !active {
		t.Fatalf("mute not re-enabled on the new window: enable=%d active=%v", enable, active)
	}
}

func TestICMPWindowTickRemovesMuteAfterWindowInSilence(t *testing.T) {
	clock := newFakeClock()
	driver := &fakeICMPDriver{}
	window := mustICMPWindow(t, ICMPLimitConfig{Cap: 1, Window: 5 * time.Second, MuteDropRate: 0.85}, clock, nil, driver)

	recordIPs(t, window, "192.0.2.1")
	if !window.Snapshot().MuteActive {
		t.Fatalf("mute not active at cap")
	}

	clock.Advance(5 * time.Second)
	if err := window.Tick(); err != nil {
		t.Fatalf("Tick: %v", err)
	}
	snap := window.Snapshot()
	if snap.MuteActive || snap.UniqueCount != 0 || !snap.WindowStart.IsZero() {
		t.Fatalf("Tick did not close the window: %+v", snap)
	}
	if _, disable, _, active := driver.stats(); disable != 1 || active {
		t.Fatalf("Tick did not disable mute: disable=%d active=%v", disable, active)
	}
}

func TestICMPWindowQuietRecoveryRemovesMuteEarly(t *testing.T) {
	clock := newFakeClock()
	driver := &fakeICMPDriver{}
	window := mustICMPWindow(t, ICMPLimitConfig{Cap: 2, Window: time.Minute, QuietRecovery: 10 * time.Second, MuteDropRate: 0.85}, clock, nil, driver)

	recordIPs(t, window, "192.0.2.1", "192.0.2.2")
	clock.Advance(5 * time.Second)
	recordIPs(t, window, "192.0.2.1")

	clock.Advance(9 * time.Second)
	if err := window.Tick(); err != nil {
		t.Fatalf("Tick: %v", err)
	}
	if !window.Snapshot().MuteActive {
		t.Fatalf("mute removed before quiet recovery elapsed")
	}

	clock.Advance(time.Second)
	if err := window.Tick(); err != nil {
		t.Fatalf("Tick: %v", err)
	}
	snap := window.Snapshot()
	if snap.MuteActive || snap.UniqueCount != 0 {
		t.Fatalf("quiet recovery did not clear the window: %+v", snap)
	}
	if _, disable, _, active := driver.stats(); disable != 1 || active {
		t.Fatalf("quiet recovery did not disable mute: disable=%d active=%v", disable, active)
	}
}

func TestICMPWindowResetClearsStateAndDisablesMute(t *testing.T) {
	clock := newFakeClock()
	driver := &fakeICMPDriver{}
	window := mustICMPWindow(t, ICMPLimitConfig{Cap: 2, Window: time.Minute, QuietRecovery: 10 * time.Second, MuteDropRate: 0.85}, clock, nil, driver)

	recordIPs(t, window, "192.0.2.1", "192.0.2.2")
	if !window.Snapshot().MuteActive {
		t.Fatalf("mute not active before reset")
	}

	if err := window.Reset(); err != nil {
		t.Fatalf("Reset: %v", err)
	}
	snap := window.Snapshot()
	if snap.MuteActive || snap.UniqueCount != 0 || !snap.WindowStart.IsZero() || !snap.MuteUntil.IsZero() {
		t.Fatalf("reset left state behind: %+v", snap)
	}
	if _, disable, _, active := driver.stats(); disable != 1 || active {
		t.Fatalf("reset did not disable mute: disable=%d active=%v", disable, active)
	}

	if err := window.Reset(); err != nil {
		t.Fatalf("second Reset: %v", err)
	}
	if _, disable, _, _ := driver.stats(); disable != 2 {
		t.Fatalf("reset is not unconditional: disable=%d, want 2", disable)
	}

	recordIPs(t, window, "192.0.2.1")
	if got := window.Snapshot().UniqueCount; got != 1 {
		t.Fatalf("window did not reopen after reset: %d", got)
	}
}

func TestICMPWindowDisabledIsInert(t *testing.T) {
	clock := newFakeClock()
	driver := &fakeICMPDriver{}
	window := mustICMPWindow(t, ICMPLimitConfig{}, clock, nil, driver)

	recordIPs(t, window, "192.0.2.1", "192.0.2.2")
	clock.Advance(time.Hour)
	if err := window.Tick(); err != nil {
		t.Fatalf("Tick: %v", err)
	}
	snap := window.Snapshot()
	if snap.Enabled || snap.UniqueCount != 0 || snap.MuteActive {
		t.Fatalf("disabled window is not inert: %+v", snap)
	}
	if enable, disable, _, _ := driver.stats(); enable != 0 || disable != 0 {
		t.Fatalf("disabled window touched the driver: enable=%d disable=%d", enable, disable)
	}
}

func TestICMPWindowDriverFailureBacksOffAndRetries(t *testing.T) {
	clock := newFakeClock()
	driver := &fakeICMPDriver{failEnable: true}
	window := mustICMPWindow(t, ICMPLimitConfig{Cap: 1, Window: time.Minute, MuteDropRate: 0.85}, clock, nil, driver)

	if err := window.Record(ip("192.0.2.1")); err == nil {
		t.Fatalf("expected driver error on first attempt")
	}
	if enable, _, _, active := driver.stats(); enable != 1 || active {
		t.Fatalf("unexpected driver state: enable=%d active=%v", enable, active)
	}

	if err := window.Record(ip("192.0.2.2")); err != nil {
		t.Fatalf("backoff attempt returned error: %v", err)
	}
	if enable, _, _, _ := driver.stats(); enable != 1 {
		t.Fatalf("driver retried inside backoff window: %d", enable)
	}

	clock.Advance(3 * time.Second)
	if err := window.Record(ip("192.0.2.3")); err == nil {
		t.Fatalf("expected driver error after backoff")
	}
	if enable, _, _, _ := driver.stats(); enable != 2 {
		t.Fatalf("driver not retried after backoff: %d", enable)
	}

	driver.setFailEnable(false)
	clock.Advance(10 * time.Second)
	if err := window.Record(ip("192.0.2.4")); err != nil {
		t.Fatalf("recovery attempt failed: %v", err)
	}
	if enable, _, _, active := driver.stats(); enable != 3 || !active {
		t.Fatalf("mute not installed after recovery: enable=%d active=%v", enable, active)
	}
}

func TestICMPWindowConcurrentAccess(t *testing.T) {
	clock := newFakeClock()
	driver := &fakeICMPDriver{}
	window := mustICMPWindow(t, ICMPLimitConfig{Cap: 8, Window: 200 * time.Millisecond, QuietRecovery: 100 * time.Millisecond, MuteDropRate: 0.5}, clock, nil, driver)

	var sawDisabled atomic.Bool
	const workers = 8
	const iterations = 200
	var wg sync.WaitGroup
	wg.Add(workers)
	for w := 0; w < workers; w++ {
		go func(w int) {
			defer wg.Done()
			for j := 0; j < iterations; j++ {
				clock.Advance(time.Duration((w*11+j)%17) * time.Millisecond)
				addr := netip.AddrFrom4([4]byte{192, 0, 2, byte(1 + (w*17+j)%64)})
				if err := window.Record(addr); err != nil {
					t.Errorf("Record: %v", err)
				}
				switch j % 7 {
				case 0:
					if err := window.Tick(); err != nil {
						t.Errorf("Tick: %v", err)
					}
				case 1:
					_ = window.Snapshot()
				}
				if j%53 == 0 {
					if err := window.Reset(); err != nil {
						t.Errorf("Reset: %v", err)
					}
					sawDisabled.Store(true)
				}
				if j%29 == 0 {
					if cfg := window.Config(); cfg.Cap != 8 {
						t.Errorf("Config().Cap = %d, want 8", cfg.Cap)
					}
				}
			}
		}(w)
	}
	wg.Wait()

	if enable, _, _, _ := driver.stats(); enable == 0 {
		t.Fatalf("concurrent traffic never engaged mute")
	}
	if !sawDisabled.Load() {
		t.Fatalf("reset was never exercised")
	}
	if peak := driver.peakInFlight(); peak > 1 {
		t.Fatalf("driver calls overlapped: peak in-flight = %d", peak)
	}

	if err := window.Reset(); err != nil {
		t.Fatalf("final Reset: %v", err)
	}
	if snap := window.Snapshot(); snap.MuteActive || snap.UniqueCount != 0 {
		t.Fatalf("final reset left state behind: %+v", snap)
	}
	if _, _, _, active := driver.stats(); active {
		t.Fatalf("driver mute still active after final reset")
	}
}
