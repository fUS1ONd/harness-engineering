package main

import (
	"net/netip"
	"testing"
	"time"
)

func TestCGNATConfigAndActionParsing(t *testing.T) {
	for _, raw := range []string{"blackhole", "RST", " fin ", "delay"} {
		if _, err := ParseCGNATOverAction(raw); err != nil {
			t.Fatalf("ParseCGNATOverAction(%q): %v", raw, err)
		}
	}
	if _, err := ParseCGNATOverAction("drop"); err == nil {
		t.Fatal("ParseCGNATOverAction(drop): expected error")
	}

	valid := []CGNATConfig{
		{},
		{MaxTuples: 4, Cooldown: 5 * time.Second, OverAction: CGNATOverBlackhole},
		{MaxTuples: 2, Cooldown: 0, OverAction: CGNATOverRST},
		{MaxTuples: 2, Cooldown: time.Second, OverAction: CGNATOverDelay, OverDelay: 500 * time.Millisecond},
	}
	for _, cfg := range valid {
		if _, err := NewCGNATTable(cfg, nil); err != nil {
			t.Fatalf("NewCGNATTable(%+v): %v", cfg, err)
		}
	}

	invalid := []CGNATConfig{
		{MaxTuples: -1},
		{MaxTuples: 2, Cooldown: -time.Second},
		{MaxTuples: 2, OverAction: CGNATOverAction("invalid")},
		{MaxTuples: 2, OverAction: CGNATOverDelay, OverDelay: 0},
		{MaxTuples: 2, OverDelay: -time.Millisecond},
	}
	for _, cfg := range invalid {
		if _, err := NewCGNATTable(cfg, nil); err == nil {
			t.Fatalf("NewCGNATTable(%+v): expected error, got nil", cfg)
		}
	}
}

func TestCGNATTableActiveCooldownAndReset(t *testing.T) {
	clock := newFakeClock()
	tbl, err := NewCGNATTable(CGNATConfig{
		MaxTuples:  2,
		Cooldown:   5 * time.Second,
		OverAction: CGNATOverRST,
	}, clock)
	if err != nil {
		t.Fatalf("NewCGNATTable: %v", err)
	}

	t1 := CGNATTuple{
		SrcIP:   netip.MustParseAddr("10.0.0.2"),
		SrcPort: 40001,
		DstIP:   netip.MustParseAddr("77.88.55.242"),
		DstPort: 443,
	}
	t2 := CGNATTuple{
		SrcIP:   netip.MustParseAddr("10.0.0.2"),
		SrcPort: 40002,
		DstIP:   netip.MustParseAddr("1.1.1.1"),
		DstPort: 443,
	}
	t3 := CGNATTuple{
		SrcIP:   netip.MustParseAddr("10.0.0.2"),
		SrcPort: 40003,
		DstIP:   netip.MustParseAddr("87.240.132.78"),
		DstPort: 443,
	}

	if !tbl.Acquire(t1) || !tbl.Acquire(t2) {
		t.Fatal("expected first two tuples to acquire slots")
	}
	if tbl.Acquire(t3) {
		t.Fatal("expected 3rd tuple to be rejected while 2 slots active")
	}
	snap := tbl.Snapshot()
	if snap.ActiveTuples != 2 || snap.CooldownTuples != 0 || snap.OccupiedTuples != 2 || snap.Drops != 1 {
		t.Fatalf("unexpected snapshot after 3rd acquire: %+v", snap)
	}

	// Освобождаем t1 -> уходит в cooldown на 5s, слот всё ещё занят.
	tbl.Release(t1)
	snap = tbl.Snapshot()
	if snap.ActiveTuples != 1 || snap.CooldownTuples != 1 || snap.OccupiedTuples != 2 {
		t.Fatalf("unexpected snapshot during cooldown: %+v", snap)
	}
	if tbl.Acquire(t3) {
		t.Fatal("expected 3rd tuple to remain rejected during cooldown")
	}
	if tbl.Snapshot().Drops != 2 {
		t.Fatalf("drops = %d, want 2", tbl.Snapshot().Drops)
	}

	// Повторный Acquire того же t1 в cooldown переиспользует слот без превышения лимита.
	if !tbl.Acquire(t1) {
		t.Fatal("expected re-acquire of cooldown tuple t1 to succeed")
	}
	tbl.Release(t1)

	clock.Advance(5*time.Second - time.Nanosecond)
	if tbl.Acquire(t3) {
		t.Fatal("expected 3rd tuple to still fail 1ns before cooldown expiry")
	}

	clock.Advance(time.Nanosecond)
	snap = tbl.Snapshot()
	if snap.ActiveTuples != 1 || snap.CooldownTuples != 0 || snap.OccupiedTuples != 1 {
		t.Fatalf("expected cooldown expiry, got %+v", snap)
	}
	if !tbl.Acquire(t3) {
		t.Fatal("expected 3rd tuple to succeed after cooldown expiry")
	}

	tbl.Release(t2)
	tbl.Release(t3)
	if tbl.Snapshot().CooldownTuples != 2 {
		t.Fatalf("expected 2 tuples in cooldown before Reset, got %+v", tbl.Snapshot())
	}
	tbl.Reset()
	snap = tbl.Snapshot()
	if snap.ActiveTuples != 0 || snap.CooldownTuples != 0 || snap.OccupiedTuples != 0 || snap.Drops != 0 {
		t.Fatalf("expected clean state after Reset, got %+v", snap)
	}
}
