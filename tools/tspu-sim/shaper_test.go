package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"testing"
	"time"
)

func TestValidateShaperConfig(t *testing.T) {
	valid := []ShaperConfig{
		{},
		{RateBps: 1024},
		{Delay: 20 * time.Millisecond},
		{Delay: 20 * time.Millisecond, Jitter: 5 * time.Millisecond},
		{RateBps: 65536, Delay: 40 * time.Millisecond, Jitter: 15 * time.Millisecond},
	}
	for _, cfg := range valid {
		if _, err := NewShaper(cfg); err != nil {
			t.Fatalf("NewShaper(%+v) unexpected error: %v", cfg, err)
		}
	}

	invalid := []ShaperConfig{
		{RateBps: -1},
		{Delay: -time.Millisecond},
		{Jitter: -time.Millisecond},
	}
	for _, cfg := range invalid {
		if _, err := NewShaper(cfg); err == nil {
			t.Fatalf("NewShaper(%+v) expected error, got nil", cfg)
		}
	}
}

func TestShaperNextDelayAndContextCancel(t *testing.T) {
	shaper, err := NewShaper(ShaperConfig{
		Delay:  30 * time.Millisecond,
		Jitter: 10 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewShaper: %v", err)
	}
	if !shaper.Enabled() {
		t.Fatal("expected shaper to be enabled")
	}
	for i := 0; i < 64; i++ {
		d := shaper.NextDelay()
		if d < 20*time.Millisecond || d > 40*time.Millisecond {
			t.Fatalf("NextDelay() = %s, want within [20ms, 40ms]", d)
		}
	}

	jitterOnly, err := NewShaper(ShaperConfig{Jitter: 15 * time.Millisecond})
	if err != nil {
		t.Fatalf("NewShaper jitterOnly: %v", err)
	}
	for i := 0; i < 64; i++ {
		d := jitterOnly.NextDelay()
		if d < 0 || d > 15*time.Millisecond {
			t.Fatalf("jitterOnly.NextDelay() = %s, want within [0, 15ms]", d)
		}
	}

	slow, err := NewShaper(ShaperConfig{Delay: 5 * time.Second})
	if err != nil {
		t.Fatalf("NewShaper slow: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	start := time.Now()
	if err := slow.WaitLatency(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("WaitLatency error = %v, want DeadlineExceeded", err)
	}
	if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
		t.Fatalf("WaitLatency did not cancel promptly: %s", elapsed)
	}
}

func TestShaperPacerLimitsThroughputAndStopsOnCancel(t *testing.T) {
	shaper, err := NewShaper(ShaperConfig{
		RateBps: 40_000,
		Delay:   30 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewShaper: %v", err)
	}

	payload := bytes.Repeat([]byte("A"), 8000)
	var dst bytes.Buffer
	pacer := shaper.NewDirectionPacer()

	start := time.Now()
	if err := shaper.WaitLatency(context.Background()); err != nil {
		t.Fatalf("WaitLatency: %v", err)
	}
	n, err := pacer.Copy(context.Background(), &dst, bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("pacer.Copy: %v", err)
	}
	elapsed := time.Since(start)
	if n != int64(len(payload)) {
		t.Fatalf("copied %d bytes, want %d", n, len(payload))
	}
	if !bytes.Equal(dst.Bytes(), payload) {
		t.Fatal("copied payload mismatch")
	}
	// 30ms задержка + 8000 / 40000 = 200ms -> минимум ~210ms с учётом допусков таймера.
	if elapsed < 180*time.Millisecond {
		t.Fatalf("shaped transfer finished too fast: %s (want >= 180ms)", elapsed)
	}

	// Отмена контекста должна немедленно прерывать Copy.
	verySlow, err := NewShaper(ShaperConfig{RateBps: 100})
	if err != nil {
		t.Fatalf("NewShaper verySlow: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	cancelStart := time.Now()
	_, copyErr := verySlow.NewDirectionPacer().Copy(ctx, io.Discard, bytes.NewReader(bytes.Repeat([]byte("B"), 4096)))
	if !errors.Is(copyErr, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded on cancelled Copy, got %v", copyErr)
	}
	if time.Since(cancelStart) > 250*time.Millisecond {
		t.Fatalf("cancelled Copy took too long: %s", time.Since(cancelStart))
	}
}
