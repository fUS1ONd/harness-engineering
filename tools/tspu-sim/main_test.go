package main

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"
)

type stubNFLOGObserver struct {
	runFn func(ctx context.Context) error
}

func (s *stubNFLOGObserver) Run(ctx context.Context) error {
	return s.runFn(ctx)
}

func (s *stubNFLOGObserver) Close() error {
	return nil
}

type noopICMPDriver struct{}

func (noopICMPDriver) EnableMute(float64) error { return nil }
func (noopICMPDriver) DisableMute() error       { return nil }
func (noopICMPDriver) Cleanup() error           { return nil }

func TestRunFlagValidationReturnsExitCode2(t *testing.T) {
	cases := []struct {
		name string
		args []string
	}{
		{
			name: "invalid rate-limit preset",
			args: []string{"--rate-limit", "bogus"},
		},
		{
			name: "invalid tcp window shorter than block",
			args: []string{"--rate-limit", "mts", "--tcp-window", "1s"},
		},
		{
			name: "invalid icmp mute drop rate zero",
			args: []string{"--rate-limit", "mts", "--icmp-mute-drop-rate", "0"},
		},
		{
			name: "invalid icmp nflog group",
			args: []string{"--icmp-nflog-group", "70000"},
		},
		{
			name: "invalid icmp mute chain",
			args: []string{"--icmp-mute-chain", "bad chain!"},
		},
		{
			name: "invalid allow-ips",
			args: []string{"--allow-ips", "not-an-ip"},
		},
		{
			name: "invalid sni-policy",
			args: []string{"--sni-policy", "unknown"},
		},
		{
			name: "invalid block-action",
			args: []string{"--block-action", "drop"},
		},
		{
			name: "invalid negative shape-rate-bps",
			args: []string{"--shape-rate-bps", "-1"},
		},
		{
			name: "invalid negative shape-delay",
			args: []string{"--shape-delay", "-10ms"},
		},
		{
			name: "invalid negative shape-jitter",
			args: []string{"--shape-jitter", "-5ms"},
		},
		{
			name: "invalid negative cgnat-max-tuples",
			args: []string{"--cgnat-max-tuples", "-1"},
		},
		{
			name: "invalid negative cgnat-cooldown",
			args: []string{"--cgnat-cooldown", "-1s"},
		},
		{
			name: "invalid cgnat-over-action",
			args: []string{"--cgnat-over-action", "bogus"},
		},
		{
			name: "invalid cgnat-over-delay zero with delay action",
			args: []string{"--cgnat-max-tuples", "4", "--cgnat-over-action", "delay", "--cgnat-over-delay", "0"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := run(tc.args, runDeps{
				openNFLOG: func(int, func(netip.Addr)) (nflogObserver, error) {
					t.Fatal("openNFLOG must not be called on flag validation error")
					return nil, nil
				},
				newICMPDriver: func(string, string) (icmpCleanupDriver, error) {
					t.Fatal("newICMPDriver must not be called on flag validation error")
					return nil, nil
				},
			})
			if err == nil {
				t.Fatalf("expected error for args %v, got nil", tc.args)
			}
			var coded *exitCodeError
			if !errors.As(err, &coded) {
				t.Fatalf("expected *exitCodeError for args %v, got %T: %v", tc.args, err, err)
			}
			if coded.code != 2 {
				t.Fatalf("exit code = %d, want 2 (err=%v)", coded.code, err)
			}
		})
	}
}

func TestRunFailsFastOnOpenNFLOGError(t *testing.T) {
	wantErr := errors.New("operation not permitted")
	err := run(
		[]string{
			"--listen", "127.0.0.1:0",
			"--control-listen", "",
			"--rate-limit", "fast",
			"--icmp-nflog-group", "42",
		},
		runDeps{
			openNFLOG: func(group int, _ func(netip.Addr)) (nflogObserver, error) {
				if group != 42 {
					t.Fatalf("openNFLOG group = %d, want 42", group)
				}
				return nil, wantErr
			},
			newICMPDriver: func(string, string) (icmpCleanupDriver, error) {
				return noopICMPDriver{}, nil
			},
		},
	)
	if !errors.Is(err, wantErr) {
		t.Fatalf("run() error = %v, want wrapped %v", err, wantErr)
	}
	if !strings.Contains(err.Error(), "--icmp-nflog-group=0") {
		t.Fatalf("expected hint about --icmp-nflog-group=0 in error, got: %v", err)
	}
}

func TestRunCancelsAndExitsWhenObserverRunFails(t *testing.T) {
	obsErr := errors.New("netlink receive failed")
	done := make(chan error, 1)
	go func() {
		done <- run(
			[]string{
				"--listen", "127.0.0.1:0",
				"--control-listen", "",
				"--rate-limit", "fast",
				"--icmp-nflog-group", "42",
			},
			runDeps{
				openNFLOG: func(int, func(netip.Addr)) (nflogObserver, error) {
					return &stubNFLOGObserver{
						runFn: func(ctx context.Context) error {
							time.Sleep(20 * time.Millisecond)
							return obsErr
						},
					}, nil
				},
				newICMPDriver: func(string, string) (icmpCleanupDriver, error) {
					return noopICMPDriver{}, nil
				},
			},
		)
	}()

	select {
	case err := <-done:
		if !errors.Is(err, obsErr) {
			t.Fatalf("run() error = %v, want wrapped %v", err, obsErr)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("run() did not exit after observer.Run() failed")
	}
}
