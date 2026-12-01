package main

import (
	"errors"
	"math"
	"reflect"
	"strings"
	"sync"
	"testing"
)

type fakeCommandRunner struct {
	mu      sync.Mutex
	calls   [][]string
	handler func(args []string) error
}

func (r *fakeCommandRunner) run(name string, args ...string) error {
	r.mu.Lock()
	call := append([]string{name}, args...)
	r.calls = append(r.calls, call)
	handler := r.handler
	r.mu.Unlock()
	if handler == nil {
		return nil
	}
	return handler(call)
}

func (r *fakeCommandRunner) recorded() [][]string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([][]string, len(r.calls))
	copy(out, r.calls)
	return out
}

func (r *fakeCommandRunner) reset() {
	r.mu.Lock()
	r.calls = nil
	r.mu.Unlock()
}

func failOn(commands ...string) func([]string) error {
	failing := make(map[string]bool, len(commands))
	for _, command := range commands {
		failing[command] = true
	}
	return func(call []string) error {
		if failing[strings.Join(call, " ")] {
			return errors.New("command failed")
		}
		return nil
	}
}

func newTestDriver(t *testing.T, chain, iface string, runner *fakeCommandRunner) *IptablesICMPDriver {
	t.Helper()
	driver, err := newIptablesICMPDriver(chain, iface, runner.run)
	if err != nil {
		t.Fatalf("newIptablesICMPDriver: %v", err)
	}
	return driver
}

func drainCalls(runner *fakeCommandRunner) [][]string {
	calls := runner.recorded()
	runner.reset()
	return calls
}

func TestICMPDriverConstructorValidation(t *testing.T) {
	runner := &fakeCommandRunner{}
	for _, chain := range []string{"", "bad chain", strings.Repeat("A", 29)} {
		if _, err := newIptablesICMPDriver(chain, "", runner.run); err == nil {
			t.Fatalf("chain %q: expected error", chain)
		}
	}
	if _, err := newIptablesICMPDriver("VALID", "", nil); err == nil {
		t.Fatalf("nil runner: expected error")
	}
	driver := newTestDriver(t, "RUMAP_WL_ICMP_MUTE", "radio0", runner)
	if driver.Chain() != "RUMAP_WL_ICMP_MUTE" {
		t.Fatalf("Chain() = %q", driver.Chain())
	}
}

func TestICMPDriverEnsureChain(t *testing.T) {
	t.Run("creates missing chain", func(t *testing.T) {
		runner := &fakeCommandRunner{}
		driver := newTestDriver(t, "MUTE", "", runner)
		if err := driver.EnsureChain(); err != nil {
			t.Fatalf("EnsureChain: %v", err)
		}
		want := [][]string{{"iptables", "-w", "-N", "MUTE"}}
		if got := drainCalls(runner); !reflect.DeepEqual(got, want) {
			t.Fatalf("calls = %v, want %v", got, want)
		}
	})

	t.Run("accepts existing chain", func(t *testing.T) {
		runner := &fakeCommandRunner{handler: failOn("iptables -w -N MUTE")}
		driver := newTestDriver(t, "MUTE", "", runner)
		if err := driver.EnsureChain(); err != nil {
			t.Fatalf("EnsureChain: %v", err)
		}
		want := [][]string{
			{"iptables", "-w", "-N", "MUTE"},
			{"iptables", "-w", "-L", "MUTE"},
		}
		if got := drainCalls(runner); !reflect.DeepEqual(got, want) {
			t.Fatalf("calls = %v, want %v", got, want)
		}
	})

	t.Run("reports real creation errors", func(t *testing.T) {
		runner := &fakeCommandRunner{handler: failOn("iptables -w -N MUTE", "iptables -w -L MUTE")}
		driver := newTestDriver(t, "MUTE", "", runner)
		if err := driver.EnsureChain(); err == nil {
			t.Fatalf("expected error when iptables rejects chain creation")
		}
	})
}

func TestICMPDriverEnableMute(t *testing.T) {
	runner := &fakeCommandRunner{handler: failOn(
		"iptables -w -N MUTE",
		"iptables -w -C OUTPUT -o radio0 -j MUTE",
	)}
	driver := newTestDriver(t, "MUTE", "radio0", runner)

	if err := driver.EnableMute(0.85); err != nil {
		t.Fatalf("EnableMute: %v", err)
	}

	want := [][]string{
		{"iptables", "-w", "-N", "MUTE"},
		{"iptables", "-w", "-L", "MUTE"},
		{"iptables", "-w", "-F", "MUTE"},
		{"iptables", "-w", "-A", "MUTE", "-d", "127.0.0.0/8", "-j", "RETURN"},
		{"iptables", "-w", "-A", "MUTE", "-d", "10.0.2.0/24", "-j", "RETURN"},
		{"iptables", "-w", "-A", "MUTE", "-p", "icmp", "--icmp-type", "echo-request", "-m", "statistic", "--mode", "random", "--probability", "0.8500", "-j", "DROP"},
		{"iptables", "-w", "-C", "OUTPUT", "-o", "radio0", "-j", "MUTE"},
		{"iptables", "-w", "-I", "OUTPUT", "1", "-o", "radio0", "-j", "MUTE"},
	}
	if got := drainCalls(runner); !reflect.DeepEqual(got, want) {
		t.Fatalf("calls =\n%v\nwant\n%v", got, want)
	}

	if err := driver.EnableMute(0.85); err != nil {
		t.Fatalf("second EnableMute: %v", err)
	}
	calls := drainCalls(runner)
	if got := calls[len(calls)-1]; !reflect.DeepEqual(got, []string{"iptables", "-w", "-I", "OUTPUT", "1", "-o", "radio0", "-j", "MUTE"}) {
		t.Fatalf("second EnableMute did not insert a fresh jump: %v", got)
	}
}

func TestICMPDriverDropRules(t *testing.T) {
	cases := []struct {
		name     string
		rate     float64
		wantRule []string
	}{
		{
			name:     "probabilistic",
			rate:     0.5,
			wantRule: []string{"iptables", "-w", "-A", "MUTE", "-p", "icmp", "--icmp-type", "echo-request", "-m", "statistic", "--mode", "random", "--probability", "0.5000", "-j", "DROP"},
		},
		{
			name:     "full",
			rate:     1,
			wantRule: []string{"iptables", "-w", "-A", "MUTE", "-p", "icmp", "--icmp-type", "echo-request", "-j", "DROP"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			runner := &fakeCommandRunner{handler: func(call []string) error {
				if call[3] == "-C" {
					return nil
				}
				return nil
			}}
			driver := newTestDriver(t, "MUTE", "", runner)
			if err := driver.EnableMute(tc.rate); err != nil {
				t.Fatalf("EnableMute: %v", err)
			}
			calls := drainCalls(runner)
			found := false
			for _, call := range calls {
				if reflect.DeepEqual(call, tc.wantRule) {
					found = true
				}
			}
			if !found {
				t.Fatalf("drop rule %v not found in calls %v", tc.wantRule, calls)
			}
			for _, call := range calls {
				if strings.Contains(strings.Join(call, " "), "statistic") && tc.rate >= 1 {
					t.Fatalf("statistic matcher used for full drop: %v", call)
				}
			}
		})
	}
}

func TestICMPDriverEnableMuteRejectsBadRate(t *testing.T) {
	driver := newTestDriver(t, "MUTE", "", &fakeCommandRunner{})
	for _, rate := range []float64{0, -0.1, 1.0001, math.NaN(), math.Inf(1)} {
		if err := driver.EnableMute(rate); err == nil {
			t.Fatalf("rate %v: expected error", rate)
		}
	}
}

func TestICMPDriverDisableMute(t *testing.T) {
	t.Run("flushes existing chain", func(t *testing.T) {
		runner := &fakeCommandRunner{}
		driver := newTestDriver(t, "MUTE", "", runner)
		if err := driver.DisableMute(); err != nil {
			t.Fatalf("DisableMute: %v", err)
		}
		want := [][]string{
			{"iptables", "-w", "-L", "MUTE"},
			{"iptables", "-w", "-F", "MUTE"},
		}
		if got := drainCalls(runner); !reflect.DeepEqual(got, want) {
			t.Fatalf("calls = %v, want %v", got, want)
		}
	})

	t.Run("missing chain is not an error", func(t *testing.T) {
		runner := &fakeCommandRunner{handler: failOn("iptables -w -L MUTE")}
		driver := newTestDriver(t, "MUTE", "", runner)
		if err := driver.DisableMute(); err != nil {
			t.Fatalf("DisableMute: %v", err)
		}
		want := [][]string{{"iptables", "-w", "-L", "MUTE"}}
		if got := drainCalls(runner); !reflect.DeepEqual(got, want) {
			t.Fatalf("calls = %v, want %v", got, want)
		}
	})
}

func TestICMPDriverCleanup(t *testing.T) {
	t.Run("removes jump and chain", func(t *testing.T) {
		runner := &fakeCommandRunner{handler: failOn("iptables -w -C OUTPUT -o radio0 -j MUTE")}
		driver := newTestDriver(t, "MUTE", "radio0", runner)
		if err := driver.Cleanup(); err != nil {
			t.Fatalf("Cleanup: %v", err)
		}
		want := [][]string{
			{"iptables", "-w", "-C", "OUTPUT", "-o", "radio0", "-j", "MUTE"},
			{"iptables", "-w", "-L", "MUTE"},
			{"iptables", "-w", "-F", "MUTE"},
			{"iptables", "-w", "-X", "MUTE"},
		}
		if got := drainCalls(runner); !reflect.DeepEqual(got, want) {
			t.Fatalf("calls = %v, want %v", got, want)
		}
	})

	t.Run("removes duplicated jumps before deleting chain", func(t *testing.T) {
		var mu sync.Mutex
		checks := 0
		runner := &fakeCommandRunner{handler: func(call []string) error {
			joined := strings.Join(call, " ")
			if joined == "iptables -w -C OUTPUT -o radio0 -j MUTE" {
				mu.Lock()
				defer mu.Unlock()
				checks++
				if checks <= 2 {
					return nil
				}
				return errors.New("jump not found")
			}
			return nil
		}}
		driver := newTestDriver(t, "MUTE", "radio0", runner)
		if err := driver.Cleanup(); err != nil {
			t.Fatalf("Cleanup: %v", err)
		}
		want := [][]string{
			{"iptables", "-w", "-C", "OUTPUT", "-o", "radio0", "-j", "MUTE"},
			{"iptables", "-w", "-D", "OUTPUT", "-o", "radio0", "-j", "MUTE"},
			{"iptables", "-w", "-C", "OUTPUT", "-o", "radio0", "-j", "MUTE"},
			{"iptables", "-w", "-D", "OUTPUT", "-o", "radio0", "-j", "MUTE"},
			{"iptables", "-w", "-C", "OUTPUT", "-o", "radio0", "-j", "MUTE"},
			{"iptables", "-w", "-L", "MUTE"},
			{"iptables", "-w", "-F", "MUTE"},
			{"iptables", "-w", "-X", "MUTE"},
		}
		if got := drainCalls(runner); !reflect.DeepEqual(got, want) {
			t.Fatalf("calls = %v, want %v", got, want)
		}
	})

	t.Run("missing jump and chain is a no-op", func(t *testing.T) {
		runner := &fakeCommandRunner{handler: failOn(
			"iptables -w -C OUTPUT -o radio0 -j MUTE",
			"iptables -w -L MUTE",
		)}
		driver := newTestDriver(t, "MUTE", "radio0", runner)
		if err := driver.Cleanup(); err != nil {
			t.Fatalf("Cleanup: %v", err)
		}
		want := [][]string{
			{"iptables", "-w", "-C", "OUTPUT", "-o", "radio0", "-j", "MUTE"},
			{"iptables", "-w", "-L", "MUTE"},
		}
		if got := drainCalls(runner); !reflect.DeepEqual(got, want) {
			t.Fatalf("calls = %v, want %v", got, want)
		}
	})

	t.Run("jump without interface", func(t *testing.T) {
		runner := &fakeCommandRunner{handler: failOn("iptables -w -C OUTPUT -j MUTE")}
		driver := newTestDriver(t, "MUTE", "", runner)
		if err := driver.Cleanup(); err != nil {
			t.Fatalf("Cleanup: %v", err)
		}
		want := [][]string{
			{"iptables", "-w", "-C", "OUTPUT", "-j", "MUTE"},
			{"iptables", "-w", "-L", "MUTE"},
			{"iptables", "-w", "-F", "MUTE"},
			{"iptables", "-w", "-X", "MUTE"},
		}
		if got := drainCalls(runner); !reflect.DeepEqual(got, want) {
			t.Fatalf("calls = %v, want %v", got, want)
		}
	})
}

func TestICMPDriverDoesNotTouchForeignChains(t *testing.T) {
	runner := &fakeCommandRunner{}
	driver := newTestDriver(t, "MUTE", "radio0", runner)
	if err := driver.EnableMute(0.85); err != nil {
		t.Fatalf("EnableMute: %v", err)
	}
	if err := driver.DisableMute(); err != nil {
		t.Fatalf("DisableMute: %v", err)
	}
	if err := driver.Cleanup(); err != nil {
		t.Fatalf("Cleanup: %v", err)
	}
	for _, call := range drainCalls(runner) {
		joined := strings.Join(call, " ")
		if strings.Contains(joined, "RUMAP_WL_NAT") || strings.Contains(joined, "RUMAP_WL ") {
			t.Fatalf("driver touched foreign chain: %s", joined)
		}
	}
}
