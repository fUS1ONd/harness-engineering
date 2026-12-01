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

func respondOn(responses map[string]error) func([]string) error {
	return func(call []string) error {
		return responses[strings.Join(call, " ")]
	}
}

func errChainExists() error {
	return errors.New("iptables: Chain already exists.")
}

func errNoSuchChain() error {
	return errors.New("iptables: No chain/target/match by that name.")
}

func errBadRule() error {
	return errors.New(`iptables: Bad rule (does a matching rule exist in that chain?).`)
}

func errPermissionDenied() error {
	return errors.New(`iptables v1.8.9 (nf_tables): Permission denied (you must be root)`)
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

func hasCall(calls [][]string, want ...string) bool {
	for _, call := range calls {
		if reflect.DeepEqual(call, want) {
			return true
		}
	}
	return false
}

func callIndex(calls [][]string, want ...string) int {
	for i, call := range calls {
		if reflect.DeepEqual(call, want) {
			return i
		}
	}
	return -1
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
		runner := &fakeCommandRunner{handler: respondOn(map[string]error{
			"iptables -w -N MUTE": errChainExists(),
		})}
		driver := newTestDriver(t, "MUTE", "", runner)
		if err := driver.EnsureChain(); err != nil {
			t.Fatalf("EnsureChain: %v", err)
		}
		want := [][]string{{"iptables", "-w", "-N", "MUTE"}}
		if got := drainCalls(runner); !reflect.DeepEqual(got, want) {
			t.Fatalf("calls = %v, want %v", got, want)
		}
	})

	t.Run("reports real creation errors", func(t *testing.T) {
		runner := &fakeCommandRunner{handler: respondOn(map[string]error{
			"iptables -w -N MUTE": errPermissionDenied(),
		})}
		driver := newTestDriver(t, "MUTE", "", runner)
		err := driver.EnsureChain()
		if err == nil {
			t.Fatalf("expected error when iptables rejects chain creation")
		}
		if !strings.Contains(strings.ToLower(err.Error()), "permission denied") {
			t.Fatalf("error lost the iptables cause: %v", err)
		}
	})
}

func TestICMPDriverEnableMute(t *testing.T) {
	runner := &fakeCommandRunner{handler: respondOn(map[string]error{
		"iptables -w -N MUTE":                     errChainExists(),
		"iptables -w -C OUTPUT -o radio0 -j MUTE": errBadRule(),
	})}
	driver := newTestDriver(t, "MUTE", "radio0", runner)

	if err := driver.EnableMute(0.85); err != nil {
		t.Fatalf("EnableMute: %v", err)
	}

	want := [][]string{
		{"iptables", "-w", "-N", "MUTE"},
		{"iptables", "-w", "-F", "MUTE"},
		{"iptables", "-w", "-C", "OUTPUT", "-o", "radio0", "-j", "MUTE"},
		{"iptables", "-w", "-I", "OUTPUT", "1", "-o", "radio0", "-j", "MUTE"},
		{"iptables", "-w", "-A", "MUTE", "-d", "127.0.0.0/8", "-j", "RETURN"},
		{"iptables", "-w", "-A", "MUTE", "-d", "10.0.2.0/24", "-j", "RETURN"},
		{"iptables", "-w", "-A", "MUTE", "-p", "icmp", "--icmp-type", "echo-request", "-m", "statistic", "--mode", "random", "--probability", "0.85", "-j", "DROP"},
	}
	if got := drainCalls(runner); !reflect.DeepEqual(got, want) {
		t.Fatalf("calls =\n%v\nwant\n%v", got, want)
	}

	if err := driver.EnableMute(0.85); err != nil {
		t.Fatalf("second EnableMute: %v", err)
	}
	if calls := drainCalls(runner); !hasCall(calls, "iptables", "-w", "-I", "OUTPUT", "1", "-o", "radio0", "-j", "MUTE") {
		t.Fatalf("second EnableMute did not insert a fresh jump: %v", calls)
	}
}

func TestICMPDriverEnableMuteReportsRealErrors(t *testing.T) {
	t.Run("chain creation", func(t *testing.T) {
		runner := &fakeCommandRunner{handler: respondOn(map[string]error{
			"iptables -w -N MUTE": errPermissionDenied(),
		})}
		driver := newTestDriver(t, "MUTE", "", runner)
		if err := driver.EnableMute(0.5); err == nil {
			t.Fatalf("expected permission error from chain creation")
		}
		if calls := drainCalls(runner); len(calls) != 1 {
			t.Fatalf("driver continued after a real chain creation error: %v", calls)
		}
	})

	t.Run("jump insertion", func(t *testing.T) {
		runner := &fakeCommandRunner{handler: respondOn(map[string]error{
			"iptables -w -C OUTPUT -j MUTE":   errBadRule(),
			"iptables -w -I OUTPUT 1 -j MUTE": errPermissionDenied(),
		})}
		driver := newTestDriver(t, "MUTE", "", runner)
		if err := driver.EnableMute(0.5); err == nil {
			t.Fatalf("expected permission error from jump insertion")
		}
		calls := drainCalls(runner)
		for _, call := range calls {
			if len(call) > 2 && call[2] == "-A" {
				t.Fatalf("drop rule was installed after a failed jump: %v", calls)
			}
		}
	})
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
			wantRule: []string{"iptables", "-w", "-A", "MUTE", "-p", "icmp", "--icmp-type", "echo-request", "-m", "statistic", "--mode", "random", "--probability", "0.5", "-j", "DROP"},
		},
		{
			name:     "small positive rate keeps precision",
			rate:     0.00001,
			wantRule: []string{"iptables", "-w", "-A", "MUTE", "-p", "icmp", "--icmp-type", "echo-request", "-m", "statistic", "--mode", "random", "--probability", "0.00001", "-j", "DROP"},
		},
		{
			name:     "full",
			rate:     1,
			wantRule: []string{"iptables", "-w", "-A", "MUTE", "-p", "icmp", "--icmp-type", "echo-request", "-j", "DROP"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			runner := &fakeCommandRunner{}
			driver := newTestDriver(t, "MUTE", "", runner)
			if err := driver.EnableMute(tc.rate); err != nil {
				t.Fatalf("EnableMute: %v", err)
			}
			calls := drainCalls(runner)
			dropIdx := callIndex(calls, tc.wantRule...)
			if dropIdx < 0 {
				t.Fatalf("drop rule %v not found in calls %v", tc.wantRule, calls)
			}
			jumpIdx := callIndex(calls, "iptables", "-w", "-I", "OUTPUT", "1", "-j", "MUTE")
			if jumpIdx < 0 {
				jumpIdx = callIndex(calls, "iptables", "-w", "-C", "OUTPUT", "-j", "MUTE")
			}
			if jumpIdx < 0 || jumpIdx > dropIdx {
				t.Fatalf("jump must be installed before the DROP rule: jump=%d drop=%d calls=%v", jumpIdx, dropIdx, calls)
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
		want := [][]string{{"iptables", "-w", "-F", "MUTE"}}
		if got := drainCalls(runner); !reflect.DeepEqual(got, want) {
			t.Fatalf("calls = %v, want %v", got, want)
		}
	})

	t.Run("missing chain is not an error", func(t *testing.T) {
		runner := &fakeCommandRunner{handler: respondOn(map[string]error{
			"iptables -w -F MUTE": errNoSuchChain(),
		})}
		driver := newTestDriver(t, "MUTE", "", runner)
		if err := driver.DisableMute(); err != nil {
			t.Fatalf("DisableMute: %v", err)
		}
	})

	t.Run("propagates real errors", func(t *testing.T) {
		runner := &fakeCommandRunner{handler: respondOn(map[string]error{
			"iptables -w -F MUTE": errPermissionDenied(),
		})}
		driver := newTestDriver(t, "MUTE", "", runner)
		err := driver.DisableMute()
		if err == nil {
			t.Fatalf("permission error was swallowed")
		}
		if !strings.Contains(strings.ToLower(err.Error()), "permission denied") {
			t.Fatalf("error lost the iptables cause: %v", err)
		}
	})
}

func TestICMPDriverCleanup(t *testing.T) {
	t.Run("removes jump and chain", func(t *testing.T) {
		runner := &fakeCommandRunner{handler: respondOn(map[string]error{
			"iptables -w -C OUTPUT -o radio0 -j MUTE": errBadRule(),
		})}
		driver := newTestDriver(t, "MUTE", "radio0", runner)
		if err := driver.Cleanup(); err != nil {
			t.Fatalf("Cleanup: %v", err)
		}
		want := [][]string{
			{"iptables", "-w", "-C", "OUTPUT", "-o", "radio0", "-j", "MUTE"},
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
				return errBadRule()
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
			{"iptables", "-w", "-F", "MUTE"},
			{"iptables", "-w", "-X", "MUTE"},
		}
		if got := drainCalls(runner); !reflect.DeepEqual(got, want) {
			t.Fatalf("calls = %v, want %v", got, want)
		}
	})

	t.Run("missing jump and chain is a no-op", func(t *testing.T) {
		runner := &fakeCommandRunner{handler: respondOn(map[string]error{
			"iptables -w -C OUTPUT -o radio0 -j MUTE": errBadRule(),
			"iptables -w -F MUTE":                     errNoSuchChain(),
			"iptables -w -X MUTE":                     errNoSuchChain(),
		})}
		driver := newTestDriver(t, "MUTE", "radio0", runner)
		if err := driver.Cleanup(); err != nil {
			t.Fatalf("Cleanup: %v", err)
		}
		want := [][]string{
			{"iptables", "-w", "-C", "OUTPUT", "-o", "radio0", "-j", "MUTE"},
			{"iptables", "-w", "-F", "MUTE"},
			{"iptables", "-w", "-X", "MUTE"},
		}
		if got := drainCalls(runner); !reflect.DeepEqual(got, want) {
			t.Fatalf("calls = %v, want %v", got, want)
		}
	})

	t.Run("jump without interface", func(t *testing.T) {
		runner := &fakeCommandRunner{handler: respondOn(map[string]error{
			"iptables -w -C OUTPUT -j MUTE": errBadRule(),
		})}
		driver := newTestDriver(t, "MUTE", "", runner)
		if err := driver.Cleanup(); err != nil {
			t.Fatalf("Cleanup: %v", err)
		}
		want := [][]string{
			{"iptables", "-w", "-C", "OUTPUT", "-j", "MUTE"},
			{"iptables", "-w", "-F", "MUTE"},
			{"iptables", "-w", "-X", "MUTE"},
		}
		if got := drainCalls(runner); !reflect.DeepEqual(got, want) {
			t.Fatalf("calls = %v, want %v", got, want)
		}
	})

	t.Run("propagates real jump check error", func(t *testing.T) {
		runner := &fakeCommandRunner{handler: respondOn(map[string]error{
			"iptables -w -C OUTPUT -o radio0 -j MUTE": errPermissionDenied(),
		})}
		driver := newTestDriver(t, "MUTE", "radio0", runner)
		err := driver.Cleanup()
		if err == nil {
			t.Fatalf("permission error from jump check was swallowed")
		}
		if !strings.Contains(strings.ToLower(err.Error()), "permission denied") {
			t.Fatalf("error lost the iptables cause: %v", err)
		}
	})

	t.Run("propagates real jump delete error", func(t *testing.T) {
		runner := &fakeCommandRunner{handler: respondOn(map[string]error{
			"iptables -w -D OUTPUT -o radio0 -j MUTE": errPermissionDenied(),
		})}
		driver := newTestDriver(t, "MUTE", "radio0", runner)
		err := driver.Cleanup()
		if err == nil {
			t.Fatalf("permission error from jump delete was swallowed")
		}
		if !strings.Contains(strings.ToLower(err.Error()), "permission denied") {
			t.Fatalf("error lost the iptables cause: %v", err)
		}
	})

	t.Run("propagates real chain delete error", func(t *testing.T) {
		runner := &fakeCommandRunner{handler: respondOn(map[string]error{
			"iptables -w -C OUTPUT -o radio0 -j MUTE": errBadRule(),
			"iptables -w -X MUTE":                     errPermissionDenied(),
		})}
		driver := newTestDriver(t, "MUTE", "radio0", runner)
		err := driver.Cleanup()
		if err == nil {
			t.Fatalf("permission error from chain delete was swallowed")
		}
		if !strings.Contains(strings.ToLower(err.Error()), "permission denied") {
			t.Fatalf("error lost the iptables cause: %v", err)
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
