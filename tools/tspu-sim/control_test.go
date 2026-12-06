package main

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestValidateControlListen(t *testing.T) {
	valid := []string{"localhost:18444", "127.0.0.1:18444", "[::1]:18444"}
	for _, addr := range valid {
		t.Run("valid "+addr, func(t *testing.T) {
			if err := validateControlListen(addr); err != nil {
				t.Fatalf("validateControlListen(%q): %v", addr, err)
			}
			if err := validateControlTarget(addr); err != nil {
				t.Fatalf("validateControlTarget(%q): %v", addr, err)
			}
		})
	}

	// Серверу Go разрешает порт 0 (случайный свободный порт), клиенту --control-cmd — нет.
	for _, addr := range []string{"127.0.0.1:0", "[::1]:0"} {
		t.Run("valid listen "+addr, func(t *testing.T) {
			if err := validateControlListen(addr); err != nil {
				t.Fatalf("validateControlListen(%q): %v", addr, err)
			}
		})
	}

	invalid := []string{
		"0.0.0.0:18444",
		":18444",
		"192.168.1.5:18444",
		"example.com:18444",
		"localhost.evil:18444",
		"127.0.0.1",
		"127.0.0.1:",
		"127.0.0.1:abc",
		"127.0.0.1:70000",
		"127.0.0.1:-1",
		"[::1%lo]:18444",
		"",
	}
	for _, addr := range invalid {
		t.Run("invalid "+addr, func(t *testing.T) {
			if err := validateControlListen(addr); err == nil {
				t.Fatalf("validateControlListen(%q): expected error", addr)
			}
			if err := validateControlTarget(addr); err == nil {
				t.Fatalf("validateControlTarget(%q): expected error", addr)
			}
		})
	}
}

func TestValidateControlTargetRejectsPortZero(t *testing.T) {
	for _, addr := range []string{"127.0.0.1:0", "[::1]:0", "localhost:0"} {
		t.Run(addr, func(t *testing.T) {
			if err := validateControlListen(addr); err != nil {
				t.Fatalf("validateControlListen(%q) must allow port 0: %v", addr, err)
			}
			if err := validateControlTarget(addr); err == nil {
				t.Fatalf("validateControlTarget(%q): expected error for port 0", addr)
			}
		})
	}
}

func readControlStatus(t *testing.T, response *http.Response) controlStatus {
	t.Helper()
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(response.Body)
		t.Fatalf("unexpected status %s: %s", response.Status, body)
	}
	if got := response.Header.Get("Content-Type"); !strings.HasPrefix(got, "application/json") {
		t.Fatalf("content-type = %q, want application/json", got)
	}
	var status controlStatus
	if err := json.NewDecoder(response.Body).Decode(&status); err != nil {
		t.Fatalf("decode status: %v", err)
	}
	return status
}

func TestControlStatusReportsTCPAndICMPWindows(t *testing.T) {
	clock := newFakeClock()
	tcp := mustPenaltyBox(t, TCPLimitConfig{Cap: 2, ReactionLag: time.Second, Block: 2 * time.Second, Window: 3 * time.Second}, clock)
	driver := &fakeICMPDriver{}
	icmpWindow := mustICMPWindow(t, ICMPLimitConfig{Cap: 2, Window: 10 * time.Second, QuietRecovery: time.Second, MuteDropRate: 0.85}, clock, nil, driver)
	server := httptest.NewServer(newControlHandler(RateLimitPresetFast, tcp, icmpWindow, icmpWindow.Config()))
	defer server.Close()

	initial := readControlStatus(t, mustGet(t, server.URL+"/status"))
	if initial.Preset != string(RateLimitPresetFast) {
		t.Fatalf("preset = %q, want fast", initial.Preset)
	}
	if !initial.TCP.Enabled || initial.TCP.Count != 0 || initial.TCP.Cap != 2 {
		t.Fatalf("initial tcp = %+v", initial.TCP)
	}
	if initial.TCP.Config.ReactionLagSec != 1 || initial.TCP.Config.BlockSec != 2 || initial.TCP.Config.WindowSec != 3 {
		t.Fatalf("initial tcp config = %+v", initial.TCP.Config)
	}
	if initial.TCP.HardStart != nil || initial.TCP.HardUntil != nil {
		t.Fatalf("initial hard timers = %v/%v", initial.TCP.HardStart, initial.TCP.HardUntil)
	}
	if !initial.ICMP.Enabled || initial.ICMP.UniqueCount != 0 || initial.ICMP.Cap != 2 {
		t.Fatalf("initial icmp = %+v", initial.ICMP)
	}
	if initial.ICMP.Config.MuteDropRate != 0.85 || initial.ICMP.Config.WindowSec != 10 {
		t.Fatalf("initial icmp config = %+v", initial.ICMP.Config)
	}

	tcp.Evaluate(DecisionBlackhole)
	tcp.Evaluate(DecisionBlackhole)
	recordIPs(t, icmpWindow, "203.0.113.1", "203.0.113.2")

	scheduled := readControlStatus(t, mustGet(t, server.URL+"/status"))
	if scheduled.TCP.Count != 2 {
		t.Fatalf("tcp count = %d, want 2", scheduled.TCP.Count)
	}
	if !scheduled.TCP.HardScheduled || scheduled.TCP.HardActive {
		t.Fatalf("hard flags = scheduled:%v active:%v, want scheduled only", scheduled.TCP.HardScheduled, scheduled.TCP.HardActive)
	}
	if scheduled.TCP.HardStart == nil || scheduled.TCP.HardUntil == nil {
		t.Fatalf("hard timers missing: %v/%v", scheduled.TCP.HardStart, scheduled.TCP.HardUntil)
	}
	if !scheduled.ICMP.MuteActive || scheduled.ICMP.UniqueCount != 2 {
		t.Fatalf("icmp = %+v, want active mute with 2 unique", scheduled.ICMP)
	}
	if scheduled.ICMP.MuteUntil == nil || scheduled.ICMP.WindowStart == nil || scheduled.ICMP.LastForbiddenAt == nil {
		t.Fatalf("icmp timers missing: %+v", scheduled.ICMP)
	}

	clock.Advance(time.Second)
	active := readControlStatus(t, mustGet(t, server.URL+"/status"))
	if !active.TCP.HardActive {
		t.Fatalf("hard_active = false after reaction lag")
	}
}

func TestControlResetClearsBothWindows(t *testing.T) {
	clock := newFakeClock()
	tcp := mustPenaltyBox(t, TCPLimitConfig{Cap: 1, ReactionLag: 0, Block: time.Minute, Window: time.Minute}, clock)
	driver := &fakeICMPDriver{}
	icmpWindow := mustICMPWindow(t, ICMPLimitConfig{Cap: 1, Window: time.Minute, QuietRecovery: time.Second, MuteDropRate: 0.85}, clock, nil, driver)
	server := httptest.NewServer(newControlHandler(RateLimitPresetMTS, tcp, icmpWindow, icmpWindow.Config()))
	defer server.Close()

	tcp.Evaluate(DecisionBlackhole)
	recordIPs(t, icmpWindow, "203.0.113.1")
	if !tcp.Snapshot().HardActive {
		t.Fatalf("expected HARD to be active before reset")
	}

	response, err := http.Post(server.URL+"/reset", "application/json", nil)
	if err != nil {
		t.Fatalf("POST /reset: %v", err)
	}
	status := readControlStatus(t, response)

	if status.TCP.Count != 0 || status.TCP.HardActive || status.TCP.HardScheduled {
		t.Fatalf("tcp after reset = %+v", status.TCP)
	}
	if status.TCP.HardStart != nil || status.TCP.HardUntil != nil {
		t.Fatalf("tcp timers after reset = %v/%v", status.TCP.HardStart, status.TCP.HardUntil)
	}
	if status.ICMP.UniqueCount != 0 || status.ICMP.MuteActive {
		t.Fatalf("icmp after reset = %+v", status.ICMP)
	}
	if status.ICMP.MuteUntil != nil {
		t.Fatalf("icmp mute_until after reset = %v", status.ICMP.MuteUntil)
	}
	if _, disable, _, _ := driver.stats(); disable == 0 {
		t.Fatalf("expected DisableMute to be called on reset")
	}
}

func TestControlResetReturnsInternalErrorOnDriverFailure(t *testing.T) {
	clock := newFakeClock()
	driver := &fakeICMPDriver{failDisable: true}
	icmpWindow := mustICMPWindow(t, ICMPLimitConfig{Cap: 1, Window: time.Minute, QuietRecovery: time.Second, MuteDropRate: 0.85}, clock, nil, driver)
	server := httptest.NewServer(newControlHandler(RateLimitPresetMTS, nil, icmpWindow, icmpWindow.Config()))
	defer server.Close()

	response, err := http.Post(server.URL+"/reset", "application/json", nil)
	if err != nil {
		t.Fatalf("POST /reset: %v", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", response.StatusCode)
	}
	var payload map[string]string
	if err := json.NewDecoder(response.Body).Decode(&payload); err != nil {
		t.Fatalf("decode error payload: %v", err)
	}
	if !strings.Contains(payload["error"], "disable mute") {
		t.Fatalf("error = %q, want driver error", payload["error"])
	}
}

func TestControlMethodNotAllowed(t *testing.T) {
	server := httptest.NewServer(newControlHandler(RateLimitPresetMTS, nil, nil, ICMPLimitConfig{}))
	defer server.Close()

	response, err := http.Post(server.URL+"/status", "application/json", nil)
	if err != nil {
		t.Fatalf("POST /status: %v", err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST /status = %d, want 405", response.StatusCode)
	}
	if response.Header.Get("Allow") != http.MethodGet {
		t.Fatalf("Allow = %q, want GET", response.Header.Get("Allow"))
	}

	response, err = http.Get(server.URL + "/reset")
	if err != nil {
		t.Fatalf("GET /reset: %v", err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET /reset = %d, want 405", response.StatusCode)
	}
	if response.Header.Get("Allow") != http.MethodPost {
		t.Fatalf("Allow = %q, want POST", response.Header.Get("Allow"))
	}
}

func TestControlHandlerToleratesMissingWindows(t *testing.T) {
	server := httptest.NewServer(newControlHandler(RateLimitPresetOff, nil, nil, ICMPLimitConfig{}))
	defer server.Close()

	status := readControlStatus(t, mustGet(t, server.URL+"/status"))
	if status.Preset != string(RateLimitPresetOff) {
		t.Fatalf("preset = %q, want off", status.Preset)
	}
	if status.TCP.Enabled || status.ICMP.Enabled {
		t.Fatalf("disabled windows = tcp:%v icmp:%v", status.TCP.Enabled, status.ICMP.Enabled)
	}

	response, err := http.Post(server.URL+"/reset", "application/json", nil)
	if err != nil {
		t.Fatalf("POST /reset: %v", err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("reset status = %d, want 200", response.StatusCode)
	}
}

func TestControlStatusReportsICMPConfigWithoutWindow(t *testing.T) {
	cfg := ICMPLimitConfig{
		Cap:           0,
		Window:        45 * time.Second,
		QuietRecovery: 10 * time.Second,
		MuteDropRate:  0.85,
	}
	server := httptest.NewServer(newControlHandler(RateLimitPresetOff, nil, nil, cfg))
	defer server.Close()

	status := readControlStatus(t, mustGet(t, server.URL+"/status"))
	if status.ICMP.Enabled || status.ICMP.Cap != 0 {
		t.Fatalf("icmp window must stay disabled: %+v", status.ICMP)
	}
	if status.ICMP.Config.Cap != 0 ||
		status.ICMP.Config.WindowSec != 45 ||
		status.ICMP.Config.QuietRecoverySec != 10 ||
		status.ICMP.Config.MuteDropRate != 0.85 {
		t.Fatalf("icmp config = %+v, want the resolved config even without a window", status.ICMP.Config)
	}
}

func TestRunControlCommandAgainstHTTPServer(t *testing.T) {
	clock := newFakeClock()
	tcp := mustPenaltyBox(t, TCPLimitConfig{Cap: 2, ReactionLag: time.Second, Block: 2 * time.Second, Window: 3 * time.Second}, clock)
	server := httptest.NewServer(newControlHandler(RateLimitPresetFast, tcp, nil, ICMPLimitConfig{}))
	defer server.Close()

	body, err := runControlCommand("status", server.URL, time.Second)
	if err != nil {
		t.Fatalf("status: %v", err)
	}
	var status controlStatus
	if err := json.Unmarshal(body, &status); err != nil {
		t.Fatalf("decode status: %v", err)
	}
	if status.Preset != string(RateLimitPresetFast) || status.TCP.Cap != 2 {
		t.Fatalf("status = %+v", status)
	}

	tcp.Evaluate(DecisionBlackhole)
	body, err = runControlCommand("reset", server.URL, time.Second)
	if err != nil {
		t.Fatalf("reset: %v", err)
	}
	if err := json.Unmarshal(body, &status); err != nil {
		t.Fatalf("decode reset: %v", err)
	}
	if status.TCP.Count != 0 || status.TCP.HardScheduled {
		t.Fatalf("status after reset = %+v", status.TCP)
	}

	if _, err := runControlCommand("bogus", server.URL, time.Second); err == nil {
		t.Fatalf("expected error for unknown control command")
	}
}

func TestControlStatusReportsBlockActionAndResetCount(t *testing.T) {
	defaultServer := httptest.NewServer(newControlHandler(RateLimitPresetOff, nil, nil, ICMPLimitConfig{}))
	defer defaultServer.Close()

	defaultStatus := readControlStatus(t, mustGet(t, defaultServer.URL+"/status"))
	if defaultStatus.BlockAction != string(BlockActionBlackhole) || defaultStatus.ResetCount != 0 {
		t.Fatalf("default status = block_action:%q reset_count:%d, want blackhole/0", defaultStatus.BlockAction, defaultStatus.ResetCount)
	}

	upstream := startMockTLSUpstream(t)
	allowIPs, _ := ParseAllowIPs("87.250.250.242")
	policy, err := NewPolicyWithOptions(allowIPs, SNIPolicyIPOnly, nil, PolicyOptions{
		BlockAction: BlockActionRST,
	})
	if err != nil {
		t.Fatalf("NewPolicyWithOptions: %v", err)
	}
	proxyAddr, srv := startTestProxy(t, policy, netip.MustParseAddrPort("1.1.1.1:443"), upstream)

	controlSrv := httptest.NewServer(newControlHandlerWithOptions(controlHandlerOptions{
		Preset:      RateLimitPresetOff,
		BlockAction: policy.BlockAction(),
		Server:      srv,
	}))
	defer controlSrv.Close()

	before := readControlStatus(t, mustGet(t, controlSrv.URL+"/status"))
	if before.BlockAction != string(BlockActionRST) || before.ResetCount != 0 {
		t.Fatalf("before reset status = block_action:%q reset_count:%d, want rst/0", before.BlockAction, before.ResetCount)
	}

	conn, err := net.DialTimeout("tcp", proxyAddr, time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close()
	if _, err := conn.Write(buildClientHelloRecord(t, "a.invalid")); err != nil {
		t.Fatalf("write ClientHello: %v", err)
	}
	assertConnReset(t, conn)

	after := readControlStatus(t, mustGet(t, controlSrv.URL+"/status"))
	if after.BlockAction != string(BlockActionRST) || after.ResetCount != 1 {
		t.Fatalf("after reset status = block_action:%q reset_count:%d, want rst/1", after.BlockAction, after.ResetCount)
	}
}

func TestControlStatusReportsShaperAndCGNATAndReset(t *testing.T) {
	clock := newFakeClock()
	cgnat, err := NewCGNATTable(CGNATConfig{
		MaxTuples:  1,
		Cooldown:   5 * time.Second,
		OverAction: CGNATOverBlackhole,
	}, clock)
	if err != nil {
		t.Fatalf("NewCGNATTable: %v", err)
	}
	shaperCfg := ShaperConfig{
		RateBps: 131072,
		Delay:   40 * time.Millisecond,
		Jitter:  10 * time.Millisecond,
	}

	t1 := CGNATTuple{
		SrcIP:   netip.MustParseAddr("10.0.0.2"),
		SrcPort: 50001,
		DstIP:   netip.MustParseAddr("77.88.55.242"),
		DstPort: 443,
	}
	t2 := CGNATTuple{
		SrcIP:   netip.MustParseAddr("10.0.0.2"),
		SrcPort: 50002,
		DstIP:   netip.MustParseAddr("1.1.1.1"),
		DstPort: 443,
	}
	if !cgnat.Acquire(t1) {
		t.Fatal("Acquire(t1) failed")
	}
	if cgnat.Acquire(t2) {
		t.Fatal("Acquire(t2) expected false")
	}
	cgnat.Release(t1)

	server := httptest.NewServer(newControlHandlerWithOptions(controlHandlerOptions{
		Preset:       RateLimitPresetOff,
		ShaperConfig: shaperCfg,
		CGNAT:        cgnat,
		CGNATConfig:  cgnat.Config(),
	}))
	defer server.Close()

	st := readControlStatus(t, mustGet(t, server.URL+"/status"))
	if !st.Shaper.Enabled || st.Shaper.Config.RateBps != 131072 || st.Shaper.Config.DelaySec != 0.04 || st.Shaper.Config.JitterSec != 0.01 {
		t.Fatalf("unexpected shaper status: %+v", st.Shaper)
	}
	if !st.CGNAT.Enabled || st.CGNAT.ActiveTuples != 0 || st.CGNAT.CooldownTuples != 1 || st.CGNAT.OccupiedTuples != 1 || st.CGNAT.MaxTuples != 1 || st.CGNAT.Drops != 1 {
		t.Fatalf("unexpected cgnat status: %+v", st.CGNAT)
	}
	if st.CGNAT.Config.MaxTuples != 1 || st.CGNAT.Config.CooldownSec != 5 || st.CGNAT.Config.OverAction != string(CGNATOverBlackhole) {
		t.Fatalf("unexpected cgnat config: %+v", st.CGNAT.Config)
	}
	if st.InstantReset {
		t.Fatalf("expected instant_reset=false by default")
	}

	instantSrv := httptest.NewServer(newControlHandlerWithOptions(controlHandlerOptions{
		Preset:       RateLimitPresetOff,
		BlockAction:  BlockActionRST,
		InstantReset: true,
	}))
	defer instantSrv.Close()
	instantSt := readControlStatus(t, mustGet(t, instantSrv.URL+"/status"))
	if !instantSt.InstantReset || instantSt.BlockAction != string(BlockActionRST) {
		t.Fatalf("unexpected instant_reset status: %+v", instantSt)
	}

	resp, err := http.Post(server.URL+"/reset", "application/json", nil)
	if err != nil {
		t.Fatalf("POST /reset: %v", err)
	}
	resetSt := readControlStatus(t, resp)
	if resetSt.CGNAT.CooldownTuples != 0 || resetSt.CGNAT.OccupiedTuples != 0 || resetSt.CGNAT.Drops != 0 {
		t.Fatalf("expected cgnat cooldown & drops cleared after reset, got %+v", resetSt.CGNAT)
	}
}

func mustGet(t *testing.T, url string) *http.Response {
	t.Helper()
	response, err := http.Get(url)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	return response
}
