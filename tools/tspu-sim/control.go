package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

const (
	defaultControlListen     = "127.0.0.1:18444"
	controlReadHeaderTimeout = 5 * time.Second
	controlReadTimeout       = 10 * time.Second
	controlWriteTimeout      = 10 * time.Second
	controlShutdownTimeout   = 5 * time.Second
	controlCommandTimeout    = 5 * time.Second
)

func validateControlListen(addr string) error {
	return validateControlAddr(addr, false)
}

func validateControlTarget(addr string) error {
	return validateControlAddr(addr, true)
}

func validateControlAddr(addr string, rejectPortZero bool) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid control listen address %q: %w", addr, err)
	}
	if host == "" {
		return fmt.Errorf("invalid control listen address %q: host is required (use 127.0.0.1 or %s)", addr, "::1")
	}
	portNumber, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return fmt.Errorf("invalid control listen address %q: port %q must be a decimal number in 0..65535", addr, port)
	}
	if rejectPortZero && portNumber == 0 {
		return fmt.Errorf("invalid control listen address %q: port 0 is not allowed for --control-cmd", addr)
	}
	if strings.EqualFold(host, "localhost") {
		return nil
	}
	parsed, err := netip.ParseAddr(host)
	if err != nil {
		return fmt.Errorf("invalid control listen address %q: %w", addr, err)
	}
	if parsed.Zone() != "" {
		return fmt.Errorf("invalid control listen address %q: IPv6 zone is not supported", addr)
	}
	if !parsed.IsLoopback() {
		return fmt.Errorf("control listen address %q must be loopback only (127.0.0.1 or ::1)", addr)
	}
	return nil
}

type controlTCPConfig struct {
	Cap            int     `json:"cap"`
	ReactionLagSec float64 `json:"reaction_lag_sec"`
	BlockSec       float64 `json:"block_sec"`
	WindowSec      float64 `json:"window_sec"`
}

type controlICMPConfig struct {
	Cap              int     `json:"cap"`
	WindowSec        float64 `json:"window_sec"`
	QuietRecoverySec float64 `json:"quiet_recovery_sec"`
	MuteDropRate     float64 `json:"mute_drop_rate"`
}

type controlTCPStatus struct {
	Enabled       bool             `json:"enabled"`
	Count         int              `json:"count"`
	Cap           int              `json:"cap"`
	HardActive    bool             `json:"hard_active"`
	HardScheduled bool             `json:"hard_scheduled"`
	HardStart     *time.Time       `json:"hard_start"`
	HardUntil     *time.Time       `json:"hard_until"`
	Config        controlTCPConfig `json:"config"`
}

type controlICMPStatus struct {
	Enabled         bool              `json:"enabled"`
	UniqueCount     int               `json:"unique_count"`
	Cap             int               `json:"cap"`
	MuteActive      bool              `json:"mute_active"`
	MuteUntil       *time.Time        `json:"mute_until"`
	WindowStart     *time.Time        `json:"window_start"`
	LastForbiddenAt *time.Time        `json:"last_forbidden_at"`
	Config          controlICMPConfig `json:"config"`
}

type controlShaperConfig struct {
	RateBps   int64   `json:"rate_bps"`
	DelaySec  float64 `json:"delay_sec"`
	JitterSec float64 `json:"jitter_sec"`
}

type controlShaperStatus struct {
	Enabled bool                `json:"enabled"`
	Config  controlShaperConfig `json:"config"`
}

type controlCGNATConfig struct {
	MaxTuples    int     `json:"max_tuples"`
	CooldownSec  float64 `json:"cooldown_sec"`
	OverAction   string  `json:"over_action"`
	OverDelaySec float64 `json:"over_delay_sec"`
}

type controlCGNATStatus struct {
	Enabled        bool               `json:"enabled"`
	ActiveTuples   int                `json:"active_tuples"`
	CooldownTuples int                `json:"cooldown_tuples"`
	OccupiedTuples int                `json:"occupied_tuples"`
	MaxTuples      int                `json:"max_tuples"`
	Drops          int64              `json:"drops"`
	Config         controlCGNATConfig `json:"config"`
}

type controlStatus struct {
	Preset       string              `json:"preset"`
	BlockAction  string              `json:"block_action"`
	InstantReset bool                `json:"instant_reset"`
	ResetCount   int64               `json:"reset_count"`
	TCP          controlTCPStatus    `json:"tcp"`
	ICMP         controlICMPStatus   `json:"icmp"`
	Shaper       controlShaperStatus `json:"shaper"`
	CGNAT        controlCGNATStatus  `json:"cgnat"`
}

func timePointer(value time.Time) *time.Time {
	if value.IsZero() {
		return nil
	}
	return &value
}

type controlHandlerOptions struct {
	Preset       RateLimitPreset
	BlockAction  BlockAction
	InstantReset bool
	Server       *Server
	TCP          *TCPPenaltyBox
	ICMP         *ICMPWindow
	ICMPConfig   ICMPLimitConfig
	ShaperConfig ShaperConfig
	CGNAT        *CGNATTable
	CGNATConfig  CGNATConfig
}

type controlHandler struct {
	preset       string
	blockAction  string
	instantReset bool
	server       *Server
	tcp          *TCPPenaltyBox
	icmp         *ICMPWindow
	icmpConfig   ICMPLimitConfig
	shaperConfig ShaperConfig
	cgnat        *CGNATTable
	cgnatConfig  CGNATConfig
}

func newControlHandler(preset RateLimitPreset, tcp *TCPPenaltyBox, icmp *ICMPWindow, icmpConfig ICMPLimitConfig) http.Handler {
	return newControlHandlerWithOptions(controlHandlerOptions{
		Preset:     preset,
		TCP:        tcp,
		ICMP:       icmp,
		ICMPConfig: icmpConfig,
	})
}

func newControlHandlerWithOptions(opts controlHandlerOptions) http.Handler {
	blockAction := opts.BlockAction
	if blockAction == "" {
		blockAction = BlockActionBlackhole
	}
	cgnatCfg := opts.CGNATConfig
	if cgnatCfg.OverAction == "" {
		cgnatCfg.OverAction = CGNATOverBlackhole
	}
	return &controlHandler{
		preset:       string(opts.Preset),
		blockAction:  string(blockAction),
		instantReset: opts.InstantReset,
		server:       opts.Server,
		tcp:          opts.TCP,
		icmp:         opts.ICMP,
		icmpConfig:   opts.ICMPConfig,
		shaperConfig: opts.ShaperConfig,
		cgnat:        opts.CGNAT,
		cgnatConfig:  cgnatCfg,
	}
}

func (h *controlHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/status":
		if r.Method != http.MethodGet {
			methodNotAllowed(w, http.MethodGet)
			return
		}
		writeControlJSON(w, http.StatusOK, h.snapshot())
	case "/reset":
		if r.Method != http.MethodPost {
			methodNotAllowed(w, http.MethodPost)
			return
		}
		if err := h.reset(); err != nil {
			writeControlJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeControlJSON(w, http.StatusOK, h.snapshot())
	default:
		writeControlJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
	}
}

func (h *controlHandler) reset() error {
	if h.tcp != nil {
		h.tcp.Reset()
	}
	if h.icmp != nil {
		if err := h.icmp.Reset(); err != nil {
			return fmt.Errorf("reset icmp window: %w", err)
		}
	}
	if h.cgnat != nil {
		h.cgnat.Reset()
	}
	return nil
}

func (h *controlHandler) snapshot() controlStatus {
	var resetCount int64
	if h.server != nil {
		resetCount = h.server.ResetConns()
	}
	status := controlStatus{
		Preset:       h.preset,
		BlockAction:  h.blockAction,
		InstantReset: h.instantReset,
		ResetCount:   resetCount,
		TCP: controlTCPStatus{
			Config: controlTCPConfig{},
		},
		ICMP: controlICMPStatus{
			Config: controlICMPConfig{},
		},
		Shaper: controlShaperStatus{
			Enabled: h.shaperConfig.Enabled(),
			Config: controlShaperConfig{
				RateBps:   h.shaperConfig.RateBps,
				DelaySec:  h.shaperConfig.Delay.Seconds(),
				JitterSec: h.shaperConfig.Jitter.Seconds(),
			},
		},
		CGNAT: controlCGNATStatus{
			Config: controlCGNATConfig{
				MaxTuples:    h.cgnatConfig.MaxTuples,
				CooldownSec:  h.cgnatConfig.Cooldown.Seconds(),
				OverAction:   string(h.cgnatConfig.OverAction),
				OverDelaySec: h.cgnatConfig.OverDelay.Seconds(),
			},
		},
	}
	if h.tcp != nil {
		cfg := h.tcp.Config()
		snap := h.tcp.Snapshot()
		status.TCP = controlTCPStatus{
			Enabled:       snap.Enabled,
			Count:         snap.Entries,
			Cap:           snap.Cap,
			HardActive:    snap.HardActive,
			HardScheduled: snap.HardScheduled,
			HardStart:     timePointer(snap.HardStart),
			HardUntil:     timePointer(snap.HardUntil),
			Config: controlTCPConfig{
				Cap:            cfg.Cap,
				ReactionLagSec: cfg.ReactionLag.Seconds(),
				BlockSec:       cfg.Block.Seconds(),
				WindowSec:      cfg.Window.Seconds(),
			},
		}
	}
	if h.icmp != nil {
		snap := h.icmp.Snapshot()
		status.ICMP = controlICMPStatus{
			Enabled:         snap.Enabled,
			UniqueCount:     snap.UniqueCount,
			Cap:             snap.Cap,
			MuteActive:      snap.MuteActive,
			MuteUntil:       timePointer(snap.MuteUntil),
			WindowStart:     timePointer(snap.WindowStart),
			LastForbiddenAt: timePointer(snap.LastForbiddenAt),
			Config: controlICMPConfig{
				Cap:              snap.Config.Cap,
				WindowSec:        snap.Config.Window.Seconds(),
				QuietRecoverySec: snap.Config.QuietRecovery.Seconds(),
				MuteDropRate:     snap.Config.MuteDropRate,
			},
		}
	} else {
		// Окно не создаётся при --icmp-cap 0, но конфиг всё равно отдаём как есть.
		status.ICMP.Config = controlICMPConfig{
			Cap:              h.icmpConfig.Cap,
			WindowSec:        h.icmpConfig.Window.Seconds(),
			QuietRecoverySec: h.icmpConfig.QuietRecovery.Seconds(),
			MuteDropRate:     h.icmpConfig.MuteDropRate,
		}
	}
	if h.cgnat != nil {
		snap := h.cgnat.Snapshot()
		status.CGNAT = controlCGNATStatus{
			Enabled:        snap.Enabled,
			ActiveTuples:   snap.ActiveTuples,
			CooldownTuples: snap.CooldownTuples,
			OccupiedTuples: snap.OccupiedTuples,
			MaxTuples:      snap.MaxTuples,
			Drops:          snap.Drops,
			Config: controlCGNATConfig{
				MaxTuples:    snap.Config.MaxTuples,
				CooldownSec:  snap.Config.Cooldown.Seconds(),
				OverAction:   string(snap.Config.OverAction),
				OverDelaySec: snap.Config.OverDelay.Seconds(),
			},
		}
	}
	return status
}

func methodNotAllowed(w http.ResponseWriter, allowed string) {
	w.Header().Set("Allow", allowed)
	writeControlJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
}

func writeControlJSON(w http.ResponseWriter, code int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(payload)
}

func controlBaseURL(listenAddr string) string {
	return "http://" + listenAddr
}

func runControlCommand(kind, baseURL string, timeout time.Duration) ([]byte, error) {
	var method, path string
	switch kind {
	case "status":
		method, path = http.MethodGet, "/status"
	case "reset":
		method, path = http.MethodPost, "/reset"
	default:
		return nil, fmt.Errorf("invalid control command %q: expected status or reset", kind)
	}
	client := &http.Client{Timeout: timeout}
	req, err := http.NewRequest(method, strings.TrimRight(baseURL, "/")+path, nil)
	if err != nil {
		return nil, fmt.Errorf("build control request: %w", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("control %s request: %w", kind, err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("read control %s response: %w", kind, err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("control %s failed: %s: %s", kind, resp.Status, strings.TrimSpace(string(body)))
	}
	return body, nil
}
