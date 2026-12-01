package main

import (
	"net/netip"
	"sync"
	"time"
)

type ICMPRuleDriver interface {
	EnableMute(dropRate float64) error
	DisableMute() error
}

type ICMPWindowSnapshot struct {
	Enabled         bool
	UniqueCount     int
	Cap             int
	WindowStart     time.Time
	LastForbiddenAt time.Time
	MuteActive      bool
	MuteUntil       time.Time
	Config          ICMPLimitConfig
}

type ICMPWindowOptions struct {
	Config    ICMPLimitConfig
	Clock     Clock
	IsWhiteIP func(netip.Addr) bool
	Driver    ICMPRuleDriver
}

// driverMu сериализует вызовы драйвера правил и удерживается вне mu: iptables
// может работать секундами, а Snapshot/Record не должны его ждать.
type ICMPWindow struct {
	mu       sync.Mutex
	driverMu sync.Mutex

	cfg     ICMPLimitConfig
	clock   Clock
	isWhite func(netip.Addr) bool
	driver  ICMPRuleDriver

	uniqueIPs   map[netip.Addr]struct{}
	windowStart time.Time
	lastSeen    time.Time
	muteActive  bool
	muteUntil   time.Time
	driverMuted bool

	driverRetryDelay time.Duration
	driverRetryAfter time.Time
}

func NewICMPWindow(opts ICMPWindowOptions) (*ICMPWindow, error) {
	if err := validateICMPLimit(opts.Config); err != nil {
		return nil, err
	}
	clock := opts.Clock
	if clock == nil {
		clock = systemClock{}
	}
	return &ICMPWindow{
		cfg:     opts.Config,
		clock:   clock,
		isWhite: opts.IsWhiteIP,
		driver:  opts.Driver,
	}, nil
}

func (w *ICMPWindow) Config() ICMPLimitConfig {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.cfg
}

func (w *ICMPWindow) Record(dst netip.Addr) error {
	if !dst.IsValid() {
		return nil
	}
	dst = dst.Unmap()
	if !dst.Is4() {
		return nil
	}
	if !w.cfg.Enabled() {
		return nil
	}
	if w.isWhite != nil && w.isWhite(dst) {
		return nil
	}

	w.mu.Lock()
	now := w.clock.Now()
	w.refreshLocked(now)
	if w.windowStart.IsZero() {
		w.windowStart = now
		w.uniqueIPs = make(map[netip.Addr]struct{}, w.cfg.Cap)
	}
	w.uniqueIPs[dst] = struct{}{}
	w.lastSeen = now
	if !w.muteActive && len(w.uniqueIPs) >= w.cfg.Cap {
		w.muteActive = true
		w.muteUntil = w.windowStart.Add(w.cfg.Window)
	}
	w.mu.Unlock()

	return w.syncDriver()
}

func (w *ICMPWindow) Tick() error {
	if !w.cfg.Enabled() {
		return nil
	}

	w.mu.Lock()
	w.refreshLocked(w.clock.Now())
	w.mu.Unlock()

	return w.syncDriver()
}

func (w *ICMPWindow) Snapshot() ICMPWindowSnapshot {
	w.mu.Lock()
	defer w.mu.Unlock()

	now := w.clock.Now()
	w.refreshLocked(now)
	return ICMPWindowSnapshot{
		Enabled:         w.cfg.Enabled(),
		UniqueCount:     len(w.uniqueIPs),
		Cap:             w.cfg.Cap,
		WindowStart:     w.windowStart,
		LastForbiddenAt: w.lastSeen,
		MuteActive:      w.muteActive,
		MuteUntil:       w.muteUntil,
		Config:          w.cfg,
	}
}

func (w *ICMPWindow) Reset() error {
	w.driverMu.Lock()
	defer w.driverMu.Unlock()

	w.mu.Lock()
	w.clearLocked()
	w.driverRetryAfter = time.Time{}
	w.driverRetryDelay = 0
	w.mu.Unlock()

	if w.driver == nil {
		w.mu.Lock()
		w.driverMuted = false
		w.mu.Unlock()
		return nil
	}
	if err := w.driver.DisableMute(); err != nil {
		return err
	}

	w.mu.Lock()
	w.driverMuted = false
	w.mu.Unlock()
	return nil
}

func (w *ICMPWindow) syncDriver() error {
	if w.driver == nil {
		return nil
	}

	w.driverMu.Lock()
	defer w.driverMu.Unlock()

	now := w.clock.Now()
	w.mu.Lock()
	if !w.driverRetryAfter.IsZero() && now.Before(w.driverRetryAfter) {
		w.mu.Unlock()
		return nil
	}
	want := w.muteActive
	installed := w.driverMuted
	dropRate := w.cfg.MuteDropRate
	w.mu.Unlock()

	if want == installed {
		w.mu.Lock()
		w.driverRetryAfter = time.Time{}
		w.driverRetryDelay = 0
		w.mu.Unlock()
		return nil
	}

	var err error
	if want {
		err = w.driver.EnableMute(dropRate)
	} else {
		err = w.driver.DisableMute()
	}

	w.mu.Lock()
	defer w.mu.Unlock()
	if err != nil {
		// Постоянная ошибка (например, нет CAP_NET_ADMIN) не должна превращаться
		// в вызов iptables на каждом тике: повторяем с нарастающей паузой.
		delay := w.driverRetryDelay
		if delay <= 0 {
			delay = 2 * time.Second
		} else {
			delay *= 2
		}
		if delay > 30*time.Second {
			delay = 30 * time.Second
		}
		w.driverRetryDelay = delay
		w.driverRetryAfter = now.Add(delay)
		return err
	}
	w.driverMuted = want
	w.driverRetryDelay = 0
	w.driverRetryAfter = time.Time{}
	return nil
}

func (w *ICMPWindow) refreshLocked(now time.Time) {
	if w.windowStart.IsZero() {
		return
	}
	if now.Before(w.windowStart.Add(w.cfg.Window)) && !w.quietElapsedLocked(now) {
		return
	}
	w.clearLocked()
}

func (w *ICMPWindow) quietElapsedLocked(now time.Time) bool {
	if !w.muteActive || w.cfg.QuietRecovery <= 0 || w.lastSeen.IsZero() {
		return false
	}
	return !now.Before(w.lastSeen.Add(w.cfg.QuietRecovery))
}

func (w *ICMPWindow) clearLocked() {
	w.uniqueIPs = nil
	w.windowStart = time.Time{}
	w.lastSeen = time.Time{}
	w.muteActive = false
	w.muteUntil = time.Time{}
}
