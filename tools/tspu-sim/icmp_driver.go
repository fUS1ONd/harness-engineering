package main

import (
	"context"
	"fmt"
	"math"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	icmpMuteSafetyLoopback = "127.0.0.0/8"
	icmpMuteSafetyEmulator = "10.0.2.0/24"

	iptablesTimeout = 10 * time.Second
)

const (
	iptablesMsgNoSuchChain    = "no chain/target/match by that name"
	iptablesMsgBadRule        = "bad rule"
	iptablesMsgNoMatchingRule = "does a matching rule exist"
	iptablesMsgChainExists    = "chain already exists"
)

type commandRunner func(name string, args ...string) error

type IptablesICMPDriver struct {
	mu     sync.Mutex
	chain  string
	iface  string
	runCmd commandRunner
}

func NewIptablesICMPDriver(chain, iface string) (*IptablesICMPDriver, error) {
	return newIptablesICMPDriver(chain, iface, execIptablesCommand)
}

func newIptablesICMPDriver(chain, iface string, runCmd commandRunner) (*IptablesICMPDriver, error) {
	if err := validateICMPChainName(chain); err != nil {
		return nil, err
	}
	if runCmd == nil {
		return nil, fmt.Errorf("icmp mute driver requires a command runner")
	}
	return &IptablesICMPDriver{chain: chain, iface: iface, runCmd: runCmd}, nil
}

func (d *IptablesICMPDriver) Chain() string { return d.chain }

func (d *IptablesICMPDriver) EnsureChain() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.ensureChainLocked()
}

func (d *IptablesICMPDriver) EnableMute(dropRate float64) error {
	if math.IsNaN(dropRate) || math.IsInf(dropRate, 0) || dropRate <= 0 || dropRate > 1 {
		return fmt.Errorf("icmp mute drop rate must be in (0, 1], got %v", dropRate)
	}

	d.mu.Lock()
	defer d.mu.Unlock()

	if err := d.ensureChainLocked(); err != nil {
		return err
	}
	if err := d.iptablesLocked("-F", d.chain); err != nil {
		return fmt.Errorf("flush icmp mute chain %s: %w", d.chain, err)
	}
	// Jump ставится до DROP-правила: сбой на любом шаге ниже не оставит
	// активного DROP в ядре при выключенной немоте.
	if err := d.ensureJumpLocked(); err != nil {
		return err
	}
	for _, prefix := range []string{icmpMuteSafetyLoopback, icmpMuteSafetyEmulator} {
		if err := d.iptablesLocked("-A", d.chain, "-s", prefix, "-j", "RETURN"); err != nil {
			return fmt.Errorf("add icmp mute safety rule for %s: %w", prefix, err)
		}
	}
	if err := d.iptablesLocked(append([]string{"-A", d.chain}, d.dropRuleLocked(dropRate)...)...); err != nil {
		return fmt.Errorf("add icmp mute drop rule: %w", err)
	}
	return nil
}

func (d *IptablesICMPDriver) DisableMute() error {
	d.mu.Lock()
	defer d.mu.Unlock()

	if err := d.iptablesLocked("-F", d.chain); err != nil {
		if isNoSuchChainErr(err) {
			return nil
		}
		return fmt.Errorf("flush icmp mute chain %s: %w", d.chain, err)
	}
	return nil
}

func (d *IptablesICMPDriver) Cleanup() error {
	d.mu.Lock()
	defer d.mu.Unlock()

	var firstErr error
	jump := d.jumpArgsLocked()
	for i := 0; i < 32; i++ {
		checkErr := d.iptablesLocked(append([]string{"-C", "INPUT"}, jump...)...)
		if checkErr != nil {
			if !isRuleMissingErr(checkErr) && firstErr == nil {
				firstErr = fmt.Errorf("check icmp mute jump: %w", checkErr)
			}
			break
		}
		if err := d.iptablesLocked(append([]string{"-D", "INPUT"}, jump...)...); err != nil {
			if firstErr == nil {
				firstErr = fmt.Errorf("remove icmp mute jump: %w", err)
			}
			break
		}
	}
	if err := d.iptablesLocked("-F", d.chain); err != nil && !isNoSuchChainErr(err) && firstErr == nil {
		firstErr = fmt.Errorf("flush icmp mute chain %s: %w", d.chain, err)
	}
	if err := d.iptablesLocked("-X", d.chain); err != nil && !isNoSuchChainErr(err) && firstErr == nil {
		firstErr = fmt.Errorf("delete icmp mute chain %s: %w", d.chain, err)
	}
	return firstErr
}

func (d *IptablesICMPDriver) ensureChainLocked() error {
	createErr := d.iptablesLocked("-N", d.chain)
	if createErr == nil {
		return nil
	}
	if isChainExistsErr(createErr) {
		return nil
	}
	return fmt.Errorf("create icmp mute chain %s: %w", d.chain, createErr)
}

func (d *IptablesICMPDriver) ensureJumpLocked() error {
	jump := d.jumpArgsLocked()
	if err := d.iptablesLocked(append([]string{"-C", "INPUT"}, jump...)...); err == nil {
		return nil
	}
	if err := d.iptablesLocked(append([]string{"-I", "INPUT", "1"}, jump...)...); err != nil {
		return fmt.Errorf("insert icmp mute jump: %w", err)
	}
	return nil
}

func (d *IptablesICMPDriver) jumpArgsLocked() []string {
	if d.iface == "" {
		return []string{"-j", d.chain}
	}
	return []string{"-i", d.iface, "-j", d.chain}
}

func (d *IptablesICMPDriver) dropRuleLocked(dropRate float64) []string {
	// Фильтруем входящие echo-reply в INPUT, а не echo-request в OUTPUT:
	// DROP в OUTPUT синхронно возвращает EPERM в sendto() для SOCK_DGRAM ICMP.
	rule := []string{"-p", "icmp", "--icmp-type", "echo-reply"}
	if dropRate >= 1.0 {
		return append(rule, "-j", "DROP")
	}
	return append(rule,
		"-m", "statistic",
		"--mode", "random",
		"--probability", strconv.FormatFloat(dropRate, 'f', -1, 64),
		"-j", "DROP",
	)
}

func (d *IptablesICMPDriver) iptablesLocked(args ...string) error {
	full := make([]string, 0, len(args)+1)
	full = append(full, "-w")
	full = append(full, args...)
	return d.runCmd("iptables", full...)
}

func iptablesErrContains(err error, needles ...string) bool {
	if err == nil {
		return false
	}
	message := strings.ToLower(err.Error())
	for _, needle := range needles {
		if strings.Contains(message, needle) {
			return true
		}
	}
	return false
}

func isNoSuchChainErr(err error) bool {
	return iptablesErrContains(err, iptablesMsgNoSuchChain)
}

func isRuleMissingErr(err error) bool {
	return iptablesErrContains(err, iptablesMsgBadRule, iptablesMsgNoMatchingRule, iptablesMsgNoSuchChain)
}

func isChainExistsErr(err error) bool {
	return iptablesErrContains(err, iptablesMsgChainExists)
}

func execIptablesCommand(name string, args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), iptablesTimeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	out, err := cmd.CombinedOutput()
	if err == nil {
		return nil
	}
	message := strings.TrimSpace(string(out))
	if message == "" {
		return fmt.Errorf("%s %s: %w", name, strings.Join(args, " "), err)
	}
	return fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, message)
}
