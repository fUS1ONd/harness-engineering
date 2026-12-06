#!/usr/bin/env python3
"""Unit-тесты программной эмуляции БС на Android-стенде (без реального adb/эмулятора)."""

from __future__ import annotations

import hashlib
import io
import json
import shlex
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from app_verify.android import CommandResult
from app_verify.cli import run_cli
from app_verify.core import StandError
from app_verify.net_emulation import (
    BLOCK_ACTIONS,
    CGNAT_CAP_MARKER_CHAIN,
    CGNAT_OVER_ACTIONS,
    CHAIN_NAME,
    CgnatCapOptions,
    DEFAULT_BLOCK_ACTION,
    DEFAULT_CGNAT_COOLDOWN,
    DEFAULT_CGNAT_MAX_TUPLES,
    DEFAULT_CGNAT_OVER_ACTION,
    DEFAULT_CGNAT_OVER_DELAY,
    DEFAULT_CGNAT_SHAPE_DELAY,
    DEFAULT_CGNAT_SHAPE_JITTER,
    DEFAULT_CGNAT_SHAPE_RATE_BPS,
    DEFAULT_CONTROL_IPS,
    DEFAULT_HALF_BS_PREFIXES,
    DEFAULT_RATE_LIMIT_PRESET,
    DEFAULT_WHITELISTED_IPS,
    HALF_BS_MARKER_CHAIN,
    ICMP_MUTE_CHAIN,
    IN_CHAIN_NAME,
    IN_STAGING_CHAIN,
    NAT_CHAIN_NAME,
    NAT_STAGING_CHAIN,
    PROFILES,
    NetEmulationClient,
    PROBE_CHAIN,
    PROFILES,
    RATE_LIMIT_PRESETS,
    STAGING_CHAIN,
    TLS_RESET_MARKER_CHAIN,
    TSPU_SIM_CONTROL_PORT,
    TSPU_SIM_ICMP_NFLOG_GROUP,
    TSPU_SIM_PORT,
    TSPU_SIM_REMOTE_BIN,
    TSPU_SIM_REMOTE_LOG,
    TSPU_SIM_REMOTE_PID,
    TSPU_SIM_SO_MARK,
    UNREACHABLE_ROUTE_PROTO,
    YOTA_RST_MARKER_CHAIN,
    RateLimitOptions,
    TspuSimStatus,
    allowed_ips,
    build_input_rules,
    build_nat_rules,
    build_profile_rules,
    build_tspu_sim_args,
    build_unreachable_cidrs,
    default_rate_limit_preset_for_profile,
    detect_profile,
    extract_allowed_ips,
    extract_allowed_ips_from_unreachable_routes,
    map_android_arch_to_goarch,
    normalize_allow_ips,
    normalize_allow_sni,
    normalize_block_action,
    normalize_cgnat_cap_options,
    normalize_cgnat_over_action,
    normalize_profile,
    normalize_rate_limit_options,
    normalize_rate_limit_preset,
    normalize_sni_policy,
    parse_cell_routing_table,
    parse_connectivity,
    parse_tspu_sim_block_action,
    parse_tspu_sim_cgnat_cap,
    parse_tspu_sim_cmdline,
    parse_tspu_sim_control_listen,
    parse_tspu_sim_instant_reset,
    parse_unreachable_routes,
    query_tspu_sim_status,
    reset_buckets,
    validate_cell_interface,
)

CELL_BLOCK = """  NetworkAgentInfo{network{100} lp{{...}} nc{[ Transports: CELLULAR Capabilities: INTERNET&NOT_RESTRICTED&TRUSTED&NOT_VPN&VALIDATED&NOT_ROAMING&FOREGROUND] LinkAddresses: [10.0.0.2/24] ]}
    InterfaceName: rmnet_data0
    LinkAddresses: [10.0.0.2/24]
  }
"""

WIFI_BLOCK = """  NetworkAgentInfo{network{101} lp{{...}} nc{[ Transports: WIFI Capabilities: INTERNET&TRUSTED&NOT_VPN&VALIDATED&FOREGROUND ]}
    InterfaceName: wlan0
    LinkAddresses: [192.168.1.20/24]
  }
"""

VPN_BLOCK = """  NetworkAgentInfo{network{102} lp{{...}} nc{[ Transports: VPN Capabilities: INTERNET&TRUSTED&VALIDATED&FOREGROUND ]}
    InterfaceName: tun0
    UnderlyingNetworks: [100, 101]
  }
"""


def _connectivity(*blocks: str) -> str:
    return "Active default network: 100\nCurrent Networks:\n" + "".join(blocks)


CELL_ONLY = _connectivity(CELL_BLOCK)
CELL_WIFI_VPN = _connectivity(CELL_BLOCK, WIFI_BLOCK, VPN_BLOCK)


def _ok(text: str = "") -> CommandResult:
    return CommandResult(returncode=0, stdout=text.encode(), stderr=b"")


def _fail(message: str = "error") -> CommandResult:
    return CommandResult(returncode=1, stdout=b"", stderr=message.encode())


def _format_iptables_s_rule(rule: list[str]) -> str:
    """Форматирует правило в каноническом виде реального `iptables -S` на Android."""
    formatted: list[str] = []
    idx = 0
    while idx < len(rule):
        token = rule[idx]
        if token in ("-d", "-s") and idx + 1 < len(rule):
            dest = rule[idx + 1]
            if "/" not in dest:
                dest = f"{dest}/32"
            formatted.extend([token, dest])
            idx += 2
            continue
        if token == "-p" and idx + 1 < len(rule):
            proto = rule[idx + 1]
            formatted.extend(["-p", proto, "-m", proto])
            idx += 2
            continue
        if token == "--icmp-type" and idx + 1 < len(rule):
            raw_type = rule[idx + 1]
            icmp_type = (
                "8"
                if raw_type == "echo-request"
                else ("0" if raw_type == "echo-reply" else raw_type)
            )
            formatted.extend(["--icmp-type", icmp_type])
            idx += 2
            continue
        formatted.append(token)
        idx += 1
    return " ".join(formatted)


def _rule_lines(rules: list[list[str]], chain: str = CHAIN_NAME) -> list[str]:
    return [f"-A {chain} " + _format_iptables_s_rule(rule) for rule in rules]


class _FakeAdb:
    """Мини-симулятор `adb`, `iptables` (`filter` + `nat`), `go build` и `tspu-sim`."""

    def __init__(
        self,
        *,
        connectivity: str = CELL_ONLY,
        wifi_on: bool = True,
        uid: str = "0",
        xt_reject_supported: bool = True,
        ip_rule_output: str | None = None,
        ip_route_output: str | None = None,
        unreachable_routes: list[tuple[str, str | None]] | None = None,
        fail_ip_route_add_at: int | None = None,
        stubborn_unreachable_routes: bool = False,
        chain_rules: list[list[str]] | None = None,
        output_rules: list[list[str]] | None = None,
        in_chain_rules: list[list[str]] | None = None,
        input_rules: list[list[str]] | None = None,
        nat_chain_rules: list[list[str]] | None = None,
        nat_output_rules: list[list[str]] | None = None,
        uname_m: str | None = "x86_64",
        cpu_abi: str | None = "x86_64",
        built_binary_bytes: bytes = b"fake-tspu-sim-elf-binary",
        remote_binary_bytes: bytes | None = None,
        tspu_sim_pid: int | None = None,
        tspu_sim_cmdline: list[str] | bytes | None = None,
        tspu_sim_crash_on_start: bool = False,
        tspu_sim_unkillable: bool = False,
        tspu_sim_log: str = "",
        go_build_error: str | None = None,
        control_status: dict[str, Any] | None = None,
        reset_status: dict[str, Any] | None = None,
        control_error: str | None = None,
        control_ready_after: int = 0,
        tspu_sim_crash_after_ready_checks: int | None = None,
    ) -> None:
        self.connectivity = connectivity
        self.wifi_on = wifi_on
        self.uid = uid
        self.xt_reject_supported = xt_reject_supported
        self.ip_rule_output = ip_rule_output
        self.ip_route_output = ip_route_output
        self.unreachable_routes: list[tuple[str, str | None]] = list(
            unreachable_routes or []
        )
        self.fail_ip_route_add_at = fail_ip_route_add_at
        self.stubborn_unreachable_routes = stubborn_unreachable_routes
        self._ip_route_add_count = 0
        self.ip_route_calls: list[list[str]] = []
        self.uname_m = uname_m
        self.cpu_abi = cpu_abi
        self.built_binary_bytes = built_binary_bytes
        self.tspu_sim_crash_on_start = tspu_sim_crash_on_start
        self.tspu_sim_unkillable = tspu_sim_unkillable
        self.tspu_sim_log = tspu_sim_log
        self.go_build_error = go_build_error
        self.control_status = control_status
        self.reset_status = reset_status
        self.control_error = control_error
        self.control_ready_after = control_ready_after
        self.tspu_sim_crash_after_ready_checks = tspu_sim_crash_after_ready_checks
        self._control_status_attempts = 0
        self.control_calls: list[str] = []
        self.control_listens: list[str] = []

        self.chains: dict[str, list[list[str]]] = {}
        if chain_rules is not None:
            self.chains[CHAIN_NAME] = [list(rule) for rule in chain_rules]
        if in_chain_rules is not None:
            self.chains[IN_CHAIN_NAME] = [list(rule) for rule in in_chain_rules]
        self.output_rules: list[list[str]] = [list(rule) for rule in output_rules or []]
        self.input_rules: list[list[str]] = [list(rule) for rule in input_rules or []]

        self.nat_chains: dict[str, list[list[str]]] = {}
        if nat_chain_rules is not None:
            self.nat_chains[NAT_CHAIN_NAME] = [list(rule) for rule in nat_chain_rules]
        self.nat_output_rules: list[list[str]] = [
            list(rule) for rule in nat_output_rules or []
        ]

        self.remote_files: dict[str, bytes] = {}
        if remote_binary_bytes is not None:
            self.remote_files[TSPU_SIM_REMOTE_BIN] = remote_binary_bytes
        self.tspu_sim_pid: int | None = tspu_sim_pid
        self.tspu_sim_running: bool = tspu_sim_pid is not None
        if tspu_sim_pid is not None:
            self.remote_files[TSPU_SIM_REMOTE_PID] = f"{tspu_sim_pid}\n".encode()
            if tspu_sim_cmdline is None:
                self.tspu_sim_cmdline: list[str] | bytes | None = build_tspu_sim_args(
                    allow_ips=DEFAULT_WHITELISTED_IPS,
                    cell_interface="rmnet_data0",
                )
            else:
                self.tspu_sim_cmdline = (
                    tspu_sim_cmdline
                    if isinstance(tspu_sim_cmdline, bytes)
                    else list(tspu_sim_cmdline)
                )
        else:
            self.tspu_sim_cmdline = None
        self._next_pid = (tspu_sim_pid or 4000) + 1

        self.calls: list[list[str]] = []
        self.iptables_calls: list[list[str]] = []
        self.svc_calls: list[str] = []
        self.devices: list[str | None] = []
        self.effective_history: list[list[list[list[str]]]] = []
        self.go_build_calls: list[tuple[list[str], dict[str, str] | None]] = []
        self.push_calls: list[tuple[str, str]] = []
        self.chmod_calls: list[tuple[str, str]] = []
        self.mv_calls: list[tuple[str, str]] = []
        self.tspu_sim_launches: list[list[str]] = []
        self.stop_scripts: list[str] = []
        self.killed_pids: list[int] = []
        self.pkill_calls: int = 0

    def run(self, args, *, timeout=None, input_bytes=None, env=None) -> CommandResult:
        self.calls.append(list(args))
        if Path(args[0]).name == "go":
            return self._handle_go(list(args), env=env)

        rest = list(args[1:])
        device: str | None = None
        if rest[:1] == ["-s"]:
            device = rest[1]
            rest = rest[2:]
        self.devices.append(device)

        if rest == ["root"]:
            return _ok("restarting adbd as root\n")
        if rest == ["wait-for-device"]:
            return _ok()
        if rest[:1] == ["push"] and len(rest) == 3:
            local_path, remote_path = rest[1], rest[2]
            if remote_path == TSPU_SIM_REMOTE_BIN and self.tspu_sim_running:
                return _fail(
                    f"adb: error: failed to copy '{local_path}' to '{remote_path}': "
                    "remote couldn't create file: Text file busy"
                )
            self.push_calls.append((local_path, remote_path))
            self.remote_files[remote_path] = Path(local_path).read_bytes()
            return _ok("1 file pushed.\n")
        if not rest or rest[0] != "shell":
            return _fail(f"unexpected adb invocation: {rest}")

        remote = shlex.split(rest[1]) if len(rest) > 1 else []
        if remote[:1] == [TSPU_SIM_REMOTE_BIN] and "--control-cmd" in remote:
            return self._handle_control_command(remote)
        if remote == ["dumpsys", "connectivity"]:
            return _ok(self.connectivity)
        if remote == ["settings", "get", "global", "wifi_on"]:
            return _ok("1" if self.wifi_on else "0")
        if remote == ["id", "-u"]:
            return _ok(self.uid)
        if remote == ["uname", "-m"]:
            if self.uname_m is None:
                return _fail("uname: not found")
            return _ok(f"{self.uname_m}\n")
        if remote == ["getprop", "ro.product.cpu.abi"]:
            if self.cpu_abi is None:
                return _fail("getprop failed")
            return _ok(f"{self.cpu_abi}\n")
        if remote[:1] == ["sha256sum"] and len(remote) == 2:
            data = self.remote_files.get(remote[1])
            if data is None:
                return _fail(f"sha256sum: {remote[1]}: No such file or directory")
            digest = hashlib.sha256(data).hexdigest()
            return _ok(f"{digest}  {remote[1]}\n")
        if remote[:1] == ["chmod"] and len(remote) == 3:
            self.chmod_calls.append((remote[1], remote[2]))
            return _ok()
        if remote[:2] == ["mv", "-f"] and len(remote) == 4:
            src, dst = remote[2], remote[3]
            if src not in self.remote_files:
                return _fail(f"mv: {src}: No such file or directory")
            self.mv_calls.append((src, dst))
            self.remote_files[dst] = self.remote_files.pop(src)
            return _ok()
        if remote[:1] == ["cat"] and len(remote) == 2:
            if remote[1] == TSPU_SIM_REMOTE_LOG:
                return _ok(self.tspu_sim_log)
            data = self.remote_files.get(remote[1])
            if data is None:
                return _fail(f"cat: {remote[1]}: No such file or directory")
            return _ok(data.decode("utf-8", errors="replace"))
        if remote == ["pgrep", "-x", "tspu-sim"]:
            if self.tspu_sim_running and self.tspu_sim_pid is not None:
                return _ok(f"{self.tspu_sim_pid}\n")
            return _fail("")
        if remote[:1] == ["rm"] and remote[1:2] == ["-f"]:
            for target in remote[2:]:
                self.remote_files.pop(target, None)
            return _ok()
        if remote[:1] == ["kill"] and len(remote) == 3 and remote[1] == "-0":
            pid = int(remote[2])
            if self.tspu_sim_running and self.tspu_sim_pid == pid:
                return _ok()
            return _fail("kill: No such process")
        if remote[:1] == ["kill"] and len(remote) == 2:
            pid = int(remote[1])
            self.killed_pids.append(pid)
            if self.tspu_sim_pid == pid:
                self.tspu_sim_running = False
            return _ok()
        if remote == ["pkill", "-x", "tspu-sim"]:
            self.pkill_calls += 1
            was_running = self.tspu_sim_running
            self.tspu_sim_running = False
            return _ok() if was_running else _fail("")
        if remote[:2] == ["sh", "-c"] and len(remote) == 3:
            return self._handle_shell_script(remote[2])
        if remote[:2] == ["svc", "wifi"]:
            action = remote[2]
            self.svc_calls.append(action)
            self.wifi_on = action == "enable"
            return _ok()
        if remote and remote[0] == "iptables":
            return self._iptables(remote[1:])
        if remote == ["ip", "rule", "show"]:
            if self.ip_rule_output is not None:
                return _ok(self.ip_rule_output)
            return _ok(
                "0:\tfrom all lookup local\n"
                "13000:\tfrom all fwmark 0x10064/0x1ffff iif lo lookup rmnet_data0\n"
                "14000:\tfrom all oif rmnet_data0 lookup rmnet_data0\n"
                "21000:\tfrom all fwmark 0x0/0xffff lookup main\n"
                "32000:\tfrom all unreachable\n"
            )
        if remote[:2] == ["ip", "route"]:
            return self._ip_route(remote[2:])
        return _fail(f"unexpected shell invocation: {remote}")

    def _ip_route(self, argv: list[str]) -> CommandResult:
        self.ip_route_calls.append(list(argv))
        if argv == ["show", "table", "all"]:
            lines: list[str] = []
            if self.ip_route_output:
                lines.extend(self.ip_route_output.splitlines())
            for cidr, table in self.unreachable_routes:
                if table is not None:
                    lines.append(
                        f"unreachable {cidr} proto {UNREACHABLE_ROUTE_PROTO} table {table}"
                    )
                else:
                    lines.append(f"unreachable {cidr} proto {UNREACHABLE_ROUTE_PROTO}")
            return _ok("\n".join(lines) + ("\n" if lines else ""))

        if len(argv) >= 3 and argv[0] in ("add", "replace") and argv[1] == "unreachable":
            self._ip_route_add_count += 1
            if (
                self.fail_ip_route_add_at is not None
                and self._ip_route_add_count >= self.fail_ip_route_add_at
            ):
                return _fail("RTNETLINK answers: Invalid argument")
            cidr = argv[2]
            rest = argv[3:]
            proto = (
                rest[rest.index("proto") + 1]
                if "proto" in rest and rest.index("proto") + 1 < len(rest)
                else None
            )
            if proto != UNREACHABLE_ROUTE_PROTO:
                return _fail(f"missing expected proto {UNREACHABLE_ROUTE_PROTO}: {argv}")
            table: str | None = (
                rest[rest.index("table") + 1]
                if "table" in rest and rest.index("table") + 1 < len(rest)
                else None
            )
            entry = (cidr, table)
            if argv[0] == "add":
                if entry in self.unreachable_routes:
                    return _fail("RTNETLINK answers: File exists")
                self.unreachable_routes.append(entry)
            else:
                if entry not in self.unreachable_routes:
                    self.unreachable_routes.append(entry)
            return _ok()

        if len(argv) >= 3 and argv[0] == "del" and argv[1] == "unreachable":
            if self.stubborn_unreachable_routes:
                return _fail("RTNETLINK answers: Operation not permitted")
            cidr = argv[2]
            rest = argv[3:]
            proto = (
                rest[rest.index("proto") + 1]
                if "proto" in rest and rest.index("proto") + 1 < len(rest)
                else None
            )
            if proto != UNREACHABLE_ROUTE_PROTO:
                return _fail(f"missing expected proto {UNREACHABLE_ROUTE_PROTO}: {argv}")
            table = (
                rest[rest.index("table") + 1]
                if "table" in rest and rest.index("table") + 1 < len(rest)
                else None
            )
            entry = (cidr, table)
            if entry not in self.unreachable_routes:
                return _fail("RTNETLINK answers: No such process")
            self.unreachable_routes.remove(entry)
            return _ok()

        return _fail(f"unexpected ip route invocation: {argv}")

    def _handle_control_command(self, argv: list[str]) -> CommandResult:
        mode = argv[argv.index("--control-cmd") + 1]
        self.control_calls.append(mode)
        self.control_listens.append(argv[argv.index("--control-listen") + 1])
        if self.control_error is not None:
            return _fail(self.control_error)
        if mode == "status":
            self._control_status_attempts += 1
            if (
                self.tspu_sim_crash_after_ready_checks is not None
                and self._control_status_attempts >= self.tspu_sim_crash_after_ready_checks
            ):
                self.tspu_sim_running = False
                self.tspu_sim_cmdline = None
                return _fail("tspu-sim: control endpoint is unavailable")
            if self._control_status_attempts <= self.control_ready_after:
                return _fail("tspu-sim: connection refused")
        payload = self.reset_status if mode == "reset" and self.reset_status is not None else self.control_status
        if payload is None:
            if self.tspu_sim_running:
                payload = {"preset": DEFAULT_RATE_LIMIT_PRESET, "tcp": {}, "icmp": {}}
            else:
                return _fail("tspu-sim: control endpoint is unavailable")
        return _ok(json.dumps(payload))

    def _handle_go(
        self, args: list[str], *, env: dict[str, str] | None
    ) -> CommandResult:
        self.go_build_calls.append((args, dict(env) if env is not None else None))
        if self.go_build_error is not None:
            return _fail(self.go_build_error)
        if "-o" in args:
            out_path = Path(args[args.index("-o") + 1])
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_bytes(self.built_binary_bytes)
        return _ok()

    def _handle_shell_script(self, script: str) -> CommandResult:
        tr_prefix = "tr '\\0' '\\n' < /proc/"
        if script.startswith(tr_prefix) and script.endswith("/cmdline"):
            pid_str = script[len(tr_prefix) : -len("/cmdline")]
            if (
                pid_str.isdigit()
                and self.tspu_sim_running
                and self.tspu_sim_pid == int(pid_str)
                and self.tspu_sim_cmdline is not None
            ):
                raw = (
                    self.tspu_sim_cmdline
                    if isinstance(self.tspu_sim_cmdline, bytes)
                    else b"\x00".join(
                        arg.encode("utf-8") for arg in self.tspu_sim_cmdline
                    )
                    + b"\x00"
                )
                return CommandResult(
                    returncode=0, stdout=raw.replace(b"\x00", b"\n"), stderr=b""
                )
            return _fail(
                f"sh: can't open /proc/{pid_str}/cmdline: No such file or directory"
            )
        if script.startswith("pkill -x tspu-sim"):
            self.stop_scripts.append(script)
            self.pkill_calls += 1
            if not self.tspu_sim_unkillable:
                self.tspu_sim_running = False
                self.tspu_sim_cmdline = None
            self.remote_files.pop(TSPU_SIM_REMOTE_PID, None)
            return _ok()
        prefix = "nohup "
        if not script.startswith(prefix) or " </dev/null" not in script:
            return _fail(f"unexpected sh -c script: {script}")
        cmd_part = script[len(prefix) : script.index(" </dev/null")]
        launched_argv = shlex.split(cmd_part)
        self.tspu_sim_launches.append(launched_argv)
        pid = self._next_pid
        self._next_pid += 1
        self.tspu_sim_pid = pid
        self.tspu_sim_running = not self.tspu_sim_crash_on_start
        self.tspu_sim_cmdline = launched_argv if self.tspu_sim_running else None
        self._control_status_attempts = 0
        self.remote_files[TSPU_SIM_REMOTE_PID] = f"{pid}\n".encode()
        return _ok(f"{pid}\n")

    def _iptables(self, argv: list[str]) -> CommandResult:
        self.iptables_calls.append(list(argv))
        if argv[:1] == ["-w"]:
            if len(argv) < 2:
                return _fail("iptables: option -w requires an argument")
            argv = argv[2:] if argv[1].isdigit() else argv[1:]
        table = "filter"
        if argv[:1] == ["-t"]:
            if len(argv) < 2:
                return _fail("iptables: option -t requires an argument")
            table = argv[1]
            argv = argv[2:]
        result = self._iptables_command(argv, table=table)
        if table == "filter" and argv[:1] != ["-S"]:
            self.effective_history.append(self.effective_cell_rules())
        return result

    def _table_state(
        self, table: str
    ) -> tuple[dict[str, list[list[str]]], list[list[str]]]:
        if table == "nat":
            return self.nat_chains, self.nat_output_rules
        return self.chains, self.output_rules

    def effective_cell_rules(self) -> list[list[list[str]]]:
        """Цепочки, которые реально фильтруют трафик через OUTPUT, в порядке прыжков."""
        return [
            [list(rule) for rule in self.chains[jump[-1]]]
            for jump in self.output_rules
            if jump[-1] in self.chains
        ]

    def _iptables_command(self, argv: list[str], *, table: str = "filter") -> CommandResult:
        chains, output_rules = self._table_state(table)
        hook_rules: dict[str, list[list[str]]] = {"OUTPUT": output_rules}
        if table == "filter":
            hook_rules["INPUT"] = self.input_rules

        if argv[:1] == ["-S"]:
            target = argv[1]
            if target in hook_rules:
                lines = [f"-P {target} ACCEPT"]
                lines.extend(
                    f"-A {target} " + _format_iptables_s_rule(rule)
                    for rule in hook_rules[target]
                )
                return _ok("\n".join(lines) + "\n")
            chain = chains.get(target)
            if chain is None:
                return _fail("iptables: No chain/target/match by that name.")
            lines = [f"-N {target}"]
            lines.extend(
                f"-A {target} " + _format_iptables_s_rule(rule) for rule in chain
            )
            return _ok("\n".join(lines) + "\n")

        if argv[:1] == ["-N"]:
            name = argv[1]
            if name in chains:
                return _fail("iptables: Chain already exists.")
            chains[name] = []
            return _ok()

        if argv[:1] == ["-A"]:
            name = argv[1]
            if name not in chains:
                return _fail("iptables: No chain/target/match by that name.")
            if "-j" in argv:
                jump_idx = argv.index("-j")
                if jump_idx + 1 < len(argv) and argv[jump_idx + 1] == "REJECT":
                    if not self.xt_reject_supported:
                        return _fail("iptables: No chain/target/match by that name.")
            chains[name].append(list(argv[2:]))
            return _ok()

        if argv[:1] == ["-I"]:
            if argv[1] not in hook_rules or argv[2] != "1":
                return _fail("unsupported insert")
            if argv[-1] not in chains:
                return _fail("iptables: No chain/target/match by that name.")
            hook_rules[argv[1]].insert(0, list(argv[3:]))
            return _ok()

        if argv[:1] == ["-R"]:
            if argv[1] not in hook_rules:
                return _fail("unsupported replace")
            rules_list = hook_rules[argv[1]]
            index = int(argv[2]) - 1
            if not 0 <= index < len(rules_list):
                return _fail("iptables: Index of replacement too big.")
            if argv[-1] not in chains:
                return _fail("iptables: No chain/target/match by that name.")
            rules_list[index] = list(argv[3:])
            return _ok()

        if argv[:1] == ["-D"]:
            target = argv[1]
            rule = list(argv[2:])
            if target in hook_rules:
                rules_list = hook_rules[target]
                raw_target = " ".join(rule)
                for idx, existing in enumerate(rules_list):
                    if existing == rule or _format_iptables_s_rule(existing) == raw_target:
                        rules_list.pop(idx)
                        return _ok()
                return _fail("iptables: No chain/target/match by that name.")
            chain = chains.get(target)
            if chain is None or rule not in chain:
                return _fail("iptables: No chain/target/match by that name.")
            chain.remove(rule)
            return _ok()

        if argv[:1] == ["-F"]:
            chain = chains.get(argv[1])
            if chain is None:
                return _fail("iptables: No chain/target/match by that name.")
            chain.clear()
            return _ok()

        if argv[:1] == ["-X"]:
            name = argv[1]
            if name not in chains:
                return _fail("iptables: No chain/target/match by that name.")
            if chains[name]:
                return _fail("iptables: Directory not empty.")
            if any(
                rule[-1] == name
                for rules_list in hook_rules.values()
                for rule in rules_list
            ):
                return _fail("iptables: Too many links.")
            del chains[name]
            return _ok()

        return _fail(f"unexpected iptables invocation: {argv}")

    def jumps_to_chain(self) -> list[list[str]]:
        return [rule for rule in self.output_rules if rule[-1] == CHAIN_NAME]

    def jumps_to_in_chain(self) -> list[list[str]]:
        return [rule for rule in self.input_rules if rule[-1] == IN_CHAIN_NAME]

    def jumps_to_nat_chain(self) -> list[list[str]]:
        return [rule for rule in self.nat_output_rules if rule[-1] == NAT_CHAIN_NAME]


class _ClientTestMixin:
    def setUp(self) -> None:
        super().setUp()  # type: ignore[misc]
        self._cache_tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._cache_tmp.cleanup)  # type: ignore[attr-defined]
        self.cache_dir = Path(self._cache_tmp.name)

    def _client(self, fake: _FakeAdb, **kwargs: Any) -> NetEmulationClient:
        return NetEmulationClient(
            adb_bin="/fake/adb",
            go_bin=kwargs.pop("go_bin", "/fake/go"),
            runner=fake,
            device=kwargs.pop("device", "127.0.0.1:15565"),
            tspu_sim_cache_dir=kwargs.pop("tspu_sim_cache_dir", self.cache_dir),
            **kwargs,
        )


class ParseConnectivityTests(unittest.TestCase):
    def test_api34_detects_cellular_wifi_and_vpn(self) -> None:
        snapshot = parse_connectivity(CELL_WIFI_VPN)

        self.assertEqual(snapshot.cell_interface, "rmnet_data0")
        self.assertTrue(snapshot.cellular_connected)
        self.assertTrue(snapshot.wifi_connected)
        self.assertEqual(snapshot.wifi_interface, "wlan0")
        self.assertTrue(snapshot.vpn_active)
        self.assertEqual(snapshot.vpn_interface, "tun0")

    def test_without_wifi_and_vpn_reports_only_cellular(self) -> None:
        snapshot = parse_connectivity(CELL_ONLY)

        self.assertEqual(snapshot.cell_interface, "rmnet_data0")
        self.assertTrue(snapshot.cellular_connected)
        self.assertFalse(snapshot.wifi_connected)
        self.assertIsNone(snapshot.wifi_interface)
        self.assertFalse(snapshot.vpn_active)
        self.assertIsNone(snapshot.vpn_interface)

    def test_not_vpn_capability_does_not_trigger_vpn(self) -> None:
        snapshot = parse_connectivity(CELL_ONLY)
        self.assertFalse(snapshot.vpn_active)

    def test_vpn_without_interface_name_falls_back_to_tun_regex(self) -> None:
        block = """  NetworkAgentInfo{network{102} nc{[ Transports: VPN Capabilities: INTERNET ]}
    UnderlyingNetworks: [100]
    VpnTransportInfo iface: tun0
"""
        snapshot = parse_connectivity(_connectivity(CELL_BLOCK, block))
        self.assertTrue(snapshot.vpn_active)
        self.assertEqual(snapshot.vpn_interface, "tun0")

    def test_historical_tun0_in_event_log_does_not_trigger_vpn(self) -> None:
        text = (
            CELL_ONLY
            + "\nEvents:\n"
            + "  2026-11-26T08:00:00.000 - NetworkAgentInfo[VPN] interface tun0 disconnected\n"
        )
        snapshot = parse_connectivity(text)
        self.assertFalse(snapshot.vpn_active)
        self.assertIsNone(snapshot.vpn_interface)

    def test_mobile_type_without_transports_still_detected(self) -> None:
        block = """  NetworkAgentInfo{network{100} nc{[ type: MOBILE[LTE] Capabilities: INTERNET ]}
    InterfaceName: radio0
"""
        snapshot = parse_connectivity(_connectivity(block))
        self.assertTrue(snapshot.cellular_connected)
        self.assertEqual(snapshot.cell_interface, "radio0")

    def test_parse_connectivity_extracts_vpn_owner_uid(self) -> None:
        vpn_with_uid = (
            "  NetworkAgentInfo{network{103} lp{{InterfaceName: tun0}} "
            "nc{[ Transports: VPN Capabilities: INTERNET OwnerUid: 10192 ]}}\n"
        )
        self.assertEqual(parse_connectivity(_connectivity(CELL_BLOCK, vpn_with_uid)).vpn_owner_uid, 10192)
        self.assertIsNone(parse_connectivity(CELL_WIFI_VPN).vpn_owner_uid)
        vpn_invalid_uid = (
            "  NetworkAgentInfo{network{103} lp{{InterfaceName: tun0}} "
            "nc{[ Transports: VPN Capabilities: INTERNET OwnerUid: -1 ]}}\n"
        )
        self.assertIsNone(parse_connectivity(_connectivity(CELL_BLOCK, vpn_invalid_uid)).vpn_owner_uid)


class RoutingParsingTests(unittest.TestCase):
    def test_parse_cell_routing_table_prefers_ip_rule_and_falls_back_to_ip_route(self) -> None:
        ip_rule_named = (
            "0:\tfrom all lookup local\n"
            "10500:\tfrom all oif rmnet_data0 uidrange 0-0 lookup rmnet_data0\n"
            "14000:\tfrom all oif rmnet_data0 lookup rmnet_data0\n"
            "21000:\tfrom all fwmark 0x0/0xffff lookup main\n"
        )
        self.assertEqual(
            parse_cell_routing_table(ip_rule_named, "", cell_interface="rmnet_data0"),
            "rmnet_data0",
        )

        ip_rule_numeric = (
            "0:\tfrom all lookup local\n"
            "14000:\tfrom all oif rmnet_data0 lookup 1004\n"
            "14000:\tfrom all oif wlan0 lookup 1005\n"
        )
        self.assertEqual(
            parse_cell_routing_table(ip_rule_numeric, "", cell_interface="rmnet_data0"),
            "1004",
        )

        ip_route_only = (
            "local 127.0.0.0/8 dev lo table local proto kernel scope host src 127.0.0.1\n"
            "default via 192.168.1.1 dev wlan0 table 1005 proto static\n"
            "10.0.0.0/24 dev rmnet_data0 table 1004 proto kernel scope link\n"
            "default via 10.0.0.1 dev rmnet_data0 table 1004 proto static\n"
        )
        self.assertEqual(
            parse_cell_routing_table("", ip_route_only, cell_interface="rmnet_data0"),
            "1004",
        )

        ip_rule_fwmark = (
            "13000:\tfrom all fwmark 0x10064/0x1ffff iif lo lookup rmnet_data0\n"
        )
        self.assertEqual(
            parse_cell_routing_table(ip_rule_fwmark, "", cell_interface="rmnet_data0"),
            "rmnet_data0",
        )

    def test_parse_cell_routing_table_handles_empty_or_weird_output_safely(self) -> None:
        self.assertIsNone(parse_cell_routing_table("", "", cell_interface="rmnet_data0"))
        self.assertIsNone(
            parse_cell_routing_table(
                "0: from all lookup local\n"
                "14000: from all oif rmnet_data0 lookup\n"
                "14001: from all oif rmnet_data0 lookup bad;table\n"
                "32000: from all unreachable\n",
                "unreachable default dev lo table unspec\n",
                cell_interface="rmnet_data0",
            )
        )

    def test_parse_unreachable_routes_extracts_ipv4_routes_and_ignores_noise(self) -> None:
        output = (
            "default via 10.0.2.2 dev rmnet_data0 table rmnet_data0 proto static\n"
            f"unreachable 0.0.0.0/1 proto {UNREACHABLE_ROUTE_PROTO} table rmnet_data0\n"
            f"unreachable 0.0.0.0/1 table rmnet_data0 proto {UNREACHABLE_ROUTE_PROTO}\n"
            f"unreachable 1.2.3.4 table 1004 proto {UNREACHABLE_ROUTE_PROTO}\n"
            f"unreachable 8.8.8.0/24 proto {UNREACHABLE_ROUTE_PROTO}\n"
            "unreachable 10.99.0.0/16 table rmnet_data0 proto static\n"
            "unreachable 172.16.0.0/12 table rmnet_data0\n"
            "unreachable default dev lo table unspec\n"
            "unreachable fe80::/64 dev lo table local proto kernel\n"
            f"unreachable 10.0.0.0/8 table local proto {UNREACHABLE_ROUTE_PROTO}\n"
            f"unreachable not-an-ip proto {UNREACHABLE_ROUTE_PROTO} table rmnet_data0\n"
        )
        self.assertEqual(
            parse_unreachable_routes(output),
            (
                ("0.0.0.0/1", "rmnet_data0"),
                ("1.2.3.4/32", "1004"),
                ("8.8.8.0/24", None),
            ),
        )
        self.assertEqual(parse_unreachable_routes(""), ())


class CellInterfaceValidationTests(unittest.TestCase):
    def test_rejects_loopback_wifi_and_vpn_interfaces(self) -> None:
        for name in ("lo", "wlan0", "tun0", "tun1", "wlan1"):
            with self.subTest(name=name), self.assertRaises(StandError):
                validate_cell_interface(name)

    def test_rejects_unsafe_interface_name(self) -> None:
        for bad in ("rmnet;reboot", "-j", "--help", "", None):
            with self.subTest(bad=bad), self.assertRaises(StandError):
                validate_cell_interface(bad)

    def test_accepts_known_cellular_interfaces(self) -> None:
        for name in ("rmnet_data0", "radio0", "eth0"):
            self.assertEqual(validate_cell_interface(name), name)


class RuleGenerationTests(unittest.TestCase):
    def test_soft_filter_allows_white_ips_and_drops_quic_and_logs_icmp_without_output_drop(self) -> None:
        rules = build_profile_rules("soft", ["1.2.3.4", "5.6.7.8"])

        expected = [
            ["-d", "127.0.0.0/8", "-j", "RETURN"],
            ["-d", "10.0.2.0/24", "-j", "RETURN"],
        ]
        expected.extend(
            ["-d", ip, "-j", "RETURN"]
            for ip in (*DEFAULT_WHITELISTED_IPS, "1.2.3.4", "5.6.7.8")
        )
        expected.append(["-p", "udp", "--dport", "443", "-j", "DROP"])
        expected.append(
            [
                "-p",
                "icmp",
                "--icmp-type",
                "echo-request",
                "-j",
                "NFLOG",
                "--nflog-group",
                str(TSPU_SIM_ICMP_NFLOG_GROUP),
            ]
        )
        self.assertEqual(rules, expected)
        rendered = " ".join(" ".join(rule) for rule in rules)
        self.assertNotIn("53", rendered)
        self.assertNotIn("-p tcp", rendered)
        self.assertNotIn("echo-request -j DROP", rendered)

    def test_soft_filter_emits_nflog_and_can_disable_it(self) -> None:
        rules = build_profile_rules("soft", nflog_group=7)
        nflog_index = next(
            index for index, rule in enumerate(rules) if "NFLOG" in rule
        )
        self.assertEqual(rules[nflog_index][-2:], ["--nflog-group", "7"])

        without_nflog = build_profile_rules("soft", nflog_group=0)
        self.assertFalse(any("NFLOG" in rule for rule in without_nflog))
        self.assertEqual(without_nflog[-1], ["-p", "udp", "--dport", "443", "-j", "DROP"])

    def test_soft_and_hard_input_rules_allow_safety_and_white_ips_and_drop_echo_reply(self) -> None:
        expected_with_whitelist = [
            ["-s", "127.0.0.0/8", "-j", "RETURN"],
            ["-s", "10.0.2.0/24", "-j", "RETURN"],
        ]
        expected_with_whitelist.extend(
            ["-s", ip, "-j", "RETURN"]
            for ip in (*DEFAULT_WHITELISTED_IPS, "1.2.3.4", "5.6.7.8")
        )
        expected_with_whitelist.append(
            ["-p", "icmp", "--icmp-type", "echo-reply", "-j", "DROP"]
        )
        for profile in ("soft", "hard"):
            with self.subTest(profile=profile):
                self.assertEqual(
                    build_input_rules(profile, ["1.2.3.4", "5.6.7.8"]),
                    expected_with_whitelist,
                )

        self.assertEqual(
            build_input_rules("down", ["1.2.3.4"]),
            [
                ["-s", "127.0.0.0/8", "-j", "RETURN"],
                ["-s", "10.0.2.0/24", "-j", "RETURN"],
                ["-p", "icmp", "--icmp-type", "echo-reply", "-j", "DROP"],
            ],
        )
        self.assertEqual(build_input_rules("off"), [])

    def test_soft_nat_redirects_tcp_443_and_80_with_so_mark_and_safety_exclusions(self) -> None:
        rules = build_nat_rules("soft")
        self.assertEqual(
            rules,
            [
                ["-d", "127.0.0.0/8", "-j", "RETURN"],
                ["-d", "10.0.2.0/24", "-j", "RETURN"],
                ["-m", "mark", "--mark", f"0x{TSPU_SIM_SO_MARK:x}", "-j", "RETURN"],
                ["-p", "tcp", "--dport", "443", "-j", "REDIRECT", "--to-ports", str(TSPU_SIM_PORT)],
                ["-p", "tcp", "--dport", "80", "-j", "REDIRECT", "--to-ports", str(TSPU_SIM_PORT)],
            ],
        )

    def test_nat_rules_are_empty_for_non_soft_profiles(self) -> None:
        for profile in ("off", "hard", "down"):
            with self.subTest(profile=profile):
                self.assertEqual(build_nat_rules(profile), [])

    def test_soft_drops_control_ips_by_omission(self) -> None:
        rendered = " ".join(" ".join(rule) for rule in build_profile_rules("soft"))
        for control in DEFAULT_CONTROL_IPS:
            self.assertNotIn(control, rendered)

    def test_hard_and_down_drop_tcp443_without_output_icmp_drop(self) -> None:
        expected = [
            ["-d", "127.0.0.0/8", "-j", "RETURN"],
            ["-d", "10.0.2.0/24", "-j", "RETURN"],
            ["-p", "tcp", "--dport", "443", "-j", "DROP"],
        ]
        self.assertEqual(build_profile_rules("hard", ["1.2.3.4"]), expected)
        self.assertEqual(build_profile_rules("down"), expected)

    def test_icmp_unreach_allows_safety_and_white_ips_and_rejects_others(self) -> None:
        rules = build_profile_rules("icmp-unreach", ["1.2.3.4"])
        expected = [
            ["-d", "127.0.0.0/8", "-j", "RETURN"],
            ["-d", "10.0.2.0/24", "-j", "RETURN"],
        ]
        expected.extend(
            ["-d", ip, "-j", "RETURN"]
            for ip in (*DEFAULT_WHITELISTED_IPS, "1.2.3.4")
        )
        expected.append(["-j", "REJECT", "--reject-with", "icmp-net-unreachable"])
        self.assertEqual(rules, expected)
        self.assertEqual(build_input_rules("icmp-unreach", ["1.2.3.4"]), [])
        self.assertEqual(build_nat_rules("icmp-unreach"), [])

    def test_build_unreachable_cidrs_excludes_safety_and_allow_ips(self) -> None:
        import ipaddress

        cidrs = build_unreachable_cidrs(["1.2.3.4", "1.2.3.5", "10.0.2.2", "77.88.55.242"])
        networks = [ipaddress.IPv4Network(cidr) for cidr in cidrs]

        # Дополнение не должно пересекаться со страховочными и разрешёнными адресами.
        excluded = [
            ipaddress.IPv4Network("127.0.0.0/8"),
            ipaddress.IPv4Network("10.0.2.0/24"),
            *(ipaddress.IPv4Network(f"{ip}/32") for ip in (*DEFAULT_WHITELISTED_IPS, "1.2.3.4", "1.2.3.5")),
        ]
        for net in networks:
            for excl in excluded:
                self.assertFalse(net.overlaps(excl), f"{net} overlaps {excl}")

        # Контрольные и обычные внешние IP покрываются полученными CIDR.
        for probe in ("1.1.1.1", "8.8.8.8", "1.2.3.3", "1.2.3.6", "10.0.1.1", "126.255.255.255"):
            addr = ipaddress.IPv4Address(probe)
            self.assertTrue(any(addr in net for net in networks), f"{probe} missing")

        # Префиксы уже схлопнуты и не дублируются.
        self.assertEqual(networks, list(ipaddress.collapse_addresses(networks)))

    def test_off_builds_no_rules(self) -> None:
        self.assertEqual(build_profile_rules("off", ["1.2.3.4"]), [])

    def test_half_bs_rules_include_default_prefixes_custom_cidrs_and_nat_redirect(self) -> None:
        self.assertIn("half-bs", PROFILES)
        self.assertEqual(normalize_profile(" HALF-BS "), "half-bs")

        expected_allow = (*DEFAULT_HALF_BS_PREFIXES, "198.51.100.0/24", "1.2.3.4")
        self.assertEqual(
            allowed_ips(["198.51.100.7/24", "1.2.3.4"], profile="half-bs"),
            expected_allow,
        )

        filter_rules = build_profile_rules("half-bs", ["198.51.100.7/24", "1.2.3.4"])
        for target in expected_allow:
            self.assertIn(["-d", target, "-j", "RETURN"], filter_rules)
        rendered_filter = " ".join(" ".join(rule) for rule in filter_rules)
        for control in DEFAULT_CONTROL_IPS:
            self.assertNotIn(control, rendered_filter)
        self.assertIn(["-p", "udp", "--dport", "443", "-j", "DROP"], filter_rules)
        self.assertIn(["-j", "RUMAP_WL_HALF_BS"], filter_rules)
        hard_cidr_input_rules = build_input_rules("hard", ["198.51.100.7/24"])
        self.assertIn(
            ["-s", "198.51.100.0/24", "-j", "RETURN"],
            hard_cidr_input_rules,
        )
        self.assertIn(
            [
                "-p",
                "icmp",
                "--icmp-type",
                "echo-request",
                "-j",
                "NFLOG",
                "--nflog-group",
                str(TSPU_SIM_ICMP_NFLOG_GROUP),
            ],
            filter_rules,
        )

        input_rules = build_input_rules("half-bs", ["198.51.100.7/24", "1.2.3.4"])
        self.assertEqual(
            input_rules[:2],
            [["-s", "127.0.0.0/8", "-j", "RETURN"], ["-s", "10.0.2.0/24", "-j", "RETURN"]],
        )
        for target in expected_allow:
            self.assertIn(["-s", target, "-j", "RETURN"], input_rules)
        self.assertEqual(
            input_rules[-1], ["-p", "icmp", "--icmp-type", "echo-reply", "-j", "DROP"]
        )

        self.assertEqual(build_nat_rules("half-bs"), build_nat_rules("soft"))

    def test_allow_ip_dedupes_and_supports_comma_lists(self) -> None:
        self.assertEqual(
            normalize_allow_ips(["1.2.3.4, 5.6.7.8", "1.2.3.4", "  ", "5.6.7.8"]),
            ("1.2.3.4", "5.6.7.8"),
        )
        merged = allowed_ips(["77.88.55.242", "9.9.9.9"])
        self.assertEqual(merged[: len(DEFAULT_WHITELISTED_IPS)], DEFAULT_WHITELISTED_IPS)
        self.assertEqual(merged[-1], "9.9.9.9")
        self.assertEqual(merged.count("77.88.55.242"), 1)

    def test_allow_ip_accepts_and_canonicalizes_mixed_ip_and_cidr(self) -> None:
        self.assertEqual(
            normalize_allow_ips(
                [
                    "1.2.3.4, 192.168.1.5/24",
                    "1.2.3.4/32",
                    "192.168.1.0/24",
                    "77.88.0.0/18",
                    "10.20.30.40/8",
                ]
            ),
            ("1.2.3.4", "192.168.1.0/24", "77.88.0.0/18", "10.0.0.0/8"),
        )

    def test_sni_policy_and_allow_sni_normalization(self) -> None:
        self.assertEqual(normalize_sni_policy(None), "ip-only")
        self.assertEqual(normalize_sni_policy("IP-ONLY"), "ip-only")
        self.assertEqual(normalize_sni_policy("strict-sni"), "strict-sni")
        with self.assertRaises(StandError):
            normalize_sni_policy("bogus")

        self.assertEqual(
            normalize_allow_sni(["Ya.Ru., vk.com", "ya.ru", "  ", ".gosuslugi.ru."]),
            ("ya.ru", "vk.com", "gosuslugi.ru"),
        )
        for bad in ("bad domain", "ya.ru;id", "foo..bar", "..."):
            with self.subTest(bad=bad), self.assertRaises(StandError):
                normalize_allow_sni([bad])

    def test_parse_tspu_sim_cmdline_extracts_port_policy_and_allow_sni(self) -> None:
        raw_ip_only = (
            b"/data/local/tmp/tspu-sim\x00--listen\x00:18443\x00--allow-ips\x0077.88.55.242\x00"
            b"--sni-policy\x00ip-only\x00--allow-sni\x00\x00--so-mark\x000x55\x00--iface\x00rmnet_data0\x00"
        )
        self.assertEqual(parse_tspu_sim_cmdline(raw_ip_only), (18443, "ip-only", ()))

        raw_strict = (
            b"/data/local/tmp/tspu-sim\x00--listen=127.0.0.1:19443\x00"
            b"--sni-policy=strict-sni\x00--allow-sni=Ya.Ru.,vk.com,ya.ru\x00"
        )
        self.assertEqual(
            parse_tspu_sim_cmdline(raw_strict),
            (19443, "strict-sni", ("ya.ru", "vk.com")),
        )

        self.assertEqual(
            parse_tspu_sim_cmdline(b"/data/local/tmp/tspu-sim\x00"),
            (TSPU_SIM_PORT, "ip-only", ()),
        )

    def test_parse_tspu_sim_cmdline_handles_tr_newlines_crlf_empty_sni_and_bool_flags(
        self,
    ) -> None:
        tr_lf = (
            b"/data/local/tmp/tspu-sim\n--allow-sni\n\n--so-mark\n0x55\n"
            b"--listen\n:19443\n--sni-policy\nstrict-sni\n--iface\nrmnet_data0\n"
        )
        self.assertEqual(parse_tspu_sim_cmdline(tr_lf), (19443, "strict-sni", ()))

        tr_crlf = (
            b"/data/local/tmp/tspu-sim\r\n--allow-sni\r\n\r\n--so-mark\r\n0x55\r\n"
            b"--verbose\r\n--listen\r\n127.0.0.1:20443\r\n"
            b"--debug\r\n--sni-policy\r\nstrict-sni\r\n"
            b"--allow-sni\r\nYa.Ru.,vk.com\r\n"
        )
        self.assertEqual(
            parse_tspu_sim_cmdline(tr_crlf),
            (20443, "strict-sni", ("ya.ru", "vk.com")),
        )

    def test_parse_tspu_sim_cmdline_last_allow_sni_wins(self) -> None:
        self.assertEqual(
            parse_tspu_sim_cmdline(
                [
                    TSPU_SIM_REMOTE_BIN,
                    "--allow-sni",
                    "first.ru,second.ru",
                    "--allow-sni",
                    "Last.Ru.",
                ]
            ),
            (TSPU_SIM_PORT, "ip-only", ("last.ru",)),
        )
        self.assertEqual(
            parse_tspu_sim_cmdline(
                [
                    TSPU_SIM_REMOTE_BIN,
                    "--allow-sni=first.ru",
                    "--allow-sni=",
                ]
            ),
            (TSPU_SIM_PORT, "ip-only", ()),
        )

    def test_arch_mapping(self) -> None:
        self.assertEqual(map_android_arch_to_goarch("x86_64"), "amd64")
        self.assertEqual(map_android_arch_to_goarch("aarch64"), "arm64")
        self.assertEqual(map_android_arch_to_goarch("arm64-v8a"), "arm64")
        self.assertIsNone(map_android_arch_to_goarch("mips"))
        self.assertIsNone(map_android_arch_to_goarch(""))

    def test_build_tspu_sim_args(self) -> None:
        argv = build_tspu_sim_args(
            allow_ips=("77.88.55.242", "1.2.3.4"),
            cell_interface="rmnet_data0",
            sni_policy="strict-sni",
            allow_sni=("ya.ru", "vk.com"),
        )
        self.assertEqual(
            argv,
            [
                TSPU_SIM_REMOTE_BIN,
                "--listen",
                f":{TSPU_SIM_PORT}",
                "--allow-ips",
                "77.88.55.242,1.2.3.4",
                "--sni-policy",
                "strict-sni",
                "--allow-sni",
                "ya.ru,vk.com",
                "--so-mark",
                f"0x{TSPU_SIM_SO_MARK:x}",
                "--iface",
                "rmnet_data0",
                "--control-listen",
                f"127.0.0.1:{TSPU_SIM_CONTROL_PORT}",
                "--icmp-nflog-group",
                str(TSPU_SIM_ICMP_NFLOG_GROUP),
                "--icmp-mute-chain",
                ICMP_MUTE_CHAIN,
                "--rate-limit",
                DEFAULT_RATE_LIMIT_PRESET,
            ],
        )

    def test_build_tspu_sim_args_supports_presets_and_overrides(self) -> None:
        base = dict(allow_ips=DEFAULT_WHITELISTED_IPS, cell_interface="rmnet_data0")

        for preset in RATE_LIMIT_PRESETS:
            with self.subTest(preset=preset):
                argv = build_tspu_sim_args(
                    **base, rate_limit=RateLimitOptions(preset=preset)
                )
                self.assertEqual(argv[argv.index("--rate-limit") + 1], preset)

        argv = build_tspu_sim_args(
            **base,
            rate_limit=RateLimitOptions(
                preset="fast",
                tcp_cap=20,
                tcp_lag=1,
                tcp_block="2s",
                tcp_window=3.5,
                icmp_cap=7,
                icmp_window="30s",
                icmp_quiet_recovery=5,
                icmp_mute_drop_rate=0.5,
            ),
        )
        for flag, value in (
            ("--rate-limit", "fast"),
            ("--tcp-cap", "20"),
            ("--tcp-lag", "1s"),
            ("--tcp-block", "2s"),
            ("--tcp-window", "3.5s"),
            ("--icmp-cap", "7"),
            ("--icmp-window", "30s"),
            ("--icmp-quiet-recovery", "5s"),
            ("--icmp-mute-drop-rate", "0.5"),
        ):
            self.assertEqual(argv[argv.index(flag) + 1], value)

    def test_rate_limit_options_validation(self) -> None:
        self.assertEqual(normalize_rate_limit_preset(None), DEFAULT_RATE_LIMIT_PRESET)
        with self.assertRaises(StandError):
            normalize_rate_limit_preset("bogus")
        with self.assertRaises(StandError):
            normalize_rate_limit_options(RateLimitOptions(tcp_cap=-1))
        with self.assertRaises(StandError):
            normalize_rate_limit_options(RateLimitOptions(tcp_lag=-1))
        with self.assertRaises(StandError):
            normalize_rate_limit_options(RateLimitOptions(tcp_window="soon"))
        with self.assertRaises(StandError):
            normalize_rate_limit_options(RateLimitOptions(icmp_mute_drop_rate=1.5))
        with self.assertRaises(StandError):
            build_tspu_sim_args(
                allow_ips=DEFAULT_WHITELISTED_IPS,
                cell_interface="rmnet_data0",
                control_port=0,
            )
        with self.assertRaises(StandError):
            build_tspu_sim_args(
                allow_ips=DEFAULT_WHITELISTED_IPS,
                cell_interface="rmnet_data0",
                icmp_nflog_group=-1,
            )
        # bool — подкласс int: True/False не должны проходить как порт или NFLOG-группа.
        for bad in (True, False):
            with self.subTest(bad=bad), self.assertRaises(StandError):
                build_tspu_sim_args(
                    allow_ips=DEFAULT_WHITELISTED_IPS,
                    cell_interface="rmnet_data0",
                    control_port=bad,
                )
            with self.subTest(bad=bad), self.assertRaises(StandError):
                build_tspu_sim_args(
                    allow_ips=DEFAULT_WHITELISTED_IPS,
                    cell_interface="rmnet_data0",
                    icmp_nflog_group=bad,
                )

    def test_rate_duration_formatting_and_compound_go_durations(self) -> None:
        opts = normalize_rate_limit_options(
            RateLimitOptions(
                preset="fast",
                tcp_lag=1e-5,
                tcp_block="2m",
                tcp_window=1_000_000,
                icmp_window="1h2m3.5s",
                icmp_quiet_recovery="2m30s",
            )
        )
        self.assertEqual(opts.tcp_lag, "0.00001s")
        self.assertEqual(opts.tcp_block, "2m")
        self.assertEqual(opts.tcp_window, "1000000s")
        self.assertEqual(opts.icmp_window, "1h2m3.5s")
        self.assertEqual(opts.icmp_quiet_recovery, "2m30s")
        self.assertNotIn("e", opts.tcp_lag or "")
        self.assertNotIn("e", opts.tcp_window or "")
        self.assertEqual(normalize_rate_limit_options(opts), opts)

        float_large = normalize_rate_limit_options(
            RateLimitOptions(preset="fast", tcp_window=1_000_000.0)
        )
        self.assertEqual(float_large.tcp_window, "1000000s")
        self.assertEqual(normalize_rate_limit_options(float_large), float_large)

    def test_rate_limit_cross_field_validation(self) -> None:
        invalid_cases = (
            ("mts_tcp_window_lt_block", RateLimitOptions(preset="mts", tcp_window="1s")),
            ("mts_icmp_window_lt_quiet", RateLimitOptions(preset="mts", icmp_window="1s")),
            ("mts_icmp_drop_rate_zero", RateLimitOptions(preset="mts", icmp_mute_drop_rate=0.0)),
            ("off_tcp_cap_without_block_window", RateLimitOptions(preset="off", tcp_cap=5)),
            ("off_tcp_cap_without_window", RateLimitOptions(preset="off", tcp_cap=5, tcp_block="10s")),
            ("off_icmp_cap_without_window", RateLimitOptions(preset="off", icmp_cap=5)),
            (
                "off_icmp_cap_without_drop_rate",
                RateLimitOptions(preset="off", icmp_cap=5, icmp_window="30s"),
            ),
            (
                "compound_tcp_window_lt_block",
                RateLimitOptions(preset="fast", tcp_block="3m", tcp_window="2m30s"),
            ),
        )
        for name, options in invalid_cases:
            with self.subTest(name=name), self.assertRaises(StandError):
                normalize_rate_limit_options(options)

        valid_off = normalize_rate_limit_options(
            RateLimitOptions(
                preset="off",
                tcp_cap=5,
                tcp_block="10s",
                tcp_window="2m30s",
                icmp_cap=5,
                icmp_window="1m30s",
                icmp_quiet_recovery="30s",
                icmp_mute_drop_rate=0.5,
            )
        )
        self.assertEqual(valid_off.tcp_window, "2m30s")
        self.assertEqual(valid_off.icmp_window, "1m30s")

    def test_parse_tspu_sim_cmdline_ignores_new_value_flags(self) -> None:
        raw = (
            b"/data/local/tmp/tspu-sim\x00--listen\x00:19443\x00"
            b"--control-listen\x00127.0.0.1:18444\x00--rate-limit\x00fast\x00"
            b"--tcp-cap\x0020\x00--tcp-lag\x001s\x00--icmp-window\x0030s\x00"
            b"--icmp-mute-drop-rate\x000.5\x00--sni-policy\x00strict-sni\x00"
        )
        self.assertEqual(parse_tspu_sim_cmdline(raw), (19443, "strict-sni", ()))

    def test_parse_tspu_sim_control_listen_uses_actual_flag(self) -> None:
        default_listen = f"127.0.0.1:{TSPU_SIM_CONTROL_PORT}"
        self.assertEqual(
            parse_tspu_sim_control_listen(
                [TSPU_SIM_REMOTE_BIN, "--listen", ":18443"]
            ),
            default_listen,
        )
        self.assertEqual(
            parse_tspu_sim_control_listen(b"/data/local/tmp/tspu-sim\x00"),
            default_listen,
        )
        self.assertEqual(
            parse_tspu_sim_control_listen(
                [TSPU_SIM_REMOTE_BIN, "--control-listen", "127.0.0.1:19444"]
            ),
            "127.0.0.1:19444",
        )
        self.assertEqual(
            parse_tspu_sim_control_listen(
                [TSPU_SIM_REMOTE_BIN, "--control-listen=127.0.0.1:19445"]
            ),
            "127.0.0.1:19445",
        )
        # Готовый argv tspu-sim всегда содержит флаг, поэтому пустое значение = интерфейс выключен.
        self.assertIsNone(
            parse_tspu_sim_control_listen(
                [TSPU_SIM_REMOTE_BIN, "--control-listen", ""]
            )
        )
        self.assertIsNone(
            parse_tspu_sim_control_listen([TSPU_SIM_REMOTE_BIN, "--control-listen="])
        )
        # При повторе флага побеждает последнее значение, как у flag.StringVar в Go.
        self.assertEqual(
            parse_tspu_sim_control_listen(
                [
                    TSPU_SIM_REMOTE_BIN,
                    "--control-listen",
                    "127.0.0.1:19444",
                    "--control-listen",
                    "127.0.0.1:19446",
                ]
            ),
            "127.0.0.1:19446",
        )

    def test_parse_tspu_sim_control_listen_respects_default_port(self) -> None:
        self.assertEqual(
            parse_tspu_sim_control_listen(
                [TSPU_SIM_REMOTE_BIN], default_port=19555
            ),
            "127.0.0.1:19555",
        )

    def test_invalid_ipv4_and_profile_are_rejected(self) -> None:
        for bad in (
            "300.1.1.1",
            "not-an-ip",
            "1.2.3",
            "0.0.0.0/0",
            "1.2.3.4/0",
            "1.2.3.4/33",
            "1.2.3.0/255.255.255.0",
            "1.2.3.4/",
            "1.2.3.4/abc",
            "1.2.3.4/-1",
            "1.2.3.4/24/1",
            "1.2.3.4/024",
            "::1",
            "2001:db8::/32",
        ):
            with self.subTest(bad=bad), self.assertRaises(StandError):
                normalize_allow_ips([bad])
        with self.assertRaises(StandError):
            build_profile_rules("explode")


class TspuSimDeliveryAndLifecycleTests(_ClientTestMixin, unittest.TestCase):
    def _assert_unique_remote_tmp(self, remote_tmp: str) -> None:
        self.assertRegex(remote_tmp, rf"^{TSPU_SIM_REMOTE_BIN}\.[0-9a-f]{{16}}\.tmp$")

    @staticmethod
    def _mutating_iptables_calls(calls: list[list[str]]) -> list[list[str]]:
        # Очистка динамической ICMP-немоты — страховка, а не применение профиля.
        return [
            call for call in calls if "-S" not in call and ICMP_MUTE_CHAIN not in call
        ]

    def test_soft_builds_pushes_and_caches_binary_by_sha256(self) -> None:
        fake = _FakeAdb(uname_m="x86_64")
        client = self._client(fake)

        status = client.apply_profile("soft", allow_ips=["1.2.3.4"])

        self.assertEqual(status.profile, "soft")
        self.assertEqual(len(fake.go_build_calls), 1)
        build_argv, build_env = fake.go_build_calls[0]
        self.assertEqual(build_argv[:3], ["/fake/go", "build", "-C"])
        out_path = Path(build_argv[build_argv.index("-o") + 1])
        self.assertEqual(out_path.parent, self.cache_dir)
        self.assertTrue(out_path.name.startswith("tspu-sim-linux-amd64-"))
        self.assertTrue(out_path.name.endswith(".tmp"))
        self.assertIsNotNone(build_env)
        assert build_env is not None
        self.assertEqual(build_env["CGO_ENABLED"], "0")
        self.assertEqual(build_env["GOOS"], "linux")
        self.assertEqual(build_env["GOARCH"], "amd64")

        self.assertEqual(len(fake.push_calls), 1)
        remote_tmp = fake.push_calls[0][1]
        self._assert_unique_remote_tmp(remote_tmp)
        self.assertEqual(fake.chmod_calls, [("755", remote_tmp)])
        self.assertEqual(fake.mv_calls, [(remote_tmp, TSPU_SIM_REMOTE_BIN)])
        self.assertTrue(fake.tspu_sim_running)
        self.assertIn(TSPU_SIM_REMOTE_PID, fake.remote_files)

        # Повторное включение soft: локальный кэш и sha256 на устройстве совпадают -> без пересборки и без push.
        first_pid = fake.tspu_sim_pid
        client.apply_profile("soft", allow_ips=["1.2.3.4"], sni_policy="strict-sni", allow_sni=["ya.ru"])

        self.assertEqual(len(fake.go_build_calls), 1)
        self.assertEqual(len(fake.push_calls), 1)
        self.assertEqual(len(fake.chmod_calls), 1)
        self.assertEqual(len(fake.mv_calls), 1)
        self.assertEqual(len(fake.tspu_sim_launches), 2)
        self.assertEqual(fake.killed_pids, [])
        self.assertGreaterEqual(len(fake.stop_scripts), 2)
        self.assertIn("pgrep -x tspu-sim", fake.stop_scripts[-1])
        self.assertIn("pkill -9 -x tspu-sim", fake.stop_scripts[-1])
        self.assertNotEqual(fake.tspu_sim_pid, first_pid)
        self.assertIn("--sni-policy", fake.tspu_sim_launches[-1])
        self.assertIn("strict-sni", fake.tspu_sim_launches[-1])
        self.assertIn("ya.ru", fake.tspu_sim_launches[-1])

    def test_soft_reuploads_binary_when_remote_sha256_differs(self) -> None:
        fake = _FakeAdb(
            uname_m="aarch64",
            built_binary_bytes=b"new-binary-v2",
            remote_binary_bytes=b"stale-binary-v1",
        )
        self._client(fake).apply_profile("soft")

        self.assertEqual(len(fake.go_build_calls), 1)
        _, build_env = fake.go_build_calls[0]
        assert build_env is not None
        self.assertEqual(build_env["GOARCH"], "arm64")
        self.assertEqual(len(fake.push_calls), 1)
        remote_tmp = fake.push_calls[0][1]
        self._assert_unique_remote_tmp(remote_tmp)
        self.assertEqual(fake.chmod_calls, [("755", remote_tmp)])
        self.assertEqual(fake.mv_calls, [(remote_tmp, TSPU_SIM_REMOTE_BIN)])
        self.assertEqual(fake.remote_files[TSPU_SIM_REMOTE_BIN], b"new-binary-v2")

    def test_soft_updates_binary_atomically_while_tspu_sim_is_running(self) -> None:
        fake = _FakeAdb(
            uname_m="x86_64",
            built_binary_bytes=b"updated-binary-v3",
            remote_binary_bytes=b"running-binary-v2",
            tspu_sim_pid=4321,
        )
        status = self._client(fake).apply_profile("soft")

        self.assertEqual(status.profile, "soft")
        self.assertEqual(len(fake.push_calls), 1)
        remote_tmp = fake.push_calls[0][1]
        self._assert_unique_remote_tmp(remote_tmp)
        self.assertEqual(fake.chmod_calls, [("755", remote_tmp)])
        self.assertEqual(fake.mv_calls, [(remote_tmp, TSPU_SIM_REMOTE_BIN)])
        self.assertEqual(fake.remote_files[TSPU_SIM_REMOTE_BIN], b"updated-binary-v3")
        self.assertTrue(fake.tspu_sim_running)
        self.assertEqual(fake.killed_pids, [])

    def test_soft_aborts_and_removes_remote_tmp_on_sha256_mismatch(self) -> None:
        fake = _FakeAdb(
            uname_m="x86_64",
            built_binary_bytes=b"good-binary",
            remote_binary_bytes=b"previous-binary",
        )
        orig_run = fake.run

        def corrupt_push(args, *, timeout=None, input_bytes=None, env=None) -> CommandResult:
            res = orig_run(args, timeout=timeout, input_bytes=input_bytes, env=env)
            if "push" in args:
                remote_path = args[-1]
                fake.remote_files[remote_path] = b"corrupted-transfer"
            return res

        fake.run = corrupt_push  # type: ignore[method-assign]
        with self.assertRaisesRegex(StandError, "Контрольная сумма загруженного tspu-sim"):
            self._client(fake).apply_profile("soft")

        self.assertEqual(len(fake.push_calls), 1)
        remote_tmp = fake.push_calls[0][1]
        self._assert_unique_remote_tmp(remote_tmp)
        self.assertEqual(fake.chmod_calls, [])
        self.assertEqual(fake.mv_calls, [])
        self.assertNotIn(remote_tmp, fake.remote_files)
        self.assertEqual(fake.remote_files[TSPU_SIM_REMOTE_BIN], b"previous-binary")
        self.assertEqual(fake.tspu_sim_launches, [])

    def test_soft_rolls_back_tspu_sim_and_nat_on_iptables_failure(self) -> None:
        for fail_table in ("nat", "filter"):
            with self.subTest(fail_table=fail_table):
                fake = _FakeAdb()
                orig_iptables = fake._iptables_command

                def fail_apply(argv: list[str], *, table: str = "filter") -> CommandResult:
                    if table == fail_table and argv[:1] == ["-I"]:
                        return _fail(f"simulated {fail_table} failure")
                    return orig_iptables(argv, table=table)

                fake._iptables_command = fail_apply  # type: ignore[method-assign]
                with self.assertRaisesRegex(StandError, f"simulated {fail_table} failure"):
                    self._client(fake).apply_profile("soft")

                self.assertFalse(fake.tspu_sim_running)
                self.assertNotIn(TSPU_SIM_REMOTE_PID, fake.remote_files)
                self.assertNotIn(NAT_CHAIN_NAME, fake.nat_chains)
                self.assertNotIn(NAT_STAGING_CHAIN, fake.nat_chains)
                self.assertEqual(fake.nat_output_rules, [])
                if fail_table == "filter":
                    self.assertNotIn(CHAIN_NAME, fake.chains)
                    self.assertNotIn(STAGING_CHAIN, fake.chains)
                    self.assertEqual(fake.output_rules, [])

    def test_soft_skips_push_when_remote_sha256_already_matches(self) -> None:
        payload = b"already-installed-binary"
        fake = _FakeAdb(
            uname_m="x86_64",
            built_binary_bytes=payload,
            remote_binary_bytes=payload,
        )
        self._client(fake).apply_profile("soft")

        self.assertEqual(len(fake.go_build_calls), 1)
        self.assertEqual(fake.push_calls, [])
        self.assertEqual(fake.chmod_calls, [])
        self.assertEqual(fake.mv_calls, [])
        self.assertTrue(fake.tspu_sim_running)

    def test_arch_falls_back_to_ro_product_cpu_abi(self) -> None:
        fake = _FakeAdb(uname_m=None, cpu_abi="arm64-v8a")
        self._client(fake).apply_profile("soft")

        self.assertEqual(len(fake.go_build_calls), 1)
        _, build_env = fake.go_build_calls[0]
        assert build_env is not None
        self.assertEqual(build_env["GOARCH"], "arm64")

    def test_unsupported_arch_raises_stand_error(self) -> None:
        fake = _FakeAdb(uname_m="riscv64", cpu_abi="riscv64")
        with self.assertRaisesRegex(StandError, "архитектуру"):
            self._client(fake).apply_profile("soft")
        self.assertEqual(fake.go_build_calls, [])
        self.assertEqual(fake.iptables_calls, [])

    def test_go_build_failure_raises_stand_error_before_iptables(self) -> None:
        fake = _FakeAdb(go_build_error="compile error: undefined foo")
        with self.assertRaisesRegex(StandError, "Сборка tspu-sim"):
            self._client(fake).apply_profile("soft")
        self.assertEqual(fake.iptables_calls, [])
        self.assertEqual(list(self.cache_dir.glob("*.tmp")), [])

    def test_tspu_sim_crash_on_start_raises_stand_error_with_log(self) -> None:
        fake = _FakeAdb(
            tspu_sim_crash_on_start=True,
            tspu_sim_log="listen tcp :18443: address already in use\n",
        )
        with self.assertRaisesRegex(StandError, "address already in use"):
            self._client(fake).apply_profile("soft")
        self.assertEqual(self._mutating_iptables_calls(fake.iptables_calls), [])

    def test_soft_to_soft_crash_on_start_cleans_up_existing_nat_chain(self) -> None:
        fake = _FakeAdb(
            chain_rules=build_profile_rules("soft"),
            output_rules=[["-o", "rmnet_data0", "-j", CHAIN_NAME]],
            in_chain_rules=build_input_rules("soft"),
            input_rules=[["-i", "rmnet_data0", "-j", IN_CHAIN_NAME]],
            nat_chain_rules=build_nat_rules("soft"),
            nat_output_rules=[["-o", "rmnet_data0", "-p", "tcp", "-j", NAT_CHAIN_NAME]],
            tspu_sim_pid=4242,
            tspu_sim_crash_on_start=True,
            tspu_sim_log="bind: permission denied\n",
        )
        with self.assertRaisesRegex(StandError, "bind: permission denied"):
            self._client(fake).apply_profile("soft")
        self.assertFalse(fake.tspu_sim_running)
        self.assertNotIn(NAT_CHAIN_NAME, fake.nat_chains)
        self.assertNotIn(NAT_STAGING_CHAIN, fake.nat_chains)
        self.assertEqual(fake.nat_output_rules, [])
        self.assertNotIn(IN_CHAIN_NAME, fake.chains)
        self.assertNotIn(IN_STAGING_CHAIN, fake.chains)
        self.assertEqual(fake.input_rules, [])
        self.assertNotIn(CHAIN_NAME, fake.chains)
        self.assertNotIn(STAGING_CHAIN, fake.chains)
        self.assertEqual(fake.output_rules, [])

    def test_soft_waits_for_control_endpoint_readiness(self) -> None:
        fake = _FakeAdb(control_ready_after=2)
        with mock.patch("app_verify.net_emulation.time.sleep"):
            status = self._client(fake).apply_profile("soft")
        self.assertEqual(status.profile, "soft")
        self.assertTrue(status.tspu_sim.running)
        self.assertGreaterEqual(fake.control_calls.count("status"), 3)

    def test_soft_fails_fast_when_tspu_sim_dies_during_readiness_wait(self) -> None:
        fake = _FakeAdb(
            control_ready_after=5,
            tspu_sim_crash_after_ready_checks=2,
            tspu_sim_log="open icmp nflog observer: operation not permitted\n",
        )
        with mock.patch("app_verify.net_emulation.time.sleep"):
            with self.assertRaisesRegex(StandError, "operation not permitted"):
                self._client(fake).apply_profile("soft")
        self.assertFalse(fake.tspu_sim_running)
        self.assertEqual(fake.control_calls, ["status", "status"])

    def test_soft_rejects_invalid_rate_limit_before_stopping_running_tspu_sim(self) -> None:
        fake = _FakeAdb(
            chain_rules=build_profile_rules("soft"),
            output_rules=[["-o", "rmnet_data0", "-j", CHAIN_NAME]],
            in_chain_rules=build_input_rules("soft"),
            input_rules=[["-i", "rmnet_data0", "-j", IN_CHAIN_NAME]],
            nat_chain_rules=build_nat_rules("soft"),
            nat_output_rules=[["-o", "rmnet_data0", "-p", "tcp", "-j", NAT_CHAIN_NAME]],
            tspu_sim_pid=4242,
        )
        with self.assertRaises(StandError):
            self._client(fake).apply_profile(
                "soft",
                rate_limit=RateLimitOptions(preset="mts", tcp_window="1s"),
            )
        self.assertTrue(fake.tspu_sim_running)
        self.assertEqual(fake.tspu_sim_pid, 4242)
        self.assertEqual(fake.pkill_calls, 0)
        self.assertEqual(self._mutating_iptables_calls(fake.iptables_calls), [])

    def test_soft_rolls_back_on_late_tspu_sim_crash_after_apply(self) -> None:
        fake = _FakeAdb(tspu_sim_log="fatal: unexpected EOF on socket\n")
        client = self._client(fake)
        orig_collect = client._collect_status

        def crash_before_status():
            fake.tspu_sim_running = False
            fake.tspu_sim_cmdline = None
            return orig_collect()

        with mock.patch.object(client, "_collect_status", side_effect=crash_before_status):
            with self.assertRaisesRegex(StandError, "fatal: unexpected EOF on socket"):
                client.apply_profile("soft")

        self.assertFalse(fake.tspu_sim_running)
        self.assertNotIn(NAT_CHAIN_NAME, fake.nat_chains)
        self.assertNotIn(NAT_STAGING_CHAIN, fake.nat_chains)
        self.assertEqual(fake.nat_output_rules, [])
        self.assertNotIn(CHAIN_NAME, fake.chains)
        self.assertNotIn(STAGING_CHAIN, fake.chains)
        self.assertEqual(fake.output_rules, [])

    def test_stop_tspu_sim_raises_when_process_survives_sigkill(self) -> None:
        fake = _FakeAdb(
            chain_rules=build_profile_rules("soft"),
            output_rules=[["-o", "rmnet_data0", "-j", CHAIN_NAME]],
            nat_chain_rules=build_nat_rules("soft"),
            nat_output_rules=[["-o", "rmnet_data0", "-p", "tcp", "-j", NAT_CHAIN_NAME]],
            tspu_sim_pid=9876,
            tspu_sim_unkillable=True,
        )
        with self.assertRaisesRegex(StandError, "9876"):
            self._client(fake).apply_profile("off")
        with self.assertRaisesRegex(StandError, "9876"):
            self._client(fake).reset()


class ApplyProfileTests(_ClientTestMixin, unittest.TestCase):
    def test_soft_targets_cell_interface_and_creates_nat_and_filter_chains(self) -> None:
        fake = _FakeAdb()
        status = self._client(fake).apply_profile("soft", allow_ips=["1.2.3.4"])

        self.assertEqual(status.profile, "soft")
        self.assertEqual(status.cell_interface, "rmnet_data0")
        self.assertEqual(fake.jumps_to_chain(), [["-o", "rmnet_data0", "-j", CHAIN_NAME]])
        self.assertEqual(
            fake.jumps_to_in_chain(), [["-i", "rmnet_data0", "-j", IN_CHAIN_NAME]]
        )
        self.assertEqual(
            fake.jumps_to_nat_chain(),
            [["-o", "rmnet_data0", "-p", "tcp", "-j", NAT_CHAIN_NAME]],
        )
        self.assertEqual(
            fake.chains[CHAIN_NAME], build_profile_rules("soft", ["1.2.3.4"])
        )
        self.assertEqual(
            fake.chains[IN_CHAIN_NAME], build_input_rules("soft", ["1.2.3.4"])
        )
        self.assertEqual(fake.nat_chains[NAT_CHAIN_NAME], build_nat_rules("soft"))
        self.assertTrue(fake.tspu_sim_running)

    def test_half_bs_applies_cidr_rules_starts_tspu_sim_and_cleans_up_on_off_and_reset(
        self,
    ) -> None:
        fake = _FakeAdb()
        client = self._client(fake)
        status = client.apply_profile("half-bs", allow_ips=["198.51.100.7/24", "1.2.3.4"])

        expected_allow = (*DEFAULT_HALF_BS_PREFIXES, "198.51.100.0/24", "1.2.3.4")
        self.assertEqual(status.profile, "half-bs")
        self.assertEqual(status.allowed_ips, expected_allow)
        self.assertEqual(
            fake.chains[CHAIN_NAME],
            build_profile_rules("half-bs", ["198.51.100.0/24", "1.2.3.4"]),
        )
        self.assertEqual(
            fake.chains[IN_CHAIN_NAME],
            build_input_rules("half-bs", ["198.51.100.0/24", "1.2.3.4"]),
        )
        self.assertEqual(fake.nat_chains[NAT_CHAIN_NAME], build_nat_rules("half-bs"))
        self.assertTrue(fake.tspu_sim_running)
        launched = fake.tspu_sim_launches[-1]
        self.assertEqual(
            launched[launched.index("--allow-ips") + 1], ",".join(expected_allow)
        )

        off_status = client.apply_profile("off")
        self.assertEqual(off_status.profile, "off")
        self.assertEqual(off_status.allowed_ips, ())
        self.assertFalse(fake.tspu_sim_running)
        self.assertNotIn(CHAIN_NAME, fake.chains)
        self.assertNotIn(IN_CHAIN_NAME, fake.chains)
        self.assertNotIn(NAT_CHAIN_NAME, fake.nat_chains)
        self.assertEqual(fake.output_rules, [])
        self.assertEqual(fake.input_rules, [])
        self.assertEqual(fake.nat_output_rules, [])

        client.apply_profile("half-bs", allow_ips=["203.0.113.0/24"])
        reset_status = client.reset()
        self.assertEqual(reset_status.profile, "off")
        self.assertFalse(fake.tspu_sim_running)
        self.assertNotIn(CHAIN_NAME, fake.chains)
        self.assertNotIn(IN_CHAIN_NAME, fake.chains)
        self.assertNotIn(NAT_CHAIN_NAME, fake.nat_chains)

    def test_soft_with_cidr_allow_ip_remains_soft_and_forwards_cidr_to_tspu_sim(self) -> None:
        fake = _FakeAdb()
        status = self._client(fake).apply_profile("soft", allow_ips=["198.51.100.7/24"])

        self.assertEqual(status.profile, "soft")
        self.assertEqual(status.allowed_ips, (*DEFAULT_WHITELISTED_IPS, "198.51.100.0/24"))
        launched = fake.tspu_sim_launches[-1]
        self.assertEqual(
            launched[launched.index("--allow-ips") + 1],
            ",".join((*DEFAULT_WHITELISTED_IPS, "198.51.100.0/24")),
        )

    def test_jump_never_targets_loopback_wifi_or_adb(self) -> None:
        for profile in ("soft", "half-bs", "hard"):
            with self.subTest(profile=profile):
                fake = _FakeAdb()
                self._client(fake).apply_profile(profile)

                jumps = fake.jumps_to_chain()
                self.assertEqual(len(jumps), 1)
                self.assertIn("-o", jumps[0])
                interface = jumps[0][jumps[0].index("-o") + 1]
                self.assertEqual(interface, "rmnet_data0")
                for forbidden in ("lo", "wlan0", "tun0"):
                    self.assertNotIn(forbidden, jumps[0])
                if profile in ("soft", "half-bs"):
                    nat_jumps = fake.jumps_to_nat_chain()
                    self.assertEqual(len(nat_jumps), 1)
                    self.assertEqual(
                        nat_jumps[0][nat_jumps[0].index("-o") + 1], "rmnet_data0"
                    )
                    for forbidden in ("lo", "wlan0", "tun0"):
                        self.assertNotIn(forbidden, nat_jumps[0])

    def test_hard_and_down_never_build_or_start_tspu_sim(self) -> None:
        for profile in ("hard", "down"):
            with self.subTest(profile=profile):
                fake = _FakeAdb()
                status = self._client(fake).apply_profile(profile)

                self.assertEqual(status.profile, profile)
                self.assertEqual(fake.go_build_calls, [])
                self.assertEqual(fake.push_calls, [])
                self.assertEqual(fake.tspu_sim_launches, [])
                self.assertNotIn(NAT_CHAIN_NAME, fake.nat_chains)
                self.assertEqual(fake.nat_output_rules, [])

    def test_switching_soft_to_hard_stops_tspu_sim_and_removes_nat_chain(self) -> None:
        fake = _FakeAdb()
        client = self._client(fake)

        client.apply_profile("soft", allow_ips=["1.2.3.4"])
        soft_pid = fake.tspu_sim_pid
        status = client.apply_profile("hard", allow_ips=["1.2.3.4"])

        self.assertEqual(status.profile, "hard")
        self.assertEqual(status.allowed_ips, (*DEFAULT_WHITELISTED_IPS, "1.2.3.4"))
        self.assertEqual(fake.jumps_to_chain(), [["-o", "rmnet_data0", "-j", CHAIN_NAME]])
        self.assertEqual(
            fake.chains[CHAIN_NAME], build_profile_rules("hard", ["1.2.3.4"])
        )
        self.assertNotIn(NAT_CHAIN_NAME, fake.nat_chains)
        self.assertEqual(fake.nat_output_rules, [])
        self.assertEqual(
            fake.chains[IN_CHAIN_NAME], build_input_rules("hard", ["1.2.3.4"])
        )
        self.assertEqual(fake.jumps_to_in_chain(), [["-i", "rmnet_data0", "-j", IN_CHAIN_NAME]])
        self.assertFalse(fake.tspu_sim_running)
        self.assertEqual(fake.killed_pids, [])
        self.assertGreaterEqual(fake.pkill_calls, 2)
        self.assertNotIn(TSPU_SIM_REMOTE_PID, fake.remote_files)

    def test_icmp_unreach_uses_xt_reject_when_supported_and_cleans_probe_chain(self) -> None:
        fake = _FakeAdb(xt_reject_supported=True)
        client = self._client(fake)

        status = client.apply_profile("icmp-unreach", allow_ips=["1.2.3.4"])

        self.assertEqual(status.profile, "icmp-unreach")
        self.assertEqual(status.icmp_unreach_mode, "xt-reject")
        self.assertIsNone(status.fallback)
        self.assertEqual(status.unreachable_routes, ())
        self.assertEqual(status.allowed_ips, (*DEFAULT_WHITELISTED_IPS, "1.2.3.4"))
        self.assertEqual(
            fake.chains[CHAIN_NAME],
            build_profile_rules("icmp-unreach", ["1.2.3.4"]),
        )
        self.assertEqual(fake.jumps_to_chain(), [["-o", "rmnet_data0", "-j", CHAIN_NAME]])
        self.assertNotIn(PROBE_CHAIN, fake.chains)
        self.assertNotIn(IN_CHAIN_NAME, fake.chains)
        self.assertNotIn(NAT_CHAIN_NAME, fake.nat_chains)
        self.assertFalse(fake.tspu_sim_running)

    def test_icmp_unreach_falls_back_to_ip_route_when_xt_reject_missing(self) -> None:
        fake = _FakeAdb(
            xt_reject_supported=False,
            ip_rule_output="0:\tfrom all lookup local\n14000:\tfrom all oif rmnet_data0 lookup 1004\n",
            chain_rules=build_profile_rules("soft"),
            output_rules=[["-o", "rmnet_data0", "-j", CHAIN_NAME]],
            in_chain_rules=build_input_rules("soft"),
            input_rules=[["-i", "rmnet_data0", "-j", IN_CHAIN_NAME]],
            nat_chain_rules=build_nat_rules("soft"),
            nat_output_rules=[["-o", "rmnet_data0", "-p", "tcp", "-j", NAT_CHAIN_NAME]],
            tspu_sim_pid=4242,
        )
        client = self._client(fake)

        status = client.apply_profile("icmp-unreach", allow_ips=["1.2.3.4"])
        expected_cidrs = build_unreachable_cidrs(["1.2.3.4"])

        self.assertEqual(status.profile, "icmp-unreach")
        self.assertEqual(status.icmp_unreach_mode, "ip-route")
        self.assertEqual(status.fallback, "ip-route-unreachable")
        self.assertEqual(
            status.unreachable_routes,
            tuple(f"unreachable {cidr} table 1004" for cidr in expected_cidrs),
        )
        self.assertEqual(fake.unreachable_routes, [(cidr, "1004") for cidr in expected_cidrs])
        self.assertNotIn(CHAIN_NAME, fake.chains)
        self.assertNotIn(PROBE_CHAIN, fake.chains)
        self.assertNotIn(IN_CHAIN_NAME, fake.chains)
        self.assertNotIn(NAT_CHAIN_NAME, fake.nat_chains)
        self.assertEqual(fake.output_rules, [])
        self.assertEqual(fake.input_rules, [])
        self.assertEqual(fake.nat_output_rules, [])
        self.assertFalse(fake.tspu_sim_running)

    def test_icmp_unreach_fallback_uses_ip_route_table_when_ip_rule_empty(self) -> None:
        fake = _FakeAdb(
            xt_reject_supported=False,
            ip_rule_output="",
            ip_route_output="default via 10.0.2.2 dev rmnet_data0 table 1004 proto static\n",
        )
        status = self._client(fake).apply_profile("icmp-unreach")
        self.assertEqual(status.profile, "icmp-unreach")
        self.assertEqual(status.icmp_unreach_mode, "ip-route")
        self.assertEqual(status.fallback, "ip-route-unreachable")
        self.assertTrue(all(tbl == "1004" for _, tbl in fake.unreachable_routes))

    def test_icmp_unreach_fallback_rolls_back_routes_on_partial_failure(self) -> None:
        fake = _FakeAdb(xt_reject_supported=False, fail_ip_route_add_at=3)
        client = self._client(fake)

        with self.assertRaises(StandError):
            client.apply_profile("icmp-unreach", allow_ips=["1.2.3.4"])

        self.assertEqual(fake.unreachable_routes, [])
        del_calls = [call for call in fake.ip_route_calls if call[:1] == ["del"]]
        self.assertEqual(len(del_calls), 2)

    def test_icmp_unreach_fallback_raises_when_routing_table_unknown(self) -> None:
        fake = _FakeAdb(xt_reject_supported=False, ip_rule_output="", ip_route_output="")
        with self.assertRaisesRegex(StandError, "таблицу маршрутизации"):
            self._client(fake).apply_profile("icmp-unreach")
        self.assertEqual(fake.unreachable_routes, [])

    def test_icmp_unreach_fallback_reapply_with_different_allow_ips_cleans_stale_routes(self) -> None:
        fake = _FakeAdb(xt_reject_supported=False)
        client = self._client(fake)

        client.apply_profile("icmp-unreach", allow_ips=["1.2.3.4"])
        status = client.apply_profile("icmp-unreach", allow_ips=["5.6.7.8"])
        expected_cidrs = build_unreachable_cidrs(["5.6.7.8"])

        self.assertEqual(status.profile, "icmp-unreach")
        self.assertEqual(len(fake.unreachable_routes), len(expected_cidrs))
        self.assertEqual(
            set(fake.unreachable_routes),
            {(cidr, "rmnet_data0") for cidr in expected_cidrs},
        )

    def test_icmp_unreach_fallback_cleans_routes_on_profile_switch_and_off(self) -> None:
        for target in ("off", "hard", "down", "soft"):
            with self.subTest(target=target):
                fake = _FakeAdb(xt_reject_supported=False)
                client = self._client(fake)
                client.apply_profile("icmp-unreach")
                self.assertTrue(fake.unreachable_routes)

                status = client.apply_profile(target)
                self.assertEqual(status.profile, target)
                self.assertIsNone(status.fallback)
                self.assertIsNone(status.icmp_unreach_mode)
                self.assertEqual(status.unreachable_routes, ())
                self.assertEqual(fake.unreachable_routes, [])

    def test_icmp_unreach_xt_reject_cleans_stale_unreachable_routes(self) -> None:
        fake = _FakeAdb(
            xt_reject_supported=True,
            unreachable_routes=[("1.0.0.0/8", "rmnet_data0")],
        )
        status = self._client(fake).apply_profile("icmp-unreach")
        self.assertEqual(status.profile, "icmp-unreach")
        self.assertEqual(status.icmp_unreach_mode, "xt-reject")
        self.assertIsNone(status.fallback)
        self.assertEqual(status.unreachable_routes, ())
        self.assertEqual(fake.unreachable_routes, [])

    def test_switching_profiles_never_leaves_cell_traffic_unfiltered(self) -> None:
        transitions = (("soft", "hard"), ("hard", "down"), ("down", "soft"), ("hard", "hard"))
        for old, new in transitions:
            with self.subTest(old=old, new=new):
                fake = _FakeAdb(
                    chain_rules=build_profile_rules(old),
                    output_rules=[["-j", "oem_out"], ["-o", "rmnet_data0", "-j", CHAIN_NAME]],
                    in_chain_rules=build_input_rules(old),
                    input_rules=[["-i", "rmnet_data0", "-j", IN_CHAIN_NAME]],
                    nat_chain_rules=build_nat_rules(old) if old == "soft" else None,
                    nat_output_rules=(
                        [["-o", "rmnet_data0", "-p", "tcp", "-j", NAT_CHAIN_NAME]]
                        if old == "soft"
                        else None
                    ),
                    tspu_sim_pid=4242 if old == "soft" else None,
                )
                fake.chains["oem_out"] = []
                status = self._client(fake).apply_profile(new)

                allowed = ([[], build_profile_rules(old)], [[], build_profile_rules(new)])
                for state in fake.effective_history:
                    self.assertIn(state, allowed)
                self.assertEqual(status.profile, new)
                self.assertEqual(
                    fake.output_rules,
                    [["-j", "oem_out"], ["-o", "rmnet_data0", "-j", CHAIN_NAME]],
                )
                self.assertEqual(fake.chains[CHAIN_NAME], build_profile_rules(new))
                self.assertEqual(fake.chains[IN_CHAIN_NAME], build_input_rules(new))
                self.assertEqual(fake.input_rules, [["-i", "rmnet_data0", "-j", IN_CHAIN_NAME]])
                self.assertNotIn(STAGING_CHAIN, fake.chains)
                self.assertNotIn(NAT_STAGING_CHAIN, fake.nat_chains)
                if new == "soft":
                    self.assertEqual(fake.nat_chains[NAT_CHAIN_NAME], build_nat_rules("soft"))
                    self.assertTrue(fake.tspu_sim_running)
                else:
                    self.assertNotIn(NAT_CHAIN_NAME, fake.nat_chains)
                    self.assertEqual(fake.nat_output_rules, [])
                    self.assertFalse(fake.tspu_sim_running)

    def test_enabling_profile_from_off_applies_full_rules_in_one_step(self) -> None:
        fake = _FakeAdb()
        self._client(fake).apply_profile("hard")

        states = [state for state in fake.effective_history if state]
        self.assertTrue(states)
        self.assertTrue(all(state == [build_profile_rules("hard")] for state in states))
        first = fake.effective_history.index(states[0])
        self.assertTrue(all(fake.effective_history[first:]))

    def test_leftover_staging_chain_is_replaced_and_removed(self) -> None:
        fake = _FakeAdb(
            chain_rules=build_profile_rules("soft"),
            output_rules=[
                ["-o", "rmnet_data0", "-j", STAGING_CHAIN],
                ["-o", "rmnet_data0", "-j", CHAIN_NAME],
            ],
            nat_chain_rules=build_nat_rules("soft"),
            nat_output_rules=[
                ["-o", "rmnet_data0", "-p", "tcp", "-j", NAT_STAGING_CHAIN],
                ["-o", "rmnet_data0", "-p", "tcp", "-j", NAT_CHAIN_NAME],
            ],
            tspu_sim_pid=4242,
        )
        fake.chains[STAGING_CHAIN] = [["-p", "tcp", "--dport", "80", "-j", "DROP"]]
        fake.nat_chains[NAT_STAGING_CHAIN] = build_nat_rules("soft")

        status = self._client(fake).apply_profile("down")

        self.assertEqual(status.profile, "down")
        self.assertEqual(fake.output_rules, [["-o", "rmnet_data0", "-j", CHAIN_NAME]])
        self.assertNotIn(STAGING_CHAIN, fake.chains)
        self.assertNotIn(NAT_CHAIN_NAME, fake.nat_chains)
        self.assertNotIn(NAT_STAGING_CHAIN, fake.nat_chains)
        self.assertEqual(fake.nat_output_rules, [])
        self.assertFalse(fake.tspu_sim_running)

    def test_reapplying_same_profile_is_idempotent(self) -> None:
        fake = _FakeAdb()
        client = self._client(fake)

        client.apply_profile("soft")
        first_filter = [list(rule) for rule in fake.chains[CHAIN_NAME]]
        first_nat = [list(rule) for rule in fake.nat_chains[NAT_CHAIN_NAME]]
        client.apply_profile("soft")

        self.assertEqual(fake.chains[CHAIN_NAME], first_filter)
        self.assertEqual(fake.nat_chains[NAT_CHAIN_NAME], first_nat)
        self.assertEqual(len(fake.jumps_to_chain()), 1)
        self.assertEqual(len(fake.jumps_to_nat_chain()), 1)

    def test_off_removes_filter_and_nat_chains_stops_tspu_sim_and_disables_wifi(self) -> None:
        fake = _FakeAdb(
            chain_rules=build_profile_rules("soft"),
            output_rules=[["-o", "rmnet_data0", "-j", CHAIN_NAME]],
            nat_chain_rules=build_nat_rules("soft"),
            nat_output_rules=[["-o", "rmnet_data0", "-p", "tcp", "-j", NAT_CHAIN_NAME]],
            tspu_sim_pid=5151,
        )

        status = self._client(fake).apply_profile("off", wifi="off")

        self.assertEqual(status.profile, "off")
        self.assertNotIn(CHAIN_NAME, fake.chains)
        self.assertNotIn(NAT_CHAIN_NAME, fake.nat_chains)
        self.assertEqual(fake.output_rules, [])
        self.assertEqual(fake.nat_output_rules, [])
        self.assertFalse(fake.tspu_sim_running)
        self.assertEqual(fake.killed_pids, [])
        self.assertGreaterEqual(fake.pkill_calls, 1)
        self.assertNotIn(TSPU_SIM_REMOTE_PID, fake.remote_files)
        self.assertEqual(fake.svc_calls, ["disable"])
        self.assertFalse(status.wifi_enabled)

    def test_apply_requires_root(self) -> None:
        fake = _FakeAdb(uid="2000")

        with self.assertRaises(StandError):
            self._client(fake).apply_profile("soft")
        self.assertEqual(fake.iptables_calls, [])

    def test_apply_rejects_non_cellular_detected_interface(self) -> None:
        for bad in ("lo", "wlan0", "tun0"):
            block = (
                "  NetworkAgentInfo{network{100} nc{[ Transports: CELLULAR ]}\n"
                f"    InterfaceName: {bad}\n"
            )
            fake = _FakeAdb(connectivity=_connectivity(block))
            with self.subTest(bad=bad), self.assertRaises(StandError):
                self._client(fake).apply_profile("soft")
            self.assertEqual(fake.iptables_calls, [])

    def test_apply_without_cellular_network_is_rejected(self) -> None:
        fake = _FakeAdb(connectivity=_connectivity(WIFI_BLOCK))

        with self.assertRaises(StandError):
            self._client(fake).apply_profile("hard")
        self.assertEqual(fake.iptables_calls, [])

    def test_invalid_inputs_are_rejected_before_adb(self) -> None:
        fake = _FakeAdb()

        with self.assertRaises(StandError):
            self._client(fake).apply_profile("soft", allow_ips=["999.1.1.1"])
        with self.assertRaises(StandError):
            self._client(fake).apply_profile("soft", sni_policy="unknown")
        with self.assertRaises(StandError):
            self._client(fake).apply_profile("soft", allow_sni=["bad;domain"])
        # Опции лимитов валидируются до ветвления по профилю: hard тоже обязан их отклонить.
        with self.assertRaises(StandError):
            self._client(fake).apply_profile(
                "hard", rate_limit=RateLimitOptions(tcp_cap=-1)
            )
        with self.assertRaises(StandError):
            self._client(fake).apply_profile(
                "off", rate_limit=RateLimitOptions(icmp_mute_drop_rate=2.0)
            )
        self.assertEqual(fake.calls, [])

    def test_wifi_on_enables_wifi(self) -> None:
        fake = _FakeAdb(wifi_on=False)
        status = self._client(fake).apply_profile("off", wifi="on")

        self.assertEqual(fake.svc_calls, ["enable"])
        self.assertTrue(status.wifi_enabled)


class IcmpMuteCleanupTests(_ClientTestMixin, unittest.TestCase):
    @staticmethod
    def _seed_mute_chain(fake: _FakeAdb) -> None:
        fake.chains[ICMP_MUTE_CHAIN] = [
            ["-p", "icmp", "--icmp-type", "echo-reply", "-j", "DROP"]
        ]
        fake.input_rules.insert(0, ["-i", "rmnet_data0", "-j", ICMP_MUTE_CHAIN])

    def _assert_mute_chain_gone(self, fake: _FakeAdb) -> None:
        self.assertNotIn(ICMP_MUTE_CHAIN, fake.chains)
        self.assertFalse(
            any(rule[-1] == ICMP_MUTE_CHAIN for rule in fake.input_rules)
        )
        self.assertFalse(
            any(rule[-1] == ICMP_MUTE_CHAIN for rule in fake.output_rules)
        )

    def test_off_hard_and_down_remove_dynamic_icmp_mute_chain(self) -> None:
        for profile in ("off", "hard", "down"):
            with self.subTest(profile=profile):
                fake = _FakeAdb()
                self._seed_mute_chain(fake)
                self._client(fake).apply_profile(profile)
                self._assert_mute_chain_gone(fake)

    def test_stop_tspu_sim_removes_dynamic_icmp_mute_chain(self) -> None:
        fake = _FakeAdb(tspu_sim_pid=4321)
        self._seed_mute_chain(fake)
        self._client(fake)._stop_tspu_sim()
        self._assert_mute_chain_gone(fake)
        self.assertFalse(fake.tspu_sim_running)

    def test_reapplying_soft_removes_stale_icmp_mute_chain(self) -> None:
        fake = _FakeAdb()
        client = self._client(fake)
        client.apply_profile("soft")
        self._seed_mute_chain(fake)

        client.apply_profile("soft")

        self._assert_mute_chain_gone(fake)

    def test_stop_tspu_sim_cleans_mute_chain_only_after_process_stops(self) -> None:
        fake = _FakeAdb(tspu_sim_pid=4321)
        self._seed_mute_chain(fake)
        client = self._client(fake)
        running_at_cleanup: list[bool] = []
        original = client._cleanup_icmp_mute_chain

        def spy() -> None:
            running_at_cleanup.append(fake.tspu_sim_running)
            original()

        with mock.patch.object(client, "_cleanup_icmp_mute_chain", side_effect=spy):
            client._stop_tspu_sim()

        self.assertEqual(running_at_cleanup, [False])
        self.assertFalse(fake.tspu_sim_running)
        self._assert_mute_chain_gone(fake)

    def test_off_cleans_mute_chain_only_after_tspu_sim_stops(self) -> None:
        fake = _FakeAdb(tspu_sim_pid=5151)
        self._seed_mute_chain(fake)

        self._client(fake).apply_profile("off", wifi="off")

        stop_index = next(
            index
            for index, call in enumerate(fake.calls)
            if any("pkill -x tspu-sim" in part for part in call)
        )
        mute_index = next(
            index
            for index, call in enumerate(fake.calls)
            if any(ICMP_MUTE_CHAIN in part for part in call)
        )
        self.assertLess(stop_index, mute_index)
        self._assert_mute_chain_gone(fake)

    def test_reset_cleans_mute_chain_only_after_tspu_sim_stops(self) -> None:
        fake = _FakeAdb(tspu_sim_pid=5252)
        self._seed_mute_chain(fake)

        status = self._client(fake).reset()

        self.assertEqual(status.profile, "off")
        stop_index = next(
            index
            for index, call in enumerate(fake.calls)
            if any("pkill -x tspu-sim" in part for part in call)
        )
        mute_index = next(
            index
            for index, call in enumerate(fake.calls)
            if any(ICMP_MUTE_CHAIN in part for part in call)
        )
        self.assertLess(stop_index, mute_index)
        self._assert_mute_chain_gone(fake)

    def test_cleanup_icmp_mute_chain_raises_when_chain_survives(self) -> None:
        fake = _FakeAdb()
        self._seed_mute_chain(fake)
        client = self._client(fake)
        original = fake._iptables_command

        def stubborn(argv: list[str], *, table: str = "filter") -> CommandResult:
            if argv[:1] == ["-X"] and argv[1:2] == [ICMP_MUTE_CHAIN]:
                return _fail("iptables: Directory not empty.")
            return original(argv, table=table)

        fake._iptables_command = stubborn  # type: ignore[method-assign]

        with self.assertRaisesRegex(StandError, ICMP_MUTE_CHAIN):
            client._cleanup_icmp_mute_chain()

    def test_status_marks_custom_when_mute_chain_left_outside_soft(self) -> None:
        for profile in ("off", "hard", "down"):
            with self.subTest(profile=profile):
                fake = _FakeAdb(
                    chain_rules=(
                        None if profile == "off" else build_profile_rules(profile)
                    ),
                    output_rules=(
                        []
                        if profile == "off"
                        else [["-o", "rmnet_data0", "-j", CHAIN_NAME]]
                    ),
                    in_chain_rules=(
                        None if profile == "off" else build_input_rules(profile)
                    ),
                    input_rules=(
                        []
                        if profile == "off"
                        else [["-i", "rmnet_data0", "-j", IN_CHAIN_NAME]]
                    ),
                )
                self._seed_mute_chain(fake)
                self.assertEqual(self._client(fake).status().profile, "custom")

    def test_status_keeps_soft_profile_with_active_mute_chain(self) -> None:
        fake = _FakeAdb()
        client = self._client(fake)
        client.apply_profile("soft")
        self._seed_mute_chain(fake)

        self.assertEqual(client.status().profile, "soft")

    def test_cleanup_icmp_mute_chain_also_removes_legacy_output_jump(self) -> None:
        fake = _FakeAdb()
        fake.chains[ICMP_MUTE_CHAIN] = [
            ["-p", "icmp", "--icmp-type", "echo-request", "-j", "DROP"]
        ]
        fake.output_rules.insert(0, ["-o", "rmnet_data0", "-j", ICMP_MUTE_CHAIN])

        self._client(fake)._cleanup_icmp_mute_chain()

        self._assert_mute_chain_gone(fake)

    def test_status_marks_custom_when_legacy_output_mute_jump_present_in_soft(self) -> None:
        fake = _FakeAdb()
        client = self._client(fake)
        client.apply_profile("soft")
        fake.chains[ICMP_MUTE_CHAIN] = [
            ["-p", "icmp", "--icmp-type", "echo-request", "-j", "DROP"]
        ]
        fake.output_rules.insert(0, ["-o", "rmnet_data0", "-j", ICMP_MUTE_CHAIN])

        self.assertEqual(client.status().profile, "custom")


class StatusTests(_ClientTestMixin, unittest.TestCase):
    def test_detects_every_profile_from_actual_rules(self) -> None:
        cases = (
            (
                "soft",
                build_profile_rules("soft"),
                build_nat_rules("soft"),
                build_input_rules("soft"),
            ),
            (
                "half-bs",
                build_profile_rules("half-bs"),
                build_nat_rules("half-bs"),
                build_input_rules("half-bs"),
            ),
            ("hard", build_profile_rules("hard"), None, build_input_rules("hard")),
            ("down", build_profile_rules("down"), None, build_input_rules("down")),
            ("custom", [["-p", "tcp", "--dport", "80", "-j", "DROP"]], None, None),
            ("custom", build_profile_rules("soft"), None, build_input_rules("soft")),
            ("custom", build_profile_rules("soft"), build_nat_rules("soft"), None),
            ("custom", build_profile_rules("half-bs"), None, build_input_rules("half-bs")),
            ("custom", build_profile_rules("half-bs"), build_nat_rules("half-bs"), None),
            ("custom", build_profile_rules("hard"), build_nat_rules("soft"), build_input_rules("hard")),
            ("custom", build_profile_rules("hard"), None, None),
            ("custom", build_profile_rules("down"), None, None),
        )
        for expected, rules, nat_rules, in_rules in cases:
            fake = _FakeAdb(
                chain_rules=rules,
                output_rules=[["-o", "rmnet_data0", "-j", CHAIN_NAME]],
                in_chain_rules=in_rules,
                input_rules=(
                    [["-i", "rmnet_data0", "-j", IN_CHAIN_NAME]]
                    if in_rules is not None
                    else None
                ),
                nat_chain_rules=nat_rules,
                nat_output_rules=(
                    [["-o", "rmnet_data0", "-p", "tcp", "-j", NAT_CHAIN_NAME]]
                    if nat_rules is not None
                    else None
                ),
                tspu_sim_pid=4242 if nat_rules is not None else None,
            )
            with self.subTest(
                expected=expected,
                has_nat=nat_rules is not None,
                has_in=in_rules is not None,
            ):
                self.assertEqual(self._client(fake).status().profile, expected)

        off_fake = _FakeAdb()
        self.assertEqual(self._client(off_fake).status().profile, "off")

    def test_detect_profile_rejects_corrupted_soft_input_chain(self) -> None:
        soft_rules = _rule_lines(build_profile_rules("soft"), CHAIN_NAME)
        soft_nat = _rule_lines(build_nat_rules("soft"), NAT_CHAIN_NAME)
        valid_in = build_input_rules("soft")
        drop_rule = valid_in[-1]

        damaged_cases = (
            ("drop_only", [drop_rule]),
            ("drop_before_return", [drop_rule, *valid_in[:-1]]),
            ("missing_safety_rule", valid_in[1:]),
            ("missing_allow_ip", [rule for rule in valid_in if DEFAULT_WHITELISTED_IPS[0] not in rule]),
        )
        for name, in_rules in damaged_cases:
            with self.subTest(name=name):
                profile = detect_profile(
                    soft_rules,
                    soft_nat,
                    in_rule_lines=_rule_lines(in_rules, IN_CHAIN_NAME),
                )
                self.assertEqual(profile, "custom")

    def test_reports_custom_for_unattached_chains_wrong_iface_or_mismatched_nat_port_mark(
        self,
    ) -> None:
        # Цепочка filter есть, но прыжка из OUTPUT нет -> custom.
        for profile in ("soft", "hard", "down"):
            with self.subTest(case="missing_filter_jump", profile=profile):
                fake = _FakeAdb(
                    chain_rules=build_profile_rules(profile),
                    in_chain_rules=build_input_rules(profile),
                    input_rules=[["-i", "rmnet_data0", "-j", IN_CHAIN_NAME]],
                    nat_chain_rules=build_nat_rules(profile) if profile == "soft" else None,
                    nat_output_rules=(
                        [["-o", "rmnet_data0", "-p", "tcp", "-j", NAT_CHAIN_NAME]]
                        if profile == "soft"
                        else None
                    ),
                )
                self.assertEqual(self._client(fake).status().profile, "custom")

        # Прыжок filter висит на другом интерфейсе (не на текущем $CELL_IF) -> custom.
        fake_wrong_filter_if = _FakeAdb(
            chain_rules=build_profile_rules("hard"),
            output_rules=[["-o", "radio0", "-j", CHAIN_NAME]],
            in_chain_rules=build_input_rules("hard"),
            input_rules=[["-i", "rmnet_data0", "-j", IN_CHAIN_NAME]],
        )
        self.assertEqual(self._client(fake_wrong_filter_if).status().profile, "custom")

        # В hard прыжок INPUT висит на чужом интерфейсе -> custom.
        fake_hard_wrong_in_if = _FakeAdb(
            chain_rules=build_profile_rules("hard"),
            output_rules=[["-o", "rmnet_data0", "-j", CHAIN_NAME]],
            in_chain_rules=build_input_rules("hard"),
            input_rules=[["-i", "radio0", "-j", IN_CHAIN_NAME]],
        )
        self.assertEqual(self._client(fake_hard_wrong_in_if).status().profile, "custom")

        # В soft цепочка nat есть, но прыжка OUTPUT -> RUMAP_WL_NAT нет -> custom.
        fake_missing_nat_jump = _FakeAdb(
            chain_rules=build_profile_rules("soft"),
            output_rules=[["-o", "rmnet_data0", "-j", CHAIN_NAME]],
            in_chain_rules=build_input_rules("soft"),
            input_rules=[["-i", "rmnet_data0", "-j", IN_CHAIN_NAME]],
            nat_chain_rules=build_nat_rules("soft"),
        )
        self.assertEqual(self._client(fake_missing_nat_jump).status().profile, "custom")

        # В soft цепочка RUMAP_WL_IN есть, но прыжка INPUT -> RUMAP_WL_IN нет -> custom.
        fake_missing_in_jump = _FakeAdb(
            chain_rules=build_profile_rules("soft"),
            output_rules=[["-o", "rmnet_data0", "-j", CHAIN_NAME]],
            in_chain_rules=build_input_rules("soft"),
            nat_chain_rules=build_nat_rules("soft"),
            nat_output_rules=[["-o", "rmnet_data0", "-p", "tcp", "-j", NAT_CHAIN_NAME]],
        )
        self.assertEqual(self._client(fake_missing_in_jump).status().profile, "custom")

        # В soft прыжок INPUT висит на чужом интерфейсе -> custom.
        fake_wrong_in_if = _FakeAdb(
            chain_rules=build_profile_rules("soft"),
            output_rules=[["-o", "rmnet_data0", "-j", CHAIN_NAME]],
            in_chain_rules=build_input_rules("soft"),
            input_rules=[["-i", "radio0", "-j", IN_CHAIN_NAME]],
            nat_chain_rules=build_nat_rules("soft"),
            nat_output_rules=[["-o", "rmnet_data0", "-p", "tcp", "-j", NAT_CHAIN_NAME]],
        )
        self.assertEqual(self._client(fake_wrong_in_if).status().profile, "custom")

        # В soft прыжок nat висит на чужом интерфейсе -> custom.
        fake_wrong_nat_if = _FakeAdb(
            chain_rules=build_profile_rules("soft"),
            output_rules=[["-o", "rmnet_data0", "-j", CHAIN_NAME]],
            nat_chain_rules=build_nat_rules("soft"),
            nat_output_rules=[["-o", "radio0", "-p", "tcp", "-j", NAT_CHAIN_NAME]],
        )
        self.assertEqual(self._client(fake_wrong_nat_if).status().profile, "custom")

        # В soft REDIRECT указывает на чужой порт -> custom.
        fake_wrong_nat_port = _FakeAdb(
            chain_rules=build_profile_rules("soft"),
            output_rules=[["-o", "rmnet_data0", "-j", CHAIN_NAME]],
            nat_chain_rules=build_nat_rules("soft", port=TSPU_SIM_PORT + 1),
            nat_output_rules=[["-o", "rmnet_data0", "-p", "tcp", "-j", NAT_CHAIN_NAME]],
        )
        self.assertEqual(self._client(fake_wrong_nat_port).status().profile, "custom")

        # В soft --mark не совпадает с TSPU_SIM_SO_MARK -> custom.
        fake_wrong_nat_mark = _FakeAdb(
            chain_rules=build_profile_rules("soft"),
            output_rules=[["-o", "rmnet_data0", "-j", CHAIN_NAME]],
            nat_chain_rules=build_nat_rules("soft", so_mark=0x99),
            nat_output_rules=[["-o", "rmnet_data0", "-p", "tcp", "-j", NAT_CHAIN_NAME]],
        )
        self.assertEqual(self._client(fake_wrong_nat_mark).status().profile, "custom")

        # В soft nat-правила на 18443, но tspu-sim слушает другой порт -> custom.
        fake_mismatched_proc_port = _FakeAdb(
            chain_rules=build_profile_rules("soft"),
            output_rules=[["-o", "rmnet_data0", "-j", CHAIN_NAME]],
            nat_chain_rules=build_nat_rules("soft"),
            nat_output_rules=[["-o", "rmnet_data0", "-p", "tcp", "-j", NAT_CHAIN_NAME]],
            tspu_sim_pid=5555,
            tspu_sim_cmdline=build_tspu_sim_args(
                allow_ips=DEFAULT_WHITELISTED_IPS,
                cell_interface="rmnet_data0",
                port=TSPU_SIM_PORT + 100,
            ),
        )
        self.assertEqual(self._client(fake_mismatched_proc_port).status().profile, "custom")

    def test_reports_wifi_cellular_vpn_and_allowed_ips(self) -> None:
        rules = build_profile_rules("soft", ["1.2.3.4"])
        in_rules = build_input_rules("soft", ["1.2.3.4"])
        fake = _FakeAdb(
            connectivity=CELL_WIFI_VPN,
            chain_rules=rules,
            output_rules=[["-o", "rmnet_data0", "-j", CHAIN_NAME]],
            in_chain_rules=in_rules,
            input_rules=[["-i", "rmnet_data0", "-j", IN_CHAIN_NAME]],
            nat_chain_rules=build_nat_rules("soft"),
            nat_output_rules=[["-o", "rmnet_data0", "-p", "tcp", "-j", NAT_CHAIN_NAME]],
            tspu_sim_pid=4242,
            wifi_on=True,
        )

        status = self._client(fake).status()

        self.assertEqual(status.profile, "soft")
        self.assertEqual(status.cell_interface, "rmnet_data0")
        self.assertTrue(status.wifi_enabled)
        self.assertTrue(status.wifi_connected)
        self.assertEqual(status.wifi_interface, "wlan0")
        self.assertTrue(status.cellular_connected)
        self.assertTrue(status.vpn_active)
        self.assertEqual(status.vpn_interface, "tun0")
        self.assertEqual(status.allowed_ips, (*DEFAULT_WHITELISTED_IPS, "1.2.3.4"))
        self.assertEqual(status.rules, tuple(_rule_lines(rules)))
        self.assertEqual(status.in_rules, tuple(_rule_lines(in_rules, chain=IN_CHAIN_NAME)))

    def test_reports_vpn_without_wifi(self) -> None:
        fake = _FakeAdb(
            connectivity=_connectivity(CELL_BLOCK, VPN_BLOCK),
            chain_rules=build_profile_rules("hard"),
            output_rules=[["-o", "rmnet_data0", "-j", CHAIN_NAME]],
            in_chain_rules=build_input_rules("hard"),
            input_rules=[["-i", "rmnet_data0", "-j", IN_CHAIN_NAME]],
            wifi_on=False,
        )
        status = self._client(fake).status()

        self.assertEqual(status.profile, "hard")
        self.assertFalse(status.wifi_enabled)
        self.assertFalse(status.wifi_connected)
        self.assertIsNone(status.wifi_interface)
        self.assertTrue(status.vpn_active)
        self.assertEqual(status.vpn_interface, "tun0")

    def test_allowed_ips_ignore_safety_networks(self) -> None:
        rules = build_profile_rules("soft", ["1.2.3.4"])
        self.assertEqual(
            extract_allowed_ips(_rule_lines(rules)),
            (*DEFAULT_WHITELISTED_IPS, "1.2.3.4"),
        )

    def test_extract_allowed_ips_preserves_cidr_and_ignores_safety_networks(self) -> None:
        rules = build_profile_rules("soft", ["192.168.1.5/24", "1.2.3.4"])
        self.assertEqual(
            extract_allowed_ips(_rule_lines(rules)),
            (*DEFAULT_WHITELISTED_IPS, "192.168.1.0/24", "1.2.3.4"),
        )

    def test_parses_real_android_iptables_s_output_for_all_profiles(self) -> None:
        real_soft = [
            "-N RUMAP_WL",
            "-A RUMAP_WL -d 127.0.0.0/8 -j RETURN",
            "-A RUMAP_WL -d 10.0.2.0/24 -j RETURN",
            "-A RUMAP_WL -d 77.88.55.242/32 -j RETURN",
            "-A RUMAP_WL -d 1.2.3.4/32 -j RETURN",
            "-A RUMAP_WL -p udp -m udp --dport 443 -j DROP",
            "-A RUMAP_WL -p icmp -m icmp --icmp-type 8 -j NFLOG --nflog-group 42",
        ]
        real_soft_in = [
            "-N RUMAP_WL_IN",
            "-A RUMAP_WL_IN -s 127.0.0.0/8 -j RETURN",
            "-A RUMAP_WL_IN -s 10.0.2.0/24 -j RETURN",
            "-A RUMAP_WL_IN -s 77.88.55.242/32 -j RETURN",
            "-A RUMAP_WL_IN -s 1.2.3.4/32 -j RETURN",
            "-A RUMAP_WL_IN -p icmp -m icmp --icmp-type 0 -j DROP",
        ]
        real_soft_nat = [
            "-N RUMAP_WL_NAT",
            "-A RUMAP_WL_NAT -d 127.0.0.0/8 -j RETURN",
            "-A RUMAP_WL_NAT -d 10.0.2.0/24 -j RETURN",
            "-A RUMAP_WL_NAT -m mark --mark 0x55 -j RETURN",
            "-A RUMAP_WL_NAT -p tcp -m tcp --dport 443 -j REDIRECT --to-ports 18443",
            "-A RUMAP_WL_NAT -p tcp -m tcp --dport 80 -j REDIRECT --to-ports 18443",
        ]
        real_soft_nat_with_mask = [
            "-N RUMAP_WL_NAT",
            "-A RUMAP_WL_NAT -m mark --mark 0x55/0xffffffff -j RETURN",
            "-A RUMAP_WL_NAT -p tcp -m tcp --dport 443 -j REDIRECT --to-ports 18443",
            "-A RUMAP_WL_NAT -p tcp -m tcp --dport 80 -j REDIRECT --to-ports 18443",
        ]
        real_soft_nat_wrong_port = [
            "-N RUMAP_WL_NAT",
            "-A RUMAP_WL_NAT -m mark --mark 0x55 -j RETURN",
            "-A RUMAP_WL_NAT -p tcp -m tcp --dport 443 -j REDIRECT --to-ports 19443",
            "-A RUMAP_WL_NAT -p tcp -m tcp --dport 80 -j REDIRECT --to-ports 19443",
        ]
        real_soft_nat_wrong_mark = [
            "-N RUMAP_WL_NAT",
            "-A RUMAP_WL_NAT -m mark --mark 0x66 -j RETURN",
            "-A RUMAP_WL_NAT -p tcp -m tcp --dport 443 -j REDIRECT --to-ports 18443",
            "-A RUMAP_WL_NAT -p tcp -m tcp --dport 80 -j REDIRECT --to-ports 18443",
        ]
        real_hard = [
            "-N RUMAP_WL",
            "-A RUMAP_WL -d 127.0.0.0/8 -j RETURN",
            "-A RUMAP_WL -d 10.0.2.0/24 -j RETURN",
            "-A RUMAP_WL -p tcp -m tcp --dport 443 -j DROP",
        ]
        real_hard_in = [
            "-N RUMAP_WL_IN",
            "-A RUMAP_WL_IN -s 127.0.0.0/8 -j RETURN",
            "-A RUMAP_WL_IN -s 10.0.2.0/24 -j RETURN",
            "-A RUMAP_WL_IN -s 77.88.55.242/32 -j RETURN",
            "-A RUMAP_WL_IN -p icmp -m icmp --icmp-type 0 -j DROP",
        ]
        real_down = [
            "-N RUMAP_WL",
            "-A RUMAP_WL -d 127.0.0.0/8 -j RETURN",
            "-A RUMAP_WL -d 10.0.2.0/24 -j RETURN",
            "-A RUMAP_WL -p tcp -m tcp --dport 443 -j DROP",
        ]
        real_down_in = [
            "-N RUMAP_WL_IN",
            "-A RUMAP_WL_IN -s 127.0.0.0/8 -j RETURN",
            "-A RUMAP_WL_IN -s 10.0.2.0/24 -j RETURN",
            "-A RUMAP_WL_IN -p icmp -m icmp --icmp-type 0/0 -j DROP",
        ]
        legacy_hard_output_drop = [
            "-N RUMAP_WL",
            "-A RUMAP_WL -d 127.0.0.0/8 -j RETURN",
            "-A RUMAP_WL -d 10.0.2.0/24 -j RETURN",
            "-A RUMAP_WL -p tcp -m tcp --dport 443 -j DROP",
            "-A RUMAP_WL -d 77.88.55.242/32 -p icmp -m icmp --icmp-type 8 -j RETURN",
            "-A RUMAP_WL -p icmp -m icmp --icmp-type 8 -j DROP",
        ]
        self.assertEqual(detect_profile(real_soft), "soft")
        self.assertEqual(detect_profile(real_soft, real_soft_nat), "soft")
        self.assertEqual(
            detect_profile(real_soft, real_soft_nat, in_rule_lines=real_soft_in), "soft"
        )
        self.assertEqual(
            detect_profile(real_soft, real_soft_nat, in_rule_lines=[]), "custom"
        )
        self.assertEqual(detect_profile(real_soft, real_soft_nat_with_mask), "soft")
        self.assertEqual(detect_profile(real_soft, real_soft_nat_wrong_port), "custom")
        self.assertEqual(detect_profile(real_soft, real_soft_nat_wrong_mark), "custom")
        self.assertEqual(detect_profile(real_soft, []), "custom")
        self.assertEqual(extract_allowed_ips(real_soft), ("77.88.55.242", "1.2.3.4"))
        self.assertEqual(detect_profile(real_hard, [], in_rule_lines=real_hard_in), "hard")
        self.assertEqual(detect_profile(real_hard, [], in_rule_lines=[]), "custom")
        self.assertEqual(detect_profile(legacy_hard_output_drop, [], in_rule_lines=[]), "custom")
        self.assertEqual(extract_allowed_ips(real_hard_in), ("77.88.55.242",))
        self.assertEqual(detect_profile(real_down, [], in_rule_lines=real_down_in), "down")
        self.assertEqual(extract_allowed_ips(real_down_in), ())
        real_icmp_unreach = [
            "-N RUMAP_WL",
            "-A RUMAP_WL -d 127.0.0.0/8 -j RETURN",
            "-A RUMAP_WL -d 10.0.2.0/24 -j RETURN",
            "-A RUMAP_WL -d 77.88.55.242/32 -j RETURN",
            "-A RUMAP_WL -j REJECT --reject-with icmp-net-unreachable",
        ]
        self.assertEqual(detect_profile(real_icmp_unreach, [], in_rule_lines=[]), "icmp-unreach")
        self.assertEqual(extract_allowed_ips(real_icmp_unreach), ("77.88.55.242",))
        self.assertEqual(
            detect_profile(real_icmp_unreach, real_soft_nat, in_rule_lines=[]),
            "custom",
        )
        self.assertEqual(
            detect_profile(real_icmp_unreach, [], in_rule_lines=real_down_in),
            "custom",
        )
        self.assertEqual(
            detect_profile([], [], in_rule_lines=[], unreachable_routes=["unreachable 1.0.0.0/8 table rmnet_data0"]),
            "icmp-unreach",
        )
        self.assertEqual(
            detect_profile(real_icmp_unreach, [], in_rule_lines=[], unreachable_routes=["unreachable 1.0.0.0/8 table rmnet_data0"]),
            "custom",
        )

    def test_status_detects_icmp_unreach_ip_route_fallback_and_custom_mismatches(self) -> None:
        cidrs = build_unreachable_cidrs(["1.2.3.4"])
        fake = _FakeAdb(
            unreachable_routes=[(cidr, "rmnet_data0") for cidr in cidrs],
        )
        status = self._client(fake).status()
        self.assertEqual(status.profile, "icmp-unreach")
        self.assertEqual(status.icmp_unreach_mode, "ip-route")
        self.assertEqual(status.fallback, "ip-route-unreachable")
        self.assertEqual(len(status.unreachable_routes), len(cidrs))

        wrong_table = _FakeAdb(
            unreachable_routes=[("1.0.0.0/8", "wlan0")],
        )
        wrong_status = self._client(wrong_table).status()
        self.assertEqual(wrong_status.profile, "custom")
        self.assertIsNone(wrong_status.icmp_unreach_mode)
        self.assertIsNone(wrong_status.fallback)
        self.assertEqual(wrong_status.unreachable_routes, ("unreachable 1.0.0.0/8 table wlan0",))

        disconnected_cell = _FakeAdb(
            connectivity=_connectivity(WIFI_BLOCK),
            unreachable_routes=[("1.0.0.0/8", "rmnet_data0")],
        )
        disc_status = self._client(disconnected_cell).status()
        self.assertEqual(disc_status.profile, "custom")
        self.assertEqual(disc_status.unreachable_routes, ("unreachable 1.0.0.0/8 table rmnet_data0",))

    def test_parses_real_android_iptables_s_output_for_half_bs_with_cidr(self) -> None:
        real_half_bs = [
            "-N RUMAP_WL",
            "-A RUMAP_WL -d 127.0.0.0/8 -j RETURN",
            "-A RUMAP_WL -d 10.0.2.0/24 -j RETURN",
            "-A RUMAP_WL -d 77.88.0.0/18 -j RETURN",
            "-A RUMAP_WL -d 198.51.100.0/24 -j RETURN",
            "-A RUMAP_WL -d 1.2.3.4/32 -j RETURN",
            "-A RUMAP_WL -p udp -m udp --dport 443 -j DROP",
            "-A RUMAP_WL -j RUMAP_WL_HALF_BS",
            "-A RUMAP_WL -p icmp -m icmp --icmp-type 8 -j NFLOG --nflog-group 42",
        ]
        real_half_bs_in = [
            "-N RUMAP_WL_IN",
            "-A RUMAP_WL_IN -s 127.0.0.0/8 -j RETURN",
            "-A RUMAP_WL_IN -s 10.0.2.0/24 -j RETURN",
            "-A RUMAP_WL_IN -s 77.88.0.0/18 -j RETURN",
            "-A RUMAP_WL_IN -s 198.51.100.0/24 -j RETURN",
            "-A RUMAP_WL_IN -s 1.2.3.4/32 -j RETURN",
            "-A RUMAP_WL_IN -p icmp -m icmp --icmp-type 0 -j DROP",
        ]
        real_half_bs_nat = [
            "-N RUMAP_WL_NAT",
            "-A RUMAP_WL_NAT -d 127.0.0.0/8 -j RETURN",
            "-A RUMAP_WL_NAT -d 10.0.2.0/24 -j RETURN",
            "-A RUMAP_WL_NAT -m mark --mark 0x55 -j RETURN",
            "-A RUMAP_WL_NAT -p tcp -m tcp --dport 443 -j REDIRECT --to-ports 18443",
            "-A RUMAP_WL_NAT -p tcp -m tcp --dport 80 -j REDIRECT --to-ports 18443",
        ]
        self.assertEqual(detect_profile(real_half_bs), "half-bs")
        self.assertEqual(
            detect_profile(real_half_bs, real_half_bs_nat, in_rule_lines=real_half_bs_in),
            "half-bs",
        )
        self.assertEqual(
            extract_allowed_ips(real_half_bs),
            ("77.88.0.0/18", "198.51.100.0/24", "1.2.3.4"),
        )
        missing_cidr_in = [line for line in real_half_bs_in if "198.51.100.0/24" not in line]
        self.assertEqual(
            detect_profile(real_half_bs, real_half_bs_nat, in_rule_lines=missing_cidr_in),
            "custom",
        )

    def test_status_includes_rate_limits_from_control_endpoint(self) -> None:
        control_status = {
            "preset": "fast",
            "tcp": {
                "enabled": True,
                "count": 5,
                "cap": 150,
                "hard_active": True,
                "hard_scheduled": True,
                "hard_start": "2026-12-01T12:00:00Z",
                "hard_until": "2026-12-01T12:00:20Z",
                "config": {
                    "cap": 150,
                    "reaction_lag_sec": 3,
                    "block_sec": 20,
                    "window_sec": 45,
                },
            },
            "icmp": {
                "enabled": True,
                "unique_count": 7,
                "cap": 150,
                "mute_active": True,
                "mute_until": "2026-12-01T12:00:45Z",
                "window_start": "2026-12-01T12:00:00Z",
                "last_forbidden_at": "2026-12-01T12:00:10Z",
                "config": {
                    "cap": 150,
                    "window_sec": 45,
                    "quiet_recovery_sec": 10,
                    "mute_drop_rate": 0.85,
                },
            },
        }
        fake = _FakeAdb(
            chain_rules=build_profile_rules("soft"),
            output_rules=[["-o", "rmnet_data0", "-j", CHAIN_NAME]],
            nat_chain_rules=build_nat_rules("soft"),
            nat_output_rules=[["-o", "rmnet_data0", "-p", "tcp", "-j", NAT_CHAIN_NAME]],
            tspu_sim_pid=4242,
            control_status=control_status,
        )

        status = self._client(fake).status()

        self.assertEqual(fake.control_calls, ["status"])
        self.assertEqual(status.rate_limits, control_status)
        self.assertEqual(status.to_dict()["rate_limits"], control_status)

    def test_status_tolerates_unavailable_control_endpoint(self) -> None:
        fake = _FakeAdb(
            chain_rules=build_profile_rules("soft"),
            output_rules=[["-o", "rmnet_data0", "-j", CHAIN_NAME]],
            nat_chain_rules=build_nat_rules("soft"),
            nat_output_rules=[["-o", "rmnet_data0", "-p", "tcp", "-j", NAT_CHAIN_NAME]],
            tspu_sim_pid=4242,
            control_error="connection refused",
        )

        status = self._client(fake).status()

        self.assertIsNone(status.rate_limits)
        self.assertIsNone(status.to_dict()["rate_limits"])

    def test_query_and_reset_buckets_use_control_commands(self) -> None:
        control_status = {"preset": "mts", "tcp": {"count": 1}, "icmp": {"unique_count": 2}}
        reset_status = {"preset": "mts", "tcp": {"count": 0}, "icmp": {"unique_count": 0}}
        fake = _FakeAdb(
            tspu_sim_pid=4242,
            control_status=control_status,
            reset_status=reset_status,
        )

        self.assertEqual(
            query_tspu_sim_status(
                fake,
                device="127.0.0.1:15565",
                adb_bin="/fake/adb",
                timeout_s=5.0,
            ),
            control_status,
        )
        self.assertEqual(self._client(fake).reset_buckets(), reset_status)
        self.assertEqual(fake.control_calls, ["status", "reset"])

    def test_reset_buckets_raises_stand_error_when_sim_unavailable(self) -> None:
        fake = _FakeAdb(control_error="tspu-sim: control endpoint is unavailable")
        with self.assertRaisesRegex(StandError, "сбросить окна"):
            reset_buckets(
                fake,
                device="127.0.0.1:15565",
                adb_bin="/fake/adb",
                timeout_s=5.0,
            )

    def test_status_queries_control_endpoint_from_actual_cmdline(self) -> None:
        custom_cmdline = build_tspu_sim_args(
            allow_ips=DEFAULT_WHITELISTED_IPS,
            cell_interface="rmnet_data0",
            control_port=19444,
        )
        fake = _FakeAdb(
            chain_rules=build_profile_rules("soft"),
            output_rules=[["-o", "rmnet_data0", "-j", CHAIN_NAME]],
            nat_chain_rules=build_nat_rules("soft"),
            nat_output_rules=[["-o", "rmnet_data0", "-p", "tcp", "-j", NAT_CHAIN_NAME]],
            tspu_sim_pid=4242,
            tspu_sim_cmdline=custom_cmdline,
            control_status={"preset": "mts"},
        )

        status = self._client(fake).status()

        self.assertEqual(status.tspu_sim.control_listen, "127.0.0.1:19444")
        self.assertEqual(fake.control_listens, ["127.0.0.1:19444"])
        self.assertEqual(status.rate_limits, {"preset": "mts"})

    def test_status_skips_control_query_when_control_listen_disabled(self) -> None:
        disabled_cmdline = build_tspu_sim_args(
            allow_ips=DEFAULT_WHITELISTED_IPS,
            cell_interface="rmnet_data0",
        )
        disabled_cmdline[disabled_cmdline.index("--control-listen") + 1] = ""
        fake = _FakeAdb(
            chain_rules=build_profile_rules("soft"),
            output_rules=[["-o", "rmnet_data0", "-j", CHAIN_NAME]],
            nat_chain_rules=build_nat_rules("soft"),
            nat_output_rules=[["-o", "rmnet_data0", "-p", "tcp", "-j", NAT_CHAIN_NAME]],
            tspu_sim_pid=4242,
            tspu_sim_cmdline=disabled_cmdline,
            control_status={"preset": "mts"},
        )

        status = self._client(fake).status()

        self.assertIsNone(status.tspu_sim.control_listen)
        self.assertIsNone(status.rate_limits)
        self.assertEqual(fake.control_calls, [])

    def test_reset_buckets_uses_actual_control_listen(self) -> None:
        custom_cmdline = build_tspu_sim_args(
            allow_ips=DEFAULT_WHITELISTED_IPS,
            cell_interface="rmnet_data0",
            control_port=19444,
        )
        fake = _FakeAdb(
            tspu_sim_pid=4242,
            tspu_sim_cmdline=custom_cmdline,
            reset_status={"preset": "mts"},
        )

        self.assertEqual(self._client(fake).reset_buckets(), {"preset": "mts"})
        self.assertEqual(fake.control_listens, ["127.0.0.1:19444"])

    def test_reset_buckets_rejects_disabled_control_endpoint(self) -> None:
        disabled_cmdline = build_tspu_sim_args(
            allow_ips=DEFAULT_WHITELISTED_IPS,
            cell_interface="rmnet_data0",
        )
        disabled_cmdline[disabled_cmdline.index("--control-listen") + 1] = ""
        fake = _FakeAdb(tspu_sim_pid=4242, tspu_sim_cmdline=disabled_cmdline)

        with self.assertRaisesRegex(StandError, "control-listen"):
            self._client(fake).reset_buckets()
        self.assertEqual(fake.control_calls, [])

    def test_reset_buckets_requires_running_tspu_sim(self) -> None:
        fake = _FakeAdb()

        with self.assertRaisesRegex(StandError, "не запущен"):
            self._client(fake).reset_buckets()
        self.assertEqual(fake.control_calls, [])

    def test_status_to_dict_contains_expected_keys(self) -> None:
        fake = _FakeAdb(
            connectivity=CELL_WIFI_VPN,
            chain_rules=build_profile_rules("soft"),
            output_rules=[["-o", "rmnet_data0", "-j", CHAIN_NAME]],
            in_chain_rules=build_input_rules("soft"),
            input_rules=[["-i", "rmnet_data0", "-j", IN_CHAIN_NAME]],
            nat_chain_rules=build_nat_rules("soft"),
            nat_output_rules=[["-o", "rmnet_data0", "-p", "tcp", "-j", NAT_CHAIN_NAME]],
            tspu_sim_pid=4242,
        )
        payload = self._client(fake).status().to_dict()

        self.assertTrue(payload["ok"])
        self.assertEqual(payload["profile"], "soft")
        self.assertEqual(payload["chain"], CHAIN_NAME)
        self.assertEqual(payload["in_chain"], IN_CHAIN_NAME)
        self.assertEqual(payload["nat_chain"], NAT_CHAIN_NAME)
        for key in (
            "allowed_ips",
            "cell_if",
            "wifi_enabled",
            "wifi_connected",
            "wifi_interface",
            "cellular_connected",
            "vpn_active",
            "vpn_interface",
            "rules",
            "in_rules",
            "nat_rules",
            "tspu_sim",
        ):
            self.assertIn(key, payload)
        self.assertEqual(
            payload["tspu_sim"],
            {
                "running": True,
                "pid": 4242,
                "port": TSPU_SIM_PORT,
                "sni_policy": "ip-only",
                "allow_sni": [],
                "control_listen": f"127.0.0.1:{TSPU_SIM_CONTROL_PORT}",
            },
        )
        self.assertEqual(
            payload["nat_rules"],
            _rule_lines(build_nat_rules("soft"), chain=NAT_CHAIN_NAME),
        )

    def test_status_reads_live_tspu_sim_process_for_strict_sni_and_stopped_states(self) -> None:
        strict_cmdline = build_tspu_sim_args(
            allow_ips=DEFAULT_WHITELISTED_IPS,
            cell_interface="rmnet_data0",
            sni_policy="strict-sni",
            allow_sni=("ya.ru", "vk.com"),
            port=19443,
        )
        fake_running = _FakeAdb(
            chain_rules=build_profile_rules("soft"),
            output_rules=[["-o", "rmnet_data0", "-j", CHAIN_NAME]],
            in_chain_rules=build_input_rules("soft"),
            input_rules=[["-i", "rmnet_data0", "-j", IN_CHAIN_NAME]],
            nat_chain_rules=build_nat_rules("soft", port=19443),
            nat_output_rules=[["-o", "rmnet_data0", "-p", "tcp", "-j", NAT_CHAIN_NAME]],
            tspu_sim_pid=7777,
            tspu_sim_cmdline=strict_cmdline,
        )
        st_running = self._client(fake_running, tspu_sim_port=19443).status()
        self.assertEqual(st_running.profile, "soft")
        self.assertEqual(
            st_running.tspu_sim,
            TspuSimStatus(
                running=True,
                pid=7777,
                port=19443,
                sni_policy="strict-sni",
                allow_sni=("ya.ru", "vk.com"),
                control_listen=f"127.0.0.1:{TSPU_SIM_CONTROL_PORT}",
            ),
        )
        self.assertEqual(
            st_running.nat_rules,
            tuple(_rule_lines(build_nat_rules("soft", port=19443), chain=NAT_CHAIN_NAME)),
        )

        # Процесс упал или не запущен, но правила soft остались -> custom, running=False, pid=None.
        fake_stopped = _FakeAdb(
            chain_rules=build_profile_rules("soft"),
            output_rules=[["-o", "rmnet_data0", "-j", CHAIN_NAME]],
            in_chain_rules=build_input_rules("soft"),
            input_rules=[["-i", "rmnet_data0", "-j", IN_CHAIN_NAME]],
            nat_chain_rules=build_nat_rules("soft"),
            nat_output_rules=[["-o", "rmnet_data0", "-p", "tcp", "-j", NAT_CHAIN_NAME]],
            tspu_sim_pid=None,
        )
        st_stopped = self._client(fake_stopped).status()
        self.assertEqual(st_stopped.profile, "custom")
        self.assertEqual(
            st_stopped.tspu_sim,
            TspuSimStatus(
                running=False,
                pid=None,
                port=TSPU_SIM_PORT,
                sni_policy=None,
                allow_sni=(),
            ),
        )

    def test_status_handles_proc_cmdline_disappearing_between_pgrep_and_cat(self) -> None:
        fake = _FakeAdb(
            chain_rules=build_profile_rules("soft"),
            nat_chain_rules=build_nat_rules("soft"),
            tspu_sim_pid=8888,
        )
        fake.tspu_sim_cmdline = None
        st = self._client(fake).status()
        self.assertFalse(st.tspu_sim.running)
        self.assertIsNone(st.tspu_sim.pid)
        self.assertIsNone(st.tspu_sim.sni_policy)
        self.assertEqual(st.tspu_sim.allow_sni, ())

    def test_status_reports_custom_for_leftover_staging_chain_or_output_jump(self) -> None:
        fake_staging = _FakeAdb()
        fake_staging.chains[STAGING_CHAIN] = [["-p", "tcp", "--dport", "443", "-j", "DROP"]]
        st_staging = self._client(fake_staging).status()
        self.assertEqual(st_staging.profile, "custom")
        self.assertTrue(st_staging.rules)

        fake_jump = _FakeAdb(output_rules=[["-o", "rmnet_data0", "-j", CHAIN_NAME]])
        self.assertEqual(self._client(fake_jump).status().profile, "custom")

        fake_nat_jump = _FakeAdb(
            nat_output_rules=[["-o", "rmnet_data0", "-p", "tcp", "-j", NAT_CHAIN_NAME]]
        )
        self.assertEqual(self._client(fake_nat_jump).status().profile, "custom")

        fake_mixed = _FakeAdb(
            chain_rules=build_profile_rules("soft"),
            nat_chain_rules=build_nat_rules("soft"),
            output_rules=[
                ["-o", "rmnet_data0", "-j", CHAIN_NAME],
                ["-o", "rmnet_data0", "-j", STAGING_CHAIN],
            ],
        )
        self.assertEqual(self._client(fake_mixed).status().profile, "custom")

    def test_status_raises_stand_error_on_xtables_lock_code_4(self) -> None:
        fake = _FakeAdb()
        orig_iptables = fake._iptables_command

        def lock_error(argv: list[str], *, table: str = "filter") -> CommandResult:
            if table == "filter" and argv == ["-S", CHAIN_NAME]:
                return CommandResult(
                    returncode=4,
                    stdout=b"",
                    stderr=b"Another app is currently holding the xtables lock.",
                )
            return orig_iptables(argv, table=table)

        fake._iptables_command = lock_error  # type: ignore[method-assign]
        with self.assertRaisesRegex(StandError, "код 4"):
            self._client(fake).status()


class ResetTests(_ClientTestMixin, unittest.TestCase):
    def test_reset_removes_filter_and_nat_chains_stops_tspu_sim_and_enables_wifi(self) -> None:
        fake = _FakeAdb(
            chain_rules=build_profile_rules("soft"),
            output_rules=[["-o", "rmnet_data0", "-j", CHAIN_NAME]],
            nat_chain_rules=build_nat_rules("soft"),
            nat_output_rules=[["-o", "rmnet_data0", "-p", "tcp", "-j", NAT_CHAIN_NAME]],
            tspu_sim_pid=6161,
            wifi_on=False,
        )

        status = self._client(fake).reset()

        self.assertEqual(status.profile, "off")
        self.assertNotIn(CHAIN_NAME, fake.chains)
        self.assertNotIn(NAT_CHAIN_NAME, fake.nat_chains)
        self.assertEqual(fake.output_rules, [])
        self.assertEqual(fake.nat_output_rules, [])
        self.assertFalse(fake.tspu_sim_running)
        self.assertEqual(fake.killed_pids, [])
        self.assertGreaterEqual(fake.pkill_calls, 1)
        self.assertNotIn(TSPU_SIM_REMOTE_PID, fake.remote_files)
        self.assertEqual(fake.svc_calls, ["enable"])
        self.assertTrue(status.wifi_enabled)

    def test_reset_is_idempotent_when_chains_and_process_are_absent(self) -> None:
        fake = _FakeAdb(wifi_on=False)

        status = self._client(fake).reset()

        self.assertEqual(status.profile, "off")
        self.assertEqual(fake.svc_calls, ["enable"])

    def test_cleanup_removes_duplicate_jumps_and_preserves_other_output_rules(self) -> None:
        fake = _FakeAdb(
            chain_rules=build_profile_rules("soft"),
            output_rules=[
                ["-o", "rmnet_data0", "-j", CHAIN_NAME],
                ["-j", "oem_out"],
                ["-o", "radio0", "-j", CHAIN_NAME],
                ["-o", "rmnet_data0", "-j", f"{CHAIN_NAME}_OTHER"],
            ],
            nat_chain_rules=build_nat_rules("soft"),
            nat_output_rules=[
                ["-o", "rmnet_data0", "-p", "tcp", "-j", NAT_CHAIN_NAME],
                ["-j", "oem_nat_out"],
            ],
            wifi_on=False,
        )

        status = self._client(fake).reset()

        self.assertEqual(status.profile, "off")
        self.assertEqual(
            fake.output_rules,
            [
                ["-j", "oem_out"],
                ["-o", "rmnet_data0", "-j", f"{CHAIN_NAME}_OTHER"],
            ],
        )
        self.assertEqual(fake.nat_output_rules, [["-j", "oem_nat_out"]])
        self.assertTrue(all(call[:2] == ["-w", "5"] for call in fake.iptables_calls))

    def test_reset_raises_stand_error_when_chain_or_jump_survives_cleanup(self) -> None:
        fake = _FakeAdb(
            chain_rules=build_profile_rules("soft"),
            output_rules=[["-o", "rmnet_data0", "-j", CHAIN_NAME]],
            wifi_on=False,
        )
        orig_iptables = fake._iptables_command

        def block_delete(argv: list[str], *, table: str = "filter") -> CommandResult:
            if argv[:2] == ["-D", "OUTPUT"] or argv[:1] == ["-X"]:
                return CommandResult(returncode=4, stdout=b"", stderr=b"xtables lock")
            return orig_iptables(argv, table=table)

        fake._iptables_command = block_delete  # type: ignore[method-assign]
        with self.assertRaisesRegex(StandError, "остались"):
            self._client(fake).reset()

    def test_reset_raises_stand_error_when_post_reset_status_is_not_off(self) -> None:
        fake = _FakeAdb(wifi_on=False)
        client = self._client(fake)
        reappeared_status = self._client(
            _FakeAdb(
                chain_rules=build_profile_rules("soft"),
                output_rules=[["-o", "rmnet_data0", "-j", CHAIN_NAME]],
                nat_chain_rules=build_nat_rules("soft"),
                nat_output_rules=[["-o", "rmnet_data0", "-p", "tcp", "-j", NAT_CHAIN_NAME]],
            )
        ).status()
        with mock.patch.object(client, "_collect_status", return_value=reappeared_status):
            with self.assertRaisesRegex(StandError, "ожидался профиль 'off'"):
                client.reset()

    def test_off_and_reset_raise_when_post_status_reports_tspu_sim_running(self) -> None:
        fake = _FakeAdb(wifi_on=False)
        client = self._client(fake)
        lingering_proc_status = self._client(_FakeAdb(tspu_sim_pid=7070)).status()
        self.assertEqual(lingering_proc_status.profile, "off")
        self.assertTrue(lingering_proc_status.tspu_sim.running)
        with mock.patch.object(client, "_collect_status", return_value=lingering_proc_status):
            with self.assertRaisesRegex(StandError, "tspu-sim всё ещё запущен"):
                client.apply_profile("off")
            with self.assertRaisesRegex(StandError, "tspu-sim всё ещё запущен"):
                client.reset()


    def test_reset_removes_unreachable_routes_and_raises_when_stubborn(self) -> None:
        fake = _FakeAdb(
            unreachable_routes=[("0.0.0.0/1", "1004"), ("128.0.0.0/1", "1004")],
            wifi_on=False,
        )
        status = self._client(fake).reset()
        self.assertEqual(status.profile, "off")
        self.assertEqual(status.unreachable_routes, ())
        self.assertEqual(fake.unreachable_routes, [])

        stubborn = _FakeAdb(
            unreachable_routes=[("0.0.0.0/1", "1004")],
            stubborn_unreachable_routes=True,
            wifi_on=False,
        )
        with self.assertRaisesRegex(StandError, "unreachable"):
            self._client(stubborn).reset()


class CliIntegrationTests(_ClientTestMixin, unittest.TestCase):
    def _run(self, fake: _FakeAdb, argv: list[str]):
        out = io.StringIO()
        err = io.StringIO()
        with (
            mock.patch("app_verify.net_emulation.SubprocessRunner", return_value=fake),
            mock.patch("app_verify.net_emulation.DEFAULT_TSPU_SIM_CACHE_DIR", self.cache_dir),
            mock.patch("app_verify.net_emulation.find_local_go", return_value="/fake/go"),
        ):
            rc = run_cli(
                ["--adb-bin", "/fake/adb", *argv],
                stdout=out,
                stderr=err,
            )
        return rc, out.getvalue(), err.getvalue()

    def test_profile_json_with_allow_ip_and_device(self) -> None:
        fake = _FakeAdb()
        rc, out, _err = self._run(
            fake,
            [
                "--json",
                "net",
                "profile",
                "soft",
                "--allow-ip",
                "1.2.3.4",
                "--allow-ip",
                "5.6.7.8",
                "--device",
                "127.0.0.1:9999",
            ],
        )

        self.assertEqual(rc, 0)
        payload = json.loads(out)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["profile"], "soft")
        self.assertEqual(
            payload["allowed_ips"], [*DEFAULT_WHITELISTED_IPS, "1.2.3.4", "5.6.7.8"]
        )
        self.assertIn("127.0.0.1:9999", fake.devices)
        self.assertEqual(fake.jumps_to_chain(), [["-o", "rmnet_data0", "-j", CHAIN_NAME]])
        self.assertEqual(
            fake.jumps_to_nat_chain(),
            [["-o", "rmnet_data0", "-p", "tcp", "-j", NAT_CHAIN_NAME]],
        )

    def test_profile_subcommand_level_json_flag(self) -> None:
        fake = _FakeAdb()
        rc, out, _err = self._run(
            fake, ["net", "profile", "down", "--json"]
        )

        self.assertEqual(rc, 0)
        payload = json.loads(out)
        self.assertEqual(payload["profile"], "down")

    def test_status_text_mode(self) -> None:
        fake = _FakeAdb(
            chain_rules=build_profile_rules("soft"),
            output_rules=[["-o", "rmnet_data0", "-j", CHAIN_NAME]],
            in_chain_rules=build_input_rules("soft"),
            input_rules=[["-i", "rmnet_data0", "-j", IN_CHAIN_NAME]],
            nat_chain_rules=build_nat_rules("soft"),
            nat_output_rules=[["-o", "rmnet_data0", "-p", "tcp", "-j", NAT_CHAIN_NAME]],
            tspu_sim_pid=4321,
            tspu_sim_cmdline=build_tspu_sim_args(
                allow_ips=DEFAULT_WHITELISTED_IPS,
                cell_interface="rmnet_data0",
                sni_policy="strict-sni",
                allow_sni=("ya.ru", "vk.com"),
            ),
        )
        rc, out, err = self._run(fake, ["net", "status"])

        self.assertEqual(rc, 0)
        self.assertEqual(err, "")
        self.assertIn("profile: soft", out)
        self.assertIn("cell_if: rmnet_data0", out)
        self.assertIn(
            f"tspu_sim: running (pid=4321, port={TSPU_SIM_PORT}, "
            "sni_policy=strict-sni, allow_sni=ya.ru,vk.com)",
            out,
        )
        self.assertIn(f"filter_rules ({CHAIN_NAME}):", out)
        self.assertIn(f"input_rules ({IN_CHAIN_NAME}):", out)
        self.assertIn("-A RUMAP_WL_IN", out)
        self.assertIn(f"nat_rules ({NAT_CHAIN_NAME}):", out)
        self.assertIn("-A RUMAP_WL_NAT", out)

    def test_status_text_mode_when_tspu_sim_stopped(self) -> None:
        fake = _FakeAdb(
            chain_rules=build_profile_rules("hard"),
            output_rules=[["-o", "rmnet_data0", "-j", CHAIN_NAME]],
            in_chain_rules=build_input_rules("hard"),
            input_rules=[["-i", "rmnet_data0", "-j", IN_CHAIN_NAME]],
        )
        rc, out, err = self._run(fake, ["net", "status"])

        self.assertEqual(rc, 0)
        self.assertEqual(err, "")
        self.assertIn("profile: hard", out)
        self.assertIn(f"tspu_sim: stopped (port={TSPU_SIM_PORT})", out)
        self.assertIn(f"nat_rules ({NAT_CHAIN_NAME}): 0", out)

    def test_status_json_mode(self) -> None:
        fake = _FakeAdb(
            connectivity=CELL_WIFI_VPN,
            chain_rules=build_profile_rules("hard"),
            output_rules=[["-o", "rmnet_data0", "-j", CHAIN_NAME]],
            in_chain_rules=build_input_rules("hard"),
            input_rules=[["-i", "rmnet_data0", "-j", IN_CHAIN_NAME]],
        )
        rc, out, _err = self._run(fake, ["net", "status", "--json"])

        self.assertEqual(rc, 0)
        payload = json.loads(out)
        self.assertEqual(payload["profile"], "hard")
        self.assertTrue(payload["wifi_connected"])
        self.assertTrue(payload["vpn_active"])
        self.assertEqual(payload["vpn_interface"], "tun0")
        self.assertEqual(payload["nat_chain"], NAT_CHAIN_NAME)
        self.assertEqual(payload["nat_rules"], [])
        self.assertEqual(
            payload["tspu_sim"],
            {
                "running": False,
                "pid": None,
                "port": TSPU_SIM_PORT,
                "sni_policy": None,
                "allow_sni": [],
                "control_listen": None,
            },
        )

    def test_status_json_mode_with_running_tspu_sim_ip_only(self) -> None:
        fake = _FakeAdb(
            chain_rules=build_profile_rules("soft"),
            output_rules=[["-o", "rmnet_data0", "-j", CHAIN_NAME]],
            in_chain_rules=build_input_rules("soft"),
            input_rules=[["-i", "rmnet_data0", "-j", IN_CHAIN_NAME]],
            nat_chain_rules=build_nat_rules("soft"),
            nat_output_rules=[["-o", "rmnet_data0", "-p", "tcp", "-j", NAT_CHAIN_NAME]],
            tspu_sim_pid=5050,
        )
        rc, out, _err = self._run(fake, ["net", "status", "--json"])

        self.assertEqual(rc, 0)
        payload = json.loads(out)
        self.assertEqual(payload["profile"], "soft")
        self.assertEqual(
            payload["tspu_sim"],
            {
                "running": True,
                "pid": 5050,
                "port": TSPU_SIM_PORT,
                "sni_policy": "ip-only",
                "allow_sni": [],
                "control_listen": f"127.0.0.1:{TSPU_SIM_CONTROL_PORT}",
            },
        )
        self.assertTrue(payload["rules"])
        self.assertTrue(payload["nat_rules"])

    def test_profile_soft_forwards_sni_policy_and_allow_sni(self) -> None:
        fake = _FakeAdb()
        rc, out, err = self._run(
            fake,
            [
                "net",
                "profile",
                "soft",
                "--sni-policy",
                "strict-sni",
                "--allow-sni",
                "Ya.Ru, vk.com",
                "--allow-sni",
                "gosuslugi.ru",
                "--allow-ip",
                "1.2.3.4",
                "--wifi",
                "off",
                "--json",
            ],
        )

        self.assertEqual(rc, 0)
        self.assertEqual(err, "")
        payload = json.loads(out)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["profile"], "soft")
        self.assertFalse(payload["wifi_enabled"])
        self.assertEqual(
            payload["tspu_sim"],
            {
                "running": True,
                "pid": fake.tspu_sim_pid,
                "port": TSPU_SIM_PORT,
                "sni_policy": "strict-sni",
                "allow_sni": ["ya.ru", "vk.com", "gosuslugi.ru"],
                "control_listen": f"127.0.0.1:{TSPU_SIM_CONTROL_PORT}",
            },
        )
        self.assertTrue(payload["nat_rules"])
        self.assertEqual(len(fake.tspu_sim_launches), 1)
        launched = fake.tspu_sim_launches[0]
        self.assertEqual(launched[launched.index("--sni-policy") + 1], "strict-sni")
        self.assertEqual(
            launched[launched.index("--allow-sni") + 1], "ya.ru,vk.com,gosuslugi.ru"
        )

    def test_invalid_sni_policy_and_allow_sni_return_error_without_adb(self) -> None:
        fake = _FakeAdb()
        rc, out, _err = self._run(
            fake,
            ["--json", "net", "profile", "soft", "--sni-policy", "invalid-mode"],
        )
        self.assertEqual(rc, 1)
        payload = json.loads(out)
        self.assertFalse(payload["ok"])
        self.assertIn("invalid-mode", payload["error"])
        self.assertEqual(fake.calls, [])

        rc_text, out_text, err_text = self._run(
            fake,
            ["net", "profile", "soft", "--allow-sni", "bad;domain"],
        )
        self.assertEqual(rc_text, 1)
        self.assertEqual(out_text, "")
        self.assertIn("bad;domain", err_text)
        self.assertEqual(fake.calls, [])

    def test_profile_soft_forwards_rate_limit_preset_and_overrides(self) -> None:
        fake = _FakeAdb()
        rc, out, err = self._run(
            fake,
            [
                "net",
                "profile",
                "soft",
                "--rate-limit",
                "fast",
                "--tcp-cap",
                "20",
                "--tcp-lag",
                "1",
                "--tcp-block",
                "2s",
                "--tcp-window",
                "3.5",
                "--icmp-cap",
                "7",
                "--icmp-window",
                "30s",
                "--icmp-quiet-recovery",
                "5",
                "--icmp-mute-drop-rate",
                "0.5",
                "--json",
            ],
        )

        self.assertEqual(rc, 0)
        self.assertEqual(err, "")
        payload = json.loads(out)
        self.assertEqual(payload["profile"], "soft")
        launched = fake.tspu_sim_launches[0]
        for flag, value in (
            ("--rate-limit", "fast"),
            ("--tcp-cap", "20"),
            ("--tcp-lag", "1s"),
            ("--tcp-block", "2s"),
            ("--tcp-window", "3.5s"),
            ("--icmp-cap", "7"),
            ("--icmp-window", "30s"),
            ("--icmp-quiet-recovery", "5s"),
            ("--icmp-mute-drop-rate", "0.5"),
            ("--control-listen", f"127.0.0.1:{TSPU_SIM_CONTROL_PORT}"),
            ("--icmp-nflog-group", str(TSPU_SIM_ICMP_NFLOG_GROUP)),
            ("--icmp-mute-chain", ICMP_MUTE_CHAIN),
        ):
            self.assertEqual(launched[launched.index(flag) + 1], value)

    def test_profile_soft_without_rate_flags_uses_mts_preset(self) -> None:
        fake = _FakeAdb()
        rc, _out, _err = self._run(fake, ["net", "profile", "soft"])

        self.assertEqual(rc, 0)
        launched = fake.tspu_sim_launches[0]
        self.assertEqual(
            launched[launched.index("--rate-limit") + 1], DEFAULT_RATE_LIMIT_PRESET
        )

    def test_profile_soft_rejects_invalid_rate_limit_before_adb(self) -> None:
        fake = _FakeAdb()
        rc, out, _err = self._run(
            fake,
            ["--json", "net", "profile", "soft", "--icmp-mute-drop-rate", "1.5"],
        )

        self.assertEqual(rc, 1)
        payload = json.loads(out)
        self.assertFalse(payload["ok"])
        self.assertIn("icmp-mute-drop-rate", payload["error"])
        self.assertEqual(fake.calls, [])

    def test_net_set_alias_applies_profile_like_net_profile(self) -> None:
        fake = _FakeAdb()
        rc, out, err = self._run(fake, ["net", "set", "soft", "--rate-limit", "fast"])

        self.assertEqual(rc, 0)
        self.assertEqual(err, "")
        self.assertIn("profile: soft", out)
        launched = fake.tspu_sim_launches[0]
        self.assertEqual(launched[launched.index("--rate-limit") + 1], "fast")

    def test_net_set_alias_rejects_invalid_rate_limit_for_hard_profile(self) -> None:
        fake = _FakeAdb()
        rc, out, _err = self._run(
            fake, ["--json", "net", "set", "hard", "--tcp-cap", "-1"]
        )

        self.assertEqual(rc, 1)
        payload = json.loads(out)
        self.assertFalse(payload["ok"])
        self.assertIn("tcp-cap", payload["error"])
        self.assertEqual(fake.calls, [])

    def test_status_text_and_json_include_rate_limits(self) -> None:
        control_status = {
            "preset": "fast",
            "tcp": {
                "enabled": True,
                "count": 3,
                "cap": 150,
                "hard_active": False,
                "hard_scheduled": True,
                "hard_start": None,
                "hard_until": "2026-12-01T12:00:20Z",
                "config": {"cap": 150, "reaction_lag_sec": 3, "block_sec": 20, "window_sec": 45},
            },
            "icmp": {
                "enabled": True,
                "unique_count": 4,
                "cap": 150,
                "mute_active": True,
                "mute_until": "2026-12-01T12:00:45Z",
                "window_start": None,
                "last_forbidden_at": None,
                "config": {
                    "cap": 150,
                    "window_sec": 45,
                    "quiet_recovery_sec": 10,
                    "mute_drop_rate": 0.85,
                },
            },
        }
        fake = _FakeAdb(
            chain_rules=build_profile_rules("soft"),
            output_rules=[["-o", "rmnet_data0", "-j", CHAIN_NAME]],
            nat_chain_rules=build_nat_rules("soft"),
            nat_output_rules=[["-o", "rmnet_data0", "-p", "tcp", "-j", NAT_CHAIN_NAME]],
            tspu_sim_pid=4321,
            control_status=control_status,
        )

        rc, out, err = self._run(fake, ["net", "status"])
        self.assertEqual(rc, 0)
        self.assertEqual(err, "")
        self.assertIn("rate_limits.preset: fast", out)
        self.assertIn("rate_limits.tcp: count=3/150 hard_active=false", out)
        self.assertIn("rate_limits.icmp: unique_count=4/150 mute_active=true", out)

        rc, out, _err = self._run(fake, ["net", "status", "--json"])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(out)["rate_limits"], control_status)

    def test_reset_buckets_cli_text_and_json(self) -> None:
        reset_status = {
            "preset": "mts",
            "tcp": {"enabled": True, "count": 0, "cap": 1080, "hard_active": False,
                    "hard_scheduled": False, "hard_start": None, "hard_until": None,
                    "config": {"cap": 1080, "reaction_lag_sec": 19, "block_sec": 140, "window_sec": 240}},
            "icmp": {"enabled": True, "unique_count": 0, "cap": 1500, "mute_active": False,
                     "mute_until": None, "window_start": None, "last_forbidden_at": None,
                     "config": {"cap": 1500, "window_sec": 300, "quiet_recovery_sec": 30, "mute_drop_rate": 0.85}},
        }
        fake = _FakeAdb(tspu_sim_pid=4321, reset_status=reset_status)

        rc, out, err = self._run(fake, ["net", "reset-buckets"])
        self.assertEqual(rc, 0)
        self.assertEqual(err, "")
        self.assertIn("rate_limits.preset: mts", out)
        self.assertIn("rate_limits.tcp: count=0/1080", out)

        rc, out, _err = self._run(fake, ["net", "reset-buckets", "--json"])
        self.assertEqual(rc, 0)
        payload = json.loads(out)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["rate_limits"], reset_status)

    def test_reset_json_mode(self) -> None:
        fake = _FakeAdb(
            chain_rules=build_profile_rules("down"),
            output_rules=[["-o", "rmnet_data0", "-j", CHAIN_NAME]],
            in_chain_rules=build_input_rules("down"),
            input_rules=[["-i", "rmnet_data0", "-j", IN_CHAIN_NAME]],
            wifi_on=False,
        )
        rc, out, _err = self._run(fake, ["--json", "net", "reset"])

        self.assertEqual(rc, 0)
        payload = json.loads(out)
        self.assertEqual(payload["profile"], "off")
        self.assertTrue(payload["wifi_enabled"])
        self.assertEqual(fake.svc_calls, ["enable"])

    def test_invalid_allow_ip_returns_json_error(self) -> None:
        for bad in ("300.1.1.1", "0.0.0.0/0", "1.2.3.0/255.255.255.0"):
            with self.subTest(bad=bad):
                fake = _FakeAdb()
                rc, out, _err = self._run(
                    fake, ["--json", "net", "profile", "soft", "--allow-ip", bad]
                )

                self.assertEqual(rc, 1)
                payload = json.loads(out)
                self.assertFalse(payload["ok"])
                self.assertIn(bad, payload["error"])
                self.assertEqual(fake.calls, [])

    def test_profile_half_bs_with_cidr_and_status_text_and_json(self) -> None:
        fake = _FakeAdb()
        rc, out, err = self._run(
            fake,
            [
                "--json",
                "net",
                "profile",
                "half-bs",
                "--allow-ip",
                "198.51.100.7/24,1.2.3.4",
            ],
        )

        self.assertEqual(rc, 0)
        self.assertEqual(err, "")
        payload = json.loads(out)
        expected_allow = [*DEFAULT_HALF_BS_PREFIXES, "198.51.100.0/24", "1.2.3.4"]
        self.assertEqual(payload["profile"], "half-bs")
        self.assertEqual(payload["allowed_ips"], expected_allow)
        launched = fake.tspu_sim_launches[-1]
        self.assertEqual(
            launched[launched.index("--allow-ips") + 1], ",".join(expected_allow)
        )

        rc_status, status_text, status_err = self._run(fake, ["net", "status"])
        self.assertEqual(rc_status, 0)
        self.assertEqual(status_err, "")
        self.assertIn("profile: half-bs", status_text)
        self.assertIn("198.51.100.0/24", status_text)
        self.assertIn("77.88.0.0/18", status_text)

    def test_non_android_platform_is_rejected(self) -> None:
        fake = _FakeAdb()
        rc, out, _err = self._run(
            fake, ["--platform", "web", "--json", "net", "status"]
        )

        self.assertEqual(rc, 1)
        payload = json.loads(out)
        self.assertEqual(payload["ok"], False)
        self.assertIn("android", payload["error"])

    def test_cli_tls_reset_profile_set_and_status_rendering(self) -> None:
        fake = _FakeAdb()
        rc, out, err = self._run(
            fake,
            ["net", "profile", "tls-reset", "--allow-ip", "1.2.3.4", "--json"],
        )
        self.assertEqual(rc, 0)
        self.assertEqual(err, "")
        payload = json.loads(out)
        self.assertEqual(payload["profile"], "tls-reset")
        self.assertEqual(payload["tspu_sim"]["block_action"], "rst")

        fake_set = _FakeAdb()
        rc_set, out_set, err_set = self._run(
            fake_set,
            ["net", "set", "tls-reset"],
        )
        self.assertEqual(rc_set, 0)
        self.assertEqual(err_set, "")
        self.assertIn("profile: tls-reset", out_set)
        self.assertIn("block_action=rst", out_set)

        fake_status = _FakeAdb(
            chain_rules=build_profile_rules("tls-reset"),
            output_rules=[["-o", "rmnet_data0", "-j", CHAIN_NAME]],
            in_chain_rules=build_input_rules("tls-reset"),
            input_rules=[["-i", "rmnet_data0", "-j", IN_CHAIN_NAME]],
            nat_chain_rules=build_nat_rules("tls-reset"),
            nat_output_rules=[["-o", "rmnet_data0", "-p", "tcp", "-j", NAT_CHAIN_NAME]],
            tspu_sim_pid=6060,
            tspu_sim_cmdline=build_tspu_sim_args(
                allow_ips=DEFAULT_WHITELISTED_IPS,
                cell_interface="rmnet_data0",
                block_action="rst",
            ),
            control_status={
                "preset": "mts",
                "block_action": "rst",
                "reset_count": 4,
                "tcp": {},
                "icmp": {},
            },
        )
        rc_st, out_st, err_st = self._run(fake_status, ["net", "status"])
        self.assertEqual(rc_st, 0)
        self.assertEqual(err_st, "")
        self.assertIn("profile: tls-reset", out_st)
        self.assertIn("block_action=rst", out_st)
        self.assertIn("reset_count=4", out_st)

    def test_icmp_unreach_fallback_cli_text_and_json(self) -> None:
        fake = _FakeAdb(
            xt_reject_supported=False,
            ip_rule_output="14000:\tfrom all oif rmnet_data0 lookup 1004\n",
        )
        rc, out, err = self._run(fake, ["net", "profile", "icmp-unreach", "--allow-ip", "1.2.3.4"])
        self.assertEqual(rc, 0)
        self.assertEqual(err, "")
        self.assertIn("profile: icmp-unreach", out)
        self.assertIn("fallback: ip-route-unreachable", out)
        self.assertIn("icmp_unreach_mode: ip-route", out)
        self.assertIn("unreachable_routes:", out)
        self.assertIn("table 1004", out)

        rc_json, out_json, _ = self._run(fake, ["--json", "net", "status"])
        self.assertEqual(rc_json, 0)
        payload = json.loads(out_json)
        self.assertEqual(payload["profile"], "icmp-unreach")
        self.assertEqual(payload["fallback"], "ip-route-unreachable")
        self.assertEqual(payload["icmp_unreach_mode"], "ip-route")
        self.assertEqual(
            payload["unreachable_routes"],
            [f"unreachable {cidr} table 1004" for cidr in build_unreachable_cidrs(["1.2.3.4"])],
        )

    def test_yota_rst_cli_text_and_json_both_modes(self) -> None:
        fake_primary = _FakeAdb(xt_reject_supported=True)
        rc, out, err = self._run(
            fake_primary,
            ["net", "profile", "yota-rst", "--allow-ip", "1.2.3.4", "--json"],
        )
        self.assertEqual(rc, 0)
        self.assertEqual(err, "")
        payload_primary = json.loads(out)
        self.assertEqual(payload_primary["profile"], "yota-rst")
        self.assertIsNone(payload_primary["fallback"])
        self.assertFalse(payload_primary["tspu_sim"]["running"])

        fake_fb = _FakeAdb(xt_reject_supported=False)
        rc_fb, out_fb, err_fb = self._run(
            fake_fb, ["net", "set", "yota-rst", "--allow-ip", "1.2.3.4"]
        )
        self.assertEqual(rc_fb, 0)
        self.assertEqual(err_fb, "")
        self.assertIn("profile: yota-rst", out_fb)
        self.assertIn("fallback: tspu-sim", out_fb)
        self.assertIn("block_action=rst", out_fb)

        rc_st, out_st, err_st = self._run(fake_fb, ["--json", "net", "status"])
        self.assertEqual(rc_st, 0)
        self.assertEqual(err_st, "")
        payload_fb = json.loads(out_st)
        self.assertEqual(payload_fb["profile"], "yota-rst")
        self.assertEqual(payload_fb["fallback"], "tspu-sim")
        self.assertEqual(payload_fb["tspu_sim"]["block_action"], "rst")

    def test_cli_cgnat_cap_profile_overrides_validation_and_status(self) -> None:
        fake = _FakeAdb()
        rc, out, err = self._run(
            fake,
            [
                "--json",
                "net",
                "profile",
                "cgnat-cap",
                "--allow-ip",
                "1.2.3.4",
                "--shape-rate-bps",
                "50000",
                "--shape-delay",
                "25ms",
                "--shape-jitter",
                "5ms",
                "--cgnat-max-tuples",
                "6",
                "--cgnat-cooldown",
                "10s",
                "--cgnat-over-action",
                "delay",
                "--cgnat-over-delay",
                "1s",
            ],
        )
        self.assertEqual(rc, 0)
        self.assertEqual(err, "")
        payload = json.loads(out)
        self.assertEqual(payload["profile"], "cgnat-cap")
        launched = fake.tspu_sim_launches[-1]
        self.assertEqual(launched[launched.index("--shape-rate-bps") + 1], "50000")
        self.assertEqual(launched[launched.index("--shape-delay") + 1], "25ms")
        self.assertEqual(launched[launched.index("--shape-jitter") + 1], "5ms")
        self.assertEqual(launched[launched.index("--cgnat-max-tuples") + 1], "6")
        self.assertEqual(launched[launched.index("--cgnat-cooldown") + 1], "10s")
        self.assertEqual(launched[launched.index("--cgnat-over-action") + 1], "delay")
        self.assertEqual(launched[launched.index("--cgnat-over-delay") + 1], "1s")

        # Невалидный флаг отклоняется до вызовов adb.
        bad_fake = _FakeAdb()
        rc_bad, out_bad, _ = self._run(
            bad_fake,
            ["--json", "net", "profile", "cgnat-cap", "--cgnat-over-action", "invalid"],
        )
        self.assertEqual(rc_bad, 1)
        bad_payload = json.loads(out_bad)
        self.assertFalse(bad_payload["ok"])
        self.assertIn("CGNAT", bad_payload["error"])
        self.assertEqual(bad_fake.calls, [])

        # Текстовый вывод net status отображает cgnat-cap, шейпер и метрики CGNAT.
        fake.control_status = {
            "preset": "mts",
            "block_action": "blackhole",
            "reset_count": 0,
            "tcp": {},
            "icmp": {},
            "shaper": {
                "enabled": True,
                "config": {"rate_bps": 50000, "delay_sec": 0.025, "jitter_sec": 0.005},
            },
            "cgnat": {
                "enabled": True,
                "active_tuples": 2,
                "cooldown_tuples": 1,
                "occupied_tuples": 3,
                "max_tuples": 6,
                "drops": 4,
                "config": {
                    "max_tuples": 6,
                    "cooldown_sec": 10.0,
                    "over_action": "delay",
                    "over_delay_sec": 1.0,
                },
            },
        }
        rc_st, out_st, err_st = self._run(fake, ["net", "status"])
        self.assertEqual(rc_st, 0)
        self.assertEqual(err_st, "")
        self.assertIn("profile: cgnat-cap", out_st)
        self.assertIn("tspu_sim.shaper: enabled=true rate_bps=50000", out_st)
        self.assertIn(
            "tspu_sim.cgnat: enabled=true occupied=3/6 active=2 cooldown=1 drops=4 over_action=delay",
            out_st,
        )


class TlsResetProfileTests(_ClientTestMixin, unittest.TestCase):
    def test_tls_reset_rules_and_block_action_args(self) -> None:
        self.assertIn("tls-reset", PROFILES)
        self.assertEqual(normalize_profile(" TLS-RESET "), "tls-reset")
        self.assertEqual(DEFAULT_BLOCK_ACTION, "blackhole")
        self.assertEqual(BLOCK_ACTIONS, ("blackhole", "rst", "fin"))
        self.assertEqual(normalize_block_action(None), "blackhole")
        self.assertEqual(normalize_block_action(" RST "), "rst")
        self.assertEqual(normalize_block_action("fin"), "fin")
        with self.assertRaises(StandError):
            normalize_block_action("drop")

        self.assertEqual(build_nat_rules("tls-reset"), build_nat_rules("soft"))
        tls_rules = build_profile_rules("tls-reset", ["1.2.3.4"])
        self.assertIn(["-j", TLS_RESET_MARKER_CHAIN], tls_rules)
        self.assertNotEqual(tls_rules, build_profile_rules("soft", ["1.2.3.4"]))
        self.assertEqual(
            [rule for rule in tls_rules if rule != ["-j", TLS_RESET_MARKER_CHAIN]],
            build_profile_rules("soft", ["1.2.3.4"]),
        )
        self.assertEqual(
            build_input_rules("tls-reset", ["1.2.3.4"]),
            build_input_rules("soft", ["1.2.3.4"]),
        )

        argv = build_tspu_sim_args(
            allow_ips=("77.88.55.242",),
            cell_interface="rmnet_data0",
            block_action="rst",
        )
        self.assertEqual(argv[argv.index("--block-action") + 1], "rst")
        self.assertEqual(parse_tspu_sim_cmdline(argv), (TSPU_SIM_PORT, "ip-only", ()))
        self.assertEqual(parse_tspu_sim_block_action(argv), "rst")
        self.assertIsNone(
            parse_tspu_sim_block_action([TSPU_SIM_REMOTE_BIN, "--listen", ":18443"])
        )
        self.assertEqual(
            parse_tspu_sim_block_action(
                [
                    TSPU_SIM_REMOTE_BIN,
                    "--block-action",
                    "fin",
                    "--block-action=rst",
                ]
            ),
            "rst",
        )

    def test_detect_profile_and_status_distinguish_tls_reset_from_soft(self) -> None:
        soft_rules = [f"-A {CHAIN_NAME} {' '.join(r)}" for r in build_profile_rules("soft")]
        soft_in = [f"-A {IN_CHAIN_NAME} {' '.join(r)}" for r in build_input_rules("soft")]
        soft_nat = [f"-A {NAT_CHAIN_NAME} {' '.join(r)}" for r in build_nat_rules("soft")]

        self.assertEqual(
            detect_profile(soft_rules, soft_nat, in_rule_lines=soft_in),
            "soft",
        )
        self.assertEqual(
            detect_profile(
                soft_rules,
                soft_nat,
                in_rule_lines=soft_in,
                block_action="blackhole",
            ),
            "soft",
        )
        self.assertEqual(
            detect_profile(
                soft_rules,
                soft_nat,
                in_rule_lines=soft_in,
                block_action="rst",
            ),
            "tls-reset",
        )
        self.assertEqual(
            detect_profile(
                soft_rules,
                soft_nat,
                in_rule_lines=soft_in,
                block_action="fin",
            ),
            "custom",
        )

        # Статус по --block-action rst в cmdline и control API с reset_count.
        tls_cmdline = build_tspu_sim_args(
            allow_ips=DEFAULT_WHITELISTED_IPS,
            cell_interface="rmnet_data0",
            block_action="rst",
        )
        fake_tls = _FakeAdb(
            chain_rules=build_profile_rules("tls-reset"),
            output_rules=[["-o", "rmnet_data0", "-j", CHAIN_NAME]],
            in_chain_rules=build_input_rules("tls-reset"),
            input_rules=[["-i", "rmnet_data0", "-j", IN_CHAIN_NAME]],
            nat_chain_rules=build_nat_rules("tls-reset"),
            nat_output_rules=[["-o", "rmnet_data0", "-p", "tcp", "-j", NAT_CHAIN_NAME]],
            tspu_sim_pid=5151,
            tspu_sim_cmdline=tls_cmdline,
            control_status={
                "preset": "mts",
                "block_action": "rst",
                "reset_count": 7,
                "tcp": {},
                "icmp": {},
            },
        )
        fake_tls.chains[ICMP_MUTE_CHAIN] = [["-j", "DROP"]]
        fake_tls.input_rules.append(["-i", "rmnet_data0", "-p", "icmp", "-j", ICMP_MUTE_CHAIN])

        st = self._client(fake_tls).status()
        self.assertEqual(st.profile, "tls-reset")
        self.assertEqual(st.tspu_sim.block_action, "rst")
        self.assertEqual(st.tspu_sim.reset_count, 7)
        payload = st.to_dict()
        self.assertEqual(payload["tspu_sim"]["block_action"], "rst")
        self.assertEqual(payload["tspu_sim"]["reset_count"], 7)

        # Даже если control API отключён (--control-listen ""), tls-reset определяется по cmdline.
        tls_no_ctrl_cmdline = [
            TSPU_SIM_REMOTE_BIN,
            "--listen",
            f":{TSPU_SIM_PORT}",
            "--control-listen",
            "",
            "--block-action",
            "rst",
        ]
        fake_no_ctrl = _FakeAdb(
            chain_rules=build_profile_rules("tls-reset"),
            output_rules=[["-o", "rmnet_data0", "-j", CHAIN_NAME]],
            in_chain_rules=build_input_rules("tls-reset"),
            input_rules=[["-i", "rmnet_data0", "-j", IN_CHAIN_NAME]],
            nat_chain_rules=build_nat_rules("tls-reset"),
            nat_output_rules=[["-o", "rmnet_data0", "-p", "tcp", "-j", NAT_CHAIN_NAME]],
            tspu_sim_pid=5252,
            tspu_sim_cmdline=tls_no_ctrl_cmdline,
        )
        st_no_ctrl = self._client(fake_no_ctrl).status()
        self.assertEqual(st_no_ctrl.profile, "tls-reset")
        self.assertEqual(st_no_ctrl.tspu_sim.block_action, "rst")
        self.assertIsNone(st_no_ctrl.tspu_sim.reset_count)
        self.assertNotIn("reset_count", st_no_ctrl.to_dict()["tspu_sim"])

    def test_apply_switch_and_cleanup_tls_reset_profile(self) -> None:
        fake = _FakeAdb()
        client = self._client(fake)

        status = client.apply_profile("tls-reset", allow_ips=["1.2.3.4"])
        self.assertEqual(status.profile, "tls-reset")
        self.assertTrue(status.tspu_sim.running)
        self.assertEqual(status.tspu_sim.block_action, "rst")
        self.assertEqual(len(fake.tspu_sim_launches), 1)
        launched = fake.tspu_sim_launches[0]
        self.assertEqual(launched[launched.index("--block-action") + 1], "rst")
        self.assertEqual(
            fake.jumps_to_nat_chain(),
            [["-o", "rmnet_data0", "-p", "tcp", "-j", NAT_CHAIN_NAME]],
        )
        self.assertEqual(fake.nat_chains[NAT_CHAIN_NAME], build_nat_rules("tls-reset"))
        self.assertEqual(
            fake.chains[CHAIN_NAME], build_profile_rules("tls-reset", ["1.2.3.4"])
        )
        self.assertEqual(
            fake.chains[IN_CHAIN_NAME], build_input_rules("tls-reset", ["1.2.3.4"])
        )

        # Переключение tls-reset -> soft снимает --block-action rst.
        soft_status = client.apply_profile("soft", allow_ips=["1.2.3.4"])
        self.assertEqual(soft_status.profile, "soft")
        self.assertIsNone(soft_status.tspu_sim.block_action)
        self.assertNotIn("--block-action", fake.tspu_sim_launches[1])

        # Повторный tls-reset -> сброс в off полностью чистит NAT, filter, input и останавливает tspu-sim.
        client.apply_profile("tls-reset", allow_ips=["1.2.3.4"])
        off_status = client.apply_profile("off")
        self.assertEqual(off_status.profile, "off")
        self.assertFalse(off_status.tspu_sim.running)
        self.assertFalse(fake.tspu_sim_running)
        self.assertNotIn(NAT_CHAIN_NAME, fake.nat_chains)
        self.assertEqual(fake.nat_output_rules, [])
        self.assertNotIn(CHAIN_NAME, fake.chains)
        self.assertEqual(fake.output_rules, [])
        self.assertNotIn(IN_CHAIN_NAME, fake.chains)
        self.assertEqual(fake.input_rules, [])

        # Переключение tls-reset -> hard снимает NAT и останавливает tspu-sim, сохраняя INPUT-цепочку для ICMP echo-reply DROP.
        client.apply_profile("tls-reset", allow_ips=["1.2.3.4"])
        hard_status = client.apply_profile("hard", allow_ips=["1.2.3.4"])
        self.assertEqual(hard_status.profile, "hard")
        self.assertFalse(fake.tspu_sim_running)
        self.assertNotIn(NAT_CHAIN_NAME, fake.nat_chains)
        self.assertEqual(fake.nat_output_rules, [])
        self.assertIn(IN_CHAIN_NAME, fake.chains)
        self.assertEqual(fake.input_rules, [["-i", "rmnet_data0", "-j", IN_CHAIN_NAME]])

        # Полный reset() из tls-reset также останавливает tspu-sim и чистит все таблицы.
        client.apply_profile("tls-reset", allow_ips=["1.2.3.4"])
        reset_status = client.reset()
        self.assertEqual(reset_status.profile, "off")
        self.assertFalse(fake.tspu_sim_running)
        self.assertNotIn(NAT_CHAIN_NAME, fake.nat_chains)
        self.assertNotIn(CHAIN_NAME, fake.chains)
        self.assertNotIn(IN_CHAIN_NAME, fake.chains)


class IcmpUnreachSafetyFixTests(unittest.TestCase):
    def test_parse_cell_routing_table_never_falls_back_to_main(self) -> None:
        self.assertIsNone(
            parse_cell_routing_table(
                "14000:\tfrom all oif rmnet_data0 lookup main\n",
                "default via 10.0.2.2 dev rmnet_data0 table main\ndefault via 10.0.2.2 dev rmnet_data0\n",
                cell_interface="rmnet_data0",
            )
        )

    def test_read_ip_route_table_all_raises_on_nonzero_exit(self) -> None:
        fake = _FakeAdb()
        orig_run = fake.run

        def failing_run(argv: Sequence[str], **kwargs: Any) -> CommandResult:
            joined = " ".join(argv)
            if "ip route show table all" in joined:
                return CommandResult(
                    returncode=2,
                    stdout=b"",
                    stderr=b"ip route failed",
                )
            return orig_run(argv, **kwargs)

        fake.run = failing_run  # type: ignore[method-assign]
        client = NetEmulationClient(
            adb_bin="/fake/adb",
            go_bin="/fake/go",
            runner=fake,
            device="127.0.0.1:15565",
        )
        with self.assertRaises(StandError):
            client.status()

    def test_reapply_icmp_unreach_partial_failure_rolls_back_all_existing_routes(self) -> None:
        fake = _FakeAdb(
            xt_reject_supported=False,
            ip_rule_output="14000:\tfrom all oif rmnet_data0 lookup 1004\n",
        )
        client = NetEmulationClient(
            adb_bin="/fake/adb",
            go_bin="/fake/go",
            runner=fake,
            device="127.0.0.1:15565",
        )
        client.apply_profile("icmp-unreach", allow_ips=["1.2.3.4"])
        self.assertTrue(fake.unreachable_routes)

        fake.fail_ip_route_add_at = 2
        with self.assertRaises(StandError):
            client.apply_profile("icmp-unreach", allow_ips=["1.2.3.4", "5.6.7.8"])
        self.assertEqual(fake.unreachable_routes, [])


class YotaRstProfileTests(_ClientTestMixin, unittest.TestCase):
    def test_yota_rst_rules_and_nat_order(self) -> None:
        self.assertIn("yota-rst", PROFILES)
        self.assertEqual(normalize_profile(" YOTA-RST "), "yota-rst")
        self.assertEqual(YOTA_RST_MARKER_CHAIN, "RUMAP_WL_YOTA_RST")

        self.assertEqual(build_nat_rules("yota-rst"), [])
        self.assertEqual(build_nat_rules("yota-rst", fallback=True), build_nat_rules("soft"))

        primary_rules = build_profile_rules("yota-rst", ["1.2.3.4"])
        self.assertEqual(
            primary_rules,
            [
                ["-d", "127.0.0.0/8", "-j", "RETURN"],
                ["-d", "10.0.2.0/24", "-j", "RETURN"],
                *[ ["-d", ip, "-j", "RETURN"] for ip in DEFAULT_WHITELISTED_IPS ],
                ["-d", "1.2.3.4", "-j", "RETURN"],
                ["-p", "udp", "--dport", "443", "-j", "DROP"],
                ["-p", "tcp", "-j", "REJECT", "--reject-with", "tcp-reset"],
            ],
        )

        fallback_rules = build_profile_rules("yota-rst", ["1.2.3.4"], fallback=True)
        self.assertIn(["-j", YOTA_RST_MARKER_CHAIN], fallback_rules)
        self.assertEqual(
            fallback_rules,
            [
                ["-d", "127.0.0.0/8", "-j", "RETURN"],
                ["-d", "10.0.2.0/24", "-j", "RETURN"],
                *[ ["-d", ip, "-j", "RETURN"] for ip in DEFAULT_WHITELISTED_IPS ],
                ["-d", "1.2.3.4", "-j", "RETURN"],
                ["-p", "udp", "--dport", "443", "-j", "DROP"],
                ["-j", YOTA_RST_MARKER_CHAIN],
                [
                    "-p",
                    "icmp",
                    "--icmp-type",
                    "echo-request",
                    "-j",
                    "NFLOG",
                    "--nflog-group",
                    str(TSPU_SIM_ICMP_NFLOG_GROUP),
                ],
            ],
        )

        self.assertEqual(
            build_input_rules("yota-rst", ["1.2.3.4"]),
            build_input_rules("soft", ["1.2.3.4"]),
        )

    def test_detect_profile_yota_rst_primary_and_fallback(self) -> None:
        real_yota_primary = [
            "-N RUMAP_WL",
            "-A RUMAP_WL -d 127.0.0.0/8 -j RETURN",
            "-A RUMAP_WL -d 10.0.2.0/24 -j RETURN",
            "-A RUMAP_WL -d 77.88.55.242/32 -j RETURN",
            "-A RUMAP_WL -d 1.2.3.4/32 -j RETURN",
            "-A RUMAP_WL -p udp -m udp --dport 443 -j DROP",
            "-A RUMAP_WL -p tcp -m tcp -j REJECT --reject-with tcp-reset",
        ]
        real_yota_in = [
            "-N RUMAP_WL_IN",
            "-A RUMAP_WL_IN -s 127.0.0.0/8 -j RETURN",
            "-A RUMAP_WL_IN -s 10.0.2.0/24 -j RETURN",
            "-A RUMAP_WL_IN -s 77.88.55.242/32 -j RETURN",
            "-A RUMAP_WL_IN -s 1.2.3.4/32 -j RETURN",
            "-A RUMAP_WL_IN -p icmp -m icmp --icmp-type 0 -j DROP",
        ]
        real_nat = _rule_lines(build_nat_rules("soft"), NAT_CHAIN_NAME)

        self.assertEqual(detect_profile(real_yota_primary), "yota-rst")
        self.assertEqual(
            detect_profile(real_yota_primary, [], in_rule_lines=real_yota_in),
            "yota-rst",
        )
        self.assertEqual(extract_allowed_ips(real_yota_primary), ("77.88.55.242", "1.2.3.4"))
        # Если в primary-пути одновременно висит NAT REDIRECT -> custom (нарушен порядок L4 SYN->RST).
        self.assertEqual(
            detect_profile(real_yota_primary, real_nat, in_rule_lines=real_yota_in),
            "custom",
        )
        # Если отсутствует INPUT-цепочка или safety-правила или udp DROP -> custom.
        self.assertEqual(detect_profile(real_yota_primary, [], in_rule_lines=[]), "custom")
        self.assertEqual(
            detect_profile(
                [line for line in real_yota_primary if "127.0.0.0/8" not in line],
                [],
                in_rule_lines=real_yota_in,
            ),
            "custom",
        )
        self.assertEqual(
            detect_profile(
                [line for line in real_yota_primary if "--dport 443" not in line],
                [],
                in_rule_lines=real_yota_in,
            ),
            "custom",
        )

        # Fallback-режим yota-rst (через tspu-sim --block-action rst + RUMAP_WL_YOTA_RST)
        # однозначно отличается от tls-reset, soft и half-bs.
        real_yota_fallback = [
            "-N RUMAP_WL",
            "-A RUMAP_WL -d 127.0.0.0/8 -j RETURN",
            "-A RUMAP_WL -d 10.0.2.0/24 -j RETURN",
            "-A RUMAP_WL -d 77.88.55.242/32 -j RETURN",
            "-A RUMAP_WL -d 1.2.3.4/32 -j RETURN",
            "-A RUMAP_WL -p udp -m udp --dport 443 -j DROP",
            f"-A RUMAP_WL -j {YOTA_RST_MARKER_CHAIN}",
            "-A RUMAP_WL -p icmp -m icmp --icmp-type 8 -j NFLOG --nflog-group 42",
        ]
        self.assertEqual(
            detect_profile(
                real_yota_fallback,
                real_nat,
                in_rule_lines=real_yota_in,
                block_action="rst",
            ),
            "yota-rst",
        )
        self.assertEqual(
            detect_profile(real_yota_fallback, real_nat, in_rule_lines=real_yota_in),
            "yota-rst",
        )
        self.assertEqual(
            detect_profile(
                real_yota_fallback,
                real_nat,
                in_rule_lines=real_yota_in,
                block_action="blackhole",
            ),
            "custom",
        )
        self.assertEqual(
            detect_profile(real_yota_fallback, [], in_rule_lines=real_yota_in, block_action="rst"),
            "custom",
        )

        # tls-reset без маркерной цепочки не путается с yota-rst.
        real_tls_reset = _rule_lines(build_profile_rules("tls-reset", ["1.2.3.4"]), CHAIN_NAME)
        real_tls_in = _rule_lines(build_input_rules("tls-reset", ["1.2.3.4"]), IN_CHAIN_NAME)
        self.assertEqual(
            detect_profile(real_tls_reset, real_nat, in_rule_lines=real_tls_in, block_action="rst"),
            "tls-reset",
        )

    def test_yota_rst_uses_xt_reject_before_redirect_when_supported(self) -> None:
        fake = _FakeAdb(
            xt_reject_supported=True,
            chain_rules=build_profile_rules("tls-reset"),
            output_rules=[["-o", "rmnet_data0", "-j", CHAIN_NAME]],
            in_chain_rules=build_input_rules("tls-reset"),
            input_rules=[
                ["-i", "rmnet_data0", "-j", IN_CHAIN_NAME],
                ["-i", "rmnet_data0", "-p", "icmp", "-j", ICMP_MUTE_CHAIN],
            ],
            nat_chain_rules=build_nat_rules("tls-reset"),
            nat_output_rules=[["-o", "rmnet_data0", "-p", "tcp", "-j", NAT_CHAIN_NAME]],
            tspu_sim_pid=5151,
            tspu_sim_cmdline=build_tspu_sim_args(
                allow_ips=DEFAULT_WHITELISTED_IPS,
                cell_interface="rmnet_data0",
                block_action="rst",
            ),
        )
        fake.chains[ICMP_MUTE_CHAIN] = [["-j", "DROP"]]
        fake.chains[HALF_BS_MARKER_CHAIN] = []
        client = self._client(fake)

        status = client.apply_profile("yota-rst", allow_ips=["1.2.3.4"])

        self.assertEqual(status.profile, "yota-rst")
        self.assertIsNone(status.fallback)
        self.assertFalse(status.tspu_sim.running)
        self.assertEqual(status.allowed_ips, (*DEFAULT_WHITELISTED_IPS, "1.2.3.4"))
        self.assertEqual(
            fake.chains[CHAIN_NAME],
            build_profile_rules("yota-rst", ["1.2.3.4"]),
        )
        self.assertEqual(
            fake.chains[IN_CHAIN_NAME],
            build_input_rules("yota-rst", ["1.2.3.4"]),
        )
        self.assertEqual(fake.jumps_to_chain(), [["-o", "rmnet_data0", "-j", CHAIN_NAME]])
        self.assertEqual(fake.jumps_to_in_chain(), [["-i", "rmnet_data0", "-j", IN_CHAIN_NAME]])
        self.assertNotIn(NAT_CHAIN_NAME, fake.nat_chains)
        self.assertEqual(fake.nat_output_rules, [])
        self.assertNotIn(PROBE_CHAIN, fake.chains)
        self.assertNotIn(YOTA_RST_MARKER_CHAIN, fake.chains)
        self.assertNotIn(HALF_BS_MARKER_CHAIN, fake.chains)
        self.assertNotIn(ICMP_MUTE_CHAIN, fake.chains)
        self.assertFalse(fake.tspu_sim_running)
        self.assertIn(
            ["-w", "5", "-A", PROBE_CHAIN, "-p", "tcp", "-j", "REJECT", "--reject-with", "tcp-reset"],
            fake.iptables_calls,
        )
        self.assertTrue(fake.effective_history)
        self.assertTrue(all(snapshot for snapshot in fake.effective_history))

        # Наличие NAT или ICMP_MUTE_CHAIN при primary yota-rst делает статус custom.
        fake.nat_chains[NAT_CHAIN_NAME] = build_nat_rules("soft")
        self.assertEqual(client.status().profile, "custom")

    def test_yota_rst_falls_back_to_tspu_sim_rst_when_xt_reject_missing(self) -> None:
        fake = _FakeAdb(xt_reject_supported=False)
        client = self._client(fake)

        status = client.apply_profile("yota-rst", allow_ips=["1.2.3.4"])

        self.assertEqual(status.profile, "yota-rst")
        self.assertEqual(status.fallback, "tspu-sim")
        self.assertTrue(status.tspu_sim.running)
        self.assertEqual(status.tspu_sim.block_action, "rst")
        self.assertTrue(status.tspu_sim.instant_reset)
        self.assertEqual(len(fake.tspu_sim_launches), 1)
        launched = fake.tspu_sim_launches[0]
        self.assertEqual(launched[launched.index("--block-action") + 1], "rst")
        self.assertIn("--instant-reset", launched)
        self.assertEqual(launched[launched.index("--rate-limit") + 1], "off")
        self.assertIn(YOTA_RST_MARKER_CHAIN, fake.chains)
        self.assertEqual(
            fake.chains[CHAIN_NAME],
            build_profile_rules("yota-rst", ["1.2.3.4"], fallback=True),
        )
        self.assertEqual(
            fake.chains[IN_CHAIN_NAME],
            build_input_rules("yota-rst", ["1.2.3.4"]),
        )
        self.assertEqual(fake.nat_chains[NAT_CHAIN_NAME], build_nat_rules("yota-rst", fallback=True))
        self.assertEqual(
            fake.jumps_to_nat_chain(),
            [["-o", "rmnet_data0", "-p", "tcp", "-j", NAT_CHAIN_NAME]],
        )
        self.assertNotIn(PROBE_CHAIN, fake.chains)

        # Динамическая ICMP-немота в fallback-режиме допустима на INPUT и не ломает статус yota-rst.
        fake.chains[ICMP_MUTE_CHAIN] = [["-j", "DROP"]]
        fake.input_rules.append(["-i", "rmnet_data0", "-p", "icmp", "-j", ICMP_MUTE_CHAIN])
        st_with_mute = client.status()
        self.assertEqual(st_with_mute.profile, "yota-rst")
        self.assertEqual(st_with_mute.fallback, "tspu-sim")

        # Несовпадение порта tspu-sim или отсутствие NAT-прыжка -> custom.
        fake.nat_output_rules.clear()
        self.assertEqual(client.status().profile, "custom")

    def test_yota_rst_switch_cleanup_and_rollback(self) -> None:
        for xt_supported in (True, False):
            for target in ("off", "soft", "tls-reset", "hard"):
                with self.subTest(xt_supported=xt_supported, target=target):
                    fake = _FakeAdb(xt_reject_supported=xt_supported)
                    client = self._client(fake)
                    client.apply_profile("yota-rst", allow_ips=["1.2.3.4"])

                    next_status = client.apply_profile(target, allow_ips=["1.2.3.4"])
                    self.assertEqual(next_status.profile, target)
                    self.assertIsNone(next_status.fallback)
                    self.assertNotIn(YOTA_RST_MARKER_CHAIN, fake.chains)
                    if target == "off":
                        self.assertFalse(fake.tspu_sim_running)
                        self.assertNotIn(CHAIN_NAME, fake.chains)
                        self.assertNotIn(IN_CHAIN_NAME, fake.chains)
                        self.assertNotIn(NAT_CHAIN_NAME, fake.nat_chains)
                        self.assertEqual(fake.output_rules, [])
                        self.assertEqual(fake.input_rules, [])
                        self.assertEqual(fake.nat_output_rules, [])

            with self.subTest(case="reset", xt_supported=xt_supported):
                fake = _FakeAdb(xt_reject_supported=xt_supported)
                client = self._client(fake)
                client.apply_profile("yota-rst", allow_ips=["1.2.3.4"])
                reset_status = client.reset()
                self.assertEqual(reset_status.profile, "off")
                self.assertIsNone(reset_status.fallback)
                self.assertFalse(fake.tspu_sim_running)
                self.assertNotIn(YOTA_RST_MARKER_CHAIN, fake.chains)
                self.assertNotIn(CHAIN_NAME, fake.chains)
                self.assertNotIn(IN_CHAIN_NAME, fake.chains)
                self.assertNotIn(NAT_CHAIN_NAME, fake.nat_chains)

        # При падении в fallback-режиме (например, не прошёл _replace_input_chain) всё откатывается.
        fake_fail = _FakeAdb(xt_reject_supported=False)
        client_fail = self._client(fake_fail)
        with mock.patch.object(
            client_fail, "_replace_input_chain", side_effect=StandError("input failed")
        ):
            with self.assertRaisesRegex(StandError, "input failed"):
                client_fail.apply_profile("yota-rst", allow_ips=["1.2.3.4"])
        self.assertFalse(fake_fail.tspu_sim_running)
        self.assertNotIn(YOTA_RST_MARKER_CHAIN, fake_fail.chains)
        self.assertNotIn(CHAIN_NAME, fake_fail.chains)
        self.assertNotIn(NAT_CHAIN_NAME, fake_fail.nat_chains)


class CgnatCapProfileTests(_ClientTestMixin, unittest.TestCase):
    def test_cgnat_cap_options_defaults_overrides_validation_and_rules(self) -> None:
        self.assertIn("cgnat-cap", PROFILES)
        self.assertEqual(normalize_profile(" CGNAT-CAP "), "cgnat-cap")
        self.assertEqual(CGNAT_OVER_ACTIONS, ("blackhole", "rst", "fin", "delay"))
        self.assertEqual(normalize_cgnat_over_action(None), DEFAULT_CGNAT_OVER_ACTION)
        self.assertEqual(normalize_cgnat_over_action(" DELAY "), "delay")
        with self.assertRaises(StandError):
            normalize_cgnat_over_action("drop")

        defaults = normalize_cgnat_cap_options(apply_defaults=True)
        self.assertEqual(defaults.shape_rate_bps, DEFAULT_CGNAT_SHAPE_RATE_BPS)
        self.assertEqual(defaults.shape_delay, DEFAULT_CGNAT_SHAPE_DELAY)
        self.assertEqual(defaults.shape_jitter, DEFAULT_CGNAT_SHAPE_JITTER)
        self.assertEqual(defaults.cgnat_max_tuples, DEFAULT_CGNAT_MAX_TUPLES)
        self.assertEqual(defaults.cgnat_cooldown, DEFAULT_CGNAT_COOLDOWN)
        self.assertEqual(defaults.cgnat_over_action, DEFAULT_CGNAT_OVER_ACTION)
        self.assertEqual(defaults.cgnat_over_delay, DEFAULT_CGNAT_OVER_DELAY)

        argv = build_tspu_sim_args(
            allow_ips=("77.88.55.242",),
            cell_interface="rmnet_data0",
            cgnat_cap=CgnatCapOptions(
                shape_rate_bps=65536,
                shape_delay="50ms",
                shape_jitter=0.01,
                cgnat_max_tuples=8,
                cgnat_cooldown=10,
                cgnat_over_action="delay",
                cgnat_over_delay="1500ms",
            ),
        )
        self.assertEqual(argv[argv.index("--shape-rate-bps") + 1], "65536")
        self.assertEqual(argv[argv.index("--shape-delay") + 1], "50ms")
        self.assertEqual(argv[argv.index("--shape-jitter") + 1], "0.01s")
        self.assertEqual(argv[argv.index("--cgnat-max-tuples") + 1], "8")
        self.assertEqual(argv[argv.index("--cgnat-cooldown") + 1], "10s")
        self.assertEqual(argv[argv.index("--cgnat-over-action") + 1], "delay")
        self.assertEqual(argv[argv.index("--cgnat-over-delay") + 1], "1500ms")
        self.assertEqual(parse_tspu_sim_cmdline(argv), (TSPU_SIM_PORT, "ip-only", ()))

        shaper_cfg, cgnat_cfg = parse_tspu_sim_cgnat_cap(argv)
        self.assertEqual(
            shaper_cfg,
            {
                "enabled": True,
                "config": {"rate_bps": 65536, "delay_sec": 0.05, "jitter_sec": 0.01},
            },
        )
        self.assertEqual(
            cgnat_cfg,
            {
                "enabled": True,
                "max_tuples": 8,
                "config": {
                    "max_tuples": 8,
                    "cooldown_sec": 10.0,
                    "over_action": "delay",
                    "over_delay_sec": 1.5,
                },
            },
        )
        self.assertEqual(parse_tspu_sim_cgnat_cap([TSPU_SIM_REMOTE_BIN, "--listen", ":18443"]), (None, None))

        for bad in (
            CgnatCapOptions(shape_rate_bps=-1),
            CgnatCapOptions(shape_rate_bps=True),  # type: ignore[arg-type]
            CgnatCapOptions(shape_delay="-5ms"),
            CgnatCapOptions(shape_jitter=-0.1),
            CgnatCapOptions(cgnat_max_tuples=-1),
            CgnatCapOptions(cgnat_cooldown="bogus"),
            CgnatCapOptions(cgnat_over_action="reject"),
            CgnatCapOptions(cgnat_over_action="delay", cgnat_over_delay="0s"),
            CgnatCapOptions(cgnat_max_tuples=4, cgnat_over_action="delay", cgnat_over_delay=0),
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(StandError):
                    normalize_cgnat_cap_options(bad)

        # cgnat_max_tuples=0 отключает лимит, поэтому zero over_delay допустим.
        disabled = normalize_cgnat_cap_options(
            CgnatCapOptions(cgnat_max_tuples=0, cgnat_over_action="delay", cgnat_over_delay=0)
        )
        self.assertEqual(disabled.cgnat_max_tuples, 0)

        self.assertEqual(build_nat_rules("cgnat-cap"), build_nat_rules("soft"))
        self.assertEqual(
            build_input_rules("cgnat-cap", ["1.2.3.4"]),
            build_input_rules("soft", ["1.2.3.4"]),
        )
        cgnat_rules = build_profile_rules("cgnat-cap", ["1.2.3.4"])
        self.assertIn(["-j", CGNAT_CAP_MARKER_CHAIN], cgnat_rules)

    def test_detect_profile_and_status_for_cgnat_cap_with_and_without_control_api(self) -> None:
        cgnat_rules = [f"-A {CHAIN_NAME} {' '.join(r)}" for r in build_profile_rules("cgnat-cap")]
        cgnat_in = [f"-A {IN_CHAIN_NAME} {' '.join(r)}" for r in build_input_rules("cgnat-cap")]
        cgnat_nat = [f"-A {NAT_CHAIN_NAME} {' '.join(r)}" for r in build_nat_rules("cgnat-cap")]

        self.assertEqual(
            detect_profile(cgnat_rules, cgnat_nat, in_rule_lines=cgnat_in),
            "cgnat-cap",
        )
        self.assertEqual(
            detect_profile(cgnat_rules, cgnat_nat, in_rule_lines=cgnat_in, block_action="rst"),
            "custom",
        )

        # Статус с live-метриками из control API /status.
        cmdline = build_tspu_sim_args(
            allow_ips=DEFAULT_WHITELISTED_IPS,
            cell_interface="rmnet_data0",
            cgnat_cap=CgnatCapOptions(),
        )
        live_shaper = {
            "enabled": True,
            "config": {"rate_bps": 131072, "delay_sec": 0.04, "jitter_sec": 0.01},
        }
        live_cgnat = {
            "enabled": True,
            "active_tuples": 4,
            "cooldown_tuples": 12,
            "occupied_tuples": 16,
            "max_tuples": 16,
            "drops": 5,
            "config": {
                "max_tuples": 16,
                "cooldown_sec": 15.0,
                "over_action": "blackhole",
                "over_delay_sec": 2.0,
            },
        }
        fake_live = _FakeAdb(
            chain_rules=build_profile_rules("cgnat-cap"),
            output_rules=[["-o", "rmnet_data0", "-j", CHAIN_NAME]],
            in_chain_rules=build_input_rules("cgnat-cap"),
            input_rules=[["-i", "rmnet_data0", "-j", IN_CHAIN_NAME]],
            nat_chain_rules=build_nat_rules("cgnat-cap"),
            nat_output_rules=[["-o", "rmnet_data0", "-p", "tcp", "-j", NAT_CHAIN_NAME]],
            tspu_sim_pid=7070,
            tspu_sim_cmdline=cmdline,
            control_status={
                "preset": "mts",
                "block_action": "blackhole",
                "reset_count": 0,
                "tcp": {},
                "icmp": {},
                "shaper": live_shaper,
                "cgnat": live_cgnat,
            },
        )
        st = self._client(fake_live).status()
        self.assertEqual(st.profile, "cgnat-cap")
        self.assertEqual(st.tspu_sim.shaper, live_shaper)
        self.assertEqual(st.tspu_sim.cgnat, live_cgnat)
        payload = st.to_dict()
        self.assertEqual(payload["tspu_sim"]["shaper"], live_shaper)
        self.assertEqual(payload["tspu_sim"]["cgnat"], live_cgnat)

        # Если control API отключён (--control-listen ""), профиль и конфиг восстанавливаются по cmdline.
        no_ctrl_cmdline = [
            TSPU_SIM_REMOTE_BIN,
            "--listen",
            f":{TSPU_SIM_PORT}",
            "--control-listen",
            "",
            "--shape-rate-bps",
            "64000",
            "--cgnat-max-tuples",
            "6",
            "--cgnat-over-action=rst",
        ]
        fake_no_ctrl = _FakeAdb(
            chain_rules=build_profile_rules("cgnat-cap"),
            output_rules=[["-o", "rmnet_data0", "-j", CHAIN_NAME]],
            in_chain_rules=build_input_rules("cgnat-cap"),
            input_rules=[["-i", "rmnet_data0", "-j", IN_CHAIN_NAME]],
            nat_chain_rules=build_nat_rules("cgnat-cap"),
            nat_output_rules=[["-o", "rmnet_data0", "-p", "tcp", "-j", NAT_CHAIN_NAME]],
            tspu_sim_pid=7171,
            tspu_sim_cmdline=no_ctrl_cmdline,
        )
        st_no_ctrl = self._client(fake_no_ctrl).status()
        self.assertEqual(st_no_ctrl.profile, "cgnat-cap")
        self.assertEqual(st_no_ctrl.tspu_sim.shaper["config"]["rate_bps"], 64000)
        self.assertEqual(st_no_ctrl.tspu_sim.cgnat["max_tuples"], 6)
        self.assertEqual(st_no_ctrl.tspu_sim.cgnat["config"]["over_action"], "rst")

    def test_apply_switch_and_idempotent_reset_cgnat_cap(self) -> None:
        fake = _FakeAdb()
        client = self._client(fake)

        status = client.apply_profile("cgnat-cap", allow_ips=["1.2.3.4"])
        self.assertEqual(status.profile, "cgnat-cap")
        self.assertTrue(status.tspu_sim.running)
        self.assertIn(CGNAT_CAP_MARKER_CHAIN, fake.chains)
        self.assertEqual(fake.nat_chains[NAT_CHAIN_NAME], build_nat_rules("cgnat-cap"))
        self.assertEqual(
            fake.chains[CHAIN_NAME], build_profile_rules("cgnat-cap", ["1.2.3.4"])
        )
        self.assertEqual(
            fake.chains[IN_CHAIN_NAME], build_input_rules("cgnat-cap", ["1.2.3.4"])
        )
        launched = fake.tspu_sim_launches[0]
        self.assertEqual(launched[launched.index("--sni-policy") + 1], "ip-only")
        self.assertIn("77.88.55.242", launched[launched.index("--allow-ips") + 1])
        self.assertIn("1.2.3.4", launched[launched.index("--allow-ips") + 1])
        self.assertEqual(
            launched[launched.index("--shape-rate-bps") + 1],
            str(DEFAULT_CGNAT_SHAPE_RATE_BPS),
        )
        self.assertEqual(
            launched[launched.index("--cgnat-max-tuples") + 1],
            str(DEFAULT_CGNAT_MAX_TUPLES),
        )

        # Переключение cgnat-cap -> soft убирает маркерную цепочку и флаги cgnat/shaper.
        soft_status = client.apply_profile("soft", allow_ips=["1.2.3.4"])
        self.assertEqual(soft_status.profile, "soft")
        self.assertNotIn(CGNAT_CAP_MARKER_CHAIN, fake.chains)
        self.assertNotIn("--cgnat-max-tuples", fake.tspu_sim_launches[1])
        self.assertNotIn("--shape-rate-bps", fake.tspu_sim_launches[1])

        # Повторное включение cgnat-cap -> сброс в off полностью удаляет цепочки и останавливает tspu-sim.
        client.apply_profile(
            "cgnat-cap",
            cgnat_cap=CgnatCapOptions(cgnat_max_tuples=4, cgnat_over_action="rst"),
        )
        self.assertIn(CGNAT_CAP_MARKER_CHAIN, fake.chains)
        off_status = client.apply_profile("off")
        self.assertEqual(off_status.profile, "off")
        self.assertFalse(fake.tspu_sim_running)
        self.assertNotIn(CGNAT_CAP_MARKER_CHAIN, fake.chains)
        self.assertNotIn(NAT_CHAIN_NAME, fake.nat_chains)
        self.assertNotIn(CHAIN_NAME, fake.chains)
        self.assertNotIn(IN_CHAIN_NAME, fake.chains)
        # Повторный сброс в off идемпотентен.
        off_again = client.apply_profile("off")
        self.assertEqual(off_again.profile, "off")

        # reset() после cgnat-cap также всё вычищает.
        client.apply_profile("cgnat-cap")
        reset_status = client.reset()
        self.assertEqual(reset_status.profile, "off")
        self.assertFalse(fake.tspu_sim_running)
        self.assertNotIn(CGNAT_CAP_MARKER_CHAIN, fake.chains)
        self.assertNotIn(NAT_CHAIN_NAME, fake.nat_chains)
        self.assertNotIn(CHAIN_NAME, fake.chains)
        self.assertNotIn(IN_CHAIN_NAME, fake.chains)


class WhitelistModelV2StandFixesTests(_ClientTestMixin, unittest.TestCase):
    def _run_cli(self, fake: _FakeAdb, argv: list[str]) -> tuple[int, str, str]:
        out = io.StringIO()
        err = io.StringIO()
        with (
            mock.patch("app_verify.net_emulation.SubprocessRunner", return_value=fake),
            mock.patch("app_verify.net_emulation.DEFAULT_TSPU_SIM_CACHE_DIR", self.cache_dir),
            mock.patch("app_verify.net_emulation.find_local_go", return_value="/fake/go"),
        ):
            rc = run_cli(
                ["--adb-bin", "/fake/adb", *argv],
                stdout=out,
                stderr=err,
            )
        return rc, out.getvalue(), err.getvalue()

    def test_default_rate_limit_preset_for_profile_and_cli(self) -> None:
        self.assertEqual(default_rate_limit_preset_for_profile("soft"), DEFAULT_RATE_LIMIT_PRESET)
        self.assertEqual(default_rate_limit_preset_for_profile(" SOFT "), DEFAULT_RATE_LIMIT_PRESET)
        for prof in ("tls-reset", "cgnat-cap", "half-bs", "yota-rst", "hard", "down", "off", "icmp-unreach"):
            with self.subTest(profile=prof):
                self.assertEqual(default_rate_limit_preset_for_profile(prof), "off")

        for prof in ("tls-reset", "cgnat-cap", "half-bs"):
            with self.subTest(apply_profile=prof):
                fake = _FakeAdb()
                self._client(fake).apply_profile(prof)
                launched = fake.tspu_sim_launches[0]
                self.assertEqual(launched[launched.index("--rate-limit") + 1], "off")
                self.assertNotIn("--instant-reset", launched)

        fake_cli_tls = _FakeAdb()
        rc, _out, err = self._run_cli(fake_cli_tls, ["net", "profile", "tls-reset"])
        self.assertEqual(rc, 0)
        self.assertEqual(err, "")
        launched_cli_tls = fake_cli_tls.tspu_sim_launches[0]
        self.assertEqual(launched_cli_tls[launched_cli_tls.index("--rate-limit") + 1], "off")

        # При указании --tcp-* без --rate-limit на tls-reset применяется DEFAULT_RATE_LIMIT_PRESET ("mts").
        fake_cli_override = _FakeAdb()
        rc_ovr, _out_ovr, err_ovr = self._run_cli(
            fake_cli_override, ["net", "set", "tls-reset", "--tcp-cap", "5"]
        )
        self.assertEqual(rc_ovr, 0)
        self.assertEqual(err_ovr, "")
        launched_ovr = fake_cli_override.tspu_sim_launches[0]
        self.assertEqual(
            launched_ovr[launched_ovr.index("--rate-limit") + 1], DEFAULT_RATE_LIMIT_PRESET
        )
        self.assertEqual(launched_ovr[launched_ovr.index("--tcp-cap") + 1], "5")

    def test_instant_reset_args_parsing_and_status_reporting(self) -> None:
        base_args = dict(allow_ips=DEFAULT_WHITELISTED_IPS, cell_interface="rmnet_data0")
        args_off = build_tspu_sim_args(**base_args, instant_reset=False)
        args_on = build_tspu_sim_args(**base_args, instant_reset=True)
        self.assertNotIn("--instant-reset", args_off)
        self.assertIn("--instant-reset", args_on)

        self.assertIsNone(parse_tspu_sim_instant_reset(args_off))
        self.assertTrue(parse_tspu_sim_instant_reset(args_on))
        self.assertFalse(
            parse_tspu_sim_instant_reset(
                [TSPU_SIM_REMOTE_BIN, "--instant-reset=false"]
            )
        )
        self.assertTrue(
            parse_tspu_sim_instant_reset(
                [TSPU_SIM_REMOTE_BIN, "--instant-reset=1", "--", "--instant-reset=0"]
            )
        )

        # Статус читает instant_reset из cmdline и из control API + выводит в text/json.
        fb_cmdline = build_tspu_sim_args(
            **base_args,
            block_action="rst",
            instant_reset=True,
            rate_limit=RateLimitOptions(preset="off"),
        )
        fake = _FakeAdb(
            xt_reject_supported=False,
            chain_rules=build_profile_rules("yota-rst", fallback=True),
            output_rules=[["-o", "rmnet_data0", "-j", CHAIN_NAME]],
            in_chain_rules=build_input_rules("yota-rst"),
            input_rules=[["-i", "rmnet_data0", "-j", IN_CHAIN_NAME]],
            nat_chain_rules=build_nat_rules("yota-rst", fallback=True),
            nat_output_rules=[["-o", "rmnet_data0", "-p", "tcp", "-j", NAT_CHAIN_NAME]],
            tspu_sim_pid=6060,
            tspu_sim_cmdline=fb_cmdline,
            control_status={
                "preset": "off",
                "block_action": "rst",
                "instant_reset": True,
                "reset_count": 2,
                "tcp": {},
                "icmp": {},
            },
        )
        st = self._client(fake).status()
        self.assertEqual(st.profile, "yota-rst")
        self.assertEqual(st.fallback, "tspu-sim")
        self.assertTrue(st.tspu_sim.instant_reset)
        self.assertTrue(st.to_dict()["tspu_sim"]["instant_reset"])

        rc, out_txt, err_txt = self._run_cli(fake, ["net", "status"])
        self.assertEqual(rc, 0)
        self.assertEqual(err_txt, "")
        self.assertIn("instant_reset=true", out_txt)

        # Когда instant_reset=None (не задан), поле не сериализуется.
        plain_status = TspuSimStatus(running=True, pid=1, port=TSPU_SIM_PORT)
        self.assertNotIn("instant_reset", plain_status.to_dict())

    def test_proto_42_isolates_foreign_unreachable_routes_and_restores_allowed_ips(self) -> None:
        self.assertEqual(extract_allowed_ips_from_unreachable_routes([]), ())

        foreign_lines = (
            "unreachable 10.99.0.0/16 table rmnet_data0 proto static\n"
            "unreachable 172.16.0.0/12 table rmnet_data0\n"
        )
        fake = _FakeAdb(
            xt_reject_supported=False,
            ip_rule_output="14000:\tfrom all oif rmnet_data0 lookup 1004\n",
            ip_route_output=foreign_lines,
        )
        client = self._client(fake)

        # Чужие unreachable-маршруты без proto 242 не видны как маршруты стенда.
        initial = client.status()
        self.assertEqual(initial.profile, "off")
        self.assertEqual(initial.unreachable_routes, ())

        # Применение icmp-unreach (ip-route) восстанавливает allowed_ips в статусе и не трогает чужие маршруты.
        applied = client.apply_profile(
            "icmp-unreach", allow_ips=["1.2.3.4", "198.51.100.0/24"]
        )
        expected_allowed = (*DEFAULT_WHITELISTED_IPS, "1.2.3.4", "198.51.100.0/24")
        self.assertEqual(applied.profile, "icmp-unreach")
        self.assertEqual(applied.icmp_unreach_mode, "ip-route")
        self.assertEqual(set(applied.allowed_ips), set(expected_allowed))

        reread = client.status()
        self.assertEqual(reread.profile, "icmp-unreach")
        self.assertEqual(set(reread.allowed_ips), set(expected_allowed))

        # Все del/replace вызовы должны нести proto 242 и не пытаться удалить чужие CIDR.
        route_targets = [call[2] for call in fake.ip_route_calls if call[:2] in (["del", "unreachable"], ["replace", "unreachable"])]
        self.assertNotIn("10.99.0.0/16", route_targets)
        self.assertNotIn("172.16.0.0/12", route_targets)

        off_status = client.reset()
        self.assertEqual(off_status.profile, "off")
        self.assertEqual(fake.unreachable_routes, [])
        del_targets = [call[2] for call in fake.ip_route_calls if call[:1] == ["del"]]
        self.assertNotIn("10.99.0.0/16", del_targets)
        self.assertNotIn("172.16.0.0/12", del_targets)

    def test_icmp_unreach_ip_route_cleans_chains_and_tspu_sim_before_replacing_routes(self) -> None:
        fake = _FakeAdb(
            xt_reject_supported=False,
            ip_rule_output="14000:\tfrom all oif rmnet_data0 lookup 1004\n",
            chain_rules=build_profile_rules("cgnat-cap"),
            output_rules=[["-o", "rmnet_data0", "-j", CHAIN_NAME]],
            in_chain_rules=build_input_rules("cgnat-cap"),
            input_rules=[["-i", "rmnet_data0", "-j", IN_CHAIN_NAME]],
            nat_chain_rules=build_nat_rules("cgnat-cap"),
            nat_output_rules=[["-o", "rmnet_data0", "-p", "tcp", "-j", NAT_CHAIN_NAME]],
            tspu_sim_pid=4242,
        )
        fake.chains[CGNAT_CAP_MARKER_CHAIN] = []
        client = self._client(fake)

        events: list[str] = []
        orig_cleanup_nat = client._cleanup_nat_chain
        orig_stop_sim = client._stop_tspu_sim
        orig_cleanup_in = client._cleanup_input_chain
        orig_cleanup_filter = client._cleanup_filter_chain
        orig_cleanup_markers = client._cleanup_marker_chains
        orig_replace_routes = client._replace_unreachable_routes

        def wrap(name: str, fn: Any) -> Any:
            def _inner(*args: Any, **kwargs: Any) -> Any:
                events.append(name)
                return fn(*args, **kwargs)
            return _inner

        with (
            mock.patch.object(client, "_cleanup_nat_chain", side_effect=wrap("nat", orig_cleanup_nat)),
            mock.patch.object(client, "_stop_tspu_sim", side_effect=wrap("tspu_sim", orig_stop_sim)),
            mock.patch.object(client, "_cleanup_input_chain", side_effect=wrap("input", orig_cleanup_in)),
            mock.patch.object(client, "_cleanup_filter_chain", side_effect=wrap("filter", orig_cleanup_filter)),
            mock.patch.object(client, "_cleanup_marker_chains", side_effect=wrap("markers", orig_cleanup_markers)),
            mock.patch.object(client, "_replace_unreachable_routes", side_effect=wrap("replace_routes", orig_replace_routes)),
        ):
            status = client.apply_profile("icmp-unreach", allow_ips=["1.2.3.4"])

        self.assertEqual(status.profile, "icmp-unreach")
        self.assertEqual(events[-1], "replace_routes")
        self.assertEqual(
            set(events[:-1]),
            {"nat", "tspu_sim", "input", "filter", "markers"},
        )
        self.assertNotIn(CGNAT_CAP_MARKER_CHAIN, fake.chains)

    def test_cgnat_cap_options_rejected_for_other_profiles_before_adb(self) -> None:
        for prof in ("soft", "tls-reset", "half-bs", "yota-rst", "hard", "down", "off", "icmp-unreach"):
            with self.subTest(profile=prof):
                fake = _FakeAdb()
                with self.assertRaisesRegex(StandError, "cgnat-cap"):
                    self._client(fake).apply_profile(
                        prof, cgnat_cap=CgnatCapOptions(shape_rate_bps=50000)
                    )
                self.assertEqual(fake.calls, [])

        # Пустой CgnatCapOptions() без заданных полей не ломает другие профили.
        fake_empty = _FakeAdb()
        st = self._client(fake_empty).apply_profile("soft", cgnat_cap=CgnatCapOptions())
        self.assertEqual(st.profile, "soft")

        # CLI-проверка для --shape-* и --cgnat-* вне cgnat-cap.
        for cli_args in (
            ["--json", "net", "profile", "soft", "--shape-rate-bps", "50000"],
            ["--json", "net", "set", "tls-reset", "--cgnat-max-tuples", "4"],
        ):
            with self.subTest(cli_args=cli_args):
                bad_fake = _FakeAdb()
                rc, out, _err = self._run_cli(bad_fake, cli_args)
                self.assertEqual(rc, 1)
                payload = json.loads(out)
                self.assertFalse(payload["ok"])
                self.assertIn("cgnat-cap", payload["error"])
                self.assertEqual(bad_fake.calls, [])

    def test_tls_reset_marker_chain_and_stopped_tspu_sim_detection(self) -> None:
        tls_rules = _rule_lines(build_profile_rules("tls-reset"), CHAIN_NAME)
        tls_in = _rule_lines(build_input_rules("tls-reset"), IN_CHAIN_NAME)
        tls_nat = _rule_lines(build_nat_rules("tls-reset"), NAT_CHAIN_NAME)

        self.assertEqual(
            detect_profile(tls_rules, tls_nat, in_rule_lines=tls_in, tspu_sim_running=True),
            "tls-reset",
        )
        self.assertEqual(
            detect_profile(
                tls_rules,
                tls_nat,
                in_rule_lines=tls_in,
                block_action="rst",
                tspu_sim_running=True,
            ),
            "tls-reset",
        )
        self.assertEqual(
            detect_profile(
                tls_rules,
                tls_nat,
                in_rule_lines=tls_in,
                block_action="blackhole",
                tspu_sim_running=True,
            ),
            "custom",
        )
        # Смешанные маркерные цепочки -> custom.
        mixed_rules = [*tls_rules, f"-A {CHAIN_NAME} -j {HALF_BS_MARKER_CHAIN}"]
        self.assertEqual(
            detect_profile(mixed_rules, tls_nat, in_rule_lines=tls_in, tspu_sim_running=True),
            "custom",
        )

        # Падение tspu-sim (tspu_sim_running=False) -> custom для всех tspu-sim профилей.
        for prof, fb in (
            ("soft", False),
            ("tls-reset", False),
            ("half-bs", False),
            ("cgnat-cap", False),
            ("yota-rst", True),
        ):
            with self.subTest(crashed_profile=prof):
                rules = build_profile_rules(prof, fallback=fb)
                in_rules = build_input_rules(prof)
                nat_rules = build_nat_rules(prof, fallback=fb)
                self.assertEqual(
                    detect_profile(
                        _rule_lines(rules, CHAIN_NAME),
                        _rule_lines(nat_rules, NAT_CHAIN_NAME),
                        in_rule_lines=_rule_lines(in_rules, IN_CHAIN_NAME),
                        tspu_sim_running=False,
                    ),
                    "custom",
                )
                fake_crashed = _FakeAdb(
                    chain_rules=rules,
                    output_rules=[["-o", "rmnet_data0", "-j", CHAIN_NAME]],
                    in_chain_rules=in_rules,
                    input_rules=[["-i", "rmnet_data0", "-j", IN_CHAIN_NAME]],
                    nat_chain_rules=nat_rules,
                    nat_output_rules=[["-o", "rmnet_data0", "-p", "tcp", "-j", NAT_CHAIN_NAME]],
                    tspu_sim_pid=None,
                )
                st = self._client(fake_crashed).status()
                self.assertFalse(st.tspu_sim.running)
                self.assertEqual(st.profile, "custom")

        # apply_profile("tls-reset") создаёт TLS_RESET_MARKER_CHAIN, а переключение в soft/off его удаляет.
        fake_live = _FakeAdb()
        client = self._client(fake_live)
        client.apply_profile("tls-reset")
        self.assertIn(TLS_RESET_MARKER_CHAIN, fake_live.chains)
        client.apply_profile("soft")
        self.assertNotIn(TLS_RESET_MARKER_CHAIN, fake_live.chains)
        client.apply_profile("tls-reset")
        self.assertIn(TLS_RESET_MARKER_CHAIN, fake_live.chains)
        client.apply_profile("off")
        self.assertNotIn(TLS_RESET_MARKER_CHAIN, fake_live.chains)


if __name__ == "__main__":
    unittest.main()
