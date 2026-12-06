"""Программная эмуляция белых списков (БС) на Android-эмуляторе стенда.

Профили `off`/`soft`/`hard`/`down` реализуются выделенными цепочками `iptables`
(`RUMAP_WL` в `filter`, а в фазе `soft` также `RUMAP_WL_IN` в `filter`/`INPUT` и
`RUMAP_WL_NAT` в `nat` вместе с перехватчиком `tspu-sim`), подключаемыми к
`OUTPUT`/`INPUT` строго через сотовый интерфейс `$CELL_IF`. Wi-Fi, VPN, loopback
и диапазон эмулятора (`10.0.2.0/24`) не затрагиваются.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import math
import os
import re
import secrets
import shlex
import shutil
import tempfile
import time
from dataclasses import dataclass, replace
from decimal import Decimal
from pathlib import Path
from typing import Any, Iterable, Iterator, Sequence

from .android import CommandResult, CommandRunner, SubprocessRunner, find_local_adb
from .core import StandError

CHAIN_NAME = "RUMAP_WL"
STAGING_CHAIN = f"{CHAIN_NAME}_NEXT"
PROBE_CHAIN = f"{CHAIN_NAME}_PROBE"
IN_CHAIN_NAME = "RUMAP_WL_IN"
IN_STAGING_CHAIN = f"{IN_CHAIN_NAME}_NEXT"
NAT_CHAIN_NAME = "RUMAP_WL_NAT"
NAT_STAGING_CHAIN = f"{NAT_CHAIN_NAME}_NEXT"

DEFAULT_WHITELISTED_IPS: tuple[str, ...] = (
    "77.88.55.242",
    "87.240.132.78",
    "185.71.66.66",
    "178.248.232.209",
)

DEFAULT_HALF_BS_PREFIXES: tuple[str, ...] = (
    "77.88.0.0/18",
    "87.240.128.0/18",
    "185.71.64.0/22",
    "178.248.232.0/21",
)

DEFAULT_CONTROL_IPS: tuple[str, ...] = (
    "1.1.1.1",
    "8.8.8.8",
    "9.9.9.9",
    "208.67.222.222",
)

PROFILES: tuple[str, ...] = (
    "off",
    "soft",
    "yota-rst",
    "tls-reset",
    "cgnat-cap",
    "half-bs",
    "hard",
    "down",
    "icmp-unreach",
)
TSPU_SIM_PROFILES: frozenset[str] = frozenset({"soft", "tls-reset", "cgnat-cap", "half-bs"})
_TSPU_SIM_PROFILES: frozenset[str] = TSPU_SIM_PROFILES
HALF_BS_MARKER_CHAIN = "RUMAP_WL_HALF_BS"
YOTA_RST_MARKER_CHAIN = "RUMAP_WL_YOTA_RST"
CGNAT_CAP_MARKER_CHAIN = "RUMAP_WL_CGNAT_CAP"
TLS_RESET_MARKER_CHAIN = "RUMAP_WL_TLS_RESET"
_MARKER_CHAINS: tuple[str, ...] = (
    HALF_BS_MARKER_CHAIN,
    YOTA_RST_MARKER_CHAIN,
    CGNAT_CAP_MARKER_CHAIN,
    TLS_RESET_MARKER_CHAIN,
)
WIFI_ACTIONS: tuple[str, ...] = ("on", "off")
SNI_POLICIES: tuple[str, ...] = ("ip-only", "strict-sni")
DEFAULT_SNI_POLICY = "ip-only"
BLOCK_ACTIONS: tuple[str, ...] = ("blackhole", "rst", "fin")
DEFAULT_BLOCK_ACTION = "blackhole"
CGNAT_OVER_ACTIONS: tuple[str, ...] = ("blackhole", "rst", "fin", "delay")
DEFAULT_CGNAT_SHAPE_RATE_BPS = 131072
DEFAULT_CGNAT_SHAPE_DELAY = "40ms"
DEFAULT_CGNAT_SHAPE_JITTER = "10ms"
DEFAULT_CGNAT_MAX_TUPLES = 16
DEFAULT_CGNAT_COOLDOWN = "15s"
DEFAULT_CGNAT_OVER_ACTION = "blackhole"
DEFAULT_CGNAT_OVER_DELAY = "2s"

TSPU_SIM_PORT = 18443
TSPU_SIM_SO_MARK = 0x55
TSPU_SIM_REMOTE_BIN = "/data/local/tmp/tspu-sim"
TSPU_SIM_REMOTE_PID = "/data/local/tmp/tspu-sim.pid"
TSPU_SIM_REMOTE_LOG = "/data/local/tmp/tspu-sim.log"
TSPU_SIM_CONTROL_PORT = 18444
TSPU_SIM_ICMP_NFLOG_GROUP = 42
UNREACHABLE_ROUTE_PROTO = "242"
TSPU_SIM_READY_TIMEOUT_S = 3.0
TSPU_SIM_READY_POLL_INTERVAL_S = 0.05
ICMP_MUTE_CHAIN = "RUMAP_WL_ICMP_MUTE"

RATE_LIMIT_PRESETS: tuple[str, ...] = ("mts", "fast", "off")
DEFAULT_RATE_LIMIT_PRESET = "mts"

_RATE_LIMIT_PRESET_DEFAULTS: dict[str, dict[str, Any]] = {
    "mts": {
        "tcp_cap": 1080,
        "tcp_lag": "19s",
        "tcp_block": "140s",
        "tcp_window": "240s",
        "icmp_cap": 1500,
        "icmp_window": "300s",
        "icmp_quiet_recovery": "30s",
        "icmp_mute_drop_rate": 0.85,
    },
    "fast": {
        "tcp_cap": 120,
        "tcp_lag": "3s",
        "tcp_block": "30s",
        "tcp_window": "150s",
        "icmp_cap": 120,
        "icmp_window": "150s",
        "icmp_quiet_recovery": "10s",
        "icmp_mute_drop_rate": 0.85,
    },
    "off": {
        "tcp_cap": 0,
        "tcp_lag": "0s",
        "tcp_block": "0s",
        "tcp_window": "0s",
        "icmp_cap": 0,
        "icmp_window": "0s",
        "icmp_quiet_recovery": "0s",
        "icmp_mute_drop_rate": 0.0,
    },
}

DEFAULT_GO_CANDIDATES: tuple[str, ...] = ("/usr/local/go/bin/go",)
DEFAULT_TSPU_SIM_SRC_DIR = Path(__file__).resolve().parent.parent / "tools" / "tspu-sim"
DEFAULT_TSPU_SIM_CACHE_DIR = Path.home() / ".cache" / "app-verify" / "tspu-sim"

_SAFETY_TARGETS: tuple[str, ...] = ("127.0.0.0/8", "10.0.2.0/24")
_SAFETY_RULES: tuple[tuple[str, ...], ...] = tuple(
    ("-d", target, "-j", "RETURN") for target in _SAFETY_TARGETS
)
_INPUT_SAFETY_RULES: tuple[tuple[str, ...], ...] = tuple(
    ("-s", target, "-j", "RETURN") for target in _SAFETY_TARGETS
)

_ANDROID_ARCH_TO_GOARCH: dict[str, str] = {
    "x86_64": "amd64",
    "amd64": "amd64",
    "aarch64": "arm64",
    "arm64": "arm64",
    "arm64-v8a": "arm64",
}

_INTERFACE_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.:-]*$")
_ROUTE_TABLE_RE = re.compile(r"^[a-zA-Z0-9_.-]+$")
_IGNORED_ROUTE_TABLES = frozenset({"local", "default", "unspec"})
_SNI_DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_CHAIN_NAME_RE = re.compile(r"^[a-zA-Z0-9_.-]{1,28}$")
_RATE_DURATION_RE = re.compile(r"^(?:\d+(?:\.\d+)?(?:ns|us|µs|μs|ms|s|m|h))+$")
_RATE_DURATION_PART_RE = re.compile(r"(\d+(?:\.\d+)?)(ns|us|µs|μs|ms|s|m|h)")
_RATE_NUMBER_RE = re.compile(r"^\d+(?:\.\d+)?$")
_DURATION_UNIT_SECONDS: dict[str, Decimal] = {
    "ns": Decimal("1e-9"),
    "us": Decimal("1e-6"),
    "µs": Decimal("1e-6"),
    "μs": Decimal("1e-6"),
    "ms": Decimal("1e-3"),
    "s": Decimal("1"),
    "m": Decimal("60"),
    "h": Decimal("3600"),
}
_FORBIDDEN_EXACT = frozenset({"lo", "wlan0"})
_FORBIDDEN_PREFIXES = ("tun", "wlan")
_ICMP_ECHO_REQUEST_TYPES = frozenset({"echo-request", "8", "8/0"})
_ICMP_ECHO_REPLY_TYPES = frozenset({"echo-reply", "0", "0/0"})
_ICMP_NET_UNREACHABLE_REASONS = frozenset({"icmp-net-unreachable", "net-unreach"})
_TCP_RESET_REASONS = frozenset({"tcp-reset"})
_NETWORK_BLOCK_RE = re.compile(r"NetworkAgentInfo\s*\{")
_TRANSPORTS_RE = re.compile(r"Transports:\s*([^\n\]]*)", re.IGNORECASE)
_INTERFACE_RE_LINE = re.compile(r"InterfaceName:\s*([^\s,}\]]+)")
_OWNER_UID_RE = re.compile(r"\bOwnerUid:\s*(\d+)\b")
_TUN_RE = re.compile(r"\b(tun\d+)\b")


@dataclass(frozen=True)
class ConnectivitySnapshot:
    """Срез сети из `dumpsys connectivity`, нужный профилям БС."""

    cell_interface: str | None = None
    cellular_connected: bool = False
    wifi_connected: bool = False
    wifi_interface: str | None = None
    vpn_active: bool = False
    vpn_interface: str | None = None
    vpn_owner_uid: int | None = None


@dataclass(frozen=True)
class TspuSimStatus:
    """Фактическое состояние процесса `tspu-sim` на Android-эмуляторе."""

    running: bool = False
    pid: int | None = None
    port: int = TSPU_SIM_PORT
    sni_policy: str | None = None
    allow_sni: tuple[str, ...] = ()
    control_listen: str | None = None
    block_action: str | None = None
    instant_reset: bool | None = None
    reset_count: int | None = None
    shaper: dict[str, Any] | None = None
    cgnat: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "running": self.running,
            "pid": self.pid,
            "port": self.port,
            "sni_policy": self.sni_policy,
            "allow_sni": list(self.allow_sni),
            "control_listen": self.control_listen,
        }
        if self.block_action is not None:
            payload["block_action"] = self.block_action
        if self.instant_reset is not None:
            payload["instant_reset"] = self.instant_reset
        if self.reset_count is not None:
            payload["reset_count"] = self.reset_count
        if self.shaper is not None:
            payload["shaper"] = self.shaper
        if self.cgnat is not None:
            payload["cgnat"] = self.cgnat
        return payload


@dataclass(frozen=True)
class NetStatus:
    """Фактическое состояние профиля БС, сотовой сети, Wi-Fi и VPN."""

    profile: str
    allowed_ips: tuple[str, ...]
    cell_interface: str | None
    wifi_enabled: bool
    wifi_connected: bool
    wifi_interface: str | None
    cellular_connected: bool
    vpn_active: bool
    vpn_interface: str | None
    rules: tuple[str, ...] = ()
    in_rules: tuple[str, ...] = ()
    nat_rules: tuple[str, ...] = ()
    tspu_sim: TspuSimStatus = TspuSimStatus()
    rate_limits: dict[str, Any] | None = None
    fallback: str | None = None
    icmp_unreach_mode: str | None = None
    unreachable_routes: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": True,
            "profile": self.profile,
            "chain": CHAIN_NAME,
            "in_chain": IN_CHAIN_NAME,
            "nat_chain": NAT_CHAIN_NAME,
            "allowed_ips": list(self.allowed_ips),
            "cell_if": self.cell_interface,
            "wifi_enabled": self.wifi_enabled,
            "wifi_connected": self.wifi_connected,
            "wifi_interface": self.wifi_interface,
            "cellular_connected": self.cellular_connected,
            "vpn_active": self.vpn_active,
            "vpn_interface": self.vpn_interface,
            "rules": list(self.rules),
            "in_rules": list(self.in_rules),
            "nat_rules": list(self.nat_rules),
            "tspu_sim": self.tspu_sim.to_dict(),
            "rate_limits": self.rate_limits,
            "fallback": self.fallback,
            "icmp_unreach_mode": self.icmp_unreach_mode,
            "unreachable_routes": list(self.unreachable_routes),
        }


def normalize_profile(profile: str | None) -> str:
    normalized = (profile or "").strip().lower()
    if normalized not in PROFILES:
        allowed = ", ".join(PROFILES)
        raise StandError(f"Неизвестный профиль БС: {profile!r}. Допустимые: {allowed}")
    return normalized


def normalize_wifi_action(wifi: str | None) -> str | None:
    if wifi is None:
        return None
    normalized = wifi.strip().lower()
    if normalized not in WIFI_ACTIONS:
        raise StandError(f"Неизвестное управление Wi-Fi: {wifi!r}. Допустимые: on, off")
    return normalized


def _normalize_allow_ip_entry(candidate: str) -> str:
    if "/" not in candidate:
        try:
            return str(ipaddress.IPv4Address(candidate))
        except ipaddress.AddressValueError as exc:
            raise StandError(f"Некорректный IPv4 в --allow-ip: {candidate!r}") from exc

    _, prefix_part = candidate.split("/", 1)
    if (
        "/" in prefix_part
        or not (prefix_part.isascii() and prefix_part.isdigit())
        or (len(prefix_part) > 1 and prefix_part.startswith("0"))
    ):
        raise StandError(f"Некорректный CIDR-префикс в --allow-ip: {candidate!r}")
    prefix_len = int(prefix_part)
    if not 1 <= prefix_len <= 32:
        raise StandError(
            f"Длина CIDR-префикса в --allow-ip должна быть в диапазоне 1..32: {candidate!r}"
        )
    try:
        network = ipaddress.IPv4Network(candidate, strict=False)
    except ValueError as exc:
        raise StandError(f"Некорректный IPv4 CIDR в --allow-ip: {candidate!r}") from exc
    if network.prefixlen == 32:
        return str(network.network_address)
    return str(network)


def normalize_allow_ips(allow_ips: Iterable[str] | None) -> tuple[str, ...]:
    """Разбирает `--allow-ip`, поддерживая IPv4, CIDR-префиксы, повторы и списки через запятую."""
    result: list[str] = []
    seen: set[str] = set()
    for raw in allow_ips or ():
        for chunk in str(raw).split(","):
            candidate = chunk.strip()
            if not candidate:
                continue
            text = _normalize_allow_ip_entry(candidate)
            if text not in seen:
                seen.add(text)
                result.append(text)
    return tuple(result)


def allowed_ips(
    allow_ips: Iterable[str] | None = None,
    *,
    profile: str = "soft",
) -> tuple[str, ...]:
    """Белый список профиля: встроенные ориентиры/префиксы + `--allow-ip` без дублей."""
    normalized_profile = normalize_profile(profile)
    base = (
        DEFAULT_HALF_BS_PREFIXES
        if normalized_profile == "half-bs"
        else DEFAULT_WHITELISTED_IPS
    )
    merged: list[str] = []
    seen: set[str] = set()
    for ip in (*base, *normalize_allow_ips(allow_ips)):
        if ip not in seen:
            seen.add(ip)
            merged.append(ip)
    return tuple(merged)


def validate_cell_interface(interface: str | None) -> str:
    """Проверяет, что правила БС не повесят на loopback/Wi-Fi/VPN-интерфейс."""
    name = (interface or "").strip()
    if not name:
        raise StandError("Не удалось определить сотовый интерфейс ($CELL_IF) для профиля БС")
    if not _INTERFACE_RE.match(name):
        raise StandError(f"Небезопасное имя сотового интерфейса: {interface!r}")
    lowered = name.lower()
    if lowered in _FORBIDDEN_EXACT or lowered.startswith(_FORBIDDEN_PREFIXES):
        raise StandError(
            f"Нельзя применять правила БС к интерфейсу {name!r}: "
            "он не является сотовым (lo/wlan*/tun*)"
        )
    return name


def normalize_sni_policy(sni_policy: str | None) -> str:
    if sni_policy is None:
        return DEFAULT_SNI_POLICY
    normalized = sni_policy.strip().lower()
    if normalized not in SNI_POLICIES:
        allowed = ", ".join(SNI_POLICIES)
        raise StandError(f"Неизвестная политика SNI: {sni_policy!r}. Допустимые: {allowed}")
    return normalized


def normalize_block_action(block_action: str | None) -> str:
    if block_action is None:
        return DEFAULT_BLOCK_ACTION
    normalized = block_action.strip().lower()
    if normalized not in BLOCK_ACTIONS:
        allowed = ", ".join(BLOCK_ACTIONS)
        raise StandError(
            f"Неизвестное действие блокировки: {block_action!r}. Допустимые: {allowed}"
        )
    return normalized


def normalize_cgnat_over_action(over_action: str | None) -> str:
    if over_action is None:
        return DEFAULT_CGNAT_OVER_ACTION
    normalized = over_action.strip().lower()
    if normalized not in CGNAT_OVER_ACTIONS:
        allowed = ", ".join(CGNAT_OVER_ACTIONS)
        raise StandError(
            f"Неизвестное действие при переполнении CGNAT: {over_action!r}. Допустимые: {allowed}"
        )
    return normalized


def normalize_allow_sni(allow_sni: Iterable[str] | None) -> tuple[str, ...]:
    """Разбирает `--allow-sni`, поддерживая повторы и значения через запятую."""
    result: list[str] = []
    seen: set[str] = set()
    for raw in allow_sni or ():
        for chunk in str(raw).split(","):
            stripped = chunk.strip()
            if not stripped:
                continue
            candidate = stripped.lower().strip(".")
            if not candidate or not _SNI_DOMAIN_RE.match(candidate) or ".." in candidate:
                raise StandError(f"Некорректный домен в --allow-sni: {stripped!r}")
            if candidate not in seen:
                seen.add(candidate)
                result.append(candidate)
    return tuple(result)


def normalize_rate_limit_preset(preset: str | None) -> str:
    normalized = (preset or DEFAULT_RATE_LIMIT_PRESET).strip().lower()
    if normalized not in RATE_LIMIT_PRESETS:
        allowed = ", ".join(RATE_LIMIT_PRESETS)
        raise StandError(
            f"Неизвестный пресет оконных лимитов: {preset!r}. Допустимые: {allowed}"
        )
    return normalized


def default_rate_limit_preset_for_profile(profile: str) -> str:
    """Возвращает пресет оконных лимитов по умолчанию для профиля БС."""
    return DEFAULT_RATE_LIMIT_PRESET if normalize_profile(profile) == "soft" else "off"


def _validate_rate_cap(value: int | None, *, flag: str) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        raise StandError(f"{flag} должен быть целым числом, получено: {value!r}")
    if value < 0:
        raise StandError(f"{flag} должен быть >= 0, получено: {value}")
    return value


def _validate_port(value: int | None, *, flag: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise StandError(f"{flag} должен быть целым числом, получено: {value!r}")
    if not 1 <= value <= 65535:
        raise StandError(f"{flag} вне диапазона 1..65535: {value}")
    return value


def _validate_nflog_group(value: int, *, flag: str = "--icmp-nflog-group") -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise StandError(f"{flag} должен быть целым числом, получено: {value!r}")
    if not 0 <= value <= 65535:
        raise StandError(f"{flag} вне диапазона 0..65535: {value}")
    return value


def _format_plain_seconds(value: int | float) -> str:
    if isinstance(value, int):
        return f"{value}s"
    text = format(Decimal(str(value)), "f")
    if "." in text:
        text = text.rstrip("0").rstrip(".")
    return f"{text or '0'}s"


def _parse_rate_duration_seconds(text: str) -> Decimal:
    total = Decimal("0")
    for amount, unit in _RATE_DURATION_PART_RE.findall(text):
        total += Decimal(amount) * _DURATION_UNIT_SECONDS[unit]
    return total


def _format_rate_duration(value: float | int | str | None, *, flag: str) -> str | None:
    if value is None:
        return None
    if isinstance(value, bool):
        raise StandError(f"Некорректное значение {flag}: {value!r}")
    if isinstance(value, (int, float)):
        if not math.isfinite(value) or value < 0:
            raise StandError(f"{flag} должен быть неотрицательным числом секунд, получено: {value!r}")
        return _format_plain_seconds(value)
    text = str(value).strip().lower()
    if not text:
        raise StandError(f"Пустое значение {flag}")
    if _RATE_NUMBER_RE.fullmatch(text):
        return f"{text}s"
    if _RATE_DURATION_RE.fullmatch(text):
        return text
    raise StandError(
        f"Некорректное значение {flag}: {value!r} "
        "(ожидается число секунд или Go-duration, например 19, 19s или 2m30s)"
    )


def _validate_mute_drop_rate(value: float | None) -> float | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise StandError(f"--icmp-mute-drop-rate должен быть числом, получено: {value!r}")
    rate = float(value)
    if not math.isfinite(rate) or rate < 0 or rate > 1:
        raise StandError(f"--icmp-mute-drop-rate должен быть в диапазоне [0, 1], получено: {value!r}")
    return rate


def _validate_rate_limit_cross_fields(options: RateLimitOptions) -> None:
    defaults = _RATE_LIMIT_PRESET_DEFAULTS[options.preset]
    tcp_cap = defaults["tcp_cap"] if options.tcp_cap is None else options.tcp_cap
    tcp_block_raw = defaults["tcp_block"] if options.tcp_block is None else str(options.tcp_block)
    tcp_window_raw = defaults["tcp_window"] if options.tcp_window is None else str(options.tcp_window)

    if tcp_cap > 0:
        tcp_block_s = _parse_rate_duration_seconds(tcp_block_raw)
        tcp_window_s = _parse_rate_duration_seconds(tcp_window_raw)
        if tcp_block_s <= 0:
            raise StandError(f"--tcp-block должен быть > 0 при --tcp-cap={tcp_cap} (получено {tcp_block_raw})")
        if tcp_window_s <= 0:
            raise StandError(f"--tcp-window должен быть > 0 при --tcp-cap={tcp_cap} (получено {tcp_window_raw})")
        if tcp_window_s < tcp_block_s:
            raise StandError(
                f"--tcp-window ({tcp_window_raw}) должен быть >= --tcp-block ({tcp_block_raw}) "
                f"при --tcp-cap={tcp_cap}"
            )

    icmp_cap = defaults["icmp_cap"] if options.icmp_cap is None else options.icmp_cap
    icmp_window_raw = (
        defaults["icmp_window"] if options.icmp_window is None else str(options.icmp_window)
    )
    icmp_quiet_raw = (
        defaults["icmp_quiet_recovery"]
        if options.icmp_quiet_recovery is None
        else str(options.icmp_quiet_recovery)
    )
    icmp_drop_rate = (
        defaults["icmp_mute_drop_rate"]
        if options.icmp_mute_drop_rate is None
        else options.icmp_mute_drop_rate
    )

    if icmp_cap > 0:
        icmp_window_s = _parse_rate_duration_seconds(icmp_window_raw)
        icmp_quiet_s = _parse_rate_duration_seconds(icmp_quiet_raw)
        if icmp_window_s <= 0:
            raise StandError(
                f"--icmp-window должен быть > 0 при --icmp-cap={icmp_cap} (получено {icmp_window_raw})"
            )
        if icmp_quiet_s > icmp_window_s:
            raise StandError(
                f"--icmp-quiet-recovery ({icmp_quiet_raw}) должен быть <= --icmp-window "
                f"({icmp_window_raw}) при --icmp-cap={icmp_cap}"
            )
        if icmp_drop_rate <= 0:
            raise StandError(
                f"--icmp-mute-drop-rate должен быть > 0 при --icmp-cap={icmp_cap} "
                f"(получено {icmp_drop_rate})"
            )


@dataclass(frozen=True)
class RateLimitOptions:
    """Пресет оконных лимитов и точечные переопределения параметров."""

    preset: str = DEFAULT_RATE_LIMIT_PRESET
    tcp_cap: int | None = None
    tcp_lag: float | int | str | None = None
    tcp_block: float | int | str | None = None
    tcp_window: float | int | str | None = None
    icmp_cap: int | None = None
    icmp_window: float | int | str | None = None
    icmp_quiet_recovery: float | int | str | None = None
    icmp_mute_drop_rate: float | None = None

    def to_args(self) -> list[str]:
        normalized = normalize_rate_limit_options(self)
        args = ["--rate-limit", normalized.preset]
        overrides: tuple[tuple[str, object], ...] = (
            ("--tcp-cap", normalized.tcp_cap),
            ("--tcp-lag", normalized.tcp_lag),
            ("--tcp-block", normalized.tcp_block),
            ("--tcp-window", normalized.tcp_window),
            ("--icmp-cap", normalized.icmp_cap),
            ("--icmp-window", normalized.icmp_window),
            ("--icmp-quiet-recovery", normalized.icmp_quiet_recovery),
            ("--icmp-mute-drop-rate", normalized.icmp_mute_drop_rate),
        )
        for flag, value in overrides:
            if value is not None:
                args.extend([flag, str(value)])
        return args


def normalize_rate_limit_options(options: RateLimitOptions | None = None) -> RateLimitOptions:
    """Проверяет опции и возвращает нормализованный набор (preset + Go-durations)."""
    raw = options or RateLimitOptions()
    normalized = RateLimitOptions(
        preset=normalize_rate_limit_preset(raw.preset),
        tcp_cap=_validate_rate_cap(raw.tcp_cap, flag="--tcp-cap"),
        tcp_lag=_format_rate_duration(raw.tcp_lag, flag="--tcp-lag"),
        tcp_block=_format_rate_duration(raw.tcp_block, flag="--tcp-block"),
        tcp_window=_format_rate_duration(raw.tcp_window, flag="--tcp-window"),
        icmp_cap=_validate_rate_cap(raw.icmp_cap, flag="--icmp-cap"),
        icmp_window=_format_rate_duration(raw.icmp_window, flag="--icmp-window"),
        icmp_quiet_recovery=_format_rate_duration(
            raw.icmp_quiet_recovery, flag="--icmp-quiet-recovery"
        ),
        icmp_mute_drop_rate=_validate_mute_drop_rate(raw.icmp_mute_drop_rate),
    )
    _validate_rate_limit_cross_fields(normalized)
    return normalized


def rate_limit_args(options: RateLimitOptions | None = None) -> list[str]:
    return (options or RateLimitOptions()).to_args()


@dataclass(frozen=True)
class CgnatCapOptions:
    """Параметры Go-шейпера и лимита 4-tuple для профиля `cgnat-cap`."""

    shape_rate_bps: int | None = None
    shape_delay: float | int | str | None = None
    shape_jitter: float | int | str | None = None
    cgnat_max_tuples: int | None = None
    cgnat_cooldown: float | int | str | None = None
    cgnat_over_action: str | None = None
    cgnat_over_delay: float | int | str | None = None

    def to_args(self) -> list[str]:
        resolved = normalize_cgnat_cap_options(self, apply_defaults=True)
        return [
            "--shape-rate-bps",
            str(resolved.shape_rate_bps),
            "--shape-delay",
            str(resolved.shape_delay),
            "--shape-jitter",
            str(resolved.shape_jitter),
            "--cgnat-max-tuples",
            str(resolved.cgnat_max_tuples),
            "--cgnat-cooldown",
            str(resolved.cgnat_cooldown),
            "--cgnat-over-action",
            str(resolved.cgnat_over_action),
            "--cgnat-over-delay",
            str(resolved.cgnat_over_delay),
        ]


def normalize_cgnat_cap_options(
    options: CgnatCapOptions | None = None,
    *,
    apply_defaults: bool = False,
) -> CgnatCapOptions:
    """Проверяет параметры `cgnat-cap` и при `apply_defaults=True` подставляет дефолты стенда."""
    raw = options or CgnatCapOptions()
    shape_rate_bps = _validate_rate_cap(raw.shape_rate_bps, flag="--shape-rate-bps")
    shape_delay = _format_rate_duration(raw.shape_delay, flag="--shape-delay")
    shape_jitter = _format_rate_duration(raw.shape_jitter, flag="--shape-jitter")
    cgnat_max_tuples = _validate_rate_cap(raw.cgnat_max_tuples, flag="--cgnat-max-tuples")
    cgnat_cooldown = _format_rate_duration(raw.cgnat_cooldown, flag="--cgnat-cooldown")
    cgnat_over_action = (
        normalize_cgnat_over_action(raw.cgnat_over_action)
        if raw.cgnat_over_action is not None
        else None
    )
    cgnat_over_delay = _format_rate_duration(raw.cgnat_over_delay, flag="--cgnat-over-delay")

    if apply_defaults:
        if shape_rate_bps is None:
            shape_rate_bps = DEFAULT_CGNAT_SHAPE_RATE_BPS
        if shape_delay is None:
            shape_delay = DEFAULT_CGNAT_SHAPE_DELAY
        if shape_jitter is None:
            shape_jitter = DEFAULT_CGNAT_SHAPE_JITTER
        if cgnat_max_tuples is None:
            cgnat_max_tuples = DEFAULT_CGNAT_MAX_TUPLES
        if cgnat_cooldown is None:
            cgnat_cooldown = DEFAULT_CGNAT_COOLDOWN
        if cgnat_over_action is None:
            cgnat_over_action = DEFAULT_CGNAT_OVER_ACTION
        if cgnat_over_delay is None:
            cgnat_over_delay = DEFAULT_CGNAT_OVER_DELAY

    effective_max_tuples = (
        DEFAULT_CGNAT_MAX_TUPLES if cgnat_max_tuples is None else cgnat_max_tuples
    )
    effective_over_action = (
        DEFAULT_CGNAT_OVER_ACTION if cgnat_over_action is None else cgnat_over_action
    )
    effective_over_delay = (
        DEFAULT_CGNAT_OVER_DELAY if cgnat_over_delay is None else str(cgnat_over_delay)
    )
    if (
        effective_max_tuples > 0
        and effective_over_action == "delay"
        and _parse_rate_duration_seconds(effective_over_delay) <= 0
    ):
        raise StandError(
            "--cgnat-over-delay должен быть > 0 при --cgnat-over-action=delay "
            f"(получено {effective_over_delay})"
        )

    return CgnatCapOptions(
        shape_rate_bps=shape_rate_bps,
        shape_delay=shape_delay,
        shape_jitter=shape_jitter,
        cgnat_max_tuples=cgnat_max_tuples,
        cgnat_cooldown=cgnat_cooldown,
        cgnat_over_action=cgnat_over_action,
        cgnat_over_delay=cgnat_over_delay,
    )


def map_android_arch_to_goarch(raw: str | None) -> str | None:
    """Преобразует вывод `uname -m` или `ro.product.cpu.abi` в `GOARCH`."""
    token = (raw or "").strip().lower()
    if not token:
        return None
    return _ANDROID_ARCH_TO_GOARCH.get(token)


def find_local_go(go_bin: str | None = None) -> str:
    """Находит исполняемый файл `go` в явном пути, `PATH` или `/usr/local/go/bin/go`."""
    if go_bin:
        return go_bin
    from_path = shutil.which("go")
    if from_path:
        return from_path
    for candidate in DEFAULT_GO_CANDIDATES:
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    raise StandError("Не найден компилятор Go (`go` в PATH или /usr/local/go/bin/go)")


def _hash_tspu_sim_sources(src_dir: Path) -> str:
    """Вычисляет детерминированный sha256 исходников `tools/tspu-sim`."""
    if not src_dir.is_dir() or not (src_dir / "go.mod").is_file():
        raise StandError(f"Исходники tspu-sim не найдены в {src_dir}")
    digest = hashlib.sha256()
    files = sorted(
        (
            path
            for path in src_dir.rglob("*")
            if path.is_file()
            and (
                path.name in {"go.mod", "go.sum"}
                or (path.name.endswith(".go") and not path.name.endswith("_test.go"))
            )
        ),
        key=lambda p: p.relative_to(src_dir).as_posix(),
    )
    if not files:
        raise StandError(f"В {src_dir} не найдено исходных файлов Go для tspu-sim")
    for path in files:
        rel = path.relative_to(src_dir).as_posix().encode("utf-8")
        digest.update(rel)
        digest.update(b"\x00")
        digest.update(path.read_bytes())
        digest.update(b"\x00")
    return digest.hexdigest()


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def build_nat_rules(
    profile: str,
    *,
    port: int = TSPU_SIM_PORT,
    so_mark: int = TSPU_SIM_SO_MARK,
    fallback: bool = False,
) -> list[list[str]]:
    """Генерирует правила цепочки `RUMAP_WL_NAT` в таблице `nat` (без `-A RUMAP_WL_NAT`)."""
    normalized = normalize_profile(profile)
    if normalized not in _TSPU_SIM_PROFILES and not (normalized == "yota-rst" and fallback):
        return []
    rules: list[list[str]] = [list(rule) for rule in _SAFETY_RULES]
    rules.append(["-m", "mark", "--mark", f"0x{so_mark:x}", "-j", "RETURN"])
    rules.append(["-p", "tcp", "--dport", "443", "-j", "REDIRECT", "--to-ports", str(port)])
    rules.append(["-p", "tcp", "--dport", "80", "-j", "REDIRECT", "--to-ports", str(port)])
    return rules


def build_tspu_sim_args(
    *,
    allow_ips: Sequence[str],
    cell_interface: str,
    sni_policy: str = DEFAULT_SNI_POLICY,
    allow_sni: Sequence[str] = (),
    port: int = TSPU_SIM_PORT,
    so_mark: int = TSPU_SIM_SO_MARK,
    remote_bin: str = TSPU_SIM_REMOTE_BIN,
    rate_limit: RateLimitOptions | None = None,
    control_port: int = TSPU_SIM_CONTROL_PORT,
    icmp_nflog_group: int = TSPU_SIM_ICMP_NFLOG_GROUP,
    icmp_mute_chain: str = ICMP_MUTE_CHAIN,
    block_action: str | None = None,
    instant_reset: bool = False,
    cgnat_cap: CgnatCapOptions | None = None,
) -> list[str]:
    """Собирает CLI-аргументы запуска `tspu-sim` на Android-эмуляторе."""
    normalized_policy = normalize_sni_policy(sni_policy)
    normalized_sni = normalize_allow_sni(allow_sni)
    normalized_block_action = (
        normalize_block_action(block_action) if block_action is not None else None
    )
    _validate_port(port, flag="--listen")
    _validate_port(control_port, flag="Порт контрольного интерфейса tspu-sim")
    _validate_nflog_group(icmp_nflog_group, flag="NFLOG-группа ICMP tspu-sim")
    if not _CHAIN_NAME_RE.match(icmp_mute_chain):
        raise StandError(f"Некорректное имя цепочки ICMP-немоты: {icmp_mute_chain!r}")
    args = [
        remote_bin,
        "--listen",
        f":{port}",
        "--allow-ips",
        ",".join(allow_ips),
        "--sni-policy",
        normalized_policy,
        "--allow-sni",
        ",".join(normalized_sni),
        "--so-mark",
        f"0x{so_mark:x}",
        "--iface",
        cell_interface,
        "--control-listen",
        f"127.0.0.1:{control_port}",
        "--icmp-nflog-group",
        str(icmp_nflog_group),
        "--icmp-mute-chain",
        icmp_mute_chain,
        *rate_limit_args(rate_limit),
    ]
    if normalized_block_action is not None:
        args.extend(["--block-action", normalized_block_action])
    if instant_reset:
        args.append("--instant-reset")
    if cgnat_cap is not None:
        args.extend(cgnat_cap.to_args())
    return args


_TSPU_SIM_VALUE_FLAGS: frozenset[str] = frozenset(
    {
        "listen",
        "sni-policy",
        "allow-sni",
        "allow-ips",
        "block-action",
        "so-mark",
        "iface",
        "blackhole-timeout",
        "dial-timeout",
        "control-listen",
        "control-cmd",
        "rate-limit",
        "tcp-cap",
        "tcp-lag",
        "tcp-block",
        "tcp-window",
        "icmp-cap",
        "icmp-window",
        "icmp-quiet-recovery",
        "icmp-mute-drop-rate",
        "icmp-nflog-group",
        "icmp-mute-chain",
        "shape-rate-bps",
        "shape-delay",
        "shape-jitter",
        "cgnat-max-tuples",
        "cgnat-cooldown",
        "cgnat-over-action",
        "cgnat-over-delay",
    }
)


def _split_proc_cmdline(raw: bytes | Sequence[str]) -> list[str]:
    if isinstance(raw, (bytes, bytearray)):
        if b"\x00" in raw:
            parts = raw.split(b"\x00")
            if parts and parts[-1] == b"":
                parts.pop()
            return [part.decode("utf-8", errors="replace") for part in parts]
        decoded = raw.decode("utf-8", errors="replace")
        if "\n" in decoded:
            return decoded.splitlines()
        text = decoded.strip()
        if not text:
            return []
        try:
            return shlex.split(text)
        except ValueError:
            return text.split()
    return [str(item) for item in raw]


def _parse_listen_port(value: str, *, default_port: int) -> int:
    text = value.strip()
    port_part = text.rsplit(":", 1)[1] if ":" in text else text
    if port_part.isdigit():
        port = int(port_part)
        if 1 <= port <= 65535:
            return port
    return default_port


def _default_control_listen(port: int = TSPU_SIM_CONTROL_PORT) -> str:
    return f"127.0.0.1:{port}"


def _iter_tspu_sim_flags(cmdline: bytes | Sequence[str]) -> Iterator[tuple[str, str]]:
    """Потокобезопасно (без побочных эффектов) разбирает `--flag value`/`--flag=value`."""
    tokens = _split_proc_cmdline(cmdline)
    idx = 1 if tokens and not tokens[0].startswith("-") else 0
    while idx < len(tokens):
        token = tokens[idx]
        if token == "--":
            break
        if not token.startswith("-"):
            idx += 1
            continue
        name = token.lstrip("-")
        if "=" in name:
            flag_name, value = name.split("=", 1)
            idx += 1
        elif name in _TSPU_SIM_VALUE_FLAGS:
            if idx + 1 >= len(tokens):
                break
            flag_name = name
            value = tokens[idx + 1]
            idx += 2
        else:
            idx += 1
            continue
        yield flag_name, value


def parse_tspu_sim_cmdline(
    cmdline: bytes | Sequence[str], *, default_port: int = TSPU_SIM_PORT
) -> tuple[int, str, tuple[str, ...]]:
    """Извлекает `(port, sni_policy, allow_sni)` из аргументов процесса `tspu-sim`."""
    port = default_port
    sni_policy = DEFAULT_SNI_POLICY
    allow_sni_raw = ""

    for flag_name, value in _iter_tspu_sim_flags(cmdline):
        if flag_name == "listen":
            port = _parse_listen_port(value, default_port=default_port)
        elif flag_name == "sni-policy":
            candidate = value.strip().lower()
            if candidate:
                sni_policy = candidate
        elif flag_name == "allow-sni":
            # Как flag.StringVar в Go: при повторном флаге побеждает последнее значение.
            allow_sni_raw = value

    allow_sni_list: list[str] = []
    seen: set[str] = set()
    for chunk in allow_sni_raw.split(","):
        domain = chunk.strip().lower().strip(".")
        if domain and domain not in seen:
            seen.add(domain)
            allow_sni_list.append(domain)

    return port, sni_policy, tuple(allow_sni_list)


def parse_tspu_sim_control_listen(
    cmdline: bytes | Sequence[str], *, default_port: int = TSPU_SIM_CONTROL_PORT
) -> str | None:
    """Возвращает фактический `--control-listen` (`None`, если интерфейс отключён)."""
    specified = False
    listen: str | None = None
    for flag_name, value in _iter_tspu_sim_flags(cmdline):
        if flag_name == "control-listen":
            specified = True
            listen = value.strip() or None
    if not specified:
        return _default_control_listen(default_port)
    return listen


def parse_tspu_sim_block_action(cmdline: bytes | Sequence[str]) -> str | None:
    """Извлекает `--block-action` из аргументов процесса `tspu-sim`, если флаг задан."""
    block_action: str | None = None
    for flag_name, value in _iter_tspu_sim_flags(cmdline):
        if flag_name == "block-action":
            candidate = value.strip().lower()
            if candidate:
                block_action = candidate
    return block_action


def parse_tspu_sim_instant_reset(cmdline: bytes | Sequence[str]) -> bool | None:
    """Извлекает `--instant-reset` из аргументов процесса `tspu-sim`, если флаг задан."""
    tokens = _split_proc_cmdline(cmdline)
    idx = 1 if tokens and not tokens[0].startswith("-") else 0
    result: bool | None = None
    while idx < len(tokens):
        token = tokens[idx]
        if token == "--":
            break
        if not token.startswith("-"):
            idx += 1
            continue
        name = token.lstrip("-")
        if "=" in name:
            flag_name, raw_val = name.split("=", 1)
            idx += 1
            if flag_name == "instant-reset":
                norm = raw_val.strip().lower()
                if norm in ("1", "true", "t"):
                    result = True
                elif norm in ("0", "false", "f"):
                    result = False
        elif name in _TSPU_SIM_VALUE_FLAGS:
            if idx + 1 >= len(tokens):
                break
            idx += 2
        else:
            if name == "instant-reset":
                result = True
            idx += 1
    return result


def _marker_chain_for_profile(profile: str, *, fallback: bool = False) -> str | None:
    if profile == "half-bs":
        return HALF_BS_MARKER_CHAIN
    if profile == "yota-rst" and fallback:
        return YOTA_RST_MARKER_CHAIN
    if profile == "cgnat-cap":
        return CGNAT_CAP_MARKER_CHAIN
    if profile == "tls-reset":
        return TLS_RESET_MARKER_CHAIN
    return None


def _parse_go_duration_seconds_optional(raw: str) -> float | None:
    text = raw.strip().lower()
    if not text:
        return None
    if text == "0":
        return 0.0
    if _RATE_DURATION_RE.fullmatch(text):
        return float(_parse_rate_duration_seconds(text))
    return None


def parse_tspu_sim_cgnat_cap(
    cmdline: bytes | Sequence[str],
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """Извлекает конфигурацию шейпера и CGNAT-лимита из аргументов `tspu-sim`."""
    shaper_seen = False
    rate_bps = 0
    delay_sec = 0.0
    jitter_sec = 0.0

    cgnat_seen = False
    max_tuples = 0
    cooldown_sec = 0.0
    over_action = DEFAULT_CGNAT_OVER_ACTION
    over_delay_sec = float(_parse_rate_duration_seconds(DEFAULT_CGNAT_OVER_DELAY))

    for flag_name, value in _iter_tspu_sim_flags(cmdline):
        if flag_name == "shape-rate-bps":
            try:
                parsed = int(value.strip())
            except ValueError:
                continue
            if parsed >= 0:
                rate_bps = parsed
                shaper_seen = True
        elif flag_name == "shape-delay":
            parsed_sec = _parse_go_duration_seconds_optional(value)
            if parsed_sec is not None:
                delay_sec = parsed_sec
                shaper_seen = True
        elif flag_name == "shape-jitter":
            parsed_sec = _parse_go_duration_seconds_optional(value)
            if parsed_sec is not None:
                jitter_sec = parsed_sec
                shaper_seen = True
        elif flag_name == "cgnat-max-tuples":
            try:
                parsed = int(value.strip())
            except ValueError:
                continue
            if parsed >= 0:
                max_tuples = parsed
                cgnat_seen = True
        elif flag_name == "cgnat-cooldown":
            parsed_sec = _parse_go_duration_seconds_optional(value)
            if parsed_sec is not None:
                cooldown_sec = parsed_sec
                cgnat_seen = True
        elif flag_name == "cgnat-over-action":
            candidate = value.strip().lower()
            if candidate in CGNAT_OVER_ACTIONS:
                over_action = candidate
                cgnat_seen = True
        elif flag_name == "cgnat-over-delay":
            parsed_sec = _parse_go_duration_seconds_optional(value)
            if parsed_sec is not None:
                over_delay_sec = parsed_sec
                cgnat_seen = True

    shaper_info = (
        {
            "enabled": rate_bps > 0 or delay_sec > 0 or jitter_sec > 0,
            "config": {
                "rate_bps": rate_bps,
                "delay_sec": delay_sec,
                "jitter_sec": jitter_sec,
            },
        }
        if shaper_seen
        else None
    )
    cgnat_info = (
        {
            "enabled": max_tuples > 0,
            "max_tuples": max_tuples,
            "config": {
                "max_tuples": max_tuples,
                "cooldown_sec": cooldown_sec,
                "over_action": over_action,
                "over_delay_sec": over_delay_sec,
            },
        }
        if cgnat_seen
        else None
    )
    return shaper_info, cgnat_info
def build_profile_rules(
    profile: str,
    allow_ips: Iterable[str] | None = None,
    *,
    nflog_group: int = TSPU_SIM_ICMP_NFLOG_GROUP,
    fallback: bool = False,
) -> list[list[str]]:
    """Генерирует правила цепочки `RUMAP_WL` в таблице `filter` (без `-A RUMAP_WL`)."""
    normalized = normalize_profile(profile)
    if normalized == "off":
        return []
    if not 0 <= nflog_group <= 65535:
        raise StandError(f"NFLOG-группа ICMP вне диапазона: {nflog_group}")

    whitelist = allowed_ips(allow_ips, profile=normalized)
    rules: list[list[str]] = [list(rule) for rule in _SAFETY_RULES]

    if normalized in _TSPU_SIM_PROFILES or (normalized == "yota-rst" and fallback):
        for ip in whitelist:
            rules.append(["-d", ip, "-j", "RETURN"])
        rules.append(["-p", "udp", "--dport", "443", "-j", "DROP"])
        marker_chain = _marker_chain_for_profile(normalized, fallback=fallback)
        if marker_chain is not None:
            rules.append(["-j", marker_chain])
        if nflog_group > 0:
            rules.append(
                [
                    "-p",
                    "icmp",
                    "--icmp-type",
                    "echo-request",
                    "-j",
                    "NFLOG",
                    "--nflog-group",
                    str(nflog_group),
                ]
            )
        return rules

    if normalized == "yota-rst":
        for ip in whitelist:
            rules.append(["-d", ip, "-j", "RETURN"])
        rules.append(["-p", "udp", "--dport", "443", "-j", "DROP"])
        rules.append(["-p", "tcp", "-j", "REJECT", "--reject-with", "tcp-reset"])
        return rules

    if normalized == "icmp-unreach":
        for ip in whitelist:
            rules.append(["-d", ip, "-j", "RETURN"])
        rules.append(["-j", "REJECT", "--reject-with", "icmp-net-unreachable"])
        return rules

    rules.append(["-p", "tcp", "--dport", "443", "-j", "DROP"])
    return rules


def build_input_rules(
    profile: str,
    allow_ips: Iterable[str] | None = None,
) -> list[list[str]]:
    """Генерирует правила цепочки `RUMAP_WL_IN` в `filter`/`INPUT` (без `-A RUMAP_WL_IN`)."""
    normalized = normalize_profile(profile)
    if normalized not in (*_TSPU_SIM_PROFILES, "yota-rst", "hard", "down"):
        return []

    rules: list[list[str]] = [list(rule) for rule in _INPUT_SAFETY_RULES]
    if normalized in (*_TSPU_SIM_PROFILES, "yota-rst", "hard"):
        for ip in allowed_ips(allow_ips, profile=normalized):
            rules.append(["-s", ip, "-j", "RETURN"])
    # Фильтруем входящие echo-reply в INPUT, а не echo-request в OUTPUT:
    # DROP в OUTPUT синхронно даёт EPERM в sendto() для SOCK_DGRAM ICMP на Android.
    rules.append(["-p", "icmp", "--icmp-type", "echo-reply", "-j", "DROP"])
    return rules


def _subtract_ipv4_networks(
    universe: Iterable[ipaddress.IPv4Network],
    exclusions: Iterable[ipaddress.IPv4Network],
) -> list[ipaddress.IPv4Network]:
    remaining = list(ipaddress.collapse_addresses(universe))
    for excl in ipaddress.collapse_addresses(exclusions):
        next_remaining: list[ipaddress.IPv4Network] = []
        for net in remaining:
            if excl == net or net.subnet_of(excl):
                continue
            if excl.subnet_of(net):
                next_remaining.extend(net.address_exclude(excl))
            else:
                next_remaining.append(net)
        remaining = next_remaining
    return list(ipaddress.collapse_addresses(remaining))


def build_unreachable_cidrs(allow_ips: Iterable[str] | None = None) -> tuple[str, ...]:
    """Строит дополнение `_SAFETY_TARGETS` и `allowed_ips(allow_ips)` внутри `0.0.0.0/0`."""
    excluded: list[ipaddress.IPv4Network] = [
        ipaddress.IPv4Network(target, strict=False) for target in _SAFETY_TARGETS
    ]
    for ip in allowed_ips(allow_ips):
        excluded.append(ipaddress.IPv4Network(ip, strict=False))
    return tuple(
        str(net)
        for net in _subtract_ipv4_networks(
            [ipaddress.IPv4Network("0.0.0.0/0")], excluded
        )
    )


def extract_allowed_ips_from_unreachable_routes(
    unreachable_entries: Sequence[tuple[str, str | None]],
) -> tuple[str, ...]:
    """Восстанавливает белый список из `unreachable`-маршрутов стенда без `_SAFETY_TARGETS`."""
    if not unreachable_entries:
        return ()
    exclusions: list[ipaddress.IPv4Network] = [
        ipaddress.IPv4Network(target, strict=False) for target in _SAFETY_TARGETS
    ]
    for cidr, _ in unreachable_entries:
        exclusions.append(ipaddress.IPv4Network(cidr, strict=False))
    allowed_nets = _subtract_ipv4_networks(
        [ipaddress.IPv4Network("0.0.0.0/0")], exclusions
    )
    return tuple(
        str(net.network_address) if net.prefixlen == 32 else str(net)
        for net in allowed_nets
    )


def parse_connectivity(text: str) -> ConnectivitySnapshot:
    """Разбирает блоки `NetworkAgentInfo` из `dumpsys connectivity`."""
    segments: list[str] = []
    matches = list(_NETWORK_BLOCK_RE.finditer(text))
    for index, match in enumerate(matches):
        end = matches[index + 1].start() if index + 1 < len(matches) else len(text)
        segments.append(text[match.start() : end])

    cell_interface: str | None = None
    cellular_connected = False
    wifi_connected = False
    wifi_interface: str | None = None
    vpn_active = False
    vpn_interface: str | None = None
    vpn_owner_uid: int | None = None

    for segment in segments:
        transports = _transport_tokens(segment)
        interfaces = _segment_interfaces(segment)

        if _has_transport(transports, "CELLULAR") or _has_mobile_type(segment):
            cellular_connected = True
            if cell_interface is None and interfaces:
                cell_interface = interfaces[0]

        if _has_transport(transports, "WIFI"):
            wifi_connected = True
            if wifi_interface is None and interfaces:
                wifi_interface = interfaces[0]

        if _has_transport(transports, "VPN"):
            vpn_active = True
            if vpn_interface is None:
                if interfaces:
                    vpn_interface = interfaces[0]
                else:
                    tun_match = _TUN_RE.search(segment)
                    if tun_match is not None:
                        vpn_interface = tun_match.group(1)
            if vpn_owner_uid is None:
                owner_match = _OWNER_UID_RE.search(segment)
                if owner_match is not None:
                    vpn_owner_uid = int(owner_match.group(1))

    return ConnectivitySnapshot(
        cell_interface=cell_interface,
        cellular_connected=cellular_connected,
        wifi_connected=wifi_connected,
        wifi_interface=wifi_interface,
        vpn_active=vpn_active,
        vpn_interface=vpn_interface,
        vpn_owner_uid=vpn_owner_uid,
    )


def _transport_tokens(segment: str) -> str:
    match = _TRANSPORTS_RE.search(segment)
    return match.group(1).upper() if match else ""


def _has_transport(transports: str, name: str) -> bool:
    return re.search(rf"\b{name}\b", transports) is not None


def _valid_route_table(raw: str | None) -> str | None:
    if raw is None:
        return None
    candidate = raw.strip()
    if not candidate or candidate in _IGNORED_ROUTE_TABLES:
        return None
    if not _ROUTE_TABLE_RE.match(candidate):
        return None
    return candidate


def _token_after(tokens: Sequence[str], key: str) -> str | None:
    for idx, token in enumerate(tokens[:-1]):
        if token == key:
            return tokens[idx + 1]
    return None


def parse_cell_routing_table(
    ip_rule_text: str,
    ip_route_text: str = "",
    *,
    cell_interface: str,
) -> str | None:
    """Определяет таблицу маршрутизации `netd` для `cell_interface` по `ip rule` и `ip route`."""
    iface = (cell_interface or "").strip()
    if not iface:
        return None

    fwmark_iface_table: str | None = None

    for line in (ip_rule_text or "").splitlines():
        tokens = line.strip().split()
        if not tokens:
            continue
        table = _valid_route_table(_token_after(tokens, "lookup") or _token_after(tokens, "table"))
        if table is None or table == "main":
            continue
        if _token_after(tokens, "oif") == iface:
            return table
        if table == iface and fwmark_iface_table is None:
            fwmark_iface_table = table

    default_route_table: str | None = None
    any_route_table: str | None = None
    for line in (ip_route_text or "").splitlines():
        tokens = line.strip().split()
        if not tokens:
            continue
        if _token_after(tokens, "dev") != iface:
            continue
        raw_table = _token_after(tokens, "table")
        if raw_table is None:
            continue
        table = _valid_route_table(raw_table)
        if table is None or table == "main":
            continue
        if tokens[0] == "default" and default_route_table is None:
            default_route_table = table
        elif any_route_table is None:
            any_route_table = table

    if default_route_table is not None:
        return default_route_table
    if any_route_table is not None:
        return any_route_table
    return fwmark_iface_table


def parse_unreachable_routes(
    text: str, *, table: str | None = None
) -> tuple[tuple[str, str | None], ...]:
    """Извлекает IPv4 `unreachable`-маршруты `(cidr, table)` стенда (`proto 242`) из `ip route show table all`."""
    entries: list[tuple[str, str | None]] = []
    seen: set[tuple[str, str | None]] = set()
    for line in (text or "").splitlines():
        tokens = line.strip().split()
        if len(tokens) < 2 or tokens[0] != "unreachable":
            continue
        if _token_after(tokens[2:], "proto") != UNREACHABLE_ROUTE_PROTO:
            continue
        try:
            net = ipaddress.IPv4Network(tokens[1], strict=False)
        except ValueError:
            continue
        raw_table = _token_after(tokens[2:], "table")
        if raw_table is not None:
            if raw_table in _IGNORED_ROUTE_TABLES or not _ROUTE_TABLE_RE.match(raw_table):
                continue
            route_table: str | None = raw_table
        else:
            route_table = None
        if table is not None and route_table != table:
            continue
        entry = (str(net), route_table)
        if entry not in seen:
            seen.add(entry)
            entries.append(entry)
    return tuple(entries)


def format_unreachable_routes(entries: Sequence[tuple[str, str | None]]) -> tuple[str, ...]:
    return tuple(
        f"unreachable {cidr} table {tbl}" if tbl is not None else f"unreachable {cidr}"
        for cidr, tbl in entries
    )


def _has_mobile_type(segment: str) -> bool:
    return re.search(r"type:\s*MOBILE\b", segment, re.IGNORECASE) is not None


def _segment_interfaces(segment: str) -> list[str]:
    result: list[str] = []
    for match in _INTERFACE_RE_LINE.finditer(segment):
        candidate = match.group(1)
        if candidate.lower() in {"null", "none", "unknown"}:
            continue
        if candidate not in result:
            result.append(candidate)
    return result


def _rule_tokens(line: str) -> list[str]:
    try:
        return shlex.split(line)
    except ValueError:
        return line.split()


def _option_value(tokens: Sequence[str], option: str) -> str | None:
    try:
        index = tokens.index(option)
    except ValueError:
        return None
    if index + 1 >= len(tokens):
        return None
    return tokens[index + 1]


def _jump(tokens: Sequence[str]) -> str | None:
    return _option_value(tokens, "-j") or _option_value(tokens, "--jump")


def _proto(tokens: Sequence[str]) -> str | None:
    return _option_value(tokens, "-p") or _option_value(tokens, "--protocol")


def _matches(
    tokens: Sequence[str],
    *,
    proto: str | None = None,
    dport: str | None = None,
    icmp_types: frozenset[str] | None = None,
    jump: str | None = None,
) -> bool:
    if proto is not None and _proto(tokens) != proto:
        return False
    if dport is not None and _option_value(tokens, "--dport") != dport:
        return False
    if icmp_types is not None and _option_value(tokens, "--icmp-type") not in icmp_types:
        return False
    if jump is not None and _jump(tokens) != jump:
        return False
    return True


def _parse_mark_value(raw: str | None) -> int | None:
    if not raw:
        return None
    if "/" in raw:
        value_part, mask_part = raw.split("/", 1)
        try:
            if int(mask_part.strip(), 0) != 0xFFFFFFFF:
                return None
        except ValueError:
            return None
    else:
        value_part = raw
    try:
        return int(value_part.strip(), 0)
    except ValueError:
        return None


def _has_soft_nat_rules(
    nat_rules: Sequence[Sequence[str]],
    *,
    expected_port: int = TSPU_SIM_PORT,
    expected_so_mark: int = TSPU_SIM_SO_MARK,
) -> bool:
    expected_port_str = str(expected_port)
    has_mark_return = any(
        _option_value(tokens, "-m") == "mark"
        and _parse_mark_value(_option_value(tokens, "--mark")) == expected_so_mark
        and _jump(tokens) == "RETURN"
        for tokens in nat_rules
    )
    has_redirect_443 = any(
        _matches(tokens, proto="tcp", dport="443", jump="REDIRECT")
        and _option_value(tokens, "--to-ports") == expected_port_str
        for tokens in nat_rules
    )
    has_redirect_80 = any(
        _matches(tokens, proto="tcp", dport="80", jump="REDIRECT")
        and _option_value(tokens, "--to-ports") == expected_port_str
        for tokens in nat_rules
    )
    return has_mark_return and has_redirect_443 and has_redirect_80


def _normalize_ipv4_rule_target(raw: str | None) -> str | None:
    if not raw:
        return None
    if raw.endswith("/32"):
        raw = raw[:-3]
    if "/" in raw:
        try:
            return str(ipaddress.IPv4Network(raw, strict=False))
        except ValueError:
            return None
    try:
        return str(ipaddress.IPv4Address(raw))
    except ipaddress.AddressValueError:
        return None


_INPUT_SAFETY_SOURCES: frozenset[str] = frozenset(
    src
    for src in (
        _normalize_ipv4_rule_target(_option_value(rule, "-s"))
        for rule in _INPUT_SAFETY_RULES
    )
    if src is not None
)


def _parse_input_allow_sources(
    in_rules: Sequence[Sequence[str]],
) -> set[str] | None:
    """Проверяет страховочные правила и `echo-reply DROP`, возвращая белый список источников."""
    drop_index: int | None = None
    for idx, tokens in enumerate(in_rules):
        if _matches(tokens, proto="icmp", icmp_types=_ICMP_ECHO_REPLY_TYPES, jump="DROP"):
            drop_index = idx
            break
    if drop_index is None:
        return None

    return_sources: set[str] = set()
    for tokens in in_rules[:drop_index]:
        if _jump(tokens) != "RETURN" or _proto(tokens) is not None:
            continue
        source = _option_value(tokens, "-s") or _option_value(tokens, "--source")
        normalized = _normalize_ipv4_rule_target(source)
        if normalized is not None:
            return_sources.add(normalized)

    if not _INPUT_SAFETY_SOURCES.issubset(return_sources):
        return None
    return return_sources - _INPUT_SAFETY_SOURCES


def _has_soft_input_rules(
    in_rules: Sequence[Sequence[str]],
    allow_ips: Sequence[str] = (),
) -> bool:
    extra_sources = _parse_input_allow_sources(in_rules)
    if extra_sources is None:
        return False
    return set(allow_ips).issubset(extra_sources)


def _has_output_safety_rules_before(
    rules: Sequence[Sequence[str]],
    stop_index: int,
) -> bool:
    return_dests: set[str] = set()
    for tokens in rules[:stop_index]:
        if _jump(tokens) != "RETURN" or _proto(tokens) is not None:
            continue
        dest = _option_value(tokens, "-d") or _option_value(tokens, "--destination")
        normalized = _normalize_ipv4_rule_target(dest)
        if normalized is not None:
            return_dests.add(normalized)
    required = {
        norm
        for rule in _SAFETY_RULES
        if (norm := _normalize_ipv4_rule_target(_option_value(rule, "-d"))) is not None
    }
    return required.issubset(return_dests)


def detect_profile(
    rule_lines: Sequence[str],
    nat_rule_lines: Sequence[str] | None = None,
    *,
    in_rule_lines: Sequence[str] | None = None,
    unreachable_routes: Sequence[str] | None = None,
    expected_port: int = TSPU_SIM_PORT,
    expected_so_mark: int = TSPU_SIM_SO_MARK,
    block_action: str | None = None,
    tspu_sim_running: bool | None = None,
) -> str:
    """Определяет профиль по фактическим правилам `RUMAP_WL`, `RUMAP_WL_IN`, `RUMAP_WL_NAT` и маршрутам."""
    rules = [
        _rule_tokens(line)
        for line in rule_lines
        if line.strip().startswith("-A ")
    ]
    nat_rules = (
        [
            _rule_tokens(line)
            for line in nat_rule_lines
            if line.strip().startswith("-A ")
        ]
        if nat_rule_lines is not None
        else None
    )
    in_rules = (
        [
            _rule_tokens(line)
            for line in in_rule_lines
            if line.strip().startswith("-A ")
        ]
        if in_rule_lines is not None
        else None
    )
    has_unreachable_routes = bool(unreachable_routes)
    if not rules:
        if nat_rules or in_rules:
            return "custom"
        if has_unreachable_routes:
            return "icmp-unreach"
        return "off"
    if has_unreachable_routes:
        return "custom"

    tcp_return = any(
        _matches(tokens, proto="tcp", dport="443", jump="RETURN") for tokens in rules
    )
    tcp_drop = any(_matches(tokens, proto="tcp", dport="443", jump="DROP") for tokens in rules)
    udp_drop = any(_matches(tokens, proto="udp", dport="443", jump="DROP") for tokens in rules)
    icmp_rules = [tokens for tokens in rules if _proto(tokens) == "icmp"]
    icmp_drop = any(
        _matches(tokens, proto="icmp", icmp_types=_ICMP_ECHO_REQUEST_TYPES, jump="DROP")
        for tokens in icmp_rules
    )
    reject_indices = [
        idx
        for idx, tokens in enumerate(rules)
        if _matches(tokens, jump="REJECT")
        and _option_value(tokens, "--reject-with") in _ICMP_NET_UNREACHABLE_REASONS
    ]
    tcp_reject_indices = [
        idx
        for idx, tokens in enumerate(rules)
        if _matches(tokens, proto="tcp", jump="REJECT")
        and _option_value(tokens, "--reject-with") in _TCP_RESET_REASONS
    ]
    is_half_bs = any(_jump(tokens) == HALF_BS_MARKER_CHAIN for tokens in rules)
    is_yota_rst_marker = any(_jump(tokens) == YOTA_RST_MARKER_CHAIN for tokens in rules)
    is_cgnat_cap = any(_jump(tokens) == CGNAT_CAP_MARKER_CHAIN for tokens in rules)
    is_tls_reset = any(_jump(tokens) == TLS_RESET_MARKER_CHAIN for tokens in rules)

    if (
        reject_indices
        and not tcp_reject_indices
        and not tcp_drop
        and not tcp_return
        and not udp_drop
        and not icmp_drop
        and not is_half_bs
        and not is_yota_rst_marker
        and not is_cgnat_cap
        and not is_tls_reset
    ):
        if nat_rules or in_rules:
            return "custom"
        if not _has_output_safety_rules_before(rules, reject_indices[0]):
            return "custom"
        return "icmp-unreach"

    if (
        tcp_reject_indices
        and udp_drop
        and not reject_indices
        and not tcp_drop
        and not tcp_return
        and not icmp_drop
        and not is_half_bs
        and not is_yota_rst_marker
        and not is_cgnat_cap
        and not is_tls_reset
    ):
        if nat_rules:
            return "custom"
        if not _has_output_safety_rules_before(rules, tcp_reject_indices[0]):
            return "custom"
        if in_rules is not None and not _has_soft_input_rules(
            in_rules, extract_allowed_ips(rule_lines)
        ):
            return "custom"
        return "yota-rst"

    if (
        tcp_drop
        and not icmp_drop
        and not tcp_return
        and not udp_drop
        and not reject_indices
        and not tcp_reject_indices
        and not is_half_bs
        and not is_yota_rst_marker
        and not is_cgnat_cap
        and not is_tls_reset
    ):
        if nat_rules or not in_rules:
            return "custom"
        in_sources = _parse_input_allow_sources(in_rules)
        if in_sources is None:
            return "custom"
        return "hard" if in_sources else "down"
    if (
        udp_drop
        and not tcp_drop
        and not tcp_return
        and not icmp_drop
        and not reject_indices
        and not tcp_reject_indices
    ):
        if sum((is_half_bs, is_yota_rst_marker, is_cgnat_cap, is_tls_reset)) > 1:
            return "custom"
        if tspu_sim_running is False:
            return "custom"
        if nat_rules is not None and not _has_soft_nat_rules(
            nat_rules,
            expected_port=expected_port,
            expected_so_mark=expected_so_mark,
        ):
            return "custom"
        if in_rules is not None and not _has_soft_input_rules(
            in_rules, extract_allowed_ips(rule_lines)
        ):
            return "custom"
        normalized_action = (block_action or "").strip().lower()
        if is_yota_rst_marker:
            if not normalized_action or normalized_action == "rst":
                return "yota-rst"
            return "custom"
        if is_tls_reset:
            if not normalized_action or normalized_action == "rst":
                return "tls-reset"
            return "custom"
        if not normalized_action or normalized_action == DEFAULT_BLOCK_ACTION:
            if is_cgnat_cap:
                return "cgnat-cap"
            return "half-bs" if is_half_bs else "soft"
        if normalized_action == "rst" and not is_half_bs and not is_cgnat_cap:
            return "tls-reset"
        return "custom"
    return "custom"


_SAFETY_TARGETS: frozenset[str] = frozenset(
    target
    for rule in _SAFETY_RULES
    if (target := _normalize_ipv4_rule_target(_option_value(rule, "-d"))) is not None
)


def extract_allowed_ips(rule_lines: Sequence[str]) -> tuple[str, ...]:
    """Возвращает IP и CIDR-префиксы из `-j RETURN`-правил цепочки, исключая страховочные сети."""
    result: list[str] = []
    for line in rule_lines:
        tokens = _rule_tokens(line)
        if _jump(tokens) != "RETURN":
            continue
        target = (
            _option_value(tokens, "-d")
            or _option_value(tokens, "--destination")
            or _option_value(tokens, "-s")
            or _option_value(tokens, "--source")
        )
        normalized = _normalize_ipv4_rule_target(target)
        if normalized is None or normalized in _SAFETY_TARGETS:
            continue
        if normalized not in result:
            result.append(normalized)
    return tuple(result)


def _is_missing_chain_error(result: CommandResult) -> bool:
    if result.returncode != 1:
        return False
    combined = f"{result.stderr_text}\n{result.stdout_text}".lower()
    return "no chain/target/match" in combined or "does not exist" in combined


def _jump_matches(
    tokens: Sequence[str],
    *,
    cell_interface: str,
    target: str,
    proto: str | None = None,
    hook: str = "OUTPUT",
) -> bool:
    iface_flag = "-i" if hook == "INPUT" else "-o"
    if _option_value(tokens, iface_flag) != cell_interface:
        return False
    if _jump(tokens) != target:
        return False
    if proto is not None and _proto(tokens) != proto:
        return False
    return True


def _control_command_argv(
    remote_bin: str, mode: str, control_listen: str
) -> list[str]:
    return [
        remote_bin,
        "--control-cmd",
        mode,
        "--control-listen",
        control_listen,
    ]


def _run_control_command(
    runner: CommandRunner,
    *,
    mode: str,
    control_listen: str,
    remote_bin: str,
    device: str | None,
    adb_bin: str,
    timeout_s: float,
) -> CommandResult:
    argv = [adb_bin]
    if device:
        argv.extend(["-s", device])
    argv.extend(
        ["shell", shlex.join(_control_command_argv(remote_bin, mode, control_listen))]
    )
    return runner.run(argv, timeout=timeout_s)


def _parse_control_json(result: CommandResult) -> dict[str, Any] | None:
    text = result.stdout_text.strip()
    if not text:
        return None
    candidates = [text]
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if lines:
        candidates.append(lines[-1])
    for candidate in candidates:
        try:
            payload = json.loads(candidate)
        except json.JSONDecodeError:
            continue
        if isinstance(payload, dict):
            return payload
    return None


def query_tspu_sim_status(
    runner: CommandRunner,
    *,
    control_port: int = TSPU_SIM_CONTROL_PORT,
    control_listen: str | None = None,
    remote_bin: str = TSPU_SIM_REMOTE_BIN,
    device: str | None = None,
    adb_bin: str = "adb",
    timeout_s: float = 10.0,
) -> dict[str, Any] | None:
    """Читает `GET /status` через встроенный клиент `tspu-sim --control-cmd status`."""
    result = _run_control_command(
        runner,
        mode="status",
        control_listen=control_listen or _default_control_listen(control_port),
        remote_bin=remote_bin,
        device=device,
        adb_bin=adb_bin,
        timeout_s=timeout_s,
    )
    if result.returncode != 0:
        return None
    return _parse_control_json(result)


def reset_buckets(
    runner: CommandRunner,
    *,
    control_port: int = TSPU_SIM_CONTROL_PORT,
    control_listen: str | None = None,
    remote_bin: str = TSPU_SIM_REMOTE_BIN,
    device: str | None = None,
    adb_bin: str = "adb",
    timeout_s: float = 10.0,
) -> dict[str, Any]:
    """Сбрасывает окна через `POST /reset` и возвращает обновлённый статус."""
    result = _run_control_command(
        runner,
        mode="reset",
        control_listen=control_listen or _default_control_listen(control_port),
        remote_bin=remote_bin,
        device=device,
        adb_bin=adb_bin,
        timeout_s=timeout_s,
    )
    if result.returncode != 0:
        details = result.stderr_text.strip() or result.stdout_text.strip() or f"код {result.returncode}"
        raise StandError(f"Не удалось сбросить окна tspu-sim: {details}")
    payload = _parse_control_json(result)
    if payload is None:
        details = result.stdout_text.strip() or "пустой ответ"
        raise StandError(f"tspu-sim --control-cmd reset вернул не-JSON ответ: {details}")
    error = payload.get("error")
    if error:
        raise StandError(f"tspu-sim --control-cmd reset завершился с ошибкой: {error}")
    return payload


class NetEmulationClient:
    """Клиент `adb`/`iptables`/`tspu-sim` для программной эмуляции БС на сотовом интерфейсе."""

    def __init__(
        self,
        *,
        device: str | None = None,
        adb_bin: str | None = None,
        runner: CommandRunner | None = None,
        timeout_s: float = 30.0,
        go_bin: str | None = None,
        tspu_sim_src_dir: Path | None = None,
        tspu_sim_cache_dir: Path | None = None,
        tspu_sim_port: int = TSPU_SIM_PORT,
        tspu_sim_so_mark: int = TSPU_SIM_SO_MARK,
        tspu_sim_control_port: int = TSPU_SIM_CONTROL_PORT,
        tspu_sim_icmp_nflog_group: int = TSPU_SIM_ICMP_NFLOG_GROUP,
    ) -> None:
        self.device = device
        self._adb_bin = adb_bin
        self._go_bin = go_bin
        self.runner: CommandRunner = runner or SubprocessRunner()
        self.timeout_s = timeout_s
        self._tspu_sim_src_dir = (
            Path(tspu_sim_src_dir)
            if tspu_sim_src_dir is not None
            else DEFAULT_TSPU_SIM_SRC_DIR
        )
        self._tspu_sim_cache_dir = (
            Path(tspu_sim_cache_dir)
            if tspu_sim_cache_dir is not None
            else DEFAULT_TSPU_SIM_CACHE_DIR
        )
        self.tspu_sim_port = tspu_sim_port
        self.tspu_sim_so_mark = tspu_sim_so_mark
        self.tspu_sim_control_port = tspu_sim_control_port
        self.tspu_sim_icmp_nflog_group = tspu_sim_icmp_nflog_group

    @property
    def adb_bin(self) -> str:
        if self._adb_bin is None:
            self._adb_bin = find_local_adb()
        return self._adb_bin

    @property
    def go_bin(self) -> str:
        if self._go_bin is None:
            self._go_bin = find_local_go()
        return self._go_bin

    def _run_adb(self, argv: Sequence[str], *, check: bool = True) -> CommandResult:
        args = [self.adb_bin]
        if self.device:
            args.extend(["-s", self.device])
        args.extend(argv)
        result = self.runner.run(args, timeout=self.timeout_s)
        if check and result.returncode != 0:
            details = result.stderr_text.strip() or result.stdout_text.strip()
            raise StandError(f"`adb {' '.join(argv)}` завершился с ошибкой: {details or result.returncode}")
        return result

    def _run_shell(self, argv: Sequence[str], *, check: bool = True) -> CommandResult:
        # `adb shell` исполняет строку через `/system/bin/sh -c`, поэтому аргументы экранируем.
        return self._run_adb(["shell", shlex.join(list(argv))], check=check)

    def _iptables(
        self, *argv: str, table: str | None = None, check: bool = True
    ) -> CommandResult:
        # `-w 5` защищает от гонки за xtables lock с `netd` при смене сети на Android.
        cmd = ["iptables", "-w", "5"]
        if table is not None:
            cmd.extend(["-t", table])
        cmd.extend(argv)
        return self._run_shell(cmd, check=check)

    def _ensure_root(self) -> None:
        root = self._run_adb(["root"], check=False)
        combined = f"{root.stdout_text}\n{root.stderr_text}".strip()
        lowered = combined.lower()
        if root.returncode != 0 and "already running as root" not in lowered:
            raise StandError(
                "Не удалось получить root через `adb root` "
                f"(код {root.returncode}): {combined or 'нет вывода'}"
            )
        self._run_adb(["wait-for-device"], check=False)
        uid = self._run_shell(["id", "-u"], check=False)
        if uid.returncode != 0 or uid.stdout_text.strip() != "0":
            details = uid.stderr_text.strip() or uid.stdout_text.strip() or "нет вывода"
            raise StandError(
                f"ADB-сессия не root: `id -u` вернул {details!r}; правила БС не применены"
            )

    def _read_connectivity(self) -> ConnectivitySnapshot:
        result = self._run_shell(["dumpsys", "connectivity"])
        return parse_connectivity(result.stdout_text)

    def _require_cell_interface(self) -> str:
        snapshot = self._read_connectivity()
        return validate_cell_interface(snapshot.cell_interface)

    def _detect_goarch(self) -> str:
        uname = self._run_shell(["uname", "-m"], check=False)
        if uname.returncode == 0:
            arch = map_android_arch_to_goarch(uname.stdout_text)
            if arch is not None:
                return arch
        abi = self._run_shell(["getprop", "ro.product.cpu.abi"], check=False)
        if abi.returncode == 0:
            arch = map_android_arch_to_goarch(abi.stdout_text)
            if arch is not None:
                return arch
        raw_uname = uname.stdout_text.strip()
        raw_abi = abi.stdout_text.strip()
        raise StandError(
            "Не удалось определить архитектуру Android-эмулятора для сборки tspu-sim "
            f"(uname -m={raw_uname!r}, ro.product.cpu.abi={raw_abi!r})"
        )

    def _ensure_local_tspu_sim_binary(self, goarch: str) -> tuple[Path, str]:
        source_hash = _hash_tspu_sim_sources(self._tspu_sim_src_dir)
        binary_path = self._tspu_sim_cache_dir / f"tspu-sim-linux-{goarch}-{source_hash[:16]}"
        if not (binary_path.is_file() and binary_path.stat().st_size > 0):
            self._tspu_sim_cache_dir.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(
                dir=self._tspu_sim_cache_dir,
                prefix=f"{binary_path.name}.",
                suffix=".tmp",
                delete=False,
            ) as tmp_file:
                tmp_path = Path(tmp_file.name)
            try:
                build_env = dict(os.environ)
                build_env.update({"CGO_ENABLED": "0", "GOOS": "linux", "GOARCH": goarch})
                result = self.runner.run(
                    [
                        self.go_bin,
                        "build",
                        "-C",
                        str(self._tspu_sim_src_dir),
                        "-trimpath",
                        "-o",
                        str(tmp_path),
                        ".",
                    ],
                    timeout=max(self.timeout_s, 120.0),
                    env=build_env,
                )
                if result.returncode != 0:
                    details = result.stderr_text.strip() or result.stdout_text.strip()
                    raise StandError(
                        f"Сборка tspu-sim под linux/{goarch} завершилась с ошибкой: "
                        f"{details or result.returncode}"
                    )
                if not (tmp_path.is_file() and tmp_path.stat().st_size > 0):
                    raise StandError(
                        f"Сборка tspu-sim не создала бинарник по пути {tmp_path}"
                    )
                os.replace(tmp_path, binary_path)
            except Exception:
                tmp_path.unlink(missing_ok=True)
                raise
        return binary_path, _sha256_file(binary_path)

    def _read_remote_sha256(self, remote_path: str = TSPU_SIM_REMOTE_BIN) -> str | None:
        result = self._run_shell(["sha256sum", remote_path], check=False)
        if result.returncode != 0:
            return None
        tokens = result.stdout_text.strip().split()
        if not tokens:
            return None
        digest = tokens[0].lower()
        return digest if _SHA256_RE.match(digest) else None

    def _ensure_remote_tspu_sim(self, local_bin: Path, local_sha256: str) -> bool:
        if self._read_remote_sha256(TSPU_SIM_REMOTE_BIN) == local_sha256:
            return False
        token = secrets.token_hex(8)
        remote_tmp = f"{TSPU_SIM_REMOTE_BIN}.{token}.tmp"
        try:
            self._run_adb(["push", str(local_bin), remote_tmp])
            uploaded_sha256 = self._read_remote_sha256(remote_tmp)
            if uploaded_sha256 != local_sha256:
                raise StandError(
                    "Контрольная сумма загруженного tspu-sim не совпала "
                    f"(ожидалось {local_sha256}, получено {uploaded_sha256!r})"
                )
            self._run_shell(["chmod", "755", remote_tmp])
            self._run_shell(["mv", "-f", remote_tmp, TSPU_SIM_REMOTE_BIN])
        except Exception:
            self._run_shell(["rm", "-f", remote_tmp], check=False)
            raise
        return True

    def _read_tspu_sim_log(self) -> str:
        log_res = self._run_shell(["cat", TSPU_SIM_REMOTE_LOG], check=False)
        return log_res.stdout_text.strip()

    def _stop_tspu_sim(self) -> None:
        pid_file = shlex.quote(TSPU_SIM_REMOTE_PID)
        stop_script = (
            "pkill -x tspu-sim 2>/dev/null || true; "
            "i=0; "
            "while pgrep -x tspu-sim >/dev/null 2>&1 && [ $i -lt 20 ]; do "
            "sleep 0.05; i=$((i + 1)); "
            "done; "
            "if pgrep -x tspu-sim >/dev/null 2>&1; then "
            "pkill -9 -x tspu-sim 2>/dev/null || true; "
            "j=0; "
            "while pgrep -x tspu-sim >/dev/null 2>&1 && [ $j -lt 10 ]; do "
            "sleep 0.05; j=$((j + 1)); "
            "done; "
            "fi; "
            f"rm -f {pid_file}"
        )
        self._run_shell(["sh", "-c", stop_script], check=False)
        remaining = self._run_shell(["pgrep", "-x", "tspu-sim"], check=False)
        if remaining.returncode == 0:
            pids = [
                line.strip()
                for line in remaining.stdout_text.splitlines()
                if line.strip()
            ]
            if pids:
                raise StandError(
                    f"Не удалось остановить процесс tspu-sim (остались PID: {', '.join(pids)})"
                )
        # Цепочка немоты живёт в ядре и не умирает вместе с процессом, но снимать её
        # можно только после того, как живых tspu-sim не осталось: иначе они успеют
        # воссоздать `RUMAP_WL_ICMP_MUTE` между очисткой и `pkill`.
        self._cleanup_icmp_mute_chain()

    def _start_tspu_sim(
        self,
        *,
        allow_ips: Sequence[str],
        cell_interface: str,
        sni_policy: str,
        allow_sni: Sequence[str],
        rate_limit: RateLimitOptions | None = None,
        block_action: str | None = None,
        instant_reset: bool = False,
        cgnat_cap: CgnatCapOptions | None = None,
    ) -> int:
        self._stop_tspu_sim()
        cmd = build_tspu_sim_args(
            allow_ips=allow_ips,
            cell_interface=cell_interface,
            sni_policy=sni_policy,
            allow_sni=allow_sni,
            port=self.tspu_sim_port,
            so_mark=self.tspu_sim_so_mark,
            rate_limit=rate_limit,
            control_port=self.tspu_sim_control_port,
            icmp_nflog_group=self.tspu_sim_icmp_nflog_group,
            block_action=block_action,
            instant_reset=instant_reset,
            cgnat_cap=cgnat_cap,
        )
        launch_script = (
            f"nohup {shlex.join(cmd)} </dev/null >{shlex.quote(TSPU_SIM_REMOTE_LOG)} 2>&1 & "
            f'pid=$!; echo "$pid" > {shlex.quote(TSPU_SIM_REMOTE_PID)}; echo "$pid"'
        )
        started = self._run_shell(["sh", "-c", launch_script])
        lines = [line.strip() for line in started.stdout_text.splitlines() if line.strip()]
        raw_pid = lines[-1] if lines else ""
        if not raw_pid.isdigit() or int(raw_pid) <= 0:
            raise StandError(
                f"Не удалось получить PID запущенного tspu-sim (вывод: {started.stdout_text.strip()!r})"
            )
        pid = int(raw_pid)
        self._wait_tspu_sim_ready(pid)
        return pid

    def _wait_tspu_sim_ready(self, pid: int) -> None:
        """Ждёт готовности контрольного порта `tspu-sim`, сразу падая при смерти PID."""
        control_listen = _default_control_listen(self.tspu_sim_control_port)
        deadline = time.monotonic() + TSPU_SIM_READY_TIMEOUT_S
        while True:
            alive = self._run_shell(["kill", "-0", str(pid)], check=False)
            if alive.returncode != 0:
                log_tail = self._read_tspu_sim_log()
                raise StandError(
                    f"Процесс tspu-sim (PID {pid}) не запустился: {log_tail or 'нет вывода в логе'}"
                )
            if self.query_rate_limits(control_listen) is not None:
                return
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            time.sleep(min(TSPU_SIM_READY_POLL_INTERVAL_S, remaining))

        alive = self._run_shell(["kill", "-0", str(pid)], check=False)
        log_tail = self._read_tspu_sim_log()
        if alive.returncode != 0:
            raise StandError(
                f"Процесс tspu-sim (PID {pid}) не запустился: {log_tail or 'нет вывода в логе'}"
            )
        raise StandError(
            f"Процесс tspu-sim (PID {pid}) не открыл контрольный порт {control_listen} "
            f"за {TSPU_SIM_READY_TIMEOUT_S:g}s: {log_tail or 'нет вывода в логе'}"
        )

    def _read_chain_state(
        self, chain: str = CHAIN_NAME, *, table: str | None = None
    ) -> tuple[bool, tuple[str, ...]]:
        """Возвращает `(существует_ли_цепочка, правила)`, отличая отсутствие цепочки от ошибок iptables."""
        result = self._iptables("-S", chain, table=table, check=False)
        if result.returncode == 0:
            rules = tuple(
                line.strip()
                for line in result.stdout_text.splitlines()
                if line.strip().startswith("-A ")
            )
            return True, rules
        if _is_missing_chain_error(result):
            return False, ()
        details = result.stderr_text.strip() or result.stdout_text.strip() or f"код {result.returncode}"
        table_prefix = f"-t {table} " if table else ""
        raise StandError(
            f"`iptables {table_prefix}-S {chain}` завершился с ошибкой "
            f"(код {result.returncode}): {details}"
        )

    def _read_chain_rules(
        self, chain: str = CHAIN_NAME, *, table: str | None = None
    ) -> tuple[str, ...]:
        _, rules = self._read_chain_state(chain, table=table)
        return rules

    def _hook_jumps_by_chain(
        self, hook: str, chains: Sequence[str], *, table: str | None = None
    ) -> dict[str, list[tuple[int, list[str]]]]:
        targets = set(chains)
        output = self._iptables("-S", hook, table=table)
        jumps: dict[str, list[tuple[int, list[str]]]] = {chain: [] for chain in chains}
        position = 0
        prefix = f"-A {hook}"
        for line in output.stdout_text.splitlines():
            stripped = line.strip()
            if not stripped.startswith(prefix):
                continue
            tokens = _rule_tokens(stripped)
            if tokens[:2] != ["-A", hook]:
                continue
            position += 1
            target = _jump(tokens)
            if target in targets:
                jumps[target].append((position, tokens[2:]))
        return jumps

    def _hook_jumps(
        self, hook: str, chain: str, *, table: str | None = None
    ) -> list[tuple[int, list[str]]]:
        """Позиции (с 1) и аргументы правил `hook`, прыгающих в `chain`."""
        return self._hook_jumps_by_chain(hook, (chain,), table=table)[chain]

    def _output_jumps_by_chain(
        self, chains: Sequence[str], *, table: str | None = None
    ) -> dict[str, list[tuple[int, list[str]]]]:
        return self._hook_jumps_by_chain("OUTPUT", chains, table=table)

    def _output_jumps(
        self, chain: str, *, table: str | None = None
    ) -> list[tuple[int, list[str]]]:
        """Позиции (с 1) и аргументы правил `OUTPUT`, прыгающих в `chain`."""
        return self._hook_jumps("OUTPUT", chain, table=table)

    def _input_jumps_by_chain(
        self, chains: Sequence[str], *, table: str | None = None
    ) -> dict[str, list[tuple[int, list[str]]]]:
        return self._hook_jumps_by_chain("INPUT", chains, table=table)

    def _input_jumps(
        self, chain: str, *, table: str | None = None
    ) -> list[tuple[int, list[str]]]:
        """Позиции (с 1) и аргументы правил `INPUT`, прыгающих в `chain`."""
        return self._hook_jumps("INPUT", chain, table=table)

    def _drop_chain(
        self, chain: str, *, table: str | None = None, hook: str = "OUTPUT"
    ) -> None:
        """Идемпотентно снимает все ссылки `hook -> chain`, чистит и удаляет цепочку."""
        for _, rule in self._hook_jumps(hook, chain, table=table):
            self._iptables("-D", hook, *rule, table=table, check=False)
        self._iptables("-F", chain, table=table, check=False)
        self._iptables("-X", chain, table=table, check=False)

    def _cleanup_table_chains(
        self,
        *,
        chain: str,
        staging_chain: str,
        table: str | None = None,
        hook: str = "OUTPUT",
    ) -> None:
        self._drop_chain(staging_chain, table=table, hook=hook)
        self._drop_chain(chain, table=table, hook=hook)
        managed = (staging_chain, chain)
        remaining_jumps = self._hook_jumps_by_chain(hook, managed, table=table)
        leftover_jumps = [name for name in managed if remaining_jumps[name]]
        leftover_chains = [
            name for name in managed if self._read_chain_state(name, table=table)[0]
        ]
        if leftover_jumps or leftover_chains:
            details: list[str] = []
            if leftover_jumps:
                details.append(f"остались прыжки {hook} -> {', '.join(leftover_jumps)}")
            if leftover_chains:
                details.append(f"остались цепочки {', '.join(leftover_chains)}")
            raise StandError(f"Не удалось полностью очистить правила БС: {'; '.join(details)}")

    def _has_nat_artifacts(self) -> bool:
        if self._read_chain_state(NAT_CHAIN_NAME, table="nat")[0]:
            return True
        if self._read_chain_state(NAT_STAGING_CHAIN, table="nat")[0]:
            return True
        nat_jumps = self._output_jumps_by_chain(
            (NAT_CHAIN_NAME, NAT_STAGING_CHAIN), table="nat"
        )
        return bool(nat_jumps[NAT_CHAIN_NAME] or nat_jumps[NAT_STAGING_CHAIN])

    def _has_input_artifacts(self) -> bool:
        if self._read_chain_state(IN_CHAIN_NAME)[0]:
            return True
        if self._read_chain_state(IN_STAGING_CHAIN)[0]:
            return True
        in_jumps = self._input_jumps_by_chain((IN_CHAIN_NAME, IN_STAGING_CHAIN))
        return bool(in_jumps[IN_CHAIN_NAME] or in_jumps[IN_STAGING_CHAIN])

    def _has_filter_artifacts(self) -> bool:
        if self._read_chain_state(CHAIN_NAME)[0]:
            return True
        if self._read_chain_state(STAGING_CHAIN)[0]:
            return True
        jumps = self._output_jumps_by_chain((CHAIN_NAME, STAGING_CHAIN))
        return bool(jumps[CHAIN_NAME] or jumps[STAGING_CHAIN])

    def _cleanup_nat_chain(self) -> None:
        self._cleanup_table_chains(
            chain=NAT_CHAIN_NAME,
            staging_chain=NAT_STAGING_CHAIN,
            table="nat",
        )

    def _cleanup_filter_chain(self) -> None:
        self._drop_chain(PROBE_CHAIN)
        self._cleanup_table_chains(
            chain=CHAIN_NAME,
            staging_chain=STAGING_CHAIN,
            table=None,
        )
        self._cleanup_marker_chains()

    def _cleanup_marker_chains(self, *, keep: str | None = None) -> None:
        for chain in _MARKER_CHAINS:
            if chain == keep:
                continue
            self._iptables("-F", chain, check=False)
            self._iptables("-X", chain, check=False)

    def _supports_xt_reject(
        self,
        *,
        reject_with: str,
        proto: str | None = None,
    ) -> bool:
        """Проверяет поддержку `xt_REJECT` с заданным `--reject-with` во временной цепочке."""
        self._iptables("-F", PROBE_CHAIN, check=False)
        self._iptables("-X", PROBE_CHAIN, check=False)
        created = self._iptables("-N", PROBE_CHAIN, check=False)
        if created.returncode != 0:
            details = (
                created.stderr_text.strip()
                or created.stdout_text.strip()
                or f"код {created.returncode}"
            )
            raise StandError(
                f"Не удалось создать временную цепочку {PROBE_CHAIN} для проверки xt_REJECT: {details}"
            )
        try:
            probe_args = ["-A", PROBE_CHAIN]
            if proto is not None:
                probe_args.extend(["-p", proto])
            probe_args.extend(["-j", "REJECT", "--reject-with", reject_with])
            probe = self._iptables(*probe_args, check=False)
            if probe.returncode == 0:
                return True
            if probe.returncode == 4:
                details = probe.stderr_text.strip() or probe.stdout_text.strip() or "xtables lock"
                raise StandError(
                    f"`iptables -A {PROBE_CHAIN}` завершился с ошибкой (код 4): {details}"
                )
            return False
        finally:
            self._iptables("-F", PROBE_CHAIN, check=False)
            self._iptables("-X", PROBE_CHAIN, check=False)

    def _supports_icmp_net_unreachable(self) -> bool:
        """Проверяет поддержку `xt_REJECT` (`--reject-with icmp-net-unreachable`) во временной цепочке."""
        return self._supports_xt_reject(reject_with="icmp-net-unreachable")

    def _supports_tcp_reset(self) -> bool:
        """Проверяет поддержку `xt_REJECT` (`-p tcp --reject-with tcp-reset`) во временной цепочке."""
        return self._supports_xt_reject(reject_with="tcp-reset", proto="tcp")

    def _cleanup_input_chain(self) -> None:
        self._cleanup_table_chains(
            chain=IN_CHAIN_NAME,
            staging_chain=IN_STAGING_CHAIN,
            table=None,
            hook="INPUT",
        )

    def _cleanup_icmp_mute_chain(self) -> None:
        """Идемпотентно снимает динамическую ICMP-немоту, пережившую SIGKILL tspu-sim."""
        for _, rule in self._input_jumps(ICMP_MUTE_CHAIN):
            self._iptables("-D", "INPUT", *rule, check=False)
        # На случай апгрейда со старой версии, вешавшей ICMP_MUTE_CHAIN в OUTPUT.
        for _, rule in self._output_jumps(ICMP_MUTE_CHAIN):
            self._iptables("-D", "OUTPUT", *rule, check=False)
        self._iptables("-F", ICMP_MUTE_CHAIN, check=False)
        self._iptables("-X", ICMP_MUTE_CHAIN, check=False)
        remaining_input_jumps = self._input_jumps(ICMP_MUTE_CHAIN)
        remaining_output_jumps = self._output_jumps(ICMP_MUTE_CHAIN)
        chain_exists, _ = self._read_chain_state(ICMP_MUTE_CHAIN)
        if remaining_input_jumps or remaining_output_jumps or chain_exists:
            details: list[str] = []
            if remaining_input_jumps:
                details.append(f"остались прыжки INPUT -> {ICMP_MUTE_CHAIN}")
            if remaining_output_jumps:
                details.append(f"остались прыжки OUTPUT -> {ICMP_MUTE_CHAIN}")
            if chain_exists:
                details.append(f"осталась цепочка {ICMP_MUTE_CHAIN}")
            raise StandError(
                f"Не удалось полностью снять ICMP-немоту tspu-sim: {'; '.join(details)}"
            )

    def _teardown_soft_state(self) -> None:
        """Снимает NAT-прыжки, гасит tspu-sim (включая ICMP-немоту), чистит filter/INPUT и маршруты."""
        self._cleanup_nat_chain()
        self._stop_tspu_sim()
        self._cleanup_input_chain()
        self._cleanup_filter_chain()
        self._cleanup_unreachable_routes()

    def _read_ip_route_table_all(self) -> str:
        result = self._run_shell(["ip", "route", "show", "table", "all"], check=True)
        return result.stdout_text

    def _read_unreachable_routes(
        self, *, ip_route_text: str | None = None
    ) -> tuple[tuple[str, str | None], ...]:
        text = ip_route_text if ip_route_text is not None else self._read_ip_route_table_all()
        return parse_unreachable_routes(text)

    def _resolve_cell_routing_table_optional(
        self, cell_interface: str, *, ip_route_text: str | None = None
    ) -> str | None:
        ip_rule = self._run_shell(["ip", "rule", "show"], check=False)
        ip_route = (
            ip_route_text if ip_route_text is not None else self._read_ip_route_table_all()
        )
        return parse_cell_routing_table(
            ip_rule.stdout_text if ip_rule.returncode == 0 else "",
            ip_route,
            cell_interface=cell_interface,
        )

    def _resolve_cell_routing_table(self, cell_interface: str) -> str:
        table = self._resolve_cell_routing_table_optional(cell_interface)
        if table is None:
            raise StandError(
                "Не удалось определить таблицу маршрутизации netd для сотового интерфейса "
                f"{cell_interface!r}"
            )
        return table

    def _delete_unreachable_route(
        self, cidr: str, table: str | None, *, check: bool = False
    ) -> None:
        cmd = ["ip", "route", "del", "unreachable", cidr, "proto", UNREACHABLE_ROUTE_PROTO]
        if table is not None:
            cmd.extend(["table", table])
        self._run_shell(cmd, check=check)

    def _cleanup_unreachable_routes(self) -> None:
        routes = self._read_unreachable_routes()
        if not routes:
            return
        for cidr, table in routes:
            self._delete_unreachable_route(cidr, table, check=False)
        remaining = self._read_unreachable_routes()
        if remaining:
            preview = ", ".join(format_unreachable_routes(remaining)[:5])
            raise StandError(
                f"Не удалось полностью очистить unreachable-маршруты БС: "
                f"осталось {len(remaining)} ({preview})"
            )

    def _replace_unreachable_routes(self, cidrs: Sequence[str], table: str) -> None:
        existing = self._read_unreachable_routes()
        target_set = {(cidr, table) for cidr in cidrs}
        for cidr, route_table in existing:
            if (cidr, route_table) not in target_set:
                self._delete_unreachable_route(cidr, route_table, check=False)

        kept_existing = [
            (cidr, route_table)
            for cidr, route_table in existing
            if (cidr, route_table) in target_set
        ]
        applied: list[str] = []
        try:
            for cidr in cidrs:
                self._run_shell(
                    [
                        "ip",
                        "route",
                        "replace",
                        "unreachable",
                        cidr,
                        "proto",
                        UNREACHABLE_ROUTE_PROTO,
                        "table",
                        table,
                    ]
                )
                applied.append(cidr)
        except Exception:
            rollback_targets: list[tuple[str, str | None]] = [
                (cidr, table) for cidr in reversed(applied)
            ]
            seen_rollback = set(rollback_targets)
            for entry in kept_existing:
                if entry not in seen_rollback:
                    rollback_targets.append(entry)
                    seen_rollback.add(entry)
            for cidr, route_table in rollback_targets:
                self._delete_unreachable_route(cidr, route_table, check=False)
            raise

    def _fill_chain(
        self, chain: str, rules: Sequence[Sequence[str]], *, table: str | None = None
    ) -> None:
        if self._iptables("-N", chain, table=table, check=False).returncode != 0:
            self._iptables("-F", chain, table=table)
        for rule in rules:
            self._iptables("-A", chain, *rule, table=table)

    def _switch_jump(
        self,
        source: str,
        target: str,
        cell_interface: str,
        *,
        table: str | None = None,
        proto: str | None = None,
        hook: str = "OUTPUT",
    ) -> None:
        """Одной командой `-R` перенаправляет прыжок из `hook`, не оставляя окна без правил."""
        iface_flag = "-i" if hook == "INPUT" else "-o"
        jump = [iface_flag, cell_interface]
        if proto is not None:
            jump.extend(["-p", proto])
        jump.extend(["-j", target])
        existing = self._hook_jumps(hook, source, table=table)
        if existing:
            position, _ = existing[0]
            self._iptables("-R", hook, str(position), *jump, table=table)
            for _, rule in existing[1:]:
                self._iptables("-D", hook, *rule, table=table, check=False)
        else:
            self._iptables("-I", hook, "1", *jump, table=table)
        if not any(
            _jump_matches(
                rule, cell_interface=cell_interface, target=target, proto=proto, hook=hook
            )
            for _, rule in self._hook_jumps(hook, target, table=table)
        ):
            raise StandError(f"Прыжок {hook} -> {target} не установлен; правила БС не применены")

    def _replace_table_chain(
        self,
        rules: Sequence[Sequence[str]],
        cell_interface: str,
        *,
        chain: str,
        staging_chain: str,
        table: str | None = None,
        proto: str | None = None,
        hook: str = "OUTPUT",
    ) -> None:
        """Атомарно подменяет правила цепочки в указанной таблице `iptables`."""
        self._drop_chain(staging_chain, table=table, hook=hook)
        self._fill_chain(staging_chain, rules, table=table)
        self._switch_jump(
            chain, staging_chain, cell_interface, table=table, proto=proto, hook=hook
        )
        self._fill_chain(chain, rules, table=table)
        self._switch_jump(
            staging_chain, chain, cell_interface, table=table, proto=proto, hook=hook
        )
        self._drop_chain(staging_chain, table=table, hook=hook)

    def _replace_chain(self, rules: Sequence[Sequence[str]], cell_interface: str) -> None:
        """Атомарно подменяет правила `RUMAP_WL` в таблице `filter` (`OUTPUT`)."""
        self._replace_table_chain(
            rules,
            cell_interface,
            chain=CHAIN_NAME,
            staging_chain=STAGING_CHAIN,
            table=None,
            proto=None,
            hook="OUTPUT",
        )

    def _replace_input_chain(self, rules: Sequence[Sequence[str]], cell_interface: str) -> None:
        """Атомарно подменяет правила `RUMAP_WL_IN` в таблице `filter` (`INPUT`)."""
        self._replace_table_chain(
            rules,
            cell_interface,
            chain=IN_CHAIN_NAME,
            staging_chain=IN_STAGING_CHAIN,
            table=None,
            proto=None,
            hook="INPUT",
        )

    def _replace_nat_chain(self, rules: Sequence[Sequence[str]], cell_interface: str) -> None:
        """Атомарно подменяет правила `RUMAP_WL_NAT` в таблице `nat`."""
        self._replace_table_chain(
            rules,
            cell_interface,
            chain=NAT_CHAIN_NAME,
            staging_chain=NAT_STAGING_CHAIN,
            table="nat",
            proto="tcp",
            hook="OUTPUT",
        )

    def _apply_wifi(self, action: str | None) -> None:
        if action is None:
            return
        verb = "enable" if action == "on" else "disable"
        self._run_shell(["svc", "wifi", verb])

    def _read_wifi_enabled(self, snapshot: ConnectivitySnapshot) -> bool:
        result = self._run_shell(["settings", "get", "global", "wifi_on"], check=False)
        if result.returncode == 0:
            value = result.stdout_text.strip().lower()
            if value in {"1", "enabled"}:
                return True
            if value in {"0", "disabled"}:
                return False
        return snapshot.wifi_connected

    def _read_tspu_sim_status(self) -> TspuSimStatus:
        """Читает фактическое состояние `tspu-sim` по `pgrep` и `/proc/<pid>/cmdline`."""
        pgrep = self._run_shell(["pgrep", "-x", "tspu-sim"], check=False)
        if pgrep.returncode != 0:
            return TspuSimStatus(running=False, pid=None, port=self.tspu_sim_port)

        pids = [
            int(line.strip())
            for line in pgrep.stdout_text.splitlines()
            if line.strip().isdigit() and int(line.strip()) > 0
        ]
        for pid in pids:
            cmdline = self._run_shell(
                ["sh", "-c", f"tr '\\0' '\\n' < /proc/{pid}/cmdline"], check=False
            )
            if cmdline.returncode != 0 or not cmdline.stdout:
                continue
            port, sni_policy, allow_sni = parse_tspu_sim_cmdline(
                cmdline.stdout, default_port=self.tspu_sim_port
            )
            control_listen = parse_tspu_sim_control_listen(cmdline.stdout)
            block_action = parse_tspu_sim_block_action(cmdline.stdout)
            instant_reset = parse_tspu_sim_instant_reset(cmdline.stdout)
            shaper_info, cgnat_info = parse_tspu_sim_cgnat_cap(cmdline.stdout)
            return TspuSimStatus(
                running=True,
                pid=pid,
                port=port,
                sni_policy=sni_policy,
                allow_sni=allow_sni,
                control_listen=control_listen,
                block_action=block_action,
                instant_reset=instant_reset,
                shaper=shaper_info,
                cgnat=cgnat_info,
            )
        return TspuSimStatus(running=False, pid=None, port=self.tspu_sim_port)

    def query_rate_limits(self, control_listen: str | None = None) -> dict[str, Any] | None:
        """Читает окна по фактическому `--control-listen` (None — интерфейс отключён)."""
        if control_listen is None:
            return None
        return query_tspu_sim_status(
            self.runner,
            control_listen=control_listen,
            remote_bin=TSPU_SIM_REMOTE_BIN,
            device=self.device,
            adb_bin=self.adb_bin,
            timeout_s=self.timeout_s,
        )

    def reset_buckets(self) -> dict[str, Any]:
        self._ensure_root()
        tspu_sim = self._read_tspu_sim_status()
        if not tspu_sim.running:
            raise StandError("Процесс tspu-sim не запущен: сброс окон невозможен")
        if tspu_sim.control_listen is None:
            raise StandError(
                "Контрольный HTTP-интерфейс tspu-sim отключён (--control-listen \"\"): "
                "сброс окон невозможен"
            )
        return reset_buckets(
            self.runner,
            control_listen=tspu_sim.control_listen,
            remote_bin=TSPU_SIM_REMOTE_BIN,
            device=self.device,
            adb_bin=self.adb_bin,
            timeout_s=self.timeout_s,
        )

    def _collect_status(self) -> NetStatus:
        exists, rules = self._read_chain_state(CHAIN_NAME)
        staging_exists, staging_rules = self._read_chain_state(STAGING_CHAIN)
        jumps = self._output_jumps_by_chain((CHAIN_NAME, STAGING_CHAIN, ICMP_MUTE_CHAIN))

        in_exists, in_rules = self._read_chain_state(IN_CHAIN_NAME)
        in_staging_exists, in_staging_rules = self._read_chain_state(IN_STAGING_CHAIN)
        in_jumps = self._input_jumps_by_chain((IN_CHAIN_NAME, IN_STAGING_CHAIN, ICMP_MUTE_CHAIN))

        nat_exists, nat_rules = self._read_chain_state(NAT_CHAIN_NAME, table="nat")
        nat_staging_exists, nat_staging_rules = self._read_chain_state(
            NAT_STAGING_CHAIN, table="nat"
        )
        nat_jumps = self._output_jumps_by_chain(
            (NAT_CHAIN_NAME, NAT_STAGING_CHAIN), table="nat"
        )
        ip_route_text = self._read_ip_route_table_all()
        unreachable_entries = self._read_unreachable_routes(ip_route_text=ip_route_text)
        unreachable_routes = format_unreachable_routes(unreachable_entries)

        snapshot = self._read_connectivity()
        tspu_sim = self._read_tspu_sim_status()
        rate_limits = (
            self.query_rate_limits(tspu_sim.control_listen) if tspu_sim.running else None
        )
        if tspu_sim.running and isinstance(rate_limits, dict):
            raw_block_action = rate_limits.get("block_action")
            resolved_block_action = (
                raw_block_action.strip().lower()
                if isinstance(raw_block_action, str) and raw_block_action.strip()
                else tspu_sim.block_action
            )
            raw_instant_reset = rate_limits.get("instant_reset")
            resolved_instant_reset = (
                raw_instant_reset
                if isinstance(raw_instant_reset, bool)
                else tspu_sim.instant_reset
            )
            raw_reset_count = rate_limits.get("reset_count")
            resolved_reset_count = (
                raw_reset_count
                if isinstance(raw_reset_count, int) and not isinstance(raw_reset_count, bool)
                else tspu_sim.reset_count
            )
            raw_shaper = rate_limits.get("shaper")
            resolved_shaper = (
                raw_shaper
                if isinstance(raw_shaper, dict)
                and (bool(raw_shaper.get("enabled")) or tspu_sim.shaper is not None)
                else tspu_sim.shaper
            )
            raw_cgnat = rate_limits.get("cgnat")
            resolved_cgnat = (
                raw_cgnat
                if isinstance(raw_cgnat, dict)
                and (bool(raw_cgnat.get("enabled")) or tspu_sim.cgnat is not None)
                else tspu_sim.cgnat
            )
            if (
                resolved_block_action != tspu_sim.block_action
                or resolved_instant_reset != tspu_sim.instant_reset
                or resolved_reset_count != tspu_sim.reset_count
                or resolved_shaper != tspu_sim.shaper
                or resolved_cgnat != tspu_sim.cgnat
            ):
                tspu_sim = replace(
                    tspu_sim,
                    block_action=resolved_block_action,
                    instant_reset=resolved_instant_reset,
                    reset_count=resolved_reset_count,
                    shaper=resolved_shaper,
                    cgnat=resolved_cgnat,
                )

        profile = detect_profile(
            rules,
            nat_rules,
            in_rule_lines=in_rules,
            unreachable_routes=unreachable_routes,
            expected_port=self.tspu_sim_port,
            expected_so_mark=self.tspu_sim_so_mark,
            block_action=tspu_sim.block_action if tspu_sim.running else None,
            tspu_sim_running=tspu_sim.running,
        )
        if profile == "cgnat-cap" and tspu_sim.running and isinstance(rate_limits, dict):
            raw_shaper = rate_limits.get("shaper")
            raw_cgnat = rate_limits.get("cgnat")
            fallback_shaper = raw_shaper if isinstance(raw_shaper, dict) and tspu_sim.shaper is None else tspu_sim.shaper
            fallback_cgnat = raw_cgnat if isinstance(raw_cgnat, dict) and tspu_sim.cgnat is None else tspu_sim.cgnat
            if fallback_shaper != tspu_sim.shaper or fallback_cgnat != tspu_sim.cgnat:
                tspu_sim = replace(tspu_sim, shaper=fallback_shaper, cgnat=fallback_cgnat)
        is_yota_rst_fallback = profile == "yota-rst" and any(
            _jump(_rule_tokens(line)) == YOTA_RST_MARKER_CHAIN for line in rules
        )
        uses_tspu_sim = profile in _TSPU_SIM_PROFILES or is_yota_rst_fallback
        if not uses_tspu_sim:
            mute_chain_exists, _ = self._read_chain_state(ICMP_MUTE_CHAIN)
            mute_jumps = in_jumps[ICMP_MUTE_CHAIN] + jumps[ICMP_MUTE_CHAIN]
        else:
            mute_chain_exists = False
            # В tspu-sim профилях немота вешается только на INPUT; прыжок в OUTPUT — артефакт.
            mute_jumps = jumps[ICMP_MUTE_CHAIN]
        if (
            staging_exists
            or staging_rules
            or jumps[STAGING_CHAIN]
            or in_staging_exists
            or in_staging_rules
            or in_jumps[IN_STAGING_CHAIN]
            or nat_staging_exists
            or nat_staging_rules
            or nat_jumps[NAT_STAGING_CHAIN]
        ):
            profile = "custom"
        elif profile == "off" and (
            jumps[CHAIN_NAME]
            or in_exists
            or in_jumps[IN_CHAIN_NAME]
            or nat_exists
            or nat_jumps[NAT_CHAIN_NAME]
        ):
            profile = "custom"
        elif (
            profile in ("hard", "down")
            or (profile == "yota-rst" and not is_yota_rst_fallback)
        ) and (nat_exists or nat_jumps[NAT_CHAIN_NAME]):
            profile = "custom"
        elif profile == "icmp-unreach" and (
            in_exists
            or in_jumps[IN_CHAIN_NAME]
            or nat_exists
            or nat_jumps[NAT_CHAIN_NAME]
            or (bool(unreachable_entries) and (exists or bool(jumps[CHAIN_NAME])))
        ):
            profile = "custom"
        elif profile != "off":
            cell_if = snapshot.cell_interface
            has_filter_jump = cell_if is not None and any(
                _jump_matches(rule, cell_interface=cell_if, target=CHAIN_NAME)
                for _, rule in jumps[CHAIN_NAME]
            )
            has_in_jump = cell_if is not None and any(
                _jump_matches(
                    rule, cell_interface=cell_if, target=IN_CHAIN_NAME, hook="INPUT"
                )
                for _, rule in in_jumps[IN_CHAIN_NAME]
            )
            if profile == "icmp-unreach" and unreachable_entries:
                if cell_if is None:
                    profile = "custom"
                else:
                    expected_table = self._resolve_cell_routing_table_optional(
                        cell_if, ip_route_text=ip_route_text
                    )
                    route_tables = {tbl for _, tbl in unreachable_entries}
                    if expected_table is not None:
                        if expected_table == "main":
                            if not route_tables.issubset({"main", None}):
                                profile = "custom"
                        elif route_tables != {expected_table}:
                            profile = "custom"
            elif not has_filter_jump:
                profile = "custom"
            elif (
                profile in ("hard", "down")
                or (profile == "yota-rst" and not is_yota_rst_fallback)
            ) and not has_in_jump:
                profile = "custom"
            elif uses_tspu_sim:
                has_nat_jump = cell_if is not None and any(
                    _jump_matches(
                        rule, cell_interface=cell_if, target=NAT_CHAIN_NAME, proto="tcp"
                    )
                    for _, rule in nat_jumps[NAT_CHAIN_NAME]
                )
                if not has_in_jump or not has_nat_jump:
                    profile = "custom"
                elif tspu_sim.running and tspu_sim.port != self.tspu_sim_port:
                    profile = "custom"
        if mute_chain_exists or mute_jumps:
            # Вне tspu-sim профилей динамическая ICMP-немота — чужой артефакт: DROP пережил tspu-sim.
            profile = "custom"

        if profile == "icmp-unreach":
            if unreachable_entries:
                icmp_unreach_mode: str | None = "ip-route"
                fallback: str | None = "ip-route-unreachable"
            else:
                icmp_unreach_mode = "xt-reject"
                fallback = None
        elif profile == "yota-rst" and is_yota_rst_fallback:
            icmp_unreach_mode = None
            fallback = "tspu-sim"
        else:
            icmp_unreach_mode = None
            fallback = None
        resolved_allowed_ips = extract_allowed_ips(rules + in_rules)
        if profile == "icmp-unreach" and unreachable_entries:
            resolved_allowed_ips = extract_allowed_ips_from_unreachable_routes(
                unreachable_entries
            )
        return NetStatus(
            profile=profile,
            allowed_ips=resolved_allowed_ips,
            cell_interface=snapshot.cell_interface,
            wifi_enabled=self._read_wifi_enabled(snapshot),
            wifi_connected=snapshot.wifi_connected,
            wifi_interface=snapshot.wifi_interface,
            cellular_connected=snapshot.cellular_connected,
            vpn_active=snapshot.vpn_active,
            vpn_interface=snapshot.vpn_interface,
            rules=rules + staging_rules,
            in_rules=in_rules + in_staging_rules,
            nat_rules=nat_rules + nat_staging_rules,
            tspu_sim=tspu_sim,
            rate_limits=rate_limits,
            fallback=fallback,
            icmp_unreach_mode=icmp_unreach_mode,
            unreachable_routes=unreachable_routes,
        )

    def apply_profile(
        self,
        profile: str,
        *,
        allow_ips: Iterable[str] | None = None,
        wifi: str | None = None,
        sni_policy: str = DEFAULT_SNI_POLICY,
        allow_sni: Iterable[str] | None = None,
        rate_limit: RateLimitOptions | None = None,
        cgnat_cap: CgnatCapOptions | None = None,
    ) -> NetStatus:
        normalized = normalize_profile(profile)
        whitelist = normalize_allow_ips(allow_ips)
        wifi_action = normalize_wifi_action(wifi)
        normalized_sni_policy = normalize_sni_policy(sni_policy)
        normalized_allow_sni = normalize_allow_sni(allow_sni)
        normalized_rate_options = normalize_rate_limit_options(
            rate_limit
            if rate_limit is not None
            else RateLimitOptions(preset=default_rate_limit_preset_for_profile(normalized))
        )
        if normalized == "cgnat-cap":
            cgnat_options: CgnatCapOptions | None = normalize_cgnat_cap_options(
                cgnat_cap, apply_defaults=True
            )
        elif cgnat_cap is not None and any(
            value is not None for value in vars(cgnat_cap).values()
        ):
            raise StandError(
                f"Параметры --shape-*/--cgnat-* поддерживаются только для профиля 'cgnat-cap', получено: {normalized!r}"
            )
        else:
            cgnat_options = None

        self._ensure_root()
        cell_interface: str | None = None
        if normalized != "off":
            cell_interface = self._require_cell_interface()

        is_yota_rst_fallback = normalized == "yota-rst" and not self._supports_tcp_reset()
        uses_tspu_sim = normalized in _TSPU_SIM_PROFILES or is_yota_rst_fallback
        rate_options = normalized_rate_options if uses_tspu_sim else None
        block_action = "rst" if normalized == "tls-reset" or is_yota_rst_fallback else None

        if normalized == "off":
            self._teardown_soft_state()
        elif uses_tspu_sim:
            assert cell_interface is not None
            goarch = self._detect_goarch()
            local_bin, local_sha256 = self._ensure_local_tspu_sim_binary(goarch)
            self._ensure_remote_tspu_sim(local_bin, local_sha256)
            nat_touched = False
            filter_touched = False
            input_touched = False
            try:
                self._start_tspu_sim(
                    allow_ips=allowed_ips(whitelist, profile=normalized),
                    cell_interface=cell_interface,
                    sni_policy=normalized_sni_policy,
                    allow_sni=normalized_allow_sni,
                    rate_limit=rate_options,
                    block_action=block_action,
                    instant_reset=is_yota_rst_fallback,
                    cgnat_cap=cgnat_options,
                )
                # Прыжки строго по сотовому интерфейсу: adb/lo/wlan/tun/10.0.2.0/24 не затрагиваются.
                nat_touched = True
                self._replace_nat_chain(
                    build_nat_rules(
                        normalized,
                        port=self.tspu_sim_port,
                        so_mark=self.tspu_sim_so_mark,
                        fallback=is_yota_rst_fallback,
                    ),
                    cell_interface,
                )
                filter_touched = True
                marker_chain = _marker_chain_for_profile(
                    normalized, fallback=is_yota_rst_fallback
                )
                if marker_chain is not None:
                    self._fill_chain(marker_chain, ())
                self._replace_chain(
                    build_profile_rules(
                        normalized,
                        whitelist,
                        nflog_group=self.tspu_sim_icmp_nflog_group,
                        fallback=is_yota_rst_fallback,
                    ),
                    cell_interface,
                )
                self._cleanup_marker_chains(keep=marker_chain)
                input_touched = True
                self._replace_input_chain(
                    build_input_rules(normalized, whitelist),
                    cell_interface,
                )
                self._cleanup_unreachable_routes()
            except Exception:
                should_cleanup_nat = nat_touched
                if not should_cleanup_nat:
                    try:
                        should_cleanup_nat = self._has_nat_artifacts()
                    except Exception:
                        should_cleanup_nat = False
                if should_cleanup_nat:
                    try:
                        self._cleanup_nat_chain()
                    except Exception:
                        pass
                try:
                    self._stop_tspu_sim()
                except Exception:
                    pass
                should_cleanup_input = input_touched
                if not should_cleanup_input:
                    try:
                        should_cleanup_input = self._has_input_artifacts()
                    except Exception:
                        should_cleanup_input = False
                if should_cleanup_input:
                    try:
                        self._cleanup_input_chain()
                    except Exception:
                        pass
                should_cleanup_filter = filter_touched
                if not should_cleanup_filter:
                    try:
                        should_cleanup_filter = self._has_filter_artifacts()
                    except Exception:
                        should_cleanup_filter = False
                if should_cleanup_filter:
                    try:
                        self._cleanup_filter_chain()
                    except Exception:
                        pass
                raise
        elif normalized == "icmp-unreach":
            assert cell_interface is not None
            if self._supports_icmp_net_unreachable():
                self._cleanup_nat_chain()
                self._stop_tspu_sim()
                self._replace_chain(
                    build_profile_rules(normalized, whitelist), cell_interface
                )
                self._cleanup_marker_chains()
                self._cleanup_input_chain()
                self._cleanup_unreachable_routes()
            else:
                table = self._resolve_cell_routing_table(cell_interface)
                self._cleanup_nat_chain()
                self._stop_tspu_sim()
                self._cleanup_input_chain()
                self._cleanup_filter_chain()
                self._cleanup_marker_chains()
                self._replace_unreachable_routes(
                    build_unreachable_cidrs(whitelist), table
                )
        else:
            assert cell_interface is not None
            # Снимаем NAT REDIRECT и tspu-sim до/вместе с filter-цепочкой, чтобы
            # yota-rst (xt_REJECT) не перехватывался REDIRECT на уровне nat OUTPUT.
            self._cleanup_nat_chain()
            self._stop_tspu_sim()
            self._replace_chain(build_profile_rules(normalized, whitelist), cell_interface)
            self._cleanup_marker_chains()
            self._replace_input_chain(build_input_rules(normalized, whitelist), cell_interface)
            self._cleanup_unreachable_routes()

        self._apply_wifi(wifi_action)
        status = self._collect_status()
        if uses_tspu_sim and not status.tspu_sim.running:
            log_tail = self._read_tspu_sim_log()
            for cleanup in (self._teardown_soft_state,):
                try:
                    cleanup()
                except Exception:
                    pass
            raise StandError(
                f"Процесс tspu-sim аварийно завершился после применения профиля {normalized!r}: "
                f"{log_tail or 'нет вывода в логе'}"
            )
        if normalized == "off":
            if status.profile != "off":
                raise StandError(
                    f"После отключения БС ожидался профиль 'off', но фактически: {status.profile!r}"
                )
            if status.tspu_sim.running:
                raise StandError(
                    f"После отключения БС процесс tspu-sim всё ещё запущен (PID {status.tspu_sim.pid})"
                )
        return status

    def status(self) -> NetStatus:
        self._ensure_root()
        return self._collect_status()

    def reset(self) -> NetStatus:
        self._ensure_root()
        self._teardown_soft_state()
        self._apply_wifi("on")
        status = self._collect_status()
        if status.profile != "off":
            raise StandError(
                f"После сброса БС ожидался профиль 'off', но фактически: {status.profile!r}"
            )
        if status.tspu_sim.running:
            raise StandError(
                f"После сброса БС процесс tspu-sim всё ещё запущен (PID {status.tspu_sim.pid})"
            )
        return status
