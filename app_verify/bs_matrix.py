"""Матрица живых сценариев БС для debug-сборки rumap-android."""

from __future__ import annotations

import hashlib
import inspect
import json
import math
import os
import re
import shlex
import signal
import threading
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable
from urllib.parse import quote, urlsplit, urlunsplit
from uuid import uuid4

from .android import AndroidKvmAdapter, find_local_adb
from .core import StandError
from .debug_hooks import DEFAULT_DEBUG_PACKAGE, DebugHooksClient
from .net_emulation import TSPU_SIM_PROFILES, CgnatCapOptions, NetEmulationClient, NetStatus, normalize_allow_ips
from .remnawave import TemporarySubscription
from .vpn_clients import HappSigillError, SUBSCRIPTION_URL_ENV, VpnClientsManager, resolve_subscription_url

PACKAGE = DEFAULT_DEBUG_PACKAGE
SCENARIOS = (
    "cellular-phases", "wifi-cellular", "wifi-toggle", "two-tab-ui",
    "koala-accept-all", "koala-excluded", "doze-resume", "cold-start", "happ",
)
PRERELEASE_SCENARIOS = (
    "profile-matrix", "pps-pacer", "frame-discard", "sync-overhead", "store-v5-migration",
)
ALL_SCENARIOS = (*SCENARIOS, *PRERELEASE_SCENARIOS)
PROFILE_MATRIX_CHAIN = ("off", "soft", "yota-rst", "tls-reset", "half-bs", "hard", "down", "off")
_POLICY_CANONICAL = {
    "off": "Off",
    "filtered": "Filtered",
    "hard": "Hard",
    "unknown": "Unknown",
}
_HEALTH_CANONICAL = {
    "healthy": "Healthy",
    "degraded": "Degraded",
    "down": "Down",
}
PROFILE_MATRIX_EXPECTATIONS: dict[str, dict[str, tuple[frozenset[str], frozenset[str]]]] = {
    "off": {
        "tcp": (frozenset({"Off"}), frozenset({"Healthy"})),
        "icmp": (frozenset({"Off"}), frozenset({"Healthy"})),
    },
    "soft": {
        "tcp": (frozenset({"Filtered"}), frozenset({"Healthy"})),
        "icmp": (frozenset({"Off", "Filtered"}), frozenset({"Healthy"})),
    },
    "yota-rst": {
        "tcp": (frozenset({"Filtered"}), frozenset({"Healthy"})),
        "icmp": (frozenset({"Off", "Filtered"}), frozenset({"Healthy"})),
    },
    "tls-reset": {
        "tcp": (frozenset({"Filtered"}), frozenset({"Healthy"})),
        "icmp": (frozenset({"Off", "Filtered"}), frozenset({"Healthy"})),
    },
    "half-bs": {
        "tcp": (frozenset({"Filtered"}), frozenset({"Healthy"})),
        "icmp": (frozenset({"Off", "Filtered"}), frozenset({"Healthy"})),
    },
    "hard": {
        "tcp": (frozenset({"Hard"}), frozenset({"Healthy"})),
        "icmp": (frozenset({"Hard", "Filtered", "Off"}), frozenset({"Healthy", "Degraded"})),
    },
    "down": {
        "tcp": (frozenset({"Off", "Filtered", "Unknown"}), frozenset({"Down"})),
        "icmp": (frozenset({"Off", "Filtered", "Unknown"}), frozenset({"Down"})),
    },
}
HOME_POLICY_LABELS: dict[str, tuple[str, ...]] = {
    "Off": ("Ограничений нет",),
    "Filtered": ("Белые списки",),
    "Hard": ("Жёсткий режим",),
    "Down": ("Нет связи",),
    "Unknown": ("Определяем сеть…", "Определяем сеть..."),
}
CHANNEL_HEALTH_MARKERS = ("Канал нестабилен", "Канал деградировал", "Нет связи")
_CHANNEL_HEALTH_LATIN_RE = re.compile(r"\b(?:Degraded|Down)\b")
VALID_POINTS_REACHABILITY = frozenset({"pass", "negative", "aborted"})
VALID_POINTS_FAILURE_KINDS = frozenset(
    {"none", "silent_timeout", "fast_reject", "intercepted", "local_error", ""}
)
VPN_CONFLICTS = {"VPN_BLOCKED", "VPN_LEAK"}
VPN_CONFLICT_LABELS = (
    "Конфликт VPN",
    "Сотовая сеть перекрыта VPN",
    "Обнаружена утечка в VPN",
    "Настройки VPN",
)
RECHECK = "Проверить сеть снова"
HOME_RECHECK = "Проверить сеть снова"
RECHECK_LABELS = ("Проверить сеть снова", "Проверить снова", "Проверить статус сети")
HOME_RECHECK_LABELS = ("Проверить сеть снова", "Проверить снова")
REGION_SEARCH_LABELS = ("Поиск региона", "Поиск региона или округа")
ROUND_MESSAGE = "раунд проверки ориентиров"
START = "Запустить"
START_LABELS = ("Возобновить наблюдение", "Возобновить замеры", "Запустить")
TWO_TAB_NAV_LABELS = ("Главная", "Настройки")
REMOVED_UI_MARKERS = (
    "Автокалибровка",
    "Бенчмарк",
    "Ручные ориентиры",
    "Кошелёк",
    "fd_fuse",
)
REMOVED_EXACT_TAB_LABELS = frozenset({"Проверка", "Калибровка", "Бенчмарк", "Ориентиры"})
TWO_TAB_MOCK_PRESETS = (
    "offline",
    "degraded",
    "vpn_active",
    "care_pause",
    "center_sync_error",
    "disabled_protocols",
)
PPS_MAX_RATE_CEILING = 20.0
STORE_V6_REQUIRED_TABLES = frozenset({
    "store_meta",
    "node_tasks",
    "node_tasks_meta",
    "observation_outbox",
    "anchors_cache",
})
STORE_V6_FORBIDDEN_LEGACY_TABLES = frozenset({
    "wallet_state",
    "operator_profiles",
    "calibration_targets_pool",
    "candidates_cache",
    "scan_state",
    "scan_contexts",
    "lease_targets",
    "lease_profiles",
    "outbox_events",
})
AIMD_LOAD_KEYS = ("pps", "effective_cap", "current_rate", "rate", "pacing_rps", "concurrency", "max_rate")
DEFAULT_CGNAT_PRESSURE = CgnatCapOptions(
    cgnat_max_tuples=4,
    cgnat_over_action="delay",
    cgnat_over_delay="2s",
)
NUDGE_INTERVAL_S = 20.0
DOZE_DEBOUNCE_GUARD_S = 35.0


class MatrixInterrupted(BaseException):
    def __init__(self, signum: int) -> None:
        self.signum = signum


class ScenarioSkipped(StandError):
    pass


def require(condition: bool, reason: str) -> None:
    if not condition:
        raise StandError(reason)


class PointsV2MockServer:
    """Локальный HTTP-мок `/points/v2` на стандартном `ThreadingHTTPServer`."""

    def __init__(self, host: str = "127.0.0.1", port: int = 0) -> None:
        self._lock = threading.Lock()
        self._events: list[dict[str, Any]] = []
        owner = self

        class _Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _send_json(self, status: int, payload: dict[str, Any]) -> None:
                body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:  # noqa: N802
                if urlsplit(self.path).path.rstrip("/") != "/points/v2":
                    self._send_json(404, {"ok": False, "error": "not found"})
                    return
                self._send_json(200, {"events": owner.events()})

            def do_POST(self) -> None:  # noqa: N802
                if urlsplit(self.path).path.rstrip("/") != "/points/v2":
                    self._send_json(404, {"ok": False, "error": "not found"})
                    return
                try:
                    length = int(self.headers.get("Content-Length") or "0")
                except ValueError:
                    self._send_json(400, {"ok": False, "error": "invalid content-length"})
                    return
                if length < 0:
                    self._send_json(400, {"ok": False, "error": "invalid content-length"})
                    return
                raw = self.rfile.read(length)
                try:
                    payload = json.loads(raw.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                    self._send_json(400, {"ok": False, "error": f"invalid json: {exc}"})
                    return

                if isinstance(payload, dict):
                    items = payload["events"] if isinstance(payload.get("events"), list) else [payload]
                elif isinstance(payload, list):
                    items = payload
                else:
                    self._send_json(400, {"ok": False, "error": "expected json object or list"})
                    return

                if not all(isinstance(item, dict) for item in items):
                    self._send_json(400, {"ok": False, "error": "events must be json objects"})
                    return

                with owner._lock:
                    owner._events.extend(items)
                self._send_json(200, {"ok": True, "accepted": len(items)})

        self._server = ThreadingHTTPServer((host, port), _Handler)
        self._server.daemon_threads = True
        self._thread: threading.Thread | None = None

    @property
    def port(self) -> int:
        return int(self._server.server_address[1])

    @property
    def base_url(self) -> str:
        host = self._server.server_address[0]
        return f"http://{host}:{self.port}"

    @property
    def url(self) -> str:
        return f"{self.base_url}/points/v2"

    def events(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._events)

    def start(self) -> "PointsV2MockServer":
        if self._thread is None:
            self._thread = threading.Thread(
                target=lambda: self._server.serve_forever(poll_interval=0.05),
                daemon=True,
            )
            self._thread.start()
        return self

    def stop(self) -> None:
        thread = self._thread
        self._thread = None
        try:
            if thread is not None:
                self._server.shutdown()
                thread.join(timeout=2.0)
        finally:
            self._server.server_close()

    def __enter__(self) -> "PointsV2MockServer":
        return self.start()

    def __exit__(self, *_exc: Any) -> None:
        self.stop()


def _center_url_from_points_url(points_url: str) -> str:
    parsed = urlsplit(points_url.strip())
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"} or not parsed.netloc:
        raise StandError(f"Некорректный points_v2_url: {points_url!r}")
    path = parsed.path.rstrip("/")
    if path.endswith("/points/v2"):
        path = path[: -len("/points/v2")].rstrip("/")
    return urlunsplit((scheme, parsed.netloc, path, "", ""))


def _fetch_points_v2_events(url: str) -> list[dict[str, Any]]:
    try:
        with urllib.request.urlopen(url, timeout=5.0) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
    except (OSError, urllib.error.URLError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise StandError(f"Ошибка чтения /points/v2 ({url}): {exc}") from exc
    if isinstance(payload, dict) and isinstance(payload.get("events"), list):
        return [item for item in payload["events"] if isinstance(item, dict)]
    if isinstance(payload, list):
        return [item for item in payload if isinstance(item, dict)]
    raise StandError(f"Некорректный формат ответа /points/v2 ({url})")


class Matrix:
    def __init__(
        self,
        adapter: AndroidKvmAdapter,
        *,
        subscription_url: str | None,
        allow_ips: list[str],
        phase_timeout: float,
        manual_target: str,
        artifacts_dir: Path | None = None,
        points_v2_url: str | None = None,
    ) -> None:
        self.adapter = adapter
        self.config = adapter.config
        self.device = self.config.local_serial
        self.adb = find_local_adb(self.config.adb_bin)
        opts = dict(device=self.device, adb_bin=self.adb, runner=adapter.runner, timeout_s=self.config.adb_timeout_s)
        self.net = NetEmulationClient(**opts)
        self.debug = DebugHooksClient(**opts)
        self.vpn = VpnClientsManager(
            **opts, ssh_host=self.config.ssh_host, remote_root=self.config.remote_root,
            console_port=self.config.console_port, remote_adb_server_port=self.config.remote_adb_server_port,
        )
        candidate = subscription_url if subscription_url is not None else os.environ.get(SUBSCRIPTION_URL_ENV)
        self.url = resolve_subscription_url(candidate) if candidate else None
        self.temporary: TemporarySubscription | None = None
        self.phase_timeout = phase_timeout
        self.manual_target = manual_target
        self.artifacts_dir = artifacts_dir
        self.points_v2_url = points_v2_url
        self.allow_ips = normalize_allow_ips(allow_ips)
        self.metrics: dict[str, Any] = {}
        self.idle_forced = False
        self.koala_profile_ready = False
        self.log_anomalies: dict[tuple[str, ...], Any] = {}
        self.log_errors: list[str] = []
        self.log_line_count = None
        self.last_nudge_at: float | None = None
        self.last_round_at: float | None = None

    def shell(self, *args: str) -> str:
        command = [self.adb, "-s", self.device, "shell", shlex.join(args)]
        result = self.adapter.runner.run(command, timeout=self.config.adb_timeout_s)
        if result.returncode:
            details = result.stderr_text.strip() or result.stdout_text.strip() or f"code={result.returncode}"
            raise StandError(f"ADB {args[0]}: {details}")
        return result.stdout_text.strip()

    def wait(self, condition: Callable[[], Any], reason: str, *, timeout: float | None = None) -> Any:
        deadline = time.monotonic() + (self.phase_timeout if timeout is None else timeout)
        while True:
            value = condition()
            if value:
                return value
            if time.monotonic() >= deadline:
                raise StandError(reason)
            time.sleep(min(2, max(0, deadline - time.monotonic())))

    def type_text(self, text: str) -> None:
        require(text.isascii() and text.isprintable(), "ADB input text поддерживает только печатаемый ASCII")
        self.shell("input", "text", text.replace(" ", "%s"))

    def press(self, key: str) -> None:
        self.shell("input", "keyevent", f"KEYCODE_{key}")

    def adb_tree(self) -> str:
        path = f"/data/local/tmp/bs-matrix-{uuid4().hex}.xml"
        try:
            raw = self.shell(
                "sh", "-c", f"trap 'rm -f {path}' EXIT; uiautomator dump {path} >&2 && cat {path}",
            )
        except StandError as exc:
            if "Killed" in str(exc) or "already registered" in str(exc):
                try:
                    self.shell("sh", "-c", "pkill -f uiautomator >/dev/null 2>&1 || true")
                except StandError:
                    pass
            raise
        start = raw.find("<?xml")
        end = raw.find("</hierarchy>")
        require(start >= 0 and end >= start, "UIAutomator не вернул accessibility-дерево")
        root = ET.fromstring(raw[start:end + len("</hierarchy>")])
        lines = []
        for i, node in enumerate(root.iter("node"), start=1):
            match = re.fullmatch(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]", node.get("bounds", ""))
            if not match:
                continue
            x1, y1, x2, y2 = map(int, match.groups())
            if x1 >= x2 or y1 >= y2:
                continue
            ref = f"@e{i}"
            attrs = {
                "text": node.get("text"),
                "label": node.get("content-desc") or node.get("hint"),
                "id": node.get("resource-id"),
            }
            state = "" if node.get("enabled", "true") != "false" else " disabled"
            lines.append(f"{ref} " + " ".join(
                f"{name}={json.dumps(value, ensure_ascii=False)}" for name, value in attrs.items() if value
            ) + f" at={x1},{y1} size={x2 - x1}x{y2 - y1}" + state)
        return "\n".join(lines)

    def screen(self) -> str:
        self.metrics["ui_driver"] = "adb-uiautomator"
        try:
            tree = self.adb_tree()
        except (StandError, ET.ParseError) as exc:
            self.metrics["ui_dump_error"] = str(exc)
            tree = ""
        self.metrics["last_ui"] = tree[-4000:]
        return tree

    def ui_element(self, tree: str, label: str) -> tuple[int, int] | None:
        value = json.dumps(label, ensure_ascii=False)
        pattern = re.compile(rf'^@e\d+\b.*?\b(?:text|label|value|id)={re.escape(value)}(?:\s|$)')
        for line in tree.splitlines():
            if not pattern.search(line) or line.endswith(" disabled"):
                continue
            geometry = re.search(r" at=(\d+),(\d+) size=(\d+)x(\d+)", line)
            if geometry:
                x, y, width, height = map(int, geometry.groups())
                return x + width // 2, y + height // 2
        return None

    def tap_at(self, position: tuple[int, int]) -> None:
        self.shell("input", "tap", *map(str, position))

    def tap(self, label: str) -> None:
        position = self.wait(lambda: self.ui_element(self.screen(), label), f"На экране нет элемента «{label}»", timeout=20)
        self.tap_at(position)

    def tap_any(self, *labels: str) -> str:
        def find() -> tuple[str, tuple[int, int]] | None:
            tree = self.screen()
            for label in labels:
                position = self.ui_element(tree, label)
                if position is not None:
                    return label, position
            return None

        joined = " / ".join(f"«{label}»" for label in labels)
        label, position = self.wait(find, f"На экране нет элемента {joined}", timeout=20)
        self.tap_at(position)
        return label

    def diagnostics(self) -> dict:
        snapshot = self.debug.dump_diagnostics().diagnostics
        require(isinstance(snapshot, dict) and isinstance(snapshot.get("runtime"), dict), "dump-diagnostics без runtime")
        require(snapshot.get("mock_preset") == "clear", "На устройстве активен debug-мок")
        self.metrics["last_diagnostics"] = snapshot
        return snapshot["runtime"]

    def diag_rows(self) -> list[dict]:
        raw = self.shell("run-as", PACKAGE, "cat", "no_backup/diag.log")
        return [json.loads(line) for line in raw.splitlines() if line.strip()]

    def rounds(self) -> list[dict]:
        return [row for row in self.diag_rows() if row.get("category") == "phase" and row.get("msg") == ROUND_MESSAGE]

    def diag_tail(self, count: int = 15) -> list[dict]:
        try:
            rows = self.diag_rows()
        except (StandError, ValueError) as exc:
            return [{"error": str(exc)}]
        return [
            {key: row.get(key) for key in ("ts", "category", "msg")}
            for row in rows if row.get("msg") != ROUND_MESSAGE
        ][-count:]

    def cursor(self) -> set[str]:
        return {row["ts"] for row in self.rounds()}

    def nudge_recheck(self) -> bool:
        """Ручной recheck на главном экране, если доступна кнопка повторной проверки."""
        now = time.monotonic()
        if self.last_nudge_at is not None and now - self.last_nudge_at < NUDGE_INTERVAL_S:
            return False
        self.last_nudge_at = now
        tree = self.screen()
        position = next((pos for label in RECHECK_LABELS if (pos := self.ui_element(tree, label)) is not None), None)
        if position is None:
            self.debug.navigate("home")
            tree = self.screen()
            position = next((pos for label in RECHECK_LABELS if (pos := self.ui_element(tree, label)) is not None), None)
        if position is None:
            self.metrics["recheck_nudge_missed"] = self.metrics.get("recheck_nudge_missed", 0) + 1
            return False
        self.tap_at(position)
        self.metrics["recheck_nudges"] = self.metrics.get("recheck_nudges", 0) + 1
        return True

    def phase(
        self,
        expected: str | tuple[str, ...],
        before: set[str],
        *,
        timeout: float | None = None,
        nudge: bool = False,
        clear_cellular: bool = False,
    ) -> dict:
        allowed = (expected,) if isinstance(expected, str) else tuple(expected)
        label = "/".join(allowed)
        cellular_clears = 0

        def observed() -> dict | None:
            nonlocal cellular_clears
            runtime = self.diagnostics()
            if clear_cellular and runtime.get("network_conflict") == "CELLULAR_UNAVAILABLE" and cellular_clears < 2:
                cellular_clears += 1
                self.clear_conflict()
                self.debug.navigate("home")
                runtime = self.diagnostics()
            if (
                nudge and "OFF" not in allowed and runtime.get("phase") == "OFF"
                and runtime.get("network_conflict") == "NONE" and runtime.get("work_status") == "RUNNING"
                and self.nudge_recheck()
            ):
                runtime = self.diagnostics()
            fresh = [row for row in self.rounds() if row["ts"] not in before]
            self.metrics["last_rounds"] = fresh[-3:]
            if runtime.get("phase") not in allowed or runtime.get("network_conflict") != "NONE":
                return None
            for row in reversed(fresh):
                fields = row["fields"]
                if str(fields.get("phase")).upper() in allowed and not fields.get("blocked_by"):
                    return row
            return None

        start = time.monotonic()
        row = self.wait(observed, f"Нет свежего раунда {label} без сетевого конфликта", timeout=timeout)
        self.last_round_at = time.monotonic()
        self.metrics.setdefault("phases", []).append({
            "expected": label, "elapsed_s": round(time.monotonic() - start, 2), "round": row,
            "diagnostics": self.metrics["last_diagnostics"],
        })
        return row["fields"]

    def _supports_apply_profile_kwarg(self, name: str) -> bool:
        try:
            params = inspect.signature(self.net.apply_profile).parameters.values()
        except (TypeError, ValueError):
            return False
        return any(
            param.name == name or param.kind == inspect.Parameter.VAR_KEYWORD
            for param in params
        )

    def profile(
        self,
        profile: str,
        wifi: str,
        *,
        vpn: bool = False,
        cgnat_cap: CgnatCapOptions | None = None,
    ) -> None:
        if cgnat_cap is not None and self._supports_apply_profile_kwarg("cgnat_cap"):
            self.net.apply_profile(profile, allow_ips=self.allow_ips, wifi=wifi, cgnat_cap=cgnat_cap)
        else:
            self.net.apply_profile(profile, allow_ips=self.allow_ips, wifi=wifi)
        self.network(profile, wifi, vpn=vpn)

    @staticmethod
    def _expected_tspu_sim_running(status: NetStatus, profile: str) -> bool:
        if profile in TSPU_SIM_PROFILES:
            return True
        if profile == "yota-rst":
            return status.fallback == "tspu-sim"
        return False

    def network(self, profile: str, wifi: str, *, vpn: bool = False) -> None:
        def ready() -> bool:
            status = self.net.status()
            self.metrics["last_network"] = status.to_dict()
            return (
                status.profile == profile and status.cellular_connected and bool(status.cell_interface)
                and status.wifi_enabled == (wifi == "on") and status.wifi_connected == (wifi == "on")
                and status.vpn_active == vpn
                and status.tspu_sim.running == self._expected_tspu_sim_running(status, profile)
            )

        self.wait(ready, f"Не установилась топология {profile}, Wi-Fi {wifi}, VPN {vpn}", timeout=25)
        self.metrics.setdefault("networks", []).append(self.metrics["last_network"])

    def recheck(self) -> None:
        tree = self.screen()
        for label in RECHECK_LABELS:
            position = self.ui_element(tree, label)
            if position is not None:
                self.tap_at(position)
                self.last_nudge_at = time.monotonic()
                self.metrics["recheck_button"] = label
                return
        self.metrics["recheck_skipped"] = True

    def clear_conflict(self) -> None:
        runtime = self.diagnostics()
        conflict = runtime.get("network_conflict")
        if conflict in (None, "NONE"):
            return
        self.metrics.setdefault("cleared_conflicts", []).append(conflict)
        self.debug.navigate("home")
        self.tap_any(*HOME_RECHECK_LABELS)
        self.wait(
            lambda: self.diagnostics().get("network_conflict") == "NONE",
            f"«{HOME_RECHECK}» не снял конфликт {conflict}",
        )

    def baseline(self, wifi: str = "off") -> None:
        self.profile("off", wifi)
        self.clear_conflict()
        before = self.cursor()
        self.debug.navigate("home")
        runtime = self.diagnostics()
        if runtime.get("phase") == "OFF" and runtime.get("network_conflict") == "NONE":
            self.recheck()
        self.phase("OFF", before)

    def require_landmarks(self, fields: dict) -> None:
        require(type(fields.get("took_ms")) in (int, float) and fields["took_ms"] >= 0, "Нет валидного took_ms в diaglog")
        require(bool(fields.get("local_ip")), "Нет local_ip сокета в diaglog")
        for group in ("cut", "pass"):
            marks = fields.get(group)
            require(isinstance(marks, list) and bool(marks), f"Нет поориентирных ответов {group} в diaglog")
            for mark in marks:
                require(
                    all(mark.get(key) for key in ("addr", "wire_icmp", "wire_tcp", "modem_icmp", "modem_tcp")),
                    f"Неполный поориентирный ответ {group}",
                )

    def require_no_icmp_silence(self, fields: dict) -> None:
        self.require_landmarks(fields)
        for group in ("cut", "pass"):
            for mark in fields[group]:
                require(
                    mark.get("modem_icmp") == "unprobed" and mark.get("modem_tcp") == "silence",
                    f"Фаза UNKNOWN допустима только при отключённом ICMP и полном молчании TCP ({group})",
                )

    def cellular_phases(self) -> None:
        self.baseline()
        before = self.cursor()
        self.profile("soft", "off")
        self.recheck()
        soft_fields = self.phase("SOFT", before, nudge=True)
        self.require_landmarks(soft_fields)
        icmp_probed = any(
            mark.get("modem_icmp") != "unprobed"
            for group in ("cut", "pass") for mark in soft_fields[group]
        )
        self.metrics["icmp_available"] = icmp_probed
        for profile in ("hard", "down"):
            before = self.cursor()
            self.profile(profile, "off")
            expected: str | tuple[str, ...] = profile.upper() if icmp_probed else (profile.upper(), "UNKNOWN")
            fields = self.phase(expected, before, nudge=True)
            if str(fields.get("phase")).upper() == "UNKNOWN":
                self.require_no_icmp_silence(fields)
        before = self.cursor()
        self.profile("off", "off")
        self.phase("OFF", before, nudge=True)
        self.metrics.setdefault("recheck_nudges", 0)

    def wifi_cellular(self) -> None:
        self.baseline("on")
        before = self.cursor()
        self.profile("soft", "on")
        self.recheck()
        self.require_landmarks(self.phase("SOFT", before, nudge=True))

    def wifi_toggle(self) -> None:
        self.baseline()
        before = self.cursor()
        self.profile("soft", "off")
        self.recheck()
        self.phase("SOFT", before, nudge=True)
        toggle_timeout = max(self.phase_timeout, 150.0) if self.phase_timeout >= 30 else self.phase_timeout
        for wifi in ("on", "off"):
            before = self.cursor()
            self.shell("svc", "wifi", "enable" if wifi == "on" else "disable")
            self.network("soft", wifi)
            self.phase("SOFT", before, timeout=toggle_timeout, nudge=True)

    def _assert_no_removed_ui(self, screen_name: str, tree: str) -> None:
        texts = self._ui_texts(tree)
        for text in texts:
            stripped = text.strip()
            require(
                stripped not in REMOVED_EXACT_TAB_LABELS,
                f"Экран {screen_name}: обнаружен вырезанный элемент UI «{stripped}»",
            )
            for marker in REMOVED_UI_MARKERS:
                require(
                    marker.lower() not in stripped.lower(),
                    f"Экран {screen_name}: обнаружен вырезанный маркер UI «{marker}» в «{stripped}»",
                )

    def two_tab_ui(self) -> None:
        self.baseline()
        checked_targets: list[str] = []
        checked_presets: list[str] = []
        try:
            self.debug.navigate("home")
            home_tree = self.screen()
            require(bool(home_tree.strip()), "Экран home вернул пустой UI dump")
            home_texts = self._ui_texts(home_tree)
            for tab_label in TWO_TAB_NAV_LABELS:
                require(
                    any(tab_label in val for val in home_texts),
                    f"На экране home отсутствует вкладка 2-вкладочного UI «{tab_label}»",
                )
            self._assert_no_removed_ui("home", home_tree)
            checked_targets.append("home")

            self.debug.navigate("settings")
            settings_tree = self.screen()
            require(bool(settings_tree.strip()), "Экран settings вернул пустой UI dump")
            self._assert_no_removed_ui("settings", settings_tree)
            checked_targets.append("settings")

            for target in ("region", "diaglog", "update"):
                self.debug.navigate(target)
                checked_targets.append(target)

            self.debug.navigate("home")
            for preset in TWO_TAB_MOCK_PRESETS:
                self.debug.mock_state(preset)
                snapshot = self.debug.dump_diagnostics().diagnostics
                require(
                    isinstance(snapshot, dict) and snapshot.get("mock_preset") == preset,
                    f"Debug mock-пресет {preset!r} не отразился в dump-diagnostics",
                )
                checked_presets.append(preset)
        finally:
            try:
                self.debug.mock_state("clear")
            except Exception as exc:
                self.metrics["mock_clear_error"] = str(exc)
            try:
                self.debug.navigate("home")
            except Exception as exc:
                self.metrics["navigate_home_error"] = str(exc)
        self.metrics["checked_targets"] = checked_targets
        self.metrics["checked_presets"] = checked_presets

    def subscription(self) -> str:
        if not self.url:
            if self.temporary is None:
                self.temporary = TemporarySubscription()
            self.url = self.temporary.create()
        return resolve_subscription_url(self.url)

    def prepare_vpn(self, client: str) -> None:
        status = self.vpn.status(client)
        if not status.installed:
            apk = "koala-clash.apk" if client == "koala" else "happ.apk"
            status = self.vpn.prepare(client, apk=f"{self.config.remote_root}/apks/{apk}")
        else:
            status = self.vpn.prepare(client)
        self.metrics["vpn_prepare"] = status.to_dict()
        self.metrics["vpn_status"] = self.vpn.status(client).to_dict()
        require(status.installed and status.activate_vpn == "allow", f"{client}: VPN не разрешён")

    def koala(self, *, excluded: bool) -> None:
        self.prepare_vpn("koala")
        if not self.koala_profile_ready:
            self.vpn.import_subscription("koala", url=self.subscription(), name="bs-matrix")
            self.koala_profile_ready = True
        self.vpn.set_exclude("koala", packages=[PACKAGE] if excluded else None, clear=not excluded)
        self.vpn.connect("koala")
        status = self.vpn.status("koala")
        self.metrics["vpn_status"] = status.to_dict()
        mode = "DenySelected" if excluded else "AcceptAll"
        require(
            status.vpn_active and bool(status.vpn_interface) and status.exclude_mode == mode
            and (PACKAGE in status.excluded_packages) == excluded,
            f"Koala Clash не подтвердил активный VPN в режиме {mode}",
        )

    def koala_accept_all(self) -> None:
        self.baseline("on")
        before = self.cursor()
        self.koala(excluded=False)
        self.profile("soft", "off", vpn=True)
        self.adapter.launch(PACKAGE)
        self.debug.navigate("home")

        def conflict() -> str | None:
            runtime = self.diagnostics()
            value = runtime.get("network_conflict")
            if value in VPN_CONFLICTS and runtime.get("vpn_active"):
                return value
            return None

        code = self.wait(conflict, "Приложение не зафиксировало VPN_BLOCKED или VPN_LEAK")
        self.metrics["conflict"] = code
        self.require_visible_any(*VPN_CONFLICT_LABELS)
        fresh = [row for row in self.rounds() if row["ts"] not in before]
        self.metrics["rounds"] = fresh[-5:]
        blocked = [row for row in fresh if row["fields"].get("blocked_by") == f"network_conflict:{code}"]
        self.metrics["blocked_round"] = blocked[-1] if blocked else None

    def require_visible(self, label: str) -> None:
        self.wait(lambda: self.ui_element(self.screen(), label), f"На экране нет «{label}»", timeout=20)

    def require_visible_any(self, *labels: str) -> str:
        def find() -> str | None:
            tree = self.screen()
            for label in labels:
                if self.ui_element(tree, label) is not None:
                    return label
            return None

        joined = " / ".join(f"«{label}»" for label in labels)
        return self.wait(find, f"На экране нет {joined}", timeout=20)

    def koala_excluded(self) -> None:
        self.baseline("on")
        self.koala(excluded=True)
        before = self.cursor()
        self.profile("soft", "off", vpn=True)
        self.adapter.launch(PACKAGE)
        self.require_landmarks(self.phase("SOFT", before, nudge=True, clear_cellular=True))
        self.metrics["network_conflict"] = "NONE"

    def leave_idle(self) -> dict[str, str]:
        self.shell("dumpsys", "deviceidle", "unforce")
        self.idle_forced = False
        return {"deviceidle": "unforced"}

    def doze_resume(self) -> None:
        self.baseline()
        self.press("HOME")
        self.idle_forced = True
        try:
            self.shell("dumpsys", "deviceidle", "force-idle")
            idle = self.shell("dumpsys", "deviceidle", "get", "deep")
            self.metrics["deviceidle"] = idle
            require(idle == "IDLE", "Android не вошёл в глубокий Doze")
            self.profile("soft", "off")
            # onResume() делает recheck без manual: держим Doze >= 35 с, чтобы выйти за 30-секундный дебаунс.
            hold = max(0.0, float(DOZE_DEBOUNCE_GUARD_S))
            self.metrics["doze_hold_s"] = round(hold, 2)
            if hold > 0:
                time.sleep(hold)
            self.metrics["since_baseline_round_s"] = round(time.monotonic() - (self.last_round_at or 0.0), 2)
        finally:
            self.leave_idle()
        runtime = self.diagnostics()
        self.metrics["phase_before_resume"] = runtime["phase"]
        require(runtime["phase"] == "OFF", "До onResume фаза успела смениться с OFF")
        before = self.cursor()
        self.adapter.launch(PACKAGE)
        self.phase("SOFT", before)

    def cold_start(self) -> None:
        self.baseline()
        self.shell("am", "force-stop", PACKAGE)
        self.metrics["package_stopped"] = "stopped=true" in self.shell("dumpsys", "package", PACKAGE)
        require(self.metrics["package_stopped"], "Android не подтвердил force-stop")
        self.profile("soft", "off")
        before = self.cursor()
        self.adapter.launch(PACKAGE)
        self.wait(lambda: self.diagnostics().get("runtime_present"), "Сервис приложения не поднялся после cold start", timeout=30)
        try:
            self.wait(lambda: self.diagnostics().get("work_status") == "RUNNING", "", timeout=min(10.0, self.phase_timeout))
            restored = True
        except StandError:
            restored = False
        runtime = self.metrics["last_diagnostics"]["runtime"]
        self.metrics["observation_auto_restored"] = restored
        self.metrics["work_status_after_launch"] = runtime.get("work_status")
        if not restored:
            # Продукт не восстанавливает наблюдение при запуске Activity после force-stop: запускаем вручную.
            self.debug.navigate("home")
            button = self.tap_any(*START_LABELS)
            self.metrics["start_button"] = button
            self.wait(lambda: self.diagnostics().get("work_status") == "RUNNING", "Наблюдение не запустилось после запуска", timeout=30)
        self.require_landmarks(self.phase("SOFT", before, nudge=True))

    def happ(self) -> None:
        self.profile("off", "on")
        self.prepare_vpn("happ")
        abi = self.shell("getprop", "ro.product.cpu.abi")
        self.metrics["device_abi"] = abi
        self.vpn.import_subscription("happ", url=self.subscription(), name="bs-matrix")
        self.vpn.set_exclude("happ", clear=True)
        try:
            self.vpn.connect("happ")
        except HappSigillError as exc:
            if abi == "x86_64" and self.metrics["vpn_status"].get("abi_warning"):
                raise ScenarioSkipped(f"ARM-only APK: {exc}") from None
            raise
        before = self.cursor()
        self.profile("soft", "off", vpn=True)
        self.adapter.launch(PACKAGE)
        self.debug.navigate("home")
        self.wait(
            lambda: self.diagnostics().get("network_conflict") in VPN_CONFLICTS,
            "Happ без исключения: отсутствует VPN-конфликт",
        )
        self.profile("off", "on", vpn=True)
        self.vpn.set_exclude("happ", packages=[PACKAGE])
        self.vpn.disconnect("happ")
        self.vpn.connect("happ")
        status = self.vpn.status("happ")
        self.metrics["vpn_status"] = status.to_dict()
        require(status.vpn_active and PACKAGE in status.excluded_packages, "Happ не подтвердил исключение rumap")
        before = self.cursor()
        self.profile("soft", "off", vpn=True)
        self.adapter.launch(PACKAGE)
        self.require_landmarks(self.phase("SOFT", before, nudge=True, clear_cellular=True))

    @staticmethod
    def _normalize_policy(value: Any) -> str | None:
        if not isinstance(value, str):
            return None
        return _POLICY_CANONICAL.get(value.strip().lower())

    @staticmethod
    def _normalize_health(value: Any) -> str | None:
        if not isinstance(value, str):
            return None
        return _HEALTH_CANONICAL.get(value.strip().lower())

    @classmethod
    def _extract_protocol_pair(
        cls,
        source: dict[str, Any],
        proto: str,
        *,
        allow_generic_fallback: bool = False,
    ) -> tuple[str | None, str | None]:
        policy: str | None = None
        health: str | None = None
        protocols = source.get("protocols")
        if isinstance(protocols, dict) and isinstance(protocols.get(proto), dict):
            entry = protocols[proto]
            policy = cls._normalize_policy(entry.get("policy"))
            health = cls._normalize_health(entry.get("health"))
        if policy is None:
            policy = cls._normalize_policy(source.get(f"{proto}_policy"))
        if health is None:
            health = cls._normalize_health(source.get(f"{proto}_health"))
        if allow_generic_fallback and proto == "tcp":
            if policy is None:
                policy = cls._normalize_policy(source.get("policy"))
            if health is None:
                health = cls._normalize_health(source.get("health"))
        return policy, health

    @classmethod
    def _extract_protocol_states(
        cls, runtime: dict[str, Any], fields: dict[str, Any] | None,
    ) -> dict[str, tuple[str | None, str | None]]:
        result: dict[str, tuple[str | None, str | None]] = {}
        for proto in ("tcp", "icmp"):
            policy, health = cls._extract_protocol_pair(runtime, proto, allow_generic_fallback=False)
            if (policy is None or health is None) and isinstance(fields, dict):
                f_policy, f_health = cls._extract_protocol_pair(fields, proto, allow_generic_fallback=False)
                policy = policy or f_policy
                health = health or f_health
            if (policy is None or health is None) and proto == "tcp":
                g_policy, g_health = cls._extract_protocol_pair(runtime, proto, allow_generic_fallback=True)
                policy = policy or g_policy
                health = health or g_health
                if (policy is None or health is None) and isinstance(fields, dict):
                    fg_policy, fg_health = cls._extract_protocol_pair(fields, proto, allow_generic_fallback=True)
                    policy = policy or fg_policy
                    health = health or fg_health
            result[proto] = (policy, health)
        return result

    @staticmethod
    def _validate_protocol_states(
        profile: str, states: dict[str, tuple[str | None, str | None]],
    ) -> str | None:
        expectations = PROFILE_MATRIX_EXPECTATIONS[profile]
        for proto in ("tcp", "icmp"):
            policy, health = states[proto]
            expected_policies, expected_healths = expectations[proto]
            if policy is None or health is None:
                return f"Профиль {profile}: отсутствует Policy/Health для {proto.upper()} ({states[proto]})"
            if profile == "down" and policy == "Hard":
                return f"Профиль {profile}: запрещён ложный Policy=Hard при Health=Down ({proto.upper()})"
            if policy not in expected_policies:
                allowed = ", ".join(sorted(expected_policies))
                return f"Профиль {profile}: {proto.upper()} Policy={policy}, ожидалось {{{allowed}}}"
            if health not in expected_healths:
                allowed = ", ".join(sorted(expected_healths))
                return f"Профиль {profile}: {proto.upper()} Health={health}, ожидалось {{{allowed}}}"
        return None

    @staticmethod
    def _ui_texts(tree: str) -> list[str]:
        values: list[str] = []
        for raw in re.findall(r'\b(?:text|label)=("(?:[^"\\]|\\.)*")', tree):
            try:
                values.append(json.loads(raw))
            except json.JSONDecodeError:
                values.append(raw)
        return values

    def _verify_home_ui(self, profile: str, tcp_policy: str, channel_health: str) -> None:
        self.debug.navigate("home")
        tree = self.screen()
        require(bool(tree.strip()), f"Профиль {profile}: главный экран вернул пустой UI dump")
        texts = self._ui_texts(tree)
        expected_labels = list(HOME_POLICY_LABELS.get(tcp_policy, ()))
        if channel_health == "Down":
            expected_labels.extend(HOME_POLICY_LABELS["Down"])
        require(
            any(label in val for val in texts for label in expected_labels),
            f"Профиль {profile}: на главном экране отсутствует статус политики {tcp_policy}",
        )
        has_channel_marker = any(
            any(marker in val for marker in CHANNEL_HEALTH_MARKERS) or _CHANNEL_HEALTH_LATIN_RE.search(val)
            for val in texts
        )
        if channel_health in ("Degraded", "Down"):
            require(
                has_channel_marker,
                f"Профиль {profile}: при Health={channel_health} отсутствует пометка состояния канала",
            )
        elif channel_health == "Healthy":
            require(
                not has_channel_marker,
                f"Профиль {profile}: при Health=Healthy отображается лишняя пометка состояния канала",
            )

    @classmethod
    def _validate_points_v2_event_schema(
        cls, profile: str, event: dict[str, Any],
    ) -> tuple[str, str]:
        raw_reachability = event.get("reachability")
        reachability = raw_reachability.strip().lower() if isinstance(raw_reachability, str) else ""
        require(
            reachability in VALID_POINTS_REACHABILITY,
            f"Профиль {profile}: невалидный reachability в /points/v2: {raw_reachability!r}",
        )
        raw_failure_kind = event.get("failure_kind")
        require(
            isinstance(raw_failure_kind, str),
            f"Профиль {profile}: невалидный failure_kind в /points/v2: {raw_failure_kind!r}",
        )
        failure_kind = raw_failure_kind.strip().lower()
        require(
            failure_kind in VALID_POINTS_FAILURE_KINDS,
            f"Профиль {profile}: невалидный failure_kind в /points/v2: {raw_failure_kind!r}",
        )
        if reachability == "pass":
            require(
                failure_kind in ("", "none"),
                f"Профиль {profile}: при reachability=pass failure_kind должен быть пустым/none, получено {raw_failure_kind!r}",
            )
        else:
            require(
                failure_kind not in ("", "none"),
                f"Профиль {profile}: при reachability={reachability} failure_kind не может быть {raw_failure_kind!r}",
            )
        frame_policy = cls._normalize_policy(event.get("frame_policy"))
        frame_health = cls._normalize_health(event.get("frame_health"))
        require(
            frame_policy is not None,
            f"Профиль {profile}: невалидный frame_policy в /points/v2: {event.get('frame_policy')!r}",
        )
        require(
            frame_health is not None,
            f"Профиль {profile}: невалидный frame_health в /points/v2: {event.get('frame_health')!r}",
        )
        require(
            not (frame_policy == "Hard" and frame_health == "Down"),
            f"Профиль {profile}: запрещён frame_policy=Hard в /points/v2 при Health=Down",
        )
        return frame_policy, frame_health

    @classmethod
    def _event_matches_profile(cls, profile: str, event: dict[str, Any]) -> bool:
        expected_policies, expected_healths = PROFILE_MATRIX_EXPECTATIONS[profile]["tcp"]
        allowed_healths = (
            frozenset({"Healthy", "Degraded"}) if profile == "hard" else expected_healths
        )
        frame_policy = cls._normalize_policy(event.get("frame_policy"))
        frame_health = cls._normalize_health(event.get("frame_health"))
        if frame_policy is None or frame_health is None:
            return False
        if profile == "down" and frame_policy == "Hard":
            return False
        return frame_policy in expected_policies and frame_health in allowed_healths

    @classmethod
    def _check_points_v2_events(
        cls,
        profile: str,
        events: list[dict[str, Any]],
        *,
        prev_profile: str | None = None,
    ) -> bool:
        has_current = False
        for event in events:
            frame_policy, frame_health = cls._validate_points_v2_event_schema(profile, event)
            if cls._event_matches_profile(profile, event):
                has_current = True
            elif prev_profile is None or not cls._event_matches_profile(prev_profile, event):
                raise StandError(
                    f"Профиль {profile}: событие /points/v2 "
                    f"(frame_policy={frame_policy}, frame_health={frame_health}) не соответствует профилю"
                )
        return has_current

    @classmethod
    def _validate_points_v2_events(
        cls,
        profile: str,
        events: list[dict[str, Any]],
        *,
        prev_profile: str | None = None,
    ) -> None:
        require(bool(events), f"Профиль {profile}: отсутствуют события /points/v2")
        has_current = cls._check_points_v2_events(profile, events, prev_profile=prev_profile)
        require(
            has_current,
            f"Профиль {profile}: не доставлены события текущего профиля в /points/v2",
        )

    def _setup_adb_reverse(self, port: int) -> None:
        try:
            res = self.adapter.runner.run(
                [self.adb, "-s", self.device, "reverse", f"tcp:{port}", f"tcp:{port}"],
                timeout=self.config.adb_timeout_s,
            )
        except Exception as exc:
            raise StandError(f"Не удалось настроить adb reverse tcp:{port}: {exc}") from exc
        if res.returncode != 0:
            details = res.stderr_text.strip() or res.stdout_text.strip() or f"code={res.returncode}"
            raise StandError(f"Не удалось настроить adb reverse tcp:{port}: {details}")

    def _teardown_adb_reverse(self, port: int) -> None:
        try:
            self.adapter.runner.run(
                [self.adb, "-s", self.device, "reverse", "--remove", f"tcp:{port}"],
                timeout=self.config.adb_timeout_s,
            )
        except Exception:
            pass

    def collect_failure_artifacts(self, scenario: str, *, step_label: str | None = None) -> dict[str, Any]:
        try:
            net_status: Any = self.net.status().to_dict()
        except Exception as exc:
            net_status = {"error": str(exc)}

        try:
            ui_dump = self.screen() or str(self.metrics.get("last_ui") or "")
        except Exception as exc:
            ui_dump = str(self.metrics.get("last_ui") or f"error: {exc}")

        logcat_tail = ""
        try:
            log = self.adapter.collect_logs(package=PACKAGE)
            raw_text = getattr(log, "raw_text", "") or ""
            if raw_text.strip():
                logcat_tail = "\n".join(raw_text.splitlines()[-200:])
            else:
                try:
                    logcat_tail = self.shell("logcat", "-d", "-t", "200")
                except Exception:
                    logcat_tail = ""
        except Exception as exc:
            logcat_tail = f"error: {exc}"

        screenshot: Any = None
        if self.artifacts_dir is not None:
            scenario_dir = Path(self.artifacts_dir) / scenario
            stem = step_label or scenario
            shot_path = scenario_dir / f"{stem}.png"
            try:
                scenario_dir.mkdir(parents=True, exist_ok=True)
                record = self.adapter.screenshot(shot_path)
                screenshot = record.to_dict() if hasattr(record, "to_dict") else {"path": str(shot_path)}
            except Exception as exc:
                screenshot = {"error": str(exc), "path": str(shot_path)}
            try:
                scenario_dir.mkdir(parents=True, exist_ok=True)
                (scenario_dir / "net_status.json").write_text(
                    json.dumps(net_status, ensure_ascii=False, indent=2) + "\n", encoding="utf-8",
                )
                (scenario_dir / "ui_dump.txt").write_text(ui_dump, encoding="utf-8")
                (scenario_dir / "logcat.txt").write_text(logcat_tail, encoding="utf-8")
            except OSError:
                pass

        return {
            "net_status": net_status,
            "ui_dump": ui_dump,
            "screenshot": screenshot,
            "logcat": logcat_tail,
        }

    def profile_matrix(self) -> None:
        self.clear_conflict()
        steps: list[dict[str, Any]] = []
        self.metrics["steps"] = steps
        self.metrics["points_v2_events_total"] = 0
        prev_prof: str | None = None
        server: PointsV2MockServer | None = None
        reverse_port: int | None = None
        center_url_configured = False
        try:
            if self.points_v2_url is None:
                server = PointsV2MockServer().start()
                points_url = server.url
                self.metrics["points_v2_url"] = points_url
                self._setup_adb_reverse(server.port)
                reverse_port = server.port
                center_url = server.base_url
                fetch_events: Callable[[], list[dict[str, Any]]] = server.events
            else:
                points_url = self.points_v2_url
                self.metrics["points_v2_url"] = points_url
                center_url = _center_url_from_points_url(points_url)

                def fetch_events() -> list[dict[str, Any]]:
                    return _fetch_points_v2_events(points_url)

            self.debug.set_center_url(center_url)
            self.metrics["center_url"] = center_url
            center_url_configured = True

            for step_idx, prof in enumerate(PROFILE_MATRIX_CHAIN):
                try:
                    step_start = time.monotonic()
                    before = self.cursor()
                    events_before = len(fetch_events())
                    self.profile(prof, "off")
                    if step_idx == 0 or prev_prof == "off":
                        self.debug.navigate("home")
                        tree = self.screen()
                        if any(self.ui_element(tree, lbl) is not None for lbl in RECHECK_LABELS):
                            self.recheck()

                    last_mismatch: str | None = None

                    def observed() -> dict[str, Any] | None:
                        nonlocal last_mismatch
                        runtime = self.diagnostics()
                        if runtime.get("network_conflict") != "NONE":
                            last_mismatch = f"Профиль {prof}: сетевой конфликт {runtime.get('network_conflict')}"
                            return None
                        if (
                            prof != "off"
                            and runtime.get("phase") == "OFF"
                            and runtime.get("work_status") == "RUNNING"
                            and self.nudge_recheck()
                        ):
                            runtime = self.diagnostics()
                        fresh = [
                            row for row in self.rounds()
                            if row["ts"] not in before and not row.get("fields", {}).get("blocked_by")
                        ]
                        self.metrics["last_rounds"] = fresh[-3:]
                        if not fresh:
                            return None
                        fields = fresh[-1].get("fields", {})
                        states = self._extract_protocol_states(runtime, fields)
                        mismatch = self._validate_protocol_states(prof, states)
                        if mismatch is not None:
                            last_mismatch = mismatch
                            return None
                        return {"runtime": runtime, "round": fresh[-1], "states": states}

                    try:
                        settled = self.wait(observed, f"Профиль {prof}: не стабилизировалось состояние TCP/ICMP")
                    except StandError as exc:
                        if last_mismatch:
                            raise StandError(last_mismatch) from exc
                        raise

                    self.last_round_at = time.monotonic()
                    states = settled["states"]
                    runtime = settled["runtime"]
                    proto_healths = (states["tcp"][1], states["icmp"][1])
                    if "Down" in proto_healths:
                        fallback_health = "Down"
                    elif "Degraded" in proto_healths:
                        fallback_health = "Degraded"
                    else:
                        fallback_health = "Healthy"
                    channel_health = self._normalize_health(runtime.get("health")) or fallback_health
                    self._verify_home_ui(prof, states["tcp"][0], channel_health)
                    stability = self.collect_stability()
                    if stability["status"] != "pass":
                        raise StandError(
                            f"Профиль {prof}: обнаружены crash/ANR "
                            f"({stability['crash_count']} crash, {stability['anr_count']} ANR)"
                        )

                    def wait_new_events() -> list[dict[str, Any]] | None:
                        current = fetch_events()
                        if len(current) <= events_before:
                            return None
                        fresh_events = current[events_before:]
                        if not self._check_points_v2_events(prof, fresh_events, prev_profile=prev_prof):
                            return None
                        return fresh_events

                    new_events = self.wait(
                        wait_new_events,
                        f"Профиль {prof}: не доставлены события в /points/v2",
                    )
                    self._validate_points_v2_events(prof, new_events, prev_profile=prev_prof)
                    self.metrics["points_v2_events_total"] += len(new_events)

                    steps.append({
                        "profile": prof,
                        "tcp": {"policy": states["tcp"][0], "health": states["tcp"][1]},
                        "icmp": {"policy": states["icmp"][0], "health": states["icmp"][1]},
                        "channel_health": channel_health,
                        "points_v2_events": len(new_events),
                        "elapsed_s": round(time.monotonic() - step_start, 2),
                    })
                    prev_prof = prof
                except MatrixInterrupted:
                    raise
                except Exception:
                    self.metrics["failure_artifacts"] = self.collect_failure_artifacts(
                        "profile-matrix", step_label=f"{step_idx:02d}-{prof}",
                    )
                    raise
        finally:
            if center_url_configured:
                try:
                    self.debug.clear_center_url()
                except Exception as exc:
                    self.metrics["center_url_reset_error"] = str(exc)
            if reverse_port is not None:
                self._teardown_adb_reverse(reverse_port)
            if server is not None:
                try:
                    server.stop()
                except Exception as exc:
                    self.metrics["points_v2_stop_error"] = str(exc)
            try:
                self.net.reset()
            except Exception as exc:
                self.metrics["profile_matrix_reset_error"] = str(exc)

    def _diag_cursor(self) -> tuple[set[str], int]:
        rows = self.diag_rows()
        ts_set = {str(row["ts"]) for row in rows if row.get("ts") is not None}
        return ts_set, len(rows)

    def _fresh_diag_rows(self, before_ts: set[str], before_len: int) -> list[dict[str, Any]]:
        rows = self.diag_rows()
        if len(rows) >= before_len:
            return rows[before_len:]
        return [row for row in rows if str(row.get("ts")) not in before_ts]

    @staticmethod
    def _is_numeric(value: Any) -> bool:
        return not isinstance(value, bool) and isinstance(value, (int, float)) and math.isfinite(value)

    @staticmethod
    def _is_false_pass_probe(entry: dict[str, Any]) -> bool:
        fk = str(entry.get("failure_kind") or entry.get("failureKind") or "").strip().lower()
        if fk != "fast_reject":
            return False
        reach = str(
            entry.get("reachability")
            or entry.get("classification")
            or entry.get("outcome")
            or entry.get("verdict")
            or entry.get("result")
            or entry.get("status")
            or ""
        ).strip().lower()
        return reach == "pass" or entry.get("passed") is True or entry.get("is_pass") is True

    @classmethod
    def _ensure_no_fast_reject_as_pass(
        cls,
        *,
        scenario: str,
        runtime: dict[str, Any],
        fresh_rows: list[dict[str, Any]],
        fresh_points: list[dict[str, Any]] = (),
    ) -> int:
        counters: list[tuple[str, Any]] = []
        if "fast_reject_as_pass" in runtime:
            counters.append(("runtime.fast_reject_as_pass", runtime["fast_reject_as_pass"]))

        false_pass_sources: list[str] = []
        for row in fresh_rows:
            fields = row.get("fields") if isinstance(row.get("fields"), dict) else {}
            if "fast_reject_as_pass" in fields:
                counters.append(("diag_rows.fast_reject_as_pass", fields["fast_reject_as_pass"]))
            if cls._is_false_pass_probe(row) or (fields and cls._is_false_pass_probe(fields)):
                false_pass_sources.append(f"diag_rows({row.get('category')})")
            for list_key in ("probes", "samples", "events", "results", "cut", "pass"):
                items = fields.get(list_key)
                if isinstance(items, list):
                    for item in items:
                        if isinstance(item, dict) and cls._is_false_pass_probe(item):
                            false_pass_sources.append(f"diag_rows.{list_key}")

        for event in fresh_points:
            if isinstance(event, dict) and cls._is_false_pass_probe(event):
                false_pass_sources.append("points_v2")

        max_counter = 0
        for source_name, count in counters:
            if cls._is_numeric(count):
                if count > 0:
                    false_pass_sources.append(f"{source_name}={count}")
                    max_counter = max(max_counter, int(count))

        require(
            not false_pass_sources,
            f"Сценарий {scenario}: обнаружен ложный Pass на пробе с failure_kind=fast_reject ({', '.join(false_pass_sources)})",
        )
        return max_counter

    @staticmethod
    def _ensure_no_wallet_artifacts(scenario: str, fresh_rows: list[dict[str, Any]]) -> None:
        wallet_hits: list[str] = []
        for row in fresh_rows:
            category = str(row.get("category") or "").strip().lower()
            msg = str(row.get("msg") or "").strip().lower()
            if "wallet" in category or "wallet" in msg:
                wallet_hits.append(f"{category}:{msg}")
            fields = row.get("fields") if isinstance(row.get("fields"), dict) else {}
            for key in fields:
                if "wallet" in str(key).lower():
                    wallet_hits.append(f"field:{key}")
        require(
            not wallet_hits,
            f"Сценарий {scenario}: обнаружены устаревшие артефакты Wallet в diag.log ({', '.join(wallet_hits[:5])})",
        )

    @classmethod
    def _extract_channel_health(
        cls,
        runtime: dict[str, Any],
        round_fields: dict[str, Any] | None = None,
    ) -> str | None:
        overall = cls._normalize_health(runtime.get("health"))
        if overall is not None:
            return overall
        tcp_health = cls._extract_protocol_states(runtime, round_fields)["tcp"][1]
        if tcp_health is not None:
            return tcp_health
        if isinstance(round_fields, dict):
            return cls._normalize_health(round_fields.get("health"))
        return None

    @classmethod
    def _extract_aimd_snapshot(
        cls,
        runtime: dict[str, Any],
        fresh_rows: list[dict[str, Any]],
    ) -> dict[str, Any]:
        aimd = runtime.get("aimd") if isinstance(runtime.get("aimd"), dict) else {}
        pacer_rows = [
            row for row in fresh_rows
            if row.get("category") == "aimd" or row.get("msg") == "pacer_rate"
        ]
        latest_pacer_fields: dict[str, Any] = {}
        if pacer_rows:
            last = pacer_rows[-1]
            latest_pacer_fields = last.get("fields") if isinstance(last.get("fields"), dict) else last

        sources = (latest_pacer_fields, aimd, runtime)
        rates: dict[str, float] = {}
        for key in AIMD_LOAD_KEYS:
            for src in sources:
                if key in src and cls._is_numeric(src[key]):
                    rates[key] = float(src[key])
                    break

        backoff_count: int | None = None
        for src in (aimd, latest_pacer_fields):
            if "backoff_count" in src and cls._is_numeric(src["backoff_count"]):
                backoff_count = int(src["backoff_count"])
                break
        if backoff_count is None:
            for key in ("aimd_backoff_count", "backoff_count"):
                if key in runtime and cls._is_numeric(runtime[key]):
                    backoff_count = int(runtime[key])
                    break

        degradation_states = frozenset({
            "degraded",
            "backoff",
            "throttled",
            "reducing",
            "multiplicative_decrease",
            "aimd_dec",
        })
        degradation_keywords = ("degrad", "backoff", "throttl", "reduc", "decrease", "aimd_dec")

        def is_degradation_label(value: Any) -> bool:
            if not isinstance(value, str):
                return False
            label = value.strip().lower()
            if not label:
                return False
            return label in degradation_states or any(kw in label for kw in degradation_keywords)

        row_degraded = False
        seen_max_rates: dict[str, float] = {}
        for row in pacer_rows:
            fields = row.get("fields") if isinstance(row.get("fields"), dict) else row
            if row.get("degraded") is True or fields.get("degraded") is True:
                row_degraded = True
            row_backoff = fields.get("backoff_count", row.get("backoff_count"))
            if cls._is_numeric(row_backoff) and int(row_backoff) > 0:
                row_degraded = True
            for key in ("reason", "event", "action", "state"):
                if is_degradation_label(fields.get(key)) or is_degradation_label(row.get(key)):
                    row_degraded = True
            for key in AIMD_LOAD_KEYS:
                if key in fields and cls._is_numeric(fields[key]):
                    val = float(fields[key])
                    if key in seen_max_rates and val < seen_max_rates[key]:
                        row_degraded = True
                    else:
                        seen_max_rates[key] = max(seen_max_rates.get(key, val), val)

        state_str = str(
            latest_pacer_fields.get("reason")
            or aimd.get("state")
            or aimd.get("event")
            or aimd.get("action")
            or latest_pacer_fields.get("state")
            or latest_pacer_fields.get("event")
            or latest_pacer_fields.get("action")
            or ""
        ).strip().lower()
        aimd_degraded = (
            aimd.get("degraded") is True
            or is_degradation_label(state_str)
            or row_degraded
        )
        return {
            "rates": rates,
            "backoff_count": backoff_count,
            "aimd_degraded": aimd_degraded,
            "state": state_str,
        }

    @staticmethod
    def _find_load_reduction(
        before_rates: dict[str, float],
        after_rates: dict[str, float],
    ) -> dict[str, Any] | None:
        for key in AIMD_LOAD_KEYS:
            if key in before_rates and key in after_rates and after_rates[key] < before_rates[key]:
                return {"metric": key, "before": before_rates[key], "after": after_rates[key]}
        return None

    def pps_pacer(self, *, pressure_options: CgnatCapOptions | None = None) -> None:
        step_label = "setup"
        try:
            self.clear_conflict()
            diag_ts, diag_len = self._diag_cursor()
            self.profile("yota-rst", "off")
            step_label = "yota-rst-pps"

            def pacer_active() -> dict[str, Any] | None:
                runtime = self.diagnostics()
                fresh = self._fresh_diag_rows(diag_ts, diag_len)
                pacer_rows = [row for row in fresh if row.get("msg") == "pacer_rate"]
                if not pacer_rows:
                    return None
                return {"runtime": runtime, "fresh_rows": fresh, "pacer_rows": pacer_rows}

            active = self.wait(
                pacer_active,
                "Сценарий pps-pacer: отсутствуют события pacer_rate в diag.log под yota-rst",
            )
            self._ensure_no_wallet_artifacts("pps-pacer", active["fresh_rows"])
            self._ensure_no_fast_reject_as_pass(
                scenario="pps-pacer",
                runtime=active["runtime"],
                fresh_rows=active["fresh_rows"],
            )
            for row in active["pacer_rows"]:
                fields = row.get("fields") if isinstance(row.get("fields"), dict) else {}
                max_rate = fields.get("max_rate")
                if self._is_numeric(max_rate):
                    require(
                        0 < float(max_rate) <= PPS_MAX_RATE_CEILING,
                        f"Сценарий pps-pacer: max_rate={max_rate!r} вне допустимого (0, {PPS_MAX_RATE_CEILING}]",
                    )

            before_aimd = self._extract_aimd_snapshot(active["runtime"], active["fresh_rows"])
            require(
                bool(before_aimd["rates"]),
                "Сценарий pps-pacer: не удалось зафиксировать исходный темп PPS/AIMD",
            )
            self.metrics["aimd_before"] = before_aimd

            step_label = "aimd-pressure"
            pressure_ts, pressure_len = self._diag_cursor()
            self.profile("cgnat-cap", "off", cgnat_cap=pressure_options or DEFAULT_CGNAT_PRESSURE)

            last_aimd_error: str | None = None

            def aimd_reacted() -> dict[str, Any] | None:
                nonlocal last_aimd_error
                runtime = self.diagnostics()
                fresh_rows = self._fresh_diag_rows(pressure_ts, pressure_len)
                fresh_rounds = [
                    row for row in fresh_rows
                    if row.get("category") == "phase" and row.get("msg") == ROUND_MESSAGE
                ]
                latest_round_fields = fresh_rounds[-1].get("fields") if fresh_rounds else None
                channel_health = self._extract_channel_health(runtime, latest_round_fields)
                after_aimd = self._extract_aimd_snapshot(runtime, fresh_rows)
                backoff_increased = (
                    after_aimd["backoff_count"] is not None
                    and after_aimd["backoff_count"] > (before_aimd["backoff_count"] or 0)
                )
                degraded = channel_health == "Degraded" or after_aimd["aimd_degraded"] or backoff_increased
                if not degraded:
                    last_aimd_error = "Сценарий pps-pacer: не зафиксирована деградация канала или aimd_dec"
                    return None
                reduction = self._find_load_reduction(before_aimd["rates"], after_aimd["rates"])
                if reduction is None:
                    last_aimd_error = (
                        f"Сценарий pps-pacer: AIMD не снизил темп "
                        f"(before={before_aimd['rates']}, after={after_aimd['rates']})"
                    )
                    return None
                return {
                    "runtime": runtime,
                    "after_aimd": after_aimd,
                    "reduction": reduction,
                    "channel_health": channel_health,
                }

            try:
                backoff = self.wait(
                    aimd_reacted,
                    "Сценарий pps-pacer: AIMD не отреагировал на давление cgnat-cap",
                )
            except StandError as exc:
                if last_aimd_error:
                    raise StandError(last_aimd_error) from exc
                raise

            self.metrics["aimd_after"] = backoff["after_aimd"]
            self.metrics["aimd_reduction"] = backoff["reduction"]
            work_status = backoff["runtime"].get("work_status")
            require(
                work_status == "RUNNING",
                f"Сценарий pps-pacer: приложение ушло в паузу при деградации (work_status={work_status!r})",
            )

            step_label = "aimd-recovery"
            recovery_rounds_before = self.cursor()
            recovery_diag_ts, recovery_diag_len = self._diag_cursor()
            self.profile("cgnat-cap", "off")

            last_recovery_error: str | None = None

            def recovered() -> dict[str, Any] | None:
                nonlocal last_recovery_error
                runtime = self.diagnostics()
                if runtime.get("network_conflict") != "NONE":
                    last_recovery_error = (
                        f"Сценарий pps-pacer: конфликт сети при восстановлении ({runtime.get('network_conflict')})"
                    )
                    return None
                if runtime.get("work_status") != "RUNNING":
                    last_recovery_error = (
                        f"Сценарий pps-pacer: приложение ушло в паузу после восстановления "
                        f"(work_status={runtime.get('work_status')!r})"
                    )
                    return None
                fresh_rounds = [
                    row for row in self.rounds()
                    if row["ts"] not in recovery_rounds_before and not row.get("fields", {}).get("blocked_by")
                ]
                fresh_rows = self._fresh_diag_rows(recovery_diag_ts, recovery_diag_len)
                latest_fields = fresh_rounds[-1].get("fields") if fresh_rounds else None
                channel_health = self._extract_channel_health(runtime, latest_fields)
                if channel_health != "Healthy":
                    last_recovery_error = (
                        f"Сценарий pps-pacer: канал не восстановился до Healthy (health={channel_health!r})"
                    )
                    return None
                if not fresh_rounds and not any(
                    row.get("msg") == "pacer_rate" or row.get("category") in {"phase", "aimd"}
                    for row in fresh_rows
                ):
                    last_recovery_error = "Сценарий pps-pacer: промер/пейсер не продолжили работу после восстановления"
                    return None
                return {"runtime": runtime, "health": channel_health, "fresh_rounds": len(fresh_rounds)}

            try:
                rec = self.wait(
                    recovered,
                    "Сценарий pps-pacer: канал не восстановился после ослабления давления",
                )
            except StandError as exc:
                if last_recovery_error:
                    raise StandError(last_recovery_error) from exc
                raise

            self.metrics["recovery_health"] = rec["health"]
            self.metrics["recovery_work_status"] = rec["runtime"].get("work_status")

            step_label = "stability"
            stability = self.collect_stability()
            self.metrics["stability"] = stability
            if stability["status"] != "pass":
                raise StandError(
                    f"Сценарий pps-pacer: обнаружены crash/ANR "
                    f"({stability['crash_count']} crash, {stability['anr_count']} ANR)"
                )
        except MatrixInterrupted:
            raise
        except Exception:
            self.metrics["failure_artifacts"] = self.collect_failure_artifacts(
                "pps-pacer", step_label=step_label,
            )
            raise
        finally:
            try:
                self.net.reset()
            except Exception as exc:
                self.metrics["pps_pacer_reset_error"] = str(exc)

    def frame_discard(self) -> None:
        step_label = "setup"
        try:
            self.baseline()
            before_soft = self.cursor()
            self.profile("soft", "off")
            self.phase("SOFT", before_soft, nudge=True)

            step_label = "filtered-to-off"
            diag_ts, diag_len = self._diag_cursor()
            before_off = self.cursor()
            self.profile("off", "off")
            self.phase("OFF", before_off, nudge=True)

            def discard_observed() -> dict[str, Any] | None:
                fresh = self._fresh_diag_rows(diag_ts, diag_len)
                discards = [
                    row for row in fresh
                    if row.get("category") == "phase" and row.get("msg") == "frame_discard"
                ]
                if not discards:
                    return None
                return {"fresh": fresh, "discards": discards}

            res = self.wait(
                discard_observed,
                "Сценарий frame-discard: не зафиксировано событие frame_discard при переходе filtered → off",
            )
            discards = res["discards"]
            policy_discards = [
                row for row in discards
                if str((row.get("fields") or {}).get("reason") or "").strip().lower() == "policy_changed"
            ]
            require(
                bool(policy_discards),
                "Сценарий frame-discard: среди событий frame_discard отсутствует reason=policy_changed",
            )
            last_discard_idx = max(
                idx for idx, row in enumerate(res["fresh"])
                if row.get("msg") == "frame_discard"
            )
            leaked_commits = [
                row for row in res["fresh"][last_discard_idx + 1:]
                if row.get("category") == "phase" and row.get("msg") == "frame_commit"
            ]
            require(
                not leaked_commits,
                f"Сценарий frame-discard: обнаружен frame_commit после сброса рамки в OFF ({len(leaked_commits)})",
            )
            self.metrics["frame_discards"] = [row.get("fields") or {} for row in policy_discards]
            self.metrics["leaked_commits"] = len(leaked_commits)

            step_label = "stability"
            stability = self.collect_stability()
            self.metrics["stability"] = stability
            if stability["status"] != "pass":
                raise StandError(
                    f"Сценарий frame-discard: обнаружены crash/ANR "
                    f"({stability['crash_count']} crash, {stability['anr_count']} ANR)"
                )
        except MatrixInterrupted:
            raise
        except Exception:
            self.metrics["failure_artifacts"] = self.collect_failure_artifacts(
                "frame-discard", step_label=step_label,
            )
            raise
        finally:
            try:
                self.net.reset()
            except Exception as exc:
                self.metrics["frame_discard_reset_error"] = str(exc)

    def sync_overhead(self) -> None:
        step_label = "inspect-sync-steps"
        try:
            self.baseline("on")
            rows = self.diag_rows()
            sync_rows = [
                row for row in rows
                if row.get("category") == "sync" and row.get("msg") == "sync_step"
            ]
            self.metrics["sync_steps_total"] = len(sync_rows)
            require(
                bool(sync_rows),
                "Сценарий sync-overhead: в diag.log отсутствуют события sync_step",
            )

            last_normal_tasks_count = 0
            empty_outbox_posts = 0
            rejected_total = 0
            census_only_steps = 0

            for row in sync_rows:
                fields = row.get("fields") if isinstance(row.get("fields"), dict) else {}
                step = str(fields.get("step") or "").strip().lower()
                mode = str(fields.get("mode") or "").strip().lower()
                rejected = fields.get("rejected") or 0
                if self._is_numeric(rejected) and int(rejected) > 0:
                    rejected_total += int(rejected)
                if step == "observations":
                    accepted = int(fields.get("accepted") or 0)
                    dedup = int(fields.get("deduplicated") or 0)
                    outbox_count = int(fields.get("outbox_count") or 0)
                    if accepted == 0 and dedup == 0 and outbox_count == 0:
                        empty_outbox_posts += 1
                elif step == "tasks":
                    tasks_count = int(fields.get("node_tasks_count") or 0)
                    if mode == "normal":
                        last_normal_tasks_count = max(last_normal_tasks_count, tasks_count)
                    elif mode == "census_only":
                        census_only_steps += 1
                        if last_normal_tasks_count > 0:
                            require(
                                tasks_count > 0,
                                "Сценарий sync-overhead: census_only обнулил запас recon-задач в node_tasks",
                            )

            require(
                rejected_total == 0,
                f"Сценарий sync-overhead: обнаружены rejected наблюдения ({rejected_total})",
            )
            require(
                empty_outbox_posts == 0,
                f"Сценарий sync-overhead: обнаружены пустые POST /nodes/v1/observations при пустом outbox ({empty_outbox_posts})",
            )

            step_label = "off-phase-quiet"
            off_ts, off_len = self._diag_cursor()
            before_off = self.cursor()
            self.profile("off", "on")
            self.phase("OFF", before_off, nudge=True)
            fresh_off_sync = [
                row for row in self._fresh_diag_rows(off_ts, off_len)
                if row.get("category") == "sync" and row.get("msg") == "sync_step"
            ]
            off_census_polls = [
                row for row in fresh_off_sync
                if str((row.get("fields") or {}).get("mode") or "").strip().lower() == "census_only"
            ]
            off_empty_observations = [
                row for row in fresh_off_sync
                if str((row.get("fields") or {}).get("step") or "").strip().lower() == "observations"
                and int((row.get("fields") or {}).get("accepted") or 0) == 0
                and int((row.get("fields") or {}).get("deduplicated") or 0) == 0
                and int((row.get("fields") or {}).get("outbox_count") or 0) == 0
            ]
            off_unexpected_tasks = [
                row for row in fresh_off_sync
                if str((row.get("fields") or {}).get("step") or "").strip().lower() == "tasks"
                and str((row.get("fields") or {}).get("trigger_reason") or "").strip().lower() != "off_heartbeat"
            ]
            require(
                not off_census_polls,
                f"Сценарий sync-overhead: обнаружен census_only поллинг в фазе OFF ({len(off_census_polls)})",
            )
            require(
                not off_empty_observations,
                f"Сценарий sync-overhead: обнаружен пустой POST /nodes/v1/observations в фазе OFF ({len(off_empty_observations)})",
            )
            require(
                not off_unexpected_tasks,
                f"Сценарий sync-overhead: обнаружен лишний запрос /nodes/v1/tasks в фазе OFF ({len(off_unexpected_tasks)})",
            )
            self.metrics["census_only_steps"] = census_only_steps
            self.metrics["off_census_polls"] = len(off_census_polls)
            self.metrics["off_empty_observations"] = len(off_empty_observations)
            self.metrics["off_unexpected_tasks"] = len(off_unexpected_tasks)

            step_label = "stability"
            stability = self.collect_stability()
            self.metrics["stability"] = stability
            if stability["status"] != "pass":
                raise StandError(
                    f"Сценарий sync-overhead: обнаружены crash/ANR "
                    f"({stability['crash_count']} crash, {stability['anr_count']} ANR)"
                )
        except MatrixInterrupted:
            raise
        except Exception:
            self.metrics["failure_artifacts"] = self.collect_failure_artifacts(
                "sync-overhead", step_label=step_label,
            )
            raise
        finally:
            try:
                self.net.reset()
            except Exception as exc:
                self.metrics["sync_overhead_reset_error"] = str(exc)

    def store_v5_migration(self) -> None:
        step_label = "inspect-store"
        try:
            self.diagnostics()
            snapshot = self.metrics.get("last_diagnostics") or {}
            storage = snapshot.get("storage") if isinstance(snapshot.get("storage"), dict) else {}
            db_files = storage.get("db_files") if isinstance(storage.get("db_files"), list) else []
            self.metrics["db_files"] = db_files
            require(
                any(str(name) == "rumap.db" for name in db_files),
                f"Сценарий store-v5-migration: rumap.db отсутствует в storage.db_files ({db_files})",
            )

            tables_raw = self.shell(
                "run-as", PACKAGE, "sqlite3", "no_backup/rumap.db",
                "SELECT name FROM sqlite_master WHERE type='table';",
            )
            tables = {line.strip() for line in tables_raw.splitlines() if line.strip()}
            self.metrics["tables"] = sorted(tables)
            missing = sorted(STORE_V6_REQUIRED_TABLES - tables)
            require(
                not missing,
                f"Сценарий store-v5-migration: в rumap.db отсутствуют таблицы v6: {', '.join(missing)}",
            )
            legacy_left = sorted(STORE_V6_FORBIDDEN_LEGACY_TABLES & tables)
            require(
                not legacy_left,
                f"Сценарий store-v5-migration: в rumap.db остались legacy-таблицы v5: {', '.join(legacy_left)}",
            )

            schema_ver = self.shell(
                "run-as", PACKAGE, "sqlite3", "no_backup/rumap.db",
                "SELECT value FROM store_meta WHERE key='schema_version';",
            ).strip()
            self.metrics["schema_version"] = schema_ver
            require(
                schema_ver == "6",
                f"Сценарий store-v5-migration: ожидалась schema_version=6, получено {schema_ver!r}",
            )

            migration_rows = [
                row for row in self.diag_rows()
                if row.get("category") == "store" and row.get("msg") == "store_migration"
            ]
            if migration_rows:
                last_mig = migration_rows[-1].get("fields") or {}
                self.metrics["store_migration"] = last_mig
                require(
                    str(last_mig.get("to_version")) == "6",
                    f"Сценарий store-v5-migration: store_migration.to_version={last_mig.get('to_version')!r}, ожидалось '6'",
                )

            step_label = "stability"
            stability = self.collect_stability()
            self.metrics["stability"] = stability
            if stability["status"] != "pass":
                raise StandError(
                    f"Сценарий store-v5-migration: обнаружены crash/ANR "
                    f"({stability['crash_count']} crash, {stability['anr_count']} ANR)"
                )
        except MatrixInterrupted:
            raise
        except Exception:
            self.metrics["failure_artifacts"] = self.collect_failure_artifacts(
                "store-v5-migration", step_label=step_label,
            )
            raise

    def disconnect(self, client: str) -> dict:
        status = self.vpn.status(client)
        if status.installed:
            status = self.vpn.disconnect(client)
            require(not status.vpn_active, f"{client}: VPN остался активен")
        return status.to_dict()

    def reset_network(self) -> dict:
        status = self.net.reset()
        require(status.profile == "off" and status.wifi_enabled, "net reset не снял БС или не включил Wi-Fi")
        require(not status.tspu_sim.running, "net reset не остановил tspu-sim")
        require(not status.nat_rules, "net reset не очистил NAT-правила БС")
        return status.to_dict()

    def stop(self) -> dict:
        self.adapter.stop()
        status = self.adapter.status()
        require(status.state == "stopped" and not status.details.get("tunnel_alive"), "Эмулятор или ADB-туннель остался активен")
        return status.to_dict()

    def collect_stability(self) -> dict:
        try:
            log = self.adapter.collect_logs(package=PACKAGE)
            self.log_line_count = log.details.get("line_count")
            for anomaly in (*log.crashes, *log.anrs):
                self.log_anomalies[(anomaly.kind, anomaly.summary, *anomaly.lines)] = anomaly
        except Exception as exc:
            self.log_errors.append(str(exc))
        crashes = [item.to_dict() for item in self.log_anomalies.values() if item.kind == "crash"]
        anrs = [item.to_dict() for item in self.log_anomalies.values() if item.kind == "anr"]
        return {
            "status": "fail" if crashes or anrs or self.log_errors else "pass",
            "crash_count": len(crashes), "anr_count": len(anrs), "crashes": crashes, "anrs": anrs,
            "line_count": self.log_line_count, "errors": self.log_errors,
        }

    def start_app(self) -> None:
        self.adapter.launch(PACKAGE)
        self.shell("input", "keyevent", "KEYCODE_WAKEUP")
        self.shell("wm", "dismiss-keyguard")

        def ready() -> bool:
            runtime = self.diagnostics()
            return runtime.get("runtime_present", False)

        self.wait(ready, "Сервис приложения не запустился", timeout=30)
        runtime = self.diagnostics()
        if runtime.get("battery_onboarding_required"):
            self.tap_any("Продолжить", "Настроить позже")
        if self.diagnostics().get("region_onboarding_required"):
            self.tap_any(*REGION_SEARCH_LABELS)
            self.type_text("RU-MOW")
            self.press("BACK")
            self.tap("Москва")
        self.debug.navigate("home")
        roaming = self.ui_element(self.screen(), "Разрешить в роуминге")
        if roaming:
            self.tap_at(roaming)
        if self.diagnostics().get("work_status") != "RUNNING":
            self.tap_any(*START_LABELS)
        self.wait(
            lambda: self.diagnostics().get("work_status") == "RUNNING", "Наблюдение не запустилось", timeout=30,
        )
        self.wait(self.rounds, "diaglog не содержит раунды проверки ориентиров")


def run_bs_matrix(
    adapter: AndroidKvmAdapter,
    *,
    apk: Path,
    scenarios: list[str] | None = None,
    subscription_url: str | None = None,
    allow_ips: list[str] | None = None,
    phase_timeout: float = 90,
    manual_target: str = "ya.ru",
    artifacts_dir: Path | None = None,
    points_v2_url: str | None = None,
) -> dict:
    selected = [name for name in ALL_SCENARIOS if name in scenarios] if scenarios else list(SCENARIOS)
    if scenarios and set(scenarios) - set(ALL_SCENARIOS):
        raise StandError("Неизвестный сценарий БС")
    require(apk.is_file(), f"APK не найден: {apk}")
    require(0 < phase_timeout < 720, "Таймаут фазы должен быть больше 0 и меньше 720 секунд")
    with apk.open("rb") as artifact:
        digest = hashlib.file_digest(artifact, "sha256").hexdigest()
    matrix = Matrix(
        adapter, subscription_url=subscription_url, allow_ips=allow_ips or [],
        phase_timeout=phase_timeout, manual_target=manual_target,
        artifacts_dir=artifacts_dir, points_v2_url=points_v2_url,
    )
    results = {name: {"status": "skipped", "reason": "Сценарий не запущен"} for name in selected}
    report: dict[str, Any] = {
        "apk": str(apk), "apk_sha256": digest, "package": PACKAGE,
        "stand": adapter.config.ssh_host, "device": adapter.config.local_serial,
        "scenarios": results, "cleanup": {},
    }
    phase = "stand"
    interrupted = None
    cleaning = False
    started = False
    starting = False
    online = False

    def on_signal(signum: int, _frame: Any) -> None:
        nonlocal interrupted
        if interrupted is None:
            interrupted = signum
            if not (cleaning or starting):
                raise MatrixInterrupted(signum)

    def cleanup(name: str, action: Callable[[], Any]) -> bool:
        try:
            report["cleanup"][name] = {"status": "pass", "details": action()}
            return True
        except Exception as exc:
            report["cleanup"][name] = {"status": "fail", "reason": str(exc)}
            return False

    previous = {signum: signal.signal(signum, on_signal) for signum in (signal.SIGINT, signal.SIGTERM)}
    try:
        started = starting = True
        try:
            adapter.start()
            online = True
        finally:
            starting = False
        if interrupted:
            raise MatrixInterrupted(interrupted)
        adapter.collect_logs(clear=True)
        report["install"] = adapter.install(apk).to_dict()
        matrix.start_app()
        report["setup_metrics"] = matrix.metrics
        for phase in selected:
            matrix.metrics = {}
            start = time.monotonic()
            entry = results[phase]
            try:
                getattr(matrix, phase.replace("-", "_"))()
                entry.update(status="pass")
                entry.pop("reason", None)
            except ScenarioSkipped as exc:
                entry.update(status="skipped", reason=str(exc))
            except MatrixInterrupted:
                entry.update(status="fail", reason="Прерван сигналом")
                raise
            except Exception as exc:
                artifacts = matrix.metrics.pop("failure_artifacts", None)
                if artifacts is None:
                    artifacts = matrix.collect_failure_artifacts(phase)
                entry.update(status="fail", reason=str(exc), failure_artifacts=artifacts)
            finally:
                entry.update(metrics=matrix.metrics, elapsed_s=round(time.monotonic() - start, 2))
            matrix.collect_stability()
            if phase == "doze-resume" and matrix.idle_forced:
                if not cleanup("after_doze_resume", matrix.leave_idle):
                    break
            if phase.startswith("koala-") or phase == "happ":
                client = "koala" if phase.startswith("koala-") else "happ"
                if not cleanup(f"after_{phase}", lambda: matrix.disconnect(client)):
                    break
    except MatrixInterrupted:
        if phase == "stand":
            report["error"] = "Подготовка стенда прервана сигналом"
    except Exception as exc:
        report["error"] = str(exc)
        report["setup_metrics"] = matrix.metrics
    finally:
        cleaning = True
        try:
            if online:
                if matrix.idle_forced:
                    cleanup("deviceidle_unforce", matrix.leave_idle)
                for client in ("koala", "happ"):
                    cleanup(f"vpn_disconnect_{client}", lambda client=client: matrix.disconnect(client))
                cleanup("net_reset", matrix.reset_network)
                report["stability"] = matrix.collect_stability()
            if matrix.temporary:
                cleanup("temporary_user", matrix.temporary.delete)
            if started:
                cleanup("stop", matrix.stop)
        finally:
            for signum, handler in previous.items():
                signal.signal(signum, handler)

    if matrix.url:
        def redact(value: Any) -> Any:
            if isinstance(value, str):
                return value.replace(matrix.url, "[subscription]").replace(quote(matrix.url, safe=""), "[subscription]")
            if isinstance(value, dict):
                return {key: redact(item) for key, item in value.items()}
            if isinstance(value, (list, tuple)):
                return [redact(item) for item in value]
            return value

        report = redact(report)

    statuses = [row["status"] for row in results.values()]
    failed = (
        "error" in report or "fail" in statuses or report.get("stability", {}).get("status") != "pass"
        or any(row["status"] == "fail" for row in report["cleanup"].values())
    )
    report["verdict"] = "fail" if failed or interrupted else ("pass" if "pass" in statuses else "skipped")
    report["exit_code"] = 128 + interrupted if interrupted else (2 if failed else 0)
    if interrupted:
        report["signal"] = signal.Signals(interrupted).name
    return report
