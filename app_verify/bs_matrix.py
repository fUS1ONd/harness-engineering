"""Матрица живых сценариев БС для debug-сборки rumap-android."""

from __future__ import annotations

import hashlib
import inspect
import ipaddress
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
    "cellular-phases", "wifi-cellular", "wifi-toggle", "manual-check",
    "koala-accept-all", "koala-excluded", "doze-resume", "cold-start", "happ",
)
PRERELEASE_SCENARIOS = ("profile-matrix", "calibration-yota-rst", "calibration-cgnat-cap")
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
RECHECK = "Проверить статус сети"
HOME_RECHECK = "Проверить снова"
ROUND_MESSAGE = "раунд проверки ориентиров"
MANUAL_CLASSES = ("Широкая", "Точечная", "Нет в белых списках")
MANUAL_ERRORS = (
    "наблюдение не запущено",
    "Не удалось запустить ручную проверку",
    "резолв доменов разрешён только через честный Wi-Fi",
    "Достигнут временный лимит проверок",
    "Режим сети изменился во время проверки",
    "Время ожидания проверки истекло",
)
MANUAL_ATTEMPTS = 4
MANUAL_IN_PROGRESS_LABELS = ("Проверяем…", "Отменить")
MANUAL_IN_PROGRESS_TIMEOUT_S = 330.0
MANUAL_RETAP_INTERVAL_S = 6.0
MANUAL_MAX_SUBMIT_TAPS = 3
START = "Запустить"
STOP_CALIBRATION = "Остановить"
CALIBRATION_START_LABELS = ("Подобрать скорость", "Запустить калибровку", "Повторить")
_CALIBRATION_RUNNING_STATES = frozenset({"running", "in_progress", "active", "started"})
_CALIBRATION_OUTCOME_ALIASES = {
    "ceilingreached": "CeilingReached",
    "thresholdfound": "ThresholdFound",
    "failed": "Failed",
    "aborted": "Aborted",
    "cancelled": "Cancelled",
    "canceled": "Cancelled",
}
AIMD_LOAD_KEYS = ("effective_cap", "current_rate", "rate", "pacing_rps", "concurrency", "tcp_cap")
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


def is_domain_target(target: str) -> bool:
    try:
        ipaddress.ip_network(target.strip(), strict=False)
        return False
    except ValueError:
        return True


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
        """Ручной recheck обходит 30-секундный дебаунс OFF-фазы; жмём не чаще NUDGE_INTERVAL_S."""
        now = time.monotonic()
        if self.last_nudge_at is not None and now - self.last_nudge_at < NUDGE_INTERVAL_S:
            return False
        self.last_nudge_at = now
        position = self.ui_element(self.screen(), RECHECK)
        if position is None:
            self.debug.navigate("check")
            position = self.ui_element(self.screen(), RECHECK)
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
                self.debug.navigate("check")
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
        self.tap(RECHECK)
        self.last_nudge_at = time.monotonic()
        self.metrics["recheck_button"] = RECHECK

    def clear_conflict(self) -> None:
        runtime = self.diagnostics()
        conflict = runtime.get("network_conflict")
        if conflict in (None, "NONE"):
            return
        self.metrics.setdefault("cleared_conflicts", []).append(conflict)
        self.debug.navigate("home")
        self.tap(HOME_RECHECK)
        self.wait(
            lambda: self.diagnostics().get("network_conflict") == "NONE",
            f"«{HOME_RECHECK}» не снял конфликт {conflict}",
        )

    def baseline(self, wifi: str = "off") -> None:
        self.profile("off", wifi)
        self.clear_conflict()
        before = self.cursor()
        self.debug.navigate("check")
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

    def manual_allowed(self) -> bool:
        runtime = self.diagnostics()
        if not (
            runtime.get("work_status") == "RUNNING" and runtime.get("phase") in ("SOFT", "HARD")
            and runtime.get("network_conflict") == "NONE"
        ):
            return False
        tree = self.screen()
        return self.ui_element(tree, RECHECK) is None and self.ui_element(tree, "Проверить") is not None

    def manual_outcome_from_tree(self, tree: str) -> tuple[str, str] | None:
        if f'text="{self.manual_target}"' in tree:
            label = next((label for label in MANUAL_CLASSES if f'text="{label}"' in tree), None)
            if label:
                return "result", label
        error = next((line for line in tree.splitlines() if any(marker in line for marker in MANUAL_ERRORS)), None)
        if error:
            match = re.search(r'text=("(?:[^"\\]|\\.)*")', error)
            return "error", json.loads(match.group(1)) if match else error
        return None

    def manual_outcome(self) -> tuple[str, str] | None:
        return self.manual_outcome_from_tree(self.screen())

    def wait_manual_outcome(self) -> tuple[str, str]:
        base_timeout = self.phase_timeout
        progress_timeout = max(base_timeout, MANUAL_IN_PROGRESS_TIMEOUT_S) if base_timeout >= 30 else base_timeout
        retap_interval = min(MANUAL_RETAP_INTERVAL_S, base_timeout / 3)
        started_at = time.monotonic()
        last_tap_at = started_at
        submit_taps = 1
        seen_progress = False
        while True:
            tree = self.screen()
            outcome = self.manual_outcome_from_tree(tree)
            if outcome is not None:
                return outcome
            if any(f'text="{label}"' in tree for label in MANUAL_IN_PROGRESS_LABELS):
                seen_progress = True
            now = time.monotonic()
            deadline = started_at + (progress_timeout if seen_progress else base_timeout)
            if now >= deadline:
                raise StandError(f"Нет завершённого результата ручной проверки {self.manual_target}")
            if not seen_progress and submit_taps < MANUAL_MAX_SUBMIT_TAPS and now - last_tap_at >= retap_interval:
                position = self.ui_element(tree, "Проверить")
                if position is not None:
                    self.tap_at(position)
                    submit_taps += 1
                    last_tap_at = time.monotonic()
                    self.metrics["manual_submit_retaps"] = self.metrics.get("manual_submit_retaps", 0) + 1
            remaining = max(0.0, deadline - time.monotonic())
            step = min(2.0, remaining)
            if not seen_progress and submit_taps < MANUAL_MAX_SUBMIT_TAPS:
                step = min(step, max(0.0, retap_interval - (time.monotonic() - last_tap_at)))
            time.sleep(step)

    def stop_calibration_if_running(self) -> bool:
        """Останавливает фоновую автокалибровку, если она временно поставила orchestrator на паузу."""
        self.debug.navigate("calibration")
        try:
            position = self.ui_element(self.screen(), STOP_CALIBRATION)
            if position is None:
                return False
            self.tap_at(position)
            self.metrics["stopped_calibration"] = self.metrics.get("stopped_calibration", 0) + 1
            return True
        finally:
            self.debug.navigate("check")

    def manual_check(self) -> None:
        wifi = "on" if is_domain_target(self.manual_target) else "off"
        self.metrics["manual_wifi"] = wifi
        self.baseline(wifi)
        before = self.cursor()
        self.profile("soft", wifi)
        self.recheck()
        self.phase("SOFT", before, nudge=True)
        self.stop_calibration_if_running()
        self.debug.navigate("check")
        self.wait(self.manual_allowed, "Ручная проверка не стала доступна в фазе SOFT")
        self.tap("77.73.236.0/24, IP или домен")
        self.type_text(self.manual_target)
        self.press("BACK")
        errors = []
        for attempt in range(1, MANUAL_ATTEMPTS + 1):
            self.wait(self.manual_allowed, "Ручная проверка не стала доступна в фазе SOFT")
            if f'text="{self.manual_target}"' not in self.screen():
                self.tap("77.73.236.0/24, IP или домен")
                self.type_text(self.manual_target)
                self.press("BACK")
            self.metrics["manual_attempts"] = attempt
            self.tap("Проверить")
            if attempt > 1:
                time.sleep(min(1.0, self.phase_timeout))
            kind, value = self.wait_manual_outcome()
            if kind == "result":
                self.metrics["manual_result"] = {"target": self.manual_target, "class": value}
                return
            errors.append({"attempt": attempt, "error": value, "diag_tail": self.diag_tail()})
            self.metrics["manual_errors"] = errors
            if attempt < MANUAL_ATTEMPTS:
                if "наблюдение не запущено" in value:
                    before = self.cursor()
                    self.stop_calibration_if_running()
                    self.phase("SOFT", before, nudge=True)
                elif self.diagnostics().get("phase") != "SOFT":
                    before = self.cursor()
                    self.phase("SOFT", before, nudge=True)
        raise StandError(f"Ручная проверка {self.manual_target} вернула ошибку: {errors[-1]['error']}")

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
        self.debug.navigate("check")

        def conflict() -> str | None:
            runtime = self.diagnostics()
            value = runtime.get("network_conflict")
            if value in VPN_CONFLICTS and runtime.get("vpn_active"):
                return value
            return None

        code = self.wait(conflict, "Приложение не зафиксировало VPN_BLOCKED или VPN_LEAK")
        self.metrics["conflict"] = code
        self.require_visible("Настройки VPN")
        fresh = [row for row in self.rounds() if row["ts"] not in before]
        self.metrics["rounds"] = fresh[-5:]
        blocked = [row for row in fresh if row["fields"].get("blocked_by") == f"network_conflict:{code}"]
        self.metrics["blocked_round"] = blocked[-1] if blocked else None

    def require_visible(self, label: str) -> None:
        self.wait(lambda: self.ui_element(self.screen(), label), f"На экране нет «{label}»", timeout=20)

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
            self.tap(START)
            self.metrics["start_button"] = START
            self.wait(lambda: self.diagnostics().get("work_status") == "RUNNING", "Наблюдение не запустилось после «Запустить»", timeout=30)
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
        self.debug.navigate("check")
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
                        self.debug.navigate("check")
                        if self.ui_element(self.screen(), RECHECK) is not None:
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
    def _normalize_calibration_outcome(value: Any) -> str | None:
        if not isinstance(value, str):
            return None
        stripped = value.strip()
        if not stripped:
            return None
        compact = re.sub(r"[\s_-]+", "", stripped).lower()
        return _CALIBRATION_OUTCOME_ALIASES.get(compact, stripped)

    @staticmethod
    def _is_calibration_running(runtime: dict[str, Any]) -> bool:
        cal = runtime.get("calibration")
        if isinstance(cal, dict):
            if cal.get("running") is True:
                return True
            state = str(cal.get("status") or cal.get("state") or "").strip().lower()
            if state in _CALIBRATION_RUNNING_STATES:
                return True
        if runtime.get("calibration_running") is True:
            return True
        top_state = str(runtime.get("calibration_status") or "").strip().lower()
        return top_state in _CALIBRATION_RUNNING_STATES

    @classmethod
    def _extract_calibration_state(
        cls,
        runtime: dict[str, Any],
        cal_rows: list[dict[str, Any]],
    ) -> dict[str, Any]:
        cal = runtime.get("calibration") if isinstance(runtime.get("calibration"), dict) else {}
        outcome = cls._normalize_calibration_outcome(
            cal.get("outcome")
            or cal.get("calibration_outcome")
            or cal.get("result")
            or runtime.get("calibration_outcome")
        )
        load_profile = (
            cal.get("load_profile")
            or cal.get("loadProfile")
            or runtime.get("load_profile")
            or runtime.get("loadProfile")
        )
        fast_reject_as_pass = (
            cal["fast_reject_as_pass"]
            if "fast_reject_as_pass" in cal
            else runtime.get("fast_reject_as_pass")
        )
        run_id = (
            cal.get("run_id")
            or cal.get("id")
            or cal.get("completed_at")
            or runtime.get("calibration_completed_at")
        )

        for row in reversed(cal_rows):
            fields = row.get("fields") if isinstance(row.get("fields"), dict) else row
            if outcome is None:
                outcome = cls._normalize_calibration_outcome(
                    fields.get("outcome")
                    or fields.get("calibration_outcome")
                    or fields.get("result")
                    or row.get("outcome")
                )
            if load_profile is None:
                load_profile = fields.get("load_profile") or fields.get("loadProfile")
            if fast_reject_as_pass is None and "fast_reject_as_pass" in fields:
                fast_reject_as_pass = fields.get("fast_reject_as_pass")
            if run_id is None and row.get("ts") is not None:
                run_id = row.get("ts")

        return {
            "outcome": outcome,
            "load_profile": load_profile,
            "fast_reject_as_pass": fast_reject_as_pass,
            "run_id": run_id,
            "cal": cal,
        }

    @classmethod
    def _validate_load_profile(cls, load_profile: Any, *, scenario: str) -> int | float:
        require(
            isinstance(load_profile, dict),
            f"Сценарий {scenario}: отсутствует валидный LoadProfile",
        )
        tcp_cap = load_profile["tcp_cap"] if "tcp_cap" in load_profile else load_profile.get("tcpCap")
        require(
            cls._is_numeric(tcp_cap) and tcp_cap > 0,
            f"Сценарий {scenario}: невалидный LoadProfile.tcp_cap={tcp_cap!r} (ожидалось > 0)",
        )
        return tcp_cap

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
        state: dict[str, Any],
        fresh_rows: list[dict[str, Any]],
        fresh_points: list[dict[str, Any]],
    ) -> int:
        counters: list[tuple[str, Any]] = []
        if state.get("fast_reject_as_pass") is not None:
            counters.append(("calibration.fast_reject_as_pass", state["fast_reject_as_pass"]))
        if "fast_reject_as_pass" in runtime:
            counters.append(("runtime.fast_reject_as_pass", runtime["fast_reject_as_pass"]))

        false_pass_sources: list[str] = []
        cal = state.get("cal") if isinstance(state.get("cal"), dict) else {}
        for list_key in ("probes", "samples", "events"):
            items = cal.get(list_key)
            if isinstance(items, list):
                for item in items:
                    if isinstance(item, dict) and cls._is_false_pass_probe(item):
                        false_pass_sources.append(f"calibration.{list_key}")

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

    def _start_calibration_if_needed(self) -> bool:
        """Запускает калибровку на экране `calibration`, если она ещё не выполняется."""
        if self._is_calibration_running(self.diagnostics()):
            return True

        def find_or_running() -> tuple[str, tuple[int, int] | None] | None:
            if self._is_calibration_running(self.diagnostics()):
                return ("__already_running__", None)
            tree = self.screen()
            for label in CALIBRATION_START_LABELS:
                position = self.ui_element(tree, label)
                if position is not None:
                    return (label, position)
            return None

        joined = " / ".join(f"«{label}»" for label in CALIBRATION_START_LABELS)
        label, position = self.wait(find_or_running, f"На экране нет элемента {joined}", timeout=20)
        if position is None:
            return True
        self.tap_at(position)
        self.metrics["calibration_start_button"] = label
        return False

    def _run_calibration_and_validate(
        self,
        *,
        scenario: str,
        expected_outcome: str,
        check_fast_reject: bool = False,
    ) -> dict[str, Any]:
        if self.stop_calibration_if_running():
            self.wait(
                lambda: not self._is_calibration_running(self.diagnostics()),
                f"Сценарий {scenario}: предыдущая калибровка не остановилась",
            )
        before_ts, before_len = self._diag_cursor()
        before_points_len = (
            len(_fetch_points_v2_events(self.points_v2_url))
            if (check_fast_reject and self.points_v2_url)
            else 0
        )
        self.debug.navigate("calibration")
        pre_runtime = self.diagnostics()
        before_cal_rows = [
            row for row in self._fresh_diag_rows(before_ts, before_len)
            if row.get("category") == "calibration"
        ]
        before_state = self._extract_calibration_state(pre_runtime, before_cal_rows)
        seen_running = self._start_calibration_if_needed()

        last_error: str | None = None

        def completed() -> dict[str, Any] | None:
            nonlocal seen_running, last_error
            runtime = self.diagnostics()
            if self._is_calibration_running(runtime):
                seen_running = True
                return None
            fresh_rows = self._fresh_diag_rows(before_ts, before_len)
            cal_rows = [row for row in fresh_rows if row.get("category") == "calibration"]
            state = self._extract_calibration_state(runtime, cal_rows)
            if not state["outcome"]:
                last_error = f"Сценарий {scenario}: калибровка завершилась без calibration_outcome"
                return None
            if (
                not seen_running
                and not cal_rows
                and before_state["outcome"] is not None
                and state == before_state
            ):
                return None
            return {"runtime": runtime, "state": state, "fresh_rows": fresh_rows}

        try:
            result = self.wait(completed, f"Сценарий {scenario}: калибровка не завершилась в отведённое время")
        except StandError as exc:
            if last_error:
                raise StandError(last_error) from exc
            raise

        state = result["state"]
        outcome = state["outcome"]
        require(
            outcome == expected_outcome,
            f"Сценарий {scenario}: ожидался исход калибровки {expected_outcome}, получено {outcome!r}",
        )
        tcp_cap = self._validate_load_profile(state["load_profile"], scenario=scenario)
        self.metrics["calibration_outcome"] = outcome
        self.metrics["load_profile"] = state["load_profile"]
        self.metrics["tcp_cap"] = tcp_cap

        if check_fast_reject:
            fresh_points = (
                _fetch_points_v2_events(self.points_v2_url)[before_points_len:]
                if self.points_v2_url
                else []
            )
            self.metrics["fast_reject_as_pass"] = self._ensure_no_fast_reject_as_pass(
                scenario=scenario,
                runtime=result["runtime"],
                state=state,
                fresh_rows=result["fresh_rows"],
                fresh_points=fresh_points,
            )

        return {
            "runtime": result["runtime"],
            "state": state,
            "outcome": outcome,
            "load_profile": state["load_profile"],
            "tcp_cap": tcp_cap,
            "fresh_rows": result["fresh_rows"],
        }

    def calibration_yota_rst(self) -> None:
        step_label = "setup"
        try:
            self.clear_conflict()
            self.profile("yota-rst", "off")
            step_label = "calibration"
            self._run_calibration_and_validate(
                scenario="calibration-yota-rst",
                expected_outcome="CeilingReached",
                check_fast_reject=True,
            )
            step_label = "stability"
            stability = self.collect_stability()
            self.metrics["stability"] = stability
            if stability["status"] != "pass":
                raise StandError(
                    f"Сценарий calibration-yota-rst: обнаружены crash/ANR "
                    f"({stability['crash_count']} crash, {stability['anr_count']} ANR)"
                )
        except MatrixInterrupted:
            raise
        except Exception:
            self.metrics["failure_artifacts"] = self.collect_failure_artifacts(
                "calibration-yota-rst", step_label=step_label,
            )
            raise
        finally:
            try:
                self.net.reset()
            except Exception as exc:
                self.metrics["calibration_yota_rst_reset_error"] = str(exc)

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
        cal_state: dict[str, Any],
        fresh_rows: list[dict[str, Any]],
    ) -> dict[str, Any]:
        aimd = runtime.get("aimd") if isinstance(runtime.get("aimd"), dict) else {}
        aimd_rows = [row for row in fresh_rows if row.get("category") == "aimd"]
        latest_aimd_fields: dict[str, Any] = {}
        if aimd_rows:
            last = aimd_rows[-1]
            latest_aimd_fields = last.get("fields") if isinstance(last.get("fields"), dict) else last
        load_profile = cal_state.get("load_profile") if isinstance(cal_state.get("load_profile"), dict) else {}

        sources = (aimd, latest_aimd_fields, runtime, load_profile)
        rates: dict[str, float] = {}
        for key in AIMD_LOAD_KEYS:
            for src in sources:
                if key in src and cls._is_numeric(src[key]):
                    rates[key] = float(src[key])
                    break

        backoff_count: int | None = None
        for src in (aimd, latest_aimd_fields):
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
        })
        degradation_keywords = ("degrad", "backoff", "throttl", "reduc", "decrease")

        def is_degradation_label(value: Any) -> bool:
            if not isinstance(value, str):
                return False
            label = value.strip().lower()
            if not label:
                return False
            return label in degradation_states or any(kw in label for kw in degradation_keywords)

        row_degraded = False
        seen_max_rates: dict[str, float] = {}
        for row in aimd_rows:
            fields = row.get("fields") if isinstance(row.get("fields"), dict) else row
            if row.get("degraded") is True or fields.get("degraded") is True:
                row_degraded = True
            row_backoff = fields.get("backoff_count", row.get("backoff_count"))
            if cls._is_numeric(row_backoff) and int(row_backoff) > 0:
                row_degraded = True
            for key in ("event", "action", "state"):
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
            aimd.get("state")
            or aimd.get("event")
            or aimd.get("action")
            or latest_aimd_fields.get("state")
            or latest_aimd_fields.get("event")
            or latest_aimd_fields.get("action")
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
        if (
            "effective_cap" in after_rates
            and "tcp_cap" in before_rates
            and after_rates["effective_cap"] < before_rates["tcp_cap"]
        ):
            return {
                "metric": "effective_cap_vs_tcp_cap",
                "before": before_rates["tcp_cap"],
                "after": after_rates["effective_cap"],
            }
        return None

    def calibration_cgnat_cap(self, *, pressure_options: CgnatCapOptions | None = None) -> None:
        step_label = "setup"
        try:
            self.clear_conflict()
            self.profile("cgnat-cap", "off")
            step_label = "calibration"
            cal_result = self._run_calibration_and_validate(
                scenario="calibration-cgnat-cap",
                expected_outcome="ThresholdFound",
            )
            self.wait(
                lambda: self.diagnostics().get("work_status") == "RUNNING",
                "Сценарий calibration-cgnat-cap: наблюдение не вернулось в RUNNING после калибровки",
            )
            before_runtime = self.diagnostics()
            before_aimd = self._extract_aimd_snapshot(before_runtime, cal_result["state"], [])
            require(
                bool(before_aimd["rates"]),
                "Сценарий calibration-cgnat-cap: не удалось зафиксировать исходную нагрузку/темп AIMD",
            )
            self.metrics["aimd_before"] = before_aimd

            step_label = "aimd-pressure"
            diag_ts, diag_len = self._diag_cursor()
            self.profile("cgnat-cap", "off", cgnat_cap=pressure_options or DEFAULT_CGNAT_PRESSURE)

            last_aimd_error: str | None = None

            def aimd_reacted() -> dict[str, Any] | None:
                nonlocal last_aimd_error
                runtime = self.diagnostics()
                fresh_rows = self._fresh_diag_rows(diag_ts, diag_len)
                fresh_rounds = [
                    row for row in fresh_rows
                    if row.get("category") == "phase" and row.get("msg") == ROUND_MESSAGE
                ]
                latest_round_fields = fresh_rounds[-1].get("fields") if fresh_rounds else None
                channel_health = self._extract_channel_health(runtime, latest_round_fields)
                after_aimd = self._extract_aimd_snapshot(runtime, cal_result["state"], fresh_rows)
                backoff_increased = (
                    after_aimd["backoff_count"] is not None
                    and after_aimd["backoff_count"] > (before_aimd["backoff_count"] or 0)
                )
                degraded = channel_health == "Degraded" or after_aimd["aimd_degraded"] or backoff_increased
                if not degraded:
                    last_aimd_error = (
                        "Сценарий calibration-cgnat-cap: не зафиксирована деградация белых канареек или событие AIMD"
                    )
                    return None
                reduction = self._find_load_reduction(before_aimd["rates"], after_aimd["rates"])
                if reduction is None:
                    last_aimd_error = (
                        f"Сценарий calibration-cgnat-cap: AIMD не снизил нагрузку "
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
                    "Сценарий calibration-cgnat-cap: AIMD не отреагировал на деградацию белых канареек",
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
                f"Сценарий calibration-cgnat-cap: приложение ушло в паузу при деградации (work_status={work_status!r})",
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
                        f"Сценарий calibration-cgnat-cap: конфликт сети при восстановлении "
                        f"({runtime.get('network_conflict')})"
                    )
                    return None
                work_status_now = runtime.get("work_status")
                if work_status_now != "RUNNING":
                    last_recovery_error = (
                        f"Сценарий calibration-cgnat-cap: приложение ушло в паузу после ослабления давления "
                        f"(work_status={work_status_now!r})"
                    )
                    return None
                if runtime.get("phase") == "OFF" and self.nudge_recheck():
                    runtime = self.diagnostics()
                fresh_rounds = [
                    row for row in self.rounds()
                    if row["ts"] not in recovery_rounds_before and not row.get("fields", {}).get("blocked_by")
                ]
                fresh_rows = self._fresh_diag_rows(recovery_diag_ts, recovery_diag_len)
                latest_fields = fresh_rounds[-1].get("fields") if fresh_rounds else None
                channel_health = self._extract_channel_health(runtime, latest_fields)
                if channel_health != "Healthy":
                    last_recovery_error = (
                        f"Сценарий calibration-cgnat-cap: канал не восстановился до Healthy (health={channel_health!r})"
                    )
                    return None
                if not fresh_rounds and not any(row.get("category") in {"phase", "aimd"} for row in fresh_rows):
                    last_recovery_error = (
                        "Сценарий calibration-cgnat-cap: промер/AIMD не продолжили работу после восстановления"
                    )
                    return None
                return {"runtime": runtime, "health": channel_health, "fresh_rounds": len(fresh_rounds)}

            try:
                rec = self.wait(
                    recovered,
                    "Сценарий calibration-cgnat-cap: канал не восстановился после ослабления давления",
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
                    f"Сценарий calibration-cgnat-cap: обнаружены crash/ANR "
                    f"({stability['crash_count']} crash, {stability['anr_count']} ANR)"
                )
        except MatrixInterrupted:
            raise
        except Exception:
            self.metrics["failure_artifacts"] = self.collect_failure_artifacts(
                "calibration-cgnat-cap", step_label=step_label,
            )
            raise
        finally:
            try:
                self.net.reset()
            except Exception as exc:
                self.metrics["calibration_cgnat_cap_reset_error"] = str(exc)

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
            self.tap("Поиск региона или округа")
            self.type_text("RU-MOW")
            self.press("BACK")
            self.tap("Москва")
        self.debug.navigate("check")
        roaming = self.ui_element(self.screen(), "Разрешить в роуминге")
        if roaming:
            self.tap_at(roaming)
        self.debug.navigate("home")
        if self.diagnostics().get("work_status") != "RUNNING":
            self.tap("Запустить")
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
