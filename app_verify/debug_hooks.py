"""Обёртка white-box debug-хуков `ru.rumap.android.debug` через `am broadcast`.

Контракт зеркалит `DebugVerificationContract.kt` и `DebugVerificationController.kt`
из `rumap-android`: те же action, extras, wire-команды и допустимые значения target/preset.
"""

from __future__ import annotations

import json
import re
import shlex
from dataclasses import asdict, dataclass, replace
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from .android import CommandResult, CommandRunner, SubprocessRunner, find_local_adb
from .core import StandError

ACTION_VERIFICATION_COMMAND = "ru.rumap.android.debug.VERIFICATION_COMMAND"
DEFAULT_DEBUG_PACKAGE = "ru.rumap.android.debug"
DEBUG_RECEIVER_CLASS = "ru.rumap.android.debug.DebugVerificationReceiver"

COMMAND_NAVIGATE = "navigate"
COMMAND_MOCK_STATE = "mock_state"
COMMAND_RESET_STATE = "reset_state"
COMMAND_DUMP_DIAGNOSTICS = "dump_diagnostics"
COMMAND_SIMULATE_RUNTIME = "simulate_runtime"
COMMAND_SET_CENTER_URL = "set_center_url"

WIRE_COMMANDS = frozenset(
    {
        COMMAND_NAVIGATE,
        COMMAND_MOCK_STATE,
        COMMAND_RESET_STATE,
        COMMAND_DUMP_DIAGNOSTICS,
        COMMAND_SIMULATE_RUNTIME,
        COMMAND_SET_CENTER_URL,
    }
)

NAVIGATE_TARGETS = frozenset(
    {
        "home",
        "main",
        "settings",
        "region",
        "diaglog",
        "update",
        "battery_onboarding",
        "region_onboarding",
        "mandatory_update",
    }
)

MOCK_PRESETS = frozenset(
    {
        "clear",
        "none",
        "offline",
        "degraded",
        "degraded_cellular",
        "vpn_active",
        "care_pause",
        "center_sync_error",
        "disabled_protocols",
    }
)

SIMULATE_RUNTIME_ACTIONS = frozenset(
    {
        "complete_onboarding",
        "set_context",
        "set_channel",
        "set_power",
    }
)

_SIMULATE_RUNTIME_EXTRA_KEYS = (
    "region_iso",
    "operator_mcc_mnc",
    "operator_name",
    "roaming",
    "phase",
    "work_status",
    "cellular_available",
    "vpn_active",
    "network_conflict",
    "is_charging",
    "screen_active",
    "policy_pause_reason",
)

_BROADCAST_COMPLETED = re.compile(r"Broadcast completed:\s*result=(-?\d+)")
_JSON_START = re.compile(r"[\[{]")


@dataclass(frozen=True)
class DebugHookResult:
    """Структурированный ответ debug-приёмника приложения."""

    ok: bool
    command: str
    detail: str = ""
    error: str | None = None
    output_file: str | None = None
    diagnostics: dict[str, Any] | None = None
    broadcast_result: int = 0
    raw_stdout: str = ""
    local_output_file: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _normalize_command(command: str) -> str:
    normalized = command.strip().lower().replace("-", "_")
    if normalized not in WIRE_COMMANDS:
        allowed = ", ".join(sorted(WIRE_COMMANDS))
        raise StandError(f"Неизвестная debug-команда: {command!r}. Допустимые: {allowed}")
    return normalized


def _normalize_target(target: str | None) -> str:
    normalized = (target or "").strip().lower()
    if normalized not in NAVIGATE_TARGETS:
        allowed = ", ".join(sorted(NAVIGATE_TARGETS))
        raise StandError(f"Неизвестный target: {target!r}. Допустимые: {allowed}")
    return normalized


def _normalize_preset(preset: str | None) -> str:
    normalized = (preset or "").strip().lower()
    if normalized not in MOCK_PRESETS:
        allowed = ", ".join(sorted(MOCK_PRESETS))
        raise StandError(f"Неизвестный mock-пресет: {preset!r}. Допустимые: {allowed}")
    return normalized


def _normalize_simulate_action(action: str | None) -> str:
    normalized = (action or "").strip().lower().replace("-", "_")
    if normalized not in SIMULATE_RUNTIME_ACTIONS:
        allowed = ", ".join(sorted(SIMULATE_RUNTIME_ACTIONS))
        raise StandError(f"Неизвестный simulate_runtime action: {action!r}. Допустимые: {allowed}")
    return normalized


def _normalize_extra_value(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value).strip()


def _normalize_center_url(center_url: str | None) -> str:
    raw = (center_url or "").strip()
    if not raw:
        return ""
    parsed = urlsplit(raw)
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"} or not parsed.netloc:
        raise StandError(
            f"Некорректный center_url: {center_url!r}. Ожидается URL со схемой http/https и хостом"
        )
    return urlunsplit((scheme, parsed.netloc, parsed.path.rstrip("/"), parsed.query, parsed.fragment))


def build_broadcast_command(
    command: str,
    *,
    adb_bin: str,
    device: str | None = None,
    package: str = DEFAULT_DEBUG_PACKAGE,
    target: str | None = None,
    preset: str | None = None,
    error_message: str | None = None,
    output_path: str | None = None,
    center_url: str | None = None,
    action: str | None = None,
    runtime_extras: dict[str, Any] | None = None,
) -> list[str]:
    """Собирает argv для `adb shell am broadcast` с extras контракта debug-хуков."""
    wire_command = _normalize_command(command)
    extras: list[str] = ["--es", "command", wire_command]

    if wire_command == COMMAND_NAVIGATE:
        extras.extend(["--es", "target", _normalize_target(target)])
    elif wire_command == COMMAND_MOCK_STATE:
        extras.extend(["--es", "preset", _normalize_preset(preset)])
        message = (error_message or "").strip()
        if message:
            extras.extend(["--es", "error_message", message])
    elif wire_command == COMMAND_DUMP_DIAGNOSTICS:
        path = (output_path or "").strip()
        if path:
            extras.extend(["--es", "output_path", path])
    elif wire_command == COMMAND_SIMULATE_RUNTIME:
        extras.extend(["--es", "action", _normalize_simulate_action(action)])
        if runtime_extras:
            unknown = sorted(set(runtime_extras) - set(_SIMULATE_RUNTIME_EXTRA_KEYS))
            if unknown:
                raise StandError(
                    f"Неизвестные extras для simulate_runtime: {', '.join(unknown)}"
                )
            for key in _SIMULATE_RUNTIME_EXTRA_KEYS:
                if key in runtime_extras and runtime_extras[key] is not None:
                    extras.extend(["--es", key, _normalize_extra_value(runtime_extras[key])])
    elif wire_command == COMMAND_SET_CENTER_URL:
        extras.extend(["--es", "center_url", _normalize_center_url(center_url)])

    component = f"{(package or DEFAULT_DEBUG_PACKAGE).strip()}/{DEBUG_RECEIVER_CLASS}"
    remote_argv = ["am", "broadcast", "-a", ACTION_VERIFICATION_COMMAND, "-n", component, *extras]
    argv: list[str] = [adb_bin]
    if device:
        argv.extend(["-s", device])
    # adb shell передаёт строку в /system/bin/sh -c, поэтому аргументы с пробелами/символами экранируем.
    argv.extend(["shell", shlex.join(remote_argv)])
    return argv


def _decode_json_payload(text: str) -> dict[str, Any] | None:
    """Извлекает JSON-объект из `data="..."` ответа `am broadcast`."""
    marker = "data="
    idx = text.find(marker)
    haystack = text[idx + len(marker) :] if idx != -1 else text
    match = _JSON_START.search(haystack)
    if match is None:
        return None
    candidate = haystack[match.start() :].lstrip()

    decoder = json.JSONDecoder()
    try:
        payload, _end = decoder.raw_decode(candidate)
    except json.JSONDecodeError:
        payload = None

    if payload is None:
        unescaped = candidate.replace('\\"', '"').replace("\\\\", "\\")
        try:
            payload, _end = decoder.raw_decode(unescaped)
        except json.JSONDecodeError:
            payload = None

    if not isinstance(payload, dict):
        return None
    return payload


def parse_broadcast_output(text: str) -> tuple[int, dict[str, Any] | None]:
    """Разбирает `Broadcast completed: result=<n>, data="<json>"` в result и JSON-объект."""
    match = _BROADCAST_COMPLETED.search(text)
    if match is None:
        raise StandError(
            "Не удалось разобрать ответ `am broadcast`: нет строки 'Broadcast completed: result=…'"
        )
    result = int(match.group(1))
    return result, _decode_json_payload(text)


class DebugHooksClient:
    """Клиент white-box debug-хуков: валидирует команды и разбирает ответ приёмника."""

    def __init__(
        self,
        *,
        device: str | None = None,
        package: str = DEFAULT_DEBUG_PACKAGE,
        adb_bin: str | None = None,
        runner: CommandRunner | None = None,
        timeout_s: float = 30.0,
    ) -> None:
        self.device = device
        self.package = package or DEFAULT_DEBUG_PACKAGE
        self._adb_bin = adb_bin
        self.runner: CommandRunner = runner or SubprocessRunner()
        self.timeout_s = timeout_s

    @property
    def adb_bin(self) -> str:
        if self._adb_bin is None:
            self._adb_bin = find_local_adb()
        return self._adb_bin

    def build_command(self, command: str, **extras: Any) -> list[str]:
        return build_broadcast_command(
            command,
            adb_bin=self.adb_bin,
            device=self.device,
            package=self.package,
            **extras,
        )

    def run_command(self, command: str, **extras: Any) -> DebugHookResult:
        wire_command = _normalize_command(command)
        argv = self.build_command(wire_command, **extras)
        result: CommandResult = self.runner.run(argv, timeout=self.timeout_s)
        if result.returncode != 0:
            details = result.stderr_text.strip() or result.stdout_text.strip() or f"code={result.returncode}"
            raise StandError(f"`am broadcast` завершился с ошибкой: {details}")

        raw = result.stdout_text
        broadcast_result, payload = parse_broadcast_output(raw)
        if payload is None:
            raise StandError(
                f"Debug-приёмник не вернул JSON-ответ (broadcast result={broadcast_result}): "
                "проверьте, что установлена и запущена debug-сборка приложения"
            )
        if payload.get("ok") is False:
            reason = payload.get("error") or "приёмник отклонил команду"
            raise StandError(f"Debug-команда '{wire_command}' отклонена: {reason}")

        return DebugHookResult(
            ok=True,
            command=str(payload.get("command") or wire_command),
            detail=str(payload.get("detail") or ""),
            error=payload.get("error"),
            output_file=payload.get("output_file"),
            diagnostics=payload.get("diagnostics"),
            broadcast_result=broadcast_result,
            raw_stdout=raw,
        )

    def navigate(self, target: str) -> DebugHookResult:
        return self.run_command(COMMAND_NAVIGATE, target=target)

    def mock_state(self, preset: str, error_message: str | None = None) -> DebugHookResult:
        return self.run_command(COMMAND_MOCK_STATE, preset=preset, error_message=error_message)

    def reset_state(self) -> DebugHookResult:
        return self.run_command(COMMAND_RESET_STATE)

    def simulate_runtime(self, action: str, **runtime_extras: Any) -> DebugHookResult:
        filtered = {k: v for k, v in runtime_extras.items() if v is not None}
        return self.run_command(
            COMMAND_SIMULATE_RUNTIME,
            action=action,
            runtime_extras=filtered or None,
        )

    def set_center_url(self, center_url: str | None) -> DebugHookResult:
        return self.run_command(COMMAND_SET_CENTER_URL, center_url=center_url)

    def clear_center_url(self) -> DebugHookResult:
        return self.set_center_url(None)

    def dump_diagnostics(
        self,
        output_path: str | None = None,
        *,
        device_output_path: str | None = None,
        local_output: str | Path | None = None,
    ) -> DebugHookResult:
        effective_device_path = device_output_path if device_output_path is not None else output_path
        res = self.run_command(COMMAND_DUMP_DIAGNOSTICS, output_path=effective_device_path)
        if local_output is not None:
            if res.diagnostics is None:
                raise StandError(
                    "Ответ `dump_diagnostics` не содержит поля `diagnostics` для локального сохранения"
                )
            target_path = Path(local_output)
            try:
                target_path.parent.mkdir(parents=True, exist_ok=True)
                target_path.write_text(
                    json.dumps(res.diagnostics, ensure_ascii=False, indent=2) + "\n",
                    encoding="utf-8",
                )
            except OSError as exc:
                raise StandError(
                    f"Не удалось сохранить диагностику в {target_path}: {exc}"
                ) from exc
            return replace(res, local_output_file=str(target_path))
        return res
