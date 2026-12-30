#!/usr/bin/env python3
"""Unit-тесты white-box debug-хуков `ru.rumap.android.debug` (без реального adb)."""

from __future__ import annotations

import io
import json
import shlex
import tempfile
import unittest
from pathlib import Path

from app_verify.android import CommandResult
from app_verify.cli import run_cli
from app_verify.core import StandError
from app_verify.debug_hooks import (
    ACTION_VERIFICATION_COMMAND,
    COMMAND_SET_CENTER_URL,
    COMMAND_SIMULATE_RUNTIME,
    DEFAULT_DEBUG_PACKAGE,
    DEBUG_RECEIVER_CLASS,
    MOCK_PRESETS,
    NAVIGATE_TARGETS,
    SIMULATE_RUNTIME_ACTIONS,
    WIRE_COMMANDS,
    DebugHooksClient,
    build_broadcast_command,
    parse_broadcast_output,
)


class _FakeRunner:
    def __init__(self, result: CommandResult) -> None:
        self.result = result
        self.calls: list[list[str]] = []
        self.timeouts: list[float | None] = []

    def run(self, args, *, timeout=None, input_bytes=None, env=None):
        self.calls.append(list(args))
        self.timeouts.append(timeout)
        return self.result


def _broadcast_stdout(payload: dict, *, result: int = -1, escaped: bool = False) -> str:
    raw = json.dumps(payload, ensure_ascii=False)
    if escaped:
        raw = raw.replace('"', '\\"')
    return f'Broadcast completed: result={result}, data="{raw}"\n'


class BroadcastCommandTests(unittest.TestCase):
    def test_navigate_builds_exact_am_broadcast_invocation(self) -> None:
        cmd = build_broadcast_command(
            "navigate",
            adb_bin="/opt/android-sdk/platform-tools/adb",
            device="127.0.0.1:15565",
            target="settings",
        )
        self.assertEqual(cmd[:4], ["/opt/android-sdk/platform-tools/adb", "-s", "127.0.0.1:15565", "shell"])
        self.assertEqual(len(cmd), 5)
        remote = shlex.split(cmd[4])
        self.assertNotIn("--ordered", remote)
        self.assertEqual(
            remote,
            [
                "am",
                "broadcast",
                "-a",
                ACTION_VERIFICATION_COMMAND,
                "-n",
                f"{DEFAULT_DEBUG_PACKAGE}/{DEBUG_RECEIVER_CLASS}",
                "--es",
                "command",
                "navigate",
                "--es",
                "target",
                "settings",
            ],
        )

    def test_package_override_changes_component(self) -> None:
        cmd = build_broadcast_command(
            "navigate",
            adb_bin="adb",
            package="ru.rumap.android.staging.debug",
            target="home",
        )
        self.assertNotIn("-s", cmd)
        remote = shlex.split(cmd[-1])
        component = remote[remote.index("-n") + 1]
        self.assertEqual(
            component,
            "ru.rumap.android.staging.debug/ru.rumap.android.debug.DebugVerificationReceiver",
        )

    def test_mock_state_quotes_spaces_and_shell_metacharacters(self) -> None:
        raw_msg = 'Центр недоступен; "503" $(id)'
        cmd = build_broadcast_command(
            "mock_state",
            adb_bin="adb",
            preset="center_sync_error",
            error_message=raw_msg,
        )
        remote = shlex.split(cmd[-1])
        self.assertEqual(
            remote[-9:],
            [
                "--es",
                "command",
                "mock_state",
                "--es",
                "preset",
                "center_sync_error",
                "--es",
                "error_message",
                raw_msg,
            ],
        )

    def test_reset_state_and_dump_diagnostics_extras(self) -> None:
        reset = shlex.split(build_broadcast_command("reset_state", adb_bin="adb")[-1])
        self.assertEqual(reset[-3:], ["--es", "command", "reset_state"])

        dump = shlex.split(
            build_broadcast_command(
                "dump_diagnostics",
                adb_bin="adb",
                output_path="/data/user/0/ru.rumap.android.debug/cache/my diag.json",
            )[-1]
        )
        self.assertEqual(
            dump[-6:],
            [
                "--es",
                "command",
                "dump_diagnostics",
                "--es",
                "output_path",
                "/data/user/0/ru.rumap.android.debug/cache/my diag.json",
            ],
        )

    def test_cli_style_command_aliases_are_normalized(self) -> None:
        remote = shlex.split(build_broadcast_command("mock-state", adb_bin="adb", preset="offline")[-1])
        self.assertIn("mock_state", remote)

    def test_set_center_url_normalizes_valid_url_and_allows_clear(self) -> None:
        self.assertIn(COMMAND_SET_CENTER_URL, WIRE_COMMANDS)
        cmd = build_broadcast_command(
            "set-center-url",
            adb_bin="adb",
            center_url="HTTP://127.0.0.1:18080/",
        )
        remote = shlex.split(cmd[-1])
        self.assertEqual(
            remote[-6:],
            ["--es", "command", "set_center_url", "--es", "center_url", "http://127.0.0.1:18080"],
        )

        with_subpath = shlex.split(
            build_broadcast_command(
                "set_center_url",
                adb_bin="adb",
                center_url="https://center.example.com/api/",
            )[-1]
        )
        self.assertEqual(
            with_subpath[-6:],
            ["--es", "command", "set_center_url", "--es", "center_url", "https://center.example.com/api"],
        )

        for empty in (None, "", "   "):
            cleared = shlex.split(
                build_broadcast_command("set_center_url", adb_bin="adb", center_url=empty)[-1]
            )
            self.assertEqual(
                cleared[-6:],
                ["--es", "command", "set_center_url", "--es", "center_url", ""],
            )

    def test_set_center_url_rejects_invalid_urls_before_adb(self) -> None:
        for bad_url in ("ftp://127.0.0.1:8080", "127.0.0.1:8080", "http://", "/points/v2"):
            with self.subTest(url=bad_url):
                with self.assertRaises(StandError):
                    build_broadcast_command("set_center_url", adb_bin="adb", center_url=bad_url)

    def test_invalid_target_and_preset_are_rejected_before_adb(self) -> None:
        with self.assertRaises(StandError):
            build_broadcast_command("navigate", adb_bin="adb", target="not-a-screen")
        with self.assertRaises(StandError):
            build_broadcast_command("mock_state", adb_bin="adb", preset="explode")
        with self.assertRaises(StandError):
            build_broadcast_command("navigate", adb_bin="adb")
        with self.assertRaises(StandError):
            build_broadcast_command("teleport", adb_bin="adb")

    def test_contract_sets_match_rumap_android(self) -> None:
        self.assertEqual(
            NAVIGATE_TARGETS,
            frozenset(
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
            ),
        )
        self.assertEqual(
            MOCK_PRESETS,
            frozenset(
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
            ),
        )
        self.assertEqual(
            SIMULATE_RUNTIME_ACTIONS,
            frozenset({"complete_onboarding", "set_context", "set_channel", "set_power"}),
        )
        self.assertIn(COMMAND_SIMULATE_RUNTIME, WIRE_COMMANDS)
        self.assertEqual(ACTION_VERIFICATION_COMMAND, "ru.rumap.android.debug.VERIFICATION_COMMAND")

    def test_removed_legacy_targets_are_rejected(self) -> None:
        for removed in ("check", "anchors", "benchmark", "calibration", "calibration_advanced", "advanced", "help"):
            with self.subTest(target=removed):
                with self.assertRaises(StandError):
                    build_broadcast_command("navigate", adb_bin="adb", target=removed)

    def test_simulate_runtime_builds_extras_and_rejects_unknown_action_or_extra(self) -> None:
        cmd = build_broadcast_command(
            "simulate-runtime",
            adb_bin="adb",
            action="set_context",
            runtime_extras={"region_iso": "RU-MOW", "roaming": False},
        )
        remote = shlex.split(cmd[-1])
        self.assertEqual(
            remote[-12:],
            [
                "--es", "command", "simulate_runtime",
                "--es", "action", "set_context",
                "--es", "region_iso", "RU-MOW",
                "--es", "roaming", "false",
            ],
        )
        with self.assertRaises(StandError):
            build_broadcast_command("simulate_runtime", adb_bin="adb", action="unknown_action")
        with self.assertRaises(StandError):
            build_broadcast_command(
                "simulate_runtime",
                adb_bin="adb",
                action="set_power",
                runtime_extras={"unknown_key": "1"},
            )


class BroadcastParsingTests(unittest.TestCase):
    def test_parses_plain_json_payload(self) -> None:
        result, payload = parse_broadcast_output(
            _broadcast_stdout({"ok": True, "command": "navigate", "detail": "home"})
        )
        self.assertEqual(result, -1)
        self.assertEqual(payload["command"], "navigate")
        self.assertEqual(payload["detail"], "home")

    def test_parses_escaped_json_payload(self) -> None:
        result, payload = parse_broadcast_output(
            _broadcast_stdout({"ok": True, "command": "mock_state", "detail": "offline"}, escaped=True)
        )
        self.assertEqual(result, -1)
        self.assertEqual(payload["detail"], "offline")

    def test_parses_payload_with_nested_diagnostics_and_multiline_noise(self) -> None:
        text = (
            "Broadcasting: Intent { act=ru.rumap.android.debug.VERIFICATION_COMMAND }\n"
            + _broadcast_stdout(
                {
                    "ok": True,
                    "command": "dump_diagnostics",
                    "diagnostics": {"screen": {"active_screen": "home"}, "storage": {"db_files": ["rumap.db"]}},
                }
            )
            + "Broadcast completed: result=-1\n"
        )
        result, payload = parse_broadcast_output(text)
        self.assertEqual(result, -1)
        self.assertEqual(payload["diagnostics"]["screen"]["active_screen"], "home")
        self.assertEqual(payload["diagnostics"]["storage"]["db_files"], ["rumap.db"])

    def test_missing_broadcast_banner_raises(self) -> None:
        with self.assertRaises(StandError):
            parse_broadcast_output("error: no such receiver\n")

    def test_payload_absent_is_tolerated(self) -> None:
        result, payload = parse_broadcast_output("Broadcast completed: result=-1\n")
        self.assertEqual(result, -1)
        self.assertIsNone(payload)


class DebugHooksClientTests(unittest.TestCase):
    def test_navigate_returns_structured_result(self) -> None:
        runner = _FakeRunner(
            CommandResult(
                returncode=0,
                stdout=_broadcast_stdout({"ok": True, "command": "navigate", "detail": "settings"}).encode(),
            )
        )
        client = DebugHooksClient(adb_bin="adb", device="emulator-5554", runner=runner)
        res = client.navigate("settings")
        self.assertTrue(res.ok)
        self.assertEqual(res.command, "navigate")
        self.assertEqual(res.detail, "settings")
        self.assertEqual(res.broadcast_result, -1)
        self.assertEqual(len(runner.calls), 1)
        self.assertEqual(runner.calls[0][:2], ["adb", "-s"])

    def test_simulate_runtime_client(self) -> None:
        runner = _FakeRunner(
            CommandResult(
                returncode=0,
                stdout=_broadcast_stdout({"ok": True, "command": "simulate_runtime", "detail": "complete_onboarding"}).encode(),
            )
        )
        client = DebugHooksClient(adb_bin="adb", device="emulator-5554", runner=runner)
        res = client.simulate_runtime("complete_onboarding", region_iso="RU-MOW")
        self.assertTrue(res.ok)
        self.assertEqual(res.command, "simulate_runtime")
        remote = shlex.split(runner.calls[0][-1])
        self.assertIn("complete_onboarding", remote)
        self.assertIn("RU-MOW", remote)

    def test_mock_state_returns_diagnostics(self) -> None:
        diagnostics = {"mock_preset": "vpn_active", "screen": {"active_screen": "home"}}
        runner = _FakeRunner(
            CommandResult(
                returncode=0,
                stdout=_broadcast_stdout(
                    {"ok": True, "command": "mock_state", "detail": "vpn_active", "diagnostics": diagnostics}
                ).encode(),
            )
        )
        client = DebugHooksClient(adb_bin="adb", runner=runner)
        res = client.mock_state("vpn_active")
        self.assertEqual(res.diagnostics, diagnostics)
        self.assertEqual(res.to_dict()["output_file"], None)

    def test_rejected_command_raises_stand_error(self) -> None:
        runner = _FakeRunner(
            CommandResult(
                returncode=0,
                stdout=_broadcast_stdout(
                    {"ok": False, "command": "navigate", "error": "unknown_target:nowhere"}
                ).encode(),
            )
        )
        client = DebugHooksClient(adb_bin="adb", runner=runner)
        with self.assertRaises(StandError) as ctx:
            client.navigate("home")
        self.assertIn("unknown_target", str(ctx.exception))

    def test_adb_failure_raises_stand_error_and_does_not_parse_stdout(self) -> None:
        runner = _FakeRunner(
            CommandResult(returncode=1, stdout=b"", stderr="error: device offline".encode())
        )
        client = DebugHooksClient(adb_bin="adb", runner=runner)
        with self.assertRaises(StandError) as ctx:
            client.reset_state()
        self.assertIn("device offline", str(ctx.exception))

    def test_invalid_target_never_invokes_runner(self) -> None:
        runner = _FakeRunner(CommandResult(returncode=0, stdout=b""))
        client = DebugHooksClient(adb_bin="adb", runner=runner)
        with self.assertRaises(StandError):
            client.navigate("nowhere")
        self.assertEqual(runner.calls, [])

    def test_dump_diagnostics_passes_output_path(self) -> None:
        runner = _FakeRunner(
            CommandResult(
                returncode=0,
                stdout=_broadcast_stdout(
                    {"ok": True, "command": "dump_diagnostics", "output_file": "/cache/diag.json"}
                ).encode(),
            )
        )
        client = DebugHooksClient(adb_bin="adb", runner=runner)
        res = client.dump_diagnostics("/cache/diag.json")
        self.assertEqual(res.output_file, "/cache/diag.json")
        remote = shlex.split(runner.calls[0][-1])
        self.assertIn("output_path", remote)
        self.assertIn("/cache/diag.json", remote)

    def test_dump_diagnostics_saves_local_json_and_errors_without_diagnostics(self) -> None:
        diagnostics = {"screen": {"active_screen": "home"}, "mock_preset": "offline"}
        runner = _FakeRunner(
            CommandResult(
                returncode=0,
                stdout=_broadcast_stdout(
                    {
                        "ok": True,
                        "command": "dump_diagnostics",
                        "output_file": "/cache/device-diag.json",
                        "diagnostics": diagnostics,
                    }
                ).encode(),
            )
        )
        with tempfile.TemporaryDirectory() as td:
            local_file = Path(td) / "sub" / "diag.json"
            client = DebugHooksClient(adb_bin="adb", runner=runner)
            res = client.dump_diagnostics(device_output_path="device-diag.json", local_output=local_file)
            self.assertEqual(res.local_output_file, str(local_file))
            self.assertEqual(json.loads(local_file.read_text(encoding="utf-8")), diagnostics)
            remote = shlex.split(runner.calls[0][-1])
            self.assertIn("output_path", remote)
            self.assertIn("device-diag.json", remote)

            no_diag_runner = _FakeRunner(
                CommandResult(
                    returncode=0,
                    stdout=_broadcast_stdout({"ok": True, "command": "dump_diagnostics"}).encode(),
                )
            )
            client2 = DebugHooksClient(adb_bin="adb", runner=no_diag_runner)
            with self.assertRaises(StandError):
                client2.dump_diagnostics(local_output=Path(td) / "missing.json")

    def test_missing_json_payload_on_result_zero_raises_stand_error(self) -> None:
        runner = _FakeRunner(
            CommandResult(returncode=0, stdout=b"Broadcast completed: result=0\n")
        )
        client = DebugHooksClient(adb_bin="adb", runner=runner)
        with self.assertRaises(StandError) as ctx:
            client.navigate("home")
        self.assertIn("result=0", str(ctx.exception))

    def test_set_and_clear_center_url_send_broadcast_commands(self) -> None:
        runner = _FakeRunner(
            CommandResult(
                returncode=0,
                stdout=_broadcast_stdout({"ok": True, "command": "set_center_url", "detail": "http://127.0.0.1:18080"}).encode(),
            )
        )
        client = DebugHooksClient(adb_bin="adb", device="emulator-5554", runner=runner)
        res = client.set_center_url("http://127.0.0.1:18080/")
        self.assertTrue(res.ok)
        self.assertEqual(res.command, "set_center_url")
        remote_set = shlex.split(runner.calls[0][-1])
        self.assertEqual(
            remote_set[-6:],
            ["--es", "command", "set_center_url", "--es", "center_url", "http://127.0.0.1:18080"],
        )

        clear_res = client.clear_center_url()
        self.assertTrue(clear_res.ok)
        remote_clear = shlex.split(runner.calls[1][-1])
        self.assertEqual(
            remote_clear[-6:],
            ["--es", "command", "set_center_url", "--es", "center_url", ""],
        )


class DebugCliTests(unittest.TestCase):
    def _write_fake_adb(self, root: Path, payload: dict) -> Path:
        adb = root / "adb"
        line = _broadcast_stdout(payload).replace("'", "'\\''")
        adb.write_text(f"#!/bin/sh\nprintf '%s' '{line}'\n", encoding="utf-8")
        adb.chmod(0o755)
        return adb

    def test_cli_debug_navigate_outputs_json(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            adb = self._write_fake_adb(
                Path(td), {"ok": True, "command": "navigate", "detail": "settings"}
            )
            out = io.StringIO()
            err = io.StringIO()
            rc = run_cli(
                ["--adb-bin", str(adb), "--json", "debug", "navigate", "settings"],
                stdout=out,
                stderr=err,
            )
            self.assertEqual(rc, 0, err.getvalue())
            payload = json.loads(out.getvalue())
            self.assertTrue(payload["ok"])
            self.assertEqual(payload["detail"], "settings")
            self.assertEqual(payload["command"], "navigate")

    def test_cli_debug_failure_exits_nonzero(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            adb = Path(td) / "adb"
            adb.write_text("#!/bin/sh\nprintf '%s' 'error: device offline' >&2\nexit 1\n", encoding="utf-8")
            adb.chmod(0o755)
            out = io.StringIO()
            err = io.StringIO()
            rc = run_cli(
                ["--adb-bin", str(adb), "--json", "debug", "reset-state"],
                stdout=out,
                stderr=err,
            )
            self.assertEqual(rc, 1)
            payload = json.loads(out.getvalue())
            self.assertFalse(payload["ok"])
            self.assertIn("device offline", payload["error"])

    def test_cli_debug_rejects_unknown_preset(self) -> None:
        out = io.StringIO()
        err = io.StringIO()
        rc = run_cli(
            ["--adb-bin", "/bin/true", "--json", "debug", "mock-state", "--preset", "explode"],
            stdout=out,
            stderr=err,
        )
        self.assertEqual(rc, 1)
        payload = json.loads(out.getvalue())
        self.assertFalse(payload["ok"])
        self.assertIn("explode", payload["error"])

    def test_cli_debug_rejects_non_android_platform(self) -> None:
        out = io.StringIO()
        err = io.StringIO()
        rc = run_cli(
            ["--platform", "web", "--adb-bin", "/bin/true", "--json", "debug", "reset-state"],
            stdout=out,
            stderr=err,
        )
        self.assertEqual(rc, 1)
        payload = json.loads(out.getvalue())
        self.assertFalse(payload["ok"])
        self.assertIn("android", payload["error"])

    def test_cli_debug_dump_diagnostics_saves_local_output_and_accepts_device_aliases(self) -> None:
        diagnostics = {"screen": {"active_screen": "settings"}, "db": {"rows": 3}}
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            args_log = root / "adb_args.txt"
            line = _broadcast_stdout(
                {
                    "ok": True,
                    "command": "dump_diagnostics",
                    "output_file": "/cache/dev.json",
                    "diagnostics": diagnostics,
                }
            ).replace("'", "'\\''")
            adb = root / "adb"
            adb.write_text(
                f"#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{args_log}'\nprintf '%s' '{line}'\n",
                encoding="utf-8",
            )
            adb.chmod(0o755)

            local_out = root / "out" / "diag.json"
            out = io.StringIO()
            err = io.StringIO()
            rc = run_cli(
                [
                    "--adb-bin",
                    str(adb),
                    "--json",
                    "debug",
                    "dump-diagnostics",
                    "--output",
                    str(local_out),
                    "--device-output-path",
                    "dev.json",
                ],
                stdout=out,
                stderr=err,
            )
            self.assertEqual(rc, 0, err.getvalue())
            payload = json.loads(out.getvalue())
            self.assertEqual(payload["local_output_file"], str(local_out))
            self.assertEqual(json.loads(local_out.read_text(encoding="utf-8")), diagnostics)

            # Backward-compatible --output-path alias still forwards output_path extra to device
            out2 = io.StringIO()
            rc2 = run_cli(
                [
                    "--adb-bin",
                    str(adb),
                    "--json",
                    "debug",
                    "dump-diagnostics",
                    "--output-path",
                    "legacy.json",
                ],
                stdout=out2,
                stderr=io.StringIO(),
            )
            self.assertEqual(rc2, 0)
            recorded = args_log.read_text(encoding="utf-8")
            self.assertIn("dev.json", recorded)
            self.assertIn("legacy.json", recorded)

    def test_cli_debug_simulate_runtime_forwards_action_and_extras(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            args_log = root / "adb_args.txt"
            line = _broadcast_stdout(
                {"ok": True, "command": "simulate_runtime", "detail": "set_context"}
            ).replace("'", "'\\''")
            adb = root / "adb"
            adb.write_text(
                f"#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{args_log}'\nprintf '%s' '{line}'\n",
                encoding="utf-8",
            )
            adb.chmod(0o755)
            out = io.StringIO()
            err = io.StringIO()
            rc = run_cli(
                [
                    "--adb-bin",
                    str(adb),
                    "--json",
                    "debug",
                    "simulate-runtime",
                    "--action",
                    "set_context",
                    "--region-iso",
                    "RU-MOW",
                    "--roaming",
                    "false",
                ],
                stdout=out,
                stderr=err,
            )
            self.assertEqual(rc, 0, err.getvalue())
            payload = json.loads(out.getvalue())
            self.assertTrue(payload["ok"])
            self.assertEqual(payload["command"], "simulate_runtime")
            recorded = args_log.read_text(encoding="utf-8")
            self.assertIn("simulate_runtime", recorded)
            self.assertIn("set_context", recorded)
            self.assertIn("RU-MOW", recorded)
            self.assertIn("roaming", recorded)


if __name__ == "__main__":
    unittest.main()
