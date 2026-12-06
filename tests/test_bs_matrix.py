import io
import json
import os
import shlex
import signal
import subprocess
import tempfile
import unittest
import urllib.request
from contextlib import ExitStack
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch
from xml.sax.saxutils import escape as xml_escape

from app_verify.android import AndroidStandConfig, CommandResult
from app_verify.bs_matrix import (
    ALL_SCENARIOS,
    PACKAGE,
    PRERELEASE_SCENARIOS,
    PROFILE_MATRIX_CHAIN,
    SCENARIOS,
    Matrix,
    PointsV2MockServer,
    _center_url_from_points_url,
    run_bs_matrix,
)
from app_verify.cli import run_cli
from app_verify.core import LogAnomaly, LogReport, StandError, StandStatus
from app_verify.net_emulation import DEFAULT_SNI_POLICY, CgnatCapOptions, NetStatus, TspuSimStatus
from app_verify.remnawave import TemporarySubscription, _config as remnawave_config
from app_verify.vpn_clients import HappSigillError, VpnClientStatus


class MatrixCliTests(unittest.TestCase):
    def test_matrix_accepts_json_before_or_after_command_and_reports_failure(self):
        report = {"verdict": "fail", "exit_code": 2}
        for args in (["--json", "bs-matrix"], ["bs-matrix", "--json"]):
            with self.subTest(args=args), patch("app_verify.cli.run_bs_matrix", return_value=report) as run:
                out = io.StringIO()
                code = run_cli([*args, "--apk", "sample.apk", "--scenario", "happ"], stdout=out)
                self.assertEqual(code, 2)
                self.assertEqual(json.loads(out.getvalue()), report)
                self.assertEqual(run.call_args.kwargs["scenarios"], ["happ"])

    def test_bs_matrix_accepts_profile_matrix_artifacts_dir_and_points_v2_url(self):
        report = {"verdict": "pass", "exit_code": 0}
        with patch("app_verify.cli.run_bs_matrix", return_value=report) as run:
            out = io.StringIO()
            code = run_cli([
                "bs-matrix", "--apk", "sample.apk",
                "--scenario", "profile-matrix",
                "--artifacts-dir", "/tmp/bs-artifacts",
                "--points-v2-url", "http://127.0.0.1:18080/points/v2",
            ], stdout=out)
        self.assertEqual(code, 0)
        self.assertIn("profile-matrix", PRERELEASE_SCENARIOS)
        self.assertIn("profile-matrix", ALL_SCENARIOS)
        self.assertEqual(run.call_args.kwargs["scenarios"], ["profile-matrix"])
        self.assertEqual(run.call_args.kwargs["artifacts_dir"], Path("/tmp/bs-artifacts"))
        self.assertEqual(run.call_args.kwargs["points_v2_url"], "http://127.0.0.1:18080/points/v2")

    def test_bs_matrix_accepts_calibration_prerelease_scenarios(self):
        report = {"verdict": "pass", "exit_code": 0}
        cases = (
            (["--scenario", "calibration-yota-rst"], ["calibration-yota-rst"]),
            (["--scenario", "calibration-cgnat-cap"], ["calibration-cgnat-cap"]),
            (
                ["--scenario", "calibration-yota-rst", "--scenario", "calibration-cgnat-cap"],
                ["calibration-yota-rst", "calibration-cgnat-cap"],
            ),
        )
        for scenario_args, expected in cases:
            with self.subTest(scenarios=expected), patch("app_verify.cli.run_bs_matrix", return_value=report) as run:
                out = io.StringIO()
                code = run_cli(["bs-matrix", "--apk", "sample.apk", *scenario_args], stdout=out)
                self.assertEqual(code, 0)
                self.assertEqual(run.call_args.kwargs["scenarios"], expected)
        for name in ("calibration-yota-rst", "calibration-cgnat-cap"):
            self.assertIn(name, PRERELEASE_SCENARIOS)
            self.assertIn(name, ALL_SCENARIOS)
            self.assertNotIn(name, SCENARIOS)


class FakeStand:
    def __init__(self, *, abi="x86_64"):
        self.config = AndroidStandConfig()
        self.runner = Mock()
        self.runner.run.side_effect = self.command
        self.actions = []
        self.logs = LogReport("android", "", None)
        self.entries = []
        self.profile_name = "off"
        self.wifi = "on"
        self.tspu_sim_running = False
        self.tspu_sim_pid = None
        self.sni_policy = None
        self.allow_sni = ()
        self.nat_rules = ()
        self.phase = "OFF"
        self.conflict = "NONE"
        self.sticky_conflict = False
        self.process = False
        self.deviceidle = False
        self.bg = False
        self.user = False
        self.mode = {"koala": "AcceptAll", "happ": "Off"}
        self.active = None
        self.abi = abi
        self.tab = "home"
        self.elements = {}
        self.check_result = False
        self.manual_error = None
        self.calibration_running = False
        self.pause_on_cold_launch = False
        self.work_status = "RUNNING"
        self.suppress_auto_round_transitions = set()
        self.target = ""
        self.battery_onboarding = False

    def start(self):
        self.actions.append("start")

    def install(self, apk):
        self.actions.append("install")
        return SimpleNamespace(to_dict=lambda: {"artifact": str(apk)})

    def launch(self, _package):
        self.actions.append("launch")
        was_stopped = not self.process
        self.bg = False
        self.process = True
        if was_stopped and self.pause_on_cold_launch:
            self.work_status = "PAUSED"
            self.phase = "UNKNOWN"
            return
        self.work_status = "RUNNING"
        self.round()

    def collect_logs(self, **kwargs):
        self.actions.append(("logs", kwargs))
        return self.logs

    def stop(self):
        self.actions.append("stop")

    def status(self, client=None):
        if client is None:
            self.actions.append("status")
            return StandStatus("android", "stopped", "device", "endpoint", details={"tunnel_alive": False})
        mode = self.mode[client]
        active = self.active == client
        return VpnClientStatus(
            client, client, True, "allow", active, "tun0" if active else None, mode,
            (PACKAGE,) if mode in {"DenySelected", "Bypass"} else (),
            abi_warning="ARM-only" if client == "happ" and self.abi == "x86_64" else None,
        )

    def round(self):
        if not self.process or self.bg:
            return
        self.phase = self.profile_name.upper()
        mark = {
            "addr": "1.1.1.1", "wire_icmp": "skip", "wire_tcp": "ok",
            "modem_icmp": "skip", "modem_tcp": "timeout",
        }
        fields = {
            "phase": self.phase, "took_ms": 1211, "local_ip": "10.0.2.15", "cut": [mark], "pass": [mark],
        }
        if self.conflict != "NONE":
            fields["blocked_by"] = f"network_conflict:{self.conflict}"
        self.entries.append({
            "ts": str(len(self.entries)), "category": "phase", "msg": "раунд проверки ориентиров",
            "fields": fields,
        })

    def apply_profile(self, profile, *, allow_ips, wifi, sni_policy=DEFAULT_SNI_POLICY, allow_sni=None):
        self.actions.append(("profile", profile, wifi))
        previous = self.profile_name
        self.profile_name, self.wifi = profile, wifi
        if profile == "soft":
            self.tspu_sim_running = True
            self.tspu_sim_pid = 4321
            self.sni_policy = sni_policy
            self.allow_sni = tuple(allow_sni or ())
            self.nat_rules = (
                "-A RUMAP_WL_NAT -p tcp --dport 443 -j REDIRECT --to-ports 18443",
                "-A RUMAP_WL_NAT -p tcp --dport 80 -j REDIRECT --to-ports 18443",
            )
        else:
            self.tspu_sim_running = False
            self.tspu_sim_pid = None
            self.sni_policy = None
            self.allow_sni = ()
            self.nat_rules = ()
        if (previous, profile) in self.suppress_auto_round_transitions:
            return
        if not (previous == "off" and profile == "soft"):
            self.round()

    def net_status(self):
        return NetStatus(
            self.profile_name, (), "radio0", self.wifi == "on", self.wifi == "on",
            "wlan0", True, self.active is not None, "tun0" if self.active else None,
            nat_rules=self.nat_rules,
            tspu_sim=TspuSimStatus(
                running=self.tspu_sim_running,
                pid=self.tspu_sim_pid,
                sni_policy=self.sni_policy,
                allow_sni=self.allow_sni,
            ),
        )

    def reset(self):
        self.actions.append("reset")
        self.profile_name, self.wifi = "off", "on"
        self.tspu_sim_running = False
        self.tspu_sim_pid = None
        self.sni_policy = None
        self.allow_sni = ()
        self.nat_rules = ()
        return self.net_status()

    def dump_diagnostics(self):
        return SimpleNamespace(diagnostics={"mock_preset": "clear", "runtime": {
            "phase": self.phase, "network_conflict": self.conflict, "runtime_present": True,
            "work_status": self.work_status, "vpn_active": self.active is not None,
            "battery_onboarding_required": self.battery_onboarding,
        }})

    def navigate(self, tab):
        self.actions.append(("navigate", tab))
        self.tab = tab
        if tab != "check":
            self.check_result = False

    def screen_xml(self):
        if self.battery_onboarding:
            options = ["Продолжить"]
        elif self.tab == "calibration":
            options = ["Остановить"] if self.calibration_running else ["Подобрать скорость"]
        else:
            options = ["77.73.236.0/24, IP или домен", "Проверить", "Настройки VPN", "Проверить снова"]
            if self.phase == "OFF":
                options.insert(0, "Проверить статус сети")
            if self.work_status != "RUNNING":
                options.append("Запустить")
            if self.target:
                options.append(self.target)
            if self.manual_error:
                options.append(self.manual_error)
            if self.check_result:
                options.append("Точечная")
        self.elements = {i * 10 + 5: label for i, label in enumerate(options, 1)}
        nodes = "".join(
            f'<node text="{xml_escape(label)}" enabled="true" bounds="[{i * 10},0][{i * 10 + 10},10]"/>'
            for i, label in enumerate(options, 1)
        )
        return f'<?xml version="1.0" encoding="UTF-8"?><hierarchy>{nodes}</hierarchy>'

    def command(self, argv, **_kwargs):
        args = shlex.split(argv[-1])
        if args[:2] == ["sh", "-c"] and "uiautomator dump" in args[2]:
            return CommandResult(0, self.screen_xml().encode())
        if args[:2] == ["sh", "-c"] and "pkill -f uiautomator" in args[2]:
            self.actions.append("pkill_uiautomator")
            return CommandResult(0)
        if args[:2] == ["input", "tap"]:
            label = self.elements[int(args[2])]
            self.actions.append(("tap", label))
            if label in {"Продолжить", "Настроить позже"}:
                self.battery_onboarding = False
            if label == "Проверить статус сети":
                self.round()
            if label == "Запустить":
                self.work_status = "RUNNING"
                self.round()
            if label == "Остановить":
                self.calibration_running = False
                self.round()
            if label == "Проверить":
                if self.calibration_running:
                    self.manual_error = "orchestrator: наблюдение не запущено"
                    self.check_result = False
                else:
                    self.manual_error = None
                    self.check_result = True
            if label == "Проверить снова" and not self.sticky_conflict:
                self.conflict = "NONE"
                self.round()
        if args[:2] == ["input", "text"]:
            self.target = args[2]
        if args == ["input", "keyevent", "KEYCODE_HOME"]:
            self.bg = True
            self.actions.append("HOME")
        if args[:1] == ["run-as"]:
            return CommandResult(0, "\n".join(json.dumps(row) for row in self.entries).encode())
        if args[:2] == ["svc", "wifi"]:
            self.wifi = "on" if args[-1] == "enable" else "off"
            self.actions.append(("toggle", self.wifi))
            self.round()
        if args[:2] == ["dumpsys", "deviceidle"]:
            if args[2] == "force-idle":
                self.deviceidle = True
                self.actions.append("force-idle")
            elif args[2] == "unforce":
                self.deviceidle = False
                self.actions.append("unforce")
            elif args[2] == "get":
                return CommandResult(0, b"IDLE" if self.deviceidle else b"ACTIVE")
        if args[:2] == ["am", "force-stop"]:
            self.actions.append("force-stop")
            self.process = False
        if args[:2] == ["dumpsys", "package"]:
            return CommandResult(0, b"User 0: stopped=true" if not self.process else b"User 0: stopped=false")
        if args[:1] == ["getprop"]:
            return CommandResult(0, self.abi.encode())
        return CommandResult(0)

    def prepare(self, client):
        self.actions.append(("prepare", client))
        return self.status(client)

    def import_subscription(self, client, *, url, name):
        self.actions.append(("import", client))

    def set_exclude(self, client, *, packages=None, clear=False):
        self.mode[client] = ("AcceptAll" if clear else "DenySelected") if client == "koala" else (
            "Off" if clear else "Bypass"
        )

    def connect(self, client):
        self.actions.append(("connect", client, self.mode[client]))
        if client == "happ" and self.abi == "x86_64":
            raise HappSigillError("Happ SIGILL под libndk_translation")
        self.active = client
        self.conflict = "VPN_BLOCKED" if self.mode[client] in {"AcceptAll", "Off"} else "NONE"
        return self.status(client)

    def disconnect(self, client):
        self.actions.append(("disconnect", client))
        if self.active == client:
            self.active = None
            self.conflict = "NONE"
        return self.status(client)

    def create(self):
        self.user = True
        self.actions.append("create_user")
        return "https://example.invalid/secret"

    def delete(self):
        self.user = False
        self.actions.append("delete_user")
        return {"deleted": True}


class MatrixRunTests(unittest.TestCase):
    def run_matrix(self, stand, *, doze_guard=0.0, nudge_interval=0.0, **options):
        with ExitStack() as stack:
            for name, value in {
                "find_local_adb": Mock(return_value="/fake/adb"),
                "NetEmulationClient": Mock(return_value=SimpleNamespace(
                    status=stand.net_status, apply_profile=stand.apply_profile, reset=stand.reset,
                )),
                "DebugHooksClient": Mock(return_value=stand),
                "VpnClientsManager": Mock(return_value=stand),
                "TemporarySubscription": Mock(return_value=stand),
                "DOZE_DEBOUNCE_GUARD_S": doze_guard,
                "NUDGE_INTERVAL_S": nudge_interval,
            }.items():
                stack.enter_context(patch(f"app_verify.bs_matrix.{name}", value))
            stack.enter_context(patch.dict(os.environ, {"APP_VERIFY_VPN_SUBSCRIPTION_URL": ""}))
            return run_bs_matrix(stand, apk=Path(__file__), phase_timeout=0.01, **options)

    def test_full_matrix_observes_transitions_real_actions_and_x86_happ_skip(self):
        stand = FakeStand()
        report = self.run_matrix(stand)
        self.assertEqual(report["verdict"], "pass")
        self.assertEqual(list(report["scenarios"]), list(SCENARIOS))
        for name in SCENARIOS[:-1]:
            self.assertEqual(report["scenarios"][name]["status"], "pass", report["scenarios"][name])
        scenarios = report["scenarios"]
        self.assertEqual(scenarios["happ"]["status"], "skipped")
        self.assertIn("SIGILL под libndk_translation", scenarios["happ"]["reason"])
        phases = scenarios["cellular-phases"]["metrics"]["phases"]
        self.assertEqual([step["expected"] for step in phases], ["OFF", "SOFT", "HARD", "DOWN", "OFF"])
        self.assertEqual(phases[1]["round"]["fields"]["local_ip"], "10.0.2.15")
        self.assertEqual(scenarios["manual-check"]["metrics"]["manual_result"]["class"], "Точечная")
        self.assertEqual(scenarios["koala-accept-all"]["metrics"]["conflict"], "VPN_BLOCKED")
        self.assertEqual(scenarios["koala-excluded"]["metrics"]["network_conflict"], "NONE")
        self.assertEqual(scenarios["doze-resume"]["metrics"]["deviceidle"], "IDLE")
        self.assertTrue(scenarios["cold-start"]["metrics"]["package_stopped"])
        for action in ("HOME", "force-idle", "unforce", "force-stop", ("toggle", "on"), ("toggle", "off")):
            self.assertIn(action, stand.actions)
        self.assertEqual(stand.actions.count("create_user"), 1)
        self.assertFalse(stand.user)
        self.assertEqual(report["stability"]["crash_count"], 0)
        self.assertEqual(
            stand.actions[-5:],
            ["reset", ("logs", {"package": PACKAGE}), "delete_user", "stop", "status"],
        )
        self.assertNotIn("example.invalid", json.dumps(report))

    def test_happ_on_arm_runs_both_real_tunnel_configurations(self):
        stand = FakeStand(abi="arm64-v8a")
        report = self.run_matrix(stand, scenarios=["happ"])
        self.assertEqual(report["scenarios"]["happ"]["status"], "pass", report)
        self.assertIn(("connect", "happ", "Off"), stand.actions)
        self.assertIn(("connect", "happ", "Bypass"), stand.actions)

    def test_failed_vpn_scenario_still_deletes_user_and_checks_stability(self):
        stand = FakeStand()
        stand.import_subscription = Mock(side_effect=StandError("import: https://example.invalid/secret"))
        stand.logs.crashes.append(LogAnomaly("crash", "fatal", []))
        report = self.run_matrix(stand, scenarios=["koala-excluded"])
        self.assertEqual(report["verdict"], "fail")
        self.assertEqual(report["stability"]["crash_count"], 1)
        self.assertEqual(report["scenarios"]["koala-excluded"]["reason"], "import: [subscription]")
        for name in ("vpn_disconnect_koala", "vpn_disconnect_happ", "net_reset", "temporary_user", "stop"):
            self.assertEqual(report["cleanup"][name]["status"], "pass")
        self.assertFalse(stand.user)

    def test_both_signals_allow_final_cleanup_even_if_one_action_fails(self):
        for signum in (signal.SIGINT, signal.SIGTERM):
            with self.subTest(signal=signum):
                stand = FakeStand()
                stand.import_subscription = Mock(side_effect=lambda *_a, **_kw: signal.raise_signal(signum))
                stand.reset = Mock(side_effect=StandError("net reset failed"))
                previous = signal.getsignal(signum)
                report = self.run_matrix(stand, scenarios=["koala-accept-all"])
                self.assertEqual(report["exit_code"], 128 + signum)
                self.assertEqual(report["cleanup"]["net_reset"]["status"], "fail")
                self.assertEqual(report["cleanup"]["stop"]["status"], "pass")
                self.assertFalse(stand.user)
                self.assertIs(signal.getsignal(signum), previous)

    def test_start_failure_still_stops_emulator(self):
        stand = FakeStand()
        stand.start = Mock(side_effect=StandError("boot failed"))
        report = self.run_matrix(stand)
        self.assertEqual(report["error"], "boot failed")
        self.assertEqual(stand.actions[-2:], ["stop", "status"])

    def test_baseline_clears_stale_cellular_conflict_from_home_recheck(self):
        stand = FakeStand()
        stand.conflict = "CELLULAR_UNAVAILABLE"
        report = self.run_matrix(stand, scenarios=["cold-start"])
        scenario = report["scenarios"]["cold-start"]
        self.assertEqual(scenario["status"], "pass", scenario)
        self.assertEqual(scenario["metrics"]["cleared_conflicts"], ["CELLULAR_UNAVAILABLE"])
        self.assertIn(("tap", "Проверить снова"), stand.actions)
        self.assertEqual(stand.tab, "check")

    def test_baseline_fails_when_home_recheck_cannot_clear_conflict(self):
        stand = FakeStand()
        stand.sticky_conflict = True
        stand.conflict = "VPN_BLOCKED"
        report = self.run_matrix(stand, scenarios=["cold-start"])
        scenario = report["scenarios"]["cold-start"]
        self.assertEqual(scenario["status"], "fail")
        self.assertIn("не снял конфликт VPN_BLOCKED", scenario["reason"])

    def test_cellular_phases_nudges_recheck_when_stuck_in_off(self):
        stand = FakeStand()
        stand.suppress_auto_round_transitions.add(("soft", "hard"))
        original_apply = stand.apply_profile

        def apply_with_off_fallback(profile, *, allow_ips, wifi):
            if (stand.profile_name, profile) == ("soft", "hard"):
                stand.phase = "OFF"
            return original_apply(profile, allow_ips=allow_ips, wifi=wifi)

        stand.apply_profile = apply_with_off_fallback
        report = self.run_matrix(stand, scenarios=["cellular-phases"], nudge_interval=0.0)
        scenario = report["scenarios"]["cellular-phases"]
        self.assertEqual(scenario["status"], "pass", scenario)
        self.assertGreaterEqual(scenario["metrics"]["recheck_nudges"], 1)

    def test_manual_check_stops_auto_calibration_and_retries_on_not_running(self):
        stand = FakeStand()
        stand.calibration_running = True
        report = self.run_matrix(stand, scenarios=["manual-check"])
        scenario = report["scenarios"]["manual-check"]
        self.assertEqual(scenario["status"], "pass", scenario)
        self.assertEqual(scenario["metrics"]["manual_attempts"], 1)
        self.assertEqual(scenario["metrics"]["stopped_calibration"], 1)
        self.assertEqual(scenario["metrics"]["manual_result"]["class"], "Точечная")
        self.assertIn(("tap", "Остановить"), stand.actions)

    def test_manual_check_retries_on_network_mode_changed_error(self):
        stand = FakeStand()
        orig_command = stand.command
        submit_taps = 0

        def network_changed_first_attempt(argv, **kwargs):
            nonlocal submit_taps
            args = shlex.split(argv[-1])
            if args[:2] == ["input", "tap"] and stand.elements.get(int(args[2])) == "Проверить":
                submit_taps += 1
                if submit_taps == 1:
                    stand.actions.append(("tap", "Проверить"))
                    stand.manual_error = "Режим сети изменился во время проверки — результат не отправлен."
                    return CommandResult(0, b"", b"")
                stand.manual_error = None
            return orig_command(argv, **kwargs)

        stand.runner.run.side_effect = network_changed_first_attempt
        report = self.run_matrix(stand, scenarios=["manual-check"])
        scenario = report["scenarios"]["manual-check"]
        self.assertEqual(scenario["status"], "pass", scenario)
        self.assertEqual(scenario["metrics"]["manual_attempts"], 2)
        self.assertEqual(scenario["metrics"]["manual_result"]["class"], "Точечная")

    def test_manual_check_retries_on_timeout_error(self):
        stand = FakeStand()
        orig_command = stand.command
        submit_taps = 0

        def timeout_first_attempt(argv, **kwargs):
            nonlocal submit_taps
            args = shlex.split(argv[-1])
            if args[:2] == ["input", "tap"] and stand.elements.get(int(args[2])) == "Проверить":
                submit_taps += 1
                if submit_taps == 1:
                    stand.actions.append(("tap", "Проверить"))
                    stand.manual_error = "Время ожидания проверки истекло — повторите попытку."
                    return CommandResult(0, b"", b"")
                stand.manual_error = None
            return orig_command(argv, **kwargs)

        stand.runner.run.side_effect = timeout_first_attempt
        report = self.run_matrix(stand, scenarios=["manual-check"])
        scenario = report["scenarios"]["manual-check"]
        self.assertEqual(scenario["status"], "pass", scenario)
        self.assertEqual(scenario["metrics"]["manual_attempts"], 2)
        self.assertEqual(scenario["metrics"]["manual_result"]["class"], "Точечная")

    def test_doze_resume_holds_doze_past_debounce_window(self):
        stand = FakeStand()
        with patch("app_verify.bs_matrix.time.sleep") as sleep_mock:
            report = self.run_matrix(stand, scenarios=["doze-resume"], doze_guard=35.0)
        scenario = report["scenarios"]["doze-resume"]
        self.assertEqual(scenario["status"], "pass", scenario)
        self.assertEqual(scenario["metrics"]["doze_hold_s"], 35.0)
        self.assertTrue(any(call.args and call.args[0] >= 35.0 for call in sleep_mock.call_args_list))

    def test_cold_start_paused_after_launch_records_metric_and_starts_observation(self):
        stand = FakeStand()
        stand.pause_on_cold_launch = True
        report = self.run_matrix(stand, scenarios=["cold-start"])
        scenario = report["scenarios"]["cold-start"]
        self.assertEqual(scenario["status"], "pass", scenario)
        self.assertFalse(scenario["metrics"]["observation_auto_restored"])
        self.assertEqual(scenario["metrics"]["work_status_after_launch"], "PAUSED")
        self.assertEqual(scenario["metrics"]["start_button"], "Запустить")

    def test_cellular_phases_accepts_unknown_when_icmp_unprobed_and_tcp_silent(self):
        stand = FakeStand()

        def no_icmp_round():
            if not stand.process or stand.bg:
                return
            if stand.profile_name in ("hard", "down"):
                stand.phase = "UNKNOWN"
                mark = {
                    "addr": "1.1.1.1", "wire_icmp": "unprobed", "wire_tcp": "answer",
                    "modem_icmp": "unprobed", "modem_tcp": "silence",
                }
            else:
                stand.phase = stand.profile_name.upper()
                mark = {
                    "addr": "1.1.1.1", "wire_icmp": "unprobed", "wire_tcp": "answer",
                    "modem_icmp": "unprobed", "modem_tcp": "answer",
                }
            stand.entries.append({
                "ts": str(len(stand.entries)), "category": "phase", "msg": "раунд проверки ориентиров",
                "fields": {"phase": stand.phase, "took_ms": 1200, "local_ip": "10.0.2.15", "cut": [mark], "pass": [mark]},
            })

        stand.round = no_icmp_round
        report = self.run_matrix(stand, scenarios=["cellular-phases"])
        scenario = report["scenarios"]["cellular-phases"]
        self.assertEqual(scenario["status"], "pass", scenario)
        self.assertFalse(scenario["metrics"]["icmp_available"])
        self.assertEqual(
            [step["round"]["fields"]["phase"] for step in scenario["metrics"]["phases"]],
            ["OFF", "SOFT", "UNKNOWN", "UNKNOWN", "OFF"],
        )

    def test_manual_check_uses_wifi_for_domain_and_cellular_only_for_ip(self):
        stand_domain = FakeStand()
        rep_domain = self.run_matrix(stand_domain, scenarios=["manual-check"], manual_target="ya.ru")
        self.assertEqual(rep_domain["scenarios"]["manual-check"]["status"], "pass", rep_domain)
        self.assertEqual(rep_domain["scenarios"]["manual-check"]["metrics"]["manual_wifi"], "on")
        self.assertIn(("profile", "soft", "on"), stand_domain.actions)

        stand_ip = FakeStand()
        rep_ip = self.run_matrix(stand_ip, scenarios=["manual-check"], manual_target="77.88.55.242")
        self.assertEqual(rep_ip["scenarios"]["manual-check"]["status"], "pass", rep_ip)
        self.assertEqual(rep_ip["scenarios"]["manual-check"]["metrics"]["manual_wifi"], "off")
        self.assertIn(("profile", "soft", "off"), stand_ip.actions)

    def test_manual_check_retaps_submit_when_first_tap_is_swallowed(self):
        stand = FakeStand()
        orig_command = stand.command
        submit_taps = 0

        def swallow_first_submit(argv, **kwargs):
            nonlocal submit_taps
            args = shlex.split(argv[-1])
            if args[:2] == ["input", "tap"] and stand.elements.get(int(args[2])) == "Проверить":
                submit_taps += 1
                if submit_taps == 1:
                    stand.actions.append(("tap", "Проверить"))
                    return CommandResult(0, b"", b"")
            return orig_command(argv, **kwargs)

        stand.runner.run.side_effect = swallow_first_submit
        report = self.run_matrix(stand, scenarios=["manual-check"])
        scenario = report["scenarios"]["manual-check"]
        self.assertEqual(scenario["status"], "pass", scenario)
        self.assertEqual(scenario["metrics"]["manual_submit_retaps"], 1)
        self.assertEqual(scenario["metrics"]["manual_result"]["class"], "Точечная")

    def test_manual_check_retries_after_temporary_wallet_limit_warning(self):
        stand = FakeStand()
        orig_command = stand.command
        submit_taps = 0

        def wallet_limit_first_attempt(argv, **kwargs):
            nonlocal submit_taps
            args = shlex.split(argv[-1])
            if args[:2] == ["input", "tap"] and stand.elements.get(int(args[2])) == "Проверить":
                submit_taps += 1
                if submit_taps == 1:
                    stand.actions.append(("tap", "Проверить"))
                    stand.manual_error = "Достигнут временный лимит проверок — повторите попытку позже."
                    return CommandResult(0, b"", b"")
                stand.manual_error = None
            return orig_command(argv, **kwargs)

        stand.runner.run.side_effect = wallet_limit_first_attempt
        report = self.run_matrix(stand, scenarios=["manual-check"])
        scenario = report["scenarios"]["manual-check"]
        self.assertEqual(scenario["status"], "pass", scenario)
        self.assertEqual(scenario["metrics"]["manual_attempts"], 2)
        self.assertEqual(scenario["metrics"]["manual_result"]["class"], "Точечная")

    def test_koala_excluded_recovers_from_transient_cellular_unavailable(self):
        stand = FakeStand()
        original_apply = stand.apply_profile

        def apply_with_transient_cellular_loss(profile, *, allow_ips, wifi):
            result = original_apply(profile, allow_ips=allow_ips, wifi=wifi)
            if profile == "soft" and wifi == "off" and stand.active == "koala":
                stand.conflict = "CELLULAR_UNAVAILABLE"
                stand.phase = "OFF"
            return result

        stand.apply_profile = apply_with_transient_cellular_loss
        report = self.run_matrix(stand, scenarios=["koala-excluded"])
        scenario = report["scenarios"]["koala-excluded"]
        self.assertEqual(scenario["status"], "pass", scenario)
        self.assertEqual(scenario["metrics"]["cleared_conflicts"], ["CELLULAR_UNAVAILABLE"])
        self.assertEqual(scenario["metrics"]["network_conflict"], "NONE")

    def test_doze_resume_leave_idle_failure_stops_remaining_scenarios(self):
        stand = FakeStand()
        orig_command = stand.command

        def fail_unforce(argv, **kwargs):
            args = shlex.split(argv[-1])
            if args == ["dumpsys", "deviceidle", "unforce"]:
                return CommandResult(1, b"", b"deviceidle unforce failed")
            return orig_command(argv, **kwargs)

        stand.runner.run.side_effect = fail_unforce
        report = self.run_matrix(stand, scenarios=["doze-resume", "cold-start", "happ"])
        self.assertEqual(report["verdict"], "fail")
        self.assertEqual(report["scenarios"]["doze-resume"]["status"], "fail")
        self.assertEqual(report["cleanup"]["after_doze_resume"]["status"], "fail")
        self.assertEqual(report["scenarios"]["cold-start"]["status"], "skipped")
        self.assertEqual(report["scenarios"]["cold-start"]["reason"], "Сценарий не запущен")
        self.assertEqual(report["scenarios"]["happ"]["status"], "skipped")
        self.assertEqual(report["scenarios"]["happ"]["reason"], "Сценарий не запущен")

    def test_soft_profile_uses_ip_only_tspu_sim_and_stops_on_transitions_and_reset(self):
        stand = FakeStand()
        report = self.run_matrix(stand, scenarios=["cellular-phases", "wifi-cellular"])
        self.assertEqual(report["verdict"], "pass", report)

        cellular_nets = report["scenarios"]["cellular-phases"]["metrics"]["networks"]
        self.assertEqual(
            [(net["profile"], net["tspu_sim"]["running"], bool(net["nat_rules"])) for net in cellular_nets],
            [
                ("off", False, False),
                ("soft", True, True),
                ("hard", False, False),
                ("down", False, False),
                ("off", False, False),
            ],
        )
        soft_net = cellular_nets[1]
        self.assertEqual(soft_net["tspu_sim"]["sni_policy"], "ip-only")
        self.assertEqual(soft_net["tspu_sim"]["allow_sni"], [])

        wifi_nets = report["scenarios"]["wifi-cellular"]["metrics"]["networks"]
        self.assertEqual(
            [(net["profile"], net["tspu_sim"]["running"], bool(net["nat_rules"])) for net in wifi_nets],
            [("off", False, False), ("soft", True, True)],
        )

        reset_details = report["cleanup"]["net_reset"]["details"]
        self.assertEqual(reset_details["profile"], "off")
        self.assertFalse(reset_details["tspu_sim"]["running"])
        self.assertEqual(reset_details["nat_rules"], [])
        self.assertFalse(stand.tspu_sim_running)
        self.assertEqual(stand.nat_rules, ())

    def test_soft_profile_fails_if_tspu_sim_not_running_and_cleanup_still_resets(self):
        stand = FakeStand()
        original_apply = stand.apply_profile

        def apply_with_dead_sim(profile, *, allow_ips, wifi):
            original_apply(profile, allow_ips=allow_ips, wifi=wifi)
            if profile == "soft":
                stand.tspu_sim_running = False
                stand.tspu_sim_pid = None

        stand.apply_profile = apply_with_dead_sim
        clock = [0.0]

        def fake_sleep(seconds):
            clock[0] += seconds

        with (
            patch("app_verify.bs_matrix.time.monotonic", side_effect=lambda: clock[0]),
            patch("app_verify.bs_matrix.time.sleep", side_effect=fake_sleep),
        ):
            report = self.run_matrix(stand, scenarios=["wifi-cellular"])
        self.assertEqual(report["verdict"], "fail")
        self.assertEqual(report["scenarios"]["wifi-cellular"]["status"], "fail")
        self.assertIn("Не установилась топология soft", report["scenarios"]["wifi-cellular"]["reason"])
        self.assertEqual(report["cleanup"]["net_reset"]["status"], "pass")
        self.assertFalse(stand.tspu_sim_running)

    def test_failed_scenario_in_soft_resets_tspu_sim_before_next_scenario_and_on_finish(self):
        stand = FakeStand()
        original_round = stand.round

        def drop_soft_round_for_wifi():
            if stand.profile_name == "soft" and stand.wifi == "on":
                return
            original_round()

        stand.round = drop_soft_round_for_wifi
        report = self.run_matrix(stand, scenarios=["wifi-cellular", "cold-start"])
        self.assertEqual(report["verdict"], "fail")
        self.assertEqual(report["scenarios"]["wifi-cellular"]["status"], "fail")
        self.assertEqual(report["scenarios"]["cold-start"]["status"], "pass", report["scenarios"]["cold-start"])

        cold_nets = report["scenarios"]["cold-start"]["metrics"]["networks"]
        self.assertEqual(cold_nets[0]["profile"], "off")
        self.assertFalse(cold_nets[0]["tspu_sim"]["running"])
        self.assertEqual(cold_nets[1]["profile"], "soft")
        self.assertTrue(cold_nets[1]["tspu_sim"]["running"])

        self.assertEqual(report["cleanup"]["net_reset"]["status"], "pass")
        self.assertFalse(report["cleanup"]["net_reset"]["details"]["tspu_sim"]["running"])
        self.assertEqual(report["cleanup"]["net_reset"]["details"]["nat_rules"], [])

    def test_reset_network_fails_if_tspu_sim_or_nat_rules_remain(self):
        for case, bad_status, expected_reason in (
            (
                "tspu_sim_running",
                NetStatus(
                    "off", (), "radio0", True, True, "wlan0", True, False, None,
                    tspu_sim=TspuSimStatus(running=True, pid=999, sni_policy="ip-only"),
                ),
                "net reset не остановил tspu-sim",
            ),
            (
                "nat_rules_leftover",
                NetStatus(
                    "off", (), "radio0", True, True, "wlan0", True, False, None,
                    nat_rules=("-A RUMAP_WL_NAT -p tcp --dport 443 -j REDIRECT --to-ports 18443",),
                ),
                "net reset не очистил NAT-правила БС",
            ),
        ):
            with self.subTest(case=case):
                stand = FakeStand()
                stand.reset = Mock(return_value=bad_status)
                report = self.run_matrix(stand, scenarios=["wifi-cellular"])
                self.assertEqual(report["verdict"], "fail")
                self.assertEqual(report["cleanup"]["net_reset"]["status"], "fail")
                self.assertIn(expected_reason, report["cleanup"]["net_reset"]["reason"])

    def test_network_checks_tspu_sim_across_all_profiles(self):
        cases = (
            ("soft", None, True),
            ("tls-reset", None, True),
            ("cgnat-cap", None, True),
            ("half-bs", None, True),
            ("yota-rst", "tspu-sim", True),
            ("yota-rst", None, False),
            ("off", None, False),
            ("hard", None, False),
            ("down", None, False),
            ("icmp-unreach", None, False),
        )
        for profile, fallback, expected_running in cases:
            with self.subTest(profile=profile, fallback=fallback, expected_running=expected_running):
                stand = FakeStand()
                status = NetStatus(
                    profile, (), "radio0", False, False, "wlan0", True, False, None,
                    fallback=fallback,
                    tspu_sim=TspuSimStatus(running=expected_running, pid=123 if expected_running else None),
                )
                with (
                    patch("app_verify.bs_matrix.find_local_adb", return_value="/fake/adb"),
                    patch("app_verify.bs_matrix.NetEmulationClient", return_value=SimpleNamespace(status=lambda: status)),
                    patch("app_verify.bs_matrix.DebugHooksClient", return_value=stand),
                    patch("app_verify.bs_matrix.VpnClientsManager", return_value=stand),
                ):
                    matrix = Matrix(stand, subscription_url="", allow_ips=[], phase_timeout=0.01, manual_target="ya.ru")
                    matrix.network(profile, "off")
                    self.assertEqual(matrix.metrics["last_network"]["tspu_sim"]["running"], expected_running)

                wrong_status = NetStatus(
                    profile, (), "radio0", False, False, "wlan0", True, False, None,
                    fallback=fallback,
                    tspu_sim=TspuSimStatus(running=not expected_running, pid=123 if not expected_running else None),
                )
                clock = [0.0]

                def fake_sleep(seconds):
                    clock[0] += seconds

                with (
                    patch("app_verify.bs_matrix.find_local_adb", return_value="/fake/adb"),
                    patch("app_verify.bs_matrix.NetEmulationClient", return_value=SimpleNamespace(status=lambda: wrong_status)),
                    patch("app_verify.bs_matrix.DebugHooksClient", return_value=stand),
                    patch("app_verify.bs_matrix.VpnClientsManager", return_value=stand),
                    patch("app_verify.bs_matrix.time.monotonic", side_effect=lambda: clock[0]),
                    patch("app_verify.bs_matrix.time.sleep", side_effect=fake_sleep),
                ):
                    matrix = Matrix(stand, subscription_url="", allow_ips=[], phase_timeout=0.01, manual_target="ya.ru")
                    with self.assertRaisesRegex(StandError, f"Не установилась топология {profile}"):
                        matrix.network(profile, "off")


class SubscriptionTests(unittest.TestCase):
    def test_cleanup_looks_up_user_when_creation_response_was_lost(self):
        with patch("app_verify.remnawave._config", return_value=("https://panel.invalid", "token", "")):
            subscription = TemporarySubscription()
        with patch.object(subscription, "_request", side_effect=[
            StandError("lost response"), {"response": {"uuid": "test-uuid"}}, {}, None,
        ]) as request:
            with self.assertRaises(StandError):
                subscription.create()
            self.assertTrue(subscription.delete()["deleted"])
        self.assertEqual(request.call_args_list[2].args, ("DELETE", "/api/users/test-uuid"))

    def test_remnawave_config_wraps_read_oserror_in_stand_error(self):
        with (
            patch.dict(os.environ, {}, clear=True),
            patch("app_verify.remnawave.Path.read_text", side_effect=PermissionError("denied")),
        ):
            with self.assertRaises(StandError) as ctx:
                remnawave_config()
        self.assertIsNone(ctx.exception.__cause__)
        self.assertTrue(ctx.exception.__suppress_context__)

    def test_remnawave_config_wraps_ssh_errors_in_stand_error(self):
        for exc in (
            subprocess.TimeoutExpired(["ssh", "leaseweb-nl"], 10),
            FileNotFoundError("ssh not found"),
        ):
            with (
                self.subTest(exc=type(exc).__name__),
                patch.dict(os.environ, {}, clear=True),
                patch("app_verify.remnawave.Path.read_text", side_effect=FileNotFoundError),
                patch("app_verify.remnawave.subprocess.run", side_effect=exc),
            ):
                with self.assertRaises(StandError) as ctx:
                    remnawave_config()
                self.assertIsNone(ctx.exception.__cause__)
                self.assertTrue(ctx.exception.__suppress_context__)


class RemnawaveUserFormatTests(unittest.TestCase):
    USER = {
        "id": 192, "shortUuid": "short", "username": "bs_matrix_x", "status": "ACTIVE",
        "subscriptionUrl": "https://sub.invalid/short",
    }

    def subscription(self, host=""):
        with patch("app_verify.remnawave._config", return_value=("https://panel.invalid", "token", host)):
            return TemporarySubscription()

    def test_create_parses_remnawave_numeric_id_and_is_idempotent(self):
        subscription = self.subscription()
        with patch.object(subscription, "_request", return_value={"response": dict(self.USER)}) as request:
            self.assertEqual(subscription.create(), "https://sub.invalid/short")
            self.assertEqual(subscription.create(), "https://sub.invalid/short")
        self.assertEqual(request.call_count, 1)
        self.assertEqual(request.call_args.args[:2], ("POST", "/api/users"))
        self.assertEqual(subscription.user_id, "192")

    def test_create_builds_url_from_short_uuid_and_looks_up_missing_id(self):
        subscription = self.subscription("sub.invalid")
        user = {key: value for key, value in self.USER.items() if key != "subscriptionUrl"}
        with patch.object(subscription, "_request", side_effect=[
            {"response": {"username": subscription.username}}, {"response": user},
        ]) as request:
            self.assertEqual(subscription.create(), "https://sub.invalid/short")
        self.assertEqual(request.call_args_list[1].args, ("GET", f"/api/users/by-username/{subscription.username}"))
        self.assertEqual(subscription.user_id, "192")

    def test_repeated_create_after_conflict_reuses_existing_user(self):
        subscription = self.subscription()
        with patch.object(subscription, "_request", side_effect=[
            StandError("Remnawave POST: HTTP 400"), {"response": dict(self.USER)},
        ]) as request:
            self.assertEqual(subscription.create(), "https://sub.invalid/short")
            self.assertEqual(subscription.create(), "https://sub.invalid/short")
        self.assertEqual([call.args[0] for call in request.call_args_list], ["POST", "GET"])

    def test_retry_after_failed_create_does_not_post_twice_when_user_exists(self):
        subscription = self.subscription()
        with patch.object(subscription, "_request", side_effect=[
            {"response": {"id": 192}}, {"response": dict(self.USER)},
        ]) as request:
            with self.assertRaises(StandError):
                subscription.create()
            self.assertEqual(subscription.create(), "https://sub.invalid/short")
        self.assertEqual([call.args[0] for call in request.call_args_list], ["POST", "GET"])

    def test_create_failure_without_user_is_reported(self):
        subscription = self.subscription()
        with patch.object(subscription, "_request", side_effect=[StandError("Remnawave POST: HTTP 500"), None]):
            with self.assertRaisesRegex(StandError, "HTTP 500"):
                subscription.create()

    def test_delete_uses_numeric_id_and_verifies_absence(self):
        subscription = self.subscription()
        with patch.object(subscription, "_request", side_effect=[
            {"response": dict(self.USER)}, {}, None,
        ]) as request:
            subscription.create()
            self.assertEqual(subscription.delete(), {"deleted": True, "username": subscription.username})
        self.assertEqual(request.call_args_list[1].args, ("DELETE", "/api/users/192"))
        self.assertEqual(request.call_args_list[2].args, ("GET", f"/api/users/by-username/{subscription.username}"))

    def test_delete_looks_up_numeric_id_when_create_response_was_lost(self):
        subscription = self.subscription()
        subscription.create_attempted = True
        with patch.object(subscription, "_request", side_effect=[{"response": dict(self.USER)}, {}, None]) as request:
            self.assertTrue(subscription.delete()["deleted"])
        self.assertEqual(request.call_args_list[1].args, ("DELETE", "/api/users/192"))

    def test_delete_fails_when_user_survives(self):
        subscription = self.subscription()
        with patch.object(subscription, "_request", side_effect=[
            {"response": dict(self.USER)}, {}, {"response": dict(self.USER)},
        ]):
            subscription.create()
            with self.assertRaisesRegex(StandError, "всё ещё существует"):
                subscription.delete()


class UiDumpTests(unittest.TestCase):
    run_matrix = MatrixRunTests.run_matrix

    def test_adb_uiautomator_is_used_directly_without_mobile_mcp(self):
        stand = FakeStand()
        report = self.run_matrix(stand, scenarios=["happ"])
        self.assertEqual(report["verdict"], "skipped")
        self.assertEqual(report["setup_metrics"]["ui_driver"], "adb-uiautomator")
        self.assertNotIn("mcp_error", report["setup_metrics"])

    def test_failed_accessibility_dump_is_retried_as_empty_screen(self):
        stand = FakeStand()
        original = stand.runner.run.side_effect

        def command(argv, **kwargs):
            if "uiautomator dump" in argv[-1]:
                return CommandResult(1, b"", b"ERROR: could not get idle state.")
            return original(argv, **kwargs)

        stand.runner.run.side_effect = command
        report = self.run_matrix(stand, scenarios=["happ"])
        self.assertEqual(report["verdict"], "skipped")
        self.assertIn("could not get idle state", report["setup_metrics"]["ui_dump_error"])

    def test_killed_dump_cleans_up_uiautomator_and_battery_onboarding_retries(self):
        stand = FakeStand()
        stand.battery_onboarding = True
        original = stand.runner.run.side_effect
        attempts = {"count": 0}

        def command(argv, **kwargs):
            if "uiautomator dump" in argv[-1]:
                attempts["count"] += 1
                if attempts["count"] == 1:
                    return CommandResult(137, b"", b"Killed")
            return original(argv, **kwargs)

        stand.runner.run.side_effect = command
        with patch("app_verify.bs_matrix.time.sleep"):
            report = self.run_matrix(stand, scenarios=["happ"])
        self.assertEqual(report["verdict"], "skipped", report)
        self.assertIn("pkill_uiautomator", stand.actions)
        self.assertIn(("tap", "Продолжить"), stand.actions)
        self.assertFalse(stand.battery_onboarding)


class ProfileMatrixStand(FakeStand):
    EXPECTED_STATE = {
        "off": (("Off", "Healthy"), ("Off", "Healthy"), "OFF"),
        "soft": (("Filtered", "Healthy"), ("Off", "Healthy"), "SOFT"),
        "yota-rst": (("Filtered", "Healthy"), ("Filtered", "Healthy"), "SOFT"),
        "tls-reset": (("Filtered", "Healthy"), ("Off", "Healthy"), "SOFT"),
        "half-bs": (("Filtered", "Healthy"), ("Off", "Healthy"), "SOFT"),
        "hard": (("Hard", "Healthy"), ("Hard", "Degraded"), "HARD"),
        "down": (("Filtered", "Down"), ("Unknown", "Down"), "DOWN"),
    }

    def __init__(self, *, abi="x86_64", points_v2_url=None):
        super().__init__(abi=abi)
        self.tcp_policy = "Off"
        self.tcp_health = "Healthy"
        self.icmp_policy = "Off"
        self.icmp_health = "Healthy"
        self.overall_health = None
        self.state_overrides = {}
        self.home_ui_override = None
        self.mock_points_v2_url = points_v2_url
        self.points_event_overrides = {}
        self.skip_points_post_for = set()
        self.reverse_ports = []
        self.center_url_calls = []
        self.logs = LogReport("android", "01-01 00:00:00.000  100  100 I rumap: sample log line\n", None)

    def set_center_url(self, center_url):
        self.center_url_calls.append(center_url)
        self.actions.append(("set_center_url", center_url))
        return SimpleNamespace(ok=True, command="set_center_url", detail=center_url or "")

    def clear_center_url(self):
        self.center_url_calls.append(None)
        self.actions.append(("clear_center_url", None))
        return SimpleNamespace(ok=True, command="set_center_url", detail="")

    def screenshot(self, output_path):
        self.actions.append(("screenshot", str(output_path)))
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(b"\x89PNG\r\n\x1a\nfake-png-payload-0123456789")
        return SimpleNamespace(
            to_dict=lambda: {"kind": "screenshot", "path": str(out), "size_bytes": out.stat().st_size, "valid": True},
        )

    def command(self, argv, **_kwargs):
        if len(argv) >= 4 and argv[1:3] == ["-s", self.config.local_serial] and argv[3] == "reverse":
            if argv[4] == "--remove":
                self.actions.append(("reverse_remove", argv[5]))
            else:
                self.actions.append(("reverse", argv[4], argv[5]))
                port = int(argv[4].split(":")[1])
                self.reverse_ports.append(port)
                self.mock_points_v2_url = f"http://127.0.0.1:{port}/points/v2"
            return CommandResult(0, b"", b"")
        return super().command(argv, **_kwargs)

    def apply_profile(self, profile, *, allow_ips, wifi, sni_policy=DEFAULT_SNI_POLICY, allow_sni=None):
        self.actions.append(("profile", profile, wifi))
        previous = self.profile_name
        self.profile_name, self.wifi = profile, wifi
        self.tspu_sim_running = profile in {"soft", "tls-reset", "cgnat-cap", "half-bs"}
        self.tspu_sim_pid = 4321 if self.tspu_sim_running else None
        self.nat_rules = ("-A RUMAP_WL_NAT -p tcp --dport 443 -j REDIRECT --to-ports 18443",) if self.tspu_sim_running else ()
        if not (previous == "off" and profile == "soft"):
            self.round()

    def round(self):
        if not self.process or self.bg:
            return
        (tcp_policy, tcp_health), (icmp_policy, icmp_health), phase = self.state_overrides.get(
            self.profile_name, self.EXPECTED_STATE[self.profile_name],
        )
        self.tcp_policy = tcp_policy
        self.tcp_health = tcp_health
        self.icmp_policy = icmp_policy
        self.icmp_health = icmp_health
        self.phase = phase
        mark = {
            "addr": "1.1.1.1", "wire_icmp": "ok", "wire_tcp": "ok",
            "modem_icmp": "timeout", "modem_tcp": "timeout",
        }
        fields = {
            "phase": self.phase, "took_ms": 950, "local_ip": "10.0.2.15",
            "cut": [mark], "pass": [mark],
            "protocols": {
                "tcp": {"policy": self.tcp_policy, "health": self.tcp_health},
                "icmp": {"policy": self.icmp_policy, "health": self.icmp_health},
            },
        }
        self.entries.append({
            "ts": str(len(self.entries)), "category": "phase", "msg": "раунд проверки ориентиров",
            "fields": fields,
        })
        if self.mock_points_v2_url and self.profile_name not in self.skip_points_post_for:
            self._post_points_event()

    def _post_points_event(self):
        if self.profile_name == "off":
            reachability, failure_kind = "pass", "none"
        elif self.profile_name in {"soft", "yota-rst", "tls-reset", "half-bs"}:
            reachability = "negative"
            failure_kind = "fast_reject" if self.profile_name in {"yota-rst", "tls-reset"} else "silent_timeout"
        elif self.profile_name == "hard":
            reachability, failure_kind = "negative", "silent_timeout"
        else:
            reachability, failure_kind = "negative", "silent_timeout"
        event = {
            "profile": self.profile_name,
            "reachability": reachability,
            "failure_kind": failure_kind,
            "frame_policy": self.tcp_policy.lower(),
            "frame_health": (self.overall_health or self.tcp_health).lower(),
        }
        event.update(self.points_event_overrides.get(self.profile_name, {}))
        req = urllib.request.Request(
            self.mock_points_v2_url,
            data=json.dumps({"events": [event]}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=2.0) as resp:
            resp.read()

    def dump_diagnostics(self):
        runtime = {
            "phase": self.phase,
            "network_conflict": self.conflict,
            "runtime_present": True,
            "work_status": self.work_status,
            "vpn_active": self.active is not None,
            "battery_onboarding_required": self.battery_onboarding,
            "protocols": {
                "tcp": {"policy": self.tcp_policy, "health": self.tcp_health},
                "icmp": {"policy": self.icmp_policy, "health": self.icmp_health},
            },
        }
        if self.overall_health is not None:
            runtime["health"] = self.overall_health
        return SimpleNamespace(diagnostics={"mock_preset": "clear", "runtime": runtime})

    def screen_xml(self):
        if self.tab == "home" and not self.battery_onboarding:
            if self.home_ui_override is not None:
                override = self.home_ui_override(self) if callable(self.home_ui_override) else self.home_ui_override
                if override is not None:
                    options = list(override)
                else:
                    options = self._default_home_options()
            else:
                options = self._default_home_options()
            self.elements = {i * 10 + 5: label for i, label in enumerate(options, 1)}
            nodes = "".join(
                f'<node text="{xml_escape(label)}" enabled="true" bounds="[{i * 10},0][{i * 10 + 10},10]"/>'
                for i, label in enumerate(options, 1)
            )
            return f'<?xml version="1.0" encoding="UTF-8"?><hierarchy>{nodes}</hierarchy>'
        return super().screen_xml()

    def _default_home_options(self):
        policy_map = {
            "Off": "Ограничений нет",
            "Filtered": "Белые списки",
            "Hard": "Жёсткий режим",
            "Unknown": "Определяем сеть…",
        }
        options = [policy_map.get(self.tcp_policy, "Определяем сеть…")]
        health = self.overall_health
        if health is None:
            proto_healths = (self.tcp_health, self.icmp_health)
            if "Down" in proto_healths:
                health = "Down"
            elif "Degraded" in proto_healths:
                health = "Degraded"
            else:
                health = "Healthy"
        if health == "Down":
            options.append("Нет связи")
        elif health == "Degraded":
            options.append("Канал нестабилен")
        if self.work_status != "RUNNING":
            options.append("Запустить")
        return options


class ProfileMatrixTests(unittest.TestCase):
    run_matrix = MatrixRunTests.run_matrix

    def test_profile_matrix_chain_verifies_tcp_and_icmp_policy_and_health(self):
        stand = ProfileMatrixStand()
        report = self.run_matrix(stand, scenarios=["profile-matrix"])
        self.assertEqual(report["verdict"], "pass", report)
        scenario = report["scenarios"]["profile-matrix"]
        self.assertEqual(scenario["status"], "pass")
        steps = scenario["metrics"]["steps"]
        self.assertEqual([step["profile"] for step in steps], list(PROFILE_MATRIX_CHAIN))
        self.assertEqual(
            steps[0]["tcp"], {"policy": "Off", "health": "Healthy"},
        )
        self.assertEqual(
            steps[5]["icmp"], {"policy": "Hard", "health": "Degraded"},
        )
        self.assertEqual(
            steps[6]["tcp"], {"policy": "Filtered", "health": "Down"},
        )

    def test_profile_matrix_fails_on_tcp_or_icmp_policy_health_mismatch(self):
        bad_cases = (
            ("down_false_hard_tcp", "down", (("Hard", "Down"), ("Filtered", "Down"), "DOWN")),
            ("down_false_hard_icmp", "down", (("Filtered", "Down"), ("Hard", "Down"), "DOWN")),
            ("hard_wrong_tcp_policy", "hard", (("Filtered", "Healthy"), ("Hard", "Healthy"), "HARD")),
            ("soft_wrong_icmp_health", "soft", (("Filtered", "Healthy"), ("Off", "Down"), "SOFT")),
            ("off_wrong_tcp_policy", "off", (("Filtered", "Healthy"), ("Off", "Healthy"), "OFF")),
        )
        for case_name, bad_profile, override in bad_cases:
            with self.subTest(case=case_name):
                stand = ProfileMatrixStand()
                stand.state_overrides[bad_profile] = override
                report = self.run_matrix(stand, scenarios=["profile-matrix"])
                self.assertEqual(report["verdict"], "fail")
                self.assertEqual(report["exit_code"], 2)
                self.assertEqual(report["scenarios"]["profile-matrix"]["status"], "fail")
                self.assertEqual(report["cleanup"]["net_reset"]["status"], "pass")

    def test_profile_matrix_fails_when_channel_marker_appears_on_healthy(self):
        stand = ProfileMatrixStand()
        stand.home_ui_override = lambda s: (
            ["Белые списки", "Канал нестабилен"] if s.profile_name == "soft" else None
        )
        report = self.run_matrix(stand, scenarios=["profile-matrix"])
        self.assertEqual(report["verdict"], "fail")
        self.assertEqual(report["exit_code"], 2)
        self.assertEqual(report["scenarios"]["profile-matrix"]["status"], "fail")
        self.assertIn("Healthy", report["scenarios"]["profile-matrix"]["reason"])

    def test_profile_matrix_fails_when_channel_marker_missing_on_down(self):
        stand = ProfileMatrixStand()
        stand.home_ui_override = lambda s: (
            ["Белые списки"] if s.profile_name == "down" else None
        )
        report = self.run_matrix(stand, scenarios=["profile-matrix"])
        self.assertEqual(report["verdict"], "fail")
        self.assertEqual(report["exit_code"], 2)
        self.assertEqual(report["scenarios"]["profile-matrix"]["status"], "fail")
        self.assertIn("Down", report["scenarios"]["profile-matrix"]["reason"])

    def test_profile_matrix_fails_immediately_on_crash(self):
        stand = ProfileMatrixStand()
        orig_round = stand.round

        def crash_on_tls_reset():
            orig_round()
            if stand.profile_name == "tls-reset":
                stand.logs.crashes.append(LogAnomaly("crash", "FATAL EXCEPTION", ["java.lang.RuntimeException"]))

        stand.round = crash_on_tls_reset
        report = self.run_matrix(stand, scenarios=["profile-matrix"])
        self.assertEqual(report["verdict"], "fail")
        self.assertEqual(report["exit_code"], 2)
        self.assertIn("crash", report["scenarios"]["profile-matrix"]["reason"].lower())
        # Убеждаемся, что упали на tls-reset, не дожидаясь hard/down.
        visited = [step["profile"] for step in report["scenarios"]["profile-matrix"]["metrics"]["steps"]]
        self.assertNotIn("hard", visited)

    def test_profile_matrix_uses_external_points_v2_url_and_verifies_events(self):
        with PointsV2MockServer() as server:
            stand = ProfileMatrixStand(points_v2_url=server.url)
            report = self.run_matrix(stand, scenarios=["profile-matrix"], points_v2_url=server.url)
            self.assertEqual(report["verdict"], "pass", report)
            self.assertEqual(stand.reverse_ports, [])
            self.assertGreaterEqual(len(server.events()), len(PROFILE_MATRIX_CHAIN))
            self.assertGreaterEqual(
                report["scenarios"]["profile-matrix"]["metrics"]["points_v2_events_total"],
                len(PROFILE_MATRIX_CHAIN),
            )

    def test_profile_matrix_fails_on_invalid_or_missing_points_v2_events(self):
        invalid_cases = (
            ("invalid_reachability", {"soft": {"reachability": "bogus"}}),
            ("pass_with_non_empty_failure_kind", {"off": {"reachability": "pass", "failure_kind": "silent_timeout"}}),
            ("negative_with_none_failure_kind", {"soft": {"reachability": "negative", "failure_kind": "none"}}),
            ("invalid_failure_kind", {"tls-reset": {"failure_kind": "weird_err"}}),
            ("false_hard_frame_policy_on_down", {"down": {"frame_policy": "hard"}}),
            ("wrong_frame_health_on_down", {"down": {"frame_health": "healthy"}}),
        )
        for case_name, overrides in invalid_cases:
            with self.subTest(case=case_name):
                stand = ProfileMatrixStand()
                stand.points_event_overrides.update(overrides)
                report = self.run_matrix(stand, scenarios=["profile-matrix"])
                self.assertEqual(report["verdict"], "fail")
                self.assertEqual(report["exit_code"], 2)
                self.assertEqual(report["scenarios"]["profile-matrix"]["status"], "fail")

        stand_missing = ProfileMatrixStand()
        stand_missing.skip_points_post_for.add("tls-reset")
        report_missing = self.run_matrix(stand_missing, scenarios=["profile-matrix"])
        self.assertEqual(report_missing["verdict"], "fail")
        self.assertEqual(report_missing["exit_code"], 2)
        self.assertIn("/points/v2", report_missing["scenarios"]["profile-matrix"]["reason"])

    def test_profile_matrix_failure_collects_artifacts_resets_to_off_and_stops_server(self):
        stand = ProfileMatrixStand()
        stand.state_overrides["tls-reset"] = (("Hard", "Healthy"), ("Off", "Healthy"), "HARD")
        with tempfile.TemporaryDirectory() as tmpdir:
            artifacts_dir = Path(tmpdir)
            report = self.run_matrix(stand, scenarios=["profile-matrix"], artifacts_dir=artifacts_dir)
            self.assertEqual(report["verdict"], "fail")
            self.assertEqual(report["exit_code"], 2)
            entry = report["scenarios"]["profile-matrix"]
            self.assertEqual(entry["status"], "fail")
            artifacts = entry["failure_artifacts"]
            self.assertEqual(artifacts["net_status"]["profile"], "tls-reset")
            self.assertTrue(artifacts["net_status"]["tspu_sim"]["running"])
            self.assertTrue(artifacts["ui_dump"])
            self.assertIn("sample log line", artifacts["logcat"])
            self.assertTrue(artifacts["screenshot"]["valid"])
            shot_path = Path(artifacts["screenshot"]["path"])
            self.assertTrue(shot_path.is_file())
            self.assertEqual(shot_path.parent, artifacts_dir / "profile-matrix")
            self.assertTrue((artifacts_dir / "profile-matrix" / "net_status.json").is_file())
            self.assertTrue((artifacts_dir / "profile-matrix" / "ui_dump.txt").is_file())
            self.assertTrue((artifacts_dir / "profile-matrix" / "logcat.txt").is_file())

        self.assertEqual(stand.profile_name, "off")
        self.assertFalse(stand.tspu_sim_running)
        self.assertIn("reset", stand.actions)
        self.assertEqual(report["cleanup"]["net_reset"]["status"], "pass")
        self.assertEqual(len(stand.reverse_ports), 1)
        self.assertIn(("reverse_remove", f"tcp:{stand.reverse_ports[0]}"), stand.actions)
        with self.assertRaises((OSError, urllib.error.URLError)):
            urllib.request.urlopen(entry["metrics"]["points_v2_url"], timeout=0.5)

    def test_profile_matrix_fails_immediately_on_anr(self):
        stand = ProfileMatrixStand()
        orig_round = stand.round

        def anr_on_half_bs():
            orig_round()
            if stand.profile_name == "half-bs":
                stand.logs.anrs.append(LogAnomaly("anr", "ANR in ru.rumap.android.debug", ["Input dispatching timed out"]))

        stand.round = anr_on_half_bs
        report = self.run_matrix(stand, scenarios=["profile-matrix"])
        self.assertEqual(report["verdict"], "fail")
        self.assertEqual(report["exit_code"], 2)
        self.assertIn("anr", report["scenarios"]["profile-matrix"]["reason"].lower())

    def test_profile_matrix_fails_when_channel_marker_missing_on_degraded(self):
        stand = ProfileMatrixStand()
        stand.home_ui_override = lambda s: (
            ["Жёсткий режим"] if s.profile_name == "hard" else None
        )
        report = self.run_matrix(stand, scenarios=["profile-matrix"])
        self.assertEqual(report["verdict"], "fail")
        self.assertEqual(report["exit_code"], 2)
        self.assertIn("Degraded", report["scenarios"]["profile-matrix"]["reason"])

    def test_profile_matrix_fails_fast_when_adb_reverse_fails(self):
        stand = ProfileMatrixStand()
        orig_command = stand.command

        def fail_reverse(argv, **kwargs):
            if "reverse" in argv and "--remove" not in argv:
                return CommandResult(1, b"", b"error: closed")
            return orig_command(argv, **kwargs)

        stand.runner.run.side_effect = fail_reverse
        report = self.run_matrix(stand, scenarios=["profile-matrix"])
        self.assertEqual(report["verdict"], "fail")
        self.assertEqual(report["exit_code"], 2)
        self.assertIn("adb reverse", report["scenarios"]["profile-matrix"]["reason"])
        self.assertEqual(stand.profile_name, "off")

    def test_profile_matrix_signal_stops_mock_server_and_cleans_reverse(self):
        stand = ProfileMatrixStand()
        orig_apply = stand.apply_profile

        def raise_sigint_on_soft(profile, *, allow_ips, wifi, **kwargs):
            if profile == "soft":
                signal.raise_signal(signal.SIGINT)
            return orig_apply(profile, allow_ips=allow_ips, wifi=wifi, **kwargs)

        stand.apply_profile = raise_sigint_on_soft
        report = self.run_matrix(stand, scenarios=["profile-matrix"])
        self.assertEqual(report["exit_code"], 128 + signal.SIGINT)
        self.assertEqual(stand.profile_name, "off")
        self.assertEqual(len(stand.reverse_ports), 1)
        self.assertIn(("reverse_remove", f"tcp:{stand.reverse_ports[0]}"), stand.actions)
        url = report["scenarios"]["profile-matrix"]["metrics"]["points_v2_url"]
        with self.assertRaises((OSError, urllib.error.URLError)):
            urllib.request.urlopen(url, timeout=0.5)

    def test_points_v2_mock_server_stop_without_start_does_not_hang(self):
        server = PointsV2MockServer()
        server.stop()

    def test_profile_matrix_sets_and_clears_center_url_for_local_and_external_points_v2(self):
        self.assertEqual(_center_url_from_points_url("http://127.0.0.1:18080/points/v2"), "http://127.0.0.1:18080")
        self.assertEqual(_center_url_from_points_url("https://center.example.com/sub/points/v2/"), "https://center.example.com/sub")
        self.assertEqual(_center_url_from_points_url("https://center.example.com/"), "https://center.example.com")

        local_stand = ProfileMatrixStand()
        local_report = self.run_matrix(local_stand, scenarios=["profile-matrix"])
        self.assertEqual(local_report["verdict"], "pass", local_report)
        expected_local_base = f"http://127.0.0.1:{local_stand.reverse_ports[0]}"
        self.assertEqual(local_stand.center_url_calls, [expected_local_base, None])
        self.assertEqual(local_report["scenarios"]["profile-matrix"]["metrics"]["center_url"], expected_local_base)

        with PointsV2MockServer() as server:
            self.assertEqual(server.base_url, f"http://127.0.0.1:{server.port}")
            ext_stand = ProfileMatrixStand(points_v2_url=server.url)
            ext_report = self.run_matrix(
                ext_stand,
                scenarios=["profile-matrix"],
                points_v2_url=f"{server.base_url}/points/v2/",
            )
            self.assertEqual(ext_report["verdict"], "pass", ext_report)
            self.assertEqual(ext_stand.center_url_calls, [server.base_url, None])
            self.assertEqual(ext_report["scenarios"]["profile-matrix"]["metrics"]["center_url"], server.base_url)

    def test_profile_matrix_clears_center_url_on_failure_and_skips_clear_before_set(self):
        stand_fail = ProfileMatrixStand()
        stand_fail.state_overrides["tls-reset"] = (("Hard", "Healthy"), ("Off", "Healthy"), "HARD")
        report_fail = self.run_matrix(stand_fail, scenarios=["profile-matrix"])
        self.assertEqual(report_fail["verdict"], "fail")
        expected_base = f"http://127.0.0.1:{stand_fail.reverse_ports[0]}"
        self.assertEqual(stand_fail.center_url_calls, [expected_base, None])

        stand_reverse_fail = ProfileMatrixStand()
        orig_command = stand_reverse_fail.command

        def fail_reverse(argv, **kwargs):
            if "reverse" in argv and "--remove" not in argv:
                return CommandResult(1, b"", b"error: closed")
            return orig_command(argv, **kwargs)

        stand_reverse_fail.runner.run.side_effect = fail_reverse
        report_rev = self.run_matrix(stand_reverse_fail, scenarios=["profile-matrix"])
        self.assertEqual(report_rev["verdict"], "fail")
        self.assertEqual(stand_reverse_fail.center_url_calls, [])

    def test_profile_matrix_tolerates_prev_profile_tail_events_and_rejects_unrelated_or_missing_current(self):
        with PointsV2MockServer() as server:
            stand = ProfileMatrixStand(points_v2_url=server.url)
            stand.skip_points_post_for.add("hard")
            hard_polls = 0
            orig_fetch = __import__("app_verify.bs_matrix", fromlist=["_fetch_points_v2_events"])._fetch_points_v2_events

            def post_to_server(ev):
                req = urllib.request.Request(
                    server.url,
                    data=json.dumps({"events": [ev]}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=2.0) as resp:
                    resp.read()

            def fetch_with_tail(url):
                nonlocal hard_polls
                if stand.profile_name == "hard" and stand.phase == "HARD":
                    hard_polls += 1
                    if hard_polls == 1:
                        post_to_server({
                            "profile": "half-bs",
                            "reachability": "negative",
                            "failure_kind": "silent_timeout",
                            "frame_policy": "filtered",
                            "frame_health": "healthy",
                        })
                    elif hard_polls == 2:
                        post_to_server({
                            "profile": "hard",
                            "reachability": "negative",
                            "failure_kind": "silent_timeout",
                            "frame_policy": "hard",
                            "frame_health": "degraded",
                        })
                return orig_fetch(url)

            with patch("app_verify.bs_matrix._fetch_points_v2_events", side_effect=fetch_with_tail):
                report = self.run_matrix(stand, scenarios=["profile-matrix"], points_v2_url=server.url)
            self.assertEqual(report["verdict"], "pass", report)
            hard_step = next(s for s in report["scenarios"]["profile-matrix"]["metrics"]["steps"] if s["profile"] == "hard")
            self.assertEqual(hard_step["points_v2_events"], 2)

        with PointsV2MockServer() as server_only_tail:
            stand_tail = ProfileMatrixStand(points_v2_url=server_only_tail.url)
            stand_tail.points_event_overrides["hard"] = {
                "profile": "half-bs",
                "reachability": "negative",
                "failure_kind": "silent_timeout",
                "frame_policy": "filtered",
                "frame_health": "healthy",
            }
            report_tail = self.run_matrix(
                stand_tail, scenarios=["profile-matrix"], points_v2_url=server_only_tail.url,
            )
            self.assertEqual(report_tail["verdict"], "fail")
            self.assertIn("/points/v2", report_tail["scenarios"]["profile-matrix"]["reason"])

        with PointsV2MockServer() as server_unrelated:
            stand_bad = ProfileMatrixStand(points_v2_url=server_unrelated.url)
            stand_bad.points_event_overrides["hard"] = {
                "reachability": "pass",
                "failure_kind": "none",
                "frame_policy": "off",
                "frame_health": "healthy",
            }
            report_bad = self.run_matrix(
                stand_bad, scenarios=["profile-matrix"], points_v2_url=server_unrelated.url,
            )
            self.assertEqual(report_bad["verdict"], "fail")
            self.assertIn("frame_policy=Off", report_bad["scenarios"]["profile-matrix"]["reason"])

    def test_protocol_states_prefer_explicit_fields_over_runtime_generic_fallback(self):
        stand = ProfileMatrixStand()
        orig_round = stand.round
        orig_dump = stand.dump_diagnostics

        def round_with_flat_fields():
            orig_round()
            if stand.entries:
                stand.entries[-1]["fields"].pop("protocols", None)
                stand.entries[-1]["fields"]["tcp_policy"] = stand.tcp_policy
                stand.entries[-1]["fields"]["tcp_health"] = stand.tcp_health
                stand.entries[-1]["fields"]["icmp_policy"] = stand.icmp_policy
                stand.entries[-1]["fields"]["icmp_health"] = stand.icmp_health

        def dump_with_generic_only():
            res = orig_dump()
            runtime = res.diagnostics["runtime"]
            runtime.pop("protocols", None)
            # Заведомо устаревший общий policy в runtime не должен перебивать tcp_policy из fields.
            runtime["policy"] = "Off"
            runtime["health"] = (
                "Down" if stand.profile_name == "down"
                else ("Degraded" if stand.profile_name == "hard" else "Healthy")
            )
            return res

        stand.round = round_with_flat_fields
        stand.dump_diagnostics = dump_with_generic_only
        report = self.run_matrix(stand, scenarios=["profile-matrix"])
        self.assertEqual(report["verdict"], "pass", report)

        # Когда явных по-протокольных полей нет ни в runtime, ни в fields — используется общий fallback для tcp.
        self.assertEqual(
            Matrix._extract_protocol_states(
                {"policy": "Filtered", "health": "Healthy"},
                {"icmp_policy": "Off", "icmp_health": "Healthy"},
            ),
            {"tcp": ("Filtered", "Healthy"), "icmp": ("Off", "Healthy")},
        )


class CalibrationStand(ProfileMatrixStand):
    EXPECTED_STATE = {
        **ProfileMatrixStand.EXPECTED_STATE,
        "cgnat-cap": (("Filtered", "Healthy"), ("Off", "Healthy"), "SOFT"),
    }

    def __init__(self, *, abi="x86_64", points_v2_url=None):
        super().__init__(abi=abi, points_v2_url=points_v2_url)
        self.calibration_start_label = "Подобрать скорость"
        self.calibration_result = None
        self.calibration_top_level = False
        self.calibration_diag_only = False
        self.calibration_polls_until_done = 0
        self.aimd_state = None
        self.cgnat_cap_calls = []
        self.on_calibration_finish = None
        self.on_pressure = None
        self.on_relax = None
        self.pressure_applied = False

    def apply_profile(
        self,
        profile,
        *,
        allow_ips,
        wifi,
        sni_policy=DEFAULT_SNI_POLICY,
        allow_sni=None,
        cgnat_cap=None,
    ):
        if profile == "cgnat-cap":
            self.cgnat_cap_calls.append(cgnat_cap)
        super().apply_profile(
            profile,
            allow_ips=allow_ips,
            wifi=wifi,
            sni_policy=sni_policy,
            allow_sni=allow_sni,
        )
        if profile == "cgnat-cap" and cgnat_cap is not None:
            self.pressure_applied = True
            if self.on_pressure is not None:
                self.on_pressure(self, cgnat_cap)
            else:
                self._default_apply_pressure()
        elif self.pressure_applied and profile in {"cgnat-cap", "off"} and cgnat_cap is None:
            self.pressure_applied = False
            if self.on_relax is not None:
                self.on_relax(self)
            else:
                self._default_relax_pressure()

    def _default_apply_pressure(self):
        self.tcp_health = "Degraded"
        self.overall_health = "Degraded"
        if self.aimd_state is None:
            self.aimd_state = {"effective_cap": 20, "current_rate": 20, "concurrency": 8, "backoff_count": 0}
        self.aimd_state = {
            **self.aimd_state,
            "effective_cap": max(1, int(self.aimd_state.get("effective_cap", 20)) // 2),
            "current_rate": max(1, int(self.aimd_state.get("current_rate", 20)) // 2),
            "backoff_count": int(self.aimd_state.get("backoff_count", 0)) + 1,
            "state": "backoff",
        }
        self.entries.append({
            "ts": str(len(self.entries)),
            "category": "aimd",
            "msg": "aimd backoff",
            "fields": dict(self.aimd_state),
        })

    def _default_relax_pressure(self):
        self.tcp_health = "Healthy"
        self.overall_health = "Healthy"
        if self.aimd_state is not None:
            self.aimd_state = {**self.aimd_state, "state": "healthy"}
        self.round()

    def _finish_calibration(self):
        self.calibration_running = False
        if self.on_calibration_finish is not None:
            self.on_calibration_finish(self)
            return
        if self.profile_name == "yota-rst":
            self.calibration_result = {
                "outcome": "CeilingReached",
                "load_profile": {"tcp_cap": 16, "concurrency": 8},
                "fast_reject_as_pass": 0,
            }
            self.entries.append({
                "ts": str(len(self.entries)),
                "category": "calibration",
                "msg": "calibration finished",
                "fields": {
                    "outcome": "CeilingReached",
                    "load_profile": {"tcp_cap": 16, "concurrency": 8},
                    "fast_reject_as_pass": 0,
                    "probes": [
                        {"target": "1.1.1.1", "failure_kind": "fast_reject", "reachability": "negative"},
                    ],
                },
            })
        elif self.profile_name == "cgnat-cap":
            self.calibration_result = {
                "outcome": "ThresholdFound",
                "load_profile": {"tcp_cap": 20, "concurrency": 8},
            }
            self.aimd_state = {
                "effective_cap": 20,
                "current_rate": 20,
                "concurrency": 8,
                "backoff_count": 0,
            }
            self.entries.append({
                "ts": str(len(self.entries)),
                "category": "calibration",
                "msg": "calibration finished",
                "fields": dict(self.calibration_result),
            })

    def dump_diagnostics(self):
        if self.calibration_running and self.calibration_polls_until_done > 0:
            self.calibration_polls_until_done -= 1
            if self.calibration_polls_until_done == 0:
                self._finish_calibration()
        base = super().dump_diagnostics()
        runtime = base.diagnostics["runtime"]
        if not self.calibration_diag_only:
            if self.calibration_top_level:
                runtime["calibration_running"] = self.calibration_running
                if self.calibration_result:
                    runtime["calibration_outcome"] = self.calibration_result.get("outcome")
                    runtime["load_profile"] = self.calibration_result.get("load_profile")
                    if "fast_reject_as_pass" in self.calibration_result:
                        runtime["fast_reject_as_pass"] = self.calibration_result["fast_reject_as_pass"]
            else:
                cal = {"running": self.calibration_running}
                if self.calibration_result:
                    cal.update(self.calibration_result)
                runtime["calibration"] = cal
        if self.aimd_state is not None:
            runtime["aimd"] = dict(self.aimd_state)
        return base

    def screen_xml(self):
        if self.tab == "calibration" and not self.battery_onboarding:
            options = ["Остановить"] if self.calibration_running else [self.calibration_start_label]
            self.elements = {i * 10 + 5: label for i, label in enumerate(options, 1)}
            nodes = "".join(
                f'<node text="{xml_escape(label)}" enabled="true" bounds="[{i * 10},0][{i * 10 + 10},10]"/>'
                for i, label in enumerate(options, 1)
            )
            return f'<?xml version="1.0" encoding="UTF-8"?><hierarchy>{nodes}</hierarchy>'
        return super().screen_xml()

    def command(self, argv, **_kwargs):
        args = shlex.split(argv[-1])
        if args[:2] == ["input", "tap"]:
            label = self.elements[int(args[2])]
            if label in {"Подобрать скорость", "Запустить калибровку", "Повторить"}:
                self.actions.append(("tap", label))
                self.calibration_running = True
                if self.calibration_polls_until_done <= 0:
                    self._finish_calibration()
                return CommandResult(0)
        return super().command(argv, **_kwargs)


class CalibrationYotaRstTests(unittest.TestCase):
    run_matrix = MatrixRunTests.run_matrix

    def test_yota_rst_calibration_happy_path(self):
        for label in ("Подобрать скорость", "Запустить калибровку", "Повторить"):
            with self.subTest(start_label=label):
                stand = CalibrationStand()
                stand.calibration_start_label = label
                report = self.run_matrix(stand, scenarios=["calibration-yota-rst"])
                self.assertEqual(report["verdict"], "pass", report)
                self.assertEqual(report["exit_code"], 0)
                entry = report["scenarios"]["calibration-yota-rst"]
                self.assertEqual(entry["status"], "pass")
                self.assertEqual(entry["metrics"]["calibration_outcome"], "CeilingReached")
                self.assertEqual(entry["metrics"]["tcp_cap"], 16)
                self.assertIn(("tap", label), stand.actions)
                self.assertEqual(stand.profile_name, "off")

    def test_yota_rst_waits_if_calibration_already_running_in_diagnostics(self):
        stand = CalibrationStand()
        stand.calibration_running = True
        stand.calibration_polls_until_done = 2
        with patch.object(stand, "screen_xml", wraps=stand.screen_xml):
            # Имитируем ситуацию, где на экране уже бежит калибровка (или stop не нашёл кнопку),
            # и диагностика сообщает running=True до завершения.
            orig_stop = Matrix.stop_calibration_if_running
            with patch.object(Matrix, "stop_calibration_if_running", return_value=False):
                report = self.run_matrix(stand, scenarios=["calibration-yota-rst"])
        self.assertEqual(report["verdict"], "pass", report)
        self.assertEqual(report["scenarios"]["calibration-yota-rst"]["metrics"]["calibration_outcome"], "CeilingReached")

    def test_yota_rst_supports_diag_rows_fallback_and_snake_case_outcome(self):
        stand = CalibrationStand()
        stand.calibration_diag_only = True

        def finish_with_snake(s):
            s.entries.append({
                "ts": str(len(s.entries)),
                "category": "calibration",
                "msg": "done",
                "fields": {
                    "calibration_outcome": "ceiling_reached",
                    "load_profile": {"tcp_cap": 12},
                },
            })

        stand.on_calibration_finish = finish_with_snake
        report = self.run_matrix(stand, scenarios=["calibration-yota-rst"])
        self.assertEqual(report["verdict"], "pass", report)
        self.assertEqual(report["scenarios"]["calibration-yota-rst"]["metrics"]["calibration_outcome"], "CeilingReached")
        self.assertEqual(report["scenarios"]["calibration-yota-rst"]["metrics"]["tcp_cap"], 12)

    def test_yota_rst_fails_when_tcp_cap_is_zero(self):
        stand = CalibrationStand()
        stand.on_calibration_finish = lambda s: setattr(
            s, "calibration_result", {"outcome": "CeilingReached", "load_profile": {"tcp_cap": 0}},
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            artifacts_dir = Path(tmpdir)
            report = self.run_matrix(stand, scenarios=["calibration-yota-rst"], artifacts_dir=artifacts_dir)
            self.assertEqual(report["verdict"], "fail")
            self.assertEqual(report["exit_code"], 2)
            entry = report["scenarios"]["calibration-yota-rst"]
            self.assertEqual(entry["status"], "fail")
            self.assertIn("tcp_cap", entry["reason"])
            artifacts = entry["failure_artifacts"]
            self.assertEqual(artifacts["net_status"]["profile"], "yota-rst")
            self.assertTrue(artifacts["ui_dump"])
            self.assertIn("sample log line", artifacts["logcat"])
            self.assertTrue(artifacts["screenshot"]["valid"])
            self.assertTrue(Path(artifacts["screenshot"]["path"]).is_file())
        self.assertEqual(stand.profile_name, "off")
        self.assertIn("reset", stand.actions)

    def test_yota_rst_fails_on_wrong_outcome(self):
        for bad_outcome in ("ThresholdFound", "Failed"):
            with self.subTest(outcome=bad_outcome):
                stand = CalibrationStand()
                stand.on_calibration_finish = lambda s, o=bad_outcome: setattr(
                    s, "calibration_result", {"outcome": o, "load_profile": {"tcp_cap": 16}},
                )
                report = self.run_matrix(stand, scenarios=["calibration-yota-rst"])
                self.assertEqual(report["verdict"], "fail")
                self.assertEqual(report["exit_code"], 2)
                self.assertIn("CeilingReached", report["scenarios"]["calibration-yota-rst"]["reason"])
                self.assertEqual(stand.profile_name, "off")

    def test_yota_rst_fails_on_false_pass_for_fast_reject(self):
        def finish_with_false_pass_probe(s):
            s.calibration_result = {"outcome": "CeilingReached", "load_profile": {"tcp_cap": 16}}
            s.entries.append({
                "ts": str(len(s.entries)),
                "category": "calibration",
                "msg": "probe",
                "fields": {"failure_kind": "fast_reject", "reachability": "pass"},
            })

        def finish_with_counter(s):
            s.calibration_result = {
                "outcome": "CeilingReached",
                "load_profile": {"tcp_cap": 16},
                "fast_reject_as_pass": 1,
            }

        for name, fn in (("probe_row", finish_with_false_pass_probe), ("counter", finish_with_counter)):
            with self.subTest(case=name):
                stand = CalibrationStand()
                stand.on_calibration_finish = fn
                report = self.run_matrix(stand, scenarios=["calibration-yota-rst"])
                self.assertEqual(report["verdict"], "fail")
                self.assertEqual(report["exit_code"], 2)
                self.assertIn("fast_reject", report["scenarios"]["calibration-yota-rst"]["reason"].lower())
                self.assertEqual(stand.profile_name, "off")

    def test_yota_rst_fails_on_false_pass_in_points_v2(self):
        with PointsV2MockServer() as server:
            stand = CalibrationStand(points_v2_url=server.url)

            def finish_and_post(s):
                s.calibration_result = {"outcome": "CeilingReached", "load_profile": {"tcp_cap": 16}}
                req = urllib.request.Request(
                    server.url,
                    data=json.dumps({
                        "events": [{
                            "reachability": "pass",
                            "failure_kind": "fast_reject",
                            "frame_policy": "filtered",
                            "frame_health": "healthy",
                        }],
                    }).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=2.0) as resp:
                    resp.read()

            stand.on_calibration_finish = finish_and_post
            report = self.run_matrix(stand, scenarios=["calibration-yota-rst"], points_v2_url=server.url)
            self.assertEqual(report["verdict"], "fail")
            self.assertEqual(report["exit_code"], 2)
            self.assertIn("fast_reject", report["scenarios"]["calibration-yota-rst"]["reason"].lower())
            self.assertEqual(stand.profile_name, "off")

    def test_yota_rst_supports_top_level_diagnostics_and_fails_on_crash(self):
        stand = CalibrationStand()
        stand.calibration_top_level = True
        report = self.run_matrix(stand, scenarios=["calibration-yota-rst"])
        self.assertEqual(report["verdict"], "pass", report)

        crash_stand = CalibrationStand()
        crash_stand.logs.crashes.append(LogAnomaly("crash", "FATAL EXCEPTION", ["java.lang.RuntimeException"]))
        crash_report = self.run_matrix(crash_stand, scenarios=["calibration-yota-rst"])
        self.assertEqual(crash_report["verdict"], "fail")
        self.assertEqual(crash_report["exit_code"], 2)
        self.assertEqual(crash_stand.profile_name, "off")


class CalibrationCgnatCapTests(unittest.TestCase):
    run_matrix = MatrixRunTests.run_matrix

    def test_cgnat_cap_happy_path_verifies_threshold_aimd_backoff_and_recovery(self):
        stand = CalibrationStand()
        report = self.run_matrix(stand, scenarios=["calibration-cgnat-cap"])
        self.assertEqual(report["verdict"], "pass", report)
        self.assertEqual(report["exit_code"], 0)
        entry = report["scenarios"]["calibration-cgnat-cap"]
        self.assertEqual(entry["status"], "pass")
        metrics = entry["metrics"]
        self.assertEqual(metrics["calibration_outcome"], "ThresholdFound")
        self.assertEqual(metrics["tcp_cap"], 20)
        self.assertEqual(metrics["aimd_before"]["rates"]["effective_cap"], 20.0)
        self.assertEqual(metrics["aimd_after"]["rates"]["effective_cap"], 10.0)
        self.assertLess(metrics["aimd_reduction"]["after"], metrics["aimd_reduction"]["before"])
        self.assertEqual(metrics["recovery_health"], "Healthy")
        self.assertEqual(metrics["recovery_work_status"], "RUNNING")
        self.assertEqual(len(stand.cgnat_cap_calls), 3)
        self.assertIsNone(stand.cgnat_cap_calls[0])
        self.assertIsInstance(stand.cgnat_cap_calls[1], CgnatCapOptions)
        self.assertEqual(stand.cgnat_cap_calls[1].cgnat_max_tuples, 4)
        self.assertEqual(stand.cgnat_cap_calls[1].cgnat_over_action, "delay")
        self.assertIsNone(stand.cgnat_cap_calls[2])
        self.assertEqual(stand.profile_name, "off")

    def test_cgnat_cap_handles_mock_without_cgnat_cap_kwarg(self):
        class LegacyApplyStand(CalibrationStand):
            def apply_profile(self, profile, *, allow_ips, wifi, sni_policy=DEFAULT_SNI_POLICY, allow_sni=None):
                ProfileMatrixStand.apply_profile(
                    self, profile, allow_ips=allow_ips, wifi=wifi, sni_policy=sni_policy, allow_sni=allow_sni,
                )
                if profile == "cgnat-cap" and self.aimd_state is not None:
                    if not self.pressure_applied:
                        self.pressure_applied = True
                        self._default_apply_pressure()
                    else:
                        self.pressure_applied = False
                        self._default_relax_pressure()

        stand = LegacyApplyStand()
        report = self.run_matrix(stand, scenarios=["calibration-cgnat-cap"])
        self.assertEqual(report["verdict"], "pass", report)

    def test_cgnat_cap_fails_on_wrong_calibration_outcome(self):
        stand = CalibrationStand()
        stand.on_calibration_finish = lambda s: setattr(
            s, "calibration_result", {"outcome": "CeilingReached", "load_profile": {"tcp_cap": 20}},
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            artifacts_dir = Path(tmpdir)
            report = self.run_matrix(stand, scenarios=["calibration-cgnat-cap"], artifacts_dir=artifacts_dir)
            self.assertEqual(report["verdict"], "fail")
            self.assertEqual(report["exit_code"], 2)
            entry = report["scenarios"]["calibration-cgnat-cap"]
            self.assertEqual(entry["status"], "fail")
            self.assertIn("ThresholdFound", entry["reason"])
            artifacts = entry["failure_artifacts"]
            self.assertEqual(artifacts["net_status"]["profile"], "cgnat-cap")
            self.assertTrue(artifacts["ui_dump"])
            self.assertIn("sample log line", artifacts["logcat"])
            self.assertTrue(artifacts["screenshot"]["valid"])
            self.assertTrue(Path(artifacts["screenshot"]["path"]).is_file())
        self.assertEqual(stand.profile_name, "off")
        self.assertIn("reset", stand.actions)

    def test_cgnat_cap_fails_when_aimd_does_not_reduce_load(self):
        stand = CalibrationStand()

        def degrade_without_backoff(s, _opts):
            s.tcp_health = "Degraded"
            s.overall_health = "Degraded"
            s.aimd_state = {
                "effective_cap": 20,
                "current_rate": 20,
                "concurrency": 8,
                "backoff_count": 1,
                "state": "degraded",
            }
            s.entries.append({
                "ts": str(len(s.entries)),
                "category": "aimd",
                "msg": "aimd no reduction",
                "fields": dict(s.aimd_state),
            })

        stand.on_pressure = degrade_without_backoff
        with tempfile.TemporaryDirectory() as tmpdir:
            artifacts_dir = Path(tmpdir)
            report = self.run_matrix(stand, scenarios=["calibration-cgnat-cap"], artifacts_dir=artifacts_dir)
            self.assertEqual(report["verdict"], "fail")
            self.assertEqual(report["exit_code"], 2)
            entry = report["scenarios"]["calibration-cgnat-cap"]
            self.assertEqual(entry["status"], "fail")
            self.assertIn("AIMD", entry["reason"])
            artifacts = entry["failure_artifacts"]
            self.assertEqual(artifacts["net_status"]["profile"], "cgnat-cap")
            self.assertTrue(artifacts["ui_dump"])
            self.assertIn("sample log line", artifacts["logcat"])
            self.assertTrue(artifacts["screenshot"]["valid"])
            self.assertTrue(Path(artifacts["screenshot"]["path"]).is_file())
        self.assertEqual(stand.profile_name, "off")
        self.assertIn("reset", stand.actions)

    def test_cgnat_cap_fails_when_app_enters_permanent_pause(self):
        for pause_stage in ("pressure", "recovery"):
            with self.subTest(stage=pause_stage):
                stand = CalibrationStand()
                if pause_stage == "pressure":
                    def pause_on_pressure(s, _opts):
                        s._default_apply_pressure()
                        s.work_status = "PAUSED"

                    stand.on_pressure = pause_on_pressure
                else:
                    def pause_on_recovery(s):
                        s._default_relax_pressure()
                        s.work_status = "STOPPED"

                    stand.on_relax = pause_on_recovery

                report = self.run_matrix(stand, scenarios=["calibration-cgnat-cap"])
                self.assertEqual(report["verdict"], "fail")
                self.assertEqual(report["exit_code"], 2)
                entry = report["scenarios"]["calibration-cgnat-cap"]
                self.assertEqual(entry["status"], "fail")
                self.assertIn("пауз", entry["reason"].lower())
                self.assertEqual(entry["failure_artifacts"]["net_status"]["profile"], "cgnat-cap")
                self.assertEqual(stand.profile_name, "off")
                self.assertIn("reset", stand.actions)

    def test_cgnat_cap_fails_on_crash(self):
        stand = CalibrationStand()
        stand.on_relax = lambda s: (
            s._default_relax_pressure(),
            s.logs.crashes.append(LogAnomaly("crash", "FATAL EXCEPTION", ["java.lang.IllegalStateException"])),
        )
        report = self.run_matrix(stand, scenarios=["calibration-cgnat-cap"])
        self.assertEqual(report["verdict"], "fail")
        self.assertEqual(report["exit_code"], 2)
        self.assertIn("crash", report["scenarios"]["calibration-cgnat-cap"]["reason"].lower())
        self.assertEqual(stand.profile_name, "off")

    def test_cgnat_cap_does_not_treat_additive_increase_aimd_row_as_degradation(self):
        stand = CalibrationStand()

        def increase_without_degradation(s, _opts):
            s.tcp_health = "Healthy"
            s.overall_health = "Healthy"
            s.aimd_state = {
                "effective_cap": 10,
                "current_rate": 10,
                "concurrency": 8,
                "backoff_count": 0,
                "state": "additive_increase",
            }
            s.entries.append({
                "ts": str(len(s.entries)),
                "category": "aimd",
                "msg": "aimd additive_increase",
                "fields": {"event": "additive_increase", "effective_cap": 10, "backoff_count": 0},
            })

        stand.on_pressure = increase_without_degradation
        report = self.run_matrix(stand, scenarios=["calibration-cgnat-cap"])
        self.assertEqual(report["verdict"], "fail")
        self.assertEqual(report["exit_code"], 2)
        self.assertIn("деградац", report["scenarios"]["calibration-cgnat-cap"]["reason"].lower())

        # Но явные признаки backoff/reduction/multiplicative_decrease детектируются корректно.
        self.assertFalse(
            Matrix._extract_aimd_snapshot(
                {"aimd": {"state": "recovery", "effective_cap": 12}},
                {},
                [{"category": "aimd", "fields": {"event": "additive_increase", "effective_cap": 12}}],
            )["aimd_degraded"]
        )
        self.assertTrue(
            Matrix._extract_aimd_snapshot(
                {"aimd": {"state": "multiplicative_decrease", "effective_cap": 10}},
                {},
                [],
            )["aimd_degraded"]
        )
        self.assertTrue(
            Matrix._extract_aimd_snapshot(
                {},
                {},
                [
                    {"category": "aimd", "fields": {"event": "additive_increase", "effective_cap": 20}},
                    {"category": "aimd", "fields": {"action": "adjust", "effective_cap": 10}},
                ],
            )["aimd_degraded"]
        )
        self.assertTrue(
            Matrix._extract_aimd_snapshot(
                {},
                {},
                [{"category": "aimd", "fields": {"backoff_count": 1}}],
            )["aimd_degraded"]
        )
