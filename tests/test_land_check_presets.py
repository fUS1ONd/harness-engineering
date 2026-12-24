#!/usr/bin/env python3
"""Тесты пресетов land_checks и проброса effort_head_before в run_checks.py."""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parent.parent
RUN_CHECKS = REPO_ROOT / "capsules" / "land-ticket" / "programs" / "run_checks.py"


def load_run_checks():
    spec = importlib.util.spec_from_file_location("land_ticket_run_checks", RUN_CHECKS)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def make_repo(base: Path, remote_url: str) -> Path:
    repo = base / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    subprocess.run(["git", "-C", str(repo), "remote", "add", "origin", remote_url], check=True)
    return repo


class LandCheckPresetTests(unittest.TestCase):
    def test_normalize_git_remote_formats(self) -> None:
        mod = load_run_checks()
        cases = {
            "https://github.com/Owner/Repo.git": "owner/repo",
            "https://github.com/Owner/Repo": "owner/repo",
            "git@github.com:Owner/Repo.git": "owner/repo",
            "ssh://git@github.com/Owner/Repo.git": "owner/repo",
            "ssh://git@github.com/Owner/Repo": "owner/repo",
        }
        for raw, expected in cases.items():
            with self.subTest(raw=raw):
                self.assertEqual(mod.normalize_git_remote(raw), expected)
        self.assertIsNone(mod.normalize_git_remote(""))
        self.assertIsNone(mod.normalize_git_remote("   "))

    def test_auto_selects_preset_with_base_arg_and_env(self) -> None:
        mod = load_run_checks()
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            repo = make_repo(base, "git@github.com:RUMap/RuMap.git")
            policy = base / "policy.json"
            policy.write_text(
                json.dumps({"land_checks": {"RUMap/RuMap": "make land-check"}}),
                encoding="utf-8",
            )
            old = os.environ.get("ORCHESTRATION_POLICY_PATH")
            os.environ["ORCHESTRATION_POLICY_PATH"] = str(policy)
            try:
                command, extra_env = mod.resolve_check_command(repo, "", "abc123def456")
            finally:
                if old is None:
                    os.environ.pop("ORCHESTRATION_POLICY_PATH", None)
                else:
                    os.environ["ORCHESTRATION_POLICY_PATH"] = old
            self.assertEqual(command, "make land-check BASE=abc123def456")
            self.assertEqual(extra_env, {"BASE": "abc123def456"})

    def test_auto_preset_runs_command_with_base_env_and_arg(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            repo = make_repo(base, "https://github.com/fUS1ONd/harness-engineering.git")
            policy = base / "policy.json"
            preset = "sh -c 'printf \"%s|%s\" \"$BASE\" \"$1\" > result.txt' _"
            policy.write_text(
                json.dumps({"land_checks": {"fUS1ONd/harness-engineering": preset}}),
                encoding="utf-8",
            )
            inp = base / "input.json"
            inp.write_text(
                json.dumps(
                    {
                        "ticket_worktree": str(repo),
                        "check_command": "   ",
                        "forbid_skipped": True,
                        "effort_head_before": "deadbeef",
                    }
                ),
                encoding="utf-8",
            )
            env = os.environ.copy()
            env["ORCHESTRATION_POLICY_PATH"] = str(policy)
            proc = subprocess.run(
                ["python3", str(RUN_CHECKS), str(inp)],
                capture_output=True,
                text=True,
                env=env,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertTrue(json.loads(proc.stdout)["checks_passed"])
            self.assertEqual((repo / "result.txt").read_text(encoding="utf-8"), "deadbeef|BASE=deadbeef")

    def test_missing_preset_fails_explicitly(self) -> None:
        mod = load_run_checks()
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            repo = make_repo(base, "https://github.com/other/repo.git")
            policy = base / "policy.json"
            policy.write_text(
                json.dumps({"land_checks": {"rumap/rumap": "make land-check"}}),
                encoding="utf-8",
            )
            old = os.environ.get("ORCHESTRATION_POLICY_PATH")
            os.environ["ORCHESTRATION_POLICY_PATH"] = str(policy)
            try:
                with self.assertRaises(RuntimeError) as ctx:
                    mod.resolve_check_command(repo, "", "abc123")
            finally:
                if old is None:
                    os.environ.pop("ORCHESTRATION_POLICY_PATH", None)
                else:
                    os.environ["ORCHESTRATION_POLICY_PATH"] = old
            self.assertIn("Не задан check_command и не найден пресет land_checks для other/repo", str(ctx.exception))

    def test_explicit_check_command_takes_priority_over_preset(self) -> None:
        mod = load_run_checks()
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            repo = make_repo(base, "https://github.com/rumap/rumap.git")
            policy = base / "policy.json"
            policy.write_text(
                json.dumps({"land_checks": {"rumap/rumap": "make land-check"}}),
                encoding="utf-8",
            )
            old = os.environ.get("ORCHESTRATION_POLICY_PATH")
            os.environ["ORCHESTRATION_POLICY_PATH"] = str(policy)
            try:
                command, extra_env = mod.resolve_check_command(repo, "make custom", "abc123")
            finally:
                if old is None:
                    os.environ.pop("ORCHESTRATION_POLICY_PATH", None)
                else:
                    os.environ["ORCHESTRATION_POLICY_PATH"] = old
            self.assertEqual(command, "make custom")
            self.assertEqual(extra_env, {})

    def test_empty_effort_head_before_passes_empty_base(self) -> None:
        mod = load_run_checks()
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            repo = make_repo(base, "https://github.com/rumap/rumap.git")
            policy = base / "policy.json"
            policy.write_text(
                json.dumps({"land_checks": {"rumap/rumap": "make land-check"}}),
                encoding="utf-8",
            )
            old = os.environ.get("ORCHESTRATION_POLICY_PATH")
            os.environ["ORCHESTRATION_POLICY_PATH"] = str(policy)
            try:
                command, extra_env = mod.resolve_check_command(repo, "", "")
            finally:
                if old is None:
                    os.environ.pop("ORCHESTRATION_POLICY_PATH", None)
                else:
                    os.environ["ORCHESTRATION_POLICY_PATH"] = old
            self.assertEqual(command, "make land-check BASE=")
            self.assertEqual(extra_env, {})


if __name__ == "__main__":
    unittest.main()
