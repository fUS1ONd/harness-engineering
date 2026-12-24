#!/usr/bin/env python3
"""Тесты preflight-скрипта scripts/orchestration-preflight.py."""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parent.parent
PREFLIGHT = REPO_ROOT / "scripts" / "orchestration-preflight.py"
POLICY_SRC = REPO_ROOT / "orchestration-policy.json"


def git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(cwd), *args],
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def run_preflight(*args: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    full_env = dict(os.environ)
    if env:
        full_env.update(env)
    return subprocess.run(
        ["python3", str(PREFLIGHT), *args],
        capture_output=True,
        text=True,
        env=full_env,
    )


def make_fixture(
    base: Path,
    *,
    capsule_bindings: dict[str, object] | None = None,
    missing_skill_in_second_dir: str | None = None,
    agents_md: str | None = None,
) -> tuple[Path, Path, list[Path], Path]:
    """Создаёт bare remote, клон harness-dir, два каталога скиллов и опциональный repo-dir."""
    remote = base / "remote.git"
    remote.mkdir()
    git(remote, "init", "--bare", "-b", "main")

    harness = base / "harness"
    subprocess.run(["git", "clone", str(remote), str(harness)], capture_output=True, text=True, check=True)
    git(harness, "config", "user.name", "Test User")
    git(harness, "config", "user.email", "test@example.com")

    policy = json.loads(POLICY_SRC.read_text(encoding="utf-8"))
    (harness / "orchestration-policy.json").write_text(
        json.dumps(policy, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )

    bindings = (
        capsule_bindings
        if capsule_bindings is not None
        else {
            "merge_mode": {"default": "local_ff"},
            "forbid_skipped": {"default": True},
            "hunter_worktree": {"default": ""},
        }
    )
    cap_dir = harness / "capsules" / "land-ticket"
    cap_dir.mkdir(parents=True)
    (cap_dir / "capsule.json").write_text(
        json.dumps({"name": "land-ticket", "description": "test", "bindings": bindings}),
        encoding="utf-8",
    )

    git(harness, "add", ".")
    git(harness, "commit", "-m", "init harness")
    git(harness, "push", "-u", "origin", "main")

    skills_dirs = [base / "skills-a", base / "skills-b"]
    for idx, sdir in enumerate(skills_dirs):
        for skill in policy["required_skills"]:
            if idx == 1 and skill == missing_skill_in_second_dir:
                continue
            skill_path = sdir / skill
            skill_path.mkdir(parents=True, exist_ok=True)
            (skill_path / "SKILL.md").write_text(f"# {skill}\n", encoding="utf-8")

    repo_dir = base / "target-repo"
    repo_dir.mkdir()
    if agents_md is not None:
        (repo_dir / "AGENTS.md").write_text(agents_md, encoding="utf-8")

    return remote, harness, skills_dirs, repo_dir


class OrchestrationPreflightTests(unittest.TestCase):
    def test_passes_on_valid_harness_skills_and_clean_repo(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            _, harness, skills_dirs, repo_dir = make_fixture(
                Path(td),
                agents_md="# Repo rules\nFollow orchestration-policy.json.\n",
            )
            proc = run_preflight(
                "--harness-dir",
                str(harness),
                "--skills-dirs",
                str(skills_dirs[0]),
                str(skills_dirs[1]),
                "--repo-dir",
                str(repo_dir),
                "--skip-fetch",
                "--json",
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            report = json.loads(proc.stdout)
            self.assertTrue(report["ok"])
            self.assertTrue(all(c["status"] == "PASS" for c in report["checks"]))

    def test_fails_when_harness_behind_origin_main(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            remote, harness, skills_dirs, _ = make_fixture(base)

            other = base / "other-clone"
            subprocess.run(["git", "clone", str(remote), str(other)], capture_output=True, text=True, check=True)
            git(other, "config", "user.name", "Test User")
            git(other, "config", "user.email", "test@example.com")
            (other / "new.txt").write_text("ahead\n", encoding="utf-8")
            git(other, "add", "new.txt")
            git(other, "commit", "-m", "advance main")
            git(other, "push", "origin", "main")

            proc = run_preflight(
                "--harness-dir",
                str(harness),
                "--skills-dirs",
                str(skills_dirs[0]),
                str(skills_dirs[1]),
                "--json",
            )
            self.assertNotEqual(proc.returncode, 0)
            report = json.loads(proc.stdout)
            self.assertFalse(report["ok"])
            freshness = next(c for c in report["checks"] if c["name"] == "harness_freshness")
            self.assertEqual(freshness["status"], "FAIL")

    def test_fails_when_land_ticket_missing_required_bindings(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            _, harness, skills_dirs, _ = make_fixture(
                Path(td),
                capsule_bindings={"merge_mode": {"default": "local_ff"}},
            )
            proc = run_preflight(
                "--harness-dir",
                str(harness),
                "--skills-dirs",
                str(skills_dirs[0]),
                str(skills_dirs[1]),
                "--skip-fetch",
                "--json",
            )
            self.assertNotEqual(proc.returncode, 0)
            report = json.loads(proc.stdout)
            self.assertFalse(report["ok"])
            cap = next(c for c in report["checks"] if c["name"] == "required_capsules")
            self.assertEqual(cap["status"], "FAIL")
            self.assertIn("forbid_skipped", cap["details"])
            self.assertIn("hunter_worktree", cap["details"])

    def test_fails_when_required_skill_missing_in_one_provider_dir(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            _, harness, skills_dirs, _ = make_fixture(
                Path(td),
                missing_skill_in_second_dir="live-verifier",
            )
            proc = run_preflight(
                "--harness-dir",
                str(harness),
                "--skills-dirs",
                str(skills_dirs[0]),
                str(skills_dirs[1]),
                "--skip-fetch",
                "--json",
            )
            self.assertNotEqual(proc.returncode, 0)
            report = json.loads(proc.stdout)
            self.assertFalse(report["ok"])
            skills = next(c for c in report["checks"] if c["name"] == "required_skills")
            self.assertEqual(skills["status"], "FAIL")
            self.assertIn("live-verifier", skills["details"])

    def test_fails_when_repo_agents_has_forbidden_parallelism_limit(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            _, harness, skills_dirs, repo_dir = make_fixture(
                Path(td),
                agents_md=(
                    "# AGENTS\n"
                    "Обычное правило.\n"
                    "В этом репо запускай не больше **2** агентов одновременно.\n"
                ),
            )
            proc = run_preflight(
                "--harness-dir",
                str(harness),
                "--skills-dirs",
                str(skills_dirs[0]),
                str(skills_dirs[1]),
                "--repo-dir",
                str(repo_dir),
                "--skip-fetch",
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("FAIL", proc.stdout)
            self.assertIn(":3:", proc.stdout)
            self.assertIn("не больше **2** агентов", proc.stdout)

    def test_fails_when_land_checks_policy_has_invalid_type(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            _, harness, skills_dirs, _ = make_fixture(Path(td))
            policy = json.loads((harness / "orchestration-policy.json").read_text(encoding="utf-8"))
            policy["land_checks"] = {"rumap/rumap": ""}
            (harness / "orchestration-policy.json").write_text(
                json.dumps(policy, ensure_ascii=False, indent=2),
                encoding="utf-8",
            )
            proc = run_preflight(
                "--harness-dir",
                str(harness),
                "--skills-dirs",
                str(skills_dirs[0]),
                str(skills_dirs[1]),
                "--skip-fetch",
                "--json",
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("land_checks", proc.stdout)

    def test_fails_when_repo_agents_has_word_two_limit(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            _, harness, skills_dirs, repo_dir = make_fixture(
                Path(td),
                agents_md="Лимит: не больше двух агентов в волне.\n",
            )
            proc = run_preflight(
                "--harness-dir",
                str(harness),
                "--skills-dirs",
                str(skills_dirs[0]),
                str(skills_dirs[1]),
                "--repo-dir",
                str(repo_dir),
                "--skip-fetch",
                "--json",
            )
            self.assertNotEqual(proc.returncode, 0)
            report = json.loads(proc.stdout)
            repo_check = next(c for c in report["checks"] if c["name"] == "repo_agents_policy")
            self.assertEqual(repo_check["status"], "FAIL")
            self.assertIn(":1:", repo_check["details"])

    def test_worktree_audit_report_is_informational_and_non_blocking(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            _, harness, skills_dirs, _ = make_fixture(base)
            state_home = base / "state"
            report_path = state_home / "harness-engineering" / "worktree-audit.json"
            report_path.parent.mkdir(parents=True)
            report_path.write_text(
                json.dumps({"candidates": [{"path": "/managed/wt"}], "skipped": [], "errors": []}),
                encoding="utf-8",
            )
            proc = run_preflight(
                "--harness-dir",
                str(harness),
                "--skills-dirs",
                str(skills_dirs[0]),
                str(skills_dirs[1]),
                "--skip-fetch",
                "--json",
                env={"XDG_STATE_HOME": str(state_home)},
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            report = json.loads(proc.stdout)
            self.assertTrue(report["ok"])
            audit_check = next(c for c in report["checks"] if c["name"] == "worktree_audit_report")
            self.assertEqual(audit_check["status"], "WARN")
            self.assertFalse(audit_check["blocking"])
            self.assertIn("1", audit_check["details"])

    def test_worktree_audit_report_absent_is_skipped(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            _, harness, skills_dirs, _ = make_fixture(base)
            proc = run_preflight(
                "--harness-dir",
                str(harness),
                "--skills-dirs",
                str(skills_dirs[0]),
                str(skills_dirs[1]),
                "--skip-fetch",
                "--json",
                env={"XDG_STATE_HOME": str(base / "empty-state")},
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            report = json.loads(proc.stdout)
            self.assertFalse(any(c["name"] == "worktree_audit_report" for c in report["checks"]))


if __name__ == "__main__":
    unittest.main()
