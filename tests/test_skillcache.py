#!/usr/bin/env python3
"""Тесты раннера scripts/skillcache-run и боевой капсулы capsules/land-ticket."""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
import time
import unittest
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parent.parent
RUNNER = REPO_ROOT / "scripts" / "skillcache-run"
LAND_CAPSULE = REPO_ROOT / "capsules" / "land-ticket"


def run_cli(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        ["python3", str(RUNNER), *args],
        capture_output=True,
        text=True,
    )
    if check and proc.returncode != 0:
        raise AssertionError(
            f"skillcache-run {' '.join(args)} failed (code {proc.returncode}):\n"
            f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
        )
    return proc


def git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(cwd), *args],
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def init_test_repo(base: Path) -> tuple[Path, Path, Path]:
    """Создаёт временный git-репо с веткой усилия effort/demo и worktree тикета t3/ticket-1."""
    main_repo = base / "repo"
    main_repo.mkdir()
    git(main_repo, "init", "-b", "main")
    git(main_repo, "config", "user.name", "Test User")
    git(main_repo, "config", "user.email", "test@example.com")

    (main_repo / ".gitignore").write_text(".scratch/\n__pycache__/\n", encoding="utf-8")
    (main_repo / "base.txt").write_text("base\n", encoding="utf-8")
    git(main_repo, "add", ".gitignore", "base.txt")
    git(main_repo, "commit", "-m", "initial")

    effort_wt = base / "wt-effort"
    git(main_repo, "worktree", "add", "-b", "effort/demo", str(effort_wt), "main")

    ticket_wt = base / "wt-ticket"
    git(main_repo, "worktree", "add", "-b", "t3/ticket-1", str(ticket_wt), "effort/demo")

    return main_repo, effort_wt, ticket_wt


def init_test_repo_with_origin(base: Path, effort_branch: str = "feat/demo") -> tuple[Path, Path, Path]:
    """Создаёт bare origin, локальный клон repo (на ветке dev) и worktree тикета t3/ticket-1."""
    bare_origin = base / "origin.git"
    bare_origin.mkdir()
    git(bare_origin, "init", "--bare", "-b", "dev")

    main_repo = base / "repo"
    main_repo.mkdir()
    git(main_repo, "init", "-b", "dev")
    git(main_repo, "config", "user.name", "Test User")
    git(main_repo, "config", "user.email", "test@example.com")
    git(main_repo, "remote", "add", "origin", str(bare_origin))

    (main_repo / ".gitignore").write_text(".scratch/\n__pycache__/\n", encoding="utf-8")
    (main_repo / "base.txt").write_text("base\n", encoding="utf-8")
    git(main_repo, "add", ".gitignore", "base.txt")
    git(main_repo, "commit", "-m", "initial")
    git(main_repo, "push", "-u", "origin", "dev")

    git(main_repo, "branch", effort_branch, "dev")
    git(main_repo, "push", "-u", "origin", effort_branch)

    ticket_wt = base / "wt-ticket"
    git(main_repo, "worktree", "add", "-b", "t3/ticket-1", str(ticket_wt), effort_branch)

    return bare_origin, main_repo, ticket_wt


def push_remote_commit(bare_origin: Path, base: Path, branch: str, filename: str, content: str) -> str:
    """Пушит новый коммит в bare_origin/<branch> через отдельный клон, не трогая main_repo."""
    pusher = base / f"pusher-{filename}"
    subprocess.run(
        ["git", "clone", "-q", "-b", branch, str(bare_origin), str(pusher)],
        check=True,
    )
    git(pusher, "config", "user.name", "Remote Pusher")
    git(pusher, "config", "user.email", "remote@example.com")
    (pusher / filename).write_text(content, encoding="utf-8")
    git(pusher, "add", filename)
    git(pusher, "commit", "-m", f"remote {filename}")
    git(pusher, "push", "origin", branch)
    return git(pusher, "rev-parse", "HEAD")


def write_complete_capsule(cap: Path, name: str = "demo") -> None:
    (cap / "programs").mkdir(parents=True, exist_ok=True)
    (cap / "programs" / "p.py").write_text(
        "import json\nprint(json.dumps({'ok': True}))\n", encoding="utf-8"
    )
    (cap / "capsule.json").write_text(
        json.dumps(
            {
                "name": name,
                "description": "trivial capsule",
                "bindings": {},
                "programs": {
                    "p": {"command": ["python3", "programs/p.py"], "inputs": [], "outputs": ["ok"]}
                },
                "steps": [{"id": "s1", "type": "program", "program": "p", "instruction": "run p"}],
            }
        ),
        encoding="utf-8",
    )


class SkillCacheRunnerTests(unittest.TestCase):
    def test_qualify_land_ticket_gates_1_and_2(self) -> None:
        proc = run_cli("qualify", str(LAND_CAPSULE))
        report = json.loads(proc.stdout)
        self.assertTrue(report["gate1_structure"]["passed"])
        self.assertTrue(report["gate2_checks"]["passed"])
        self.assertTrue(report["gate3_replay"]["skipped"])

    def test_prompt_rendering_is_compact_and_hides_source(self) -> None:
        proc = run_cli("prompt", str(LAND_CAPSULE))
        out = proc.stdout
        self.assertIn("land-ticket", out)
        self.assertIn("effort_worktree", out)
        self.assertIn("skillcache-run run", out)
        # Исходный код программ не должен попадать в промпт модели
        self.assertNotIn("def run_git", out)

    def test_gate1_rejects_broken_dataflow(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cap_dir = Path(td) / "bad"
            cap_dir.mkdir()
            (cap_dir / "capsule.json").write_text(
                json.dumps(
                    {
                        "name": "bad",
                        "description": "broken dataflow",
                        "bindings": {},
                        "programs": {
                            "p1": {
                                "command": ["python3", "-c", "print('{}')"],
                                "inputs": ["missing_binding"],
                                "outputs": ["x"],
                            }
                        },
                        "steps": [
                            {"id": "s1", "type": "program", "program": "p1", "instruction": "run p1"}
                        ],
                    }
                ),
                encoding="utf-8",
            )
            proc = run_cli("qualify", str(cap_dir), check=False)
            self.assertNotEqual(proc.returncode, 0)
            report = json.loads(proc.stdout)
            self.assertFalse(report["gate1_structure"]["passed"])
            self.assertTrue(any("missing_binding" in e for e in report["gate1_structure"]["errors"]))

    def test_deoptimization_and_continue(self) -> None:
        """Если шаг 2 падает, раннер отдаёт его модели с диагностикой, а шаг 3 после continue едет скомпилированным."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cap = root / "cap"
            (cap / "programs").mkdir(parents=True)

            (cap / "programs" / "p1.py").write_text(
                "import json, sys\nd = json.load(open(sys.argv[1]))\nprint(json.dumps({'v1': d['x'] + 1}))\n",
                encoding="utf-8",
            )
            (cap / "programs" / "p2_fail.py").write_text(
                "import sys\nprint('boom on step 2', file=sys.stderr)\nsys.exit(2)\n",
                encoding="utf-8",
            )
            (cap / "programs" / "p3.py").write_text(
                "import json, sys\nd = json.load(open(sys.argv[1]))\nprint(json.dumps({'final': d['v1'] * d['v2']}))\n",
                encoding="utf-8",
            )
            (cap / "capsule.json").write_text(
                json.dumps(
                    {
                        "name": "deopt-demo",
                        "description": "demo",
                        "bindings": {"x": {"description": "input int"}},
                        "programs": {
                            "p1": {"command": ["python3", "programs/p1.py"], "inputs": ["x"], "outputs": ["v1"]},
                            "p2": {"command": ["python3", "programs/p2_fail.py"], "inputs": ["v1"], "outputs": ["v2"]},
                            "p3": {"command": ["python3", "programs/p3.py"], "inputs": ["v1", "v2"], "outputs": ["final"]},
                        },
                        "steps": [
                            {"id": "s1", "type": "program", "program": "p1", "instruction": "step 1"},
                            {"id": "s2", "type": "program", "program": "p2", "instruction": "step 2"},
                            {"id": "s3", "type": "program", "program": "p3", "instruction": "step 3"},
                        ],
                    }
                ),
                encoding="utf-8",
            )

            state = root / "state.json"

            # 1. Запуск без x -> needs_bindings
            r0 = json.loads(run_cli("run", str(cap), "--state", str(state), "{}").stdout)
            self.assertEqual(r0["status"], "needs_bindings")
            self.assertIn("x", r0["bindings_needed"])
            self.assertEqual(r0["state_path"], str(state.resolve()))

            # 2. Передаём x=4 -> p1 проходит (v1=5), p2 падает -> your_steps с program_failed
            r1 = json.loads(run_cli("continue", "--state", str(state), json.dumps({"x": 4})).stdout)
            self.assertEqual(r1["status"], "your_steps")
            self.assertEqual(r1["state_path"], str(state.resolve()))
            self.assertEqual(r1["resume_command"], f"skillcache-run continue --state {state.resolve()}")
            self.assertEqual(len(r1["completed"]), 1)
            self.assertEqual(r1["completed"][0]["result"]["v1"], 5)
            self.assertTrue(r1["steps"][0]["program_failed"])
            self.assertIn("boom on step 2", r1["steps"][0]["diagnostics"])
            self.assertTrue(r1["steps"][0]["program_source"].endswith("p2_fail.py"))
            self.assertNotIn("v2", r1["bindings_needed"])

            # 3. Попытка подменить выход v2 вручную через continue должна быть отклонена
            bypass = run_cli("continue", "--state", str(state), json.dumps({"v2": 10}), check=False)
            self.assertNotEqual(bypass.returncode, 0)
            self.assertIn("v2", bypass.stderr)

            # 4. Повторный continue без починки p2 перезапускает p2 и снова падает
            still_broken = json.loads(run_cli("continue", "--state", str(state), "{}").stdout)
            self.assertEqual(still_broken["status"], "your_steps")
            self.assertTrue(still_broken["steps"][0]["program_failed"])
            self.assertEqual(still_broken["steps"][0]["id"], "s2")

            # 5. Чиним p2, вызываем continue -> p2 проходит (v2=10), p3 доезжает скомпилированным (5 * 10 = 50)
            (cap / "programs" / "p2_fail.py").write_text(
                "import json\nprint(json.dumps({'v2': 10}))\n",
                encoding="utf-8",
            )
            r2 = json.loads(run_cli("continue", "--state", str(state), "{}").stdout)
            self.assertEqual(r2["status"], "complete")
            self.assertEqual(r2["state_path"], str(state.resolve()))
            self.assertEqual(r2["bindings"]["final"], 50)

    def test_nl_step_continue_remains_backwards_compatible(self) -> None:
        """Для nl-шагов continue по-прежнему принимает нужные биндинги и продолжает план."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cap = root / "cap"
            (cap / "programs").mkdir(parents=True)
            (cap / "programs" / "p1.py").write_text(
                "import json\nprint(json.dumps({'a': 'hello'}))\n",
                encoding="utf-8",
            )
            (cap / "programs" / "p2.py").write_text(
                "import json, sys\nd = json.load(open(sys.argv[1]))\nprint(json.dumps({'out': d['a'] + ':' + d['note']}))\n",
                encoding="utf-8",
            )
            (cap / "capsule.json").write_text(
                json.dumps(
                    {
                        "name": "nl-compat",
                        "description": "nl step compatibility",
                        "bindings": {"note": {"description": "manual note from nl step"}},
                        "programs": {
                            "p1": {"command": ["python3", "programs/p1.py"], "inputs": [], "outputs": ["a"]},
                            "p2": {"command": ["python3", "programs/p2.py"], "inputs": ["a", "note"], "outputs": ["out"]},
                        },
                        "steps": [
                            {"id": "s1", "type": "program", "program": "p1", "instruction": "step 1"},
                            {"id": "s_nl", "type": "nl", "instruction": "decide note"},
                            {"id": "s2", "type": "program", "program": "p2", "instruction": "step 2"},
                        ],
                    }
                ),
                encoding="utf-8",
            )
            state = root / "nl_state.json"
            r1 = json.loads(run_cli("run", str(cap), "--state", str(state), "{}").stdout)
            self.assertEqual(r1["status"], "your_steps")
            self.assertEqual(r1["state_path"], str(state.resolve()))
            self.assertEqual(r1["steps"][0]["id"], "s_nl")
            self.assertIn("note", r1["bindings_needed"])

            r2 = json.loads(run_cli("continue", "--state", str(state), json.dumps({"note": "ok"})).stdout)
            self.assertEqual(r2["status"], "complete")
            self.assertEqual(r2["state_path"], str(state.resolve()))
            self.assertEqual(r2["bindings"]["out"], "hello:ok")

    def test_land_ticket_e2e_green_single_call(self) -> None:
        """Боевой replay капсулы land-ticket: параллельный коммит в effort + rebase + check + ff-only + cleanup за 1 вызов."""
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            _, effort_wt, ticket_wt = init_test_repo(base)

            # Коммит в effort_wt (неконфликтный)
            (effort_wt / "effort.txt").write_text("from effort\n", encoding="utf-8")
            git(effort_wt, "add", "effort.txt")
            git(effort_wt, "commit", "-m", "effort change")

            # Коммит в ticket_wt
            (ticket_wt / "ticket.txt").write_text("from ticket\n", encoding="utf-8")
            git(ticket_wt, "add", "ticket.txt")
            git(ticket_wt, "commit", "-m", "ticket change")

            state = base / "land_state.json"
            payload = {
                "effort_worktree": str(effort_wt),
                "effort_branch": "effort/demo",
                "ticket_worktree": str(ticket_wt),
                "check_command": "test -f ticket.txt && test -f effort.txt",
                "cleanup": True,
            }

            report = json.loads(
                run_cli("run", str(LAND_CAPSULE), "--state", str(state), json.dumps(payload)).stdout
            )
            self.assertEqual(report["status"], "complete")
            self.assertEqual(len(report["completed"]), 4)
            self.assertEqual(report["steps"][0]["id"], "settle_and_mark_done")
            self.assertTrue(report["bindings"]["checks_passed"])
            self.assertTrue(report["bindings"]["worktree_removed"])
            self.assertTrue(report["bindings"]["branch_deleted"])
            self.assertTrue(report["bindings"]["verified"])
            self.assertFalse(ticket_wt.exists())
            self.assertTrue((effort_wt / "ticket.txt").is_file())
            self.assertTrue((effort_wt / "effort.txt").is_file())

    def test_land_ticket_rebase_conflict_deoptimizes_cleanly(self) -> None:
        """При конфликте rebase шаг безопасно делает --abort и возвращает program_failed без порчи effort_wt."""
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            _, effort_wt, ticket_wt = init_test_repo(base)

            (effort_wt / "base.txt").write_text("effort version\n", encoding="utf-8")
            git(effort_wt, "add", "base.txt")
            git(effort_wt, "commit", "-m", "effort edit")
            effort_head_before = git(effort_wt, "rev-parse", "HEAD")

            (ticket_wt / "base.txt").write_text("ticket version\n", encoding="utf-8")
            git(ticket_wt, "add", "base.txt")
            git(ticket_wt, "commit", "-m", "ticket edit")

            state = base / "conflict_state.json"
            payload = {
                "effort_worktree": str(effort_wt),
                "effort_branch": "effort/demo",
                "ticket_worktree": str(ticket_wt),
                "check_command": "true",
                "cleanup": True,
            }

            report = json.loads(
                run_cli("run", str(LAND_CAPSULE), "--state", str(state), json.dumps(payload)).stdout
            )
            self.assertEqual(report["status"], "your_steps")
            self.assertTrue(report["steps"][0]["program_failed"])
            self.assertIn("rebase --abort", report["steps"][0]["diagnostics"])
            # Оба worktree остались чистыми, effort_wt не сдвинулся
            self.assertEqual(git(effort_wt, "rev-parse", "HEAD"), effort_head_before)
            self.assertEqual(git(ticket_wt, "status", "--porcelain"), "")

    def test_land_ticket_failed_check_blocks_bypass_and_requires_rerun(self) -> None:
        """Если check_command падает, ручной проброс checks_passed=true запрещён; прогресс только после реального прохода."""
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            _, effort_wt, ticket_wt = init_test_repo(base)

            (ticket_wt / "feature.txt").write_text("ok\n", encoding="utf-8")
            git(ticket_wt, "add", "feature.txt")
            git(ticket_wt, "commit", "-m", "add feature")

            flag_file = base / "check_ready.flag"
            state = base / "check_fail_state.json"
            payload = {
                "effort_worktree": str(effort_wt),
                "effort_branch": "effort/demo",
                "ticket_worktree": str(ticket_wt),
                "check_command": f"test -f '{flag_file}' || {{ echo 'test failed' >&2; exit 1; }}",
                "cleanup": True,
            }

            r1 = json.loads(
                run_cli("run", str(LAND_CAPSULE), "--state", str(state), json.dumps(payload)).stdout
            )
            self.assertEqual(r1["status"], "your_steps")
            self.assertEqual(r1["steps"][0]["id"], "run_checks")
            self.assertTrue(r1["steps"][0]["program_failed"])
            self.assertIn("test failed", r1["steps"][0]["diagnostics"])

            # Попытка обойти run_checks ручным пробросом checks_passed=true отклоняется
            bypass = run_cli(
                "continue",
                "--state",
                str(state),
                json.dumps({"checks_passed": True, "check_duration_sec": 0.1}),
                check=False,
            )
            self.assertNotEqual(bypass.returncode, 0)
            self.assertIn("checks_passed", bypass.stderr)
            self.assertTrue(ticket_wt.exists())
            self.assertFalse((effort_wt / "feature.txt").exists())

            # Устраняем причину падения и делаем continue без подмены outputs -> run_checks перезапускается и проходит
            flag_file.write_text("ok\n", encoding="utf-8")
            r2 = json.loads(run_cli("continue", "--state", str(state), "{}").stdout)
            self.assertEqual(r2["status"], "complete")
            self.assertTrue(r2["bindings"]["checks_passed"])
            self.assertTrue(r2["bindings"]["verified"])
            self.assertFalse(ticket_wt.exists())
            self.assertTrue((effort_wt / "feature.txt").is_file())

    def test_land_ticket_rejects_empty_check_command(self) -> None:
        """Пустой check_command без пресета land_checks запрещён: шаг run_checks обязан упасть."""
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            _, effort_wt, ticket_wt = init_test_repo(base)

            (ticket_wt / "a.txt").write_text("ok\n", encoding="utf-8")
            git(ticket_wt, "add", "a.txt")
            git(ticket_wt, "commit", "-m", "add a")

            state = base / "empty_check.json"
            payload = {
                "effort_worktree": str(effort_wt),
                "effort_branch": "effort/demo",
                "ticket_worktree": str(ticket_wt),
                "check_command": "   ",
                "cleanup": True,
            }
            r = json.loads(
                run_cli("run", str(LAND_CAPSULE), "--state", str(state), json.dumps(payload)).stdout
            )
            self.assertEqual(r["status"], "your_steps")
            self.assertEqual(r["steps"][0]["id"], "run_checks")
            self.assertTrue(r["steps"][0]["program_failed"])
            self.assertIn("Не задан check_command и не найден пресет land_checks", r["steps"][0]["diagnostics"])

    def test_land_ticket_rejects_silent_skipped_tests(self) -> None:
        """Вывод с skipped-тестами (pytest/go test) валит run_checks при forbid_skipped=True."""
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            _, effort_wt, ticket_wt = init_test_repo(base)

            (ticket_wt / "b.txt").write_text("ok\n", encoding="utf-8")
            git(ticket_wt, "add", "b.txt")
            git(ticket_wt, "commit", "-m", "add b")

            state = base / "skip_state.json"
            payload = {
                "effort_worktree": str(effort_wt),
                "effort_branch": "effort/demo",
                "ticket_worktree": str(ticket_wt),
                "check_command": "echo '=== 10 passed, 3 skipped in 0.42s ==='",
                "cleanup": True,
            }
            r = json.loads(
                run_cli("run", str(LAND_CAPSULE), "--state", str(state), json.dumps(payload)).stdout
            )
            self.assertEqual(r["status"], "your_steps")
            self.assertEqual(r["steps"][0]["id"], "run_checks")
            self.assertTrue(r["steps"][0]["program_failed"])
            self.assertIn("silent skip", r["steps"][0]["diagnostics"])

    def test_land_ticket_enforces_hunter_isolation(self) -> None:
        """preflight_and_rebase падает, если hunter_worktree изменил прод-код или чужой файл."""
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            main_repo, effort_wt, ticket_wt = init_test_repo(base)

            (ticket_wt / "prod.txt").write_text("v1\n", encoding="utf-8")
            git(ticket_wt, "add", "prod.txt")
            git(ticket_wt, "commit", "-m", "add prod")

            hunter_wt = base / "wt-hunter"
            git(main_repo, "worktree", "add", "--detach", str(hunter_wt), git(ticket_wt, "rev-parse", "HEAD"))
            # Нарушение: hunter модифицировал prod.txt вместо единственного тестового файла
            (hunter_wt / "prod.txt").write_text("mutated\n", encoding="utf-8")

            state = base / "hunter_fail.json"
            payload = {
                "effort_worktree": str(effort_wt),
                "effort_branch": "effort/demo",
                "ticket_worktree": str(ticket_wt),
                "check_command": "true",
                "hunter_worktree": str(hunter_wt),
                "hunter_test_file": "test_prod_edge_cases.py",
                "cleanup": True,
            }
            r = json.loads(
                run_cli("run", str(LAND_CAPSULE), "--state", str(state), json.dumps(payload)).stdout
            )
            self.assertEqual(r["status"], "your_steps")
            self.assertEqual(r["steps"][0]["id"], "preflight_and_rebase")
            self.assertTrue(r["steps"][0]["program_failed"])
            self.assertIn("изоляция edge-case-hunter", r["steps"][0]["diagnostics"])

            # Откатываем правку prod.txt и оставляем только разрешённый новый тестовый файл -> проходит
            git(hunter_wt, "checkout", "--", "prod.txt")
            (hunter_wt / "test_prod_edge_cases.py").write_text("def test_ok(): pass\n", encoding="utf-8")
            state_ok = base / "hunter_ok.json"
            r_ok = json.loads(
                run_cli("run", str(LAND_CAPSULE), "--state", str(state_ok), json.dumps(payload)).stdout
            )
            self.assertEqual(r_ok["status"], "complete")
            self.assertTrue(r_ok["bindings"]["verified"])

    def test_land_ticket_pr_ready_mode_leaves_branch_for_pr(self) -> None:
        """В режиме pr_ready капсула делает rebase + checks, не вливает локально в effort_wt и оставляет ticket_wt готовым к PR."""
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            _, effort_wt, ticket_wt = init_test_repo(base)

            (effort_wt / "effort.txt").write_text("from effort\n", encoding="utf-8")
            git(effort_wt, "add", "effort.txt")
            git(effort_wt, "commit", "-m", "effort change")
            effort_head_before = git(effort_wt, "rev-parse", "HEAD")

            (ticket_wt / "ticket.txt").write_text("from ticket\n", encoding="utf-8")
            git(ticket_wt, "add", "ticket.txt")
            git(ticket_wt, "commit", "-m", "ticket change")

            state = base / "pr_ready.json"
            payload = {
                "effort_worktree": str(effort_wt),
                "effort_branch": "effort/demo",
                "ticket_worktree": str(ticket_wt),
                "check_command": "test -f ticket.txt && test -f effort.txt",
                "merge_mode": "pr_ready",
                "cleanup": True,
            }
            report = json.loads(
                run_cli("run", str(LAND_CAPSULE), "--state", str(state), json.dumps(payload)).stdout
            )
            self.assertEqual(report["status"], "complete")
            self.assertTrue(report["bindings"]["checks_passed"])
            self.assertFalse(report["bindings"]["worktree_removed"])
            self.assertFalse(report["bindings"]["branch_deleted"])
            self.assertTrue(report["bindings"]["verified"])
            self.assertTrue(ticket_wt.exists())
            # effort_wt остался на прежнем HEAD до слияния PR тикета в effort/demo
            self.assertEqual(git(effort_wt, "rev-parse", "HEAD"), effort_head_before)
            self.assertEqual(git(ticket_wt, "rev-parse", "HEAD"), report["bindings"]["merged_head"])

    def test_land_ticket_detects_go_test_json_skip_with_test_field(self) -> None:
        """run_checks ловит go test -json событие Action=skip с полем Test."""
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            _, effort_wt, ticket_wt = init_test_repo(base)

            (ticket_wt / "c.txt").write_text("ok\n", encoding="utf-8")
            git(ticket_wt, "add", "c.txt")
            git(ticket_wt, "commit", "-m", "add c")

            go_json_event = json.dumps(
                {
                    "Time": "2026-12-22T00:00:00Z",
                    "Action": "skip",
                    "Package": "example.com/pkg",
                    "Test": "TestSkippedCase",
                    "Elapsed": 0,
                }
            )
            state = base / "go_json_skip.json"
            payload = {
                "effort_worktree": str(effort_wt),
                "effort_branch": "effort/demo",
                "ticket_worktree": str(ticket_wt),
                "check_command": f"printf '%s\\n' '{go_json_event}'",
                "merge_mode": "pr_ready",
            }
            r = json.loads(
                run_cli("run", str(LAND_CAPSULE), "--state", str(state), json.dumps(payload)).stdout
            )
            self.assertEqual(r["status"], "your_steps")
            self.assertEqual(r["steps"][0]["id"], "run_checks")
            self.assertTrue(r["steps"][0]["program_failed"])
            self.assertIn("TestSkippedCase", r["steps"][0]["diagnostics"])

    def test_land_ticket_allows_go_test_json_package_skip_without_test_field(self) -> None:
        """Пакетное событие go test -json Action=skip без поля Test (например [no test files]) не валит run_checks."""
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            _, effort_wt, ticket_wt = init_test_repo(base)

            (ticket_wt / "d.txt").write_text("ok\n", encoding="utf-8")
            git(ticket_wt, "add", "d.txt")
            git(ticket_wt, "commit", "-m", "add d")

            pkg_skip = json.dumps(
                {
                    "Time": "2026-12-22T00:00:00Z",
                    "Action": "skip",
                    "Package": "example.com/notests",
                    "Elapsed": 0,
                }
            )
            test_pass = json.dumps(
                {
                    "Time": "2026-12-22T00:00:00Z",
                    "Action": "pass",
                    "Package": "example.com/pkg",
                    "Test": "TestOk",
                    "Elapsed": 0.01,
                }
            )
            state = base / "go_json_pkg_skip.json"
            payload = {
                "effort_worktree": str(effort_wt),
                "effort_branch": "effort/demo",
                "ticket_worktree": str(ticket_wt),
                "check_command": f"printf '%s\\n%s\\n' '{pkg_skip}' '{test_pass}'",
                "merge_mode": "pr_ready",
            }
            r = json.loads(
                run_cli("run", str(LAND_CAPSULE), "--state", str(state), json.dumps(payload)).stdout
            )
            self.assertEqual(r["status"], "complete")
            self.assertTrue(r["bindings"]["checks_passed"])

    def test_land_ticket_detects_uppercase_skipped_marker(self) -> None:
        """Вывод со строкой SKIPPED (pytest -v и т.п.) валит run_checks при forbid_skipped=True."""
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            _, effort_wt, ticket_wt = init_test_repo(base)

            (ticket_wt / "e.txt").write_text("ok\n", encoding="utf-8")
            git(ticket_wt, "add", "e.txt")
            git(ticket_wt, "commit", "-m", "add e")

            state = base / "skipped_upper.json"
            payload = {
                "effort_worktree": str(effort_wt),
                "effort_branch": "effort/demo",
                "ticket_worktree": str(ticket_wt),
                "check_command": "echo 'tests/test_x.py::test_y SKIPPED [ 50%]'",
                "merge_mode": "pr_ready",
            }
            r = json.loads(
                run_cli("run", str(LAND_CAPSULE), "--state", str(state), json.dumps(payload)).stdout
            )
            self.assertEqual(r["status"], "your_steps")
            self.assertEqual(r["steps"][0]["id"], "run_checks")
            self.assertTrue(r["steps"][0]["program_failed"])
            self.assertIn("silent skip", r["steps"][0]["diagnostics"])

    def test_auto_state_path_unique_in_effort_scratch(self) -> None:
        """Без --state land-капсула сама создаёт уникальный state_path в effort_wt/.scratch/<slug>/."""
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            _, effort_wt, ticket_wt = init_test_repo(base)
            (ticket_wt / "a.txt").write_text("a\n", encoding="utf-8")
            git(ticket_wt, "add", "a.txt")
            git(ticket_wt, "commit", "-m", "add a")
            head = git(ticket_wt, "rev-parse", "HEAD")

            cap = base / "cap"
            write_complete_capsule(cap, "auto-state")
            payload = {
                "effort_worktree": str(effort_wt),
                "effort_branch": "effort/demo",
                "ticket_worktree": str(ticket_wt),
            }

            p1 = run_cli("run", str(cap), json.dumps(payload))
            r1 = json.loads(p1.stdout)
            p2 = run_cli("run", str(cap), json.dumps(payload))
            r2 = json.loads(p2.stdout)
            self.assertEqual(r1["status"], "complete")
            self.assertEqual(r2["status"], "complete")

            path1 = Path(r1["state_path"])
            path2 = Path(r2["state_path"])
            self.assertTrue(path1.is_absolute())
            self.assertTrue(path2.is_absolute())
            self.assertNotEqual(path1, path2)
            self.assertTrue(path1.is_file())
            self.assertTrue(path2.is_file())
            expected_dir = effort_wt.resolve() / ".scratch" / "effort-demo"
            self.assertEqual(path1.parent, expected_dir)
            self.assertEqual(path2.parent, expected_dir)
            self.assertTrue(path1.name.startswith(f"land-wt-ticket-{head[:12]}-"))
            self.assertTrue(path1.name.endswith(".json"))
            self.assertIn(str(path1), p1.stderr)
            self.assertIn("state_path", p1.stderr)

    def test_auto_state_path_generic_capsule_without_land_bindings(self) -> None:
        """Для капсул без land-биндингов state_path генерируется через mkstemp без --state."""
        with tempfile.TemporaryDirectory() as td:
            cap = Path(td) / "cap"
            write_complete_capsule(cap, "generic-cap")
            proc = run_cli("run", str(cap), "{}")
            report = json.loads(proc.stdout)
            self.assertEqual(report["status"], "complete")
            state_path = Path(report["state_path"])
            try:
                self.assertTrue(state_path.is_absolute())
                self.assertTrue(state_path.is_file())
                self.assertTrue(state_path.name.startswith("generic-cap-"))
                self.assertTrue(state_path.name.endswith(".json"))
                self.assertIn(str(state_path), proc.stderr)
            finally:
                state_path.unlink(missing_ok=True)

    def test_run_explicit_state_refuses_overwrite_with_oexcl(self) -> None:
        """Явный --state создаётся с O_EXCL и не перезаписывает существующий файл состояния."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cap = root / "cap"
            write_complete_capsule(cap)
            state = root / "land-state.json"
            state.write_text('{"sentinel": true}', encoding="utf-8")

            proc = run_cli("run", str(cap), "--state", str(state), "{}", check=False)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("уже существует", proc.stderr)
            self.assertEqual(state.read_text(encoding="utf-8"), '{"sentinel": true}')

    def test_land_ticket_stale_head_after_new_commit_rejects_merge_and_keeps_worktree(self) -> None:
        """После падения run_checks новый коммит в ticket_wt делает HEAD stale: continue обязан отказать до merge."""
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            _, effort_wt, ticket_wt = init_test_repo(base)

            (ticket_wt / "feature.txt").write_text("v1\n", encoding="utf-8")
            git(ticket_wt, "add", "feature.txt")
            git(ticket_wt, "commit", "-m", "add feature")
            effort_head_before = git(effort_wt, "rev-parse", "HEAD")

            flag_file = base / "check_ready.flag"
            payload = {
                "effort_worktree": str(effort_wt),
                "effort_branch": "effort/demo",
                "ticket_worktree": str(ticket_wt),
                "check_command": f"test -f '{flag_file}' || {{ echo 'test failed' >&2; exit 1; }}",
                "cleanup": True,
            }

            r1 = json.loads(run_cli("run", str(LAND_CAPSULE), json.dumps(payload)).stdout)
            self.assertEqual(r1["status"], "your_steps")
            self.assertEqual(r1["steps"][0]["id"], "run_checks")
            self.assertTrue(r1["steps"][0]["program_failed"])
            old_rebased_head = r1["completed"][0]["result"]["rebased_head"]

            (ticket_wt / "feature.txt").write_text("v2\n", encoding="utf-8")
            git(ticket_wt, "add", "feature.txt")
            git(ticket_wt, "commit", "-m", "fix feature")
            new_head = git(ticket_wt, "rev-parse", "HEAD")
            self.assertNotEqual(new_head, old_rebased_head)
            flag_file.write_text("ok\n", encoding="utf-8")

            r2 = json.loads(run_cli("continue", "--state", r1["state_path"], "{}").stdout)
            self.assertEqual(r2["status"], "your_steps")
            self.assertEqual(r2["steps"][0]["id"], "ff_merge_and_cleanup")
            self.assertTrue(r2["steps"][0]["program_failed"])
            self.assertIn(
                "HEAD изменился относительно rebased_head. Повтори land-ticket с начала.",
                r2["steps"][0]["diagnostics"],
            )
            self.assertEqual(r2["resume_command"], f"skillcache-run continue --state {r2['state_path']}")
            self.assertTrue(ticket_wt.exists())
            self.assertEqual(git(ticket_wt, "rev-parse", "HEAD"), new_head)
            self.assertEqual(git(effort_wt, "rev-parse", "HEAD"), effort_head_before)
            self.assertFalse((effort_wt / "feature.txt").exists())

    def test_land_ticket_flock_blocks_concurrent_run_on_same_ticket_worktree(self) -> None:
        """Два параллельных land-ticket на одном ticket_wt: второй падает на flock."""
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            _, effort_wt, ticket_wt = init_test_repo(base)

            (ticket_wt / "f.txt").write_text("ok\n", encoding="utf-8")
            git(ticket_wt, "add", "f.txt")
            git(ticket_wt, "commit", "-m", "add f")

            started = base / "started.flag"
            payload = {
                "effort_worktree": str(effort_wt),
                "effort_branch": "effort/demo",
                "ticket_worktree": str(ticket_wt),
                "check_command": f"touch '{started}' && sleep 2 && true",
                "cleanup": True,
            }
            first = subprocess.Popen(
                ["python3", str(RUNNER), "run", str(LAND_CAPSULE), json.dumps(payload)],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                deadline = time.monotonic() + 10
                while not started.exists() and first.poll() is None and time.monotonic() < deadline:
                    time.sleep(0.05)
                self.assertTrue(started.exists(), "первый land-ticket не дошёл до run_checks")

                second = run_cli("run", str(LAND_CAPSULE), json.dumps(payload), check=False)
                self.assertNotEqual(second.returncode, 0)
                self.assertIn("уже выполняется", second.stderr)
            finally:
                out, err = first.communicate(timeout=30)
            self.assertEqual(first.returncode, 0, f"stdout:\n{out}\nstderr:\n{err}")
            report = json.loads(out)
            self.assertEqual(report["status"], "complete")

    def test_land_ticket_cleanup_without_force_reports_dirty_worktree(self) -> None:
        """ff_merge_and_cleanup не использует --force: неотслеживаемый файл блокирует удаление worktree."""
        source = (LAND_CAPSULE / "programs" / "ff_merge_and_cleanup.py").read_text(encoding="utf-8")
        self.assertNotIn("--force", source)

        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            _, effort_wt, ticket_wt = init_test_repo(base)

            (ticket_wt / "t.txt").write_text("ok\n", encoding="utf-8")
            git(ticket_wt, "add", "t.txt")
            git(ticket_wt, "commit", "-m", "add t")

            payload = {
                "effort_worktree": str(effort_wt),
                "effort_branch": "effort/demo",
                "ticket_worktree": str(ticket_wt),
                "check_command": "touch leftover.tmp && true",
                "cleanup": True,
            }
            report = json.loads(run_cli("run", str(LAND_CAPSULE), json.dumps(payload)).stdout)
            self.assertEqual(report["status"], "your_steps")
            self.assertEqual(report["steps"][0]["id"], "ff_merge_and_cleanup")
            self.assertTrue(report["steps"][0]["program_failed"])
            diagnostics = report["steps"][0]["diagnostics"]
            self.assertIn("worktree", diagnostics)
            self.assertTrue(ticket_wt.exists())
            self.assertTrue((ticket_wt / "leftover.tmp").exists())

    def test_pr_ready_without_effort_worktree_fetches_origin_and_uses_common_dir_state(self) -> None:
        """pr_ready без effort_worktree: rebase от origin/<branch>, state в <git-common-dir>/skillcache/, ticket_wt чист."""
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            bare_origin, main_repo, ticket_wt = init_test_repo_with_origin(base, "feat/demo")
            old_remote_tracking = git(main_repo, "rev-parse", "refs/remotes/origin/feat/demo")

            remote_head = push_remote_commit(bare_origin, base, "feat/demo", "remote.txt", "from origin\n")

            (ticket_wt / "ticket.txt").write_text("from ticket\n", encoding="utf-8")
            git(ticket_wt, "add", "ticket.txt")
            git(ticket_wt, "commit", "-m", "ticket work")
            head_before_run = git(ticket_wt, "rev-parse", "HEAD")

            payload = {
                "effort_branch": "feat/demo",
                "ticket_worktree": str(ticket_wt),
                "check_command": "test -f ticket.txt && test -f remote.txt",
                "merge_mode": "pr_ready",
            }
            proc = run_cli("run", str(LAND_CAPSULE), json.dumps(payload))
            report = json.loads(proc.stdout)
            self.assertEqual(report["status"], "complete")
            self.assertEqual(report["bindings"]["effort_head_before"], remote_head)
            self.assertEqual(report["bindings"]["commits_count"], 1)
            self.assertTrue(report["bindings"]["checks_passed"])
            self.assertTrue(report["bindings"]["verified"])
            self.assertFalse(report["bindings"]["worktree_removed"])
            self.assertFalse(report["bindings"]["branch_deleted"])

            # ticket_worktree ребейзнут поверх remote_head и остаётся чистым
            self.assertEqual(git(ticket_wt, "rev-parse", "HEAD"), report["bindings"]["rebased_head"])
            self.assertEqual(git(ticket_wt, "rev-parse", "HEAD^"), remote_head)
            self.assertEqual(git(ticket_wt, "status", "--porcelain"), "")
            # --refmap= не трогает refs/remotes/origin/feat/demo
            self.assertEqual(git(main_repo, "rev-parse", "refs/remotes/origin/feat/demo"), old_remote_tracking)

            # state-файл создан в <git-common-dir>/skillcache/feat-demo/
            state_path = Path(report["state_path"])
            common_dir = Path(git(ticket_wt, "rev-parse", "--git-common-dir"))
            if not common_dir.is_absolute():
                common_dir = (ticket_wt.resolve() / common_dir).resolve()
            else:
                common_dir = common_dir.resolve()
            expected_dir = common_dir / "skillcache" / "feat-demo"
            self.assertEqual(state_path.parent, expected_dir)
            self.assertTrue(state_path.name.startswith(f"land-wt-ticket-{head_before_run[:12]}-"))
            self.assertTrue(state_path.is_file())
            self.assertFalse((ticket_wt / ".scratch").exists())

    def test_pr_ready_with_effort_worktree_on_dev_and_origin_prefix_passes_cleanly(self) -> None:
        """pr_ready с effort_worktree на dev и effort_branch='origin/feat/...' проходит чисто, не трогая dev."""
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            bare_origin, main_repo, ticket_wt = init_test_repo_with_origin(base, "feat/demo")
            dev_head_before = git(main_repo, "rev-parse", "HEAD")
            self.assertEqual(git(main_repo, "rev-parse", "--abbrev-ref", "HEAD"), "dev")
            # Даже грязный main_repo на dev не мешает pr_ready с origin
            (main_repo / "wip-on-dev.txt").write_text("untracked\n", encoding="utf-8")

            remote_head = push_remote_commit(bare_origin, base, "feat/demo", "effort.txt", "on origin\n")

            (ticket_wt / "ticket.txt").write_text("ticket\n", encoding="utf-8")
            git(ticket_wt, "add", "ticket.txt")
            git(ticket_wt, "commit", "-m", "ticket commit")

            payload = {
                "effort_worktree": str(main_repo),
                "effort_branch": "origin/feat/demo",
                "ticket_worktree": str(ticket_wt),
                "check_command": "test -f ticket.txt && test -f effort.txt",
                "merge_mode": "pr_ready",
            }
            report = json.loads(run_cli("run", str(LAND_CAPSULE), json.dumps(payload)).stdout)
            self.assertEqual(report["status"], "complete")
            self.assertEqual(report["bindings"]["effort_head_before"], remote_head)
            self.assertTrue(report["bindings"]["verified"])
            self.assertEqual(git(main_repo, "rev-parse", "--abbrev-ref", "HEAD"), "dev")
            self.assertEqual(git(main_repo, "rev-parse", "HEAD"), dev_head_before)

    def test_pr_ready_with_origin_fails_closed_when_remote_branch_missing(self) -> None:
        """pr_ready при наличии origin и отсутствующей ветке на origin жёстко падает без отката на локальную ветку."""
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            _, main_repo, ticket_wt = init_test_repo_with_origin(base, "feat/demo")
            # Создаём локальную ветку feat/local-only, которой нет на origin
            git(main_repo, "branch", "feat/local-only", "dev")

            (ticket_wt / "ticket.txt").write_text("ticket\n", encoding="utf-8")
            git(ticket_wt, "add", "ticket.txt")
            git(ticket_wt, "commit", "-m", "ticket commit")

            payload = {
                "effort_branch": "feat/local-only",
                "ticket_worktree": str(ticket_wt),
                "check_command": "true",
                "merge_mode": "pr_ready",
            }
            report = json.loads(run_cli("run", str(LAND_CAPSULE), json.dumps(payload)).stdout)
            self.assertEqual(report["status"], "your_steps")
            self.assertEqual(report["steps"][0]["id"], "preflight_and_rebase")
            self.assertTrue(report["steps"][0]["program_failed"])
            self.assertIn("fetch", report["steps"][0]["diagnostics"])

    def test_pr_ready_without_origin_and_without_effort_worktree_gives_diagnostic_error(self) -> None:
        """pr_ready без origin и без effort_worktree выдаёт явную диагностическую ошибку."""
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            _, _, ticket_wt = init_test_repo(base)

            (ticket_wt / "ticket.txt").write_text("ticket\n", encoding="utf-8")
            git(ticket_wt, "add", "ticket.txt")
            git(ticket_wt, "commit", "-m", "ticket commit")

            payload = {
                "effort_branch": "effort/demo",
                "ticket_worktree": str(ticket_wt),
                "check_command": "true",
                "merge_mode": "pr_ready",
            }
            report = json.loads(run_cli("run", str(LAND_CAPSULE), json.dumps(payload)).stdout)
            self.assertEqual(report["status"], "your_steps")
            self.assertEqual(report["steps"][0]["id"], "preflight_and_rebase")
            self.assertTrue(report["steps"][0]["program_failed"])
            diag = report["steps"][0]["diagnostics"]
            self.assertIn("origin", diag)
            self.assertIn("effort_worktree", diag)

    def test_pr_ready_without_effort_worktree_still_blocks_stale_head(self) -> None:
        """stale HEAD в pr_ready без effort_worktree по-прежнему блокируется на ff_merge_and_cleanup."""
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            _, _, ticket_wt = init_test_repo_with_origin(base, "feat/demo")

            (ticket_wt / "feature.txt").write_text("v1\n", encoding="utf-8")
            git(ticket_wt, "add", "feature.txt")
            git(ticket_wt, "commit", "-m", "v1")

            flag_file = base / "ready.flag"
            payload = {
                "effort_branch": "feat/demo",
                "ticket_worktree": str(ticket_wt),
                "check_command": f"test -f '{flag_file}' || {{ echo 'fail' >&2; exit 1; }}",
                "merge_mode": "pr_ready",
            }
            r1 = json.loads(run_cli("run", str(LAND_CAPSULE), json.dumps(payload)).stdout)
            self.assertEqual(r1["status"], "your_steps")
            self.assertEqual(r1["steps"][0]["id"], "run_checks")

            (ticket_wt / "feature.txt").write_text("v2\n", encoding="utf-8")
            git(ticket_wt, "add", "feature.txt")
            git(ticket_wt, "commit", "-m", "v2")
            flag_file.write_text("ok\n", encoding="utf-8")

            r2 = json.loads(run_cli("continue", "--state", r1["state_path"], "{}").stdout)
            self.assertEqual(r2["status"], "your_steps")
            self.assertEqual(r2["steps"][0]["id"], "ff_merge_and_cleanup")
            self.assertTrue(r2["steps"][0]["program_failed"])
            self.assertIn(
                "HEAD изменился относительно rebased_head. Повтори land-ticket с начала.",
                r2["steps"][0]["diagnostics"],
            )

    def test_local_ff_without_effort_worktree_fails(self) -> None:
        """local_ff без effort_worktree по-прежнему отказывает."""
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            _, _, ticket_wt = init_test_repo_with_origin(base, "feat/demo")

            (ticket_wt / "ticket.txt").write_text("ok\n", encoding="utf-8")
            git(ticket_wt, "add", "ticket.txt")
            git(ticket_wt, "commit", "-m", "ticket commit")

            payload = {
                "effort_branch": "feat/demo",
                "ticket_worktree": str(ticket_wt),
                "check_command": "true",
                "merge_mode": "local_ff",
            }
            report = json.loads(run_cli("run", str(LAND_CAPSULE), json.dumps(payload)).stdout)
            self.assertEqual(report["status"], "your_steps")
            self.assertEqual(report["steps"][0]["id"], "preflight_and_rebase")
            self.assertTrue(report["steps"][0]["program_failed"])
            self.assertIn("effort_worktree", report["steps"][0]["diagnostics"])

    def test_effort_branch_validation_rejects_refs_and_origin_prefix_in_local_ff(self) -> None:
        """effort_branch запрещает refs/, двойной origin/ и origin/ в local_ff."""
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            _, effort_wt, ticket_wt = init_test_repo(base)

            (ticket_wt / "ticket.txt").write_text("ok\n", encoding="utf-8")
            git(ticket_wt, "add", "ticket.txt")
            git(ticket_wt, "commit", "-m", "ticket commit")

            invalid_cases = [
                ("local_ff", "refs/heads/effort/demo", "refs/"),
                ("local_ff", "origin/effort/demo", "origin/"),
                ("pr_ready", "refs/heads/effort/demo", "refs/"),
                ("pr_ready", "origin/origin/effort/demo", "одиночный префикс"),
                ("pr_ready", "   ", "effort_branch не задан"),
            ]
            for mode, bad_branch, expected_substr in invalid_cases:
                with self.subTest(mode=mode, bad_branch=bad_branch):
                    payload = {
                        "effort_worktree": str(effort_wt),
                        "effort_branch": bad_branch,
                        "ticket_worktree": str(ticket_wt),
                        "check_command": "true",
                        "merge_mode": mode,
                    }
                    report = json.loads(run_cli("run", str(LAND_CAPSULE), json.dumps(payload)).stdout)
                    self.assertEqual(report["status"], "your_steps")
                    self.assertEqual(report["steps"][0]["id"], "preflight_and_rebase")
                    self.assertTrue(report["steps"][0]["program_failed"])
                    self.assertIn(expected_substr, report["steps"][0]["diagnostics"])


if __name__ == "__main__":
    unittest.main()
