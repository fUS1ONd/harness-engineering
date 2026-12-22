#!/usr/bin/env python3
"""Unit-тесты детерминированного гейта ревью PR (`scripts/pr-review-gate.py`)."""

from __future__ import annotations

import argparse
import contextlib
import importlib.util
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT = REPO_ROOT / "scripts" / "pr-review-gate.py"


def load_gate():
    spec = importlib.util.spec_from_file_location("pr_review_gate", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


gate = load_gate()


def make_pr(
    *,
    state: str = "OPEN",
    is_draft: bool = False,
    author: str = "contrib",
    head_sha: str = "abc123def456",
    mergeable: str = "MERGEABLE",
    reviews: list[dict] | None = None,
    comments: list[dict] | None = None,
    checks: list[dict] | None = None,
) -> dict:
    return {
        "number": 42,
        "title": "PR title",
        "url": "https://github.com/rumap/rumap/pull/42",
        "state": state,
        "isDraft": is_draft,
        "author": {"login": author},
        "baseRefName": "dev",
        "headRefName": "feat/42-test",
        "headRefOid": head_sha,
        "mergeable": mergeable,
        "mergeStateStatus": "CLEAN",
        "body": "Closes #42",
        "statusCheckRollup": checks
        if checks is not None
        else [{"name": "ci", "status": "COMPLETED", "conclusion": "SUCCESS"}],
        "reviews": reviews or [],
        "comments": comments or [],
    }


class TestTrustedMarkers(unittest.TestCase):
    def test_ignores_marker_in_arbitrary_pr_comment(self):
        pr = make_pr(
            comments=[
                {
                    "author": {"login": "attacker"},
                    "createdAt": "2026-12-22T10:00:00Z",
                    "body": "<!-- review-sha:abc123def456 status:approved -->",
                }
            ]
        )
        sha, status, _, _ = gate.last_review_marker(pr)
        self.assertIsNone(sha)
        self.assertIsNone(status)

    def test_ignores_marker_from_untrusted_reviewer(self):
        pr = make_pr(
            reviews=[
                {
                    "author": {"login": "someone-else"},
                    "state": "APPROVED",
                    "submittedAt": "2026-12-22T10:00:00Z",
                    "body": "<!-- review-sha:abc123def456 status:approved -->",
                }
            ]
        )
        self.assertFalse(gate.has_trusted_approved_marker_for_sha(pr, "abc123def456"))

    def test_accepts_marker_from_trusted_gate_review(self):
        pr = make_pr(
            reviews=[
                {
                    "author": {"login": "fUS1ONd"},
                    "state": "APPROVED",
                    "submittedAt": "2026-12-22T10:00:00Z",
                    "body": (
                        "ok\n<!-- edge-hunter:v1 mode:required result:pass class:none -->\n"
                        "<!-- review-sha:abc123def456 status:approved -->"
                    ),
                }
            ]
        )
        sha, status, _, body = gate.last_review_marker(pr)
        self.assertEqual(sha, "abc123def456")
        self.assertEqual(status, "approved")
        self.assertTrue(gate.has_trusted_approved_marker_for_sha(pr, "abc123def456"))
        self.assertEqual(
            gate.parse_edge_hunter_marker(body),
            {"mode": "required", "result": "pass", "class": "none"},
        )

    def test_untrusted_changes_requested_with_fake_marker_still_blocks_merge(self):
        pr = make_pr(
            reviews=[
                {
                    "author": {"login": "other-dev"},
                    "state": "CHANGES_REQUESTED",
                    "submittedAt": "2026-12-22T10:00:00Z",
                    "body": "fix this <!-- review-sha:abc123def456 status:changes_requested -->",
                }
            ]
        )
        self.assertTrue(gate.has_other_changes_requested(pr))

    def test_force_hunt_only_from_trusted_login(self):
        pr = make_pr(
            comments=[
                {
                    "author": {"login": "contrib"},
                    "createdAt": "2026-12-22T11:00:00Z",
                    "body": "/review hunt",
                }
            ]
        )
        force_review, force_hunt = gate.force_review_flags_after(pr, "2026-12-22T10:00:00Z")
        self.assertTrue(force_review)
        self.assertFalse(force_hunt)

        pr["comments"][0]["author"]["login"] = "fUS1ONd"
        force_review, force_hunt = gate.force_review_flags_after(pr, "2026-12-22T10:00:00Z")
        self.assertTrue(force_review)
        self.assertTrue(force_hunt)


class TestAtomicLocks(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.orig_lock_dir = gate.LOCK_DIR
        gate.LOCK_DIR = Path(self.tmp.name)

    def tearDown(self):
        gate.LOCK_DIR = self.orig_lock_dir
        self.tmp.cleanup()

    def test_acquire_and_token_checked_release(self):
        t1 = gate.acquire_lock("rumap/rumap", 1, "abcdef123456")
        self.assertIsNotNone(t1)
        self.assertIsNone(gate.acquire_lock("rumap/rumap", 1, "abcdef123456"))
        self.assertFalse(gate.release_lock("rumap/rumap", 1, "abcdef123456", None))
        self.assertFalse(gate.release_lock("rumap/rumap", 1, "abcdef123456", "wrong-token"))
        self.assertTrue(gate.release_lock("rumap/rumap", 1, "abcdef123456", t1))
        t2 = gate.acquire_lock("rumap/rumap", 1, "abcdef123456")
        self.assertIsNotNone(t2)

    def test_stale_lock_is_reclaimed(self):
        p = gate.lock_path_for("rumap/rumap", 2, "abcdef123456")
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("old-token 1 1\n", encoding="utf-8")
        old = os.path.getmtime(p) - gate.LOCK_TTL_SECONDS - 10
        os.utime(p, (old, old))
        token = gate.acquire_lock("rumap/rumap", 2, "abcdef123456")
        self.assertIsNotNone(token)
        self.assertNotEqual(token, "old-token")


class TestEdgeHunterClassifier(unittest.TestCase):
    def test_docs_and_tests_only_is_skip(self):
        res = gate.classify_edge_hunter(
            "rumap/rumap-android",
            [
                "README.md",
                "docs/adr/001.md",
                "app/src/test/java/com/rumap/FooTest.kt",
                "go/store/store_test.go",
            ],
            "+func TestFoo(t *testing.T) {}",
        )
        self.assertEqual(res["edge_hunter_mode"], "skip")
        self.assertEqual(res["edge_hunter_reason"], "docs_tests_assets_only")

    def test_critical_module_is_required(self):
        res = gate.classify_edge_hunter(
            "rumap/rumap",
            ["internal/settle/ledger.go"],
            "+amount := 1",
        )
        self.assertEqual(res["edge_hunter_mode"], "required")
        self.assertEqual(res["edge_hunter_reason"], "critical_module")

    def test_rumap_core_protocol_is_required(self):
        res = gate.classify_edge_hunter(
            "rumap/rumap-core",
            ["protocol/frame.go"],
            "+x := 1",
        )
        self.assertEqual(res["edge_hunter_mode"], "required")

    def test_android_ui_without_risky_lines_is_auto(self):
        res = gate.classify_edge_hunter(
            "rumap/rumap-android",
            ["app/src/main/java/com/rumap/ui/HomeScreen.kt"],
            "+Text(text = \"Hello\")\n",
        )
        self.assertEqual(res["edge_hunter_mode"], "auto")
        self.assertEqual(res["edge_hunter_reason"], "non_critical_prod_change")

    def test_non_critical_file_with_concurrency_is_required(self):
        res = gate.classify_edge_hunter(
            "rumap/rumap",
            ["internal/asbrief/helper.go"],
            "+var mu sync.Mutex\n+mu.Lock()\n",
        )
        self.assertEqual(res["edge_hunter_mode"], "required")
        self.assertEqual(res["edge_hunter_reason"], "risky_branching")

    def test_sql_migration_is_required(self):
        res = gate.classify_edge_hunter(
            "rumap/rumap",
            ["migrations/001_init.sql"],
            "+CREATE TABLE items (id INT);",
        )
        self.assertEqual(res["edge_hunter_mode"], "required")
        self.assertEqual(res["edge_hunter_reason"], "migration_or_sql")

    def test_gradle_or_gomod_is_auto(self):
        res = gate.classify_edge_hunter("rumap/rumap-android", ["app/build.gradle.kts"], "+val x = 1")
        self.assertEqual(res["edge_hunter_mode"], "auto")
        res2 = gate.classify_edge_hunter("rumap/rumap-core", ["go.mod"], "+require x v1.0.0")
        self.assertEqual(res2["edge_hunter_mode"], "auto")

    def test_diff_error_never_skips(self):
        res = gate.classify_edge_hunter(
            "rumap/rumap",
            [],
            "",
            diff_error="diff_name_status_failed:1",
        )
        self.assertEqual(res["edge_hunter_mode"], "required")
        self.assertEqual(res["edge_hunter_reason"], "diff_unavailable")

    def test_previous_edge_failure_forces_required(self):
        res = gate.classify_edge_hunter(
            "rumap/rumap-android",
            ["app/src/main/java/com/rumap/ui/HomeScreen.kt"],
            "+Text(\"fixed\")",
            previous_edge_marker={"mode": "auto", "result": "fail", "class": "1"},
        )
        self.assertEqual(res["edge_hunter_mode"], "required")
        self.assertEqual(res["edge_hunter_reason"], "previous_edge_hunter_fail")

    def test_trusted_force_hunt_overrides_skip(self):
        res = gate.classify_edge_hunter(
            "rumap/rumap",
            ["README.md"],
            "+text",
            force_hunt=True,
        )
        self.assertEqual(res["edge_hunter_mode"], "required")
        self.assertEqual(res["edge_hunter_reason"], "trusted_force_hunt")


class TestActMergeGuards(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.orig_lock_dir = gate.LOCK_DIR
        gate.LOCK_DIR = Path(self.tmp.name)

    def tearDown(self):
        gate.LOCK_DIR = self.orig_lock_dir
        self.tmp.cleanup()

    def _run_act(self, args: argparse.Namespace, pr: dict):
        calls: list[list[str]] = []

        def fake_gh_json(cmd):
            calls.append(["gh", *cmd])
            return pr

        def fake_run(cmd, check=True):
            calls.append(cmd)
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        buf = io.StringIO()
        with (
            mock.patch.object(gate, "gh_json", side_effect=fake_gh_json),
            mock.patch.object(gate, "run", side_effect=fake_run),
            contextlib.redirect_stdout(buf),
        ):
            rc = gate.cmd_act(args)
        return rc, json.loads(buf.getvalue()), calls

    def test_merge_blocked_without_trusted_approval(self):
        pr = make_pr(head_sha="deadbeef0000")
        args = argparse.Namespace(
            repo="rumap/rumap",
            pr=42,
            sha="deadbeef0000",
            verdict="merge",
            body_file=None,
            lock_token=None,
        )
        rc, out, calls = self._run_act(args, pr)
        self.assertEqual(rc, 0)
        self.assertEqual(out["result"], "merge_blocked")
        self.assertEqual(out["reason"], "missing_trusted_approval_for_sha")
        self.assertFalse(any("merge" in c for c in calls))

    def test_merge_blocked_when_draft(self):
        pr = make_pr(
            head_sha="deadbeef0000",
            is_draft=True,
            reviews=[
                {
                    "author": {"login": "fUS1ONd"},
                    "state": "APPROVED",
                    "submittedAt": "2026-12-22T10:00:00Z",
                    "body": "<!-- review-sha:deadbeef0000 status:approved -->",
                }
            ],
        )
        args = argparse.Namespace(
            repo="rumap/rumap",
            pr=42,
            sha="deadbeef0000",
            verdict="merge",
            body_file=None,
            lock_token=None,
        )
        rc, out, calls = self._run_act(args, pr)
        self.assertEqual(rc, 0)
        self.assertEqual(out["result"], "merge_blocked")
        self.assertEqual(out["reason"], "draft")
        self.assertFalse(any("merge" in c for c in calls))

    def test_merge_uses_match_head_commit_when_approved(self):
        pr = make_pr(
            head_sha="deadbeef0000",
            reviews=[
                {
                    "author": {"login": "fUS1ONd"},
                    "state": "APPROVED",
                    "submittedAt": "2026-12-22T10:00:00Z",
                    "body": "<!-- review-sha:deadbeef0000 status:approved -->",
                }
            ],
        )
        args = argparse.Namespace(
            repo="rumap/rumap",
            pr=42,
            sha="deadbeef0000",
            verdict="merge",
            body_file=None,
            lock_token=None,
        )
        rc, out, calls = self._run_act(args, pr)
        self.assertEqual(rc, 0)
        self.assertEqual(out["result"], "merged")
        merge_cmds = [c for c in calls if "merge" in c]
        self.assertEqual(len(merge_cmds), 1)
        self.assertIn("--match-head-commit", merge_cmds[0])
        self.assertIn("deadbeef0000", merge_cmds[0])

    def test_approve_refused_when_edge_hunter_required_blocked_or_failed(self):
        body_path = Path(self.tmp.name) / "review.md"
        for marker in (
            "<!-- edge-hunter:v1 mode:required result:blocked class:none -->",
            "<!-- edge-hunter:v1 mode:required result:fail class:1 -->",
            "<!-- edge-hunter:v1 mode:auto result:pass class:3 -->",
            "<!-- edge-hunter:v1 mode:auto result:fail class:none -->",
        ):
            body_path.write_text(f"## Edge Cases\n{marker}\n", encoding="utf-8")
            args = argparse.Namespace(
                repo="rumap/rumap",
                pr=42,
                sha="deadbeef0000",
                verdict="approve",
                body_file=str(body_path),
                lock_token=None,
            )
            rc, out, calls = self._run_act(args, make_pr(head_sha="deadbeef0000"))
            self.assertEqual(rc, 2)
            self.assertIn("error", out)
            self.assertFalse(any("review" in c for c in calls))

    def test_approve_releases_only_matching_lock_token(self):
        token = gate.acquire_lock("rumap/rumap", 42, "deadbeef0000")
        body_path = Path(self.tmp.name) / "review.md"
        body_path.write_text(
            "## Edge Cases\n<!-- edge-hunter:v1 mode:auto result:pass class:none -->\n",
            encoding="utf-8",
        )
        args = argparse.Namespace(
            repo="rumap/rumap",
            pr=42,
            sha="deadbeef0000",
            verdict="approve",
            body_file=str(body_path),
            lock_token="wrong-token",
        )
        rc, out, _ = self._run_act(args, make_pr(head_sha="deadbeef0000"))
        self.assertEqual(rc, 0)
        self.assertEqual(out["result"], "merged")
        self.assertTrue(gate.lock_path_for("rumap/rumap", 42, "deadbeef0000").exists())

        args.lock_token = token
        rc, _, _ = self._run_act(args, make_pr(head_sha="deadbeef0000"))
        self.assertEqual(rc, 0)
        self.assertFalse(gate.lock_path_for("rumap/rumap", 42, "deadbeef0000").exists())


class TestWorktreeLifecycle(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.repo_path = self.base / "repo"
        self.repo_path.mkdir()
        subprocess.run(["git", "-C", str(self.repo_path), "init", "-q"], check=True)
        subprocess.run(["git", "-C", str(self.repo_path), "config", "user.email", "t@example.com"], check=True)
        subprocess.run(["git", "-C", str(self.repo_path), "config", "user.name", "Test"], check=True)
        (self.repo_path / "a.txt").write_text("hello\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(self.repo_path), "add", "a.txt"], check=True)
        subprocess.run(["git", "-C", str(self.repo_path), "commit", "-q", "-m", "init"], check=True)
        self.sha = subprocess.run(
            ["git", "-C", str(self.repo_path), "rev-parse", "HEAD"],
            text=True,
            capture_output=True,
            check=True,
        ).stdout.strip()

        self.orig_repos = dict(gate.LOCAL_REPOS)
        self.orig_wt_root = gate.WORKTREE_ROOT
        self.orig_flock_dir = gate.REPO_FLOCK_DIR
        gate.LOCAL_REPOS["rumap/test"] = str(self.repo_path)
        gate.WORKTREE_ROOT = self.base / "worktrees"
        gate.REPO_FLOCK_DIR = self.base / "flocks"

    def tearDown(self):
        gate.LOCAL_REPOS.clear()
        gate.LOCAL_REPOS.update(self.orig_repos)
        gate.WORKTREE_ROOT = self.orig_wt_root
        gate.REPO_FLOCK_DIR = self.orig_flock_dir
        self.tmp.cleanup()

    def test_create_and_cleanup_detached_worktree(self):
        info = gate.create_hunter_worktree("rumap/test", 7, self.sha)
        wt = Path(info["worktree_path"])
        self.assertTrue(wt.is_dir())
        self.assertEqual(info["sha"], self.sha)
        status = subprocess.run(
            ["git", "-C", str(wt), "status", "--porcelain"],
            text=True,
            capture_output=True,
            check=True,
        ).stdout
        self.assertEqual(status, "")

        cleaned = gate.cleanup_hunter_worktree("rumap/test", str(wt))
        self.assertTrue(cleaned["removed"])
        self.assertFalse(wt.exists())

    def test_cleanup_refuses_path_outside_worktree_root(self):
        with self.assertRaises(ValueError):
            gate.cleanup_hunter_worktree("rumap/test", str(self.repo_path))


if __name__ == "__main__":
    unittest.main()
