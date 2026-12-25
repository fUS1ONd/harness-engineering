#!/usr/bin/env python3
"""Тесты scripts/worktree-audit.sh и scripts/worktree_audit.py."""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
import time
import unittest
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parent.parent
AUDIT = REPO_ROOT / "scripts" / "worktree-audit.sh"
GITIGNORE = ".scratch/\n.env\n.env.*\n__pycache__/\n*.pyc\n.pytest_cache/\n/target\n"
CACHEDIR_TAG_CONTENT = (
    "Signature: 8a477f597d28d172789f06886806bc55\n"
    "# This file is a cache directory tag created by cargo.\n"
)


def git(cwd: Path, *args: str, check: bool = True) -> str:
    proc = subprocess.run(
        ["git", "-C", str(cwd), *args],
        capture_output=True,
        text=True,
    )
    if check and proc.returncode != 0:
        raise AssertionError(f"git {' '.join(args)} failed: {proc.stderr or proc.stdout}")
    return proc.stdout.strip()


def init_repo(base: Path) -> tuple[Path, Path]:
    origin = base / "origin.git"
    subprocess.run(["git", "init", "--bare", "-b", "main", str(origin)], capture_output=True, text=True, check=True)
    repo = base / "repo"
    subprocess.run(["git", "clone", str(origin), str(repo)], capture_output=True, text=True, check=True)
    git(repo, "config", "user.name", "Test User")
    git(repo, "config", "user.email", "test@example.com")
    (repo / ".gitignore").write_text(GITIGNORE, encoding="utf-8")
    git(repo, "add", ".gitignore")
    git(repo, "commit", "-m", "init")
    git(repo, "push", "-u", "origin", "main")
    return repo, origin


def add_worktree(
    repo: Path,
    managed_root: Path,
    name: str,
    *,
    branch: str | None = None,
    detach: bool = False,
    start: str = "origin/main",
) -> Path:
    path = managed_root / name
    if detach:
        git(repo, "worktree", "add", "--detach", str(path), start)
    elif branch is not None:
        git(repo, "worktree", "add", "-b", branch, str(path), start)
    else:
        raise ValueError("branch or detach required")
    return path


def age_worktree(path: Path, hours: float = 48.0) -> None:
    gitdir = Path(git(path, "rev-parse", "--absolute-git-dir"))
    timestamp = time.time() - hours * 3600.0
    for target in (gitdir, gitdir / "gitdir", path / ".git", path):
        if target.exists():
            os.utime(target, (timestamp, timestamp))


def write_settled(path: Path, targets: list[dict[str, object]]) -> Path:
    path.write_text(json.dumps(targets, ensure_ascii=False, indent=2), encoding="utf-8")
    return path


def run_audit(repo: Path, *args: str, env: dict[str, str] | None = None, use_gh: bool = False) -> subprocess.CompletedProcess[str]:
    full_env = dict(os.environ)
    if not use_gh:
        full_env["WORKTREE_AUDIT_NO_GH"] = "1"
    else:
        full_env.pop("WORKTREE_AUDIT_NO_GH", None)
    if env:
        full_env.update(env)
    return subprocess.run(
        [str(AUDIT), str(repo), *args],
        capture_output=True,
        text=True,
        env=full_env,
    )


class WorktreeAuditTests(unittest.TestCase):
    def test_dry_run_and_json_do_not_delete(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            repo, _ = init_repo(base)
            managed = base / "managed"
            managed.mkdir()
            wt = add_worktree(repo, managed, "wt-safe", branch="t3/safe")
            age_worktree(wt)
            settled = write_settled(base / "settled.json", [{"worktree": str(wt), "settled": True}])

            human = run_audit(repo, "--managed-root", str(managed), "--settled-threads-json", str(settled))
            self.assertEqual(human.returncode, 0, human.stdout + human.stderr)
            self.assertIn("dry-run", human.stdout)
            self.assertIn("Candidates (1)", human.stdout)
            self.assertTrue(wt.is_dir())

            report_out = base / "state" / "nested" / "audit.json"
            proc = run_audit(
                repo,
                "--managed-root",
                str(managed),
                "--settled-threads-json",
                str(settled),
                "--json",
                "--report-out",
                str(report_out),
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            report = json.loads(proc.stdout)
            for key in ("repo", "base_branch", "timestamp", "candidates", "skipped", "errors", "summary"):
                self.assertIn(key, report)
            self.assertEqual(report["base_branch"], "origin/main")
            self.assertEqual(report["summary"]["mode"], "dry_run")
            self.assertEqual(report["summary"]["removed"], 0)
            self.assertEqual(len(report["candidates"]), 1)
            self.assertEqual(report["errors"], [])
            self.assertTrue(wt.is_dir())
            self.assertTrue(report_out.is_file())
            self.assertEqual(json.loads(report_out.read_text(encoding="utf-8")), report)
            self.assertNotEqual(git(repo, "branch", "--list", "t3/safe"), "")

    def test_git_cherry_alone_does_not_allow_apply(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            repo, _ = init_repo(base)
            managed = base / "managed"
            managed.mkdir()
            git(repo, "branch", "t3/cherry", "origin/main")
            wt = managed / "wt-cherry"
            git(repo, "worktree", "add", str(wt), "t3/cherry")
            (wt / "same.txt").write_text("identical patch\n", encoding="utf-8")
            git(wt, "add", "same.txt")
            git(wt, "commit", "-m", "patch on branch")
            age_worktree(wt)

            (repo / "same.txt").write_text("identical patch\n", encoding="utf-8")
            git(repo, "add", "same.txt")
            git(repo, "commit", "-m", "same patch on main")
            git(repo, "push", "origin", "main")

            cherry = git(repo, "cherry", "origin/main", "t3/cherry")
            self.assertTrue(cherry.startswith("- "), cherry)
            settled = write_settled(base / "settled.json", [{"worktree": str(wt), "branch": "t3/cherry", "settled": True}])

            proc = run_audit(
                repo,
                "--managed-root",
                str(managed),
                "--settled-threads-json",
                str(settled),
                "--apply",
                "--json",
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            report = json.loads(proc.stdout)
            self.assertTrue(wt.is_dir())
            self.assertEqual(report["candidates"], [])
            skipped = next(item for item in report["skipped"] if item["path"] == str(wt.resolve()))
            self.assertIn("head_not_merged", skipped["reasons"])
            self.assertTrue(skipped["git_cherry"]["patch_equivalent"])
            self.assertEqual(report["summary"]["removed"], 0)

    def test_valuable_ignored_files_block_apply(self) -> None:
        for rel_path in (".scratch/notes.md", ".env"):
            with self.subTest(rel_path=rel_path), tempfile.TemporaryDirectory() as td:
                base = Path(td)
                repo, _ = init_repo(base)
                managed = base / "managed"
                managed.mkdir()
                wt = add_worktree(repo, managed, "wt-ignored", branch="t3/ignored")
                age_worktree(wt)
                target = wt / rel_path
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text("valuable ignored data\n", encoding="utf-8")
                settled = write_settled(base / "settled.json", [{"worktree": str(wt), "settled": True}])

                proc = run_audit(
                    repo,
                    "--managed-root",
                    str(managed),
                    "--settled-threads-json",
                    str(settled),
                    "--apply",
                    "--json",
                )
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                report = json.loads(proc.stdout)
                self.assertTrue(wt.is_dir())
                self.assertTrue(target.exists())
                skipped = next(item for item in report["skipped"] if item["path"] == str(wt.resolve()))
                self.assertIn("valuable_ignored_files", skipped["reasons"])
                self.assertIn(rel_path, skipped["valuable_ignored"])
                self.assertEqual(report["summary"]["removed"], 0)

    def test_locked_worktree_blocks_apply(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            repo, _ = init_repo(base)
            managed = base / "managed"
            managed.mkdir()
            wt = add_worktree(repo, managed, "wt-locked", branch="t3/locked")
            age_worktree(wt)
            git(repo, "worktree", "lock", "--reason", "test lock", str(wt))
            settled = write_settled(base / "settled.json", [{"worktree": str(wt), "settled": True}])

            proc = run_audit(
                repo,
                "--managed-root",
                str(managed),
                "--settled-threads-json",
                str(settled),
                "--apply",
                "--json",
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            report = json.loads(proc.stdout)
            self.assertTrue(wt.is_dir())
            skipped = next(item for item in report["skipped"] if item["path"] == str(wt.resolve()))
            self.assertIn("locked", skipped["reasons"])
            self.assertIn("test lock", skipped.get("lock_reason", ""))

    def test_non_t3_and_detached_block_apply(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            repo, _ = init_repo(base)
            managed = base / "managed"
            managed.mkdir()
            feat_wt = add_worktree(repo, managed, "wt-feat", branch="feat/integration")
            detached_wt = add_worktree(repo, managed, "wt-detached", detach=True)
            age_worktree(feat_wt)
            age_worktree(detached_wt)
            settled = write_settled(
                base / "settled.json",
                [
                    {"worktree": str(feat_wt), "settled": True},
                    {"worktree": str(detached_wt), "settled": True},
                ],
            )

            proc = run_audit(
                repo,
                "--managed-root",
                str(managed),
                "--settled-threads-json",
                str(settled),
                "--apply",
                "--json",
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            report = json.loads(proc.stdout)
            self.assertTrue(feat_wt.is_dir())
            self.assertTrue(detached_wt.is_dir())
            feat_skip = next(item for item in report["skipped"] if item["path"] == str(feat_wt.resolve()))
            self.assertIn("branch_not_t3", feat_skip["reasons"])
            self.assertIn("integration_branch", feat_skip["reasons"])
            detached_skip = next(item for item in report["skipped"] if item["path"] == str(detached_wt.resolve()))
            self.assertIn("detached", detached_skip["reasons"])
            self.assertEqual(report["candidates"], [])

    def test_owner_settled_unknown_blocks_apply(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            repo, _ = init_repo(base)
            managed = base / "managed"
            managed.mkdir()
            wt = add_worktree(repo, managed, "wt-owner", branch="t3/owner")
            age_worktree(wt)

            proc = run_audit(repo, "--managed-root", str(managed), "--apply", "--json")
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            report = json.loads(proc.stdout)
            self.assertTrue(wt.is_dir())
            self.assertEqual(report["candidates"], [])
            skipped = next(item for item in report["skipped"] if item["path"] == str(wt.resolve()))
            self.assertIn("owner_settled_unknown", skipped["reasons"])
            self.assertEqual(report["summary"]["removed"], 0)

            settled_other = write_settled(base / "settled-other.json", [{"worktree": "/nonexistent/other", "settled": True}])
            proc2 = run_audit(
                repo,
                "--managed-root",
                str(managed),
                "--settled-threads-json",
                str(settled_other),
                "--apply",
                "--json",
            )
            report2 = json.loads(proc2.stdout)
            self.assertTrue(wt.is_dir())
            skipped2 = next(item for item in report2["skipped"] if item["path"] == str(wt.resolve()))
            self.assertIn("owner_settled_unknown", skipped2["reasons"])

    def test_fresh_worktree_blocks_apply(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            repo, _ = init_repo(base)
            managed = base / "managed"
            managed.mkdir()
            wt = add_worktree(repo, managed, "wt-fresh", branch="t3/fresh")
            settled = write_settled(base / "settled.json", [{"worktree": str(wt), "settled": True}])

            proc = run_audit(
                repo,
                "--managed-root",
                str(managed),
                "--settled-threads-json",
                str(settled),
                "--apply",
                "--json",
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            report = json.loads(proc.stdout)
            self.assertTrue(wt.is_dir())
            skipped = next(item for item in report["skipped"] if item["path"] == str(wt.resolve()))
            self.assertIn("too_young", skipped["reasons"])
            self.assertEqual(report["summary"]["removed"], 0)

    def test_safe_candidate_removed_without_force_and_branch_preserved(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            repo, _ = init_repo(base)
            managed = base / "managed"
            managed.mkdir()
            wt = add_worktree(repo, managed, "wt-safe-remove", branch="t3/safe-remove")
            age_worktree(wt)
            cache_file = wt / "__pycache__" / "harmless.pyc"
            cache_file.parent.mkdir()
            cache_file.write_bytes(b"\x00")
            settled = write_settled(base / "settled.json", [{"worktree": str(wt), "settled": True}])

            proc = run_audit(
                repo,
                "--managed-root",
                str(managed),
                "--settled-threads-json",
                str(settled),
                "--apply",
                "--json",
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            report = json.loads(proc.stdout)
            self.assertFalse(wt.exists())
            self.assertEqual(report["errors"], [])
            self.assertEqual(report["summary"]["removed"], 1)
            self.assertEqual(len(report["candidates"]), 1)
            self.assertEqual(report["candidates"][0]["action"], "removed")
            self.assertNotEqual(git(repo, "branch", "--list", "t3/safe-remove"), "")
            self.assertNotIn("wt-safe-remove", git(repo, "worktree", "list", "--porcelain"))

    def test_merged_pr_head_oid_allows_apply(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            repo, _ = init_repo(base)
            managed = base / "managed"
            managed.mkdir()
            git(repo, "checkout", "-b", "t3/squashed", "origin/main")
            (repo / "feature.txt").write_text("feature\n", encoding="utf-8")
            git(repo, "add", "feature.txt")
            git(repo, "commit", "-m", "feature work")
            head_sha = git(repo, "rev-parse", "HEAD")
            git(repo, "checkout", "main")
            wt = managed / "wt-squashed"
            git(repo, "worktree", "add", str(wt), "t3/squashed")
            age_worktree(wt)
            settled = write_settled(base / "settled.json", [{"worktree": str(wt), "branch": "t3/squashed", "settled": True}])

            fake_bin = base / "bin"
            fake_bin.mkdir()
            fake_gh = fake_bin / "gh"
            fake_gh.write_text(
                "#!/usr/bin/env python3\n"
                "import json\n"
                f"print(json.dumps([{{'number': 77, 'headRefName': 't3/squashed', "
                f"'headRefOid': '{head_sha}', 'baseRefName': 'main'}}]))\n",
                encoding="utf-8",
            )
            fake_gh.chmod(0o755)
            proc = run_audit(
                repo,
                "--managed-root",
                str(managed),
                "--settled-threads-json",
                str(settled),
                "--apply",
                "--json",
                env={"PATH": f"{fake_bin}:{os.environ['PATH']}"},
                use_gh=True,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            report = json.loads(proc.stdout)
            self.assertFalse(wt.exists())
            self.assertEqual(report["summary"]["removed"], 1)
            self.assertEqual(len(report["candidates"]), 1)
            self.assertEqual(report["candidates"][0]["merge_proof"]["merged_pr"], 77)
            self.assertEqual(report["candidates"][0]["merge_proof"]["merged_pr_base"], "main")

    def test_safe_cargo_target_allowed_and_removed_without_force(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            repo, _ = init_repo(base)
            (repo / "Cargo.toml").write_text("[package]\nname = \"demo\"\nversion = \"0.1.0\"\n", encoding="utf-8")
            git(repo, "add", "Cargo.toml")
            git(repo, "commit", "-m", "add Cargo.toml")
            git(repo, "push", "origin", "main")

            managed = base / "managed"
            managed.mkdir()
            wt = add_worktree(repo, managed, "wt-cargo-ok", branch="t3/cargo-ok")
            age_worktree(wt)
            target_dir = wt / "target"
            (target_dir / "debug").mkdir(parents=True)
            (target_dir / "CACHEDIR.TAG").write_text(CACHEDIR_TAG_CONTENT, encoding="utf-8")
            (target_dir / "debug" / "a.o").write_bytes(b"\x7fELF")
            settled = write_settled(base / "settled.json", [{"worktree": str(wt), "settled": True}])

            dry = run_audit(repo, "--managed-root", str(managed), "--json")
            self.assertEqual(dry.returncode, 0, dry.stdout + dry.stderr)
            dry_report = json.loads(dry.stdout)
            self.assertEqual(len(dry_report["candidates"]), 1)
            self.assertEqual(dry_report["candidates"][0]["path"], str(wt.resolve()))

            proc = run_audit(
                repo,
                "--managed-root",
                str(managed),
                "--settled-threads-json",
                str(settled),
                "--apply",
                "--json",
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            report = json.loads(proc.stdout)
            self.assertFalse(wt.exists())
            self.assertEqual(report["errors"], [])
            self.assertEqual(report["summary"]["removed"], 1)
            self.assertEqual(len(report["candidates"]), 1)
            self.assertEqual(report["candidates"][0]["action"], "removed")

    def test_unsafe_cargo_target_variants_block_apply(self) -> None:
        cases = (
            "no_cargo_toml",
            "no_cachedir_tag",
            "invalid_cachedir_tag",
            "cachedir_tag_symlink",
            "target_symlink",
            "has_criterion_baseline",
            "has_criterion_broken_symlink",
        )
        for case in cases:
            with self.subTest(case=case), tempfile.TemporaryDirectory() as td:
                base = Path(td)
                repo, _ = init_repo(base)
                if case != "no_cargo_toml":
                    (repo / "Cargo.toml").write_text(
                        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n",
                        encoding="utf-8",
                    )
                    git(repo, "add", "Cargo.toml")
                    git(repo, "commit", "-m", "add Cargo.toml")
                    git(repo, "push", "origin", "main")

                managed = base / "managed"
                managed.mkdir()
                wt = add_worktree(repo, managed, f"wt-{case}", branch=f"t3/{case}")
                age_worktree(wt)

                if case == "target_symlink":
                    ext_target = base / "external-target"
                    (ext_target / "debug").mkdir(parents=True)
                    (ext_target / "CACHEDIR.TAG").write_text(CACHEDIR_TAG_CONTENT, encoding="utf-8")
                    (ext_target / "debug" / "a.o").write_bytes(b"\x7fELF")
                    os.symlink(ext_target, wt / "target")
                else:
                    target_dir = wt / "target"
                    (target_dir / "debug").mkdir(parents=True)
                    (target_dir / "debug" / "a.o").write_bytes(b"\x7fELF")
                    if case == "no_cachedir_tag":
                        pass
                    elif case == "invalid_cachedir_tag":
                        (target_dir / "CACHEDIR.TAG").write_text("not a valid signature\n", encoding="utf-8")
                    elif case == "cachedir_tag_symlink":
                        real_tag = base / "real-tag"
                        real_tag.write_text(CACHEDIR_TAG_CONTENT, encoding="utf-8")
                        os.symlink(real_tag, target_dir / "CACHEDIR.TAG")
                    else:
                        (target_dir / "CACHEDIR.TAG").write_text(CACHEDIR_TAG_CONTENT, encoding="utf-8")
                        if case == "has_criterion_baseline":
                            (target_dir / "criterion").mkdir()
                            (target_dir / "criterion" / "base.json").write_text("{}", encoding="utf-8")
                        elif case == "has_criterion_broken_symlink":
                            os.symlink(base / "missing-criterion", target_dir / "criterion")

                settled = write_settled(base / "settled.json", [{"worktree": str(wt), "settled": True}])
                proc = run_audit(
                    repo,
                    "--managed-root",
                    str(managed),
                    "--settled-threads-json",
                    str(settled),
                    "--apply",
                    "--json",
                )
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                report = json.loads(proc.stdout)
                self.assertTrue(wt.is_dir())
                self.assertEqual(report["candidates"], [])
                self.assertEqual(report["summary"]["removed"], 0)
                skipped = next(item for item in report["skipped"] if item["path"] == str(wt.resolve()))
                self.assertIn("valuable_ignored_files", skipped["reasons"])
                self.assertTrue(skipped.get("valuable_ignored"))

    def test_valuable_ignored_truncated_at_limit(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            repo, _ = init_repo(base)
            managed = base / "managed"
            managed.mkdir()
            wt = add_worktree(repo, managed, "wt-many-ignored", branch="t3/many-ignored")
            age_worktree(wt)

            nested = wt / ".scratch" / "nested"
            nested.mkdir(parents=True)
            for idx in range(35):
                (nested / f"file-{idx:02d}.txt").write_text(f"payload {idx}\n", encoding="utf-8")
            (wt / ".env").write_text("SECRET=1\n", encoding="utf-8")
            settled = write_settled(base / "settled.json", [{"worktree": str(wt), "settled": True}])

            proc = run_audit(
                repo,
                "--managed-root",
                str(managed),
                "--settled-threads-json",
                str(settled),
                "--apply",
                "--json",
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            report = json.loads(proc.stdout)
            self.assertTrue(wt.is_dir())
            self.assertEqual(report["summary"]["removed"], 0)
            skipped = next(item for item in report["skipped"] if item["path"] == str(wt.resolve()))
            self.assertIn("valuable_ignored_files", skipped["reasons"])
            self.assertEqual(len(skipped["valuable_ignored"]), 20)
            self.assertTrue(skipped.get("valuable_ignored_truncated"))

    def test_symlinks_inside_scratch_do_not_loop_and_block_apply(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            repo, _ = init_repo(base)
            managed = base / "managed"
            managed.mkdir()
            wt = add_worktree(repo, managed, "wt-symlinks", branch="t3/symlinks")
            age_worktree(wt)

            scratch = wt / ".scratch"
            scratch.mkdir()
            outside_file = base / "outside.txt"
            outside_file.write_text("external\n", encoding="utf-8")
            os.symlink(outside_file, scratch / "file-link")
            os.symlink(scratch, scratch / "loop-dir")
            settled = write_settled(base / "settled.json", [{"worktree": str(wt), "settled": True}])

            proc = run_audit(
                repo,
                "--managed-root",
                str(managed),
                "--settled-threads-json",
                str(settled),
                "--apply",
                "--json",
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            report = json.loads(proc.stdout)
            self.assertTrue(wt.is_dir())
            self.assertEqual(report["summary"]["removed"], 0)
            skipped = next(item for item in report["skipped"] if item["path"] == str(wt.resolve()))
            self.assertIn("valuable_ignored_files", skipped["reasons"])
            self.assertIn(".scratch/file-link", skipped["valuable_ignored"])
            self.assertIn(".scratch/loop-dir", skipped["valuable_ignored"])


if __name__ == "__main__":
    unittest.main()
