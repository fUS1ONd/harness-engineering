#!/usr/bin/env python3
"""Тесты scripts/disk_gc.py и совместимости scripts/worktree-audit-all.sh."""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import disk_gc  # noqa: E402

CACHEDIR_TAG_CONTENT = (
    "Signature: 8a477f597d28d172789f06886806bc55\n"
    "# This file is a cache directory tag created by cargo.\n"
)


def _write_sized_file(path: Path, size: int, mtime: float) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"x" * size)
    os.utime(path, (mtime, mtime))


def _set_tree_mtime(root: Path, mtime: float) -> None:
    for dp, dns, fns in os.walk(root, topdown=False, followlinks=False):
        for name in fns:
            fp = Path(dp) / name
            if not fp.is_symlink():
                os.utime(fp, (mtime, mtime))
        for name in dns:
            sub = Path(dp) / name
            if not sub.is_symlink():
                os.utime(sub, (mtime, mtime))
    if root.exists() and not root.is_symlink():
        os.utime(root, (mtime, mtime))


def _make_target(root: Path, *, tag: str | None = CACHEDIR_TAG_CONTENT, mtime: float) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    if tag is not None:
        (root / "CACHEDIR.TAG").write_text(tag, encoding="utf-8")
    _write_sized_file(root / "debug" / "bin", 4096, mtime)
    _write_sized_file(root / "tmp" / "scratch", 1024, mtime)
    _write_sized_file(root / "release" / "app", 2048, mtime)
    _write_sized_file(root / "criterion" / "bench.json", 512, mtime)
    _write_sized_file(root / "x86_64-unknown-linux-musl" / "app", 2048, mtime)
    _set_tree_mtime(root, mtime)
    return root


def _fake_proc(tmp_path: Path, pid: int, *, cwd: Path | None = None, fds: list[Path] | None = None, cmdline: list[str] | None = None) -> Path:
    proc_root = tmp_path / "proc"
    pdir = proc_root / str(pid)
    (pdir / "fd").mkdir(parents=True, exist_ok=True)
    if cwd is not None:
        (pdir / "cwd").symlink_to(cwd)
    for idx, fpath in enumerate(fds or []):
        (pdir / "fd" / str(idx)).symlink_to(fpath)
    (pdir / "cmdline").write_bytes(b"\x00".join(s.encode() for s in (cmdline or ["sleep", "1"])))
    return proc_root


def test_dry_run_deletes_nothing_and_reports_bytes(tmp_path: Path) -> None:
    now = time.time()
    old = now - 30 * 3600
    target = _make_target(tmp_path / "wt" / "repo" / "target", mtime=old)
    tmp_dir = tmp_path / "tmp"
    _write_sized_file(tmp_dir / "go-build12345" / "a", 2048, old)
    _set_tree_mtime(tmp_dir / "go-build12345", old)

    cfg = disk_gc.GCConfig(
        mount=tmp_path,
        pressure="normal",
        apply=False,
        cleaners=("rust", "tmp"),
        proc_root=tmp_path / "empty_proc",
        qa_target_globs=(),
        worktree_target_globs=(str(target),),
        main_targets=(),
        runner_target_globs=(),
        tmp_dir=tmp_dir,
        lock_file=tmp_path / "gc.lock",
        now=now,
    )
    report, code = disk_gc.run_gc(cfg)
    assert code == 0
    assert report["mode"] == "dry_run"
    assert report["counts"]["deleted"] == 0
    assert report["counts"]["candidates"] == 3
    assert report["candidate_bytes"] == 4096 + 1024 + 2048
    assert (target / "debug" / "bin").exists()
    assert (target / "tmp" / "scratch").exists()
    assert (tmp_dir / "go-build12345" / "a").exists()


def test_rust_target_cleans_only_debug_and_tmp_preserves_criterion_release_musl(tmp_path: Path) -> None:
    now = time.time()
    old = now - 30 * 3600
    target = _make_target(tmp_path / "wt" / "target", mtime=old)

    cfg = disk_gc.GCConfig(
        mount=tmp_path,
        pressure="normal",
        apply=True,
        cleaners=("rust",),
        proc_root=tmp_path / "empty_proc",
        qa_target_globs=(),
        worktree_target_globs=(str(target),),
        main_targets=(),
        runner_target_globs=(),
        lock_file=tmp_path / "gc.lock",
        now=now,
    )
    report, code = disk_gc.run_gc(cfg)
    assert code == 0
    assert report["counts"]["deleted"] == 2
    assert not (target / "debug").exists()
    assert not (target / "tmp").exists()
    assert (target / "release" / "app").exists()
    assert (target / "criterion" / "bench.json").exists()
    assert (target / "x86_64-unknown-linux-musl" / "app").exists()
    assert (target / "CACHEDIR.TAG").exists()


def test_rust_target_requires_valid_cachedir_tag_and_rejects_symlinks(tmp_path: Path) -> None:
    now = time.time()
    old = now - 40 * 3600
    no_tag = _make_target(tmp_path / "no_tag" / "target", tag=None, mtime=old)
    bad_tag = _make_target(tmp_path / "bad_tag" / "target", tag="Signature: deadbeef", mtime=old)
    real_target = _make_target(tmp_path / "real" / "target", mtime=old)
    sym_target = tmp_path / "sym" / "target"
    sym_target.parent.mkdir(parents=True)
    sym_target.symlink_to(real_target)

    # Также проверяем симлинк вместо target/debug
    sym_debug_root = tmp_path / "sym_dbg" / "target"
    sym_debug_root.mkdir(parents=True)
    (sym_debug_root / "CACHEDIR.TAG").write_text(CACHEDIR_TAG_CONTENT, encoding="utf-8")
    outside = tmp_path / "outside"
    _write_sized_file(outside / "keep", 1024, old)
    (sym_debug_root / "debug").symlink_to(outside)

    cfg = disk_gc.GCConfig(
        mount=tmp_path,
        pressure="normal",
        apply=True,
        cleaners=("rust",),
        proc_root=tmp_path / "empty_proc",
        qa_target_globs=(),
        worktree_target_globs=(str(no_tag), str(bad_tag), str(sym_target), str(sym_debug_root)),
        main_targets=(),
        runner_target_globs=(),
        lock_file=tmp_path / "gc.lock",
        now=now,
    )
    report, code = disk_gc.run_gc(cfg)
    assert code == 0
    assert report["counts"]["deleted"] == 0
    assert (no_tag / "debug").exists()
    assert (bad_tag / "debug").exists()
    assert (real_target / "debug").exists()
    assert (outside / "keep").exists()


def test_rust_target_respects_idle_age_per_pressure(tmp_path: Path) -> None:
    now = time.time()
    age_10h = now - 10 * 3600
    target = _make_target(tmp_path / "wt" / "target", mtime=age_10h)

    base = dict(
        mount=tmp_path,
        apply=True,
        cleaners=("rust",),
        proc_root=tmp_path / "empty_proc",
        qa_target_globs=(),
        worktree_target_globs=(str(target),),
        main_targets=(),
        runner_target_globs=(),
        lock_file=tmp_path / "gc.lock",
        now=now,
    )
    r_norm, _ = disk_gc.run_gc(disk_gc.GCConfig(pressure="normal", **base))
    assert r_norm["counts"]["deleted"] == 0
    assert (target / "debug").exists()

    r_high, _ = disk_gc.run_gc(disk_gc.GCConfig(pressure="high", **base))
    assert r_high["counts"]["deleted"] == 2
    assert not (target / "debug").exists()


def test_liveness_guard_blocks_deletion_for_live_proc_fd_and_cwd(tmp_path: Path) -> None:
    now = time.time()
    old = now - 40 * 3600
    t_cwd = _make_target(tmp_path / "wt_cwd" / "target", mtime=old)
    t_fd = _make_target(tmp_path / "wt_fd" / "target", mtime=old)
    tmp_dir = tmp_path / "tmp"
    live_tmp = tmp_dir / "TestLive123"
    _write_sized_file(live_tmp / "socket", 1024, old)
    _set_tree_mtime(live_tmp, old)

    proc_root = _fake_proc(tmp_path, 1001, cwd=t_cwd / "debug")
    _fake_proc(tmp_path, 1002, fds=[t_fd / "debug" / "bin", live_tmp / "socket"])

    cfg = disk_gc.GCConfig(
        mount=tmp_path,
        pressure="normal",
        apply=True,
        cleaners=("rust", "tmp"),
        proc_root=proc_root,
        qa_target_globs=(),
        worktree_target_globs=(str(t_cwd), str(t_fd)),
        main_targets=(),
        runner_target_globs=(),
        tmp_dir=tmp_dir,
        lock_file=tmp_path / "gc.lock",
        now=now,
    )
    report, code = disk_gc.run_gc(cfg)
    assert code == 0
    assert (t_cwd / "debug").exists()
    assert (t_fd / "debug").exists()
    assert not (t_cwd / "tmp").exists()
    assert not (t_fd / "tmp").exists()
    assert live_tmp.exists()


def test_runner_cgroup_guard_skips_busy_runner(tmp_path: Path) -> None:
    now = time.time()
    old = now - 40 * 3600
    runners_root = tmp_path / "runners"
    busy_target = _make_target(runners_root / "rust-1" / "_work" / "repo" / "cargo-target", mtime=old)
    idle_target = _make_target(runners_root / "go-1" / "_work" / "repo" / "cargo-target", mtime=old)

    cg_busy = tmp_path / "cgroup" / "gh-runners.slice" / "gh-runner@rust-1.service"
    cg_busy.mkdir(parents=True)
    (cg_busy / "cgroup.procs").write_text("2001\n", encoding="utf-8")
    proc_root = _fake_proc(tmp_path, 2001, cmdline=["/home/runner/.cargo/bin/cargo", "test"])

    cg_idle = tmp_path / "cgroup" / "gh-runners.slice" / "gh-runner@go-1.service"
    cg_idle.mkdir(parents=True)
    (cg_idle / "cgroup.procs").write_text("2002\n", encoding="utf-8")
    # Базовый путь содержит подстроку "go-1", но это не процесс сборки go!
    _fake_proc(tmp_path, 2002, cmdline=["/bin/bash", "/opt/gh-runners/go-1/run.sh"])

    cfg = disk_gc.GCConfig(
        mount=tmp_path,
        pressure="normal",
        apply=True,
        cleaners=("rust",),
        proc_root=proc_root,
        cgroup_root=tmp_path / "cgroup",
        qa_target_globs=(),
        worktree_target_globs=(),
        main_targets=(),
        runner_target_globs=(str(runners_root / "*" / "_work" / "*" / "cargo-target"),),
        runner_root=runners_root,
        runner_quota_gib_override={"normal": 0.0, "high": 0.0, "emergency": 0.0},
        lock_file=tmp_path / "gc.lock",
        now=now,
    )
    report, code = disk_gc.run_gc(cfg)
    assert code == 0
    assert (busy_target / "debug").exists()
    assert not (idle_target / "debug").exists()
    assert (idle_target / "release").exists()


def test_go_build_lru_trims_oldest_only_and_protects_recent_and_trim_txt(tmp_path: Path) -> None:
    now = time.time()
    cache = tmp_path / "go-build"
    oldest = cache / "00" / "oldest"
    middle = cache / "01" / "middle"
    recent = cache / "02" / "recent"
    trim = cache / "trim.txt"
    _write_sized_file(oldest, 3000, now - 10 * 3600)
    _write_sized_file(middle, 3000, now - 5 * 3600)
    _write_sized_file(recent, 3000, now - 0.5 * 3600)
    _write_sized_file(trim, 100, now - 100 * 3600)

    small_gib = 1.0 / disk_gc.GIB
    cfg = disk_gc.GCConfig(
        mount=tmp_path,
        pressure="normal",
        apply=True,
        cleaners=("go",),
        proc_root=tmp_path / "empty_proc",
        go_cache_dirs=(cache,),
        go_policy_override={"normal": (8000 * small_gib, 6200 * small_gib, 2.0)},
        lock_file=tmp_path / "gc.lock",
        now=now,
    )
    report, code = disk_gc.run_gc(cfg)
    assert code == 0
    assert not oldest.exists()
    assert middle.exists()
    assert recent.exists()
    assert trim.exists()


def test_tmp_cleaner_strict_allowlist_and_age(tmp_path: Path) -> None:
    now = time.time()
    old = now - 5 * 3600
    fresh = now - 0.5 * 3600
    tmp_dir = tmp_path / "tmp"
    d_old_go = tmp_dir / "go-build987654"
    d_old_test = tmp_dir / "TestFoo_Bar.123"
    d_fresh_go = tmp_dir / "go-build111111"
    d_other = tmp_dir / "opencode"
    d_cache = tmp_dir / "gh-cli-cache"
    _write_sized_file(d_old_go / "x", 512, old)
    _write_sized_file(d_old_test / "x", 512, old)
    _write_sized_file(d_fresh_go / "x", 512, fresh)
    _write_sized_file(d_other / "x", 512, old)
    _write_sized_file(d_cache / "x", 512, old)
    for d in (d_old_go, d_old_test, d_other, d_cache):
        _set_tree_mtime(d, old)
    _set_tree_mtime(d_fresh_go, fresh)

    outside = tmp_path / "outside_target"
    _write_sized_file(outside / "keep", 512, old)
    (tmp_dir / "go-link-999").symlink_to(outside)

    cfg = disk_gc.GCConfig(
        mount=tmp_path,
        pressure="normal",
        apply=True,
        cleaners=("tmp",),
        proc_root=tmp_path / "empty_proc",
        tmp_dir=tmp_dir,
        lock_file=tmp_path / "gc.lock",
        now=now,
    )
    report, code = disk_gc.run_gc(cfg)
    assert code == 0
    assert report["counts"]["deleted"] == 2
    assert not d_old_go.exists()
    assert not d_old_test.exists()
    assert d_fresh_go.exists()
    assert d_other.exists()
    assert d_cache.exists()
    assert (outside / "keep").exists()


def test_antigravity_retention_7d_4d_2d_and_protects_metadata_and_live_sessions(tmp_path: Path) -> None:
    now = time.time()
    agy = tmp_path / "antigravity-acp"
    conv = agy / "conversations"
    brain = agy / "brain"
    log_dir = agy / "log"
    conv.mkdir(parents=True)
    brain.mkdir(parents=True)
    log_dir.mkdir(parents=True)

    id_old = "11111111-1111-1111-1111-111111111111"
    id_3d = "22222222-2222-2222-2222-222222222222"
    id_live = "33333333-3333-3333-3333-333333333333"
    id_split = "44444444-4444-4444-4444-444444444444"

    # 8 дней — должна удалиться в normal (7д)
    _write_sized_file(conv / f"{id_old}.db", 1024, now - 8 * 86400)
    _write_sized_file(brain / id_old / "scratch" / "dump.bin", 2048, now - 8 * 86400)
    _set_tree_mtime(brain / id_old, now - 8 * 86400)

    # 3 дня — в normal сохраняется, в high чистятся scratch/steps (старше 2д), в emergency сносится целиком
    _write_sized_file(conv / f"{id_3d}.db", 1024, now - 3 * 86400)
    _write_sized_file(brain / id_3d / "scratch" / "tmp.bin", 2048, now - 3 * 86400)
    _write_sized_file(brain / id_3d / ".system_generated" / "steps" / "out.txt", 1024, now - 3 * 86400)
    _write_sized_file(brain / id_3d / "notes.md", 256, now - 3 * 86400)
    _set_tree_mtime(brain / id_3d, now - 3 * 86400)

    # 10 дней, но открыта в /proc — должна выжить целиком
    _write_sized_file(conv / f"{id_live}.db", 1024, now - 10 * 86400)
    _write_sized_file(brain / id_live / "scratch" / "dump.bin", 2048, now - 10 * 86400)
    _set_tree_mtime(brain / id_live, now - 10 * 86400)

    # Рассинхрон mtime: .db старая (10д), но brain обновлялся 1ч назад — защищаем ОБА
    _write_sized_file(conv / f"{id_split}.db", 1024, now - 10 * 86400)
    _write_sized_file(brain / id_split / "notes.md", 256, now - 3600)
    _set_tree_mtime(brain / id_split, now - 3600)

    # Read-only открытие SQLite трогает .db-shm и 0-байтный .db-wal — не должно омолаживать сессию
    id_shm = "55555555-5555-5555-5555-555555555555"
    _write_sized_file(conv / f"{id_shm}.db", 1024, now - 10 * 86400)
    _write_sized_file(conv / f"{id_shm}.db-shm", 32768, now - 3600)
    _write_sized_file(conv / f"{id_shm}.db-wal", 0, now - 3600)
    _write_sized_file(brain / id_shm / "notes.md", 256, now - 10 * 86400)
    _set_tree_mtime(brain / id_shm, now - 10 * 86400)

    # Непустой свежий .db-wal — реальная незавершённая запись, защищаем сессию
    id_wal = "66666666-6666-6666-6666-666666666666"
    _write_sized_file(conv / f"{id_wal}.db", 1024, now - 10 * 86400)
    _write_sized_file(conv / f"{id_wal}.db-wal", 4096, now - 3600)
    _write_sized_file(brain / id_wal / "notes.md", 256, now - 10 * 86400)
    _set_tree_mtime(brain / id_wal, now - 10 * 86400)

    # Метаданные и токены
    meta = agy / "conversation_summaries.db"
    tok = agy / "antigravity-oauth-token"
    acp_tok = agy / "acp_token.json"
    _write_sized_file(meta, 512, now - 30 * 86400)
    _write_sized_file(tok, 128, now - 30 * 86400)
    _write_sized_file(acp_tok, 128, now - 30 * 86400)

    # Логи: старый, свежий и цель симлинка cli.log
    old_log = log_dir / "old.log"
    cli_target = log_dir / "active.log"
    _write_sized_file(old_log, 256, now - 9 * 86400)
    _write_sized_file(cli_target, 256, now - 9 * 86400)
    (agy / "cli.log").symlink_to(cli_target)

    proc_root = _fake_proc(tmp_path, 3001, fds=[conv / f"{id_live}.db"])

    base = dict(
        mount=tmp_path,
        apply=True,
        cleaners=("antigravity",),
        proc_root=proc_root,
        antigravity_root_globs=(str(agy),),
        lock_file=tmp_path / "gc.lock",
        now=now,
    )

    r_norm, code = disk_gc.run_gc(disk_gc.GCConfig(pressure="normal", **base))
    assert code == 0
    assert not (conv / f"{id_old}.db").exists()
    assert not (brain / id_old).exists()
    assert not old_log.exists()
    assert (conv / f"{id_3d}.db").exists()
    assert (brain / id_3d / "scratch" / "tmp.bin").exists()
    assert (conv / f"{id_live}.db").exists()
    assert (brain / id_live).exists()
    assert (conv / f"{id_split}.db").exists()
    assert not (conv / f"{id_shm}.db").exists()
    assert not (conv / f"{id_shm}.db-shm").exists()
    assert not (conv / f"{id_shm}.db-wal").exists()
    assert not (brain / id_shm).exists()
    assert (conv / f"{id_wal}.db").exists()
    assert (brain / id_wal).exists()
    assert meta.exists() and tok.exists() and acp_tok.exists()
    assert cli_target.exists()

    # high: 3-дневная сессия остаётся, но её scratch и .system_generated/steps старше 2д удаляются
    r_high, code = disk_gc.run_gc(disk_gc.GCConfig(pressure="high", **base))
    assert code == 0
    assert (conv / f"{id_3d}.db").exists()
    assert (brain / id_3d / "notes.md").exists()
    assert not (brain / id_3d / "scratch").exists()
    assert not (brain / id_3d / ".system_generated" / "steps").exists()

    # emergency: 3-дневная сессия удаляется целиком, живая и метаданные целы
    r_em, code = disk_gc.run_gc(disk_gc.GCConfig(pressure="emergency", **base))
    assert code == 0
    assert not (conv / f"{id_3d}.db").exists()
    assert not (brain / id_3d).exists()
    assert (conv / f"{id_live}.db").exists()
    assert (conv / f"{id_split}.db").exists()
    assert not (conv / f"{id_shm}.db").exists()
    assert not (conv / f"{id_shm}.db-shm").exists()
    assert not (conv / f"{id_shm}.db-wal").exists()
    assert not (brain / id_shm).exists()
    assert (conv / f"{id_wal}.db").exists()
    assert (brain / id_wal).exists()
    assert meta.exists() and tok.exists() and acp_tok.exists()


def test_guard_thresholds_ok_warn_high_emergency_and_state_json(tmp_path: Path) -> None:
    now = time.time()
    old = now - 30 * 3600
    target = _make_target(tmp_path / "wt" / "target", mtime=old)
    state_out = tmp_path / "state" / "last-status.json"
    log_out = tmp_path / "logs" / "gc.jsonl"

    cfg = disk_gc.GCConfig(
        mount=tmp_path,
        apply=True,
        cleaners=("rust",),
        proc_root=tmp_path / "empty_proc",
        qa_target_globs=(),
        worktree_target_globs=(str(target),),
        main_targets=(),
        runner_target_globs=(),
        lock_file=tmp_path / "gc.lock",
        state_out=state_out,
        log_out=log_out,
        now=now,
    )

    def make_stats(pct: float):
        return lambda _: {
            "mount": str(tmp_path),
            "total_bytes": 1000,
            "avail_bytes": int(1000 * (100 - pct) / 100),
            "used_bytes": int(1000 * pct / 100),
            "used_pct": pct,
        }

    r_ok, _ = disk_gc.run_guard(cfg, disk_stats_fn=make_stats(60.0))
    assert r_ok["status"] == "ok" and r_ok["action_taken"] == "none"

    r_warn, _ = disk_gc.run_guard(cfg, disk_stats_fn=make_stats(78.0))
    assert r_warn["status"] == "warning" and r_warn["action_taken"] == "none"
    assert (target / "debug").exists()

    # 86% -> pressure=high, сносит idle >= 6ч
    r_high, _ = disk_gc.run_guard(cfg, disk_stats_fn=make_stats(86.0))
    assert r_high["status"] == "high_pressure"
    assert r_high["action_taken"] == "gc_high_apply"
    assert r_high["reclaimed_bytes"] == 4096 + 1024
    assert not (target / "debug").exists()

    # 92% -> pressure=emergency, отмечает still_above_hermes_threshold=True
    r_em, _ = disk_gc.run_guard(cfg, disk_stats_fn=make_stats(92.0))
    assert r_em["status"] == "emergency"
    assert r_em["action_taken"] == "gc_emergency_apply"
    assert r_em["still_above_hermes_threshold"] is True

    saved = json.loads(state_out.read_text(encoding="utf-8"))
    assert saved["status"] == "emergency"
    lines = [json.loads(ln) for ln in log_out.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert len(lines) == 4


def test_flock_prevents_concurrent_runs(tmp_path: Path) -> None:
    lock_path = tmp_path / "gc.lock"
    with disk_gc.FileLock(lock_path) as held:
        assert held.acquire() is True
        cfg = disk_gc.GCConfig(
            mount=tmp_path,
            apply=False,
            cleaners=("tmp",),
            proc_root=tmp_path / "empty_proc",
            tmp_dir=tmp_path / "tmp",
            lock_file=lock_path,
        )
        report, code = disk_gc.run_gc(cfg)
        assert code == 0
        assert report["event"] == "skipped_locked"


def test_worktree_audit_all_compatible_with_orchestration_preflight(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "-C", str(repo), "init", "-b", "main"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@example.com"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "Test"], check=True)
    (repo / "README.md").write_text("hi\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "init"], check=True, capture_output=True)

    state_home = tmp_path / "state"
    report_out = state_home / "harness-engineering" / "worktree-audit.json"
    proc = subprocess.run(
        [
            str(REPO_ROOT / "scripts" / "worktree-audit-all.sh"),
            "--no-gh",
            "--report-out",
            str(report_out),
            "--repos",
            str(repo),
        ],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stderr
    data = json.loads(report_out.read_text(encoding="utf-8"))
    assert "candidates" in data and isinstance(data["candidates"], list)
    assert data["summary"]["repos"] == 1

    # Проверяем реальным check_worktree_audit_report из orchestration-preflight.py.
    spec = importlib.util.spec_from_file_location(
        "orchestration_preflight", REPO_ROOT / "scripts" / "orchestration-preflight.py"
    )
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    monkeypatch.setenv("XDG_STATE_HOME", str(state_home))
    check = mod.check_worktree_audit_report()
    assert check is not None
    assert check["name"] == "worktree_audit_report"
    assert check["status"] == "PASS"


def test_proc_scan_cache_throttles_rescans(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    calls = 0

    def fake_scan(_proc_root: Path) -> set[str]:
        nonlocal calls
        calls += 1
        return {f"/live/{calls}"}

    monkeypatch.setattr(disk_gc, "scan_proc", fake_scan)
    cache = disk_gc.ProcScanCache(tmp_path, initial={"/live/0"}, ttl_sec=10.0)
    assert cache.get() == {"/live/0"}
    assert cache.get() == {"/live/0"}
    assert calls == 0
    assert cache.get(force=True) == {"/live/1"}
    assert calls == 1
    assert cache.get() == {"/live/1"}
    assert calls == 1
