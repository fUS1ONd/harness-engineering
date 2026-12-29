#!/usr/bin/env python3
"""Консервативный сборщик мусора и предохранитель диска для leaseweb-nl.

Два режима работы:
  - gc    — очистка по allowlist с уровнем давления normal / high / emergency;
  - guard — проверка заполнения корня (та же формула statvfs, что и у Hermes),
            запись атомарного last-status.json и автоматический запуск gc на >=85%.

По умолчанию работает в --dry-run. Все действия фиксируются JSONL-событиями.
"""

from __future__ import annotations

import argparse
import fcntl
import glob
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

GIB = 1024 ** 3
CACHEDIR_TAG_SIGNATURE = "Signature: 8a477f597d28d172789f06886806bc55"
TMP_ALLOWLIST_RE = re.compile(r"^(go-build[0-9]+|go-link-[0-9]+|Test[A-Za-z0-9_.-]+)$")
AGY_CONV_RE = re.compile(
    r"^([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{11,12})\.db(?:-wal|-shm)?$"
)
AGY_BRAIN_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{11,12}$"
)
RUNNER_BUSY_BASENAMES = frozenset(
    {"cargo", "rustc", "go", "gradle", "docker", "gcc", "clang", "ld", "ld.lld"}
)
PROTECTED_BASENAMES = frozenset(
    {
        "statev2.sqlite",
        "statev2.sqlite-wal",
        "statev2.sqlite-shm",
        "conversation_summaries.db",
        "conversation_summaries.db-wal",
        "conversation_summaries.db-shm",
        "jetbox_summaries_proto.pb",
        "antigravity-oauth-token",
        "acp_token.json",
        "settings.json",
    }
)
PROTECTED_PREFIXES = ("/var/lib/docker/volumes",)
RUST_ALLOWED_SUBDIRS = ("debug", "tmp")
AGY_PRESSURE_SUBDIRS = (
    "scratch",
    ".system_generated/steps",
    ".system_generated/tasks",
    ".system_generated/logs",
)
GO_CACHE_KEEP_NAMES = frozenset({"trim.txt", "README"})

DEFAULT_LOCK_FILE = Path("/run/lock/harness-disk-gc.lock")
DEFAULT_STATE_GC = Path("/var/lib/harness-disk-gc/last-gc.json")
DEFAULT_STATE_GUARD = Path("/var/lib/harness-disk-gc/last-status.json")
DEFAULT_LOG_FILE = Path("/var/log/harness-disk-gc.jsonl")

RUST_TTL_HOURS: dict[str, dict[str, float]] = {
    "qa": {"normal": 6.0, "high": 2.0, "emergency": 1.0},
    "worktree": {"normal": 24.0, "high": 6.0, "emergency": 2.0},
    "main": {"normal": 48.0, "high": 12.0, "emergency": 2.0},
}
RUNNER_QUOTA_GIB: dict[str, float] = {
    "normal": 5.0,
    "high": 3.0,
    "emergency": 0.0,
}
GO_BUILD_POLICY: dict[str, tuple[float, float, float]] = {
    "normal": (4.5, 3.0, 2.0),
    "high": (3.0, 2.0, 1.0),
    "emergency": (2.0, 1.0, 0.5),
}
TMP_TTL_HOURS: dict[str, float] = {
    "normal": 2.0,
    "high": 1.0,
    "emergency": 0.5,
}
DOCKER_POLICY: dict[str, tuple[str, str]] = {
    "normal": ("24h", "3GB"),
    "high": ("6h", "2GB"),
    "emergency": ("1h", "1GB"),
}
AGY_POLICY: dict[str, dict[str, float | None]] = {
    "normal": {"session_h": 168.0, "artifact_h": None, "log_h": 168.0},
    "high": {"session_h": 96.0, "artifact_h": 48.0, "log_h": 48.0},
    "emergency": {"session_h": 48.0, "artifact_h": None, "log_h": 48.0},
}
ALL_CLEANERS = ("rust", "go", "tmp", "docker", "antigravity")


@dataclass
class GCConfig:
    mount: Path = Path("/")
    pressure: str = "normal"
    apply: bool = False
    cleaners: tuple[str, ...] = ALL_CLEANERS
    proc_root: Path = Path("/proc")
    cgroup_root: Path = Path("/sys/fs/cgroup")
    qa_target_globs: tuple[str, ...] = ("/root/rumap*/.scratch/*/qa/target",)
    worktree_target_globs: tuple[str, ...] = ("/root/.t3/worktrees/*/*/target",)
    main_targets: tuple[Path, ...] = (Path("/root/rumap-node/target"),)
    runner_target_globs: tuple[str, ...] = ("/opt/gh-runners/*/_work/*/cargo-target",)
    runner_root: Path = Path("/opt/gh-runners")
    go_cache_dirs: tuple[Path, ...] = (
        Path("/root/.cache/go-build"),
        Path("/home/runner/.cache/go-build"),
    )
    tmp_dir: Path = Path("/tmp")
    antigravity_root_globs: tuple[str, ...] = (
        "/root/.t3/userdata/providers/antigravity/*/antigravity-acp",
        "/root/.gemini/antigravity-cli",
    )
    lock_file: Path = DEFAULT_LOCK_FILE
    state_out: Path | None = None
    log_out: Path | None = None
    now: float | None = None
    docker_bin: str | None = None
    runner_prefix: str = "gh-runner@"
    go_policy_override: dict[str, tuple[float, float, float]] | None = None
    runner_quota_gib_override: dict[str, float] | None = None
    extra_protected_ids: frozenset[str] = field(default_factory=frozenset)


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def disk_usage_stats(mount: Path) -> dict[str, Any]:
    st = os.statvfs(str(mount))
    total = st.f_blocks * st.f_frsize
    avail = st.f_bavail * st.f_frsize
    used = max(0, total - avail)
    used_pct = round((1.0 - (st.f_bavail / st.f_blocks)) * 100.0, 2) if st.f_blocks else 0.0
    return {
        "mount": str(mount),
        "total_bytes": total,
        "avail_bytes": avail,
        "used_bytes": used,
        "used_pct": used_pct,
    }


def atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp_path, 0o644)
        os.replace(tmp_path, path)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def append_jsonl(path: Path, record: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    line = json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n"
    with path.open("a", encoding="utf-8") as handle:
        handle.write(line)
        handle.flush()


class FileLock:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.fd: int | None = None

    def acquire(self) -> bool:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(self.path), os.O_CREAT | os.O_RDWR, 0o644)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            os.close(fd)
            return False
        except Exception:
            os.close(fd)
            raise
        self.fd = fd
        return True

    def release(self) -> None:
        if self.fd is not None:
            try:
                fcntl.flock(self.fd, fcntl.LOCK_UN)
            finally:
                os.close(self.fd)
                self.fd = None

    def __enter__(self) -> "FileLock":
        return self

    def __exit__(self, *_: Any) -> None:
        self.release()


def _normalize_proc_path(raw: str) -> str | None:
    cleaned = raw.strip()
    if cleaned.endswith(" (deleted)"):
        cleaned = cleaned[: -len(" (deleted)")]
    if not cleaned.startswith("/"):
        return None
    return os.path.normpath(cleaned)


def scan_proc(proc_root: Path = Path("/proc")) -> set[str]:
    live: set[str] = set()
    try:
        entries = list(proc_root.iterdir())
    except OSError:
        return live
    for entry in entries:
        if not entry.name.isdigit():
            continue
        for link_name in ("cwd", "exe"):
            try:
                target = _normalize_proc_path(os.readlink(entry / link_name))
                if target:
                    live.add(target)
            except OSError:
                pass
        fd_dir = entry / "fd"
        try:
            for fd_entry in fd_dir.iterdir():
                try:
                    target = _normalize_proc_path(os.readlink(fd_entry))
                    if target:
                        live.add(target)
                except OSError:
                    pass
        except OSError:
            pass
        maps_file = entry / "maps"
        try:
            with maps_file.open("r", encoding="utf-8", errors="ignore") as handle:
                for line in handle:
                    parts = line.split(None, 5)
                    if len(parts) == 6:
                        target = _normalize_proc_path(parts[5])
                        if target:
                            live.add(target)
        except OSError:
            pass
    return live


def is_path_live(target: Path, live_paths: set[str]) -> bool:
    target_str = os.path.normpath(str(target))
    prefix = target_str + "/"
    for lp in live_paths:
        if lp == target_str or lp.startswith(prefix):
            return True
    return False


def _cmdline_is_busy(cmdline_bytes: bytes) -> bool:
    if not cmdline_bytes:
        return False
    parts = [p.decode("utf-8", errors="ignore") for p in cmdline_bytes.split(b"\x00") if p]
    if not parts:
        return False
    joined = " ".join(parts)
    if "Runner.Worker" in joined:
        return True
    exe_name = os.path.basename(parts[0])
    if exe_name in RUNNER_BUSY_BASENAMES:
        return True
    if exe_name in ("env", "bash", "sh") and len(parts) > 1:
        for arg in parts[1:]:
            if arg.startswith("-") or "=" in arg:
                continue
            if os.path.basename(arg) in RUNNER_BUSY_BASENAMES:
                return True
            break
    return False


def is_runner_busy(
    runner_name: str,
    cgroup_root: Path = Path("/sys/fs/cgroup"),
    proc_root: Path = Path("/proc"),
    runner_root: Path = Path("/opt/gh-runners"),
    runner_prefix: str = "gh-runner@",
) -> bool:
    # Проверяем cgroup конкретного юнита раннера и cwd любых процессов в _work.
    cgroup_procs = cgroup_root / "gh-runners.slice" / f"{runner_prefix}{runner_name}.service" / "cgroup.procs"
    if cgroup_procs.exists():
        try:
            raw_pids = cgroup_procs.read_text(encoding="utf-8").split()
        except OSError:
            return True
        for pid in raw_pids:
            if not pid.isdigit():
                continue
            try:
                cmdline = (proc_root / pid / "cmdline").read_bytes()
            except OSError:
                continue
            if _cmdline_is_busy(cmdline):
                return True

    work_dir = os.path.normpath(str(runner_root / runner_name / "_work"))
    work_prefix = work_dir + "/"
    try:
        proc_entries = list(proc_root.iterdir())
    except OSError:
        return True
    for entry in proc_entries:
        if not entry.name.isdigit():
            continue
        try:
            cwd = _normalize_proc_path(os.readlink(entry / "cwd"))
        except OSError:
            cwd = None
        if cwd and (cwd == work_dir or cwd.startswith(work_prefix)):
            return True
        try:
            cmdline = (entry / "cmdline").read_bytes()
        except OSError:
            continue
        if "Runner.Worker" in cmdline.decode("utf-8", errors="ignore"):
            if cwd and cwd.startswith(os.path.normpath(str(runner_root / runner_name))):
                return True
    return False


def is_protected_path(path: Path) -> bool:
    if path.is_symlink():
        return True
    norm = os.path.normpath(str(path))
    for prefix in PROTECTED_PREFIXES:
        if norm == prefix or norm.startswith(prefix + "/"):
            return True
    if path.name in PROTECTED_BASENAMES:
        return True
    parts = Path(norm).parts
    for idx, part in enumerate(parts[:-1]):
        if part == "target":
            nxt = parts[idx + 1]
            if nxt in ("criterion", "release") or nxt.endswith("-musl"):
                return True
    return False


def has_valid_cachedir_tag(target_dir: Path) -> bool:
    tag = target_dir / "CACHEDIR.TAG"
    if tag.is_symlink() or not tag.is_file():
        return False
    try:
        with tag.open("rb") as handle:
            head = handle.read(len(CACHEDIR_TAG_SIGNATURE)).decode("utf-8")
    except (OSError, UnicodeDecodeError):
        return False
    return head.startswith(CACHEDIR_TAG_SIGNATURE)


def tree_size_and_mtime(root: Path) -> tuple[int, float | None]:
    total = 0
    latest: float | None = None
    try:
        st = os.lstat(root)
    except OSError:
        return 0, None
    latest = st.st_mtime
    if not os.path.isdir(root) or os.path.islink(root):
        return st.st_size, latest
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        try:
            dst = os.lstat(dirpath)
            if dst.st_mtime > latest:
                latest = dst.st_mtime
        except OSError:
            pass
        for name in filenames:
            fp = os.path.join(dirpath, name)
            try:
                fst = os.lstat(fp)
            except OSError:
                continue
            total += fst.st_size
            if fst.st_mtime > latest:
                latest = fst.st_mtime
        for name in list(dirnames):
            dp = os.path.join(dirpath, name)
            try:
                lst = os.lstat(dp)
                if lst.st_mtime > latest:
                    latest = lst.st_mtime
                if os.path.islink(dp):
                    dirnames.remove(name)
            except OSError:
                dirnames.remove(name)
    return total, latest


def _remove_entry(path: Path) -> None:
    if is_protected_path(path):
        raise RuntimeError(f"отказ удалять защищённый путь: {path}")
    if path.is_dir() and not path.is_symlink():
        shutil.rmtree(path)
    else:
        path.unlink()


def _new_stats() -> dict[str, Any]:
    return {
        "scanned": 0,
        "candidates": 0,
        "deleted": 0,
        "skipped_live": 0,
        "skipped_busy": 0,
        "skipped_recent": 0,
        "skipped_protected": 0,
        "skipped_tag": 0,
        "candidate_bytes": 0,
        "reclaimed_bytes": 0,
        "items": [],
        "errors": [],
    }


class ProcScanCache:
    def __init__(self, proc_root: Path, initial: set[str] | None = None, ttl_sec: float = 1.0) -> None:
        self.proc_root = proc_root
        self.ttl_sec = ttl_sec
        self._paths = initial if initial is not None else scan_proc(proc_root)
        self._scanned_at = time.monotonic()

    def get(self, *, force: bool = False) -> set[str]:
        now_m = time.monotonic()
        if force or (now_m - self._scanned_at) >= self.ttl_sec:
            self._paths = scan_proc(self.proc_root)
            self._scanned_at = now_m
        return self._paths


def _act_on_entry(
    path: Path,
    *,
    kind: str,
    size_bytes: int,
    age_hours: float | None,
    apply: bool,
    proc_root: Path,
    stats: dict[str, Any],
    extra_live_paths: tuple[Path, ...] = (),
    extra_live_check: Callable[[], bool] | None = None,
    proc_cache: ProcScanCache | None = None,
    force_rescan: bool = False,
) -> bool:
    stats["candidates"] += 1
    stats["candidate_bytes"] += size_bytes
    item: dict[str, Any] = {
        "kind": kind,
        "path": str(path),
        "bytes": size_bytes,
        "age_hours": round(age_hours, 2) if age_hours is not None else None,
        "action": "dry_run" if not apply else "pending",
    }
    if not apply:
        stats["items"].append(item)
        return False

    if is_protected_path(path):
        item["action"] = "skipped_protected"
        stats["skipped_protected"] += 1
        stats["items"].append(item)
        return False

    # Повторный скан /proc (кэшируемый для массовых циклов go/antigravity).
    live_now = proc_cache.get(force=force_rescan) if proc_cache is not None else scan_proc(proc_root)
    if is_path_live(path, live_now) or any(is_path_live(p, live_now) for p in extra_live_paths):
        item["action"] = "skipped_live"
        stats["skipped_live"] += 1
        stats["items"].append(item)
        return False
    if extra_live_check is not None and extra_live_check():
        item["action"] = "skipped_busy"
        stats["skipped_busy"] += 1
        stats["items"].append(item)
        return False

    try:
        _remove_entry(path)
    except OSError as exc:
        item["action"] = "error"
        item["error"] = str(exc)
        stats["errors"].append(f"{path}: {exc}")
        stats["items"].append(item)
        return False

    item["action"] = "deleted"
    stats["deleted"] += 1
    stats["reclaimed_bytes"] += size_bytes
    stats["items"].append(item)
    return True


def _extract_runner_name(cargo_target: Path, runner_root: Path) -> str | None:
    try:
        rel = cargo_target.resolve().relative_to(runner_root.resolve())
    except (OSError, ValueError):
        return None
    if not rel.parts:
        return None
    return rel.parts[0]


def clean_rust_targets(
    cfg: GCConfig,
    live_paths: set[str],
    now: float,
    proc_cache: ProcScanCache | None = None,
) -> dict[str, Any]:
    stats = _new_stats()
    seen: set[str] = set()
    entries: list[tuple[str, Path, str | None]] = []

    for pattern in cfg.qa_target_globs:
        for match in sorted(glob.glob(pattern)):
            p = Path(match)
            if str(p) not in seen:
                seen.add(str(p))
                entries.append(("qa", p, None))
    for pattern in cfg.worktree_target_globs:
        for match in sorted(glob.glob(pattern)):
            p = Path(match)
            if str(p) not in seen:
                seen.add(str(p))
                entries.append(("worktree", p, None))
    for p in cfg.main_targets:
        if p.exists() and str(p) not in seen:
            seen.add(str(p))
            entries.append(("main", p, None))
    for pattern in cfg.runner_target_globs:
        for match in sorted(glob.glob(pattern)):
            p = Path(match)
            if str(p) not in seen:
                seen.add(str(p))
                runner_name = _extract_runner_name(p, cfg.runner_root)
                entries.append(("runner", p, runner_name))

    quotas = cfg.runner_quota_gib_override or RUNNER_QUOTA_GIB

    for category, target_dir, runner_name in entries:
        stats["scanned"] += 1
        if target_dir.is_symlink() or not target_dir.is_dir():
            stats["skipped_protected"] += 1
            continue
        if not has_valid_cachedir_tag(target_dir):
            stats["skipped_tag"] += 1
            continue

        if category == "runner":
            if not runner_name:
                stats["skipped_busy"] += 1
                continue
            busy_check = lambda rn=runner_name: is_runner_busy(
                rn,
                cgroup_root=cfg.cgroup_root,
                proc_root=cfg.proc_root,
                runner_root=cfg.runner_root,
                runner_prefix=cfg.runner_prefix,
            )
            if busy_check():
                stats["skipped_busy"] += 1
                continue
            total_size, _ = tree_size_and_mtime(target_dir)
            quota_bytes = int(quotas[cfg.pressure] * GIB)
            if total_size <= quota_bytes:
                stats["skipped_recent"] += 1
                continue
            ttl_h: float | None = None
        else:
            busy_check = None
            ttl_h = RUST_TTL_HOURS[category][cfg.pressure]

        for sub_name in RUST_ALLOWED_SUBDIRS:
            sub = target_dir / sub_name
            if not sub.exists() and not sub.is_symlink():
                continue
            if is_protected_path(sub):
                stats["skipped_protected"] += 1
                continue
            if not sub.is_dir():
                stats["skipped_protected"] += 1
                continue
            if is_path_live(sub, live_paths):
                stats["skipped_live"] += 1
                continue
            size_bytes, latest = tree_size_and_mtime(sub)
            age_h = max(0.0, (now - latest) / 3600.0) if latest is not None else None
            if ttl_h is not None:
                if age_h is None or age_h < ttl_h:
                    stats["skipped_recent"] += 1
                    continue
            _act_on_entry(
                sub,
                kind=f"rust_{category}_{sub_name}",
                size_bytes=size_bytes,
                age_hours=age_h,
                apply=cfg.apply,
                proc_root=cfg.proc_root,
                stats=stats,
                extra_live_check=busy_check,
                proc_cache=proc_cache,
                force_rescan=True,
            )
    return stats


def clean_go_build_cache(
    cfg: GCConfig,
    live_paths: set[str],
    now: float,
    proc_cache: ProcScanCache | None = None,
) -> dict[str, Any]:
    stats = _new_stats()
    policy = (cfg.go_policy_override or GO_BUILD_POLICY)[cfg.pressure]
    high_gib, target_gib, min_age_h = policy
    high_bytes = int(high_gib * GIB)
    target_bytes = int(target_gib * GIB)

    for cache_dir in cfg.go_cache_dirs:
        if cache_dir.is_symlink() or not cache_dir.is_dir():
            continue
        stats["scanned"] += 1
        total_bytes = 0
        files: list[tuple[float, int, Path]] = []
        for dirpath, dirnames, filenames in os.walk(cache_dir, followlinks=False):
            for d in list(dirnames):
                if os.path.islink(os.path.join(dirpath, d)):
                    dirnames.remove(d)
            for name in filenames:
                fp = Path(dirpath) / name
                if fp.is_symlink():
                    continue
                try:
                    st = os.lstat(fp)
                except OSError:
                    continue
                total_bytes += st.st_size
                if name in GO_CACHE_KEEP_NAMES:
                    continue
                files.append((st.st_mtime, st.st_size, fp))

        if total_bytes <= high_bytes:
            stats["skipped_recent"] += 1
            continue

        files.sort(key=lambda row: row[0])
        projected = total_bytes
        for mtime, size_bytes, fp in files:
            if projected <= target_bytes:
                break
            age_h = max(0.0, (now - mtime) / 3600.0)
            if age_h < min_age_h:
                stats["skipped_recent"] += 1
                continue
            if is_path_live(fp, live_paths):
                stats["skipped_live"] += 1
                continue
            removed = _act_on_entry(
                fp,
                kind="go_build_cache",
                size_bytes=size_bytes,
                age_hours=age_h,
                apply=cfg.apply,
                proc_root=cfg.proc_root,
                stats=stats,
                proc_cache=proc_cache,
                force_rescan=False,
            )
            if removed or not cfg.apply:
                projected -= size_bytes
    return stats


def clean_tmp_allowlist(
    cfg: GCConfig,
    live_paths: set[str],
    now: float,
    proc_cache: ProcScanCache | None = None,
) -> dict[str, Any]:
    stats = _new_stats()
    if cfg.tmp_dir.is_symlink() or not cfg.tmp_dir.is_dir():
        return stats
    ttl_h = TMP_TTL_HOURS[cfg.pressure]
    try:
        children = sorted(cfg.tmp_dir.iterdir())
    except OSError as exc:
        stats["errors"].append(f"{cfg.tmp_dir}: {exc}")
        return stats

    for entry in children:
        if not TMP_ALLOWLIST_RE.match(entry.name):
            continue
        stats["scanned"] += 1
        if is_protected_path(entry):
            stats["skipped_protected"] += 1
            continue
        if is_path_live(entry, live_paths):
            stats["skipped_live"] += 1
            continue
        size_bytes, latest = tree_size_and_mtime(entry)
        age_h = max(0.0, (now - latest) / 3600.0) if latest is not None else None
        if age_h is None or age_h < ttl_h:
            stats["skipped_recent"] += 1
            continue
        _act_on_entry(
            entry,
            kind="tmp_allowlist",
            size_bytes=size_bytes,
            age_hours=age_h,
            apply=cfg.apply,
            proc_root=cfg.proc_root,
            stats=stats,
            proc_cache=proc_cache,
            force_rescan=True,
        )
    return stats


def _parse_docker_size(raw: str) -> int:
    text = raw.strip()
    if not text:
        return 0
    m = re.match(r"^([0-9]+(?:\.[0-9]+)?)\s*([kKmMgGtTpP]?i?B)$", text)
    if not m:
        return 0
    val = float(m.group(1))
    unit = m.group(2).lower()
    factors = {
        "b": 1,
        "kb": 1000,
        "mb": 1000 ** 2,
        "gb": 1000 ** 3,
        "tb": 1000 ** 4,
        "kib": 1024,
        "mib": 1024 ** 2,
        "gib": 1024 ** 3,
        "tib": 1024 ** 4,
    }
    return int(val * factors.get(unit, 1))


def clean_docker(
    cfg: GCConfig,
    _live_paths: set[str],
    _now: float,
    _proc_cache: ProcScanCache | None = None,
) -> dict[str, Any]:
    stats = _new_stats()
    docker = cfg.docker_bin or shutil.which("docker")
    if not docker:
        return stats
    until_spec, keep_storage = DOCKER_POLICY[cfg.pressure]
    stats["scanned"] = 1

    if not cfg.apply:
        try:
            proc = subprocess.run(
                [docker, "system", "df", "--format", "{{json .}}"],
                capture_output=True,
                text=True,
                timeout=30,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            stats["errors"].append(f"docker system df: {exc}")
            return stats
        if proc.returncode != 0:
            stats["errors"].append(f"docker system df: {(proc.stderr or proc.stdout).strip()}")
            return stats
        for line in proc.stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            kind = str(obj.get("Type", ""))
            if kind in ("Images", "Build Cache"):
                reclaim_raw = str(obj.get("Reclaimable", "0B")).split("(", 1)[0].strip()
                reclaim = _parse_docker_size(reclaim_raw)
                if reclaim > 0:
                    stats["candidates"] += 1
                    stats["candidate_bytes"] += reclaim
                    stats["items"].append(
                        {
                            "kind": f"docker_{kind.lower().replace(' ', '_')}",
                            "path": f"docker:{kind}",
                            "bytes": reclaim,
                            "action": "dry_run",
                        }
                    )
        return stats

    cmds = [
        (
            "docker_builder_prune",
            [
                docker,
                "builder",
                "prune",
                "-f",
                "--filter",
                f"until={until_spec}",
                "--keep-storage",
                keep_storage,
            ],
        ),
        ("docker_image_prune_dangling", [docker, "image", "prune", "-f"]),
    ]
    for kind, cmd in cmds:
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
        except (OSError, subprocess.TimeoutExpired) as exc:
            stats["errors"].append(f"{kind}: {exc}")
            continue
        if proc.returncode != 0:
            stats["errors"].append(f"{kind}: {(proc.stderr or proc.stdout).strip()}")
            continue
        reclaimed = 0
        for line in proc.stdout.splitlines():
            if "Total reclaimed space:" in line or line.startswith("Total:"):
                reclaimed += _parse_docker_size(line.split(":", 1)[1].strip())
        stats["deleted"] += 1
        stats["reclaimed_bytes"] += reclaimed
        stats["items"].append(
            {"kind": kind, "path": " ".join(cmd[1:]), "bytes": reclaimed, "action": "deleted"}
        )
    return stats


def clean_antigravity(
    cfg: GCConfig,
    live_paths: set[str],
    now: float,
    proc_cache: ProcScanCache | None = None,
) -> dict[str, Any]:
    stats = _new_stats()
    policy = AGY_POLICY[cfg.pressure]
    session_ttl_h = float(policy["session_h"] or 168.0)
    artifact_ttl_h = policy["artifact_h"]
    log_ttl_h = float(policy["log_h"] or 168.0)

    roots: list[Path] = []
    seen_roots: set[str] = set()
    for pattern in cfg.antigravity_root_globs:
        for match in sorted(glob.glob(pattern)):
            p = Path(match)
            if p.is_symlink() or not p.is_dir():
                continue
            rp = str(p.resolve())
            if rp not in seen_roots:
                seen_roots.add(rp)
                roots.append(p)

    for root in roots:
        conv_dir = root / "conversations"
        brain_dir = root / "brain"
        sessions: dict[str, dict[str, Any]] = {}

        if conv_dir.is_dir() and not conv_dir.is_symlink():
            try:
                conv_entries = sorted(conv_dir.iterdir())
            except OSError as exc:
                stats["errors"].append(f"{conv_dir}: {exc}")
                conv_entries = []
            for entry in conv_entries:
                m = AGY_CONV_RE.match(entry.name)
                if not m:
                    continue
                if entry.is_symlink() or not entry.is_file():
                    stats["skipped_protected"] += 1
                    continue
                sid = m.group(1)
                rec = sessions.setdefault(sid, {"convs": [], "brain": None})
                rec["convs"].append(entry)

        if brain_dir.is_dir() and not brain_dir.is_symlink():
            try:
                brain_entries = sorted(brain_dir.iterdir())
            except OSError as exc:
                stats["errors"].append(f"{brain_dir}: {exc}")
                brain_entries = []
            for entry in brain_entries:
                if not AGY_BRAIN_RE.match(entry.name):
                    continue
                if entry.is_symlink() or not entry.is_dir():
                    stats["skipped_protected"] += 1
                    continue
                rec = sessions.setdefault(entry.name, {"convs": [], "brain": None})
                rec["brain"] = entry

        for sid in sorted(sessions):
            stats["scanned"] += 1
            if sid in cfg.extra_protected_ids:
                stats["skipped_protected"] += 1
                continue
            conv_files: list[Path] = sessions[sid]["convs"]
            sbrain: Path | None = sessions[sid]["brain"]
            all_paths = list(conv_files) + ([sbrain] if sbrain is not None else [])
            if any(is_protected_path(p) for p in all_paths):
                stats["skipped_protected"] += 1
                continue
            if any(is_path_live(p, live_paths) for p in all_paths):
                stats["skipped_live"] += 1
                continue

            mtimes: list[float] = []
            conv_sizes: dict[Path, int] = {}
            for cf in conv_files:
                try:
                    st = os.lstat(cf)
                except OSError:
                    continue
                conv_sizes[cf] = st.st_size
                # SQLite обновляет .db-shm и пустой .db-wal даже при read-only сканировании.
                if cf.name.endswith(".db-shm"):
                    continue
                if cf.name.endswith(".db-wal") and st.st_size == 0:
                    continue
                mtimes.append(st.st_mtime)
            brain_size = 0
            if sbrain is not None:
                brain_size, bmtime = tree_size_and_mtime(sbrain)
                if bmtime is not None:
                    mtimes.append(bmtime)
            if not mtimes:
                continue
            effective_age_h = max(0.0, (now - max(mtimes)) / 3600.0)

            if effective_age_h >= session_ttl_h:
                for cf in conv_files:
                    extras = tuple(p for p in all_paths if p != cf)
                    _act_on_entry(
                        cf,
                        kind="antigravity_conversation",
                        size_bytes=conv_sizes.get(cf, 0),
                        age_hours=effective_age_h,
                        apply=cfg.apply,
                        proc_root=cfg.proc_root,
                        stats=stats,
                        extra_live_paths=extras,
                        proc_cache=proc_cache,
                        force_rescan=False,
                    )
                if sbrain is not None:
                    extras = tuple(conv_files)
                    _act_on_entry(
                        sbrain,
                        kind="antigravity_brain",
                        size_bytes=brain_size,
                        age_hours=effective_age_h,
                        apply=cfg.apply,
                        proc_root=cfg.proc_root,
                        stats=stats,
                        extra_live_paths=extras,
                        proc_cache=proc_cache,
                        force_rescan=False,
                    )
            elif artifact_ttl_h is not None and sbrain is not None:
                cleaned_any = False
                for rel_sub in AGY_PRESSURE_SUBDIRS:
                    sub = sbrain / rel_sub
                    if not sub.exists() and not sub.is_symlink():
                        continue
                    if is_protected_path(sub) or not sub.is_dir():
                        stats["skipped_protected"] += 1
                        continue
                    if is_path_live(sub, live_paths):
                        stats["skipped_live"] += 1
                        continue
                    sub_size, sub_mtime = tree_size_and_mtime(sub)
                    sub_age_h = max(0.0, (now - sub_mtime) / 3600.0) if sub_mtime is not None else None
                    if sub_age_h is None or sub_age_h < artifact_ttl_h:
                        continue
                    parent_times: list[tuple[Path, float, float]] = []
                    cur_p = sub.parent
                    while True:
                        try:
                            pst = os.lstat(cur_p)
                            parent_times.append((cur_p, pst.st_atime, pst.st_mtime))
                        except OSError:
                            pass
                        if cur_p == sbrain or cur_p == cur_p.parent:
                            break
                        cur_p = cur_p.parent
                    removed = _act_on_entry(
                        sub,
                        kind="antigravity_artifact",
                        size_bytes=sub_size,
                        age_hours=sub_age_h,
                        apply=cfg.apply,
                        proc_root=cfg.proc_root,
                        stats=stats,
                        extra_live_paths=tuple(conv_files),
                        proc_cache=proc_cache,
                        force_rescan=False,
                    )
                    if removed:
                        # Не даём собственному удалению подкаталога омолодить mtime сессии.
                        for p_dir, pat, pmt in parent_times:
                            try:
                                os.utime(p_dir, (pat, pmt))
                            except OSError:
                                pass
                    cleaned_any = True
                if not cleaned_any:
                    stats["skipped_recent"] += 1
            else:
                stats["skipped_recent"] += 1

        log_dir = root / "log"
        if log_dir.is_dir() and not log_dir.is_symlink():
            protected_log_targets: set[str] = set()
            cli_log = root / "cli.log"
            if cli_log.is_symlink():
                try:
                    resolved = cli_log.resolve()
                    protected_log_targets.add(os.path.normpath(str(resolved)))
                except OSError:
                    pass
            try:
                log_entries = sorted(log_dir.iterdir())
            except OSError as exc:
                stats["errors"].append(f"{log_dir}: {exc}")
                log_entries = []
            for entry in log_entries:
                stats["scanned"] += 1
                if entry.is_symlink() or not entry.is_file():
                    stats["skipped_protected"] += 1
                    continue
                if os.path.normpath(str(entry)) in protected_log_targets:
                    stats["skipped_protected"] += 1
                    continue
                if is_path_live(entry, live_paths):
                    stats["skipped_live"] += 1
                    continue
                try:
                    st = os.lstat(entry)
                except OSError:
                    continue
                age_h = max(0.0, (now - st.st_mtime) / 3600.0)
                if age_h < log_ttl_h:
                    stats["skipped_recent"] += 1
                    continue
                _act_on_entry(
                    entry,
                    kind="antigravity_log",
                    size_bytes=st.st_size,
                    age_hours=age_h,
                    apply=cfg.apply,
                    proc_root=cfg.proc_root,
                    stats=stats,
                    proc_cache=proc_cache,
                    force_rescan=False,
                )
    return stats


CLEANER_DISPATCH = {
    "rust": clean_rust_targets,
    "go": clean_go_build_cache,
    "tmp": clean_tmp_allowlist,
    "docker": clean_docker,
    "antigravity": clean_antigravity,
}


def _execute_cleaners(cfg: GCConfig) -> dict[str, Any]:
    started = time.monotonic()
    now = cfg.now if cfg.now is not None else time.time()
    disk_before = disk_usage_stats(cfg.mount)
    live_paths = scan_proc(cfg.proc_root)
    proc_cache = ProcScanCache(cfg.proc_root, initial=live_paths, ttl_sec=1.0)

    by_cleaner: dict[str, Any] = {}
    total_candidate_bytes = 0
    total_reclaimed_bytes = 0
    total_deleted = 0
    total_candidates = 0
    all_errors: list[str] = []

    for name in cfg.cleaners:
        res = CLEANER_DISPATCH[name](cfg, live_paths, now, proc_cache)
        by_cleaner[name] = res
        total_candidate_bytes += res["candidate_bytes"]
        total_reclaimed_bytes += res["reclaimed_bytes"]
        total_deleted += res["deleted"]
        total_candidates += res["candidates"]
        all_errors.extend(f"{name}: {err}" for err in res["errors"])

    disk_after = disk_usage_stats(cfg.mount)
    duration_ms = int((time.monotonic() - started) * 1000)

    report = {
        "ts": utc_now_iso(),
        "event": "disk_gc",
        "mode": "apply" if cfg.apply else "dry_run",
        "pressure": cfg.pressure,
        "duration_ms": duration_ms,
        "disk_before": disk_before,
        "disk_after": disk_after,
        "candidate_bytes": total_candidate_bytes,
        "reclaimed_bytes": total_reclaimed_bytes,
        "counts": {
            "candidates": total_candidates,
            "deleted": total_deleted,
            "errors": len(all_errors),
        },
        "cleaners": by_cleaner,
        "errors": all_errors,
    }
    return report


def _compact_event(report: dict[str, Any]) -> dict[str, Any]:
    compact_cleaners = {
        name: {
            k: v
            for k, v in data.items()
            if k != "items"
        }
        for name, data in report.get("cleaners", {}).items()
    }
    return {
        "ts": report["ts"],
        "event": report["event"],
        "mode": report["mode"],
        "pressure": report["pressure"],
        "duration_ms": report["duration_ms"],
        "disk_before": report["disk_before"],
        "disk_after": report["disk_after"],
        "candidate_bytes": report["candidate_bytes"],
        "reclaimed_bytes": report["reclaimed_bytes"],
        "counts": report["counts"],
        "cleaners": compact_cleaners,
        "errors": report["errors"],
    }


def run_gc(cfg: GCConfig) -> tuple[dict[str, Any], int]:
    lock = FileLock(cfg.lock_file)
    if not lock.acquire():
        skipped = {
            "ts": utc_now_iso(),
            "event": "skipped_locked",
            "mode": "apply" if cfg.apply else "dry_run",
            "pressure": cfg.pressure,
            "duration_ms": 0,
            "disk_before": disk_usage_stats(cfg.mount),
            "disk_after": disk_usage_stats(cfg.mount),
            "candidate_bytes": 0,
            "reclaimed_bytes": 0,
            "counts": {"candidates": 0, "deleted": 0, "errors": 0},
            "errors": [],
        }
        if cfg.log_out is not None:
            append_jsonl(cfg.log_out, skipped)
        return skipped, 0

    try:
        report = _execute_cleaners(cfg)
    finally:
        lock.release()

    if cfg.state_out is not None:
        atomic_write_json(cfg.state_out, _compact_event(report))
    if cfg.log_out is not None:
        append_jsonl(cfg.log_out, _compact_event(report))
    return report, (1 if report["errors"] else 0)


def run_guard(
    cfg: GCConfig,
    *,
    warn_pct: float = 75.0,
    high_pct: float = 85.0,
    emergency_pct: float = 90.0,
    hermes_pct: float = 88.0,
    disk_stats_fn: Callable[[Path], dict[str, Any]] = disk_usage_stats,
) -> tuple[dict[str, Any], int]:
    started = time.monotonic()
    disk_before = disk_stats_fn(cfg.mount)
    pct = float(disk_before["used_pct"])

    status = "ok"
    pressure: str | None = None
    action_taken = "none"
    gc_summary: dict[str, Any] | None = None
    errors: list[str] = []
    disk_after = disk_before
    reclaimed_bytes = 0
    candidate_bytes = 0

    if pct >= emergency_pct:
        status = "emergency"
        pressure = "emergency"
    elif pct >= high_pct:
        status = "high_pressure"
        pressure = "high"
    elif pct >= warn_pct:
        status = "warning"

    if pressure is not None:
        lock = FileLock(cfg.lock_file)
        if not lock.acquire():
            action_taken = "skipped_locked"
        else:
            try:
                gc_cfg = GCConfig(
                    **{
                        **cfg.__dict__,
                        "pressure": pressure,
                        "state_out": None,
                        "log_out": None,
                    }
                )
                gc_report = _execute_cleaners(gc_cfg)
                action_taken = f"gc_{pressure}_{'apply' if cfg.apply else 'dry_run'}"
                gc_summary = _compact_event(gc_report)
                reclaimed_bytes = gc_report["reclaimed_bytes"]
                candidate_bytes = gc_report["candidate_bytes"]
                errors.extend(gc_report["errors"])
                disk_after = disk_stats_fn(cfg.mount)
            finally:
                lock.release()

    duration_ms = int((time.monotonic() - started) * 1000)
    result = {
        "ts": utc_now_iso(),
        "event": "disk_guard",
        "status": status,
        "mode": "apply" if cfg.apply else "dry_run",
        "pressure": pressure,
        "action_taken": action_taken,
        "duration_ms": duration_ms,
        "thresholds": {
            "warn_pct": warn_pct,
            "high_pct": high_pct,
            "emergency_pct": emergency_pct,
            "hermes_pct": hermes_pct,
        },
        "disk_before": disk_before,
        "disk_after": disk_after,
        "candidate_bytes": candidate_bytes,
        "reclaimed_bytes": reclaimed_bytes,
        "still_above_hermes_threshold": float(disk_after["used_pct"]) >= hermes_pct,
        "gc_summary": gc_summary,
        "errors": errors,
    }
    if cfg.state_out is not None:
        atomic_write_json(cfg.state_out, result)
    if cfg.log_out is not None:
        append_jsonl(cfg.log_out, result)
    return result, (1 if errors else 0)


def _human_bytes(num: int) -> str:
    val = float(num)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if abs(val) < 1024.0 or unit == "TiB":
            return f"{val:.1f} {unit}"
        val /= 1024.0
    return f"{num} B"


def _print_human(report: dict[str, Any]) -> None:
    event = report.get("event")
    if event == "skipped_locked":
        print("disk-gc: skipped (lock held by another run)")
        return
    if event == "disk_guard":
        before = report["disk_before"]["used_pct"]
        after = report["disk_after"]["used_pct"]
        print(
            f"disk-guard status={report['status']} mode={report['mode']} "
            f"before={before:.2f}% after={after:.2f}% action={report['action_taken']} "
            f"reclaimed={_human_bytes(report['reclaimed_bytes'])}"
        )
        return
    before = report["disk_before"]["used_pct"]
    after = report["disk_after"]["used_pct"]
    print(
        f"disk-gc mode={report['mode']} pressure={report['pressure']} "
        f"disk={before:.2f}%->{after:.2f}% candidates={report['counts']['candidates']} "
        f"({_human_bytes(report['candidate_bytes'])}) deleted={report['counts']['deleted']} "
        f"({_human_bytes(report['reclaimed_bytes'])}) errors={report['counts']['errors']}"
    )
    for name, data in report.get("cleaners", {}).items():
        print(
            f"  {name}: scanned={data['scanned']} candidates={data['candidates']} "
            f"({_human_bytes(data['candidate_bytes'])}) deleted={data['deleted']} "
            f"({_human_bytes(data['reclaimed_bytes'])}) skipped_live={data['skipped_live']} "
            f"skipped_busy={data['skipped_busy']} skipped_recent={data['skipped_recent']}"
        )


def _add_common_mode_args(p: argparse.ArgumentParser) -> None:
    mode_group = p.add_mutually_exclusive_group()
    mode_group.add_argument("--dry-run", action="store_true", help="Только оценка без удалений (по умолчанию)")
    mode_group.add_argument("--apply", action="store_true", help="Реально удалить разрешённые элементы")
    p.add_argument("--mount", default="/", help="Точка монтирования для замера заполнения")
    p.add_argument("--only", default=",".join(ALL_CLEANERS), help="Подмножество очистителей через запятую")
    p.add_argument("--lock-file", default=str(DEFAULT_LOCK_FILE), help="Путь к flock-файлу")
    p.add_argument("--log-out", default=None, help="Путь к JSONL-логу wide events")
    p.add_argument("--state-out", default=None, help="Путь к атомарному JSON-файлу статуса")
    p.add_argument("--json", action="store_true", help="Вывести полный JSON-отчёт в stdout")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="disk-gc",
        description="Консервативный сборщик мусора и предохранитель диска",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    gc_p = sub.add_parser("gc", help="Разовый прогон очистки по allowlist")
    _add_common_mode_args(gc_p)
    gc_p.add_argument(
        "--pressure",
        choices=("normal", "high", "emergency"),
        default="normal",
        help="Профиль порогов и TTL",
    )

    guard_p = sub.add_parser("guard", help="Проверка диска и авто-запуск gc при высоком давлении")
    _add_common_mode_args(guard_p)
    guard_p.add_argument("--warn-pct", type=float, default=75.0)
    guard_p.add_argument("--high-pct", type=float, default=85.0)
    guard_p.add_argument("--emergency-pct", type=float, default=90.0)
    guard_p.add_argument("--hermes-pct", type=float, default=88.0)

    return parser


def _parse_cleaners(raw: str) -> tuple[str, ...]:
    items = [part.strip() for part in raw.split(",") if part.strip()]
    if not items:
        raise ValueError("--only не должен быть пустым")
    invalid = [part for part in items if part not in ALL_CLEANERS]
    if invalid:
        raise ValueError(f"неизвестные очистители: {', '.join(invalid)}")
    return tuple(dict.fromkeys(items))


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        cleaners = _parse_cleaners(args.only)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    state_out = Path(args.state_out) if args.state_out else (
        DEFAULT_STATE_GUARD if args.command == "guard" else None
    )
    log_out = Path(args.log_out) if args.log_out else None

    cfg = GCConfig(
        mount=Path(args.mount),
        pressure=getattr(args, "pressure", "normal"),
        apply=bool(args.apply),
        cleaners=cleaners,
        lock_file=Path(args.lock_file),
        state_out=state_out,
        log_out=log_out,
    )

    try:
        if args.command == "gc":
            report, code = run_gc(cfg)
        else:
            report, code = run_guard(
                cfg,
                warn_pct=args.warn_pct,
                high_pct=args.high_pct,
                emergency_pct=args.emergency_pct,
                hermes_pct=args.hermes_pct,
            )
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        _print_human(report)
    return code


if __name__ == "__main__":
    sys.exit(main())
