#!/usr/bin/env python3
"""Аудит и консервативная очистка временных worktree t3/*.

По умолчанию работает в dry-run и только печатает сводку. Удаление выполняет
лишь `--apply` после повторной проверки всех защит и только через
`git worktree remove` без `--force`.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

GIT_OPERATION_MARKERS = (
    "rebase-merge",
    "rebase-apply",
    "MERGE_HEAD",
    "CHERRY_PICK_HEAD",
    "BISECT_LOG",
)
CACHEDIR_TAG_SIGNATURE = "Signature: 8a477f597d28d172789f06886806bc55"
MAX_VALUABLE_IGNORED = 20


def run_git(repo: Path, *args: str, timeout: int = 30) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def resolve_repo(repo: Path) -> Path:
    proc = run_git(repo, "rev-parse", "--show-toplevel")
    if proc.returncode != 0 or not proc.stdout.strip():
        raise RuntimeError(f"не git-репозиторий: {repo}: {(proc.stderr or proc.stdout).strip()}")
    return Path(proc.stdout.strip()).resolve()


def resolve_ref(repo: Path, ref: str) -> bool:
    proc = run_git(repo, "rev-parse", "--verify", "--quiet", ref)
    return proc.returncode == 0 and bool(proc.stdout.strip())


def list_worktrees(repo: Path) -> list[dict[str, Any]]:
    proc = run_git(repo, "worktree", "list", "--porcelain")
    if proc.returncode != 0:
        raise RuntimeError(f"git worktree list failed: {(proc.stderr or proc.stdout).strip()}")
    worktrees: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    for line in proc.stdout.splitlines():
        if line.startswith("worktree "):
            if current is not None:
                worktrees.append(current)
            current = {
                "path": line[len("worktree ") :],
                "head": None,
                "branch": None,
                "detached": False,
                "bare": False,
                "locked": False,
                "lock_reason": None,
            }
        elif current is not None:
            if line.startswith("HEAD "):
                current["head"] = line[len("HEAD ") :].strip()
            elif line.startswith("branch "):
                ref = line[len("branch ") :].strip()
                current["branch"] = ref[len("refs/heads/") :] if ref.startswith("refs/heads/") else ref
            elif line == "detached" or line.startswith("detached "):
                current["detached"] = True
            elif line == "bare" or line.startswith("bare "):
                current["bare"] = True
            elif line == "locked" or line.startswith("locked "):
                current["locked"] = True
                reason = line[len("locked") :].strip()
                current["lock_reason"] = reason or None
    if current is not None:
        worktrees.append(current)
    return worktrees


def load_merged_prs(repo: Path) -> list[dict[str, Any]]:
    if os.environ.get("WORKTREE_AUDIT_NO_GH") == "1" or shutil.which("gh") is None:
        return []
    try:
        proc = subprocess.run(
            [
                "gh",
                "pr",
                "list",
                "--state",
                "merged",
                "--limit",
                "300",
                "--json",
                "number,headRefName,headRefOid,baseRefName",
            ],
            cwd=str(repo),
            capture_output=True,
            text=True,
            timeout=15,
        )
    except (OSError, subprocess.TimeoutExpired):
        return []
    if proc.returncode != 0:
        return []
    try:
        data = json.loads(proc.stdout or "[]")
    except json.JSONDecodeError:
        return []
    if not isinstance(data, list):
        return []
    result: list[dict[str, Any]] = []
    for item in data:
        if not isinstance(item, dict):
            continue
        base = item.get("baseRefName")
        if base not in ("dev", "main"):
            continue
        result.append(item)
    return result


def _add_settled_identity(tokens: set[str], value: Any) -> None:
    if isinstance(value, str) and value.strip():
        tokens.add(value.strip())


def _object_is_settled(item: dict[str, Any]) -> bool:
    if "settled" in item:
        return item.get("settled") is True
    if "status" in item:
        return str(item.get("status")).strip().lower() == "settled"
    return False


def load_settled_tokens(path: Path | None) -> set[str] | None:
    if path is None:
        return None
    data = json.loads(path.read_text(encoding="utf-8"))
    tokens: set[str] = set()
    items: list[Any] = []
    if isinstance(data, list):
        items = data
    elif isinstance(data, dict):
        for key in ("settled_threads", "settled_worktrees", "threads"):
            if isinstance(data.get(key), list):
                items = data[key]
                break
        else:
            for key, value in data.items():
                if value is False or value is None:
                    continue
                if isinstance(value, dict):
                    if _object_is_settled(value):
                        _add_settled_identity(tokens, key)
                        for field in ("worktree", "path", "branch", "thread", "thread_id", "id", "name"):
                            _add_settled_identity(tokens, value.get(field))
                elif value is True or isinstance(value, str):
                    _add_settled_identity(tokens, key)
    else:
        raise ValueError(f"ожидался JSON-массив или объект в {path}")

    for item in items:
        if isinstance(item, str):
            _add_settled_identity(tokens, item)
        elif isinstance(item, dict) and _object_is_settled(item):
            for field in ("worktree", "path", "branch", "thread", "thread_id", "id", "name"):
                _add_settled_identity(tokens, item.get(field))
    return tokens


def matches_settled(path: Path, raw_path: str, branch: str | None, tokens: set[str] | None) -> bool:
    if not tokens:
        return False
    names = {str(path), raw_path, path.name, str(path.resolve())}
    if branch:
        names.add(branch)
    for token in tokens:
        if token in names:
            return True
        try:
            if Path(token).expanduser().resolve() == path:
                return True
        except OSError:
            continue
    return False


def is_allowed_ignored(rel_path: str) -> bool:
    cleaned = rel_path.rstrip("/")
    if not cleaned:
        return False
    parts = Path(cleaned).parts
    if any(part in ("__pycache__", ".pytest_cache") for part in parts):
        return True
    return Path(cleaned).name.endswith(".pyc")


def is_safe_cargo_target(worktree: Path) -> bool:
    if not (worktree / "Cargo.toml").is_file():
        return False
    target_dir = worktree / "target"
    if target_dir.is_symlink() or not target_dir.is_dir():
        return False
    tag = target_dir / "CACHEDIR.TAG"
    if tag.is_symlink() or not tag.is_file():
        return False
    try:
        with tag.open("rb") as handle:
            head = handle.read(len(CACHEDIR_TAG_SIGNATURE)).decode("utf-8")
    except (OSError, UnicodeDecodeError):
        return False
    if not head.startswith(CACHEDIR_TAG_SIGNATURE):
        return False
    criterion = target_dir / "criterion"
    if criterion.is_symlink() or criterion.exists():
        return False
    return True


def git_dir_of(worktree: Path) -> Path | None:
    proc = run_git(worktree, "rev-parse", "--absolute-git-dir")
    if proc.returncode == 0 and proc.stdout.strip():
        return Path(proc.stdout.strip())
    proc = run_git(worktree, "rev-parse", "--git-dir")
    if proc.returncode != 0 or not proc.stdout.strip():
        return None
    raw = Path(proc.stdout.strip())
    return raw if raw.is_absolute() else (worktree / raw).resolve()


def worktree_age_hours(worktree: Path, git_dir: Path | None, now: float) -> float | None:
    candidates = []
    if git_dir is not None:
        # git_dir/gitdir создаётся при добавлении worktree и не трогается git status,
        # в отличие от каталога git_dir/index.
        candidates.append(git_dir / "gitdir")
        candidates.append(git_dir / "commondir")
    candidates.append(worktree / ".git")
    candidates.append(worktree)
    for candidate in candidates:
        try:
            mtime = candidate.stat().st_mtime
        except OSError:
            continue
        return max(0.0, (now - mtime) / 3600.0)
    return None


def is_ancestor(repo: Path, sha: str, ref: str) -> bool:
    proc = run_git(repo, "merge-base", "--is-ancestor", sha, ref)
    return proc.returncode == 0


def git_cherry_info(repo: Path, base_branch: str, head: str) -> dict[str, Any]:
    proc = run_git(repo, "cherry", base_branch, head)
    if proc.returncode != 0:
        return {"base": base_branch, "checked": False, "patch_equivalent": False, "marks": []}
    lines = [line for line in proc.stdout.splitlines() if line.strip()]
    return {
        "base": base_branch,
        "checked": True,
        "patch_equivalent": bool(lines) and all(line.startswith("-") for line in lines),
        "marks": lines,
    }


def status_info(worktree: Path) -> tuple[list[str], list[str], bool, str | None]:
    dirty_proc = run_git(worktree, "status", "--porcelain=v1", "-z", "--untracked-files=all")
    if dirty_proc.returncode != 0:
        return [], [], False, (dirty_proc.stderr or dirty_proc.stdout).strip() or "git status failed"
    dirty_records = [rec for rec in dirty_proc.stdout.split("\0") if rec]

    ignored_proc = run_git(
        worktree,
        "status",
        "--porcelain=v1",
        "-z",
        "--ignored=matching",
        "--untracked-files=all",
    )
    if ignored_proc.returncode != 0:
        return (
            [],
            [],
            False,
            (ignored_proc.stderr or ignored_proc.stdout).strip() or "git status --ignored failed",
        )

    valuable_ignored: list[str] = []
    truncated = False

    def record_valuable(rel_path: str) -> bool:
        nonlocal truncated
        if len(valuable_ignored) < MAX_VALUABLE_IGNORED:
            valuable_ignored.append(rel_path)
            return True
        truncated = True
        return False

    for rec in ignored_proc.stdout.split("\0"):
        if not rec or not rec.startswith("!! "):
            continue
        path = rec[3:]
        if path.rstrip("/") == "target" and is_safe_cargo_target(worktree):
            continue
        if is_allowed_ignored(path):
            continue
        if path.endswith("/"):
            dir_rel = path.rstrip("/")
            full_dir = worktree / dir_rel
            if full_dir.is_symlink():
                if not record_valuable(dir_rel):
                    break
                continue
            for dirpath, dirnames, filenames in os.walk(full_dir, followlinks=False):
                dirnames.sort()
                filenames.sort()
                for d in list(dirnames):
                    sub_path = Path(dirpath) / d
                    if sub_path.is_symlink():
                        rel = sub_path.relative_to(worktree).as_posix()
                        if not record_valuable(rel):
                            break
                        dirnames.remove(d)
                    elif d in ("__pycache__", ".pytest_cache"):
                        dirnames.remove(d)
                if truncated:
                    break
                for fn in filenames:
                    rel = (Path(dirpath) / fn).relative_to(worktree).as_posix()
                    if not is_allowed_ignored(rel):
                        if not record_valuable(rel):
                            break
                if truncated:
                    break
            if truncated:
                break
        else:
            if not record_valuable(path):
                break

    return dirty_records, valuable_ignored, truncated, None


def active_git_operations(git_dir: Path | None) -> list[str]:
    if git_dir is None or not git_dir.is_dir():
        return []
    return [name for name in GIT_OPERATION_MARKERS if (git_dir / name).exists()]


def evaluate_worktree(
    repo: Path,
    wt: dict[str, Any],
    *,
    is_main: bool,
    managed_root: Path,
    min_age_hours: float,
    now: float,
    origin_refs: list[str],
    base_branch: str,
    merged_prs: list[dict[str, Any]],
    settled_tokens: set[str] | None,
    include_owner_check: bool,
) -> tuple[list[str], dict[str, Any]]:
    raw_path = wt["path"]
    path = Path(raw_path).resolve()
    branch = wt.get("branch")
    head = wt.get("head") or ""
    reasons: list[str] = []
    extra: dict[str, Any] = {
        "path": str(path),
        "branch": branch,
        "head": head,
        "detached": bool(wt.get("detached")),
        "locked": bool(wt.get("locked")),
    }

    if is_main:
        reasons.append("main_worktree")
    if wt.get("bare"):
        reasons.append("bare_worktree")
    if managed_root not in path.parents:
        reasons.append("outside_managed_root")

    if wt.get("detached") or not branch:
        reasons.append("detached" if wt.get("detached") else "unknown_branch")
    elif not branch.startswith("t3/"):
        reasons.append("branch_not_t3")
        if branch.startswith("feat/"):
            reasons.append("integration_branch")

    if not path.is_dir():
        reasons.append("missing_path")
        return reasons, extra

    dirty, valuable_ignored, valuable_ignored_truncated, status_error = status_info(path)
    if status_error:
        reasons.append("status_failed")
        extra["status_error"] = status_error
    else:
        if dirty:
            reasons.append("dirty_worktree")
            extra["dirty_entries"] = len(dirty)
        if valuable_ignored or valuable_ignored_truncated:
            reasons.append("valuable_ignored_files")
            extra["valuable_ignored"] = valuable_ignored
            if valuable_ignored_truncated:
                extra["valuable_ignored_truncated"] = True

    git_dir = git_dir_of(path)
    operations = active_git_operations(git_dir)
    if operations:
        reasons.append("git_operation_in_progress")
        extra["git_operations"] = operations
    if wt.get("locked"):
        reasons.append("locked")
        if wt.get("lock_reason"):
            extra["lock_reason"] = wt.get("lock_reason")

    age_hours = worktree_age_hours(path, git_dir, now)
    if age_hours is None:
        reasons.append("age_unknown")
    else:
        extra["age_hours"] = round(age_hours, 2)
        if age_hours < min_age_hours:
            reasons.append("too_young")

    ancestor_refs = [ref for ref in origin_refs if head and is_ancestor(repo, head, ref)]
    merged_pr = None
    for pr in merged_prs:
        if str(pr.get("headRefOid", "")).lower() == head.lower() and pr.get("baseRefName") in ("dev", "main"):
            merged_pr = pr
            break
    extra["merge_proof"] = {
        "ancestor_of": ancestor_refs,
        "merged_pr": merged_pr.get("number") if merged_pr else None,
        "merged_pr_base": merged_pr.get("baseRefName") if merged_pr else None,
    }
    if not ancestor_refs and merged_pr is None:
        reasons.append("head_not_merged")

    if resolve_ref(repo, f"refs/remotes/{base_branch}"):
        extra["git_cherry"] = git_cherry_info(repo, base_branch, head)
    else:
        extra["git_cherry"] = {"base": base_branch, "checked": False, "patch_equivalent": False, "marks": []}

    owner_settled = matches_settled(path, raw_path, branch, settled_tokens)
    extra["owner_settled"] = owner_settled
    if include_owner_check and not owner_settled:
        reasons.append("owner_settled_unknown")

    return reasons, extra


def atomic_write_json(path: Path, report: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=".worktree-audit.", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="worktree-audit",
        description="Аудит и консервативная очистка временных worktree t3/*",
    )
    parser.add_argument("repo", nargs="?", default=".", help="Путь к целевому git-репозиторию (по умолчанию .)")
    parser.add_argument("--json", action="store_true", help="Вывести JSON-отчёт в stdout")
    parser.add_argument("--apply", action="store_true", help="Удалить безопасных кандидатов (по умолчанию dry-run)")
    parser.add_argument(
        "--managed-root",
        default=str(Path.home() / ".t3" / "worktrees"),
        help="Разрешённый корень временных worktree (по умолчанию $HOME/.t3/worktrees)",
    )
    parser.add_argument(
        "--min-age-hours",
        type=float,
        default=24.0,
        help="Минимальный возраст worktree в часах (по умолчанию 24)",
    )
    parser.add_argument(
        "--settled-threads-json",
        default=None,
        help="JSON-реестр подтверждённых settled worktree/тредов (обязателен для удаления)",
    )
    parser.add_argument(
        "--report-out",
        default=None,
        help="Путь для атомарной записи JSON-отчёта",
    )
    return parser


def run_audit(args: argparse.Namespace) -> tuple[dict[str, Any], int]:
    repo = resolve_repo(Path(args.repo).resolve())
    managed_root = Path(args.managed_root).expanduser().resolve()
    settled_path = Path(args.settled_threads_json).expanduser() if args.settled_threads_json else None
    settled_tokens = load_settled_tokens(settled_path)

    origin_refs = [
        ref
        for ref in ("origin/dev", "origin/main")
        if resolve_ref(repo, f"refs/remotes/{ref}")
    ]
    if "origin/dev" in origin_refs:
        base_branch = "origin/dev"
    else:
        base_branch = "origin/main"

    merged_prs = load_merged_prs(repo)
    worktrees = list_worktrees(repo)
    now = time.time()
    candidates: list[dict[str, Any]] = []
    skipped: list[dict[str, Any]] = []
    errors: list[str] = []

    for idx, wt in enumerate(worktrees):
        reasons, extra = evaluate_worktree(
            repo,
            wt,
            is_main=(idx == 0),
            managed_root=managed_root,
            min_age_hours=args.min_age_hours,
            now=now,
            origin_refs=origin_refs,
            base_branch=base_branch,
            merged_prs=merged_prs,
            settled_tokens=settled_tokens,
            include_owner_check=args.apply,
        )
        if reasons:
            entry = dict(extra)
            entry["reasons"] = reasons
            skipped.append(entry)
        else:
            entry = dict(extra)
            entry["action"] = "dry_run"
            candidates.append(entry)

    removed = 0
    if args.apply and candidates:
        final_candidates: list[dict[str, Any]] = []
        for candidate in candidates:
            cand_path = Path(candidate["path"])
            fresh_worktrees = list_worktrees(repo)
            fresh_wt = None
            fresh_idx = -1
            for idx, wt in enumerate(fresh_worktrees):
                if Path(wt["path"]).resolve() == cand_path:
                    fresh_wt = wt
                    fresh_idx = idx
                    break
            if fresh_wt is None:
                err = f"{cand_path}: worktree исчез перед удалением"
                errors.append(err)
                blocked = dict(candidate)
                blocked["reasons"] = ["missing_path"]
                blocked.pop("action", None)
                skipped.append(blocked)
                continue
            reasons, extra = evaluate_worktree(
                repo,
                fresh_wt,
                is_main=(fresh_idx == 0),
                managed_root=managed_root,
                min_age_hours=args.min_age_hours,
                now=time.time(),
                origin_refs=origin_refs,
                base_branch=base_branch,
                merged_prs=merged_prs,
                settled_tokens=settled_tokens,
                include_owner_check=True,
            )
            if reasons:
                blocked = dict(extra)
                blocked["reasons"] = reasons
                skipped.append(blocked)
                continue
            proc = subprocess.run(
                ["git", "-C", str(repo), "worktree", "remove", str(cand_path)],
                capture_output=True,
                text=True,
            )
            candidate = dict(extra)
            if proc.returncode != 0:
                message = (proc.stderr or proc.stdout).strip() or "git worktree remove failed"
                errors.append(f"{cand_path}: {message}")
                candidate["action"] = "failed"
                candidate["error"] = message
            else:
                candidate["action"] = "removed"
                removed += 1
            final_candidates.append(candidate)
        candidates = final_candidates

    report = {
        "repo": str(repo),
        "base_branch": base_branch,
        "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "candidates": candidates,
        "skipped": skipped,
        "errors": errors,
        "summary": {
            "mode": "apply" if args.apply else "dry_run",
            "total_worktrees": len(worktrees),
            "candidates": len(candidates),
            "skipped": len(skipped),
            "removed": removed,
            "errors": len(errors),
        },
    }
    if args.report_out:
        atomic_write_json(Path(args.report_out).expanduser(), report)
    return report, (1 if errors else 0)


def print_human(report: dict[str, Any]) -> None:
    summary = report["summary"]
    mode = "apply" if summary["mode"] == "apply" else "dry-run"
    print(f"Worktree audit ({mode}) repo={report['repo']} base={report['base_branch']}")
    print(f"Candidates ({len(report['candidates'])}):")
    for item in report["candidates"]:
        proof = item.get("merge_proof", {})
        reasons = ", ".join(proof.get("ancestor_of", []))
        if proof.get("merged_pr") is not None:
            reasons = f"{reasons}, PR #{proof['merged_pr']}" if reasons else f"PR #{proof['merged_pr']}"
        cherry = item.get("git_cherry", {})
        cherry_note = "cherry-equivalent" if cherry.get("patch_equivalent") else "cherry-no"
        print(
            f"  {item['path']} ({item.get('branch')} @ {str(item.get('head', ''))[:8]} — "
            f"{reasons or 'merged'}, {cherry_note}, age={item.get('age_hours')}h, "
            f"owner_settled={item.get('owner_settled')}, action={item.get('action')})"
        )
    print(f"Skipped ({len(report['skipped'])}):")
    for item in report["skipped"]:
        print(
            f"  {item.get('path')} ({item.get('branch') or 'DETACHED'} @ "
            f"{str(item.get('head', ''))[:8]}): {', '.join(item.get('reasons', []))}"
        )
    if report["errors"]:
        print(f"Errors ({len(report['errors'])}):")
        for err in report["errors"]:
            print(f"  {err}")


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.min_age_hours < 0:
        print("ERROR: --min-age-hours не может быть отрицательным", file=sys.stderr)
        return 2
    try:
        report, code = run_audit(args)
    except (RuntimeError, ValueError, OSError, json.JSONDecodeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print_human(report)
    return code


if __name__ == "__main__":
    sys.exit(main())
