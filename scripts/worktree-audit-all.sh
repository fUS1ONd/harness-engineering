#!/usr/bin/env bash
# Ежедневный read-only аудит временных worktree по всем 5 целевым репозиториям.
# Формирует единый worktree-audit.json, совместимый с scripts/orchestration-preflight.py.
set -euo pipefail

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
exec python3 - "$script_dir/worktree_audit.py" "$@" <<'PY'
import argparse
import json
import os
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_REPOS = [
    "/root/rumap",
    "/root/rumap-core",
    "/root/rumap-node",
    "/root/rumap-android",
    "/root/harness-engineering",
]


def atomic_write_json(path: Path, report: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=".worktree-audit-all.", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def main() -> int:
    audit_script = sys.argv[1]
    state_home = Path(os.environ.get("XDG_STATE_HOME", str(Path.home() / ".local" / "state")))
    default_out = state_home / "harness-engineering" / "worktree-audit.json"

    parser = argparse.ArgumentParser(prog="worktree-audit-all")
    parser.add_argument("--report-out", default=str(default_out))
    parser.add_argument("--repos", nargs="*", default=DEFAULT_REPOS)
    parser.add_argument("--min-age-hours", type=float, default=24.0)
    parser.add_argument("--no-gh", action="store_true")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(sys.argv[2:])

    env = dict(os.environ)
    if args.no_gh:
        env["WORKTREE_AUDIT_NO_GH"] = "1"

    all_candidates = []
    all_skipped = []
    all_errors = []
    repos_map = {}
    total_worktrees = 0

    for repo in args.repos:
        repo_path = Path(repo)
        if not repo_path.is_dir():
            err = f"{repo}: каталог репозитория не найден"
            all_errors.append(err)
            repos_map[repo] = {"error": err}
            continue
        proc = subprocess.run(
            [
                sys.executable,
                audit_script,
                repo,
                "--json",
                "--min-age-hours",
                str(args.min_age_hours),
            ],
            capture_output=True,
            text=True,
            env=env,
        )
        if proc.returncode not in (0, 1) or not proc.stdout.strip():
            err = f"{repo}: {(proc.stderr or proc.stdout).strip() or f'exit {proc.returncode}'}"
            all_errors.append(err)
            repos_map[repo] = {"error": err}
            continue
        try:
            data = json.loads(proc.stdout)
        except json.JSONDecodeError as exc:
            err = f"{repo}: некорректный JSON: {exc}"
            all_errors.append(err)
            repos_map[repo] = {"error": err}
            continue

        for item in data.get("candidates", []):
            row = dict(item)
            row["repo"] = data.get("repo", repo)
            all_candidates.append(row)
        for item in data.get("skipped", []):
            row = dict(item)
            row["repo"] = data.get("repo", repo)
            all_skipped.append(row)
        for err in data.get("errors", []):
            all_errors.append(f"{repo}: {err}")
        summary = data.get("summary", {})
        total_worktrees += int(summary.get("total_worktrees", 0))
        repos_map[data.get("repo", repo)] = {
            "base_branch": data.get("base_branch"),
            "summary": summary,
        }

    report = {
        "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "candidates": all_candidates,
        "skipped": all_skipped,
        "errors": all_errors,
        "repos": repos_map,
        "summary": {
            "mode": "dry_run",
            "repos": len(args.repos),
            "total_worktrees": total_worktrees,
            "candidates": len(all_candidates),
            "skipped": len(all_skipped),
            "removed": 0,
            "errors": len(all_errors),
        },
    }
    atomic_write_json(Path(args.report_out).expanduser(), report)
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print(
            f"worktree-audit-all repos={len(args.repos)} total={total_worktrees} "
            f"candidates={len(all_candidates)} skipped={len(all_skipped)} errors={len(all_errors)}"
        )
    return 1 if all_errors else 0


if __name__ == "__main__":
    sys.exit(main())
PY
