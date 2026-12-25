#!/usr/bin/env python3
"""Шаг 3 капсулы land-ticket: локальный ff-only merge + cleanup (local_ff) или пропуск для PR (pr_ready)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path


def run_git(cwd: str, args: list[str], check: bool = True) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        ["git", "-C", cwd, *args],
        capture_output=True,
        text=True,
    )
    if check and proc.returncode != 0:
        raise RuntimeError(
            f"git -C {cwd} {' '.join(args)} failed (code {proc.returncode}):\n"
            f"{proc.stderr.strip() or proc.stdout.strip()}"
        )
    return proc


def main() -> int:
    input_path = sys.argv[1] if len(sys.argv) > 1 else os.environ["SKILLCACHE_INPUT"]
    with open(input_path, "r", encoding="utf-8") as f:
        inp = json.load(f)

    ticket_wt = str(Path(inp["ticket_worktree"]).resolve())
    ticket_branch = inp["ticket_branch"]
    rebased_head = inp["rebased_head"]
    merge_mode = (inp.get("merge_mode") or "local_ff").strip()
    cleanup = bool(inp.get("cleanup", True))

    if merge_mode not in ("local_ff", "pr_ready"):
        raise RuntimeError(f"Неизвестный merge_mode='{merge_mode}' (ожидалось 'local_ff' или 'pr_ready')")

    ticket_head = run_git(ticket_wt, ["rev-parse", "HEAD"]).stdout.strip()
    if ticket_head != rebased_head:
        raise RuntimeError(
            f"HEAD изменился относительно rebased_head. Повтори land-ticket с начала. "
            f"(ticket_worktree={ticket_wt}, HEAD={ticket_head}, rebased_head={rebased_head})"
        )

    if merge_mode == "pr_ready":
        print(
            json.dumps(
                {
                    "merged_head": rebased_head,
                    "worktree_removed": False,
                    "branch_deleted": False,
                },
                ensure_ascii=False,
            )
        )
        return 0

    effort_wt_raw = (inp.get("effort_worktree") or "").strip()
    if not effort_wt_raw:
        raise RuntimeError("effort_worktree обязателен в режиме local_ff")
    effort_wt = str(Path(effort_wt_raw).resolve())
    effort_branch = inp["effort_branch"]

    current_branch = run_git(effort_wt, ["rev-parse", "--abbrev-ref", "HEAD"]).stdout.strip()
    if current_branch != effort_branch:
        raise RuntimeError(
            f"effort_worktree ({effort_wt}) на ветке '{current_branch}', ожидалась '{effort_branch}'"
        )

    run_git(effort_wt, ["fetch", ticket_wt, rebased_head])
    run_git(effort_wt, ["merge", "--ff-only", "FETCH_HEAD"])

    merged_head = run_git(effort_wt, ["rev-parse", "HEAD"]).stdout.strip()
    if merged_head != rebased_head:
        raise RuntimeError(f"Ожидался HEAD={rebased_head}, после merge получен {merged_head}")

    worktree_removed = False
    branch_deleted = False

    if cleanup:
        # Удаляем без принудительного флага: незакоммиченные или неотслеживаемые файлы оставляют worktree на месте с диагностикой.
        run_git(effort_wt, ["worktree", "remove", ticket_wt])
        worktree_removed = True

        # Удаляем временную ветку только если она не совпадает с effort_branch/main/dev и уже влита в HEAD
        protected = {effort_branch, "main", "master", "dev", "HEAD"}
        if ticket_branch and ticket_branch not in protected:
            ref_exists = run_git(
                effort_wt, ["show-ref", "--verify", "--quiet", f"refs/heads/{ticket_branch}"], check=False
            )
            if ref_exists.returncode == 0:
                is_anc = run_git(
                    effort_wt, ["merge-base", "--is-ancestor", ticket_branch, merged_head], check=False
                )
                if is_anc.returncode == 0:
                    run_git(effort_wt, ["branch", "-d", ticket_branch])
                    branch_deleted = True

    print(
        json.dumps(
            {
                "merged_head": merged_head,
                "worktree_removed": worktree_removed,
                "branch_deleted": branch_deleted,
            },
            ensure_ascii=False,
        )
    )
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        print(str(exc), file=sys.stderr)
        sys.exit(1)
