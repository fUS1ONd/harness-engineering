#!/usr/bin/env python3
"""Верификация (V) капсулы land-ticket: проверяет постусловия для local_ff и pr_ready."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path


def run_git(cwd: str, args: list[str]) -> str:
    proc = subprocess.run(["git", "-C", cwd, *args], capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(
            f"git -C {cwd} {' '.join(args)} failed (code {proc.returncode}):\n"
            f"{proc.stderr.strip() or proc.stdout.strip()}"
        )
    return proc.stdout.strip()


def main() -> int:
    input_path = sys.argv[1] if len(sys.argv) > 1 else os.environ["SKILLCACHE_INPUT"]
    with open(input_path, "r", encoding="utf-8") as f:
        inp = json.load(f)

    ticket_wt = str(Path(inp["ticket_worktree"]).resolve())
    merged_head = inp["merged_head"]
    rebased_head = inp["rebased_head"]
    merge_mode = (inp.get("merge_mode") or "local_ff").strip()
    cleanup = bool(inp.get("cleanup", True))

    if merge_mode not in ("local_ff", "pr_ready"):
        raise RuntimeError(f"Неизвестный merge_mode='{merge_mode}' (ожидалось 'local_ff' или 'pr_ready')")

    if merge_mode == "pr_ready":
        head = run_git(ticket_wt, ["rev-parse", "HEAD"])
        if head != rebased_head:
            raise RuntimeError(
                f"HEAD изменился относительно rebased_head. Повтори land-ticket с начала. "
                f"(ticket_worktree={ticket_wt}, HEAD={head}, rebased_head={rebased_head})"
            )
        if head != merged_head:
            raise RuntimeError(f"HEAD ticket_worktree={head}, ожидался {merged_head}")
        tracked_dirty = [
            line for line in run_git(ticket_wt, ["status", "--porcelain"]).splitlines()
            if line and not line.startswith("?? ")
        ]
        if tracked_dirty:
            raise RuntimeError("ticket_worktree содержит незакоммиченные правки tracked-файлов:\n" + "\n".join(tracked_dirty))
        print(json.dumps({"verified": True}, ensure_ascii=False))
        return 0

    effort_wt_raw = (inp.get("effort_worktree") or "").strip()
    if not effort_wt_raw:
        raise RuntimeError("effort_worktree обязателен в режиме local_ff")
    effort_wt = str(Path(effort_wt_raw).resolve())
    effort_branch = inp["effort_branch"]

    if Path(ticket_wt).is_dir():
        ticket_head = run_git(ticket_wt, ["rev-parse", "HEAD"])
        if ticket_head != rebased_head:
            raise RuntimeError(
                f"HEAD изменился относительно rebased_head. Повтори land-ticket с начала. "
                f"(ticket_worktree={ticket_wt}, HEAD={ticket_head}, rebased_head={rebased_head})"
            )

    branch = run_git(effort_wt, ["rev-parse", "--abbrev-ref", "HEAD"])
    if branch != effort_branch:
        raise RuntimeError(f"Ветка effort_worktree='{branch}', ожидалась '{effort_branch}'")

    head = run_git(effort_wt, ["rev-parse", "HEAD"])
    if head != merged_head:
        raise RuntimeError(f"HEAD effort_worktree={head}, ожидался {merged_head}")

    status = run_git(effort_wt, ["status", "--porcelain"])
    if status:
        raise RuntimeError(f"effort_worktree грязный после merge:\n{status}")

    if cleanup:
        wt_list = run_git(effort_wt, ["worktree", "list", "--porcelain"])
        for line in wt_list.splitlines():
            if line.startswith("worktree "):
                wt_path = str(Path(line[len("worktree "):]).resolve())
                if wt_path == ticket_wt:
                    raise RuntimeError(f"ticket_worktree всё ещё числится в git worktree list: {ticket_wt}")

    print(json.dumps({"verified": True}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        print(str(exc), file=sys.stderr)
        sys.exit(1)
