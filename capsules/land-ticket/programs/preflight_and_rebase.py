#!/usr/bin/env python3
"""Шаг 1 капсулы land-ticket: preflight-проверка чистоты worktree, границ edge-case-hunter и rebase тикета."""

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


def check_hunter_isolation(hunter_wt_raw: str, hunter_test_file_raw: str) -> None:
    """Проверяет, что edge-case-hunter не изменил прод-код и существующие тесты."""
    hunter_wt_s = (hunter_wt_raw or "").strip()
    expected_file = (hunter_test_file_raw or "").strip().lstrip("./")
    if not hunter_wt_s:
        return

    hunter_wt = str(Path(hunter_wt_s).resolve())
    if not Path(hunter_wt).is_dir():
        raise RuntimeError(f"hunter_worktree не существует: {hunter_wt}")

    # Проверяем, что hunter не оставил модификаций tracked-файлов и лишних untracked-файлов
    status = run_git(hunter_wt, ["status", "--porcelain", "-uall"]).stdout.splitlines()
    violations: list[str] = []
    for line in status:
        if not line.strip():
            continue
        code = line[:2]
        path = line[3:].strip().strip('"').lstrip("./")
        if expected_file and code in ("??", "A ") and path == expected_file:
            continue
        violations.append(line)

    if violations:
        allowed_hint = f" (разрешён только новый файл '{expected_file}')" if expected_file else " (ожидалось чистое дерево)"
        raise RuntimeError(
            f"Нарушена изоляция edge-case-hunter в {hunter_wt}{allowed_hint}. "
            f"Обнаружены недопустимые изменения:\n" + "\n".join(violations)
        )


def normalize_effort_branch(raw_branch: str, merge_mode: str, git_cwd: str) -> str:
    """Нормализует и проверяет имя ветки усилия."""
    raw = (raw_branch or "").strip()
    if not raw:
        raise RuntimeError("effort_branch не задан")
    if raw.startswith("refs/"):
        raise RuntimeError(f"effort_branch не должен начинаться с 'refs/': '{raw}'")

    if raw.startswith("origin/"):
        if merge_mode == "local_ff":
            raise RuntimeError(
                f"В режиме local_ff effort_branch не должен начинаться с 'origin/': '{raw}'"
            )
        branch = raw[len("origin/"):]
        if not branch:
            raise RuntimeError(f"Некорректный effort_branch: '{raw}'")
        if branch.startswith("origin/"):
            raise RuntimeError(
                f"В effort_branch допускается только одиночный префикс 'origin/': '{raw}'"
            )
        if branch.startswith("refs/"):
            raise RuntimeError(f"effort_branch не должен содержать префикс 'refs/': '{raw}'")
    else:
        branch = raw

    if branch.startswith("-"):
        raise RuntimeError(f"Некорректное имя ветки effort_branch: '{raw}'")

    chk = run_git(git_cwd, ["check-ref-format", "--branch", branch], check=False)
    if chk.returncode != 0:
        diag = (chk.stderr or chk.stdout).strip() or "git check-ref-format failed"
        raise RuntimeError(f"Некорректное имя ветки effort_branch '{raw}': {diag}")

    return branch


def fetch_local_effort_base(
    effort_wt_raw: str,
    effort_wt: str,
    effort_branch: str,
    ticket_wt: str,
    merge_mode: str,
) -> tuple[str, str]:
    """Проверяет локальный effort_worktree и подтягивает его HEAD в ticket_worktree."""
    if not effort_wt_raw:
        raise RuntimeError(f"effort_worktree обязателен в режиме {merge_mode}")
    if not Path(effort_wt).is_dir():
        raise RuntimeError(f"effort_worktree не существует: {effort_wt}")
    effort_status = run_git(effort_wt, ["status", "--porcelain"]).stdout.strip()
    if effort_status:
        raise RuntimeError(f"effort_worktree ({effort_wt}) содержит незакоммиченные изменения:\n{effort_status}")

    current_effort_branch = run_git(effort_wt, ["rev-parse", "--abbrev-ref", "HEAD"]).stdout.strip()
    if current_effort_branch != effort_branch:
        raise RuntimeError(
            f"effort_worktree ({effort_wt}) находится на ветке '{current_effort_branch}', "
            f"ожидалась '{effort_branch}'"
        )

    effort_head_before = run_git(effort_wt, ["rev-parse", "HEAD"]).stdout.strip()
    # Подтягиваем точный коммит effort_head_before во временный worktree без переписывания локальных веток
    run_git(ticket_wt, ["fetch", effort_wt, effort_head_before])
    fetched_head = run_git(ticket_wt, ["rev-parse", "FETCH_HEAD"]).stdout.strip()
    return effort_head_before, fetched_head


def main() -> int:
    input_path = sys.argv[1] if len(sys.argv) > 1 else os.environ["SKILLCACHE_INPUT"]
    with open(input_path, "r", encoding="utf-8") as f:
        inp = json.load(f)

    merge_mode = (inp.get("merge_mode") or "local_ff").strip()
    if merge_mode not in ("local_ff", "pr_ready"):
        raise RuntimeError(f"Неизвестный merge_mode='{merge_mode}' (ожидалось 'local_ff' или 'pr_ready')")

    ticket_wt_raw = (inp.get("ticket_worktree") or "").strip()
    if not ticket_wt_raw:
        raise RuntimeError("ticket_worktree не задан")
    ticket_wt = str(Path(ticket_wt_raw).resolve())

    effort_wt_raw = (inp.get("effort_worktree") or "").strip()
    effort_wt = str(Path(effort_wt_raw).resolve()) if effort_wt_raw else ""

    if effort_wt and effort_wt == ticket_wt:
        raise RuntimeError("effort_worktree и ticket_worktree не должны совпадать")

    hunter_wt = inp.get("hunter_worktree") or ""
    hunter_test_file = (inp.get("hunter_test_file") or "").strip().lstrip("./")

    check_hunter_isolation(hunter_wt, hunter_test_file)

    if not Path(ticket_wt).is_dir():
        raise RuntimeError(f"ticket_worktree не существует: {ticket_wt}")
    ticket_status = run_git(ticket_wt, ["status", "--porcelain"]).stdout.strip()
    if ticket_status:
        raise RuntimeError(f"ticket_worktree ({ticket_wt}) содержит незакоммиченные изменения:\n{ticket_status}")

    effort_branch = normalize_effort_branch(str(inp.get("effort_branch") or ""), merge_mode, ticket_wt)

    if merge_mode == "local_ff":
        effort_head_before, fetched_head = fetch_local_effort_base(
            effort_wt_raw, effort_wt, effort_branch, ticket_wt, merge_mode
        )
    else:
        origin_proc = run_git(ticket_wt, ["remote", "get-url", "origin"], check=False)
        if origin_proc.returncode == 0 and origin_proc.stdout.strip():
            # --refmap= запрещает обновлять refs/remotes/origin/* и исключает гонку lock-файлов
            run_git(ticket_wt, ["fetch", "--no-tags", "--refmap=", "origin", f"refs/heads/{effort_branch}"])
            fetched_head = run_git(ticket_wt, ["rev-parse", "FETCH_HEAD"]).stdout.strip()
            effort_head_before = fetched_head
        else:
            if not effort_wt_raw:
                raise RuntimeError(
                    "Невозможно получить базовую ветку в режиме pr_ready: "
                    "нет origin и не задан effort_worktree"
                )
            effort_head_before, fetched_head = fetch_local_effort_base(
                effort_wt_raw, effort_wt, effort_branch, ticket_wt, merge_mode
            )

    ticket_branch = run_git(ticket_wt, ["rev-parse", "--abbrev-ref", "HEAD"]).stdout.strip()

    # Если ticket уже потомок effort_head_before — rebase не требуется
    anc = run_git(ticket_wt, ["merge-base", "--is-ancestor", fetched_head, "HEAD"], check=False)
    if anc.returncode != 0:
        rb = run_git(ticket_wt, ["rebase", fetched_head], check=False)
        if rb.returncode != 0:
            conflict_diag = (rb.stderr or rb.stdout).strip()
            run_git(ticket_wt, ["rebase", "--abort"], check=False)
            raise RuntimeError(
                f"Конфликт при rebase {ticket_wt} поверх {effort_branch} ({effort_head_before[:10]}). "
                f"Выполнен git rebase --abort. Диагностика:\n{conflict_diag}"
            )

    rebased_head = run_git(ticket_wt, ["rev-parse", "HEAD"]).stdout.strip()
    commits_raw = run_git(ticket_wt, ["rev-list", "--count", f"{fetched_head}..{rebased_head}"]).stdout.strip()
    commits_count = int(commits_raw)

    if hunter_test_file:
        # Проверяем, что файл edge-case-hunter добавлен в дифф тикета как новый (не перезаписывает существующий файл из базы)
        existed_in_base = run_git(
            ticket_wt, ["cat-file", "-e", f"{fetched_head}:{hunter_test_file}"], check=False
        )
        if existed_in_base.returncode == 0:
            raise RuntimeError(
                f"hunter_test_file '{hunter_test_file}' уже существовал в базовой ветке {effort_branch}; "
                "edge-case-hunter должен писать в один новый отдельный тестовый файл"
            )

    print(
        json.dumps(
            {
                "ticket_branch": ticket_branch,
                "rebased_head": rebased_head,
                "effort_head_before": effort_head_before,
                "commits_count": commits_count,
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
