#!/usr/bin/env python3
"""Шаг 2 капсулы land-ticket: обязательный запуск полной команды проверок без silent skip."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

SKIP_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("pytest skipped", re.compile(r"\b([1-9]\d*)\s+skipped\b")),
    ("unittest skipped", re.compile(r"\bskipped=([1-9]\d*)\b")),
    ("go test SKIP", re.compile(r"^---\s+SKIP:\s+(\S+)", re.MULTILINE)),
    ("SKIPPED marker", re.compile(r"(?:^|\s)SKIPPED(?:\s*(?:\[\s*\d+%?\]|\(|:)|$)", re.MULTILINE)),
)


def detect_go_test_json_skips(output: str) -> list[str]:
    """Разбирает строки `go test -json` и находит события Action='skip' уровня теста (с полем Test).

    Пакетные служебные события Action='skip' без поля Test (например, `[no test files]`)
    не считаются пропущенным тестом и намеренно игнорируются.
    """
    hits: list[str] = []
    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line.startswith("{") or not line.endswith("}"):
            continue
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(event, dict):
            continue
        if event.get("Action") == "skip":
            test_name = event.get("Test")
            if isinstance(test_name, str) and test_name.strip():
                pkg = event.get("Package")
                label = f"{pkg}/{test_name}" if isinstance(pkg, str) and pkg.strip() else test_name
                hits.append(f"go test -json skip: {label}")
    return hits


def detect_skipped_tests(output: str) -> list[str]:
    hits: list[str] = []
    for label, pattern in SKIP_PATTERNS:
        m = pattern.search(output)
        if m:
            hits.append(f"{label}: {m.group(0).strip()}")
    hits.extend(detect_go_test_json_skips(output))
    return hits


def main() -> int:
    input_path = sys.argv[1] if len(sys.argv) > 1 else os.environ["SKILLCACHE_INPUT"]
    with open(input_path, "r", encoding="utf-8") as f:
        inp = json.load(f)

    ticket_wt = str(Path(inp["ticket_worktree"]).resolve())
    check_command = (inp.get("check_command") or "").strip()
    forbid_skipped = bool(inp.get("forbid_skipped", True))

    if not check_command:
        print(
            "check_command обязателен и не может быть пустым: укажи полную команду проверок репо (например, 'make check').",
            file=sys.stderr,
        )
        return 1

    start = time.monotonic()
    proc = subprocess.run(
        ["bash", "-lc", check_command],
        cwd=ticket_wt,
        capture_output=True,
        text=True,
    )
    elapsed = round(time.monotonic() - start, 3)

    if proc.returncode != 0:
        msg = [f"Команда проверки '{check_command}' завершилась с кодом {proc.returncode} за {elapsed}s."]
        if proc.stdout.strip():
            msg.append(f"stdout (tail):\n{proc.stdout.strip()[-2500:]}")
        if proc.stderr.strip():
            msg.append(f"stderr (tail):\n{proc.stderr.strip()[-2500:]}")
        print("\n".join(msg), file=sys.stderr)
        return 1

    combined = f"{proc.stdout}\n{proc.stderr}"
    if forbid_skipped:
        skipped = detect_skipped_tests(combined)
        if skipped:
            msg = [
                f"Команда проверки '{check_command}' завершилась с пропущенными тестами (silent skip запрещён): "
                + "; ".join(skipped),
            ]
            if proc.stdout.strip():
                msg.append(f"stdout (tail):\n{proc.stdout.strip()[-2000:]}")
            print("\n".join(msg), file=sys.stderr)
            return 1

    print(json.dumps({"checks_passed": True, "check_duration_sec": elapsed}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        print(str(exc), file=sys.stderr)
        sys.exit(1)
