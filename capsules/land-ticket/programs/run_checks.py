#!/usr/bin/env python3
"""Шаг 2 капсулы land-ticket: обязательный запуск полной команды проверок без silent skip."""

from __future__ import annotations

import json
import os
import re
import shlex
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import urlparse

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


def normalize_git_remote(url: str) -> str | None:
    """Приводит https/ssh/scp-подобный URL git remote к виду owner/repo в нижнем регистре."""
    raw = (url or "").strip()
    if not raw:
        return None
    if "://" in raw:
        path = urlparse(raw).path
    elif raw.startswith("git@") or ":" in raw:
        path = raw.split(":", 1)[1]
    else:
        path = raw
    path = path.strip().strip("/")
    if path.endswith(".git"):
        path = path[:-4]
    parts = [part for part in path.split("/") if part]
    if len(parts) < 2:
        return None
    return "/".join(parts[-2:]).lower()


def get_origin_repo(ticket_wt: str) -> str | None:
    proc = subprocess.run(
        ["git", "-C", ticket_wt, "remote", "get-url", "origin"],
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        return None
    return normalize_git_remote(proc.stdout)


def load_land_checks_policy() -> dict[str, str]:
    env_path = os.environ.get("ORCHESTRATION_POLICY_PATH")
    policy_path = Path(env_path) if env_path else Path(__file__).resolve().parents[3] / "orchestration-policy.json"
    if not policy_path.is_file():
        return {}
    data = json.loads(policy_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        return {}
    raw = data.get("land_checks")
    if not isinstance(raw, dict):
        return {}
    normalized: dict[str, str] = {}
    for key, value in raw.items():
        if not isinstance(key, str) or not isinstance(value, str):
            continue
        repo = normalize_git_remote(key)
        command = value.strip()
        if repo and command:
            normalized[repo] = command
    return normalized


def resolve_check_command(
    ticket_wt: str,
    check_command: str,
    effort_head_before: str,
) -> tuple[str, dict[str, str]]:
    """Возвращает итоговую команду и дополнительные env-переменные."""
    if check_command:
        return check_command, {}
    repo = get_origin_repo(ticket_wt)
    presets = load_land_checks_policy()
    preset = presets.get(repo, "") if repo else ""
    if not preset:
        raise RuntimeError(
            f"Не задан check_command и не найден пресет land_checks для {repo or '<unknown>'}",
        )
    base = effort_head_before.strip()
    base_arg = shlex.quote(base) if base else ""
    command = f"{preset} BASE={base_arg}"
    extra_env = {"BASE": base} if base else {}
    return command, extra_env


def ensure_toolchain_path(env: dict[str, str]) -> None:
    """Дописывает существующие каталоги тулчейнов в конец PATH, не перекрывая overrides."""
    current = [p for p in env.get("PATH", "").split(os.pathsep) if p]
    seen = {os.path.normpath(p) for p in current}
    gopath = env.get("GOPATH") or os.environ.get("GOPATH") or str(Path.home() / "go")
    candidates = (
        Path("/usr/local/go/bin"),
        Path(gopath) / "bin",
        Path.home() / ".cargo" / "bin",
        Path.home() / ".local" / "bin",
    )
    for candidate in candidates:
        cand_str = str(candidate)
        norm = os.path.normpath(cand_str)
        if candidate.is_dir() and norm not in seen:
            current.append(cand_str)
            seen.add(norm)
    env["PATH"] = os.pathsep.join(current)


def main() -> int:
    input_path = sys.argv[1] if len(sys.argv) > 1 else os.environ["SKILLCACHE_INPUT"]
    with open(input_path, "r", encoding="utf-8") as f:
        inp = json.load(f)

    ticket_wt = str(Path(inp["ticket_worktree"]).resolve())
    check_command = (inp.get("check_command") or "").strip()
    forbid_skipped = bool(inp.get("forbid_skipped", True))
    effort_head_before = str(inp.get("effort_head_before") or "")

    check_command, extra_env = resolve_check_command(ticket_wt, check_command, effort_head_before)
    env = os.environ.copy()
    env.update(extra_env)
    ensure_toolchain_path(env)

    start = time.monotonic()
    proc = subprocess.run(
        ["bash", "-c", check_command],
        cwd=ticket_wt,
        env=env,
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
