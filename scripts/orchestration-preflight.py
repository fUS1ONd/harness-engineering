#!/usr/bin/env python3
"""Preflight-проверка окружения оркестрации перед запуском первой волны.

Проверяет:
  1. Свежесть основного клона harness-engineering относительно origin/main и наличие
     обязательных капсул (land-ticket с merge_mode, forbid_skipped, hunter_worktree).
  2. Наличие всех required_skills из orchestration-policy.json как валидных SKILL.md
     в обоих каталогах провайдеров.
  3. (Опционально --repo-dir) отсутствие запрещённых устаревших лимитов параллельности
     в AGENTS.md целевого репозитория.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any


SCRIPT_REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_HARNESS_DIR = Path("/root/harness-engineering")
DEFAULT_SKILLS_DIRS = (
    "/root/.gemini/config/skills",
    "/root/.agents/skills",
)
LAND_TICKET_REQUIRED_BINDINGS = ("merge_mode", "forbid_skipped", "hunter_worktree")


def run_git(cwd: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(cwd), *args],
        capture_output=True,
        text=True,
    )


def load_policy(harness_dir: Path, policy_arg: str | None) -> tuple[dict[str, Any], Path]:
    if policy_arg:
        policy_path = Path(policy_arg).resolve()
    elif (harness_dir / "orchestration-policy.json").is_file():
        policy_path = (harness_dir / "orchestration-policy.json").resolve()
    else:
        policy_path = (SCRIPT_REPO_ROOT / "orchestration-policy.json").resolve()

    if not policy_path.is_file():
        raise FileNotFoundError(f"Не найден файл политики: {policy_path}")

    with policy_path.open("r", encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, dict):
        raise ValueError(f"Файл политики должен содержать JSON-объект: {policy_path}")
    validate_policy_schema(data, policy_path)
    return data, policy_path


def validate_policy_schema(data: dict[str, Any], policy_path: Path) -> None:
    if "land_checks" in data:
        land_checks = data["land_checks"]
        if not isinstance(land_checks, dict):
            raise ValueError(f"{policy_path}: land_checks должен быть объектом str -> non-empty str")
        for key, value in land_checks.items():
            if (
                not isinstance(key, str)
                or not key.strip()
                or not isinstance(value, str)
                or not value.strip()
            ):
                raise ValueError(
                    f"{policy_path}: land_checks[{key!r}] должен быть непустой строкой (str -> non-empty str)"
                )


def check_harness_freshness(harness_dir: Path, skip_fetch: bool) -> dict[str, Any]:
    if not harness_dir.is_dir():
        return {
            "name": "harness_freshness",
            "status": "FAIL",
            "details": f"Каталог harness-dir не найден: {harness_dir}",
        }

    inside = run_git(harness_dir, "rev-parse", "--is-inside-work-tree")
    if inside.returncode != 0 or inside.stdout.strip() != "true":
        return {
            "name": "harness_freshness",
            "status": "FAIL",
            "details": f"{harness_dir} не является git-репозиторием",
        }

    if not skip_fetch:
        fetched = run_git(harness_dir, "fetch", "origin", "main")
        if fetched.returncode != 0:
            err = (fetched.stderr or fetched.stdout).strip()
            return {
                "name": "harness_freshness",
                "status": "FAIL",
                "details": f"Не удалось выполнить git fetch origin main: {err}",
            }

    head = run_git(harness_dir, "rev-parse", "HEAD")
    origin_main = run_git(harness_dir, "rev-parse", "origin/main")
    if head.returncode != 0 or origin_main.returncode != 0:
        return {
            "name": "harness_freshness",
            "status": "FAIL",
            "details": "Не удалось разрешить HEAD или origin/main",
        }

    behind_proc = run_git(harness_dir, "rev-list", "--count", "HEAD..origin/main")
    if behind_proc.returncode != 0:
        return {
            "name": "harness_freshness",
            "status": "FAIL",
            "details": f"Ошибка git rev-list: {(behind_proc.stderr or behind_proc.stdout).strip()}",
        }

    behind = int(behind_proc.stdout.strip())
    head_sha = head.stdout.strip()[:12]
    origin_sha = origin_main.stdout.strip()[:12]
    if behind > 0:
        return {
            "name": "harness_freshness",
            "status": "FAIL",
            "details": (
                f"{harness_dir} отстаёт от origin/main на {behind} коммит(а/ов) "
                f"(HEAD={head_sha}, origin/main={origin_sha})"
            ),
        }

    return {
        "name": "harness_freshness",
        "status": "PASS",
        "details": f"{harness_dir} актуален (HEAD={head_sha}, origin/main={origin_sha})",
    }


def check_required_capsules(harness_dir: Path, policy: dict[str, Any]) -> dict[str, Any]:
    required_capsules = policy.get("required_capsules", [])
    problems: list[str] = []

    for cap_name in required_capsules:
        manifest = harness_dir / "capsules" / cap_name / "capsule.json"
        if not manifest.is_file():
            problems.append(f"отсутствует {manifest}")
            continue
        try:
            data = json.loads(manifest.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            problems.append(f"невалидный JSON в {manifest}: {exc}")
            continue
        if not isinstance(data, dict):
            problems.append(f"{manifest} должен содержать JSON-объект")
            continue

        if cap_name == "land-ticket":
            bindings = data.get("bindings")
            if not isinstance(bindings, dict):
                problems.append(f"{manifest}: отсутствует объект bindings")
                continue
            missing = [b for b in LAND_TICKET_REQUIRED_BINDINGS if b not in bindings]
            if missing:
                problems.append(
                    f"land-ticket capsule.json не поддерживает обязательные биндинги: {', '.join(missing)}"
                )

    if problems:
        return {
            "name": "required_capsules",
            "status": "FAIL",
            "details": "; ".join(problems),
        }

    return {
        "name": "required_capsules",
        "status": "PASS",
        "details": f"Капсулы валидны: {', '.join(required_capsules)}",
    }


def check_required_skills(skills_dirs: list[Path], policy: dict[str, Any]) -> dict[str, Any]:
    required_skills = policy.get("required_skills", [])
    problems: list[str] = []

    for sdir in skills_dirs:
        if not sdir.is_dir():
            problems.append(f"каталог скиллов не найден: {sdir}")
            continue
        for skill in required_skills:
            skill_md = sdir / skill / "SKILL.md"
            if not skill_md.is_file():
                problems.append(f"отсутствует {skill_md}")
                continue
            try:
                content = skill_md.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError) as exc:
                problems.append(f"нечитаемый {skill_md}: {exc}")
                continue
            if not content.strip():
                problems.append(f"пустой файл {skill_md}")

    if problems:
        return {
            "name": "required_skills",
            "status": "FAIL",
            "details": "; ".join(problems),
        }

    return {
        "name": "required_skills",
        "status": "PASS",
        "details": (
            f"Все {len(required_skills)} обязательных скиллов валидны в {len(skills_dirs)} каталогах"
        ),
    }


def compile_forbidden_patterns(policy: dict[str, Any]) -> list[tuple[str, re.Pattern[str], str]]:
    compiled: list[tuple[str, re.Pattern[str], str]] = []
    for idx, entry in enumerate(policy.get("forbidden_repo_agents_patterns", [])):
        if isinstance(entry, str):
            compiled.append((f"pattern_{idx + 1}", re.compile(entry, re.IGNORECASE), entry))
        elif isinstance(entry, dict) and isinstance(entry.get("pattern"), str):
            pid = str(entry.get("id") or f"pattern_{idx + 1}")
            reason = str(entry.get("reason") or entry["pattern"])
            compiled.append((pid, re.compile(entry["pattern"], re.IGNORECASE), reason))
    return compiled


def check_repo_agents_policy(repo_dir: Path, policy: dict[str, Any]) -> dict[str, Any]:
    if not repo_dir.is_dir():
        return {
            "name": "repo_agents_policy",
            "status": "FAIL",
            "details": f"Каталог repo-dir не найден: {repo_dir}",
        }

    agents_md = repo_dir / "AGENTS.md"
    if not agents_md.is_file():
        return {
            "name": "repo_agents_policy",
            "status": "PASS",
            "details": f"{agents_md} отсутствует — запрещённых лимитов нет",
        }

    patterns = compile_forbidden_patterns(policy)
    text = agents_md.read_text(encoding="utf-8")
    violations: list[str] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        for pid, regex, reason in patterns:
            if regex.search(line):
                violations.append(f"{agents_md}:{lineno}: [{pid}] {line.strip()} ({reason})")

    if violations:
        return {
            "name": "repo_agents_policy",
            "status": "FAIL",
            "details": "\n".join(violations),
        }

    return {
        "name": "repo_agents_policy",
        "status": "PASS",
        "details": f"{agents_md} не содержит запрещённых устаревших лимитов параллельности",
    }


def check_worktree_audit_report() -> dict[str, Any] | None:
    state_home = Path(os.environ.get("XDG_STATE_HOME", str(Path.home() / ".local" / "state")))
    report_path = state_home / "harness-engineering" / "worktree-audit.json"
    if not report_path.is_file():
        return None
    try:
        count = len(json.loads(report_path.read_text(encoding="utf-8")).get("candidates", []))
    except (OSError, json.JSONDecodeError, AttributeError, TypeError) as exc:
        return {"name": "worktree_audit_report", "status": "WARN", "blocking": False, "details": f"нечитаемый отчёт {report_path}: {exc}"}
    return {"name": "worktree_audit_report", "status": "WARN" if count else "PASS", "blocking": False, "details": f"кандидатов worktree к разбору: {count} ({report_path})"}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="orchestration-preflight.py",
        description="Preflight-проверка окружения оркестрации перед первой волной",
    )
    parser.add_argument(
        "--harness-dir",
        default=str(DEFAULT_HARNESS_DIR),
        help=f"Путь к основному клону harness-engineering (по умолчанию {DEFAULT_HARNESS_DIR})",
    )
    parser.add_argument(
        "--policy",
        default=None,
        help="Путь к orchestration-policy.json (по умолчанию из harness-dir или репо скрипта)",
    )
    parser.add_argument(
        "--skills-dirs",
        nargs="+",
        default=list(DEFAULT_SKILLS_DIRS),
        help="Каталоги скиллов провайдеров (по умолчанию /root/.gemini/config/skills /root/.agents/skills)",
    )
    parser.add_argument(
        "--repo-dir",
        default=None,
        help="Опциональный путь к worktree целевого репо для проверки AGENTS.md",
    )
    parser.add_argument(
        "--skip-fetch",
        action="store_true",
        help="Не выполнять git fetch origin main (для офлайн-проверок и тестов)",
    )
    parser.add_argument(
        "--json",
        dest="as_json",
        action="store_true",
        help="Вывести структурированный JSON-отчёт",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    harness_dir = Path(args.harness_dir).resolve()
    skills_dirs = [Path(p).resolve() for p in args.skills_dirs]

    try:
        policy, policy_path = load_policy(harness_dir, args.policy)
    except Exception as exc:
        if args.as_json:
            print(json.dumps({"ok": False, "error": str(exc), "checks": []}, ensure_ascii=False, indent=2))
        else:
            print(f"FAIL policy: {exc}")
        return 1

    checks: list[dict[str, Any]] = [
        check_harness_freshness(harness_dir, skip_fetch=args.skip_fetch),
        check_required_capsules(harness_dir, policy),
        check_required_skills(skills_dirs, policy),
    ]
    if args.repo_dir is not None:
        checks.append(check_repo_agents_policy(Path(args.repo_dir).resolve(), policy))
    audit_check = check_worktree_audit_report()
    if audit_check is not None:
        checks.append(audit_check)

    ok = all(c["status"] == "PASS" for c in checks if c.get("blocking", True))

    if args.as_json:
        print(
            json.dumps(
                {
                    "ok": ok,
                    "policy_path": str(policy_path),
                    "checks": checks,
                },
                ensure_ascii=False,
                indent=2,
            )
        )
    else:
        for item in checks:
            print(f"{item['status']} {item['name']}: {item['details']}")
        print(f"OVERALL: {'PASS' if ok else 'FAIL'}")

    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
