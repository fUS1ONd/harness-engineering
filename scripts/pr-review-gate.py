#!/usr/bin/env python3
import argparse
import fcntl
import json
import os
import re
import shutil
import subprocess
import sys
import time
import uuid
from contextlib import contextmanager
from pathlib import Path

OWNER_EXEMPT = {"fus1ond"}
TRUSTED_GATE_LOGINS = {"fus1ond"}
TRUSTED_HUNT_LOGINS = {"fus1ond"}
LOCAL_REPOS = {
    "rumap/rumap": "/root/rumap",
    "rumap/rumap-core": "/root/rumap-core",
    "rumap/rumap-android": "/root/rumap-android",
    "rumap/rumap-node": "/root/rumap-node",
}
REPO_LINEAR_LABELS = {
    "rumap/rumap": "repo › rumap",
    "rumap/rumap-core": "repo › rumap-core",
    "rumap/rumap-android": "repo › rumap-android",
    "rumap/rumap-node": "repo › rumap-node",
}
LINEAR_TEAM_KEY = "RUM"
LOCK_DIR = Path("/tmp/pr-review-gate-locks")
WORKTREE_ROOT = Path("/var/tmp/pr-review-gate-worktrees")
REPO_FLOCK_DIR = Path("/var/tmp/pr-review-gate-flocks")
LOCK_TTL_SECONDS = 3600

MARKER_RE = re.compile(
    r"<!--\s*review-sha:([0-9a-f]+)\s+status:(approved|changes_requested|missing_issue)\s*-->"
)
ISSUE_REFS_MARKER_RE = re.compile(
    r"<!--\s*issue-refs:v1\s+(none|linear:RUM-[1-9]\d*(?:,RUM-[1-9]\d*)*|github:\d+(?:,\d+)*)\s*-->"
)
EDGE_HUNTER_MARKER_RE = re.compile(
    r"<!--\s*edge-hunter:v1\s+mode:(skip|required|auto)\s+result:(pass|fail|skip|blocked)\s+class:(none|1|2|3|gap)\s*-->"
)
FENCED_CODE_RE = re.compile(r"(?:```[\s\S]*?```|~~~[\s\S]*?~~~)")
IGNORE_LINEAR_RE = re.compile(
    r"\b(?:ignore|skip)\s+(?:https?://linear\.app/fus1ond/issue/)?RUM-[1-9]\d*\b",
    re.IGNORECASE,
)
LINEAR_KEYWORD_RE = re.compile(
    r"\b(?:Closes|Fixes|Resolves|Part\s+of|Ref):?\s+"
    r"(?:https?://linear\.app/fus1ond/issue/)?(RUM-[1-9]\d*)(?![A-Za-z0-9])",
    re.IGNORECASE,
)
LINEAR_URL_RE = re.compile(
    r"https?://linear\.app/fus1ond/issue/(RUM-[1-9]\d*)(?![A-Za-z0-9])",
    re.IGNORECASE,
)
ANY_URL_RE = re.compile(r"https?://\S+", re.IGNORECASE)
LINEAR_BARE_RE = re.compile(r"(?<![A-Za-z0-9_-])(RUM-[1-9]\d*)(?![A-Za-z0-9])", re.IGNORECASE)
LINEAR_BRANCH_RE = re.compile(r"(?:^|[/\-_])(RUM-[1-9]\d*)(?:[/\-_]|$)", re.IGNORECASE)
LINEAR_BRANCH_STRIP_RE = re.compile(r"(?:^|(?<=[/\-_]))RUM-\d+(?=[/\-_]|$)", re.IGNORECASE)
ISSUE_KEYWORD_RE = re.compile(r"(?:Closes|Fixes|Resolves|Part of|Ref)\s+#(\d+)", re.IGNORECASE)
ISSUE_HASH_RE = re.compile(r"(?<!\w)#(\d+)\b")
GH_URL_REF_RE = re.compile(r"https?://github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)/(issues|pull)/(\d+)")
BRANCH_ISSUE_RE = re.compile(r"(?:^|[/\-_])(\d{2,5})(?:[/\-_]|$)")
FORCE_REVIEW_RE = re.compile(r"^\s*/review\b", re.IGNORECASE)
FORCE_HUNT_RE = re.compile(r"^\s*/review\s+hunt\b", re.IGNORECASE)

TEST_ENV_PREFIX = (
    "env -u GH_TOKEN -u GITHUB_TOKEN -u SSH_AUTH_SOCK "
    "-u T3_PR_GATE_WEBHOOK_SECRET -u T3_PR_GATE_WEBHOOK_URL "
    "timeout 600"
)

PROD_CODE_EXTS = {".go", ".kt", ".java", ".c", ".cpp", ".h", ".hpp", ".rs", ".py", ".sh"}
NON_PROD_EXTS = {
    ".md", ".mdx", ".txt", ".rst", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg",
    ".ico", ".pdf", ".drawio", ".json", ".yaml", ".yml", ".toml", ".ini", ".cfg",
    ".sum", ".lock", ".xml", ".properties", ".gitignore", ".gitattributes",
}
SKIP_DIR_PARTS = {"docs", "doc", "research", ".github", "adr", "testdata"}
SKIP_FILENAMES = {"license", "changelog", "readme", "codeowners", "go.sum", "package-lock.json", "yarn.lock"}
AUTO_FILENAMES = {
    "go.mod",
    "cargo.toml",
    "build.gradle",
    "build.gradle.kts",
    "settings.gradle",
    "settings.gradle.kts",
    "dockerfile",
}

CRITICAL_PATH_PATTERNS: dict[str, tuple[re.Pattern[str], ...]] = {
    "rumap/rumap": (
        re.compile(
            r"^internal/(?:account|api|httpapi|blockcheck|blockpace|budget|center|chain|"
            r"delivery|meter|migratev2|modem|monitor|point|points|profile|record|settle|"
            r"shop|sqlitedsn|usage|verify|worker)(?:/|$)"
        ),
        re.compile(r"^cmd/(?:rumapd|rumap-center|rumap-worker|rumap-migrate-v2)(?:/|$)"),
    ),
    "rumap/rumap-core": (
        re.compile(
            r"^(?:anchors|channel|journal|meter|phase|pointapi|protocol|registry|"
            r"rules|scheduler|target|trust)(?:/|$)"
        ),
    ),
    "rumap/rumap-android": (
        re.compile(r"^go/(?:androidmeter|cmd/jni|facade|orchestrator|store|diaglog)(?:/|$)"),
        re.compile(
            r"(?i)(?:^|/)(?:jni|bridge|net|network|meter|store|db|dao|sync|auth|crypto|"
            r"tls|vpn|proxy|worker|service|scheduler|parser|protocol)(?:/|_|\.|$)"
        ),
    ),
    "rumap/rumap-node": (
        re.compile(r"^crates/(?:node-core|node-platform|rumap-probe|rumap-wire|rumap-block)/src(?:/|$)"),
    ),
}

RISKY_CONSTRUCT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "concurrency",
        re.compile(
            r"\b(?:go\s+[A-Za-z_][\w.]*\(|sync\.|Mutex|RWMutex|WaitGroup|atomic\.|chan\b|"
            r"select\s*\{|CoroutineScope|launch\s*\{|async\s*\{|withContext|synchronized)\b"
        ),
    ),
    (
        "sql_tx",
        re.compile(r"\b(?:BEGIN|COMMIT|ROLLBACK|TRANSACTION|sqlite|ExecContext|QueryContext|ALTER\s+TABLE|CREATE\s+TABLE)\b", re.IGNORECASE),
    ),
    (
        "parsing_crypto_io",
        re.compile(
            r"\b(?:json\.Unmarshal|xml\.Unmarshal|strconv\.Parse|regexp\.Compile|crypto/|"
            r"tls\.|hmac\.|http\.NewRequest|JNIEnv|external\s+fun)\b"
        ),
    ),
    (
        "retry_boundary",
        re.compile(r"\b(?:retry|backoff|deadline|lease|timeout|panic\(|recover\(|defer\s+)", re.IGNORECASE),
    ),
)
BRANCH_LINE_RE = re.compile(r"^\s*(?:if|else\s+if|switch|case|when|try|catch|for)\b")
BRANCH_THRESHOLD = 5

REPO_TEST_HINTS = {
    "rumap/rumap": "go test ./... (по затронутым пакетам: go test -race ./path/...)",
    "rumap/rumap-core": "go test -race ./...",
    "rumap/rumap-android": "go test ./go/... && ./gradlew testDebugUnitTest",
    "rumap/rumap-node": "cargo test --workspace",
}


def run(cmd: list[str], check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, text=True, capture_output=True, check=check)


def gh_json(args: list[str]) -> dict | list:
    res = run(["gh", *args])
    return json.loads(res.stdout)


def gh_api_optional(endpoint: str) -> dict | list | None:
    res = run(["gh", "api", endpoint], check=False)
    if res.returncode != 0 or not res.stdout.strip():
        return None
    try:
        return json.loads(res.stdout)
    except json.JSONDecodeError:
        return None


def summarize_checks(rollup: list[dict]) -> dict:
    pending, failed, passed, skipped = [], [], [], []
    for item in rollup or []:
        name = item.get("name") or item.get("context") or "unknown"
        status = (item.get("status") or "").upper()
        conclusion = (item.get("conclusion") or item.get("state") or "").upper()
        if status in {"QUEUED", "IN_PROGRESS", "PENDING", "WAITING"} or (
            not conclusion and status != "COMPLETED"
        ):
            pending.append(name)
        elif conclusion in {"FAILURE", "TIMED_OUT", "ACTION_REQUIRED", "ERROR"}:
            failed.append(name)
        elif conclusion in {"SKIPPED", "NEUTRAL", "CANCELLED"}:
            skipped.append(name)
        else:
            passed.append(name)
    if failed:
        state = "failed"
    elif pending:
        state = "pending"
    elif passed:
        state = "passed"
    else:
        state = "none"
    return {
        "state": state,
        "passed": len(passed),
        "pending": pending,
        "failed": failed,
        "skipped": len(skipped),
    }


def parse_edge_hunter_marker(body: str | None) -> dict | None:
    if not body:
        return None
    matches = list(EDGE_HUNTER_MARKER_RE.finditer(body))
    if not matches:
        return None
    m = matches[-1]
    return {"mode": m.group(1), "result": m.group(2), "class": m.group(3)}


def parse_issue_refs_marker(body: str | None) -> str | None:
    if not body:
        return None
    matches = list(ISSUE_REFS_MARKER_RE.finditer(body))
    if not matches:
        return None
    return matches[-1].group(1)


def _linear_id_sort_key(ref: str) -> tuple[str, int]:
    prefix, num = ref.split("-", 1)
    return prefix, int(num)


def normalize_linear_ids(refs: list[str]) -> list[str]:
    cleaned = {r.upper() for r in refs if r}
    return sorted(cleaned, key=_linear_id_sort_key)


def format_issue_refs_fingerprint(linear_refs: list[str], github_nums: list[int]) -> str:
    norm_linear = normalize_linear_ids(linear_refs)
    if norm_linear:
        return f"linear:{','.join(norm_linear)}"
    norm_gh = sorted({int(n) for n in github_nums})
    if norm_gh:
        return f"github:{','.join(str(n) for n in norm_gh)}"
    return "none"


def sanitize_linear_text(text: str, *, strip_urls: bool = False) -> str:
    cleaned = FENCED_CODE_RE.sub(" ", text or "")
    cleaned = IGNORE_LINEAR_RE.sub(" ", cleaned)
    if strip_urls:
        cleaned = ANY_URL_RE.sub(" ", cleaned)
    return cleaned


def sorted_reviews(pr: dict) -> list[dict]:
    reviews = list(pr.get("reviews") or [])
    reviews.sort(key=lambda r: r.get("submittedAt") or r.get("createdAt") or "")
    return reviews


def last_review_marker(pr: dict) -> tuple[str | None, str | None, str | None, str | None]:
    """Return (sha, status, timestamp, body) of the latest trusted gate review marker."""
    last_sha, last_status, last_ts, last_body = None, None, None, None
    for r in sorted_reviews(pr):
        author = ((r.get("author") or {}).get("login") or "").lower()
        if author not in TRUSTED_GATE_LOGINS:
            continue
        ts = r.get("submittedAt") or r.get("createdAt") or ""
        text = r.get("body") or ""
        matches = list(MARKER_RE.finditer(text))
        if matches:
            m = matches[-1]
            last_sha, last_status, last_ts, last_body = m.group(1), m.group(2), ts, text
    return last_sha, last_status, last_ts, last_body


def has_trusted_approved_marker_for_sha(pr: dict, sha: str) -> bool:
    prev_sha, prev_status, _, _ = last_review_marker(pr)
    return prev_sha == sha and prev_status == "approved"


def force_review_flags_after(pr: dict, since_ts: str | None) -> tuple[bool, bool]:
    force_review = False
    force_hunt = False
    for c in pr.get("comments") or []:
        ts = c.get("createdAt") or ""
        if since_ts and ts <= since_ts:
            continue
        body = c.get("body") or ""
        author = ((c.get("author") or {}).get("login") or "").lower()
        if FORCE_HUNT_RE.search(body) and author in TRUSTED_HUNT_LOGINS:
            force_review = True
            force_hunt = True
        elif FORCE_REVIEW_RE.search(body):
            force_review = True
    return force_review, force_hunt


def has_force_review_after(pr: dict, since_ts: str | None) -> bool:
    force_review, _ = force_review_flags_after(pr, since_ts)
    return force_review


def has_other_changes_requested(pr: dict) -> bool:
    """Check if any reviewer currently has an active CHANGES_REQUESTED without our trusted gate marker."""
    latest_by_author: dict[str, dict] = {}
    for r in sorted_reviews(pr):
        state = (r.get("state") or "").upper()
        if state not in {"APPROVED", "CHANGES_REQUESTED", "DISMISSED"}:
            continue
        author = ((r.get("author") or {}).get("login") or "").lower()
        if not author:
            continue
        latest_by_author[author] = r

    for author, r in latest_by_author.items():
        if (r.get("state") or "").upper() == "CHANGES_REQUESTED":
            body = r.get("body") or ""
            is_trusted_gate = author in TRUSTED_GATE_LOGINS and bool(MARKER_RE.search(body))
            if not is_trusted_gate:
                return True
    return False


def extract_pr_commit_lines(pr: dict) -> list[str]:
    lines: list[str] = []
    for c in pr.get("commits") or []:
        if isinstance(c, str):
            if c.strip():
                lines.append(c.strip())
        elif isinstance(c, dict):
            headline = (c.get("messageHeadline") or "").strip()
            body = (c.get("messageBody") or "").strip()
            text = f"{headline}\n{body}".strip() if body else headline
            if text:
                lines.append(text)
    return lines


def can_merge_pr(
    pr: dict,
    checks: dict,
    sha: str,
    *,
    require_trusted_approval: bool = True,
    current_issue_refs_fp: str | None = None,
) -> tuple[bool, str | None]:
    if pr.get("state") != "OPEN":
        return False, f"state={pr.get('state')}"
    if pr.get("isDraft"):
        return False, "draft"
    if checks.get("state") != "passed":
        return False, f"ci={checks.get('state')}"
    if pr.get("mergeable") != "MERGEABLE":
        return False, f"mergeable={pr.get('mergeable')}"
    if has_other_changes_requested(pr):
        return False, "other_changes_requested"
    if require_trusted_approval:
        prev_sha, prev_status, _, prev_body = last_review_marker(pr)
        if prev_sha != sha or prev_status != "approved":
            return False, "missing_trusted_approval_for_sha"
        if current_issue_refs_fp is not None:
            prev_refs_fp = parse_issue_refs_marker(prev_body)
            if prev_refs_fp is not None and prev_refs_fp != current_issue_refs_fp:
                return False, "issue_refs_changed_since_approval"
    return True, None


def is_test_or_generated_path(path: str) -> bool:
    norm = path.replace("\\", "/")
    lower = norm.lower()
    name = lower.rsplit("/", 1)[-1]
    parts = [p for p in lower.split("/") if p]
    if any(p in SKIP_DIR_PARTS for p in parts[:-1]):
        return True
    if name in SKIP_FILENAMES or name.startswith("license"):
        return True
    if lower.endswith(("_test.go", ".pb.go", ".gen.go", ".generated.kt", ".generated.java")):
        return True
    if lower.endswith(".rs") and "tests" in parts[:-1]:
        return True
    if "/src/test/" in f"/{lower}" or "/src/androidtest/" in f"/{lower}":
        return True
    return False


def is_skippable_file(path: str) -> bool:
    norm = path.replace("\\", "/")
    lower = norm.lower()
    name = lower.rsplit("/", 1)[-1]
    if is_test_or_generated_path(norm):
        return True
    if name in AUTO_FILENAMES:
        return False
    ext = Path(lower).suffix
    if ext in NON_PROD_EXTS:
        return True
    if ext not in PROD_CODE_EXTS and ext != ".sql":
        return True
    return False


def extract_added_diff_lines(diff_text: str) -> list[str]:
    added: list[str] = []
    for line in diff_text.splitlines():
        if line.startswith("+") and not line.startswith("+++"):
            added.append(line[1:])
    return added


def collect_pr_diff_info(repo_path: str | None, base_sha: str | None, head_sha: str) -> tuple[list[str], str, str | None]:
    if not repo_path or not base_sha or not Path(repo_path).is_dir():
        return [], "", "local_repo_or_base_unavailable"
    names_res = run(
        ["git", "-C", repo_path, "diff", "--name-status", "-z", "--no-renames", base_sha, head_sha],
        check=False,
    )
    if names_res.returncode != 0:
        return [], "", f"diff_name_status_failed:{names_res.returncode}"
    tokens = [t for t in names_res.stdout.split("\0") if t]
    changed_files: list[str] = []
    i = 0
    while i + 1 < len(tokens):
        changed_files.append(tokens[i + 1])
        i += 2

    diff_res = run(
        ["git", "-C", repo_path, "diff", "-U0", "--no-color", base_sha, head_sha],
        check=False,
    )
    if diff_res.returncode != 0:
        return changed_files, "", f"diff_body_failed:{diff_res.returncode}"
    return changed_files, diff_res.stdout, None


def classify_edge_hunter(
    repo: str,
    changed_files: list[str],
    diff_text: str,
    *,
    previous_edge_marker: dict | None = None,
    force_hunt: bool = False,
    diff_error: str | None = None,
) -> dict:
    base_result = {
        "changed_files": changed_files[:100],
        "changed_files_total": len(changed_files),
        "test_hint": REPO_TEST_HINTS.get(repo, "run repository unit tests"),
        "test_env_prefix": TEST_ENV_PREFIX,
    }
    if force_hunt:
        return {
            **base_result,
            "edge_hunter_mode": "required",
            "edge_hunter_reason": "trusted_force_hunt",
            "edge_hunter_triggers": ["/review hunt"],
        }
    if diff_error:
        return {
            **base_result,
            "edge_hunter_mode": "required",
            "edge_hunter_reason": "diff_unavailable",
            "edge_hunter_triggers": [diff_error],
        }
    if previous_edge_marker and previous_edge_marker.get("result") in {"fail", "blocked"}:
        prev_res = previous_edge_marker["result"]
        return {
            **base_result,
            "edge_hunter_mode": "required",
            "edge_hunter_reason": f"previous_edge_hunter_{prev_res}",
            "edge_hunter_triggers": [f"prev:{prev_res}"],
        }

    prod_files = [p for p in changed_files if not is_skippable_file(p)]
    if not prod_files:
        return {
            **base_result,
            "edge_hunter_mode": "skip",
            "edge_hunter_reason": "docs_tests_assets_only",
            "edge_hunter_triggers": [],
        }

    sql_files = [p for p in prod_files if p.lower().endswith(".sql")]
    if sql_files:
        return {
            **base_result,
            "edge_hunter_mode": "required",
            "edge_hunter_reason": "migration_or_sql",
            "edge_hunter_triggers": sql_files[:10],
        }

    patterns = CRITICAL_PATH_PATTERNS.get(repo, ())
    critical_hits = [p for p in prod_files if any(pat.search(p.replace("\\", "/")) for pat in patterns)]
    if critical_hits:
        return {
            **base_result,
            "edge_hunter_mode": "required",
            "edge_hunter_reason": "critical_module",
            "edge_hunter_triggers": critical_hits[:10],
        }

    added_lines = extract_added_diff_lines(diff_text)
    risky_hits: list[str] = []
    for label, pat in RISKY_CONSTRUCT_PATTERNS:
        if any(pat.search(line) for line in added_lines):
            risky_hits.append(label)
    branch_count = sum(1 for line in added_lines if BRANCH_LINE_RE.search(line))
    if branch_count >= BRANCH_THRESHOLD:
        risky_hits.append(f"branching:{branch_count}")
    if risky_hits:
        return {
            **base_result,
            "edge_hunter_mode": "required",
            "edge_hunter_reason": "risky_branching",
            "edge_hunter_triggers": risky_hits[:10],
        }

    return {
        **base_result,
        "edge_hunter_mode": "auto",
        "edge_hunter_reason": "non_critical_prod_change",
        "edge_hunter_triggers": prod_files[:10],
    }


def extract_issue_numbers(pr: dict, commits: list[str]) -> tuple[list[int], str]:
    body = pr.get("body") or ""
    title = pr.get("title") or ""
    branch = pr.get("headRefName") or ""

    nums = sorted({int(m.group(1)) for m in ISSUE_KEYWORD_RE.finditer(body)})
    if nums:
        return nums, "pr_body_keyword"

    nums = sorted(
        {int(m.group(1)) for m in ISSUE_HASH_RE.finditer(f"{title}\n{body}")}
    )
    if nums:
        return nums, "pr_text_ref"

    commit_text = "\n".join(commits)
    nums = sorted({int(m.group(1)) for m in ISSUE_HASH_RE.finditer(commit_text)})
    if nums:
        return nums, "commit_ref"

    stripped_branch = LINEAR_BRANCH_STRIP_RE.sub("", branch)
    m = BRANCH_ISSUE_RE.search(stripped_branch)
    if m:
        return [int(m.group(1))], "branch_name"

    return [], "none"


def extract_linear_issue_refs(pr: dict, commits: list[str]) -> tuple[list[str], str]:
    body = pr.get("body") or ""
    title = pr.get("title") or ""
    branch = pr.get("headRefName") or ""

    combined_clean = sanitize_linear_text(f"{title}\n{body}", strip_urls=False)
    refs = normalize_linear_ids([m.group(1) for m in LINEAR_KEYWORD_RE.finditer(combined_clean)])
    if refs:
        return refs, "linear_keyword"

    refs = normalize_linear_ids([m.group(1) for m in LINEAR_URL_RE.finditer(combined_clean)])
    if refs:
        return refs, "linear_url"

    title_bare = [
        m.group(1) for m in LINEAR_BARE_RE.finditer(sanitize_linear_text(title, strip_urls=True))
    ]
    branch_refs = [m.group(1) for m in LINEAR_BRANCH_RE.finditer(branch)]
    refs = normalize_linear_ids(title_bare + branch_refs)
    if refs:
        return refs, "linear_title_or_branch"

    body_bare = normalize_linear_ids(
        [m.group(1) for m in LINEAR_BARE_RE.finditer(sanitize_linear_text(body, strip_urls=True))]
    )
    if body_bare:
        return body_bare, "linear_body_ref"

    commit_clean = sanitize_linear_text("\n".join(commits), strip_urls=True)
    commit_refs = normalize_linear_ids([m.group(1) for m in LINEAR_BARE_RE.finditer(commit_clean)])
    if commit_refs:
        return commit_refs, "linear_commit_ref"

    return [], "none"


def extract_all_issue_refs(pr: dict, commits: list[str]) -> dict:
    linear_refs, linear_source = extract_linear_issue_refs(pr, commits)
    if linear_refs:
        return {
            "linear_issue_refs": linear_refs,
            "github_issue_nums": [],
            "issue_source": linear_source,
            "issue_refs_fingerprint": format_issue_refs_fingerprint(linear_refs, []),
        }
    gh_nums, gh_source = extract_issue_numbers(pr, commits)
    return {
        "linear_issue_refs": [],
        "github_issue_nums": gh_nums,
        "issue_source": gh_source,
        "issue_refs_fingerprint": format_issue_refs_fingerprint([], gh_nums),
    }


def fetch_issue_with_hierarchy(repo: str, num: int) -> dict | None:
    try:
        issue = gh_json([
            "issue",
            "view",
            str(num),
            "--repo",
            repo,
            "--json",
            "number,title,state,body,labels,comments",
        ])
    except subprocess.CalledProcessError:
        return None

    issue["comments"] = [
        {
            "author": (c.get("author") or {}).get("login") or "",
            "createdAt": c.get("createdAt") or "",
            "body": c.get("body") or "",
        }
        for c in (issue.get("comments") or [])
    ]

    parent_raw = gh_api_optional(f"repos/{repo}/issues/{num}/parent")
    if isinstance(parent_raw, dict) and parent_raw.get("number"):
        parent_num = parent_raw["number"]
        parent_comments_raw = gh_api_optional(f"repos/{repo}/issues/{parent_num}/comments?per_page=100")
        parent_comments = (
            [
                {
                    "author": (c.get("user") or {}).get("login") or "",
                    "createdAt": c.get("created_at") or "",
                    "body": c.get("body") or "",
                }
                for c in parent_comments_raw
            ]
            if isinstance(parent_comments_raw, list)
            else []
        )
        issue["parent"] = {
            "number": parent_num,
            "title": parent_raw.get("title", ""),
            "body": parent_raw.get("body", ""),
            "comments": parent_comments,
        }
        siblings_raw = gh_api_optional(f"repos/{repo}/issues/{parent_num}/sub_issues")
        if isinstance(siblings_raw, list):
            issue["sibling_issues"] = [
                {
                    "number": s["number"],
                    "title": s.get("title", ""),
                    "state": s.get("state", ""),
                }
                for s in siblings_raw
                if s.get("number") != num
            ]

    subs_raw = gh_api_optional(f"repos/{repo}/issues/{num}/sub_issues")
    if isinstance(subs_raw, list) and subs_raw:
        issue["sub_issues"] = [
            {
                "number": s["number"],
                "title": s.get("title", ""),
                "state": s.get("state", ""),
            }
            for s in subs_raw
        ]

    return issue


def fetch_inline_review_comments(repo: str, pr_num: int) -> list[dict]:
    raw = gh_api_optional(f"repos/{repo}/pulls/{pr_num}/comments?per_page=100")
    if not isinstance(raw, list):
        return []
    return [
        {
            "id": c.get("id"),
            "author": (c.get("user") or {}).get("login") or "",
            "path": c.get("path") or "",
            "line": c.get("line") or c.get("original_line"),
            "createdAt": c.get("created_at") or "",
            "body": c.get("body") or "",
        }
        for c in raw
    ]


def collect_referenced_items(
    repo: str, pr_num: int, pr: dict, issues: list[dict]
) -> list[dict]:
    """Fetch cross-referenced issues/PRs mentioned in PR/issue bodies and comments."""
    texts: list[str] = [pr.get("title") or "", pr.get("body") or ""]
    for c in pr.get("comments") or []:
        texts.append(c.get("body") or "")
    for issue in issues:
        texts.append(issue.get("body") or "")
        for c in issue.get("comments") or []:
            texts.append(c.get("body") or "")
        parent = issue.get("parent")
        if isinstance(parent, dict):
            texts.append(parent.get("body") or "")
            for c in parent.get("comments") or []:
                texts.append(c.get("body") or "")

    seen: set[tuple[str, int]] = {(repo, pr_num)}
    for issue in issues:
        seen.add((repo, issue["number"]))
        parent = issue.get("parent")
        if isinstance(parent, dict) and parent.get("number"):
            seen.add((repo, parent["number"]))

    refs: list[tuple[str, str, int]] = []
    combined = "\n".join(texts)
    for m in GH_URL_REF_RE.finditer(combined):
        ref_repo, kind, num = m.group(1), m.group(2), int(m.group(3))
        if (ref_repo, num) not in seen:
            seen.add((ref_repo, num))
            refs.append((ref_repo, kind, num))
    for m in ISSUE_HASH_RE.finditer(combined):
        num = int(m.group(1))
        if (repo, num) not in seen:
            seen.add((repo, num))
            refs.append((repo, "issues", num))

    results: list[dict] = []
    for ref_repo, kind, num in refs[:10]:
        if kind == "pull":
            try:
                ref_pr = gh_json([
                    "pr",
                    "view",
                    str(num),
                    "--repo",
                    ref_repo,
                    "--json",
                    "number,title,state,url,body,mergedAt,files",
                ])
                results.append({
                    "type": "pr",
                    "repo": ref_repo,
                    "number": ref_pr["number"],
                    "title": ref_pr.get("title", ""),
                    "state": ref_pr.get("state", ""),
                    "url": ref_pr.get("url", ""),
                    "body": ref_pr.get("body", ""),
                    "files": [f.get("path", "") for f in (ref_pr.get("files") or [])],
                })
                continue
            except subprocess.CalledProcessError:
                pass
        try:
            ref_issue = gh_json([
                "issue",
                "view",
                str(num),
                "--repo",
                ref_repo,
                "--json",
                "number,title,state,url,body,comments",
            ])
            results.append({
                "type": "issue",
                "repo": ref_repo,
                "number": ref_issue["number"],
                "title": ref_issue.get("title", ""),
                "state": ref_issue.get("state", ""),
                "url": ref_issue.get("url", ""),
                "body": ref_issue.get("body", ""),
                "comments": [
                    {
                        "author": (c.get("author") or {}).get("login") or "",
                        "createdAt": c.get("createdAt") or "",
                        "body": c.get("body") or "",
                    }
                    for c in (ref_issue.get("comments") or [])
                ],
            })
        except subprocess.CalledProcessError:
            continue
    return results


def lock_path_for(repo: str, pr_num: int, head_sha: str) -> Path:
    safe_repo = repo.replace("/", "__")
    return LOCK_DIR / f"{safe_repo}__pr{pr_num}__{head_sha[:12]}.lock"


def is_locked(repo: str, pr_num: int, head_sha: str) -> bool:
    p = lock_path_for(repo, pr_num, head_sha)
    if not p.exists():
        return False
    try:
        age = time.time() - p.stat().st_mtime
    except OSError:
        return False
    if age > LOCK_TTL_SECONDS:
        try:
            p.unlink()
        except OSError:
            pass
        return False
    return True


def acquire_lock(repo: str, pr_num: int, head_sha: str) -> str | None:
    LOCK_DIR.mkdir(parents=True, exist_ok=True)
    p = lock_path_for(repo, pr_num, head_sha)
    token = uuid.uuid4().hex
    payload = f"{token} {os.getpid()} {int(time.time())}\n".encode("utf-8")
    for _ in range(2):
        try:
            fd = os.open(str(p), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError:
            try:
                age = time.time() - p.stat().st_mtime
            except OSError:
                continue
            if age > LOCK_TTL_SECONDS:
                try:
                    p.unlink()
                except OSError:
                    pass
                continue
            return None
        try:
            os.write(fd, payload)
        finally:
            os.close(fd)
        return token
    return None


def read_active_lock_owner(repo: str, pr_num: int, head_sha: str) -> str | None:
    p = lock_path_for(repo, pr_num, head_sha)
    if not p.exists():
        return None
    try:
        age = time.time() - p.stat().st_mtime
    except OSError:
        return None
    if age > LOCK_TTL_SECONDS:
        try:
            p.unlink()
        except OSError:
            pass
        return None
    try:
        content = p.read_text(encoding="utf-8").strip()
    except OSError:
        return None
    return content.split(maxsplit=1)[0] if content else None


def verify_lock_token(
    repo: str, pr_num: int, head_sha: str, token: str | None, *, allow_unlocked: bool = True
) -> tuple[bool, str | None]:
    owner = read_active_lock_owner(repo, pr_num, head_sha)
    if owner is not None:
        if not token or token != owner:
            return False, "lock_token_mismatch"
        return True, None
    if token and not allow_unlocked:
        return False, "lock_not_held"
    return True, None


def release_lock(repo: str, pr_num: int, head_sha: str, token: str | None) -> bool:
    if not token:
        return False
    p = lock_path_for(repo, pr_num, head_sha)
    try:
        content = p.read_text(encoding="utf-8").strip()
    except OSError:
        return False
    owner = content.split(maxsplit=1)[0] if content else ""
    if owner != token:
        return False
    try:
        p.unlink()
        return True
    except OSError:
        return False


@contextmanager
def repo_flock(repo: str, kind: str = "git"):
    REPO_FLOCK_DIR.mkdir(parents=True, exist_ok=True)
    safe_repo = repo.replace("/", "__")
    flock_path = REPO_FLOCK_DIR / f"{safe_repo}.{kind}.flock"
    with open(flock_path, "a+", encoding="utf-8") as fh:
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
        try:
            yield flock_path
        finally:
            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)


def prune_stale_worktrees(repo: str, repo_path: str) -> list[str]:
    removed: list[str] = []
    if not WORKTREE_ROOT.is_dir():
        return removed
    safe_repo = repo.replace("/", "__")
    prefix = f"{safe_repo}__"
    now = time.time()
    for entry in WORKTREE_ROOT.iterdir():
        if not entry.name.startswith(prefix) or not entry.is_dir():
            continue
        try:
            age = now - entry.stat().st_mtime
        except OSError:
            continue
        if age <= LOCK_TTL_SECONDS:
            continue
        run(["git", "-C", repo_path, "worktree", "remove", "--force", str(entry)], check=False)
        if entry.exists():
            shutil.rmtree(entry, ignore_errors=True)
        removed.append(str(entry))
    if removed:
        run(["git", "-C", repo_path, "worktree", "prune"], check=False)
    return removed


def create_hunter_worktree(repo: str, pr_num: int, head_sha: str) -> dict:
    repo_path = LOCAL_REPOS.get(repo)
    if not repo_path or not Path(repo_path).is_dir():
        raise RuntimeError(f"local_repo_not_found:{repo}")
    WORKTREE_ROOT.mkdir(parents=True, exist_ok=True)
    safe_repo = repo.replace("/", "__")
    token = uuid.uuid4().hex[:8]
    wt_path = WORKTREE_ROOT / f"{safe_repo}__pr{pr_num}__{head_sha[:12]}__{token}"
    REPO_FLOCK_DIR.mkdir(parents=True, exist_ok=True)
    test_flock_path = REPO_FLOCK_DIR / f"{safe_repo}.test.flock"
    with repo_flock(repo, "git"):
        pruned = prune_stale_worktrees(repo, repo_path)
        run(["git", "-C", repo_path, "worktree", "add", "--detach", str(wt_path), head_sha])
        actual_sha = run(["git", "-C", str(wt_path), "rev-parse", "HEAD"]).stdout.strip()
        if actual_sha != head_sha:
            run(["git", "-C", repo_path, "worktree", "remove", "--force", str(wt_path)], check=False)
            shutil.rmtree(wt_path, ignore_errors=True)
            raise RuntimeError(f"head_mismatch:expected={head_sha}:actual={actual_sha}")
    return {
        "repo": repo,
        "pr": pr_num,
        "sha": actual_sha,
        "repo_path": repo_path,
        "worktree_path": str(wt_path),
        "flock_path": str(test_flock_path),
        "test_env_prefix": TEST_ENV_PREFIX,
        "pruned_stale": pruned,
    }


def cleanup_hunter_worktree(repo: str, worktree_path: str) -> dict:
    repo_path = LOCAL_REPOS.get(repo)
    target = Path(worktree_path).resolve()
    root = WORKTREE_ROOT.resolve()
    if not target.is_relative_to(root) or target == root:
        raise ValueError(f"refusing_cleanup_outside_root:{target}")
    existed = target.exists()
    with repo_flock(repo, "git"):
        if repo_path and Path(repo_path).is_dir():
            run(["git", "-C", repo_path, "worktree", "remove", "--force", str(target)], check=False)
        if target.exists():
            shutil.rmtree(target, ignore_errors=True)
        if repo_path and Path(repo_path).is_dir():
            run(["git", "-C", repo_path, "worktree", "prune"], check=False)
    return {
        "repo": repo,
        "worktree_path": str(target),
        "removed": existed and not target.exists(),
    }


def inspect_pr(repo: str, pr_num: int, take_lock: bool = False) -> dict:
    pr = gh_json([
        "pr",
        "view",
        str(pr_num),
        "--repo",
        repo,
        "--json",
        "number,title,url,state,isDraft,author,baseRefName,headRefName,headRefOid,"
        "mergeable,mergeStateStatus,body,commits,statusCheckRollup,reviews,comments",
    ])
    author = (pr.get("author") or {}).get("login") or ""
    head_sha = pr["headRefOid"]
    checks = summarize_checks(pr.get("statusCheckRollup") or [])
    prev_sha, prev_status, prev_ts, prev_body = last_review_marker(pr)
    prev_edge_marker = parse_edge_hunter_marker(prev_body)
    prev_refs_fp = parse_issue_refs_marker(prev_body)
    force_review, force_hunt = force_review_flags_after(pr, prev_ts)

    if pr.get("state") != "OPEN":
        return {"action": "skip", "repo": repo, "pr": pr_num, "reason": f"state={pr.get('state')}"}
    if author.lower() in OWNER_EXEMPT:
        return {"action": "skip", "repo": repo, "pr": pr_num, "reason": f"exempt_owner={author}"}
    if pr.get("isDraft"):
        return {"action": "skip", "repo": repo, "pr": pr_num, "reason": "draft"}
    if pr.get("mergeable") == "CONFLICTING":
        return {"action": "skip", "repo": repo, "pr": pr_num, "reason": "conflicting"}

    pr_commits = extract_pr_commit_lines(pr)
    prelim_refs = extract_all_issue_refs(pr, pr_commits)
    prelim_refs_fp = prelim_refs["issue_refs_fingerprint"]

    if prev_sha == head_sha and not force_review:
        if prev_status == "approved":
            merge_ok, merge_reason = can_merge_pr(
                pr,
                checks,
                head_sha,
                require_trusted_approval=True,
                current_issue_refs_fp=prelim_refs_fp,
            )
            if merge_ok:
                return {
                    "action": "merge_ready",
                    "repo": repo,
                    "pr": pr_num,
                    "head_sha": head_sha,
                    "base_ref": pr["baseRefName"],
                    "issue_refs_fingerprint": prelim_refs_fp,
                    "checks": checks,
                }
            if merge_reason != "issue_refs_changed_since_approval":
                return {
                    "action": "skip",
                    "repo": repo,
                    "pr": pr_num,
                    "reason": f"already_approved_waiting({merge_reason})",
                    "head_sha": head_sha,
                    "checks": checks,
                }
        elif prev_status == "changes_requested":
            return {
                "action": "skip",
                "repo": repo,
                "pr": pr_num,
                "reason": f"already_reviewed({prev_status})_ci({checks['state']})",
                "head_sha": head_sha,
                "checks": checks,
            }
        elif prev_status == "missing_issue":
            if (prev_refs_fp is not None and prelim_refs_fp == prev_refs_fp) or (
                prev_refs_fp is None and prelim_refs_fp == "none"
            ):
                return {
                    "action": "skip",
                    "repo": repo,
                    "pr": pr_num,
                    "reason": "already_requested_issue",
                    "head_sha": head_sha,
                    "issue_refs_fingerprint": prelim_refs_fp,
                }

    repo_path = LOCAL_REPOS.get(repo)
    base_sha = None
    commits: list[str] = list(pr_commits)
    if repo_path and Path(repo_path).is_dir():
        run(["git", "-C", repo_path, "fetch", "origin", "--prune"])
        ref = f"refs/remotes/origin/pr-{pr_num}"
        run(["git", "-C", repo_path, "fetch", "origin", f"pull/{pr_num}/head:{ref}"])
        base_ref = f"origin/{pr['baseRefName']}"
        base_sha = run(["git", "-C", repo_path, "merge-base", base_ref, ref]).stdout.strip()
        git_commits = [
            line
            for line in run(
                ["git", "-C", repo_path, "log", f"{base_sha}..{head_sha}", "--oneline"]
            ).stdout.splitlines()
            if line.strip()
        ]
        if git_commits:
            commits = git_commits

    refs_info = extract_all_issue_refs(pr, commits)
    linear_refs = refs_info["linear_issue_refs"]
    gh_nums = refs_info["github_issue_nums"]
    issue_source = refs_info["issue_source"]
    issue_refs_fp = refs_info["issue_refs_fingerprint"]

    if prev_sha == head_sha and not force_review and prev_status == "missing_issue":
        if (prev_refs_fp is not None and issue_refs_fp == prev_refs_fp) or (
            prev_refs_fp is None and issue_refs_fp == "none"
        ):
            return {
                "action": "skip",
                "repo": repo,
                "pr": pr_num,
                "reason": "already_requested_issue",
                "head_sha": head_sha,
                "issue_refs_fingerprint": issue_refs_fp,
            }

    issues: list[dict] = []
    if not linear_refs:
        for num in gh_nums:
            item = fetch_issue_with_hierarchy(repo, num)
            if item:
                issues.append(item)
        if not issues:
            if prev_sha == head_sha and prev_status == "missing_issue" and not force_review and (
                prev_refs_fp in {None, issue_refs_fp}
            ):
                return {
                    "action": "skip",
                    "repo": repo,
                    "pr": pr_num,
                    "reason": "already_requested_issue",
                    "head_sha": head_sha,
                    "issue_refs_fingerprint": issue_refs_fp,
                }
            return {
                "action": "missing_issue",
                "repo": repo,
                "pr": pr_num,
                "url": pr["url"],
                "title": pr["title"],
                "author": author,
                "head_sha": head_sha,
                "issue_refs_fingerprint": issue_refs_fp,
            }

    lock_token = None
    if take_lock:
        lock_token = acquire_lock(repo, pr_num, head_sha)
        if not lock_token:
            return {
                "action": "skip",
                "repo": repo,
                "pr": pr_num,
                "reason": "review_in_progress_locked",
                "head_sha": head_sha,
            }

    changed_files, diff_text, diff_error = collect_pr_diff_info(repo_path, base_sha, head_sha)
    edge_info = classify_edge_hunter(
        repo,
        changed_files,
        diff_text,
        previous_edge_marker=prev_edge_marker,
        force_hunt=force_hunt,
        diff_error=diff_error,
    )

    pr_comments = [
        {
            "author": (c.get("author") or {}).get("login") or "",
            "createdAt": c.get("createdAt") or "",
            "body": c.get("body") or "",
        }
        for c in (pr.get("comments") or [])
    ]
    pr_reviews = [
        {
            "author": (r.get("author") or {}).get("login") or "",
            "state": r.get("state") or "",
            "submittedAt": r.get("submittedAt") or "",
            "body": r.get("body") or "",
        }
        for r in sorted_reviews(pr)
    ]
    inline_comments = fetch_inline_review_comments(repo, pr_num)
    referenced_items = collect_referenced_items(repo, pr_num, pr, issues)

    action = "resolve_linear" if linear_refs else "review"
    return {
        "action": action,
        "repo": repo,
        "pr": pr_num,
        "url": pr["url"],
        "title": pr["title"],
        "author": author,
        "base_ref": pr["baseRefName"],
        "head_ref": pr["headRefName"],
        "base_sha": base_sha,
        "head_sha": head_sha,
        "repo_path": repo_path,
        "lock_token": lock_token,
        "diff_cmd": (
            f"git -C {repo_path} diff {base_sha}...{head_sha}"
            if repo_path and base_sha
            else f"gh pr diff {pr_num} --repo {repo}"
        ),
        "pr_body": pr.get("body") or "",
        "pr_comments": pr_comments,
        "pr_reviews": pr_reviews,
        "inline_review_comments": inline_comments,
        "previous_gate_review": {
            "sha": prev_sha,
            "status": prev_status,
            "body": prev_body,
            "edge_hunter": prev_edge_marker,
            "issue_refs": prev_refs_fp,
        }
        if prev_sha
        else None,
        "commits": commits,
        "issue_source": issue_source,
        "issue_refs_fingerprint": issue_refs_fp,
        "linear_issue_refs": linear_refs,
        "linear_team_key": LINEAR_TEAM_KEY,
        "expected_linear_repo_label": REPO_LINEAR_LABELS.get(repo),
        "issues": issues,
        "referenced_items": referenced_items,
        "checks": checks,
        **edge_info,
    }


def cmd_inspect(args: argparse.Namespace) -> int:
    result = inspect_pr(args.repo, args.pr, take_lock=args.lock)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


def cmd_scan(args: argparse.Namespace) -> int:
    repos = args.repos or list(LOCAL_REPOS.keys())
    items = []
    skipped = []
    for repo in repos:
        prs = gh_json([
            "pr",
            "list",
            "--repo",
            repo,
            "--state",
            "open",
            "--json",
            "number,author,isDraft",
        ])
        for pr in prs:
            author = ((pr.get("author") or {}).get("login") or "").lower()
            if author in OWNER_EXEMPT or pr.get("isDraft"):
                continue
            info = inspect_pr(repo, pr["number"], take_lock=args.lock)
            if info["action"] == "skip":
                skipped.append(info)
            else:
                items.append(info)
    print(json.dumps({"items": items, "skipped": skipped}, ensure_ascii=False, indent=2))
    return 0


def cmd_worktree_create(args: argparse.Namespace) -> int:
    result = create_hunter_worktree(args.repo, args.pr, args.sha)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


def cmd_worktree_cleanup(args: argparse.Namespace) -> int:
    result = cleanup_hunter_worktree(args.repo, args.path)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


def cmd_act(args: argparse.Namespace) -> int:
    lock_token = getattr(args, "lock_token", None)
    expected_issue_refs = getattr(args, "issue_refs", None)
    should_release_lock = False
    try:
        if args.verdict == "defer":
            lock_ok, lock_err = verify_lock_token(
                args.repo, args.pr, args.sha, lock_token, allow_unlocked=True
            )
            if not lock_ok:
                print(json.dumps({"error": lock_err}))
                return 2
            released = release_lock(args.repo, args.pr, args.sha, lock_token)
            print(json.dumps({"result": "deferred", "sha": args.sha, "lock_released": released}))
            return 0

        lock_ok, lock_err = verify_lock_token(
            args.repo, args.pr, args.sha, lock_token, allow_unlocked=True
        )
        if not lock_ok:
            print(json.dumps({"error": lock_err}))
            return 2
        should_release_lock = True

        pr = gh_json([
            "pr",
            "view",
            str(args.pr),
            "--repo",
            args.repo,
            "--json",
            "title,body,headRefName,commits,headRefOid,statusCheckRollup,state,isDraft,author,mergeable,reviews",
        ])
        if pr.get("state") != "OPEN":
            print(json.dumps({"result": "skipped", "reason": "not_open"}))
            return 0
        if (pr.get("author") or {}).get("login", "").lower() in OWNER_EXEMPT:
            print(json.dumps({"result": "skipped", "reason": "exempt_owner"}))
            return 0
        if pr["headRefOid"] != args.sha:
            print(json.dumps({"result": "skipped", "reason": "head_changed", "current": pr["headRefOid"]}))
            return 0

        checks = summarize_checks(pr.get("statusCheckRollup") or [])
        current_refs_fp = extract_all_issue_refs(pr, extract_pr_commit_lines(pr))[
            "issue_refs_fingerprint"
        ]

        if expected_issue_refs is not None and current_refs_fp != expected_issue_refs:
            print(
                json.dumps({
                    "result": "skipped",
                    "reason": "issue_refs_changed",
                    "expected": expected_issue_refs,
                    "current": current_refs_fp,
                })
            )
            return 0

        refs_fp_for_marker = expected_issue_refs or current_refs_fp
        refs_marker = f"<!-- issue-refs:v1 {refs_fp_for_marker} -->"

        if args.verdict == "missing_issue":
            marker = f"<!-- review-sha:{args.sha} status:missing_issue -->"
            body = (
                "Не удалось подтвердить связанную задачу для этого репозитория.\n\n"
                "Добавьте или исправьте в описании PR `Fixes RUM-12` либо `Closes #123` — "
                "проверка запустится автоматически. Если исправили сам тикет, напишите `/review`.\n\n"
                f"{refs_marker}\n{marker}"
            )
            run([
                "gh",
                "pr",
                "review",
                str(args.pr),
                "--repo",
                args.repo,
                "--request-changes",
                "--body",
                body,
            ])
            print(
                json.dumps({
                    "result": "missing_issue_requested",
                    "sha": args.sha,
                    "issue_refs_fingerprint": refs_fp_for_marker,
                })
            )
            return 0

        if args.verdict == "merge":
            merge_ok, merge_reason = can_merge_pr(
                pr,
                checks,
                args.sha,
                require_trusted_approval=True,
                current_issue_refs_fp=current_refs_fp,
            )
            if merge_ok:
                run([
                    "gh",
                    "pr",
                    "merge",
                    str(args.pr),
                    "--repo",
                    args.repo,
                    "--squash",
                    "--delete-branch",
                    "--match-head-commit",
                    args.sha,
                ])
                print(json.dumps({"result": "merged", "sha": args.sha, "checks": checks}))
            else:
                print(
                    json.dumps({
                        "result": "merge_blocked",
                        "sha": args.sha,
                        "reason": merge_reason,
                        "checks": checks,
                        "mergeable": pr.get("mergeable"),
                    })
                )
            return 0

        if not args.body_file:
            print(json.dumps({"error": "--body-file required for approve/changes"}))
            return 2

        body = Path(args.body_file).read_text(encoding="utf-8").strip()
        if args.verdict == "approve":
            edge_meta = parse_edge_hunter_marker(body)
            if edge_meta:
                if edge_meta["result"] == "fail" or (
                    edge_meta["mode"] == "required" and edge_meta["result"] == "blocked"
                ):
                    print(
                        json.dumps({
                            "error": "approve_blocked_by_edge_hunter",
                            "edge_hunter": edge_meta,
                        })
                    )
                    return 2
                if edge_meta["class"] in {"1", "2", "3"}:
                    print(
                        json.dumps({
                            "error": "approve_blocked_by_edge_hunter_finding",
                            "edge_hunter": edge_meta,
                        })
                    )
                    return 2

        status_label = "approved" if args.verdict == "approve" else "changes_requested"
        marker = f"<!-- review-sha:{args.sha} status:{status_label} -->"
        full_body = f"{body}\n\n{refs_marker}\n{marker}"

        if args.verdict == "changes":
            run([
                "gh",
                "pr",
                "review",
                str(args.pr),
                "--repo",
                args.repo,
                "--request-changes",
                "--body",
                full_body,
            ])
            print(json.dumps({"result": "changes_requested", "sha": args.sha, "checks": checks}))
            return 0

        run([
            "gh",
            "pr",
            "review",
            str(args.pr),
            "--repo",
            args.repo,
            "--approve",
            "--body",
            full_body,
        ])
        merge_ok, merge_reason = can_merge_pr(
            pr,
            checks,
            args.sha,
            require_trusted_approval=False,
            current_issue_refs_fp=current_refs_fp,
        )
        if merge_ok:
            run([
                "gh",
                "pr",
                "merge",
                str(args.pr),
                "--repo",
                args.repo,
                "--squash",
                "--delete-branch",
                "--match-head-commit",
                args.sha,
            ])
            print(json.dumps({"result": "merged", "sha": args.sha, "checks": checks}))
        else:
            print(
                json.dumps({
                    "result": "approved_waiting_ci",
                    "sha": args.sha,
                    "reason": merge_reason,
                    "checks": checks,
                    "mergeable": pr.get("mergeable"),
                })
            )
        return 0
    finally:
        if should_release_lock:
            release_lock(args.repo, args.pr, args.sha, lock_token)


def main() -> int:
    parser = argparse.ArgumentParser(description="Deterministic PR review gate for collaborator PRs")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_scan = sub.add_parser("scan")
    p_scan.add_argument("--repos", nargs="*", help="Repos to scan (defaults to LOCAL_REPOS)")
    p_scan.add_argument("--lock", action="store_true", help="Acquire review lock for items needing review")
    p_scan.set_defaults(func=cmd_scan)

    p_ins = sub.add_parser("inspect")
    p_ins.add_argument("repo", help="owner/name, e.g. rumap/rumap")
    p_ins.add_argument("pr", type=int)
    p_ins.add_argument("--lock", action="store_true", help="Acquire review lock")
    p_ins.set_defaults(func=cmd_inspect)

    p_wt_c = sub.add_parser("worktree-create")
    p_wt_c.add_argument("repo")
    p_wt_c.add_argument("pr", type=int)
    p_wt_c.add_argument("--sha", required=True)
    p_wt_c.set_defaults(func=cmd_worktree_create)

    p_wt_d = sub.add_parser("worktree-cleanup")
    p_wt_d.add_argument("repo")
    p_wt_d.add_argument("--path", required=True)
    p_wt_d.set_defaults(func=cmd_worktree_cleanup)

    p_act = sub.add_parser("act")
    p_act.add_argument("repo")
    p_act.add_argument("pr", type=int)
    p_act.add_argument("--sha", required=True)
    p_act.add_argument(
        "--verdict",
        choices=["approve", "changes", "missing_issue", "merge", "defer"],
        required=True,
    )
    p_act.add_argument("--body-file")
    p_act.add_argument("--lock-token")
    p_act.add_argument("--issue-refs")
    p_act.set_defaults(func=cmd_act)

    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
