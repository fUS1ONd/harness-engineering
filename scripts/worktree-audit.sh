#!/usr/bin/env bash
# Аудит и консервативная очистка временных worktree t3/*.
# Основная логика — в scripts/worktree_audit.py; см. docs/worktree-audit.md.
set -euo pipefail

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
exec python3 "$script_dir/worktree_audit.py" "$@"
