#!/usr/bin/env bash
# Хук ACTIONS_RUNNER_HOOK_JOB_COMPLETED для self-hosted раннеров GitHub Actions.
# Чистит только временные подкаталоги внутри TMPDIR/GOTMPDIR конкретного раннера,
# не удаляя сам каталог _work/_temp и никогда не ломая завершение джобы.
set -uo pipefail

clean_dir() {
  local dir="${1:-}"
  [[ -n "$dir" ]] || return 0
  case "$dir" in
    /opt/gh-runners/*|/dev/shm/gh-runner-*) ;;
    *) return 0 ;;
  esac
  [[ -d "$dir" && ! -L "$dir" ]] || return 0
  find "$dir" -mindepth 1 -maxdepth 1 \
    \( -name 'go-build*' -o -name 'go-link-*' -o -name 'Test*' -o -name 'rustc*' -o -name 'cargo*' -o -name '.tmp*' \) \
    -exec rm -rf -- {} + 2>/dev/null || true
}

clean_dir "${TMPDIR:-}"
if [[ "${GOTMPDIR:-}" != "${TMPDIR:-}" ]]; then
  clean_dir "${GOTMPDIR:-}"
fi
exit 0
