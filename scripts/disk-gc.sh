#!/usr/bin/env bash
# Консервативная очистка мусора и предохранитель диска.
# Основная логика — в scripts/disk_gc.py; см. docs/disk-gc.md.
set -euo pipefail

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
exec python3 "$script_dir/disk_gc.py" "$@"
