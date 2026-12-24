# Аудит и очистка временных worktree (`worktree-audit`)

`scripts/worktree-audit.sh` (обёртка над `scripts/worktree_audit.py`) находит забытые временные
worktree `t3/*` и влитые локальные ветки `t3/*`. По умолчанию это **read-only dry-run**.

## Использование

```bash
scripts/worktree-audit.sh <путь_к_репо>                 # человекочитаемый dry-run
scripts/worktree-audit.sh <путь_к_репо> --json          # машиночитаемый отчёт в stdout
scripts/worktree-audit.sh <путь_к_репо> --json \
  --report-out "$HOME/.local/state/harness-engineering/worktree-audit.json"
scripts/worktree-audit.sh <путь_к_репо> --apply \
  --managed-root "$HOME/.t3/worktrees" \
  --min-age-hours 24 \
  --settled-threads-json /path/to/settled.json
```

Флаги: `--json`, `--apply`, `--managed-root <path>` (по умолчанию `$HOME/.t3/worktrees`),
`--min-age-hours <часы>` (по умолчанию `24`), `--settled-threads-json <path>`,
`--report-out <path>` (атомарная запись JSON-отчёта с созданием каталогов).

## Защиты `--apply`

Кандидат удаляется только если одновременно выполнены все условия (проверка повторяется прямо
перед каждым удалением):

1. Путь worktree строго внутри `--managed-root`; главный worktree, интеграционные `feat/*`,
   detached и прочие неизвестные worktree пропускаются всегда.
2. Ветка начинается строго с `t3/`.
3. Точный `HEAD` SHA является предком `origin/dev` или `origin/main` либо совпадает с
   `headRefOid` подтверждённого merged PR в `dev`/`main`. `git cherry` попадает в отчёт только
   как справка и **не** является основанием для удаления.
4. Нет tracked/staged/untracked изменений и незавершённых Git-операций (`rebase-merge`,
   `rebase-apply`, `MERGE_HEAD`, `CHERRY_PICK_HEAD`, `BISECT_LOG`).
5. Среди ignored-файлов нет ценных данных: запрещено всё, кроме узкого allowlist
   (`__pycache__/`, `.pytest_cache/`, `*.pyc`). `.scratch/`, `.env`, `*.local`, `*.pem`, `*.key`
   и прочие секреты/черновики блокируют удаление.
6. Worktree не `locked`.
7. Возраст worktree не меньше `--min-age-hours`.
8. Есть подтверждение `owner_settled` из `--settled-threads-json`; без него в `--apply`
   кандидат пропускается с причиной `owner_settled_unknown`. Автоудаление веток отключено:
   удаляется только worktree, локальная ветка остаётся.

Удаление выполняется строго командой `git worktree remove <path>` **без `--force`**.

## Формат `--settled-threads-json`

Подтверждением считается JSON-массив строк или объектов, либо объект с массивом
`settled_threads`/`settled_worktrees`/`threads`, либо словарь `{"<id>": true}`. Для объекта
подтверждение должно быть явным: `{"settled": true}` или `{"status": "settled"}`. Идентификатор
может совпадать с путём worktree, basename каталога worktree, именем ветки или T3 thread id —
достаточно одного из полей `worktree`/`path`/`branch`/`thread`/`thread_id`/`id`/`name`.

```json
[
  {"worktree": "/root/.t3/worktrees/example", "branch": "t3/example", "settled": true}
]
```

## JSON-отчёт

Поля: `repo`, `base_branch`, `timestamp`, `candidates`, `skipped`, `errors`, `summary`.
`candidates` — worktree, прошедшие механические защиты (в dry-run туда попадают и кандидаты с
`owner_settled: false`; в `--apply` без подтверждения они уходят в `skipped` с причиной
`owner_settled_unknown`). `summary` содержит `mode`, `total_worktrees`, `candidates`, `skipped`,
`removed`, `errors`.

## Ежедневный read-only прогон через systemd

Шаблоны юнита и таймера лежат в `docs/templates/harness-worktree-audit.service` и
`docs/templates/harness-worktree-audit.timer`. Они запускают только сухой отчёт
`--json --report-out` в `$HOME/.local/state/harness-engineering/worktree-audit.json`.
**Никогда не добавляйте `--apply` в таймер**: массовое удаление выполняется вручную после разбора
отчёта и подтверждения `owner_settled`.

```ini
# ~/.config/systemd/user/harness-worktree-audit.service
[Unit]
Description=Read-only аудит временных worktree harness-engineering

[Service]
Type=oneshot
ExecStart=/root/harness-engineering/scripts/worktree-audit.sh /root/rumap --json --report-out %h/.local/state/harness-engineering/worktree-audit.json
```

```ini
# ~/.config/systemd/user/harness-worktree-audit.timer
[Unit]
Description=Ежедневный read-only аудит временных worktree

[Timer]
OnCalendar=daily
Persistent=true

[Install]
WantedBy=timers.target
```

```bash
systemctl --user daemon-reload
systemctl --user enable --now harness-worktree-audit.timer
```

`scripts/orchestration-preflight.py` при наличии этого отчёта выводит одну информационную строку
`worktree_audit_report` (`PASS`/`WARN`) с числом кандидатов; статус не блокирует запуск.
