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
5. Среди ignored-файлов нет ценных данных. **Важно:** `git worktree remove` без `--force` в Git 2.43 молча удаляет ignored-файлы, поэтому аудит сам проверяет ignored-пути до вызова `git worktree remove` (через `git status --porcelain=v1 -z --ignored=matching --untracked-files=all` и обход `os.walk(..., followlinks=False)`). Запрещено всё, кроме узкого allowlist:
   - Python-кеши: `__pycache__/`, `.pytest_cache/`, `*.pyc`.
   - Cargo `target/` — **только** при одновременном выполнении всех условий: в корне worktree есть файл `Cargo.toml`, `target/` является обычным каталогом (не симлинком), внутри есть обычный файл `target/CACHEDIR.TAG` (не симлинк) с валидной сигнатурой `Signature: 8a477f597d28d172789f06886806bc55`, и отсутствует `target/criterion` (ни каталога/файла, ни симлинка — базовые замеры `criterion` защищены).
   - `.scratch/` (включая `.scratch/land-*.json`), `.env`, `*.local`, `*.pem`, `*.key` и прочие секреты/черновики **никогда** не попадают в allowlist и всегда блокируют удаление. Симлинки внутри ignored-каталогов не разыменовываются и безопасно блокируют удаление.
6. Worktree не `locked`.
7. Возраст worktree не меньше `--min-age-hours`.
8. Есть подтверждение `owner_settled` из `--settled-threads-json`; без него в `--apply`
   кандидат пропускается с причиной `owner_settled_unknown`. Автоудаление веток отключено:
   удаляется только worktree, локальная ветка остаётся.

Удаление выполняется строго командой `git worktree remove <path>` **без `--force`** (поскольку в Git 2.43 она молча стирает ignored-файлы, защита ценных ignored-путей целиком лежит на пункте 5 выше).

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
`owner_settled_unknown`). В записях `skipped` список `valuable_ignored` ограничен первыми **20**
путями (`MAX_VALUABLE_IGNORED = 20`); если ценных ignored-файлов больше 20, обход каталога
останавливается досрочно и выставляется флаг `"valuable_ignored_truncated": true`. `summary`
содержит `mode`, `total_worktrees`, `candidates`, `skipped`, `removed`, `errors`.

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
