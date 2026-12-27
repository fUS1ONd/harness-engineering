# Автоматический гейт ревью и авто-мерджа коллабораторских PR

Система проверяет все открытые не-draft PR от контрибьюторов (кроме `fus1ond`), постит отчёт на GitHub и автоматически мерджит PR (`--squash --delete-branch --match-head-commit <sha>`), если получено доверенное `approve`, все CI checks зелёные, нет конфликтов, PR не draft и нет чужих `CHANGES_REQUESTED`.

## Компоненты

- **Детерминированный скрипт:** [scripts/pr-review-gate.py](../scripts/pr-review-gate.py)
  - `scan --lock` / `inspect <repo> <pr> --lock` — обходит репозитории из `LOCAL_REPOS`, атомарно ставит lock с `lock_token` (`LOCK_TTL_SECONDS = 3600`) на `(repo, pr, head_sha)`, извлекает ссылки на задачи (сначала Linear `RUM-XX` по приоритету keyword → URL → title/ветка → body → commits с защитой от `rum-123` в числовом regex ветки, затем fallback на GitHub Issues `#N`), собирает контекст с GitHub (PR, комменты, прошлые ревью, inline-комменты, связанные GitHub issues + их обсуждения, `referenced_items`), вычисляет `issue_refs_fingerprint`, `edge_hunter_mode` и `edge_hunter_reason` по `git diff --name-status -z --no-renames <base_sha> <head_sha>`. При наличии Linear-ссылок возвращает `action: "resolve_linear"` с `linear_issue_refs`, `linear_team_key`, `expected_linear_repo_label` и `issue_refs_fingerprint` (без вызова `gh issue view` для основного контракта).
  - `worktree-create <repo> <pr> --sha <head_sha>` / `worktree-cleanup <repo> --path <wt>` — создают и безопасно удаляют временный detached `git worktree` под `WORKTREE_ROOT` (`/var/tmp/pr-review-gate-worktrees`) с `flock` на git-операции и авто-очисткой просроченных worktree.
  - `act` — проверяет `lock_token` **до** любых мутаций на GitHub (при чужом токене завершается с ошибкой, не трогая чужой lock), сверяет актуальные ссылки PR с `--issue-refs` (при расхождении пропускает публикацию), поддерживает `--verdict defer` (безопасный выход при сбое Linear MCP с освобождением lock без публикации GitHub review), постит review с маркерами `<!-- issue-refs:v1 <fingerprint> -->` и `<!-- review-sha:<sha> status:<approved|changes_requested|missing_issue> -->`, блокирует `approve` при `edge-hunter:v1` с `result:fail`, `mode:required result:blocked` или находках классов `1`/`2`/`3`, проверяет доверенный `approved`, совпадение отпечатка ссылок и `!isDraft` перед обоими путями мерджа, и снимает lock в `finally` только при совпадении `--lock-token`.
- **T3 Code webhook-задача:** `Collaborator PR Auto-Review Gate` (`scheduled-task:2cd7b9ff-570a-40df-ab59-40695b6b9319`, `freshSession: true`, `coalesceWindowSeconds: 30`, авто-`settle` треда после завершения).
- **GitHub Actions триггер:** `.github/workflows/pr-review-trigger.yml` в каждом целевом репозитории (фильтрует `author != 'fus1ond'`, `!draft`, `workflow_run: completed && success`, ручной перезапуск `/review` и доверенный `/review hunt` через тот же `startsWith(..., '/review')`). Менять workflows в `rumap*` для `edge-case-hunter` не требуется.

## Схема ревью и `edge_hunter_mode`

| Роль | Когда запускается | Режим |
|---|---|---|
| `Spec` | Всегда | Соответствие связанным issues, обсуждениям и контрактам |
| `Standards` | Всегда | `AGENTS.md`, `CODING_STANDARDS.md`, `GLOSSARY.md` + запахи Фаулера |
| `Bugs / Correctness` | Всегда | Поиск гонок, утечек, паник, сломанных инвариантов и межмодульных стыков |
| `Edge Cases` (`edge-case-hunter`) | `required` / `auto` | Изолированный detached `worktree`, report-only (без коммитов/пушей в PR): catching-тесты, PBT, diff-only мутации |

`live-verifier` в автоматический per-PR гейт не включён (общие стенды/`ssh home`, отсутствие стенда в `rumap-core`, риск флаки-блокировок); он запускается отдельно перед релизом или на серии PR.

Правила вычисления `edge_hunter_mode` (в порядке приоритета):

1. Доверенный комментарий `/review hunt` после прошлого ревью (от `TRUSTED_HUNT_LOGINS`) → `required` (`trusted_force_hunt`).
2. Ошибка получения `git diff` → `required` (`diff_unavailable`, никогда не `skip`).
3. Прошлый доверенный `edge-hunter:v1` завершился `fail` или `blocked` → `required` (`previous_edge_hunter_<result>`).
4. Только документация, ассеты, тесты (`_test.go`, `src/test/`, `src/androidTest/`), codegen/lock-файлы → `skip` (`docs_tests_assets_only`).
5. `.sql` / миграции → `required` (`migration_or_sql`).
6. Критичные модули репозитория (в `rumap`: расчёты/БД/API/замер/воркеры/миграции; в `rumap-core`: пакеты ядра; в `rumap-android`: `go/*` и JNI/net/store/auth/worker/protocol в Kotlin; в `rumap-node`: `crates/*/src/*`) → `required` (`critical_module`).
7. Не-критичные прод-файлы с рискованными конструкциями в добавленных строках (конкурентность/локи, SQL/транзакции, парсинг/крипто/HTTP/JNI, retry/deadline/lease/panic/recover или ≥5 строк ветвлений) → `required` (`risky_branching`).
8. Остальные прод-файлы (UI-вёрстка, инструменты, `go.mod`, `Cargo.toml`, `build.gradle*`, `Dockerfile`) → `auto` (`non_critical_prod_change`). В режиме `auto` охотник вправе вернуть быстрый `SKIP` с причиной в теле ревью.

## Формат секции `## Edge Cases` в GitHub review

Описание самого PR не редактируется — результат добавляется четвёртой секцией в тело GitHub review:

```markdown
## Edge Cases
**FAIL** · required · Go · 8 мутаций, 7 убито
- Класс 1 — `internal/foo/parser.go:84`
- Вход `…` нарушает контракт #123. Ожидалось `…`, получено `…`.
- Воспроизведение — `go test ./internal/foo -run TestBoundary`
<details><summary>Тест и красный вывод</summary>
...самодостаточный тест и короткий вывод...
</details>
<!-- edge-hunter:v1 mode:required result:fail class:1 -->
```

- Классы `1` и `2` с воспроизводимым красным тестом → `changes`.
- Класс `3` (продуктовая развилка) → `changes` с явным вопросом владельцу (после решения — повторный `/review`).
- Выживший мутант без красного бага отмечается как пробел покрытия (`class:gap`) и не блокирует `approve` сам по себе.
- Таймаут или невозможность прогнать проверки при `mode:required` → `result:blocked`, `approve` заблокирован.
- На один репозиторий тесты сериализуются через `flock <flock_path>` с очисткой чувствительных переменных окружения (`test_env_prefix`) и `timeout 600`.
- `edited` при том же SHA не перезапускает обычное завершённое ревью (перезапускается только `missing_issue` либо ручным `/review` / доверенным `/review hunt`).

## Гарантии безопасности скрипта

- Маркеры `review-sha`, `issue-refs:v1` и `edge-hunter:v1` читаются **только** из `reviews` от `TRUSTED_GATE_LOGINS` (комментарии к PR и чужие ревью игнорируются).
- Отпечаток ссылок (`<!-- issue-refs:v1 linear:RUM-12 | github:42 | none -->`) предотвращает бесконечный цикл повторных `missing_issue` при том же SHA (skip до MCP и до захвата lock) и блокирует авто-мерж при смене связанного тикета после `approve`.
- Lock создаётся атомарно (`O_CREAT | O_EXCL`) с уникальным токеном, проверяется **до** любых мутаций в `act` и снимается в `finally` только своим владельцем через `--lock-token`.
- При сбое Linear MCP агент вызывает `act --verdict defer --lock-token <token>`: lock освобождается, замечание автору не публикуется.
- Перед мерджем проверяются `OPEN`, `!isDraft`, зелёный CI, `MERGEABLE`, отсутствие чужих `CHANGES_REQUESTED`, доверенный `approved` на этот SHA, неизменность ссылок на задачи и передаётся `--match-head-commit <sha>`.

## Актуальный промпт для `Collaborator PR Auto-Review Gate`

> [!IMPORTANT]
> Обновлять промпт живой webhook-задачи в T3 Code **после** вливания изменений в `/root/harness-engineering` (`main`), чтобы старый скрипт не получил неизвестные флаги `--lock-token` / `--issue-refs` / `--verdict defer` / `worktree-create`.

```text
Получен сигнал о событии в коллабораторском PR. Выполни детерминированный цикл ревью и авто-мерджа:

1. Запусти: `python3 /root/harness-engineering/scripts/pr-review-gate.py scan --lock`
2. Если `items` пустой — сразу перейди к шагу 6 (auto-settle).
3. Для каждого элемента из `items` обработай `action`:
   - `action == "merge_ready"` → выполни `python3 /root/harness-engineering/scripts/pr-review-gate.py act <repo> <pr> --sha <head_sha> --verdict merge`.
   - `action == "missing_issue"` → выполни `python3 /root/harness-engineering/scripts/pr-review-gate.py act <repo> <pr> --sha <head_sha> --verdict missing_issue --issue-refs <issue_refs_fingerprint>`.
   - `action == "resolve_linear"` → получи все тикеты из `linear_issue_refs` через Linear MCP (`RetrieveEntities`, `type: "Issue"`, с `selectByType.Issue`: `identifier`, `title`, `url`, `status`, `description`, `team`, `labels`, `archivedAt`, `trashed`, `comments`, `parentIssue`, `subIssues`, `relations`; при наличии `parentIssue` дочитай его `description` и `comments`):
     - Если Linear MCP недоступен, вернул ошибку, таймаут или неполный ответ — НЕ публикуй review и НЕ ставь `missing_issue`, сразу выполни `python3 /root/harness-engineering/scripts/pr-review-gate.py act <repo> <pr> --sha <head_sha> --verdict defer --lock-token <lock_token>` и перейди к следующему элементу.
     - Проверь КАЖДЫЙ тикет из `linear_issue_refs`: тикет найден, `team.key == linear_team_key` (`RUM`), `trashed != true`, `archivedAt` отсутствует, и среди `labels` есть ровно одна метка `repo › *`, совпадающая с `expected_linear_repo_label`.
     - Если хотя бы один тикет не прошёл проверку — НЕ подменяй его GitHub-тикетом, выполни `python3 /root/harness-engineering/scripts/pr-review-gate.py act <repo> <pr> --sha <head_sha> --verdict missing_issue --lock-token <lock_token> --issue-refs <issue_refs_fingerprint>` и перейди к следующему элементу.
     - Если все тикеты валидны — перейди к запуску ревью ниже, передав загруженные Linear-тикеты (`linear_issues`) вместе с остальным контекстом PR.
   - `action == "review"` (либо валидированный `resolve_linear`) → запусти параллельно независимых сабагентов (`invoke_subagent`, `TypeName: "self"`, `Model: "inherit"`), передав каждому весь собранный контекст (`repo_path`, `diff_cmd`, `commits`, `pr_body`, `pr_comments`, `pr_reviews`, `inline_review_comments`, `previous_gate_review`, `linear_issues` (если есть), `issues` (если есть) с `comments`, `parent` + `parent.comments`, `sub_issues`, `sibling_issues`, `referenced_items`):
     - **Spec**: соответствие связанным задачам (Linear и/или GitHub) и принятым в их обсуждениях решениям (пропущенные требования, scope creep, неверная реализация; если есть `previous_gate_review`, проверь закрытие прошлых замечаний).
     - **Standards**: проверка по `AGENTS.md`, `CODING_STANDARDS.md`, `GLOSSARY.md` целевого репо + запахи Фаулера (разделяй жёсткие нарушения и ниты / judgement calls).
     - **Bugs / Correctness**: поиск багов, гонок, утечек, паник, сломанных инвариантов, граничных случаев и сломанного удалённого поведения с конкретным сценарием воспроизведения.
     - **Edge Cases (`edge-case-hunter`)**:
       - Если `edge_hunter_mode == "skip"` — сабагент не запускай, в отчёт добавь `## Edge Cases\n**SKIP** · skip · <edge_hunter_reason>\n<!-- edge-hunter:v1 mode:skip result:skip class:none -->`.
       - Если `edge_hunter_mode` равен `"required"` или `"auto"` — создай detached worktree командой `python3 /root/harness-engineering/scripts/pr-review-gate.py worktree-create <repo> <pr> --sha <head_sha>`, передай сабагенту путь `worktree_path`, `flock_path`, `test_env_prefix`, `test_hint`, `edge_hunter_mode`, `edge_hunter_reason` и инструкцию `/root/.gemini/config/skills/edge-case-hunter/hunter.md` (report-only: НЕ коммитить и НЕ пушить в PR, тесты запускать через `flock <flock_path> <test_env_prefix> <cmd>`, все красные тесты и фрагменты вывода вернуть прямо в ответе, все мутации откатить). После завершения сабагента (включая ошибку/таймаут) ОБЯЗАТЕЛЬНО выполни `python3 /root/harness-engineering/scripts/pr-review-gate.py worktree-cleanup <repo> --path <worktree_path>`.
4. Для каждого проверенного PR (`review` или валидированный `resolve_linear`):
   - Собери структурированный отчёт на русском (разделы `## Spec`, `## Standards`, `## Bugs / Correctness`, `## Edge Cases` с маркером `<!-- edge-hunter:v1 mode:<...> result:<...> class:<...> -->`, кликабельные `file:line`, без упоминания ИИ) во временный файл внутри текущего worktree. Описание самого PR не редактируй.
   - Вердикт:
     - `changes` — если есть хотя бы один блокер в `Spec`/`Standards`/`Bugs`, либо `edge-hunter` вернул `fail`/`class:1`/`class:2`/`class:3`, либо `mode:required` завершился `blocked`.
     - `approve` — только если 0 блокеров, 0 находок классов 1/2/3 и `required` не в `blocked` (ниты и выживший мутант без красного бага `class:gap` не блокируют `approve`).
   - Запусти: `python3 /root/harness-engineering/scripts/pr-review-gate.py act <repo> <pr> --sha <head_sha> --verdict <approve|changes> --lock-token <lock_token> --issue-refs <issue_refs_fingerprint> --body-file <file>`.
   - Удали временный файл отчёта.
5. Не оставляй незакоммиченных временных файлов и необработанных detached worktree.
6. ОБЯЗАТЕЛЬНО в самом конце вызови `t3_thread_organize` с `action: "settle"` (без `threadId`).
```

## Как подключить новый репозиторий

> [!IMPORTANT]
> На бесплатном тарифе GitHub **organization-level secrets не передаются в приватные репозитории**. Секреты нужно обязательно ставить на уровне каждого репозитория (`--repo`).

1. **Проставить repository-level секреты в новом репо** (взять значения из существующего репо или при пересоздании webhook-задачи в T3 Code):
   ```bash
   gh secret set T3_PR_GATE_WEBHOOK_URL --repo <org>/<repo> --body "<webhook_url>"
   gh secret set T3_PR_GATE_WEBHOOK_SECRET --repo <org>/<repo> --body "<hmac_secret>"
   ```

2. **Скопировать workflow-триггер** в дефолтную ветку нового репозитория (если PR также открываются в `dev`, добавить файл и в `dev`):
   - Источник: `/root/rumap-core/.github/workflows/pr-review-trigger.yml`
   - Целевой путь: `<repo>/.github/workflows/pr-review-trigger.yml`

3. **Добавить репозиторий в `LOCAL_REPOS`** (и при необходимости в `CRITICAL_PATH_PATTERNS` и `REPO_TEST_HINTS`) в [scripts/pr-review-gate.py](../scripts/pr-review-gate.py):
   ```python
   LOCAL_REPOS = {
       "rumap/rumap": "/root/rumap",
       "rumap/rumap-core": "/root/rumap-core",
       "rumap/rumap-android": "/root/rumap-android",
       "rumap/rumap-node": "/root/rumap-node",
       "<org>/<repo>": "/root/<repo>",
   }
   ```

4. **Проверить локально:**
   ```bash
   python3 /root/harness-engineering/scripts/pr-review-gate.py scan --repos <org>/<repo>
   ```
