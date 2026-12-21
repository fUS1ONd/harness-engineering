# Оркестрация в T3 Code и работа с делегатами

Репозиторные правила конкретного проекта могут уточнять этот документ (например, пороги параллельности или команды сборки), но не отменяют базовую дисциплину T3 Code.

## Ветки, PR и worktree

- **Двухуровневая схема веток и PR (`PR тикета → feat/<slug> → PR в dev`):** на усилие заводится интеграционная ветка `feat/<slug>` (от `origin/dev` или целевой ветки репо) и публикуется на `origin`. Каждый тикет проходит проверку и вливается через отдельный PR в `feat/<slug>` (без жёстких числовых капов по строкам кода — тикеты режутся по смыслу на этапе `/to-tickets`), а после завершения усилия и сквозного `live-verifier` ветка `feat/<slug>` вливается одним PR в `dev`. В `main`-only репо без PR тикеты вливаются локально через `land-ticket` (`merge_mode: "local_ff"`).
- Исполнитель запускается в изолированном worktree (`delegate_task` с `isolation: "worktree"`).
- Стартовый `cwd` в T3 — вне репозитория, поэтому **каждую** команду `run_command` начинать с `cd <путь_к_worktree> &&`.
- Новый worktree создаётся от базовой ветки (`origin/<default>` при включённом `newWorktreesStartFromOrigin: true`, либо от `HEAD` корня проекта), а не от ветки усилия. Первый шаг брифа исполнителя — подтянуть ветку усилия (`git fetch <путь_к_worktree_усилия> <ветка>:<ветка>` или `git fetch origin <ветка>`) и убедиться, что он на её базе (`git merge-base --is-ancestor ...`), иначе `git reset --hard <ветка>`.
- Детерминированный гейт перед слиянием ведёт капсула `capsules/land-ticket` (`scripts/skillcache-run run /root/harness-engineering/capsules/land-ticket --state <path/to/state.json> '<JSON>'`, подробности — [capsules/README.md](../capsules/README.md)): обязательный непустой `check_command`, запрет silent skip (`forbid_skipped: true`), проверка изоляции `edge-case-hunter`, rebase поверх `feat/<slug>`, затем либо `merge_mode: "pr_ready"` (ветка готова к `live-verifier` и PR в `feat/<slug>`, после мержа PR `effort_worktree` делает `git pull --ff-only origin feat/<slug>` и удаляет временный worktree), либо `merge_mode: "local_ff"` (локальный `git merge --ff-only` и cleanup). Потолок ремонта на `land-ticket` — **2 раунда**, иначе эскалация. Проверить забытые worktree и ветки можно через `scripts/worktree-audit.sh <путь_к_репо>`.

## Дисциплина `delegate_task` и фоновые задачи

- **Фоновые задачи (`background-wait.py`):** в `~/.gemini/config/hooks.json` работает глобальный `Stop`-хук `background-wait.py` (потолок 15 мин, `timeout: 930`), который при `fullyIdle: false` удерживает ACP-ход открытым до завершения не-демон фоновых задач Antigravity (`run_command > 10s` по PID дочернего процесса `agy-real`, нативные `invoke_subagent`/воркфлоу) и возвращает `continue` с живыми правами T3 Code. Демоны (`IsDaemon: true`) игнорируются; при превышении 15 мин хук один раз просит агента сообщить статус/лог и отпускает ход.
  - Если `run_command` ушла в фон (`RUNNING` / `task-*`), завершай ход без поллинга `manage_task` — хук дождётся завершения и автоматически продолжит ход.
  - Внутри делегата по-прежнему предпочитай быстрые точечные проверки (`WaitMsBeforeAsync: 10000`), а полный прогон тестов и сборки делай в `land-ticket`.
- Временные файлы и скриншоты для `read_file` сохранять внутри worktree (удаляя до `git commit`) или в `brain/<id>/scratch/`, никогда в `/tmp`.
- Вместо `git commit --amend` делать новый коммит или `git reset --soft HEAD~1 && git commit -m ...`.
- Ожидание PR и тредов вести через `watch_pull_request` и `t3_thread_wait`, без `schedule` и без циклов `sleep`.

## Лимиты, модели и утилиты хоста

- Выбор моделей — строго по `/root/.gemini/config/skills/vybor-modeli/SKILL.md`:
  - оркестрация (`obshchii-orkestrator`, `implement-spec`), двухосевое ревью (`Standards`/`Spec`) и `edge-case-hunter` — `antigravity` · `gemini-4-neon` (`medium`, на сложных — `high`);
  - простые и средние исполнители кода — `gemini-helium` (`medium`/`high`) при остатке пула AGY `≥ 40%`, резерв при AGY `< 40%` — `opencode` (`deepseek/deepseek-flash`, `variant: "high"`);
  - живой верификатор `live-verifier` — `gemini-helium` `high` (подъём на `gemini-4-neon` `medium`/`high` при сложных сбоях, гонках или сквозном прогоне серии);
  - `gemini-4-hydrogen`, `gemini-4-argon` и `gemini-4-carbon` `"low"` не используются.
- Контроль контекста и эстафета (`~200k`): в `~/.gemini/config/hooks.json` работает синхронный `PreInvocation` хук `context-guard.py` (175k — предупреждение, 200k — стоп-лимит, 260k — аварийная остановка). При достижении ~200k агент записывает состояние в `hod.md` (внутри worktree / `.scratch/`, не коммитить), запускает преемника через `t3_thread_launch` с брифом и ссылкой на `hod.md`, а **преемник первым делом закрывает старый тред** (`t3_thread_organize{action: "settle", threadId: "<старый тред>"}`). Перед каждой волной проверяй остаток квоты через `ctx`.
- Утилиты хоста: искать по коду через `rg` или `git grep` (в `grep` флаги `-B/-A` ставить до `--`); шаги GitHub Actions смотреть через `gh run view <id> --json jobs`, сырые логи — с `--allow-escape-sequences`; многострочный Python запускать через `python3 - <<'EOF'`.

## 4-шаговая верификация тикета

1. **Коммит-барьер:** после исполнителя (`implement`) оркестратор пачки (`implement-spec`) проверяет `git -C <wt> status --porcelain` (пусто) и фиксирует `<SHA>`.
2. **Параллельная тройка от `<SHA>`:** `Standards` (`code-review`, read-only) + `Spec` (`code-review`, read-only) + `edge-case-hunter` (отдельный `worktree`, 1 новый тестовый файл, PBT, 5–10 diff-only мутаций с откатом, удаление зелёных) → **1 общий фикс-пасс** в worktree исполнителя.
3. **`land-ticket` ($0 детерминистика):** непустой `check_command` без silent skip, проверка изоляции `edge-case-hunter`, rebase на `feat/<slug>` (max **2 раунда** ремонта → эскалация).
4. **`live-verifier` + PR тикета в `feat/<slug>`:** 1 свежий read-only саб на проверенной ветке тикета (бинарный пропуск только если нет наблюдаемого поведения или стенда в репо; блокировка до `PASS`, max 2 фикса; возврат 10–25 строк, сырые логи в `.scratch/<slug>/verify/`), затем открытие и слияние PR тикета в `feat/<slug>` (либо `local_ff` в `main`-only репо). В конце серии из 3+ связанных тикетов `obshchii-orkestrator` запускает сквозной `live-verifier` (1–3 саба по 1 оси риска), после чего открывает итоговый PR `feat/<slug> → dev`.
- **Жёсткое правило для ревьюера:** любое решение в виде костыля, обходного таймера, молчаливого проглатывания ошибки или «оправдательного» комментария вместо фикса первопричины — **повод завернуть PR**.
