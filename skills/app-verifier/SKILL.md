---
name: app-verifier
description: "Запуск по требованию агентской UI/UX и функциональной верификации приложения на живом стенде (`ssh home`): исследовательский прогон debug-сборки, white-box хуки, отчёт с инвариантами и рубрикой, дедупликация и owner-gated GitHub Issues. Use before handing a debug build to the owner or before a prod release."
---

# Агент-верификатор приложения

Скилл проводит полный исследовательский прогон приложения на стенде и превращает его в
структурированный отчёт с вердиктом готовности. Заведение GitHub Issues — только после
явного подтверждения владельца.

## Когда запускать

- Владелец просит проверить свежую debug-сборку перед ручной проверкой.
- Перед prod-релизом нужен независимый UI/UX и функциональный прогон.
- Нужно воспроизвести сложное сетевое или политическое состояние (`offline`, `degraded`,
  `degraded_cellular`, `vpn_active`, `care_pause`, `center_sync_error`, `disabled_protocols`)
  без реального радиомодуля.

Не запускай живой прогон в pre-commit или в CI на каждый PR: только по требованию.

## Предусловия

- Репозиторий `harness-engineering` и собранный debug APK `rumap-android`
  (`app/build/outputs/apk/debug/app-debug.apk`).
- Доступ по SSH к `home` (`ssh home`) и запущенный headless KVM-эмулятор на HDD
  `/mnt/data/android/` (SSD не трогаем).
- `python3` и `gh` (для дедупликации/создания issue), Node/`npx` для `@mobilenext/mobile-mcp`.

## Протокол прогона

### 1. Подготовка стенда

```bash
python3 scripts/app-verify.py --json prepare
python3 scripts/app-verify.py --json start
python3 scripts/app-verify.py --json ui-driver doctor --probe-mcp --require-device
```

`start` идемпотентно откатывает эмулятор к чистому снапшоту и открывает ADB-туннель
`127.0.0.1:15565`. Если `prepare`/`start` падают на инварианте HDD — остановись и
сообщи владельцу, не пытайся писать на SSD.

### 2. Установка debug-сборки

```bash
python3 scripts/app-verify.py --json install /root/rumap-android/app/build/outputs/apk/debug/app-debug.apk
python3 scripts/app-verify.py --json launch ru.rumap.android.debug
python3 scripts/app-verify.py --json logcat --clear
```

Зафиксируй в отчёте сборку и коммит под тестом. Все дальнейшие шаги выполняй на пакете
`ru.rumap.android.debug`.

### 3. Исследовательский прогон

Работай через UI-драйвер (accessibility-дерево и `@eN` refs, без хрупких координат):

```bash
python3 scripts/app-verify.py --json ui-driver call mobile_list_elements_on_screen
python3 scripts/app-verify.py --json ui-driver call mobile_click_on_screen_at_coordinates --args-json '{"ref":"@e7"}'
python3 scripts/app-verify.py --json ui-driver call mobile_type_keys --args-json '{"text":"Москва"}'
python3 scripts/app-verify.py --json ui-driver call mobile_swipe_on_screen --args-json '{"direction":"up"}'
python3 scripts/app-verify.py --json ui-driver call mobile_press_button --args-json '{"button":"BACK"}'
python3 scripts/app-verify.py --json ui-driver call mobile_save_screenshot --args-json '{"saveTo":"home.png"}'
```

Минимальный чеклист сценариев и краевых состояний (2-вкладочный UI и `rumap-core v0.16.0`):

- Первый запуск, онбординг батареи и региона, пустые состояния.
- 2-вкладочный UI: вкладки «Главная» и «Настройки», переходы назад; проверка отсутствия
  вырезанных сущностей (вкладка «Проверка», автокалибровка `A7`, бенчмарк, пресеты скорости,
  ручные ориентиры, кошелёк, технические `pps`/`fd_fuse`).
- Диалоги: выбор региона (`region`), журнал диагностики (`diaglog`), обновление (`update`).
- Моки сети/синхронизации/политик: `offline`, `degraded`, `degraded_cellular`, `vpn_active`,
  `care_pause`, `center_sync_error`, `disabled_protocols`, сброс в `clear`.
- Проверка ядра и хранилища по `diag.log` / `rumap.db`: удержание PPS без `Wallet` (`pacer_rate`),
  инкрементальная `node_tasks` + `census_only` и низкий оверхед на Центр (`0` HTTP в `OFF`/покое),
  сброс рамки `filtered → off` (`frame_discard`), схема `store.db v6` / миграция `v5 → v6`.
- Сброс локального состояния и повторный первый запуск.

White-box хуки debug-сборки (действуют только в `ru.rumap.android.debug`):

```bash
# Переход на экран/диалог (без длинного онбординга)
python3 scripts/app-verify.py --json debug navigate --target settings
python3 scripts/app-verify.py --json debug navigate --target update

# Мок сетевого/синхронизационного состояния
python3 scripts/app-verify.py --json debug mock-state --preset offline
python3 scripts/app-verify.py --json debug mock-state --preset care_pause
python3 scripts/app-verify.py --json debug mock-state --preset center_sync_error --error-message "Центр недоступен"
python3 scripts/app-verify.py --json debug mock-state --preset clear

# Симуляция состояния runtime
python3 scripts/app-verify.py --json debug simulate-runtime --action complete_onboarding --region-iso RU-MOW

# Сброс локальной БД/настроек и debug-overlay
python3 scripts/app-verify.py --json debug reset-state

# Read-only дамп диагностики (сохранить JSON локально на VPS через --output;
# опционально --device-output-path для записи внутри cacheDir на устройстве, алиас: --output-path)
python3 scripts/app-verify.py --json debug dump-diagnostics \
  --output .scratch/app-verify-<ts>/diag.json
```

Допустимые `--target`: `home`, `main`, `settings`, `region`, `diaglog`, `update`,
`battery_onboarding`, `region_onboarding`, `mandatory_update`.
Допустимые `--preset`: `clear`, `none`, `offline`, `degraded`, `degraded_cellular`,
`vpn_active`, `care_pause`, `center_sync_error`, `disabled_protocols`.
Допустимые `--action` для `simulate-runtime`: `complete_onboarding`, `set_context`,
`set_channel`, `set_power`. Если команда `debug` завершилась с ненулевым exit code или
`ok: false`, это дефект хука — зафиксируй его как находку.

Для каждой находки сохраняй: экран, шаги воспроизведения, ожидаемое и фактическое
поведение, скриншот и фрагмент `logcat`. Складывай артефакты в
`.scratch/app-verify-<ts>/`.

### 4. Инварианты стабильности

```bash
python3 scripts/app-verify.py --json logcat --package ru.rumap.android.debug \
  --output .scratch/app-verify-<ts>/logcat.txt --fail-on-error
```

Инвариант: `0` крашей и `0` ANR. Ненулевой код `--fail-on-error` — это `Blocker` в отчёте.

### 5. Обязательный cleanup

Останавливай стенд **всегда**, даже при падении прогона (оберни шаги 2–4 в
`trap`/`try/finally`):

```bash
python3 scripts/app-verify.py --json stop
```

Проверь, что эмулятор и SSH-туннель действительно остановлены.

### 6. Отчёт, сводка и дедупликация

Сформируй `run.json` со схемой:

```json
{
  "app": "rumap-android",
  "platform": "android",
  "build": "debug-<version>",
  "commit": "<sha>",
  "timestamp": "2026-11-24T20:00:00Z",
  "stand": "ssh home (KVM, HDD)",
  "artifact_dir": ".scratch/app-verify-<ts>",
  "scenarios_checked": ["..."],
  "invariants": {"crash_count": 0, "anr_count": 0, "scenarios_passed": 12, "scenarios_failed": 0, "details": []},
  "findings": [
    {
      "id": "B1",
      "title": "...",
      "severity": "Blocker",
      "screen": "settings",
      "steps": ["..."],
      "expected": "...",
      "actual": "...",
      "screenshots": ["artifacts/settings-crash.png"],
      "logcat_excerpt": "...",
      "category": "stability",
      "labels": ["bug", "status:needs-triage"]
    }
  ],
  "rubric": {
    "functional": {"score": 5, "notes": "..."},
    "ui": {"score": 4, "notes": "..."},
    "ux": {"score": 4, "notes": "..."},
    "stability": {"score": 5, "notes": "..."}
  }
}
```

Вердикт считается автоматически: `BLOCKED` при крашах/ANR/проваленных сценариях/находках `Blocker`,
`CONDITIONAL` при `Major` или любой оси рубрики `<= 3`, иначе `READY`.

Выгрузи открытые GitHub Issues, сгенерируй Markdown-отчёт с секцией кандидатов и краткую сводку:

```bash
gh issue list --repo <owner/repo> --state open --limit 200 \
  --json number,title,body,labels,url,state > .scratch/app-verify-<ts>/open-issues.json

python3 scripts/app-verify.py report --input .scratch/app-verify-<ts>/run.json \
  --open-issues .scratch/app-verify-<ts>/open-issues.json \
  --output .scratch/app-verify-<ts>/report.md
python3 scripts/app-verify.py report --input .scratch/app-verify-<ts>/run.json \
  --open-issues .scratch/app-verify-<ts>/open-issues.json --chat-summary

python3 scripts/app-verify.py --json issues dedup \
  --input .scratch/app-verify-<ts>/run.json \
  --open-issues .scratch/app-verify-<ts>/open-issues.json
```

Дедупликатор делит находки на точные дубли, возможные дубли (оба класса пропускаются при
`--approve-all-new`, но владелец может явно переопределить любой ID через `--approve <id>`)
и новые кандидаты. Отправь владельцу в чат T3 сводку и ключевые скриншоты.

### 7. Owner-gate для GitHub Issues

**Никогда не заводи issue без явного «ок» владельца.** Покажи список новых кандидатов,
дождись подтверждения и только затем выполни:

```bash
python3 scripts/app-verify.py --json issues create \
  --input .scratch/app-verify-<ts>/run.json \
  --repo <owner/repo> \
  --open-issues .scratch/app-verify-<ts>/open-issues.json \
  --approve M1,U1 \
  --confirm-owner-approval
```

Без `--confirm-owner-approval` команда завершается ошибкой и не вызывает `gh issue create`.
`--dry-run` безопасно показывает план (в том числе с `--approve-all-new`). По умолчанию новым
багам добавляется метка `status:needs-triage` (если не указана другая `status:*`-метка) без
`assignee`. При `--approve-all-new` дубли и возможные дубли пропускаются; явное указание ID
в `--approve` позволяет владельцу переопределить решение дедупликатора.

## Жёсткие правила

- Живой прогон — только по требованию; не встраивай его в pre-commit или обязательный CI.
- Все Android-артефакты — строго на HDD `/mnt/data/android/`; SSD не трогать.
- Стенд останавливается в cleanup всегда.
- Issue создаются только после явного подтверждения владельца.
- В отчёте и телах issue не должно быть упоминаний инструментов и авторства генерации.
