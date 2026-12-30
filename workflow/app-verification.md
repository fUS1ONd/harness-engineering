# Агентская верификация приложений (UI/UX и функционал)

Регламент запуска ИИ-агента-тестировщика перед выдачей debug-сборки владельцу или перед prod-релизом. Архитектурное решение зафиксировано в [ADR-0001](../docs/adr/0001-agent-app-verification-harness.md).

## Архитектура стенда

1. **Быстрый слой (VPS, без эмулятора):** Compose UI / screenshot-тесты на JVM.
2. **Живой стенд (`ssh home`, KVM):** headless Android Emulator на `home-server` (`/dev/kvm`), развёрнутый строго на HDD `/mnt/data/android/` (SSD `/dev/sda2` не трогаем). Доступен с VPS по SSH-туннелю `adb`.
3. **Опционально:** T3 Device Hub / реальный телефон (только для проверок реальной сети/VPN/SIM).

## Ручки агента

- **Тонкий CLI стенда (`scripts/app-verify.py`):** платформо-независимый верхний уровень (`--platform android`, расширяемый под веб/боты) + адаптер Android KVM на `ssh home` (жёсткий инвариант HDD `/mnt/data/android/`):
  - `python3 scripts/app-verify.py --json platforms` — список зарегистрированных платформенных адаптеров.
  - `python3 scripts/app-verify.py --json prepare` — проверить HDD-инвариант, SDK, AVD и снапшот `clean-base`.
  - `python3 scripts/app-verify.py --json start` (`up`) — поднять или откатить эмулятор к `clean-base`, открыть SSH-туннель ADB (`127.0.0.1:15565`) и дождаться состояния `device`.
  - `python3 scripts/app-verify.py --json status` — статус эмулятора, туннеля и локального `adb`.
  - `python3 scripts/app-verify.py --json install <path/to/app-debug.apk>` — установить debug APK.
  - `python3 scripts/app-verify.py --json launch <package>` — запустить приложение (`am start -W`).
  - `python3 scripts/app-verify.py --json screenshot <out.png>` — снять и провалидировать PNG-скриншот.
  - `python3 scripts/app-verify.py --json logcat [--package <pkg>] [--output <log.txt>] [--fail-on-error]` — выгрузить `logcat` и проверить инвариант `0 crash / 0 ANR`.
  - `python3 scripts/app-verify.py --json snapshot-save [name]` — сохранить чистый базовый снапшот на HDD.
  - `python3 scripts/app-verify.py --json stop` (`down`) — остановить эмулятор и закрыть SSH-туннель.
- **UI-драйвер (`@mobilenext/mobile-mcp@1.0.20`):** чтение компактного accessibility-дерева с `@eN`-ссылками (`ref`, без привязки к координатам), тапы по `ref`, ввод текста, свайпы, аппаратные кнопки (`BACK`/`HOME`/`ENTER`) и снятие скриншотов поверх проброшенного ADB (`127.0.0.1:15565`):
  - `python3 scripts/app-verify.py ui-driver mcp-config` — сгенерировать JSON-фрагмент `mcpServers` для подключения MCP-клиента агента.
  - `python3 scripts/app-verify.py --json ui-driver doctor [--probe-mcp] [--require-device]` — проверить локальный `adb`, `ANDROID_HOME`, Node/`npx` и (с `--probe-mcp`) выполнить реальное MCP-рукопожатие и опрос устройств; при устаревшем фоновом демоне `mobilecli` автоматически перезапускает его, если `adb devices` уже видит устройство `online`.
  - `python3 scripts/app-verify.py ui-driver serve [--listen <host:port>]` — запустить `@mobilenext/mobile-mcp` в режиме `--stdio` (по умолчанию) или Streamable HTTP с гарантированным окружением.
  - `python3 scripts/app-verify.py --json ui-driver call <tool> [--args-json '<json>'] [--save-image <path>]` — выполнить одиночный вызов MCP-инструмента (автоматически подставляет `device=127.0.0.1:15565`, если он не указан явно; `--save-image` сохраняет PNG из ответа `mobile_take_screenshot`).
- **White-box debug-хуки (`ru.rumap.android.debug`):** вызов `am broadcast` к `DebugVerificationReceiver` debug-сборки (в `release` физически отсутствует):
  - `python3 scripts/app-verify.py --json debug navigate --target <target>` — перейти на экран/диалог (`home`, `main`, `settings`, `region`, `diaglog`, `update`, `battery_onboarding`, `region_onboarding`, `mandatory_update`).
  - `python3 scripts/app-verify.py --json debug mock-state --preset <preset> [--error-message <msg>]` — мок состояния (`clear`, `none`, `offline`, `degraded`, `degraded_cellular`, `vpn_active`, `care_pause`, `center_sync_error`, `disabled_protocols`).
  - `python3 scripts/app-verify.py --json debug simulate-runtime --action <action> [...]` — симулировать состояние runtime (`complete_onboarding`, `set_context`, `set_channel`, `set_power`).
  - `python3 scripts/app-verify.py --json debug reset-state` — сбросить локальную БД, настройки и debug-overlay.
  - `python3 scripts/app-verify.py --json debug dump-diagnostics [--output <local.json>] [--device-output-path <path>]` — read-only дамп диагностики приложения (локальное сохранение на VPS через `--output`; запись в `cacheDir` на устройстве через `--device-output-path`, алиас `--output-path`).
  - Все подкоманды принимают `--device <serial>` и `--package <pkg>` (по умолчанию `ru.rumap.android.debug`).
- **Программные профили БС (`net`):** эмуляция белых списков на сотовом интерфейсе эмулятора через `iptables`-цепочки `RUMAP_WL` (`filter`/`OUTPUT`), `RUMAP_WL_IN` (`filter`/`INPUT`) и `RUMAP_WL_NAT` (`nat`) вместе с Go-перехватчиком `tspu-sim` в фазе `soft` (подробности ниже; архитектура — [ADR-0002](../docs/adr/0002-tspu-sim-in-emulator-dpi.md) и [ADR-0003](../docs/adr/0003-tspu-sim-rate-limits.md)).
- **Реальные VPN-клиенты (`vpn`):** автоматизация установки, импорта подписок, Split Tunneling / Per-App Proxy и управления `tun0` для **Koala Clash** (`com.koala.clash`) и **Happ** (`su.happ.proxyutility`) на KVM-эмуляторе `ssh home` (подробности ниже).
- **Отчёт и GitHub Issues:** `report` рендерит Markdown/сводку из `run.json`, `issues dedup` сверяет находки с открытыми issue, `issues create` заводит issue только после `--confirm-owner-approval` (см. ниже).

## Программная эмуляция белых списков (`net`)

На стенде `ssh home` нет реальных операторских БС, поэтому `net profile` эмулирует **профили БС**
(каноническая терминология — в [GLOSSARY.md](../GLOSSARY.md), архитектурное решение — в
[ADR-0002](../docs/adr/0002-tspu-sim-in-emulator-dpi.md)) строго на сотовом интерфейсе `$CELL_IF`
(определяется динамически из `dumpsys connectivity`: `radio0`, `rmnet_data0` и т.п.):
- В таблице `filter` создаётся цепочка `RUMAP_WL` (`OUTPUT -o $CELL_IF`).
- В фазе `soft` дополнительно создаются цепочка `RUMAP_WL_IN` в `filter` (`INPUT -i $CELL_IF`),
  цепочка `RUMAP_WL_NAT` в таблице `nat` (`OUTPUT -o $CELL_IF -p tcp`) и запускается Go-перехватчик
  **`tspu-sim`** (`tools/tspu-sim/`), а при срабатывании ICMP-лимита — динамическая цепочка
  `RUMAP_WL_ICMP_MUTE` в начале `INPUT` (`-I INPUT 1 -i $CELL_IF`).
- Loopback (`lo`), Wi-Fi (`wlan*`), VPN (`tun*`), DNS (`UDP:53`) и диапазон эмулятора `10.0.2.0/24`
  не затрагиваются; внутри цепочек первыми всегда стоят страховочные `RETURN` для `127.0.0.0/8` и
  `10.0.2.0/24` (а в `RUMAP_WL_NAT` — ещё и исключение собственного трафика перехватчика по `SO_MARK` `0x55`).
- Перед изменением правил CLI сам выполняет `adb root`, ждёт устройство и проверяет `id -u == 0`.

### Реалистичная модель ТСПУ МТС 5G в фазе `soft` (`tspu-sim`)

При включении профиля `soft` клиент `net_emulation` автоматически определяет архитектуру эмулятора
(`amd64` / `arm64`), при необходимости кросс-компилирует `tools/tspu-sim/` с `CGO_ENABLED=0` в локальный
кэш `~/.cache/app-verify/tspu-sim/` и доставляет статический бинарник в `/data/local/tmp/tspu-sim`
с проверкой `sha256` (повторная заливка пропускается при совпадении хэша).

- **`iptables -t nat` (`RUMAP_WL_NAT`):** пропускает страховочные сети (`127.0.0.0/8`, `10.0.2.0/24`) и
  пакеты с `SO_MARK` `0x55`, а весь остальной `TCP:443` и `TCP:80` на `$CELL_IF` перенаправляет
  (`REDIRECT --to-ports 18443`) в `tspu-sim`. Перехватчик читает исходный адрес через `SO_ORIGINAL_DST`
  и открывает upstream-соединения с `SO_MARK` `0x55` и привязкой к `$CELL_IF` (`SO_BINDTODEVICE`).
- **`iptables` (`filter`, `RUMAP_WL` и `RUMAP_WL_IN`):**
  - `RUMAP_WL` (`OUTPUT -o $CELL_IF`) пропускает страховочные сети и **белые IP**, отбрасывает `UDP:443` (QUIC)
    к не-белым IP и отправляет копии исходящих `ICMP echo-request` к не-белым IP в `NFLOG` (`--nflog-group 42`)
    для учёта уникальных адресов в `tspu-sim`.
  - `RUMAP_WL_IN` (`INPUT -i $CELL_IF`) пропускает страховочные сети и **белые IP** (`-s <ip> -j RETURN`),
    а входящие `ICMP echo-reply` от не-белых IP отбрасывает (`DROP`) — это даёт честный тихий таймаут вместо
    синхронного `EPERM` в `sendto()` на ядре Android. DNS (`UDP:53`) и остальные порты не ограничиваются.
- **DPI-поведение `tspu-sim`:**
  - `TCP SYN-ACK` на порты `443`/`80` проходит (рукопожатие завершает `tspu-sim`).
  - Для **не-белого IP**:
    - **Пробой первого пакета без SNI:** `TLS ClientHello` без расширения `server_name` проксируется в upstream
      и получает `ServerHello`, а на 2-м раунде (следующий клиентский пакет, например `ChangeCipherSpec`)
      соединение переводится в **тихий сброс (blackhole)** — удержание тишины (`0` байт ответа) до таймаута
      клиента без `RST`/`EOF`.
    - `TLS ClientHello` с любым SNI (включая белый SNI на не-белом IP) и HTTP-запрос (`TCP:80`) с `Host:`
      к не-белому IP — немедленный **тихий сброс (blackhole)** на первом пакете.
  - Для **белого IP** действует **политика белых IP** (`--sni-policy`):
    - `ip-only` (по умолчанию, модель МТС 5G СПб) — соединение к белому IP проксируется независимо от SNI
      (включая любой SNI или его отсутствие).
    - `strict-sni` — соединение к белому IP проксируется только при совпадении SNI / `Host:` со списком
      `--allow-sni`, иначе применяется **тихий сброс (blackhole)**.
- **Оконные лимиты TCP и ICMP** (архитектура — [ADR-0003](../docs/adr/0003-tspu-sim-rate-limit-windows.md)):
  - **TCP penalty-box:** каждая заблокированная попытка (`blackhole` или `pass-round1-then-blackhole`)
    занимает строку в окне `tcp-window`. При достижении `tcp-cap` через реакционный лаг `tcp-lag`
    включается временный `HARD` на `tcp-block` (все TCP, включая белые IP, уходят в `blackhole`;
    суб-пороговый трафик блок не продлевает; счётчик полностью очищается к `tcp-window`).
  - **ICMP-окно:** считает уникальные не-белые IPv4 в открытом окне `icmp-window` через `NFLOG`.
    При достижении `icmp-cap` включается динамическая цепочка `RUMAP_WL_ICMP_MUTE` в начале `INPUT`
    с вероятностным `DROP` (`icmp-mute-drop-rate`, по умолчанию `0.85`) входящих `echo-reply`
    (включая белые IP), при сохранении TCP в `soft`. Немота снимается по истечении `icmp-window`
    либо досрочно через `icmp-quiet-recovery` тишины по запрещённым IP.

Пресеты оконных лимитов (`--rate-limit`, в фазе `soft` по умолчанию `mts`, в остальных `tspu-sim`-профилях `off`):

| Пресет | TCP (`cap` / `lag` / `block` / `window`) | ICMP (`cap` / `window` / `quiet_recovery` / `mute_drop_rate`) | Назначение |
| --- | --- | --- | --- |
| `mts` | `1080` / `19s` / `140s` / `240s` | `1500` / `300s` / `30s` / `0.85` | Реалистичный профиль МТС по умолчанию в `soft`. |
| `fast` | `120` / `3s` / `30s` / `150s` | `120` / `150s` / `10s` / `0.85` | Ускоренный прогон оконных лимитов (`tcp_cap` → `cooldown` → `icmp_cap`) для нагрузочных и PPS/AIMD проверок. |
| `off` | отключено | отключено | По умолчанию для `tls-reset`, `cgnat-cap`, `half-bs`, `yota-rst` (fallback); статическая DPI-фильтрация без оконных лимитов. |

Любой параметр пресета можно переопределить точечными флагами в `net set` / `net profile`:
`--tcp-cap <N>`, `--tcp-lag <dur>`, `--tcp-block <dur>`, `--tcp-window <dur>`,
`--icmp-cap <N>`, `--icmp-window <dur>`, `--icmp-quiet-recovery <dur>`, `--icmp-mute-drop-rate <0..1>`
(длительности принимают число секунд или Go-duration, например `19` или `19s`).

Для профиля `cgnat-cap` дополнительно поддерживаются флаги шейпера и CGNAT-таблицы (на других профилях отклоняются с `StandError`):
`--shape-rate-bps <BPS>` (`131072`), `--shape-delay <dur>` (`40ms`), `--shape-jitter <dur>` (`10ms`),
`--cgnat-max-tuples <N>` (`16`), `--cgnat-cooldown <dur>` (`15s`),
`--cgnat-over-action <blackhole|rst|fin|delay>` (`blackhole`), `--cgnat-over-delay <dur>` (`2s`).

Профили:

| Профиль | Что делает |
| --- | --- |
| `off` | Снимает все ссылки `OUTPUT -> RUMAP_WL` / `RUMAP_WL_NAT` и `INPUT -> RUMAP_WL_IN` / `RUMAP_WL_ICMP_MUTE`, удаляет `unreachable`-маршруты стенда (`proto 242`), очищает и удаляет цепочки и останавливает `tspu-sim` (идемпотентно). |
| `soft` | Реалистичная модель ТСПУ МТС 5G: `TCP:443`/`80` на `$CELL_IF` перенаправляются через `RUMAP_WL_NAT` в `tspu-sim` (DPI + оконные лимиты `--rate-limit mts`, по умолчанию), `UDP:443` режется и `ICMP echo-request` логируется в `NFLOG` в `RUMAP_WL`, а входящие `ICMP echo-reply` от не-белых IP режутся в `RUMAP_WL_IN`. |
| `yota-rst` | L4-сброс по не-белым IP: primary через `xt_REJECT` (`-p tcp -j REJECT --reject-with tcp-reset`, без `tspu-sim`), fallback при отсутствии `xt_REJECT` — через `tspu-sim --block-action rst --instant-reset` (`--rate-limit off` по умолчанию) и маркерную цепочку `RUMAP_WL_YOTA_RST`. `UDP:443` и входящие `ICMP echo-reply` от не-белых IP режутся. |
| `tls-reset` | Активный TLS-RST: `tspu-sim --block-action rst` (`--rate-limit off` по умолчанию) + маркерная цепочка `RUMAP_WL_TLS_RESET`; `TCP SYN-ACK` проходит, на первом/втором payload-пакете к не-белому IP возвращается `TCP RST`. |
| `cgnat-cap` | Насыщение CGNAT + шейпинг в `tspu-sim` (`--rate-limit off` по умолчанию) с маркерной цепочкой `RUMAP_WL_CGNAT_CAP`; настраивается флагами `--shape-*` и `--cgnat-*`. |
| `half-bs` | «Половинный» белый список: `tspu-sim` (`--rate-limit off` по умолчанию) + маркерная цепочка `RUMAP_WL_HALF_BS`; в белый список вместо одиночных IP подставляются широкие `/18`..`/22` префиксы `DEFAULT_HALF_BS_PREFIXES`. |
| `hard` | Чистый `iptables` (без `tspu-sim`): режет весь `TCP:443` в `RUMAP_WL`; в `INPUT` (`RUMAP_WL_IN`) `ICMP echo-reply` разрешён только от белого списка + `--allow-ip`, остальной `echo-reply` отбрасывается (`DROP`). |
| `down` | Чистый `iptables` (без `tspu-sim`): режет весь `TCP:443` в `RUMAP_WL` и весь входящий `ICMP echo-reply` в `RUMAP_WL_IN` (`DROP`). |
| `icmp-unreach` | Отказ сети с `ICMP net-unreachable`: primary через `xt_REJECT` (`-j REJECT --reject-with icmp-net-unreachable` в `RUMAP_WL`), fallback при отсутствии `xt_REJECT` — через `ip route replace unreachable <cidr> proto 242` в таблице маршрутизации сотового интерфейса (`netd`). |

```bash
# Применить профиль soft с пресетом mts по умолчанию (net set — алиас net profile)
python3 scripts/app-verify.py --json net set soft \
  --allow-ip 1.2.3.4 --allow-ip 5.6.7.8 --wifi off

# Применить профиль soft с ускоренным пресетом fast для нагрузочных проверок PPS/AIMD (с примером переопределения)
python3 scripts/app-verify.py --json net set soft --rate-limit fast \
  --tcp-block 25s --wifi off

# Применить профиль soft со строгой проверкой SNI на белых IP и отключёнными окнами
python3 scripts/app-verify.py --json net profile soft --rate-limit off \
  --sni-policy strict-sni --allow-sni ya.ru,vk.com --wifi off

python3 scripts/app-verify.py --json net profile hard --wifi on --device 127.0.0.1:15565

# Текущий профиль: правила filter/input/nat, состояние tspu-sim и живые счётчики окон (rate_limits)
python3 scripts/app-verify.py --json net status

# Мгновенно сбросить счётчики TCP/ICMP-окон и активные блокировки без перезапуска эмулятора
python3 scripts/app-verify.py --json net reset-buckets

# Гарантированно снять ограничения (filter+input+nat+ICMP mute), остановить tspu-sim и вернуть Wi-Fi
python3 scripts/app-verify.py --json net reset
```

Встроенный белый список (как в `go/orchestrator/anchors.go`): `77.88.55.242`,
`87.240.132.78`, `185.71.66.66`, `178.248.232.209`. `--allow-ip` расширяет его без дублей и
валидируется как IPv4 (некорректный адрес возвращает `StandError`). `--sni-policy ip-only|strict-sni`
задаёт политику белых IP в фазе `soft` (по умолчанию `ip-only`), `--allow-sni` задаёт список разрешённых
SNI-доменов для `strict-sni` (повторяемый или через запятую). `--wifi on|off` вызывает
`svc wifi enable|disable`. При переключении профилей правила `filter`, `input` и `nat` подменяются
атомарно, а при переходе на `off`/`hard`/`down` или `net reset` цепочки `RUMAP_WL_NAT`, `RUMAP_WL_IN` и
`RUMAP_WL_ICMP_MUTE` удаляются и процесс `tspu-sim` гарантированно останавливается.

`net status` возвращает в JSON: `profile` (`off`/`soft`/`hard`/`down`/`custom`), `chain` (`RUMAP_WL`),
`in_chain` (`RUMAP_WL_IN`), `nat_chain` (`RUMAP_WL_NAT`), `allowed_ips`, `cell_if`, `wifi_enabled`,
`wifi_connected`, `wifi_interface`, `cellular_connected`, `vpn_active`, `vpn_interface`,
`rules` (правила `RUMAP_WL`), `in_rules` (правила `RUMAP_WL_IN`), `nat_rules` (правила `RUMAP_WL_NAT`),
объект `tspu_sim` (`running`, `pid`, `port`, `sni_policy`, `allow_sni`, `control_listen`) и блок
`rate_limits` (живой снимок `GET /status` контрольного интерфейса `tspu-sim`: `preset`, `tcp` и `icmp`
со счётчиками, флагами `hard_active`/`mute_active`, таймерами и конфигом; `null`, если `tspu-sim` не запущен).
В текстовом режиме выводятся статус `tspu_sim`, строки `rate_limits.preset` / `rate_limits.tcp` / `rate_limits.icmp`
и раздельные секции `filter_rules (RUMAP_WL)`, `input_rules (RUMAP_WL_IN)` и `nat_rules (RUMAP_WL_NAT)`.
Команда `net reset-buckets` вызывает `POST /reset` локального контрольного интерфейса `tspu-sim`
(`127.0.0.1:18444`), мгновенно обнуляя оба окна и снимая активный временный `HARD` / `ICMP`-немоту.

## Реальные VPN-клиенты (`vpn`: Koala Clash и Happ)

Кэш совместимых APK хранится на HDD `ssh home` в `/mnt/data/android/apks/`:

| Клиент (`<client>`) | Пакет | Кэш APK на `ssh home` | ABI и статус на `verify-api34` (`x86_64`) |
| --- | --- | --- | --- |
| `koala` | `com.koala.clash` | `/mnt/data/android/apks/koala-clash.apk` (`koalaclash-1.6.0-x86_64.apk`) | Нативный `x86_64`: полный цикл до `tun0`, `AcceptAll` и `DenySelected` |
| `happ` | `su.happ.proxyutility` | `/mnt/data/android/apks/happ.apk` (`Happ-4.11.2.apk`) | Только `arm64-v8a` / `armeabi-v7a` (включая `4.12.0/Happ_beta.apk`): UI, импорт и Per-App Proxy работают, но `XRayDaemon` (`libgojni.so`) падает с `SIGILL` под `libndk_translation` |

Подкоманды `scripts/app-verify.py vpn` (принимают `--json` глобально или локально и `--device`):

- `vpn prepare <koala|happ> [--apk <path>]` — устанавливает APK (локальный файл или путь на HDD `ssh home` `/mnt/data/android/apks/...` без перекачки по WAN), выставляет `appops set <pkg> ACTIVATE_VPN allow` (+ `ACTIVATE_PLATFORM_VPN allow` и `POST_NOTIFICATIONS`) и проверяет наличие пакета.
- `vpn import-subscription <koala|happ> [--url <url>] [--name <name>] [--timeout <sec>]` — читает URL подписки из `--url` или переменной окружения `APP_VERIFY_VPN_SUBSCRIPTION_URL` (**никогда не хардкодить URL в репо!**), открывает deep link (`koala-clash://install-config?...` с авто-тапом `Save` и ожиданием `active_profile` в `service.xml`, либо `happ://add/<url>` с ожиданием `mmkv/SUB`).
- `vpn set-exclude <koala|happ> [--package <pkg>...] [--clear]` — включает режим исключений (`DenySelected` в `/data/data/com.koala.clash/shared_prefs/service.xml` / `Bypass` в `PerAppProxyActivity` Happ; пакет по умолчанию `ru.rumap.android.debug`), либо с `--clear` переводит в общий VPN без исключений (`AcceptAll` / `Off`). Если `koala` уже подключён, `tun0` автоматически переподнимается с обновлённым набором `Uids`.
- `vpn connect <koala|happ> [--timeout <sec>]` — включает VPN (`ExternalControlActivity` `com.koala.clash.action.START_CLASH` / `WidgetProvider` `su.happ.proxyutility.action.widget.click`) и ждёт появления `tun0` в `dumpsys connectivity`.
- `vpn disconnect <koala|happ> [--timeout <sec>]` — выключает VPN и дожидается исчезновения `tun0`.
- `vpn status <koala|happ>` — возвращает `installed`, `activate_vpn`, `vpn_active`, `vpn_interface`, `exclude_mode`, `excluded_packages`, `active_profile`, `vpn_uids` и (для ARM-only APK на `x86_64`) `abi_warning`.

Пример живого прогона на `ssh home` с временной подпиской Remnawave (с обязательным удалением временного пользователя и остановкой эмулятора в `finally`):

```bash
# 1. Поднять стенд и установить debug APK + Koala Clash из кэша на HDD ssh home
python3 scripts/app-verify.py --json start
python3 scripts/app-verify.py --json install /root/rumap-android/app/build/outputs/apk/debug/app-debug.apk
python3 scripts/app-verify.py --json vpn prepare koala --apk /mnt/data/android/apks/koala-clash.apk

# 2. Передать временную подписку через APP_VERIFY_VPN_SUBSCRIPTION_URL (созданную через API Remnawave и удаляемую в finally)
APP_VERIFY_VPN_SUBSCRIPTION_URL="https://..." \
  python3 scripts/app-verify.py --json vpn import-subscription koala --name verify

# 3. Проверить общий VPN (AcceptAll) и VPN с исключением ru.rumap.android.debug (DenySelected)
python3 scripts/app-verify.py --json vpn set-exclude koala --clear
python3 scripts/app-verify.py --json vpn connect koala
python3 scripts/app-verify.py --json net status

python3 scripts/app-verify.py --json vpn set-exclude koala --package ru.rumap.android.debug
python3 scripts/app-verify.py --json vpn status koala

# 4. Обязательный cleanup: отключить VPN, сбросить правила БС и остановить эмулятор
python3 scripts/app-verify.py --json vpn disconnect koala
python3 scripts/app-verify.py --json net reset
python3 scripts/app-verify.py --json stop
```

> **Известное ограничение Happ на `x86_64` эмуляторе:** в релизах `Happ-proxy/happ-android` (проверены `4.11.2` и `4.12.0/Happ_beta.apk`) отсутствуют нативные библиотеки `x86_64` — внутри APK есть только `arm64-v8a` и `armeabi-v7a`. На эмуляторе `verify-api34` (`x86_64`) UI Happ, `happ://add/<url>` и `PerAppProxyActivity` работают штатно, но при старте `HappVpnService` процесс `su.happ.proxyutility:XRayDaemon` (`arm64-v8a/libgojni.so`) падает с `Fatal signal 4 (SIGILL)` на инструкции `MRS X1, CNTFRQ_EL0` (`0xd53be001`) под `libndk_translation`. Команда `vpn connect happ` автоматически распознаёт `SIGILL`, останавливает цикл перезапуска сервиса (`am force-stop`) и возвращает диагностическую ошибку; полная проверка `tun0` на `x86_64` эмуляторе выполняется через **Koala Clash**, а живой туннель Happ — на физическом ARM64-устройстве.

## Матрица БС для debug APK rumap-android

```bash
python3 scripts/app-verify.py --json bs-matrix \
  --apk /path/to/app-debug.apk --output .scratch/bs-matrix.json
```

Команда откатывает KVM-эмулятор `ssh home` к `clean-base`, устанавливает APK и запускает
наблюдение. По умолчанию проверяются все сценарии:

| `--scenario` | Проверка |
| --- | --- |
| `cellular-phases` | Foreground без VPN, Wi-Fi выключен. `OFF → SOFT → HARD → DOWN → OFF`. Переходы фаз и поориентирные ответы в `diag.log`. |
| `wifi-cellular` | Обе сети подключены. Сотовый профиль `soft` виден приложению при активном Wi-Fi. |
| `wifi-toggle` | Wi-Fi включается и выключается при действующем сотовом профиле `soft`. |
| `two-tab-ui` | 2-вкладочный UI («Главная» + «Настройки», диалоги `region`, `diaglog`, `update`), отсутствие вырезанных сущностей («Проверка», калибровка, бенчмарк, ручные ориентиры, кошелёк) и проверка mock-пресетов (`offline`, `degraded`, `vpn_active`, `care_pause`, `center_sync_error`, `disabled_protocols`, `clear`). |
| `koala-accept-all` | Активный `tun0`, режим `AcceptAll` и конфликт `VPN_BLOCKED` или `VPN_LEAK` на главном экране приложения. |
| `koala-excluded` | Активный `tun0`, режим `DenySelected` и свежий сотовый раунд `SOFT` без конфликта. |
| `doze-resume` | HOME и подтверждённый глубокий Doze, применение `soft` в фоне и свежий раунд после возврата. |
| `cold-start` | Подтверждённый `force-stop`, холодный старт во время `soft`. |
| `happ` | Подготовка, импорт, запуск реального клиента. ARM-only APK на x86_64 получает `skipped` при обнаруженном `SIGILL`. На ARM64 ветка с тем же клиентом проверяет туннель с исключением и без. |
| `profile-matrix` *(prerelease)* | Последовательная матрица всех профилей БС (`off`, `soft`, `yota-rst`, `tls-reset`, `half-bs`, `hard`, `down`, возврат в `off`) с проверкой TCP/ICMP `Policy`/`Health`, главного экрана и `0 crash / 0 ANR`. |
| `pps-pacer` *(prerelease)* | Удержание PPS без `Wallet` (`pacer_rate` в `diag.log`, `max_rate <= 20`, отсутствие артефактов `wallet`), отсутствие ложного `Pass` на `fast_reject` в `yota-rst`, снижение темпа AIMD под давлением `cgnat-cap` без паузы `work_status` и восстановление до `Healthy`. |
| `frame-discard` *(prerelease)* | Инвариант рамки `PendingCommitWindow` (`ADR-0010`) при снятии БС `filtered → off`: фиксация `frame_discard` с `reason=policy_changed` и отсутствие `frame_commit` после перехода в `OFF`. |
| `sync-overhead` *(prerelease)* | Инкрементальная `node_tasks` + `census_only` и низкий оверхед на Центр: отсутствие `rejected`, `0` пустых `POST /nodes/v1/observations` при пустом `outbox`, сохранение `recon`-запаса при `census_only`, отсутствие `census_only` поллинга в фазе `OFF`. |
| `store-v5-migration` *(prerelease)* | Проверка схемы `rumap.db` v6 (`store_meta`, `node_tasks`, `node_tasks_meta`, `observation_outbox`, `anchors_cache`), `schema_version=6`, отсутствие 9 удалённых legacy-таблиц v5 (`legacyTablesToDropInV6`) и валидность события `store_migration` в `diag.log`. |

## Регламент Gate 2 (живая верификация 2-вкладочного `rumap-android` на `ssh home`)

Финальная живая приёмка (`Gate 2`) выполняется на стенде `ssh home` против `rumap-stage` (`--uplinks real`, реальные БС МТС; не подменять программным `tspu-sim` и не трогать боевой `api.sarvizza.com`):

1. **2-вкладочный UI и визуальный осмотр:** прокликать все экраны и состояния («Главная», «Настройки», выбор региона, `diaglog`, плашка/экран обновления, автопауза `CarePolicy`, оффлайн, VPN-конфликт), лично осмотреть каждый снятый скриншот (вёрстка, тексты, отсутствие вырезанных сущностей: вкладка «Проверка», автокалибровка `A7`, бенчмарк, пресеты скорости, ручные ориентиры, кошелёк, технические `pps`/`fd_fuse`).
2. **Ядро PPS и рамка `ADR-0010`:** проверить по `diag.log` события `pacer_rate` (без `Wallet`), карантин одиночной канарейки $W$, сброс рамки `frame_discard` (`reason=policy_changed`) при `filtered → off` без утечек в `outbox`.
3. **Синхронизация, трафик и батарея:** проверить инкрементальную `node_tasks` (`recon` 24 ч / `census` 9 мин) + `census_only`, низкий оверхед на Центр (`0` HTTP в `OFF`/покое), накопление `observation_outbox` в оффлайне, слив после возврата Wi-Fi/VPN (Koala Clash `AcceptAll` → блокировка, `DenySelected` → прямые сотовые пробы), замерить трафик (`dumpsys netstats` по соте и Wi-Fi) и расход батареи/WakeLock (`dumpsys batterystats` в активе и OFF/Doze).
4. **Миграция, дистанционные команды и Центр:** проверить апгрейд `store.db v5 → v6`, смену региона и ротацию `run_id`, дистанционный `disable-proto`, удалённую диагностику `/nodes/v1/diag`, `logcat --fail-on-error` (`0 crash / 0 ANR`) и `coord.db` (`is_debug=1`, per-node `decisions`, `rejected == 0`).
5. **Обязательный `S6` teardown:** удалить временного пользователя Remnawave с проверкой `HTTP 404`, сбросить `disable-proto none` и `diag off`, выполнить `net reset` и `stop`.

Повторяемый `--scenario` выбирает подмножество. `--allow-ip` расширяет белый список стенда,
`--phase-timeout` задаёт предел ожидания нового раунда (90 секунд по умолчанию),
`--artifacts-dir` сохраняет дампы/логи шагов при падении, `--points-v2-url` задаёт внешний эндпоинт `/points/v2`
(иначе поднимается локальный mock-сервер с `adb reverse` и прокидывается в debug-приложение через `set_center_url`).
Для VPN передайте `--subscription-url` или `APP_VERIFY_VPN_SUBSCRIPTION_URL`. При наличии
конфигурации Remnawave как у `vpn-e2e-stand.py` команда создаст временного пользователя,
удалит его и проверит отсутствие через API панели.

В отчёте сохраняются SHA-256 APK, фактическая топология (включая состояние `tspu_sim` и `nat_rules`),
результаты `dump-diagnostics`, поориентирные ответы из `diag.log` и проверка `0 crash / 0 ANR` для
пакета приложения. Все сценарии с фазой `soft` по умолчанию используют реалистичный профиль ТСПУ
(`ip-only`) без отдельного canary-шага; при переходе на `off`/`hard`/`down` и в `cleanup.net_reset`
матрица проверяет остановку `tspu-sim` и очистку `RUMAP_WL_NAT`. Тапы выполняются по
accessibility-дереву UIAutomator через ADB (`uiautomator dump` + `input tap`). В поле `cleanup` видны
результаты отключения VPN, `net reset` и проверки остановки эмулятора с SSH-туннелем. Очистка
выполняется также при `SIGINT` и `SIGTERM`. Код выхода `2` означает провал сценария, стенда,
инварианта или очистки, `130` / `143` означают прерывание.

## Конфигурация UI-драйвера и переменные окружения

На VPS `adb` установлен в `/opt/android-sdk/platform-tools/adb` и по умолчанию отсутствует в `PATH` и `ANDROID_HOME`. Все команды `ui-driver` автоматически формируют и передают процессу `@mobilenext/mobile-mcp` следующее окружение:

- `PATH` — директория найденного `adb` (`/opt/android-sdk/platform-tools`) добавляется в начало `PATH`.
- `ANDROID_HOME` / `ANDROID_SDK_ROOT` — корень SDK (`/opt/android-sdk`), выводится автоматически из пути к `adb`.
- `MOBILECLI_DEVICE` — целевой ADB serial проброшенного эмулятора (по умолчанию `127.0.0.1:15565`, либо `127.0.0.1:<local_adb_port>` / `--device`).
- `MOBILEMCP_DISABLE_TELEMETRY=1` и `DO_NOT_TRACK=1` — отключение телеметрии драйвера.

Ключевые MCP-инструменты для работы без хрупких координат:
- `mobile_list_elements_on_screen` — получить accessibility-дерево элементов с `@eN` refs.
- `mobile_click_on_screen_at_coordinates` (с аргументом `{"ref": "@eN"}`) — тап по элементу по `ref`.
- `mobile_swipe_on_screen` (`{"direction": "up"|"down"|"left"|"right"}`) — свайп по экрану.
- `mobile_type_keys` (`{"text": "..."}`) — ввод текста в сфокусированное поле (поддерживает и кириллицу).
- `mobile_press_button` (`{"button": "BACK"}`) — нажатие системной кнопки (`BACK`, `HOME`, `ENTER` и др.).
- `mobile_save_screenshot` (`{"saveTo": "shot.png"}`) / `mobile_take_screenshot` — сохранение или получение скриншота.

## Базовый end-to-end smoke-сценарий

```bash
# 1. Поднять эмулятор на ssh home (из чистого снапшота) и пробросить ADB
python3 scripts/app-verify.py --json start

# 2. Убедиться, что UI-драйвер и проброшенное устройство online
python3 scripts/app-verify.py --json ui-driver doctor --probe-mcp --require-device

# 3. Установить debug APK и запустить приложение
python3 scripts/app-verify.py --json install /root/rumap-android/app/build/outputs/apk/debug/app-debug.apk
python3 scripts/app-verify.py --json launch ru.rumap.android.debug

# 4. Пройти UI-действия через @eN refs (дерево, тап, свайп, ввод, BACK, скриншот)
python3 scripts/app-verify.py --json ui-driver call mobile_list_elements_on_screen
python3 scripts/app-verify.py --json ui-driver call mobile_save_screenshot --args-json '{"saveTo":"smoke.png"}'
python3 scripts/app-verify.py --json ui-driver call mobile_click_on_screen_at_coordinates --args-json '{"ref":"@e7"}'
python3 scripts/app-verify.py --json ui-driver call mobile_swipe_on_screen --args-json '{"direction":"up"}'
python3 scripts/app-verify.py --json ui-driver call mobile_type_keys --args-json '{"text":"Москва"}'
python3 scripts/app-verify.py --json ui-driver call mobile_press_button --args-json '{"button":"BACK"}'

# 5. Проверить инвариант 0 crash / 0 ANR и обязательно остановить стенд
python3 scripts/app-verify.py --json logcat --package ru.rumap.android.debug --fail-on-error
python3 scripts/app-verify.py --json stop
```

## Порядок прогона (по требованию)

1. Подготовить чистый снапшот эмулятора и установить актуальную `debug`-сборку.
2. Запустить свободное исследование агентом по ключевым сценариям и краевым состояниям (с использованием white-box ручек для моков сети/состояний и сброса БД).
3. Собрать структурированный отчёт:
   - Инварианты (0 крашей, 0 ANR, базовые сценарии).
   - Найденные проблемы с severity (`Blocker` / `Major` / `Minor` / `UX polish`), шагами воспроизведения, скриншотами и фрагментами `logcat`.
   - Оценка по рубрике: **Функционал / UI / UX / Стабильность**.
4. Предложить владельцу список кандидатов в GitHub Issues (после дедупликации по открытым issue). **Заводить issue только после явного «ок» владельца.**

Полный пошаговый протокол прогона (предусловия, чеклист сценариев, обязательный cleanup, схема `run.json`, owner-gate) зафиксирован в скилле [skills/app-verifier/SKILL.md](../skills/app-verifier/SKILL.md).

## Отчёт, дедупликация и owner-gated Issues

```bash
# 1. Markdown-отчёт и краткая сводка для чата T3 (run.json — результат прогона)
python3 scripts/app-verify.py report --input .scratch/app-verify-<ts>/run.json \
  --open-issues .scratch/app-verify-<ts>/open-issues.json \
  --output .scratch/app-verify-<ts>/report.md
python3 scripts/app-verify.py report --input .scratch/app-verify-<ts>/run.json --chat-summary

# 2. Дедупликация по открытым issue (из файла или напрямую через gh)
python3 scripts/app-verify.py --json issues dedup --input .scratch/app-verify-<ts>/run.json \
  --repo <owner/repo>

# 3. План без создания (dry-run) и создание строго после подтверждения владельца
python3 scripts/app-verify.py --json issues create --input .scratch/app-verify-<ts>/run.json \
  --repo <owner/repo> --open-issues .scratch/app-verify-<ts>/open-issues.json \
  --approve-all-new --dry-run
python3 scripts/app-verify.py --json issues create --input .scratch/app-verify-<ts>/run.json \
  --repo <owner/repo> --open-issues .scratch/app-verify-<ts>/open-issues.json \
  --approve M1,U1 --confirm-owner-approval
```

Правила вердикта: `BLOCKED` при крашах/ANR/находках `Blocker`, `CONDITIONAL` при `Major`
или любой оси рубрики `<= 3`, иначе `READY`. Дедупликатор делит находки на точные дубли,
возможные дубли (оба класса пропускаются при `--approve-all-new`, но могут быть явно
переопределены владельцем через `--approve <id>`) и новые кандидаты. Новым багам по умолчанию
добавляется метка `status:needs-triage` без `assignee`. Без `--confirm-owner-approval` команда
`issues create` завершается ошибкой и не вызывает `gh issue create`; `--dry-run` только
показывает план.
