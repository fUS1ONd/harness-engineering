# Управление диском на `leaseweb-nl` (`disk-gc` и `disk-guard`)

Трёхслойная схема защиты корневого раздела `/dev/sda2` (197 GiB) от переполнения параллельными
сборками, временными worktree и артефактами Antigravity.

## Архитектура

1. **Профилактика на входе (снижение роста с ~35 GiB/сут до ≤ 5 GiB/сут):**
   - `/root/.cargo/config.toml` и `/home/runner/.cargo/config.toml`: `incremental = false`,
     `debug = "line-tables-only"` для workspace-крейтов и `debug = 0` для зависимостей в `dev` и `test`.
   - Профили `[profile.dev]` / `[profile.test]` в `rumap-node/Cargo.toml`.
   - Хук `ACTIONS_RUNNER_HOOK_JOB_COMPLETED=/opt/gh-runners/bin/post-job-cleanup.sh` для 4 активных
     раннеров (`rust-1`, `go-1`, `light-1`, `android-1`).
2. **Плановая уборка и аудит:**
   - `harness-disk-gc.timer` (каждые 2 часа, `flock`, `Nice=19`, `IOSchedulingClass=idle`) — запускает
     `scripts/disk-gc.sh gc` по профилю `normal`. Режим управляется `/etc/default/harness-disk-gc`
     (`GC_MODE=--dry-run` на первые 48 часов, затем `--apply`).
   - `harness-worktree-audit.timer` (ежесуточно, строго read-only) — запускает
     `scripts/worktree-audit-all.sh` по 5 репозиториям (`/root/rumap`, `/root/rumap-core`,
     `/root/rumap-node`, `/root/rumap-android`, `/root/harness-engineering`) и атомарно пишет
     `/root/.local/state/harness-engineering/worktree-audit.json` (совместим с
     `scripts/orchestration-preflight.py`).
3. **Предохранитель и стык с Hermes:**
   - `harness-disk-guard.timer` (каждые 15 минут) — считает заполнение через `statvfs` по той же
     формуле `(1 - f_bavail / f_blocks) * 100`, что и `/root/.hermes/scripts/vps_health_monitor.py`.
   - `< 75%` — `ok`; `75–84.99%` — `warning`; `85–89.99%` — запускает `gc --pressure=high`
     (до алерта Hermes на `88%`!); `>= 90%` — запускает `gc --pressure=emergency`.
   - Состояние пишется атомарно в `/var/lib/harness-disk-gc/last-status.json`, события — JSONL
     (`wide events`) в `/var/log/harness-disk-gc.jsonl`.

## Allowlist, denylist и TTL по уровням давления

| Категория | `normal` | `high` (>=85%) | `emergency` (>=90%) | Защиты |
|---|---:|---:|---:|---|
| Rust `.scratch/*/qa/target/{debug,tmp}` | idle >= 6ч | >= 2ч | >= 1ч | Валидный `CACHEDIR.TAG`, не симлинк, не в `/proc`; `criterion`, `release`, `*-musl` не трогаются |
| Rust worktrees `target/{debug,tmp}` | idle >= 24ч | >= 6ч | >= 2ч | То же |
| Rust `/root/rumap-node/target/{debug,tmp}` | idle >= 48ч | >= 12ч | >= 2ч | То же |
| Rust `gh-runners/*/cargo-target/{debug,tmp}` | квота > 5 GiB | > 3 GiB | > 0 GiB | Только при простое `cgroup.procs` и `_work` + валидный `CACHEDIR.TAG` |
| `go-build` (раздельно root и runner) | 4.5 → 3.0 GiB (min 2ч) | 3.0 → 2.0 GiB (min 1ч) | 2.0 → 1.0 GiB (min 0.5ч) | mtime-LRU; не `go clean -cache`; `trim.txt`/`README` и файлы в `/proc` защищены |
| `/tmp` | idle >= 2ч | >= 1ч | >= 0.5ч | Строго `^(go-build[0-9]+|go-link-[0-9]+|Test[A-Za-z0-9_.-]+)$`, не симлинк, не в `/proc` |
| Docker | `until=24h`, keep `3GB` | `until=6h`, keep `2GB` | `until=1h`, keep `1GB` | Только `builder prune` и dangling `image prune`; `volume prune` и `image prune -a` запрещены |
| Antigravity (`conversations/<uuid>.db*`, `brain/<uuid>`, `log/*`) | idle >= 7д | сессии >= 4д; `scratch` и `.system_generated/{steps,tasks,logs}` >= 2д; логи >= 2д | >= 2д | Парная проверка `effective_mtime` и `/proc` на `.db` и `brain/<uuid>`; метаданные, токены и `cli.log` защищены |

Жёстко запрещены к удалению: `/var/lib/docker/volumes` (`lecturelog-core-minio-data`),
`statev2.sqlite*` (T3 Code), `conversation_summaries.db*`, `jetbox_summaries_proto.pb`,
`antigravity-oauth-token`, `acp_token.json`, `settings.json`, `target/criterion`, `target/release`,
`target/*-musl`, `.scratch/` целиком и любые симлинки.

## Критерии приёмки и верификации

1. **Разовый эффект и целостность:** `/` <= 62% (>= 65 GiB свободно); все 13 Docker-контейнеров
   `Up/healthy`, `lecturelog-core-minio-data` не тронут, `t3 serve` и `statev2.sqlite` живы,
   4 раннера `online` в GitHub API.
2. **Профилактика Cargo:** `cargo test --workspace --no-run` в чистом worktree `rumap-node` даёт
   `target/debug` <= 3.5 GiB (вместо 11–16 GiB), без `target/debug/incremental`, `wire_runner_e2e`
   <= 60 МБ (вместо 340 МБ).
3. **Автотесты:** `pytest tests/test_disk_gc.py` — 100% зелёные (dry-run, liveness guard, cgroup
   guard, denylist, пороги guard, flock, совместимость `worktree-audit.json` с preflight).
4. **Живые таймеры и хук:** 3 таймера `enabled/active`, разовый запуск каждого `.service` с кодом `0`,
   валидные `last-status.json` и `/var/log/harness-disk-gc.jsonl`, тест `post-job-cleanup.sh`.
5. **Эксплуатация (48ч → 7д):** >= 20 прогонов `disk-gc --dry-run` без ошибок и рост диска
   <= 5–8 GiB/сут → переключение `GC_MODE=--apply`; за 7 дней диск <= 70–75%, 0 алертов `DISK_HIGH(/)`.

## Переключение `--dry-run` → `--apply` (через 48 часов)

```bash
jq -s '[.[] | select(.event=="disk_gc")] | {runs:length, errors:map(.counts.errors)|add, last_candidate_gib:((last.candidate_bytes//0)/1073741824)}' /var/log/harness-disk-gc.jsonl
sed -i 's/^GC_MODE=--dry-run$/GC_MODE=--apply/' /etc/default/harness-disk-gc
systemctl start harness-disk-gc.service
jq . /var/lib/harness-disk-gc/last-gc.json
```

## Отложенное плановое окно для `/etc/docker/daemon.json`

Сейчас `LiveRestore=false`, поэтому рестарт `dockerd` кратковременно перезапустит все 13 контейнеров.
В плановое короткое окно:

```bash
test -f /etc/docker/daemon.json && cp -a /etc/docker/daemon.json /etc/docker/daemon.json.bak
install -m 0644 /root/harness-engineering/docs/templates/docker-daemon.json /etc/docker/daemon.json
dockerd --validate --config-file /etc/docker/daemon.json
systemctl restart docker
docker ps --format "table {{.Names}}\t{{.Status}}"
```
