# TRACE-PERF-01: overhead трассировки nginr — фаза 1

**Статус (2026-12-20):** стенд и unit-тесты готовы. Выполнен тихий A/B
5×30 с на сценариях `grpc`, `http` и `proxy_pooled`, режимы
`disabled`/`errors1`/`off1`, протоколы JSON и protobuf. Все 90 прогонов
`valid=true` и `clean_exports=true`. Бюджет p95 для JSON `errors1` против
`disabled` не подтверждён на всех сценариях. Protobuf `errors1-protobuf`
уложился в бюджет rps и p95 на трёх сценариях. Выполнены 30-минутные soak
JSON, protobuf и protobuf с `NGINR_TRACE_QUEUE_CAPACITY=256` на
`proxy_pooled` и `grpc`: все прогоны valid и clean, dropped traces 0.
Heap-профиль `grpc` 90 с и `malloc_trim` после drain выполнены.
30-минутный JSON soak на `proxy_pooled` и `grpc` повторён с рядом
`VmRSS` каждые 30 с: все 4 прогона valid и clean, dropped traces 0.
RSS за окно вырос на 1,4–3,9 МиБ и к концу окна не продолжил
неограниченный рост. `src/**`, defaults трассировки и очередь 1024
не менялись. Включение трассировки снижает производительность.
На JSON `errors1` против `disabled` p95 вырос примерно на 10,98 %
у `grpc` и на 3,23 % у `proxy_pooled`. JSON бюджет p95 отдельно
не доказывается: решение владельца — документировать эту потерю.
TRACE-PERF-01 закрыт этим решением.

Связанные материалы: [scripts/bench_trace.py](../scripts/bench_trace.py),
[scripts/test_trace_perf.py](../scripts/test_trace_perf.py),
[docs/optimization-log.md](optimization-log.md) (итерации 19–25),
[docs/completion-board.md](completion-board.md), [docs/tracing-task.md](tracing-task.md).

## 1. Что уже известно из optimization-log

### 1.1 Итерация 19: первые серии с реальным OTLP/HTTP JSON

`nginr-bench:iter12` (набор спанов итерации 18), локальный Python-коллектор
на `14318`, Locust 100 пользователей ×30с, `RUST_LOG=warn`, **один
последовательный прогон на режим** без повторов, cpuset и cgroup-учёта.
Это не доказательство overhead.

| Сценарий | sampling | запросов | rps | Δ rps | p50 / p95 / p99, мс | collector spans |
|---|---:|---:|---:|---:|---|---:|
| proxy_pooled | 0 (off) | 50 795 | 1718,92 | — | 38 / 45 / 57 | 0 |
| proxy_pooled | 1 % | 49 695 | 1674,46 | −2,59 % | 40 / 48 / 59 | 5 390 |
| proxy_pooled | 5 % | 50 594 | 1707,25 | −0,68 % | 39 / 45 / 55 | 27 237 |
| proxy_pooled | 100 % | 48 925 | 1650,14 | −4,00 % | 40 / 53 / 68 | 74 839 |
| grpc | 0 (off) | 46 495 | 1567,30 | — | 44 / 53 / 68 | 0 |
| grpc | 1 % | 45 097 | 1521,50 | −2,92 % | 45 / 57 / 70 | 4 120 |
| grpc | 5 % | 43 195 | 1457,58 | −7,00 % | 48 / 60 / 77 | 21 210 |
| grpc | 100 % | 44 886 | 1514,60 | −3,36 % | 45 / 57 / 70 | 158 741 |
| cache_hot (RAM) | 0 (off) | 51 186 | 1731,36 | — | 37 / 47 / 62 | 0 |
| cache_hot (RAM) | 1 % | 50 295 | 1695,89 | −2,05 % | 38 / 51 / 71 | 3 626 |
| cache_hot (RAM) | 100 % | 49 589 | 1675,34 | −3,24 % | 37 / 56 / 64 | 91 336 |

Во всех 12 сериях ошибок запросов было 0. При 100 % на высоком RPS очередь
переполнялась: на proxy_pooled доставлено ≈74,8k spans из ожидаемых ≈527k,
на grpc — ≈158,7k из ≈441k, но запросы не ошибались. На 1 % p95 вырос на
3–4 мс (≈6–8 %) при базовых 45–53 мс; цель по p95 уже тогда не была
подтверждена. Разброс между режимами (5 % иногда быстрее 1 %) показывает,
что одна серия не является функцией sampling.

### 1.2 Итерации 20–24: tail, отказы коллектора, soak, tail=off

- **Итерация 20:** добавлены гистограммы/приближённые percentile и top-level
  `trace` в `/metrics`, включая `dropped_traces`, `failed_exports`,
  `enqueued_traces`, `exported_spans`. Это дало возможность считать delta
  метрик до/после окна; отдельного overhead-замера в итерации не было.
- **Итерация 21:** исправлен стенд `compare_backends.py` (один asyncio-loop,
  persistent-соединения), добавлен warmup 10с. Это про валидность сравнения
  с nginx, не про трассировку.
- **Итерация 23, `nginr-bench:iter13`, 100 пользователей, `RUST_LOG=warn`:**
  - коллектор недоступен, static http 30с: disabled — 46 324 запроса, 0
    ошибок, 1561,24 rps, p50/p95/p99 43/54/65; 1 % sample (tail errors) —
    45 495 запросов, 0 ошибок, 1533,48 rps, 44/53/60, метрики
    `enqueued=436 exported=0 dropped_traces=0 failed_exports=221
    dropped_spans=0 exported_spans=0`. Отказ экспортёра не ломал запросы;
  - медленный коллектор (POST спит 1000 мс), timeout 100 мс, sampling 100 %,
    15с static http: 21 921 запрос, 0 ошибок, 1496,96 rps, p50/p95/p99
    46/57/74; `enqueued=2168 exported=0 dropped_traces=19 753
    failed_exports=165`; коллектор успел принять 167 POST/10 688 spans/6,6 МБ,
    errors 0. Очередь ограничена, запросы не блокируются;
  - graceful flush: после GET `/hello.txt` и `docker stop -t5` контейнер
    завершился с кодом 0 за ≈405 мс, коллектор получил 1 POST/8 spans/4957
    байт;
  - 30-минутный soak, proxy_pooled, 5 % head-sampling, OTLP/HTTP JSON:
    **3 058 883 запроса, 0 ошибок, 1699,72 rps, p50/p95/p99 = 40/49/61 мс**.
    Метрики: `enqueued=149 145 exported=147 593 dropped_traces=3 695
    failed_exports=321 dropped_spans=0 exported_spans=1 623 524`. Коллектор:
    33 845 POST, 1 623 524 spans (точно совпадает с `exported_spans`),
    876 112 355 байт OTLP/JSON, errors 0. RSS контейнера рос с 6,50 МиБ на
    старте до 32,06 МиБ через 1 мин, 37,92 через 2 мин, ≈52 к 10 мин, ≈61 к
    20 мин, 70,91 к 29 мин; последние ≈4 мин плато 68–71 МиБ, потоки 33,
    Docker CPU ≈41–43 %. Это **не доказанная утечка**, но и не объяснённый
    до конца рост; нужен heap-профиль и более длинный soak.
- **Итерация 24:** добавлен OTLP/gRPC (проверен h2c-моком; TLS-ветка против
  реального TLS-коллектора не запускалась), `NGINR_TRACE_TAIL=off` (head-only).
  Замер tail на `iter14` static http, 1 %, 30с: `tail=errors` — rps 1523,29,
  p95 53 мс; `tail=off` — rps 1517,52, p95 54 мс; ошибок 0. Выигрыш на
  статике не проявился.

### 1.3 Итерация 25: единственные «чистые» серии A/B для gRPC 1 %

Это уже после итераций 19–24, но именно эти числа являются последним
ориентиром из журнала. `nginr-bench:iter14`, реальный OTLP/HTTP JSON,
Locust 100 пользователей ×30с, `RUST_LOG=warn`, backend
`compare_backends.py serve`, свежий контейнер на прогон, watcher исключал
серии с компиляцией, collector stats снимались после дренажа.
Чистых серий: disabled n=3 (c,e,f), errors n=2 (c,f), off n=2 (c,f).

| Режим | Серии | средний rps | средние p50/p95/p99, мс | RSS после 30с |
|---|---|---:|---|---:|
| disabled | c,e,f | 1500,33 | 44,7 / 59,0 / 75,3 | 17–18 МиБ |
| errors (default) | c,f | 1524,74 | 45 / 54,5 / 71 | ≈25 МиБ |
| off (head-only) | c,f | 1535,20 | 45 / 55,5 / 68 | ≈22,6 МиБ |

Во всех чистых сериях: **0 ошибок запросов, 0 dropped/failed exports**,
collector получил ≈1 % трасс (884 trace/8840 spans за 90366 запросов errors;
932/9320 за 91089 запросов off), ровно 10 spans/trace, POST ≈449–456.
Парные проходы: C: disabled 1446,3 → errors +7,1 % rps, p95 −6 мс; → off
+6,4 %, −4 мс. F: disabled 1577,6 → errors −4,9 %, +1 мс; → off −2,9 %,
+1 мс. **Знак меняется, шум ±3–5 % rps и ±1–2 мс доминирует.**
`off` формально попал в p95 ≤3 % в этих сериях, но не дал доказанного
выигрыша над `errors` (+0,69 % rps, +1 мс p95). Поэтому default `errors`
сохранён, цель p95 для него строго не доказана; нужны длинный pinned A/B,
cgroup CPU и heap-профиль.

## 2. Что делает новый стенд

`scripts/bench_trace.py` — только стандартная библиотека Python для
коллектора, разбора метрик, cgroup/CPU и записи результатов. Он:

1. Создаёт одноразовую Docker-сеть `nginr-tp-<token>`.
2. Поднимает в ней **настоящий локальный OTLP/HTTP-коллектор** (subcommand
   `collector`): принимает `POST /v1/traces` с `application/json` (OTLP/HTTP
   JSON) и `application/x-protobuf` (OTLP/HTTP protobuf), считает POST,
   принятые байты, spans и уникальные `traceId`; отдаёт `GET /stats` и
   `POST /-/reset`. Для protobuf используется минимальный wire-декодер
   `ExportTraceServiceRequest` без сторонних пакетов. Некорректный Content-Type
   или тело → 400 и `rejected_posts`.
3. Для `grpc`/`proxy_pooled` поднимает апстрим из существующего
   `scripts/compare_backends.py serve` (тот же asyncio-loop, что в
   `compare.ps1`); h2/hpack/hyperframe монтируются с хоста. Адрес апстрима
   передаётся в сгенерированный конфиг как IPv4 контейнера, потому что
   `grpc_pass` nginr не принимает hostname (проверено smoke-ошибкой
   `grpc_pass: адрес или upstream`).
4. Переиспользует шаблоны `configs/compare/<scenario>.nginr.conf`, заменяя
   listen на `0.0.0.0:8080` и backend на IPv4; конфиг монтируется в
   `/bench`, рабочий каталог `/compare` с `www`.
5. Запускает **свежий контейнер `nginr-bench` на каждый измеренный прогон**,
   с `NGINR_METRICS_LISTEN=0.0.0.0:9898` и эфемерным
   `NGINR_METRICS_TOKEN` (в JSON/CSV редактируется как `<ephemeral>`).
6. Для каждого прогона: warmup → снимок `/metrics` до → `POST /-/reset`
   коллектора → снимок `cgroup before` → проверка тихого CPU хоста →
   Locust-окно → drain → `/metrics` после → `GET /stats` коллектора →
   `docker stats --no-stream` → `/proc/1/status` (VmRSS/VmHWM) и cgroup
   memory.current → `cgroup after` → остановка контейнера.

### 2.1 Режимы

`--modes` принимает `disabled`, `errors<N>`, `off<N>` (`N=1..100`).
`--protocols` — `json`, `protobuf`; для не-`disabled` режимов с protobuf
суффикс `-protobuf` в имени режима (`errors1-protobuf`, `off1-protobuf`).
`disabled` не зависит от протокола и задаёт только
`NGINR_TRACE_SAMPLE_PERCENT=0` (endpoint/tail/protocol не выставляются).
Для включённых режимов выставляются ровно:
`NGINR_TRACE_SAMPLE_PERCENT`, `NGINR_TRACE_TAIL`,
`NGINR_TRACE_PROTOCOL`, `NGINR_TRACE_ENDPOINT=http://<collector-ip>:4318/v1/traces`.
Остальные параметры трассировки остаются defaults того образа, который
запущен; `--trace-env KEY=VALUE` (можно повторять) позволяет явно проверить
например `NGINR_TRACE_QUEUE_CAPACITY=256` или `NGINR_TRACE_BATCH_SPANS=32`.
`SAMPLE_PERCENT`, `TAIL`, `PROTOCOL`, `ENDPOINT` через `--trace-env`
запрещены, чтобы имя режима не расходилось с фактическим env.

### 2.2 Доступность gRPC

Локальный коллектор фазы 1 поддерживает **только OTLP/HTTP** (JSON и
protobuf). `--protocols grpc` отвергается с явной ошибкой; OTLP/gRPC-ветка
nginr и TLS-коллектор этим стендом не измеряются. Для gRPC-overhead в
сценарии `--scenario grpc` используется обычный HTTP/2-трафик Locust к
nginr с `grpc_pass` к тестовому h2-апстриму, а экспорт спанов идёт по
OTLP/HTTP. Это то же, что делали чистые серии итерации 25. Для проверки
самого OTLP/gRPC-транспорта нужен отдельный коллектор/план.

### 2.3 Что снимается и как считается

- **Нагрузка:** существующий `locust/<scenario>.py` (100 пользователей,
  `-r users`, `--headless`, `--only-summary`). Из `_stats.csv` (строка
  `Aggregated`) — `requests`, `failures`, `error_rate`, `rps`, `p50_ms`
  (Median), `p95_ms` (`95%`), `p99_ms` (`99%`), `average_ms`; отдельно
  сохраняется `_stats_history.csv`. `NGINR_STATUS_PATH` даёт счётчики
  HTTP-кодов.
- **Trace-метрики:** `/metrics` JSON → `trace`. Для измеренного окна
  считается **delta** между снимками до и после (включая drain), чтобы
  warmup не попадал в цифры. Аддитивные поля: `enqueued_traces`,
  `exported_traces`, `dropped_traces`, `failed_exports`, `export_retries`,
  `export_retry_exhausted`, `dropped_spans`, `exported_spans`, `batches*`,
  `batch_spans_total`. Gauges/последние значения (`queued_*`,
  `queue_high_water`, `max_batch_spans`, `batch_spans_last`) берутся из
  снимка после drain. Полные снимки лежат в `logs/*-metrics-*.json`.
- **Коллектор:** после `/-/reset` считает только измеренное окно:
  `collector_posts`, `accepted_posts`, `collector_spans`,
  `collector_traces`, `collector_bytes`, `request_bytes`,
  `collector_errors` (= rejected_posts). Ожидается точное равенство
  `collector_spans == trace_delta.exported_spans`; для disabled —
  нулевые receipt/spans.
- **CPU контейнера:** `docker exec ... cat /sys/fs/cgroup/cpu.stat`
  (cgroup v2, `usage_usec` → `usage_seconds`) или
  `/sys/fs/cgroup/cpuacct/cpuacct.usage` (v1, ns); снимаются до окна и после
  drain. Сохраняются raw счётчики, `cgroup_cpu_seconds`,
  `avg_cpu_cores = cpu_seconds / load_window_seconds` (load_window включает
  запуск/останов Locust и drain, поэтому это не точная утилизация только
  серверного окна) и `cpu_us_per_request = cpu_seconds / requests * 1e6`.
  Также пишется `nr_throttled`, `throttled_usec`.
- **Память после drain:** `docker stats --no-stream` (MemUsage байты, PIDs,
  NetIO/BlockIO; MemUsage — статистика Docker, не чистый RSS),
  `/proc/1/status` → `vm_rss_bytes`, `vm_hwm_bytes`, `threads`, а также
  `cgroup memory.current` / memory.max. В отчёте/CSV `rss_bytes` — именно
  VmRSS из `/proc/1/status`, `docker_mem_usage_bytes` — Docker MemUsage.
- **CPU хоста:** до окна (среднее за ~1с, либо финальное тихое окно при
  `--wait-quiet-cpu`) и фоновая выборка во время окна (mean/max/p95 и все
  samples). Windows — `GetSystemTimes` через ctypes, Linux — `/proc/stat`.
  В `runs.json` сохраняются `host_cpu_during.samples`.
- **Метаданные:** timestamp UTC начала/конца, `git rev-parse HEAD`,
  `git status --porcelain` и dirty, image ref/id/created/architecture/repo
  tags, Docker server/version/NCPU/VM memory, Python/Locust/h2 версии,
  cpuset requested/effective, полный env прогона (token редактируется).

### 2.4 Тихий хост и валидность

- По умолчанию `--wait-quiet-cpu` **выключен**: стенд не блокируется, но
  перед каждым окном снимает ~1с CPU хоста. Если среднее выше
  `--quiet-threshold` (15 %), прогон помечается `host_quiet_ok=false`,
  `valid=false`, `invalid_reasons` содержит `host_not_quiet`; в агрегаты
  такой прогон не входит. Это защита от молчаливого использования шумных
  данных, а не детектор компиляции: стенд не может узнать, кто именно занял
  CPU. `--wait-quiet-cpu` ждёт непрерывное окно (`--quiet-window`, по
  умолчанию 3с) под порогом, опрашивая с `--quiet-poll`; если за
  `--quiet-max-wait` (120с) окна нет — `QuietCpuTimeout` до начала нагрузки.
- CPU **во время** Locust неизбежно включает нагрузочный генератор на хосте;
  он не используется как критерий тишины, а сохраняется для последующей
  ручной проверки выбросов.
- `valid` также требует: `requests > 0`; доля ошибок запросов ≤0,1 %
  (константа как у compare-стенда); совпадение фактического
  `trace.enabled` с режимом; receipt spans совпадает с delta
  `exported_spans`; для включённого режима нет rejected POST коллектора;
  для disabled нет принятых spans/traces; cpuset эффективен (если задан);
  cgroup CPU доступен. `clean_exports` отдельно требует нулевых
  `dropped_traces`, `failed_exports`, rejected POST.
- Для честного overhead-вывода нужны не только `valid`, но и
  `clean_exports=true`; оба поля есть в `runs.csv`.

### 2.5 Расписание и детерминизм

`--seed` (default 46245) детерминированно перемешивает режимы внутри
каждого repeat; каждый режим встречается ровно один раз за repeat.
Повторный запуск с тем же seed даёт тот же порядок. Свежий контейнер,
`/metrics` before/after delta и reset коллектора после warmup убирают
перенос состояния между прогонами. `--repeats 1` — дешёвый smoke;
`--repeats 5` — требуемый полный A/B. Число прогонов ограничено:
`repeats <= 50`, `seconds >= 5`; всё завершается автоматически.

### 2.6 CPU pinning / cgroup на Windows Docker Desktop

`--cpuset` передаёт `docker run --cpuset-cpus` только nginr-контейнеру;
`--backend-cpuset` — backend и коллектору. Пересечение наборов отвергается.
После старта стенд читает `/sys/fs/cgroup/cpuset.cpus.effective` и сравнивает
множества CPU: несовпадение даёт `cpuset_effective`/`cpuset_matches=false`
и `invalid_reasons=cpuset_not_effective`. В smoke Docker Desktop принял
`--cpuset 4-5` и `--backend-cpuset 0-1`, effective был `4-5` (Linux-VM имела
8 CPU при 32 логических CPU хоста). **Это pinning внутри Linux-VM Docker
Desktop, а не гарантия физических ядер Windows-хоста.** Host-Locust вообще
не контейнеризован и не входит в cgroup сервера. Для строгого pinned-замера
используйте Linux-хост/VM с выделенными CPU и не запускайте на хосте
компиляцию/другие агенты; Windows-результаты трактуйте как
«VM-cpuset + host CPU monitored».

### 2.7 Выходные файлы

`--out DIR` (по умолчанию `tmp/trace-perf`, в `.gitignore`) создаёт:

- `summary.json` — metadata, config, все runs, aggregate, comparisons,
  limits, created/finished;
- `runs.json` — массив подробных прогонов (полные `trace_before/after`,
  cgroup raw, collector snapshot, host samples, warmup stats);
- `runs.csv` — плоская строка на прогон: timestamp, commit, git_dirty,
  image/id, scenario/mode/protocol/sample/tail/repeat, env_json (token
  редактируется), requests/failures/error_rate/rps/p50/p95/p99, RSS/VmHWM/
  Docker mem/cgroup memory, cgroup CPU/avg cores/cpu_us_per_request,
  cpuset, trace delta, collector receipt, host CPU, valid/clean_exports/
  invalid_reasons;
- `summary.csv` — агрегаты по режиму (только valid runs) и парные delta к
  disabled (`mean_delta_rps_pct`, `mean_delta_p95_ms`,
  `mean_delta_p95_pct`, `paired_n`);
- `logs/` — Locust CSV/логи, полные `/metrics` before/after, server/backend/
  collector logs, startup logs; `bench/<scenario>.nginr.conf`.

`aggregate` и `paired comparisons` намеренно используют только `valid`
прогоны; при 0 valid все средние равны `null`, а `n_total`/`n_valid`
показывают причину. Абсолютные цифры каждого прогона всё равно остаются в
`runs.*`.

## 3. Запуск

### 3.1 Unit-тесты (без Docker/Locust/нагрузки)

Из корня репозитория:

```powershell
python -m unittest scripts.test_trace_perf -v
python -m py_compile scripts/bench_trace.py scripts/test_trace_perf.py
```

Проверяется 18 stdlib-тестов: percentile/CPU-summary, разбор Locust CSV,
trace delta, cgroup/cpuset/размеры, OTLP JSON/protobuf-декодер, локальный
in-process HTTP-коллектор (loopback, без нагрузки), env/режимы/запреты
override, детерминизм расписания, генерация nginx-конфига, ожидание тихого
CPU, агрегация/парные сравнения/валидность/CSV. Docker и Locust в тестах не
вызываются.

### 3.2 Pinned image

Полный A/B должен использовать образ, собранный из **чистого** состояния
нужного коммита (в текущем рабочем дереве могут быть чужие изменения и
untracked scripts; metadata это покажет как `git.dirty=true`). Например:

```powershell
git rev-parse HEAD
git status --porcelain
# убедиться, что дерево чистое (или взять отдельный clean worktree этого коммита)
docker build -f docker/bench/Dockerfile -t nginr-bench:trace-perf-46245f0 .
docker image inspect nginr-bench:trace-perf-46245f0 --format '{{.Id}}'
```

Харнесс `--image` наследует `ENTRYPOINT` bench-образа (`nginr`), поэтому
собирайте его по `docker/bench/Dockerfile` (или передайте image с тем же
entrypoint). Для сценариев с апстримом на хосте нужны Python-пакеты
`locust`, `h2`, `hpack`, `hyperframe`; сам коллектор и тесты — только
stdlib.

### 3.3 Короткий smoke

```powershell
python scripts/bench_trace.py --image nginr-bench:iter41 --scenario grpc `
  --modes disabled,errors1,off1 --protocols json,protobuf `
  --repeats 1 --seconds 6 --warmup 2 --drain 1.5 --users 50 `
  --cpuset 4-5 --backend-cpuset 0-1 --out tmp/trace-perf-smoke
```

(Smoke без `--wait-quiet-cpu`; если хост занят, прогоны будут
`valid=false/host_not_quiet`, но механика, receipt и факт запуска
проверяются.)

### 3.4 Полный A/B (план, не выполнен)

Сначала один сценарий, 5 повторов каждого режима, окно 30с, warmup 10с,
drain 3с, 100 пользователей, тихий хост и непересекающиеся cpuset:

```powershell
python scripts/bench_trace.py --image nginr-bench:trace-perf-46245f0 `
  --scenario grpc --modes disabled,errors1,off1 `
  --protocols json,protobuf --repeats 5 `
  --seconds 30 --warmup 10 --drain 3 --users 100 `
  --wait-quiet-cpu --quiet-threshold 10 --quiet-window 5 --quiet-max-wait 300 `
  --cpuset 4-5 --backend-cpuset 0-1 `
  --out tmp/trace-perf/full-grpc
```

Это 5 вариантов режима (disabled + errors1/off1 для json + protobuf) ×5
повторов = 25 прогонов; ориентировочно ≈20 минут на сценарий без учёта
ожидания тихого CPU. Аналогично запустить `--scenario http` и
`--scenario proxy_pooled` в отдельные `--out` (каждый сценарий — отдельный
summary, чтобы `disabled` baseline был внутри одного файла). Для быстрой
первой итерации можно `--protocols json` (15 прогонов на сценарий) и
добавить protobuf отдельно.

Дополнительные варианты для проверки гипотез (не менять defaults):

```powershell
# queue=256 vs default 1024 при 1 % (отдельный out; сравнение с обычным errors1)
python scripts/bench_trace.py --image nginr-bench:trace-perf-46245f0 `
  --scenario grpc --modes disabled,errors1 --protocols json --repeats 3 `
  --seconds 30 --warmup 10 --drain 3 --users 100 --wait-quiet-cpu `
  --cpuset 4-5 --backend-cpuset 0-1 `
  --trace-env NGINR_TRACE_QUEUE_CAPACITY=256 --out tmp/trace-perf/queue256
```

## 4. План полного pinned A/B, cgroup и heap

### 4.1 A/B

1. Освободить хост от компиляции/других замеров; зафиксировать образ и
   commit (metadata), проверить `git.dirty=false` или понимать источник
   образа.
2. Прогнать `grpc`, `http`, `proxy_pooled` с `--repeats 5`,
   `--wait-quiet-cpu`, пары непересекающихся cpuset. На Windows принять,
   что cpuset — внутри VM; на Linux-хосте получить настоящий pin.
3. В каждом `summary.json` проверить: `n_valid=5` у каждого режима,
   `invalid_reasons` пуст, `host_cpu_pre_pct` ниже порога, `cpuset_matches=true`,
   `clean_exports=true` у всех режимов; у enabled `collector_spans ==
   trace_exported_spans`, `dropped_traces=0`, `failed_exports=0`,
   `collector_errors=0`, `queued_*=0` после drain; у disabled receipt 0.
4. Считать primary сравнением **errors1 (tail=errors, json) против
   disabled** по тем же repeat: `mean_delta_rps_pct`,
   `mean_delta_p95_ms`, `mean_delta_p95_pct` и их разброс по 5 парам.
   Отдельно смотреть `off1`, protobuf-варианты и `cpu_us_per_request`.
   При пересечении CI с границей бюджета — вывод «недостаточно данных»,
   увеличить repeats/окно, а не объявлять победу.
5. Для ответа на вопрос «менять ли default/off/protobuf/queue» нужны
   воспроизведённые эффекты на ≥2 сценариях и хотя бы одном длинном soak;
   ни один default не менять до этого (фаза 1 их не меняет).

### 4.2 cgroup CPU / профилирование

- Уже в harness: `cgroup_cpu_seconds`, `cpu_us_per_request`, `avg_cpu_cores`,
  `nr_throttled`/`throttled_usec`, `cpuset_effective` и `cgroup memory.current`.
  Сравнивать modes по `cpu_us_per_request` при одинаковом RPS/нагрузке;
  `avg_cpu_cores` использовать осторожно (в знаменателе окно с запуском
  Locust и drain).
- Для более строгого CPU-профиля на Linux: запускать тот же контейнер с
  `--cpuset-cpus` (уже есть) и, при необходимости, отдельным Docker
  CPU-quota/`--cpus` (в текущем CLI не выставляется), читать
  `/sys/fs/cgroup/cpu.stat` до/после; следить за throttling, которое может
  исказить throughput. Профиль `perf record -g` внутри контейнера/на хосте
  (если kernel разрешает) — для атрибуции hot path, но не для
  latency-чисел из-за overhead.

### 4.3 Heap / RSS

1. Базово: harness уже пишет после drain `VmRSS`, `VmHWM`, `docker stats`
   MemUsage, cgroup `memory.current`; дополнительно запустить 30–60-мин
   soak (proxy/grpc, 1 % errors и отдельно protobuf/queue256), снимая эти
   поля каждые 30с. Проверять плато, а не только последний снимок.
2. Для атрибуции аллокаций собрать **отдельный profiling-образ** (не менять
   `src/**`): например, производный Dockerfile ставит `heaptrack`/`gdb` в
   Debian/rust-bookworm bench-образ; запускать
   `heaptrack --output /out/heap.out /src/target/release/nginr <config>`
   с тем же collector/env/нагрузкой (или подключаться к уже работающему
   PID 1, если это поддерживает образ), затем `heaptrack_print` для peak и
   allocation stacks. Overhead heaptrack делает его непригодным для
   throughput/p95-вывода — использовать только для объяснения памяти.
3. Альтернатива для glibc-аллокатора (в текущем Cargo нет jemalloc):
   в отдельном диагностическом запуске вызвать `malloc_stats()` и
   `malloc_trim(0)` через gdb к PID 1 после drain; сравнить RSS до/после
   trim. Это отличает удержание arena/watermark от утечки; команда и
   окружение должны быть зафиксированы в отчёте.
4. Проверить гипотезу «watermark очереди 1024×до 64 SpanData»: повторить
   soak с `--trace-env NGINR_TRACE_QUEUE_CAPACITY=256` и protobuf, сравнить
   RSS/`queue_high_water`/dropped. Менять default очередь только после
   воспроизводимого подтверждения и учёта риска потерь.

## 5. Acceptance (что будет считаться доказанным; сейчас не выполнено)

**Для стенда фазы 1:**

- `python -m unittest scripts.test_trace_perf` — 18/18 OK; py_compile чистый.
- Smoke на существующем образе прошёл механически: все 5 режимов, реальный
  collector, точное receipt-совпадение, без drops/failed, cpuset effective;
  метрики и логи записаны. Smoke **не** является performance-доказательством.

**Для будущего полного A/B (цель; не заявляется достигнутой):**

- не менее 5 valid-прогонов на режим в каждом основном сценарии; ни одного
  `invalid_reasons`; хост тихий до окна; образ/pin зафиксированы; для Windows
  явно указано ограничение cpuset внутри VM;
- `errors1` (tail=errors) против `disabled`: 0 ошибок запросов (или не выше
  порога валидности 0,1 %, лучше 0), 0 dropped/failed exports, точное
  receipt, **средняя деградация rps ≤3 % и рост p95 ≤3 %** (одновременно
  throughput и latency; для относительного p95 и абсолютных мс) с
  доверительным интервалом по парным повторам, не пересекающим бюджет;
  иначе — «не доказано/шум»;
- `off1` не хуже `errors1` по p95/CPU и не теряет нужную ошибко-хвостовую
  наблюдаемость; иначе default errors остаётся (уже сейчас он остаётся);
- protobuf/queue-варианты принимаются только при воспроизводимом выигрыше
  CPU/RSS/p95 без роста потерь; 30+ минутный soak не показывает
  неограниченного роста RSS; heap-профиль объясняет watermark/аллокации;
- отчёт с таблицами, CI, metadata, оговорками шума и точными командами
  воспроизведения; только после этого — решение об изменении defaults
  (через trace-владельца, не в этой фазе).

## 6. Фактический smoke (2026-12-16)

Условия: Windows Docker Desktop 29.9.2, Linux VM 8 CPU / ≈8,2 ГБ, образ
`nginr-bench:iter41` (id `sha256:b8b2c45b7c3f…`, создан 2026-12-15T21:52:13Z —
**не** пересобран из HEAD), HEAD `46245f0`, рабочее дерево dirty (другие
агенты: `src/access.rs`, `src/nginx_conf.rs`; плюс новые scripts/docs),
Locust 2.48.0, Python 3.12.5, `--scenario grpc`, 50 пользователей,
`--seconds 6 --warmup 2 --drain 1.5`, cpuset nginr `4-5`, backend/collector
`0-1`, оба протокола json/protobuf, по одному повтору на режим.

Хост был занят (Windows CPU Load ≈100 %; measured pre mean 52–63 % при
пороге 15 %), поэтому **все 5 прогонов `valid=false` с единственной
причиной `host_not_quiet`**. В `aggregate` они не входят (средние null);
таблица ниже — сырые `runs`, приведена только как evidence механики.

| mode | protocol | req | fail | rps | p50/p95/p99, мс | trace exported spans | collector POST/spans/traces/bytes | VmRSS, МиБ | cgroup CPU, s | dropped/failed | clean |
|---|---|---:|---:|---:|---|---:|---|---:|---:|---|---|
| off1 | json | 3241 | 0 | 678,38 | 51/68/150 | 290 | 21/290/29/164545 | 21,13 | 2,114 | 0/0 | true |
| errors1-protobuf | protobuf | 3237 | 0 | 631,50 | 51/66/140 | 380 | 23/380/38/81510 | 21,12 | 2,433 | 0/0 | true |
| errors1 | json | 6656 | 0 | 1223,86 | 27/31/62 | 650 | 39/650/65/368635 | 21,99 | 2,672 | 0/0 | true |
| disabled | — | 2736 | 0 | 570,14 | 55/100/140 | 0 | 0/0/0/0 | 20,57 | 1,974 | 0/0 | true |
| off1-protobuf | protobuf | 3453 | 0 | 697,72 | 47/62/98 | 280 | 21/280/28/60060 | 20,68 | 2,202 | 0/0 | true |

Подтверждено smoke-ом:

- все три типа режима и оба OTLP/HTTP-формата реально дошли до коллектора:
  у enabled `collector_spans == trace_exported_spans` (290/290, 380/380,
  650/650, 280/280), `collector_traces == exported_traces`
  (29/38/65/28), по 10 spans/trace; у disabled receipt ровно 0;
- 0 ошибок запросов во всех 5, 0 dropped/failed exports, 0 rejected
  коллектора, после drain `queued_traces=queued_spans=0`;
- `--cpuset 4-5` дал effective `4-5`, `cpuset_matches=true`;
  cgroup v2 CPU stat и VmRSS/Docker stats снялись; `/metrics` delta
  до/после работает;
- `--protocols json,protobuf` и суффиксы режимов
  корректно развернулись в 5 режимов; расписание с seed детерминировано.

Чего smoke **не** показывает: rps/p95 таблицы выше нельзя сравнивать как
overhead (disabled случайно медленнее enabled, хост шумел, окно 6с, 50
пользователей, один повтор). Это также не проверка свежесобранного образа
HEAD и не проверка OTLP/gRPC/TLS. Полный A/B и heap/soak остаются
следующей фазой. Временные артефакты smoke находятся в
`tmp/trace-perf-smoke2-iter41/` (gitignored) и в репозиторий не
добавляются; изменения репозитория ограничены только scripts/docs (коммиты
не создавались).

## 7. Ограничения фазы 1

- Нет локального gRPC-коллектора и TLS; только OTLP/HTTP JSON/protobuf.
- Нет полного OTLP-валидатора: коллектор считает spans/traceId и байты,
  не проверяет все поля протокола.
- Locust — host-процесс, не в cgroup; `--cpuset` на Windows — только
  Linux-VM. Host CPU guard не может определить источник нагрузки, а только
  зафиксировать факт/пометить invalid.
- `avg_cpu_cores` включает ramp-up/останов Locust и drain в знаменателе;
  для сравнения CPU использовать `cpu_us_per_request` и
  `cgroup_cpu_seconds`, а также явно заданное окно.
- Defaults `NGINR_TRACE_TAIL=errors`, sampling=0, protocol=json, queue 1024 и
  `src/trace/**` не изменялись; TRACE-PERF-01 не закрыта.

## 8. Тихий A/B JSON 5×30 с (2026-12-20)

Условия: Windows Docker Desktop 29.9.2, Linux VM 8 CPU / ≈7,7 ГиБ, образ
`nginr-bench:trace-perf-remainder` (`sha256:64f95c6693ca4726e3589fda24dbccf14bf7ec3cb52c0744bd43b18d9f37d8df`),
собран из текущего дерева. HEAD `e88250f`, рабочее дерево dirty. Locust
2.48.0. 100 пользователей, `--seconds 30 --warmup 10 --drain 3`,
`--wait-quiet-cpu --quiet-threshold 10`, cpuset nginr `4-5`,
backend/collector `0-1`. Протокол только JSON. Очередь и defaults не
менялись. Артефакты в `tmp/trace-perf/full-grpc`, `full-http` и
`full-proxy-pooled` (gitignored).

Команды:

```powershell
python scripts/bench_trace.py --image nginr-bench:trace-perf-remainder --scenario grpc --modes disabled,errors1,off1 --protocols json --repeats 5 --seconds 30 --warmup 10 --drain 3 --users 100 --wait-quiet-cpu --quiet-threshold 10 --quiet-window 5 --quiet-max-wait 300 --cpuset 4-5 --backend-cpuset 0-1 --out tmp/trace-perf/full-grpc
python scripts/bench_trace.py --image nginr-bench:trace-perf-remainder --scenario http --modes disabled,errors1,off1 --protocols json --repeats 5 --seconds 30 --warmup 10 --drain 3 --users 100 --wait-quiet-cpu --quiet-threshold 10 --quiet-window 5 --quiet-max-wait 300 --cpuset 4-5 --backend-cpuset 0-1 --out tmp/trace-perf/full-http
python scripts/bench_trace.py --image nginr-bench:trace-perf-remainder --scenario proxy_pooled --modes disabled,errors1,off1 --protocols json --repeats 5 --seconds 30 --warmup 10 --drain 3 --users 100 --wait-quiet-cpu --quiet-threshold 10 --quiet-window 5 --quiet-max-wait 300 --cpuset 4-5 --backend-cpuset 0-1 --out tmp/trace-perf/full-proxy-pooled
```

Во всех 45 прогонах: 0 ошибок запросов, `n_valid=5` у каждого режима,
`invalid_reasons` пуст, host CPU до окна ниже 10 %, `cpuset_matches=true`,
у enabled `collector_spans == trace_exported_spans`, dropped/failed 0,
у disabled receipt 0.

Средние по 5 valid-прогонам:

| Сценарий | Режим | rps | p95, мс | CPU, мкс/запрос | RSS, МиБ |
|---|---|---:|---:|---:|---:|
| grpc | disabled | 1755,3 | 45,8 | 258 | 21,6 |
| grpc | errors1 | 1712,9 | 50,6 | 306 | 24,5 |
| grpc | off1 | 1776,5 | 44,8 | 262 | 23,0 |
| http | disabled | 1744,4 | 79,4 | 381 | 26,6 |
| http | errors1 | 1730,9 | 75,6 | 435 | 27,8 |
| http | off1 | 1749,7 | 79,2 | 388 | 27,7 |
| proxy_pooled | disabled | 1919,9 | 41,6 | 217 | 21,9 |
| proxy_pooled | errors1 | 1921,2 | 42,8 | 263 | 25,4 |
| proxy_pooled | off1 | 1917,5 | 43,0 | 223 | 24,2 |

Парное сравнение `errors1` против `disabled`:

| Сценарий | Δ rps | Δ p95 | Бюджет rps ≤3 % и p95 ≤3 % |
|---|---:|---:|---|
| grpc | −2,39 % | +4,8 мс / +10,98 % | rps в бюджете, p95 нет |
| http | −0,77 % | −3,8 мс / −4,76 % | оба в бюджете |
| proxy_pooled | +0,07 % | +1,2 мс / +3,23 % | rps в бюджете, p95 чуть выше 3 % |

На `grpc` среднее p95 тянет первый повтор `errors1`: p95 77 мс и
−14,7 % rps. Повторы 2–5 дали Δ p95 0 / 0 / −1 / −7 мс. Доверительный
интервал по пяти парам не считался.

`off1` на `grpc` не хуже `errors1` по p95 и CPU, на `http` p95 `off1`
чуть выше `errors1`, на `proxy_pooled` почти совпадает. `off1` не
сохраняет хвост ошибок, поэтому default `errors` остаётся. Очередь 1024
не менялась: dropped traces во всех прогонах 0.

Итог: тихий JSON A/B выполнен, бюджет overhead на трёх сценариях не
доказан. Soak и heap-профиль остаются следующими шагами TRACE-PERF-01.

## 9. Тихий protobuf A/B 5×30 с (2026-12-20)

Тот же образ `nginr-bench:trace-perf-remainder`, те же cpuset, 100
пользователей, warmup 10 с, окно 30 с, drain 3 с, `--wait-quiet-cpu`.
Режимы: `disabled`, `errors1-protobuf`, `off1-protobuf`. Артефакты
gitignored: `tmp/trace-perf/protobuf-grpc`, `protobuf-http`,
`protobuf-proxy-pooled`. Все 45 прогонов `valid=true` и `clean=true`.
Dropped traces 0.

| Сценарий | Режим | mean rps | mean p95, мс |
|---|---|---:|---:|
| grpc | disabled | 1757,1 | 44,6 |
| grpc | errors1-protobuf | 1736,1 | 45,2 |
| grpc | off1-protobuf | 1722,9 | 45,6 |
| http | disabled | 1711,9 | 82,0 |
| http | errors1-protobuf | 1694,2 | 77,4 |
| http | off1-protobuf | 1704,6 | 81,8 |
| proxy_pooled | disabled | 1914,1 | 42,0 |
| proxy_pooled | errors1-protobuf | 1892,8 | 42,6 |
| proxy_pooled | off1-protobuf | 1923,9 | 41,4 |

Парное сравнение `errors1-protobuf` против `disabled`:

| Сценарий | Δ rps | Δ p95 | Бюджет rps ≤3 % и p95 ≤3 % |
|---|---:|---:|---|
| grpc | −1,18 % | +0,6 мс / +1,45 % | оба в бюджете |
| http | −0,99 % | −4,6 мс / −5,55 % | оба в бюджете |
| proxy_pooled | −1,10 % | +0,6 мс / +1,99 % | оба в бюджете |

Protobuf на этих трёх сценариях не показал выигрыша, достаточного для
смены default протокола. Default JSON, tail `errors` и очередь 1024
остаются. Решение по default ждёт полный soak и heap-профиль.

## 10. Soak 30 минут JSON (2026-12-20)

Тот же образ и cpuset. Окно 1800 с, warmup 10 с, drain 3 с, 100
пользователей, `--wait-quiet-cpu`. Режимы `disabled` и `errors1`, протокол
JSON, один повтор. Артефакты: `tmp/trace-perf/soak-proxy-pooled`,
`tmp/trace-perf/soak-grpc`. Все 4 прогона `valid=true` и `clean=true`.
Dropped traces 0.

| Сценарий | Режим | rps | p95, мс | RSS после drain | VmHWM |
|---|---|---:|---:|---:|---:|
| proxy_pooled | disabled | 1893,6 | 40 | 25 198 592 | 25 362 432 |
| proxy_pooled | errors1 | 1957,3 | 40 | 27 713 536 | 27 959 296 |
| grpc | disabled | 1744,7 | 46 | 25 767 936 | 26 873 856 |
| grpc | errors1 | 1811,8 | 45 | 28 180 480 | 30 142 464 |

Харнесс пишет RSS после drain и не снимает ряд каждые 30 с, поэтому плато
за окно не доказано. Defaults не менялись.

## 11. Soak 30 минут protobuf (2026-12-20)

Тот же образ `nginr-bench:trace-perf-remainder` и cpuset. Окно 1800 с,
warmup 10 с, drain 3 с, 100 пользователей, `--wait-quiet-cpu`. Режимы
`disabled` и `errors1`, протокол protobuf, один повтор. Артефакты:
`tmp/trace-perf/soak-protobuf-proxy-pooled`,
`tmp/trace-perf/soak-protobuf-grpc`. Все 4 прогона `valid=true` и
`clean=true`. Dropped traces 0. `queue_high_water` у `errors1-protobuf`
равен 3.

| Сценарий | Режим | rps | p95, мс | RSS после drain | VmHWM |
|---|---|---:|---:|---:|---:|
| proxy_pooled | disabled | 1965,9 | 42 | 25 214 976 | 25 534 464 |
| proxy_pooled | errors1-protobuf | 1957,7 | 43 | 26 779 648 | 27 578 368 |
| grpc | disabled | 1812,2 | 46 | 26 828 800 | 27 353 088 |
| grpc | errors1-protobuf | 1818,5 | 46 | 29 028 352 | 29 155 328 |

## 12. Soak 30 минут protobuf, очередь 256 (2026-12-20)

Те же условия, плюс `--trace-env NGINR_TRACE_QUEUE_CAPACITY=256`.
Артефакты: `tmp/trace-perf/soak-queue256-protobuf-proxy-pooled`,
`tmp/trace-perf/soak-queue256-protobuf-grpc`. Все 4 прогона valid и clean.
Dropped traces 0. `queue_high_water` у `errors1-protobuf` снова равен 3,
как и при очереди 1024.

| Сценарий | Режим | rps | p95, мс | RSS после drain | VmHWM |
|---|---|---:|---:|---:|---:|
| proxy_pooled | disabled | 1934,9 | 41 | 24 940 544 | 25 534 464 |
| proxy_pooled | errors1-protobuf | 1942,2 | 42 | 26 951 680 | 27 443 200 |
| grpc | disabled | 1811,9 | 45 | 26 693 632 | 26 992 640 |
| grpc | errors1-protobuf | 1753,9 | 47 | 27 942 912 | 28 762 112 |

Очередь 256 не сняла разницу RSS между `errors1-protobuf` и `disabled`.
На `grpc` rps `errors1-protobuf` в этом одном повторе ниже `disabled` на
3,2 %. Default очереди 1024 не менялся.

## 13. Heap-профиль и malloc_trim (2026-12-20)

Образ `nginr-bench:trace-perf-heap` — производный от bench-образа, в него
поставлены `heaptrack` и `gdb`. `src/**` не менялся. Сценарий `grpc`, 100
пользователей, окно 90 с. Числа heaptrack не используются для бюджета
rps/p95.

| Режим | peak heap | peak RSS с heaptrack | leaked | вызовы alloc |
|---|---:|---:|---:|---:|
| disabled | 10,10 МиБ | 30,46 МиБ | 6,59 МиБ | 31 968 549 |
| errors1-protobuf | 11,27 МиБ | 34,01 МиБ | 7,76 МиБ | 48 264 557 |

Крупнейший постоянный потребитель — задачи tokio `Server::serve`, около
2,07 МиБ в обоих режимах. `SpanData` в пике `errors1-protobuf` занимает
около 58 КиБ. Разница peak heap около 1,2 МиБ.

Отдельный прогон без heaptrack, окно 30 с, затем `malloc_trim(0)` через
gdb:

| Режим | RSS после drain | RSS после trim |
|---|---:|---:|
| disabled | 21 676 КиБ | 15 696 КиБ |
| errors1-protobuf | 25 068 КиБ | 17 768 КиБ |

`malloc_trim` вернул около 6–7 МиБ. После trim `errors1-protobuf`
остаётся примерно на 2 МиБ выше `disabled`. Часть RSS после drain —
удержание арен glibc, не живой heap трассировки.

Ряд RSS каждые 30 с снят в разделе 14. JSON бюджет p95 на трёх сценариях
не доказан. Defaults не менялись. TRACE-PERF-01 остаётся открытой.

## 14. Ряд RSS каждые 30 с (2026-12-20)

Тот же образ `nginr-bench:trace-perf-remainder` и cpuset. Окно 1800 с,
warmup 10 с, drain 3 с, 100 пользователей, `--wait-quiet-cpu`,
`--rss-sample-interval 30`. Режимы `disabled` и `errors1`, протокол JSON,
один повтор. Артефакты: `tmp/trace-perf/soak-rss-proxy-pooled`,
`tmp/trace-perf/soak-rss-grpc`. Все 4 прогона `valid=true` и `clean=true`.
Dropped traces 0. В каждом прогоне 61 снимок `VmRSS`.

| Сценарий | Режим | rps | p95, мс | RSS первый, МиБ | RSS последний, МиБ | max, МиБ |
|---|---|---:|---:|---:|---:|---:|
| proxy_pooled | disabled | 1887,0 | 42 | 21,70 | 23,11 | 24,71 |
| proxy_pooled | errors1 | 1845,6 | 44 | 23,55 | 25,41 | 25,95 |
| grpc | disabled | 1746,4 | 47 | 21,01 | 24,92 | 26,56 |
| grpc | errors1 | 1766,5 | 46 | 23,52 | 26,38 | 27,41 |

На `proxy_pooled` средние четверти после первого отрезка держатся около
23,1 МиБ у `disabled` и 25,1–25,4 МиБ у `errors1`. На `grpc` RSS рос
дольше: четвёртая четверть `errors1` около 27,0 МиБ, последняя около
26,4 МиБ. Неограниченного роста за 30 минут нет. Defaults не менялись.
