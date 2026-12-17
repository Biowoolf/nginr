# P2 / CACHE-04: контракт cache manager и loader

Срез: 2026-12-16, HEAD `07f2070`. Документ планировочный: существующие код, тесты, docs и CHANGELOG не менялись.
Reference: `target/nginx_ref` — nginx **1.27.0** (`src/core/nginx.h`), официальная документация
[proxy_cache_path](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_cache_path).
Ссылки `файл:строки` ниже — на этот срез; в рабочем дереве строки `src/nginx_conf.rs` могут быть
сдвинуты параллельными незакоммиченными правками других задач (ориентир — имена функций/тестов).

## 1. Рамка

- Уже реализовано и в объём не входит: `proxy_cache_max_range_offset` (range slice) и реальный
  `use_temp_path on|off` (CACHE-04b, 2026-12-16).
- Осталось ровно 7 параметров `proxy_cache_path`: `min_free`, `manager_files`, `manager_sleep`,
  `manager_threshold`, `loader_files`, `loader_sleep`, `loader_threshold`. После L1+M1 все 7 реализованы
  (см. §10); строка CACHE-04 в `docs/completion-board.md` — `[x]`.
- `purger=on|off`, `purger_files`, `purger_sleep`, `purger_threshold` и директива
  `proxy_cache_purge` — **NGINX Plus**, не open-source. В исходниках nginx 1.27.0 их нет:
  `purger=on` даёт `invalid parameter`, `proxy_cache_purge` — unknown directive. Не реализуем;
  существующий отказ парсера сохраняем (можно уточнить текст ошибки: «коммерческая функция NGINX Plus»).
- Это не разрешение начинать правки: parser-срезы идут по очереди (single writer). Здесь только
  контракт и декомпозиция.

## 2. nginx 1.27.0: параметры, defaults, семантика

Defaults заданы в `ngx_http_file_cache.c:2405-2420`, разбор — `:2556-2665`.

| Параметр | Синтаксис и единицы | Default | Примечание |
|---|---|---|---|
| `min_free=size` | `ngx_parse_offset`: байты; суффиксы `k/K`, `m/M`, `g/G` = 1024; `0` допустим | `0` (выключено) | с 1.19.1; на платформе без statfs/statvfs/Win32 nginx пишет WARN и игнорирует (`:2556-2577`) |
| `manager_files=N` | десятичное целое ≥ 0, без суффикса (`ngx_atoi`) | `100` | не более N записей за одну итерацию manager |
| `manager_sleep=T` | `ngx_parse_time(..., 0)`: `ms`, голое число = секунды, также `s/m/h/d/w/M/y`; `0` допустим | `50ms` | пауза между итерациями manager |
| `manager_threshold=T` | то же | `200ms` | предел длительности одной итерации manager |
| `loader_files=N` | десятичное целое ≥ 0 | `100` | не более N файлов за одну итерацию loader |
| `loader_sleep=T` | как `manager_sleep` | `50ms` | пауза между итерациями loader |
| `loader_threshold=T` | как `manager_sleep` | `200ms` | предел длительности одной итерации loader |

`ngx_parse_time` допускает также составные строки (`"1m 30s"`); текущий `parse_time` в nginr их не
поддерживает — см. § 4.1.

### Manager (`ngx_http_file_cache_manager`, `:2021-2105`)

1. Manager стартует сразу при старте worker (delay 0, `ngx_process_cycle.c:59-61`), в отдельном процессе
   nginx. Итерация сбрасывает `files = 0` и `last = now`.
2. **Expire-фаза** (`ngx_http_file_cache_expire`, `:1859-1967`): с хвоста очереди (самые старые по
   `expire = last_used + inactive`) удаляет записи с `expire <= now`, пока не встретит живую.
   Занятая запись (`count > 0`) не удаляется: переносится в голову, `expire` продлевается на `inactive`,
   пишется ALERT. После каждой записи — проверка бюджета: `++files >= manager_files` или
   `elapsed >= manager_threshold` → итерация заканчивается (следующий запуск через `manager_sleep`).
   Если удалять нечего: следующий запуск через `min(до ближайшего expire, 10s)`, пустая очередь — 10s.
3. Если expire-фаза не исчерпала бюджет, проверяются лимиты: `size < max_size && count < watermark`.
   Нарушен `max_size`/watermark — **forced expire**. Если `min_free != 0` и лимиты в норме —
   `free = ngx_fs_available(path)`; при `free > min_free` manager спит до ближайшего expire, иначе
   тоже **forced expire** (`:2054-2068`). То есть при `free <= min_free` (строгое условие выхода
   `free > min_free`) вытесняется LRU, пока свободного места не станет больше `min_free`.
4. **Forced expire** (`:1760-1856`): удаляет по одной записи с хвоста LRU, только если `count == 0`.
   Занятые записи переставляются в голову с новым `expire`, до 20 попыток; если все заняты — следующий
   запуск через 1s. После каждого удаления/записи — те же проверки `manager_files` и `manager_threshold`;
   при срабатывании — `manager_sleep`. Итог: `max_size` и `min_free` ограничивают размер/место, а
   `manager_files/sleep/threshold` — скорость и порции вытеснения.
5. `watermark` (`:2342-2349`) — только реакция на нехватку слотов slab в `keys_zone`:
   `count - count/8`. К payload-бюджету `keys_zone` в nginr отношения не имеет.
6. Размеры nginx считает в файловых блоках: `fs_size = ceil(size / bsize)`, `max_size /= bsize`
   (`:155-157`, `:2252`); LRU-очередь — по времени последнего использования.

### Loader (`ngx_http_file_cache_loader`, `:2108-2324`)

1. Один раз на «холодный» старт: `cold && !loading`, CAS `loading = pid` — грузит ровно один worker
   (`:2115-2121`). В nginx loader-процесс стартует с задержкой 60s (`ngx_process_cycle.c:63-65`).
2. Обходит дерево cache-каталога, **только метаданные**, без чтения тел: каталоги с суффиксом `/temp`
   пропускает (`:2193-2203`); временные файлы (суффикс `.` + 10 цифр, `:2231-2240`) игнорирует; файлы
   меньше заголовка или с невалидным именем удаляет как мусор (`:2169-2171`, `:2242-2268`); найденную
   запись добавляет в зону: `uses = 1`, `exists = 1`, `size += fs_size`, `expire = now + inactive`,
   в голову очереди (`:2272-2324`). Старое `mtime` для `inactive` не используется — отсчёт идёт от
   момента загрузки.
3. Порции: после каждого файла `++files`; если `>= loader_files` или `elapsed >= loader_threshold` —
   `loader_sleep` (msleep, сброс счётчика и времени) (`:2161-2190`, `:2206-2215`). При
   `ngx_quit/ngx_terminate` обход прерывается. По завершении `cold = 0`, `loading = 0`, NOTICE с
   размером зоны.

## 3. Что уже есть в nginr (HEAD `07f2070`)

- **Один процесс**, Tokio `new_multi_thread` (`src/main.rs:78-93`); `worker_processes`/fork в коде нет.
  `CacheZone` — `Arc`: парсер держит по одному `Arc` на имя (`nginx_conf.rs:1552, 1636-1641`),
  `build_proxy` клонирует его в каждый `Proxy` (`nginx_conf.rs:6812-6819`). Все location/server одного
  процесса делят `state`, hot-слой, locks и `pending`. Между процессами/воркерами координации нет:
  два процесса или две зоны на одном каталоге будут независимо считать и удалять файлы — это не
  поддерживается (см. § 8).
- `CacheState` (`src/proxy/cache.rs:65-96`): `entries: HashMap<PathBuf, CachedFile{len, modified,
  generation}>`, `total` (логические байты), `pending`; hot-слой (`hot`, `hot_bytes`, `last_used`)
  — отдельный LRU по тикам, в диск не пишет.
- **LRU диска сейчас** — `CachedFile.modified`: при скане берётся mtime файла (`:2025`, `:2039-2043`),
  при disk-hit и commit ставится `now` (`:2194-2199`, `:2309`, `:2548-2562`); жертвы выбираются
  `min_by_key(modified)` (`:2377-2387`, `:2529-2540`, `:2571-2583`). Тот же `modified` используется
  как возраст для `inactive` (`:2130-2135`, `:2348-2365`) — это надо разделить (§ 4.2).
- **Индекс/скан**: `ensure_index()` через `OnceCell` при первом lookup/store зоны (`:1996-1998`);
  `scan_index()` (`:2000-2050`) собирает в `Vec` все hash-имена рекурсивно, затем под мьютексом
  **очищает** `entries`/`total` и заливает найденное. Паузы/лимитов нет, удалений нет, `temp`-каталоги
  не пропускаются, первый запрос платит за весь обход, конкурентные с обходом изменения индекса
  потерялись бы.
- **`inactive`**: парсер по умолчанию ставит `None` (`nginx_conf.rs:5612`, `:5642-5650`), а не 600s.
  Проверка ленивая: при lookup по `mtime` (`:2054-2065`, `:2130-2135`), плюс `reserve_store` чистит
  просроченные записи при любой записи (`:2348-2365`). Отдельного фонового удаления нет.
- **`max_size`** уже жёстко ограничивается в записывающем пути: `reserve_store` (`:2370-2389`),
  `try_grow` (`:2504-2545`), `commit` (`:2565-2585`), «слишком большая одна запись» — `:2239`.
  Счёт в логических байтах, `total + pending + size`; жертвы удаляются после `rename`. Фонового
  manager нет; файлы, к которым никто не обращается, не удаляются никогда.
- `min_free`, `manager_*`, `loader_*` не реализованы: парсер отвечает «ещё не принимается»
  (`nginx_conf.rs:5669-5670`), тесты `stage10_rejects_unfinished_cache_and_records_zone_size`
  (`nginx_conf.rs:16263-16270`) прямо требуют отказа для `manager_files`, `loader_files`, `min_free`,
  `purger=on`, `proxy_cache_purge`.

## 4. Контракт для nginr

### 4.1 Парсер и политика зоны

- Принять 7 параметров в `proxy_cache_path` (только http-уровень, как сейчас). Значения и defaults —
  строго по таблице § 2: `min_free` — `parse_size` (0..u64, K/M/G = 1024); `*_files` — неотрицательное
  десятичное `u64` без знака/суффикса, с проверкой переполнения; `*_sleep`/`*_threshold` — `parse_time`
  (`ms`, `s/m/h/d/w/M/y`, голое число = секунды), `0` допустим, переполнение `Duration` — ошибка.
  Недопустимые/переполненные значения — `ConfigError` с именем параметра.
- Повтор параметра в nginr, как и для остальных полей `proxy_cache_path`, отвергать (nginx молча
  берёт последний — это осознанное мелкое расхождение ради ловли ошибок конфига).
- Хранить политику в `CacheZone` (простые поля, меняются парсером до старта): `min_free_bytes: u64`,
  `manager_files: usize`, `manager_sleep: Duration`, `manager_threshold: Duration`,
  `loader_files: usize`, `loader_sleep: Duration`, `loader_threshold: Duration`. Defaults nginx
  выставлять в `CacheZone::open`/сеттере, сигнатуру `open` не менять (в коде и тестах 32 вызова);
  парсер вызывает сеттер по образцу `set_use_temp_path` (`cache.rs:354-364`).
- `inactive` в парсере по умолчанию = `600s` (как nginx, `:2407`). Это отдельное изменение поведения
  относительно текущего `None`; зафиксировать его при реализации. Прямые `CacheZone::open(...,
  None, ...)` в юнит-тестах оставляют `None` (без срока) — их поведение не меняется.
- Принимать параметры в парсере можно только в одном срезе с runtime (или не мержить до него):
  молча принятая, но ничего не делающая директива запрещена.

### 4.2 Метаданные и inactive

- `modified` оставить ключом LRU-порядка (как сейчас: mtime при импорте, `now` при hit/commit).
  Для `inactive` добавить отдельный дедлайн в `CachedFile`: `expire_at: Option<Instant>` (или
  `now + inactive` в миллисекундах). Импорт из loader ставит `expire_at = now + inactive`, а не
  `mtime + inactive`: старый файл на диске не должен умереть в момент загрузки (nginx `:2317`).
  Hit/store обновляют `expire_at`; lookup/Manager проверяют `now >= expire_at`, а не `now - mtime`.
  `inactive = None` — `expire_at = None` (вечно).
- Любое удаление/вытеснение записи (manager, существующие жертвы `reserve_store`/`try_grow`/`commit`,
  `discard_entry`) обязано под тем же мьютексом снимать и hot-копию пути (`state.hot.remove`,
  `hot_bytes -= ...`). Иначе RAM продолжит отдавать файл, уже удалённый с диска. `insert_hot`,
  `remove_hot`, `hot_evicted` уже есть (`cache.rs:265-323`).

### 4.3 Loader: фоновый прогрев вместо блокирующего скана

- Один loader на уникальную зону, запускается из `server::background::spawn` при старте `serve()`
  **сразу** (без 60-секундной задержки nginx; это осознанное упрощение), а не при первом запросе.
  Задачи живут в `JoinSet` и получают `shutdown: CancellationToken`; спят через
  `select! { _ = cancel.cancelled() => break, _ = sleep(...) => {} }`, завершаются при отмене promptly.
- Синхронно при спавне зона помечается постоянным флагом «loader был запущен» (`AtomicBool`; не
  сбрасывается по завершении обхода, иначе следующий lookup снова ушёл бы в полный скан). Пока флаг
  стоит, `ensure_index()` в запросном пути **не** запускает полный обход; ленивый `scan_index()`
  остаётся только fallback'ом для зон без loader (прямые юнит-тесты вроде
  `cache_zone_scans_existing_files_before_eviction`, `cache_storage.rs:336-364`).
- Обход: итеративный, не следует симлинкам, только обычные файлы, глубина — не глубже
  `levels.len()` (для `levels=1:2` ровно два уровня; глубже не спускаемся); каталоги с суффиксом
  `/temp` пропускаем; импортируем только канонические имена `[0-9a-f]{64}` (нижний регистр),
  длиной ≥ минимального заголовка записи (16 байт). Всё остальное — временные `.tmp`/staging,
  чужие файлы, не-regular — игнорируем и **никогда не удаляем** (в отличие от nginx, который удаляет
  «мусор»; безопасность важнее). Тела не читаем; заголовок проверит lookup.
- Порции: не более `loader_files` файлов за итерацию и не дольше `loader_threshold`; после срабатывания
  любого — `loader_sleep` и сброс счётчика/времени. `0` трактуем как «после каждого файла» (nginx
  проверяет `>= 0` после обработки первого). Сон через `tokio::time::sleep`, без блокировки потока.
  Ошибки `read_dir`/`metadata` — пропуск с rate-limited WARN, не падение и не удаление.
- **Индекс только мержим**: `entries` не очищаем; `total` и `generation` меняем под `state`-мьютексом
  для каждого добавляемого пути. Если путь уже есть (успел store/hit/loader-дубль) — не трогаем
  существующую запись и не считаем `total` дважды. Импорт: `len = meta.len()`, `modified = mtime`,
  `expire_at = now + inactive`, новая `generation`; `total += len`.
- **Lookup не зависит от индекса**: `lookup_inner` и сейчас открывает файл по вычисленному пути
  (`cache.rs:2108-2115`); при успешном HIT пути, которого ещё нет в `entries`, надо принять его в
  индекс (upsert под мьютексом, `len` из метаданных, `modified = now`, `expire_at = now + inactive`,
  `total += len`), чтобы вытеснение/учёт видели запись до прихода loader'а. Пока loader не дошёл до
  файла, `max_size` может быть временно превышен — как и в nginx на холодном старте.
- По завершении — INFO `cache loader: <zone>, files, bytes`; при отмене — выход без вредных эффектов.

### 4.4 Manager: фоновое вытеснение по inactive / max_size / min_free

- Один долгоживущий task на уникальную зону, стартует сразу из `background::spawn`, работает до
  отмены `serve`. Логику оформить шагом `step(now, probe) -> next: Duration` (или `Manager::step`),
  который делает ограниченную порцию работы и возвращает паузу до следующего запуска; production-loop
  спит `min(next, 10s)` с отменой, юнит-тесты зовут `step` напрямую с управляемым `now` и
  подставным `probe`.
- Итерация: сброс бюджета (`files = 0`, `last = now`).
  1. **Expire**: пока самая старая по `expire_at` запись имеет `expire_at <= now` — удалить её
     (LRU-порядок `modified`, затем путь для детерминизма). Записи, занятые записью (`writing`
     StoreTicket) или уже в `deleting`, пропускаем без изменения срока и идём к следующей; если все
     заняты — не крутиться, вернуть короткий retry (~1s).
  2. После каждой обработанной записи: если `files >= max(1, manager_files)` или
     `elapsed >= manager_threshold` — вернуть `manager_sleep` (бюджет считается общим на expire +
     forced в этой итерации, как `cache->files` в nginx).
  3. Если бюджет не исчерпан: нарушен лимит `total > max_size` (nginr сохраняет инвариант `total <=
     max_size`; nginx из-за блочного счёта вытесняет и при равенстве) — forced-вытеснение. Иначе,
     если `min_free > 0`: `free = probe(&zone.path)`; ошибка probe → rate-limited WARN и **не**
     вытеснять по min_free (fail-open: не считать `free = 0`); `free > min_free` — работы нет;
     `free <= min_free` — forced-вытеснение. Probe вызывается не чаще одного раза на проверку
     (после удаления — снова, как в nginx `:2060`).
  4. **Forced**: удалять по одной самой старой LRU-записи (пропуская занятые), перепроверять условие
     после каждой; продолжать, пока условие не снято или не исчерпан бюджет (`manager_files` /
     `manager_threshold`), затем `manager_sleep`. Если индекс пуст, а `free <= min_free` —
     остановиться и вернуться к обычному периодическому wake (не spin).
  5. Если работы нет: вернуть `min(время до ближайшего expire_at, 10s)`; пустой индекс — 10s
     (nginx `:1895-1909`). При `min_free` с `free <= min_free` и пустом индексе — тоже обычный wake.
- **Протокол удаления** (единый helper `evict(path, observed_generation)`):
  под `state`-мьютексом проверить `generation == observed`, что путь не `writing`/`deleting`, снять
  из `entries`, вычесть `len` из `total`, убрать hot-копию, добавить путь в `deleting: HashSet<PathBuf>`;
  отпустить мьютекс → `tokio::fs::remove_file` (ошибку `NotFound` игнорировать, прочие — rate-limited
  WARN) → снова под мьютекс: снять `deleting`, `notify_lock_change()`/`Notify`.
  Store, публикующий запись в тот же `dest`, обязан дождаться снятия `deleting` (через watch/Notify,
  без удержания мьютекса) перед `rename`, а с момента `reserve_store` и до `commit`/`Drop` держать
  `dest` в `writing: HashMap<PathBuf, usize>` (RAII в `StoreTicket`), чтобы manager не выбрал его
  жертвой. Lookup-пины не нужны: уже открытый handle переживает unlink (Unix) / delete-pending
  (Windows), это уже покрыто `cache_large_stream_survives_delete_and_replace_after_lookup`
  (`cache_storage.rs:497-538`); lookup пути в `deleting` — MISS. Никакого файлового I/O и `.await`
  под `state`-мьютексом.
- Существующую синхронную проверку `max_size` в `reserve_store`/`try_grow`/`commit` не ослаблять —
  на ней держатся тесты `concurrent_cache_stores_respect_max_size` (`cache_storage.rs:297-334`) и
  `cache_zone_scans_existing_files_before_eviction`. Manager — дополнительный фоновый контур,
  а не замена. `pending` в условии manager не участвует (записи в процессе сами резервируют место).
- Manager не трогает `CACHE_REFRESH_ACTIVE`/`refreshing` (CACHE-03): фоновое обновление, идущее
  параллельно, безопасно относительно вытеснения, т.к. его запись защищена `writing`/`deleting`;
  отдельной интеграции с refresh нет.

### 4.5 Запуск и жизненный цикл

- В `src/server/background.rs::spawn` (вызывается в начале `Server::serve`, `serve.rs:18-29`) собрать
  уникальные зоны обходом `config.sites` + `config.others[].sites` → `location.proxy.as_ref()`
  `.and_then(|p| p.cache.as_ref())`, дедупликация `HashSet<usize>` по `Arc::as_ptr(zone)` — тот же
  приём, что в `metrics/snapshot.rs:266-293`. Имена зон не идентичность: клонированный `Config`
  делит `Arc`.
- Для каждой зоны: один loader-task (одноразовый) и один manager-task (до отмены). Повторный
  `serve()` с тем же `Arc` не должен плодить параллельные loader'ы (отдельный `loader_running`-guard
  на зоне; постоянный флаг «loader был запущен» не сбрасывается). При отмене `serve()` оба task'а
  завершаются, `JoinSet::drain` их дожидается; `shutdown` пробрасывается в sleep'ы.
- Никаких блокирующих `std::fs`/`std::thread::sleep` в task'ах: только `tokio::fs`/`tokio::time`.

## 5. Тестируемость

- Время — только через `tokio::time`/инжектируемый `now`; в тестах короткие значения
  (`inactive` 50–100ms, `*_sleep=1ms`, `*_threshold=1ms`, `*_files=1..3`), ожидание — `timeout`
  с polling условия, без фиксированных длинных sleep. Юнит-тесты manager зовут `step` с искусственным
  `now` и подставным probe (последовательность `Result<u64, io::Error>`), поэтому `min_free` и
  `inactive` проверяются без реального ожидания и заполнения диска и стабильны на Windows/Linux.
- Обязательные тесты:
  - парсер: все 7 параметров + defaults; `0` допустим; `ms/s/m/h/d/w/M/y`; голое число = секунды;
    отказ `-1`, `abc`, `1k` у `*_files`, `1.5`, overflow, дублей; `purger=on` и `proxy_cache_purge`
    по-прежнему отвергнуты; существующие 3 rejected-кейса убраны из `stage10_...`;
  - manager: запись с `expire_at <= now` удаляется без нового трафика; недавно использованная
    выживает (hit обновляет срок); порядок LRU при `max_size`; `min_free`: probe возвращает
    `0/low` → удаление LRU до `free > min_free`, затем остановка; `Err` probe → ничего не удалено;
    `manager_files=1` → одна жертва на итерацию; `manager_threshold=0` → минимум одна запись за
    запуск и `manager_sleep`; занятый (`writing`/`deleting`) путь пропускается; после вытеснения
    hot-копия отсутствует (lookup — MISS); параллельные store+manager не теряют `total` и не
    оставляют запись с удалённым файлом;
  - loader: дерево с вложенными уровнями; `loader_files=1` → порционность (проверять число
    записей после шагов, а не по времени); `loader_sleep=0`/`threshold` не зависают; импорт не
    затирает только что сохранённую запись; `total` без двойного счёта; не-hash и `.tmp`/staging
    и файлы не-Regular игнорируются и не удаляются; симлинк не разыменовывается; старый mtime
    файла не приводит к удалению сразу после импорта; hit до индексации принимается в индекс;
    отмена во время сна завершает task быстро; зона в двух location получает один loader;
  - probe: на tempdir Windows/Linux возвращает `Ok(> 0)`; если платформа не поддерживается —
    `min_free` не вытесняет (WARN), а не падает.
- Существующие наборы `cache_storage`, `cache_hot_tier`, `cache_streaming_*`, `cache_refresh`,
  `cache_stale`, `cache_policy`, `cache_basics` и parser-тесты должны проходить без правки
  ожиданий (кроме удаления 3 rejected-кейсов в parser-тесте).

## 6. Ресурсы и безопасность

- Работа manager за итерацию ограничена `manager_files` и `manager_threshold`; между итерациями —
  `manager_sleep`. Значение `*_files=0` не должно давать бесконечный цикл: как в nginx, минимум одна
  запись обрабатывается до проверки бюджета (эффективно `max(1, files)`). `*_sleep=0` допустим, но
  цикл обязан как минимум `yield`/делать async-операцию — никакого синхронного busy-loop.
- Loader: не более `loader_files` импортов и `loader_threshold` времени за итерацию; итеративный
  обход с ограничением глубины по `levels`; без накопления всего дерева в `Vec` (обрабатывать
  пачками/по мере обхода). Жёсткий потолок числа записей индекса — например,
  `CACHE_INDEX_MAX_ENTRIES = 1_000_000` (константа в `cache.rs`; при достижении loader прекращает
  импорт с WARN, manager продолжает работать). Это замена nginx-овскому slab/watermark: метаданные
  nginr не входят в `keys_zone`, поэтому без потолка огромный/подброшенный каталог раздувает RAM.
- Удаляются только пути из индекса, лежащие под `zone.path`; никаких удалений по результатам
  обхода (loader) и никаких удалений не-hash имён. Симлинки не разыменовываются. Ошибка probe
  свободного места — fail-open (только WARN), не «free = 0». Арифметика `total/pending/free`
  saturating/checked; сравнение `free <= min_free` не должно переполняться.
- Probe свободного места: `std::fs` стабильного API не имеет, а в crate `#![forbid(unsafe_code)]`
  (`src/lib.rs:1`, `Cargo.toml` lints) и нет прямой зависимости `libc`/`windows-sys`. Нужен новый
  небольшой модуль `src/proxy/cache_fs.rs` с безопасной обёрткой (например, крейт `fs4`:
  `available_space(path)`; либо `sysinfo`), возвращающей байты, доступные непривилегированному
  пользователю (аналог `f_bavail`). Это единственное место, где допустимо добавить зависимость;
  `Cargo.toml` + `Cargo.lock` — в write-set задачи FS1. В тестах probe инжектируется, реальная
  обёртка проверяется только на `Ok(> 0)` для tempdir.

## 7. Декомпозиция, write-set и конфликты

Порядок: **P1 → (F1 параллельно) → L1 → M1**. Parser single-writer: P1 — единственный срез,
трогающий `src/nginx_conf.rs`; другие parser-срезы в это время не идут. L1 и M1 нельзя вести
параллельно: у них общие `cache.rs`, `background.rs`, `tests.rs` и новые модули. F1 независим
(только новые/зависимостные файлы).

| ID | Что | Write-set | Зависит / конфликты |
|---|---|---|---|
| **P1** | Разбор 7 параметров, defaults, `inactive=600s`, политика в `CacheZone`; обновление rejected-теста | `src/nginx_conf.rs` (`parse_cache_path` `:5609-5677`, тесты `:16263-16270`); `src/proxy/cache.rs` — только поля/defaults/сеттер | Парсерная очередь; конфликтует с любым parser-срезом и с L1/M1 по `cache.rs`. Мержить только вместе с runtime (L1+M1) |
| **F1** | Безопасный probe свободного места | новый `src/proxy/cache_fs.rs`; `Cargo.toml`, `Cargo.lock` (крейт); `src/proxy/mod.rs` — строка `mod cache_fs;` | Ни от чего не зависит; параллелен P1/L1. Конфликт по Cargo-файлам только с другими задачами, меняющими зависимости |
| **L1** | Loader: фоновый порционный обход, merge-индекс, `expire_at`, принятие hit'ов в индекс, spawn loader | `src/proxy/cache.rs` (скан/`ensure_index`/`lookup_inner`/`note_disk_hit`/`CachedFile`), `src/server/background.rs`, `src/proxy/tests.rs` (+include), новый `src/proxy/tests/cache_loader.rs` | После P1. Конфликт с M1 по `cache.rs`, `background.rs`, `tests.rs` — строго последовательно |
| **M1** | Manager: inactive/max_size/min_free-вытеснение, протокол `deleting`/`writing`, снятие hot-копий, spawn manager | новый `src/proxy/cache_manager.rs`; `src/proxy/cache.rs` (State/StoreTicket/evict), `src/proxy/mod.rs`, `src/server/background.rs`, `src/proxy/tests.rs`, новый `src/proxy/tests/cache_manager.rs` | После P1, F1, L1. С `cache.rs`/`background.rs`/`tests.rs` — только после L1 |

Примечания к write-set:

- `src/proxy/tests.rs` подключает тесты через `include!("tests/…rs")` (`tests.rs:17-39`) — каждый
  новый файл тестов добавляет одну строку; если L1 и M1 идут отдельными коммитами, второй дописывает
  свою строку после первого. Cargo-файлы и `mod.rs` — append-only, конфликты тривиальны.
- Реализационный срез не обновляет «живые» docs (`completion-board.md`, `architecture.md`,
  `code-layout.md`, `context.md`, `user.md`, `plan.md`) и CHANGELOG — это делает lead после приёмки;
  в `completion-board.md` CACHE-04 закрывается только когда P1+L1+M1+F1 в main и зелёные.
- Docker не требуется: сборка/тесты на хосте (`cargo test`, `cargo clippy`) достаточны; Linux-прогон —
  по общему правилу проекта перед коммитом, но не через Docker в этой задаче.

## 8. Явные non-goals

- NGINX Plus: `purger=on|off`, `purger_files`, `purger_sleep`, `purger_threshold`,
  `proxy_cache_purge`, wildcard-purge, метод PURGE, «cache purger process».
- Кросс-процессная/многопроцессная работа: fork/worker'ы, общий shm, файловые блокировки,
  координация нескольких nginr на одном cache-каталоге. Один cache-каталог — один процесс-владелец;
  две зоны с одним путём в одном конфиге не поддерживаются (при желании — отдельная валидация,
  не в этом объёме).
- `watermark`/slab-аллокация `keys_zone`: в nginr `keys_zone` — ленивый payload-бюджет hot-слоя,
  а не память под ключи; переносить watermark некуда.
- Пересчёт `max_size` в файловые блоки (`bsize`), блочный `fs_size` и вытеснение при равенстве:
  nginr считает логические байты и держит `total <= max_size`.
- Изменение формата cache-entry, TTL/свежести, stale/revalidate/background-update логики CACHE-03,
  `proxy_cache_lock`, hot-tier LRU и `keys_zone`-бюджета, потоковой отдачи, `use_temp_path`/range,
  `proxy_store`.
- Удаление «мусорных»/чужих файлов во время обхода, следование симлинкам, удаление временных
  файлов, рекурсия глубже `levels`, импорт файлов с не-каноническими именами.
- Точная имитация nginx-процессов и их таймеров (отдельные процессы, 60s задержка loader'а, лимит
  цикла 1 час, ALERT'ы про `count > 0`): важна семантика порций/лимитов, а не архитектура процессов.
- Составные строки времени (`"1m 30s"`): текущий `parse_time` их не принимает; отвергаем с ошибкой
  (осознанное упрощение относительно `ngx_parse_time`).
- `fastcgi_cache*`/`scgi_cache*`/`uwsgi_cache*`: у них нет общего cache-слоя; manager/loader для них
  не появляется.

## 9. Источники

- `target/nginx_ref/src/http/ngx_http_file_cache.c:2378-2722` — `ngx_http_file_cache_set_slot`:
  defaults и разбор всех 7 параметров; `:1760-1856` — forced expire; `:1859-1967` — expire;
  `:1970-2018` — удаление; `:2021-2105` — manager; `:2108-2324` — loader и импорт; `:2342-2349` —
  watermark; `:50-172` — `ngx_http_file_cache_init` (bsize, max_size, watermark).
- `target/nginx_ref/src/http/ngx_http_cache.h:147-186` — `ngx_http_file_cache_sh_t` и
  `ngx_http_file_cache_t`; `:128-144` — заголовок cache-файла.
- `target/nginx_ref/src/core/ngx_parse.c:59-107` (`ngx_parse_offset`), `:112-283` (`ngx_parse_time`);
  `target/nginx_ref/src/os/unix/ngx_process_cycle.c:59-65, 1139-1165` — manager/loader процессы,
  задержки 0/60000, 1ms при `next == 0`.
- Официальная документация: [ngx_http_proxy_module — proxy_cache_path](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_cache_path)
  (defaults 100/50ms/200ms, inactive 10m, min_free с 1.19.1, `purger*`/`proxy_cache_purge` —
  commercial subscription).
- Код nginr: `src/proxy/cache.rs` (цитаты по строкам выше), `src/nginx_conf.rs:1552, 1636-1641,
  5609-5677, 6812-6819, 16263-16270`, `src/main.rs:78-93`, `src/server/serve.rs:18-29`,
  `src/server/background.rs`, `src/metrics/snapshot.rs:266-293`, `src/proxy/tests.rs:17-39`,
  `src/proxy/tests/cache_storage.rs:297-364, 497-538`, `Cargo.toml`, `src/lib.rs:1`.

## 10. Статус реализации (2026-12-17)

- **F1 готов (код, не runtime):** `src/proxy/cache_fs.rs::available_space(Path) -> io::Result<u64>` на `fs4 1.0.2`; `Ok(0)` — валидное отсутствие места, `Err` — fail-open WARN у вызывающего, не free=0. +3 unit tests.
- **P1 подготовка готова частично (на момент F1, до L1):** `CacheZone` поля/сеттеры политики и defaults nginx; `CacheZone::open` сигнатура не менялась. Parser `nginx_conf.rs` тогда НЕ трогался: новые параметры запрещено принимать до готовности runtime; loader-параметры приняты позже вместе с L1 (см. ниже).
- **L1 + loader parser готовы (2026-12-17):** parser `proxy_cache_path` принимает только `loader_files=N` (u64/usize, неотрицательное десятичное без знака и суффикса, overflow/duplicate reject), `loader_sleep=T`/`loader_threshold=T` (`parse_time`, 0 допустим, overflow/duplicate reject); применяет `CacheZone::set_loader_policy` до публикации. `CacheLoader`: итеративный порционный обход tokio fs без рекурсии/симлинков, только canonical 64hex файлы по `file_path` и не `/temp`; лимиты `loader_files`/`loader_threshold`, sleep; merge-index без clear, `total` только для новых; `expire_at=now+inactive` при commit/import/note_disk_hit; lookup проверяет expire_at и mtime старше inactive; hit до индекса upsert через note_disk_hit, hit после обновляет generation/modified/expire_at; claim атомарный один на Arc + постоянный флаг, spawn из `server/background.rs` по unique Arc, JoinSet shutdown; hot copy снимается при expiry/eviction; fallback `ensure_index` мержит. +13 `cache_loader.rs` tests. Linux full serial 1190 lib+16+2+12+9 passed 0 failed, 1 doctest ignored.
- **M1 manager + manager parser готовы; CACHE-04 закрыт (2026-12-17):** parser принимает `manager_files=N` (decimal u64→usize, nonnegative, overflow/duplicate reject), `manager_sleep=T`/`manager_threshold=T` (`parse_time`, zero allowed, overflow/duplicate reject), `min_free=S` (`parse_size`, K/M/G=1024, sign/overflow/duplicate reject); применяет `set_manager_policy`/`set_min_free`; `inactive` default 600s, explicit/`inactive=0` semantics preserved, `CacheZone::open(None)` unchanged. Runtime `CacheManager::step(now, probe)`: expire по `expire_at` в LRU-порядке (modified+path), занятые writing/deleting пропускаются; forced при `total>max_size` вытесняет LRU до `<=`; иначе `min_free>0` использует инжектируемый probe (production `cache_fs::available_space`) и вытесняет при `free<=min_free` до `free>min_free`; probe Err fail-open rate-limited WARN (не free=0), max_size/inactive продолжают; `manager_files` max(1), threshold проверяется на запись, sleep; пустой/без работы wake min(до ближайшего expire, 10s); `run_manager` cancel/JoinSet, `claim_manager` per Arc. Протокол `writing`/`deleting`: `StoreTicket` RAII, `evict_observed` generation/path/occupied guard снимает hot+entries/total, `deleting` RAII на abort/cancel, publish ждёт deleting, lookup deleting=MISS, `note_disk_hit` не воскрешает deleting; loader import пропускает writing/deleting и откатывает вставку, если файл исчез. Background spawn manager рядом с loader по unique zones, claim независимый. +14 tests `cache_manager.rs`. Linux build/clippy `-D warnings` exit0, полный serial 1207 lib+16+2+12+9 passed, 0 failed, 1 doctest ignored (1190→1207). Known non-goals: `cache_purge`/Plus `purger*` не реализованы; M1 не трогает refresh и прочие non-goals §8. CACHE-04 — `[x]`.