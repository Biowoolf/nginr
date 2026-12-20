# OCI-образ nginr

Статус: **практическая часть D2; принятие D2 неполное**. Образы `linux/amd64` и `linux/arm64` собраны multi-arch buildx (arm64 через QEMU) и проверены smoke-тестами — см. обновление 2026-12-16 ниже; но публикация в registry/digest pin, cosign-подпись и CI пока не подтверждены, D2 не принят.
Это отдельный release-путь, не bench-образ из `docker/bench/`. Общие
пакетные требования и открытые вопросы D1 остаются в
[packaging/README.md](../README.md) и
[docs/distribution-plan.md](../../docs/distribution-plan.md).

## Состав

| Файл | Назначение |
|---|---|
| `Dockerfile.release` (в корне) | Multi-stage release-сборка: `rust:1.100.1-bookworm` → `debian:bookworm-slim`. Runtime содержит только бинарник, CA-сертификаты, конфиг, стартовую страницу и non-root пользователя. |
| `packaging/oci/nginr.conf` | Конфиг образа → `/etc/nginr/nginr.conf`: HTTP на `0.0.0.0:8080`, документы из `/var/lib/nginr/www`, `access_log off`, `error_log stderr info`. |
| `packaging/oci/www/index.html` | Минимальная стартовая страница → `/var/lib/nginr/www/index.html`. Свои файлы можно положить в volume или смонтировать свой каталог. |
| `packaging/oci/compose.yaml` | Пример Compose: read-only rootfs, tmpfs `/tmp`, named volume `/var/lib/nginr`, `cap_drop: ALL`, `no-new-privileges`, публикация только на `127.0.0.1:8080`. |
| `scripts/build-oci.ps1` | Сборка через `docker buildx build` из Windows PowerShell 5.1+/PowerShell 7: `-ImageTag`, `-Version`, `-Commit`, `-Arch`, `-MultiArch`, `-Push`, `-Attest`, `-Builder`. |
| `scripts/build-oci.sh` | То же для POSIX sh/Linux (`--tag`, `--version`, `--commit`, `--arch`, `--multiarch`, `--push`, `--attest`, `--builder`). |
| `scripts/sign-release.sh`, `scripts/sign-release.ps1` | Подпись только внешними ключами: deb/rpm (GPG), `cosign-image`/`verify-image` (digest-pinned OCI), `cosign-blob`. `cosign-image`/`verify-image` проверены только `--dry-run`/`-DryRun`; реальной подписи образа нет. |
| `packaging/ci/release.gitlab-ci.yml` | Подключён к `.gitlab-ci.yml`. Manual-задания для тегов `vX.Y.Z` и `vX.Y.Z-rc.N`: `release:deb/rpm/oci/sbom/checksums`; OCI-задание собирает `linux/amd64` через `scripts/build-oci.sh --load` и сохраняет `docker save` tar. Публикации, подписи и attest нет. |

## Что внутри образа

- **Builder:** `rust:1.100.1-bookworm@sha256:ee8a3230f0354f37138a93947f3e75893448215e160623e125340aa2da114b1d`.
  Тег соответствует `rust-toolchain.toml` (`channel = "1.100.1"`);
  Dockerfile копирует этот файл и отдельным слоем проверяет активный
  toolchain. Digest — multi-arch index, просмотренный 2026-12-20.
- **Runtime:** `debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c`
  (glibc 2.36). Дополнительно ставится
  только `ca-certificates` (с её зависимостями Debian); компилятора, Rust, cargo, Python, curl/wget,
  shell-утилит для скачивания и исходников в runtime нет. `bash` и
  стандартные утилиты базового Debian остаются.
- **Бинарник:** `/usr/sbin/nginr`, режим `0755`, владелец root.
  `ENTRYPOINT ["/usr/sbin/nginr"]`, `CMD ["/etc/nginr/nginr.conf"]`.
  Аргументы можно переопределить, например
  `docker run --rm IMAGE --test /etc/nginr/nginr.conf`.
- **Пользователь:** UID/GID `10001:10001` (`nginr:nginr`), `USER 10001:10001`,
  shell `/usr/sbin/nologin`, `HOME=/var/lib/nginr`. Процесс не является root.
- **Каталоги:** `/etc/nginr/nginr.conf` — `root:root 0644`;
  `/var/lib/nginr`, `/var/lib/nginr/www`, `/var/lib/nginr/cache` —
  `10001:10001 0750`. `/var/lib/nginr` объявлен `VOLUME`; при обычном
  запуске Docker создаёт/монтирует writable volume, в том числе при
  `--read-only` у rootfs. `/tmp` можно смонтировать как tmpfs. Именно эта
  связка (read-only rootfs + writable named volume + tmpfs `/tmp`)
  проверена smoke-тестом.
- **Порты:** `EXPOSE 8080/tcp` (основной HTTP), а также `8443/tcp` и
  `8443/udp` как задел под TLS/HTTP3. По умолчанию слушается **только
  8080**, сертификатов и TLS-блока в конфиге нет; EXPOSE сам по себе порты
  не открывает.
- **Логи:** `access_log off` отключает файловый access-log; `error_log stderr
  info` пишет nginx-style события в stderr, а tracing дублирует их в stdout
  (уровень `info` нужен, чтобы стартовые сообщения были видны по умолчанию).
  `NO_COLOR=1` убирает ANSI-escape при сборе логов. Файлов логов в образе
  нет. Уровень tracing можно изменить `RUST_LOG`; он не заменяет порог
  `error_log`.
- **Сигналы:** `STOPSIGNAL SIGTERM`; `nginr` как PID 1 обрабатывает SIGTERM
  и штатно завершает `server.serve`, возвращая код 0. `SIGKILL`/истечение
  grace-периода, разумеется, остаются аварийными.
- **HEALTHCHECK по умолчанию отсутствует:** health/metrics-эндпоинт
  выключен, а curl/wget в образ не ставились. Включайте его явно (см.
  [Health и метрики](#health-и-метрики)).
- **Build args:** `VERSION` (по умолчанию `0.0.0-dev`) попадает в OCI-label
  `org.opencontainers.image.version`; `NGINR_BUILD_COMMIT` (по умолчанию
  `unknown`) передаётся в `cargo build` как compile-time
  `option_env!("NGINR_BUILD_COMMIT")` и попадает в `nginr --version` и
  label `org.opencontainers.image.revision`. Скрипты валидируют SemVer и
  7..64 hex-символов и по умолчанию берут версию из `Cargo.toml`, commit из
  `git rev-parse HEAD`.
- **Секреты:** в контекст копируются только `Cargo.toml`, `Cargo.lock`,
  `rust-toolchain.toml`, `src/`, `packaging/oci/nginr.conf` и
  `packaging/oci/www/index.html`. `.dockerignore` исключает `.git`, `target`,
  конфиги и прочие каталоги. Токены, ключи подписи и registry credentials в
  Dockerfile, конфиг или скрипты не встраиваются; `docker login` выполняется
  отдельно. В GitLab CI учётные данные Docker Hub читаются из переменных
  `DOCKERHUB_USER` и `DOCKERHUB_TOKEN`. Образ публикации:
  `docker.io/biowoolf86/nginr`.

## Сборка

Из корня репозитория. Нужны Docker с Buildx и доступ к Docker Hub для
базовых образов (в этой среде образы уже были в локальном кэше).

### Windows PowerShell

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\build-oci.ps1 `
    -ImageTag nginr:dev -Arch amd64
```

Без явных `-Version`/`-Commit` скрипт берёт `0.1.0` из `Cargo.toml` и полный
SHA из `git rev-parse HEAD`. Явный вариант:

```powershell
$commit = (git rev-parse HEAD).Trim()
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\build-oci.ps1 `
    -ImageTag nginr:0.1.0 -Version 0.1.0 -Commit $commit -Arch amd64
```

Обычная сборка использует `--load`: образ появляется в локальном Docker
(`docker image ls nginr`). Для `arm64` на amd64-хосте нужен настроенный
binfmt/QEMU или отдельный arm64 builder; без него `-Arch arm64` не
запустится. В том изменении (2026-12-15) arm64 не собирался; 2026-12-16 multi-arch arm64 сборка/запуск через QEMU подтверждены — см. обновление ниже.

### Linux / POSIX sh

```sh
sh scripts/build-oci.sh --tag nginr:dev --arch amd64
```

Явные параметры:

```sh
commit="$(git rev-parse HEAD)"
sh scripts/build-oci.sh --tag nginr:0.1.0 --version 0.1.0 \
    --commit "$commit" --arch amd64
```

Исполняемый bit у скрипта может отсутствовать в Windows-checkout, поэтому
выше используется `sh scripts/build-oci.sh`.

### Прямой `docker buildx build` (эквивалент)

```sh
commit="$(git rev-parse HEAD)"
docker buildx build --load --platform linux/amd64 \
    --file Dockerfile.release \
    --build-arg VERSION=0.1.0 \
    --build-arg NGINR_BUILD_COMMIT="$commit" \
    --tag nginr:dev .
```

`--load` неприменим к multi-platform результату. Скрипты намеренно
запрещают `-MultiArch`/`-Attest` без `-Push`/`--push`, чтобы релизный путь
не зависел от поддержки attestation-манифестов конкретным локальным image
store (Docker Desktop в этой среде смог сохранить их при `--load`, но это
не гарантируется остальными драйверами).

## Multi-arch, публикация, SBOM/provenance

Релизная команда (сначала `docker login` в Docker Hub; в GitLab CI логин
берёт `DOCKERHUB_USER` и `DOCKERHUB_TOKEN`, скрипт сборки учётные данные
сам не читает):

```powershell
$registry = "registry.example"
$version = "0.1.0"
$commit = (git rev-parse HEAD).Trim()
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\build-oci.ps1 `
    -ImageTag "$registry/nginr:$version" -Version $version -Commit $commit `
    -MultiArch -Push -Attest
```

Linux:

```sh
sh scripts/build-oci.sh --tag "$REGISTRY/nginr:0.1.0" --version 0.1.0 \
    --commit "$commit" --multiarch --push --attest
```

При `-MultiArch` или `-Attest` скрипты используют (и при отсутствии
создают) builder `nginr-oci-builder` с драйвером `docker-container`:
штатный драйвер `docker` не экспортирует multi-platform index и
attestations. Имя можно переопределить `-Builder`/`--builder`.

Эквивалентный прямой вызов:

```sh
docker buildx create --name nginr-oci-builder \
    --driver docker-container --bootstrap   # один раз, если builder'а ещё нет

docker buildx build --builder nginr-oci-builder \
    --platform linux/amd64,linux/arm64 \
    --file Dockerfile.release \
    --build-arg VERSION=0.1.0 \
    --build-arg NGINR_BUILD_COMMIT="$commit" \
    --tag "$REGISTRY/nginr:0.1.0" \
    --sbom=true --provenance=mode=max \
    --push .
```

`--sbom=true --provenance=mode=max` — то же, что `-Attest`/`--attest` в
скриптах; эквивалент через `--attest type=sbom --attest
type=provenance,mode=max`. Dockerfile собирает каждый target platform в
образе Rust для этой же платформы; для `linux/arm64` нужен arm64 runner
или работающая эмуляция. На 2026-12-15 наличие манифестов `linux/arm64` в
базовых образах проверялось, но сам arm64-образ не собирался; **обновление
2026-12-16:** multi-arch сборка и QEMU-запуск `linux/arm64` фактически
подтверждены (см. раздел ниже). Сама строка `--platform ...arm64` не является
доказательством без такого прогона.

Проверка опубликованного OCI-индекса и digest (после реального push):

```sh
docker buildx imagetools inspect "$REGISTRY/nginr:0.1.0"
# В выводе взять Digest верхнего уровня (index digest), затем:
docker pull "$REGISTRY/nginr@sha256:$DIGEST"
docker run --rm "$REGISTRY/nginr@sha256:$DIGEST" --version
```

В манифестах/примерах используйте `REGISTRY/nginr@sha256:<index-digest>`,
а не плавающий `latest`, локальный image ID или digest отдельной
платформы. Актуальный digest в этом репозитории пока не опубликован:
образа в registry нет, поэтому выдумывать его нельзя. `imagetools
inspect` также показывает referrers/attestation-манифесты, если registry
их поддерживает.

### Подпись и аттестации (примеры, не выполнено)

BuildKit SBOM/provenance — это OCI-аттестации сборки; они не являются
подписью cosign. Для релиза планируется, например, keyless-подпись через
OIDC CI или ключ из защищённого хранилища:

```sh
# После push и фиксации неизменяемого digest:
cosign sign --yes "$REGISTRY/nginr@sha256:$DIGEST"
cosign verify "$REGISTRY/nginr@sha256:$DIGEST" \
    --certificate-identity-regexp "$EXPECTED_OIDC_IDENTITY_REGEXP" \
    --certificate-oidc-issuer "$EXPECTED_OIDC_ISSUER"

# Отдельная аттестация исходного CycloneDX SBOM из Cargo.lock
python3 scripts/sbom.py --version 0.1.0 --output dist/sbom.cdx.json
cosign attest --yes --predicate dist/sbom.cdx.json --type cyclonedx \
    "$REGISTRY/nginr@sha256:$DIGEST"
cosign verify-attestation --type cyclonedx \
    --certificate-identity-regexp "$EXPECTED_OIDC_IDENTITY_REGEXP" \
    --certificate-oidc-issuer "$EXPECTED_OIDC_ISSUER" \
    "$REGISTRY/nginr@sha256:$DIGEST"
```

Для ключевого варианта используйте `cosign sign --key <путь-к-ключу>` и
`COSIGN_PRIVATE_KEY`/файл только в CI secret store; приватные ключи в
репозиторий не добавлять. `scripts/sbom.py` строит SBOM зависимостей
Cargo, а не слоёв образа; BuildKit SBOM и cosign-аттестация — дополняющие
артефакты. **Ни подписи, ни cosign-аттестации в этом изменении не
создавались.**

## Запуск

```sh
docker volume create nginr-data
docker run --rm --name nginr \
    --read-only --tmpfs /tmp:rw,noexec,nosuid,size=16m \
    --mount type=volume,src=nginr-data,dst=/var/lib/nginr \
    -p 127.0.0.1:8080:8080 \
    nginr:dev
```

Первый запуск с пустым named volume копирует в него стартовую страницу из
образа. Откройте `http://127.0.0.1:8080/`; для проверки конфига без
запуска:

```sh
docker run --rm nginr:dev --test /etc/nginr/nginr.conf
docker run --rm nginr:dev --version
```

Свой конфиг или сайт можно смонтировать только для чтения:

```sh
docker run --rm --read-only --tmpfs /tmp \
    --mount type=volume,src=nginr-data,dst=/var/lib/nginr \
    -v "$PWD/my-nginr.conf:/etc/nginr/nginr.conf:ro" \
    -p 127.0.0.1:8080:8080 nginr:dev

# Например, свой docroot; процесс UID 10001 должен иметь право читать файлы:
docker run --rm --read-only --tmpfs /tmp \
    --mount type=volume,src=nginr-data,dst=/var/lib/nginr \
    -v "$PWD/site:/var/lib/nginr/www:ro" \
    -p 127.0.0.1:8080:8080 nginr:dev
```

Для TLS добавьте в свой конфиг `listen 8443 ssl;` и `ssl_certificate`/
`ssl_certificate_key`, смонтируйте сертификаты только для чтения и
опубликуйте `-p 127.0.0.1:8443:8443` (для HTTP/3 также `/udp`). В образе нет
сертификатов и готового TLS-конфига. Локальный smoke 2026-12-20 на
`nginr:release-pin` с тестовым сертификатом дал HTTPS HTTP/2 200 и HTTP/3 200.

### Compose

```sh
docker compose -f packaging/oci/compose.yaml up -d
docker compose -f packaging/oci/compose.yaml logs -f nginr
docker compose -f packaging/oci/compose.yaml down
```

Образ по умолчанию — локальный `nginr:dev`; другой можно задать
`NGINR_IMAGE=registry.example/nginr@sha256:<digest>` (переменная окружения
оболочки). Compose-файл не содержит `build:`: сначала соберите образ
скриптом. В нём включены read-only rootfs, tmpfs `/tmp`, named volume,
`cap_drop: ALL` и `no-new-privileges`; порт публикуется только на
loopback. При необходимости измените проброс порта или добавьте свой
override-файл.

## Health и метрики

По умолчанию `NGINR_METRICS_LISTEN` не задан: HTTP-эндпоинт health/metrics
выключен, `HEALTHCHECK` в образе нет. Включение — явное решение
оператора. `/healthz` публичный и не требует токена; `/metrics` и
`/metrics/prometheus` требуют `Authorization: Bearer <NGINR_METRICS_TOKEN>`,
если токен задан. Без токена listener разрешён только на loopback-адресе;
попытка `0.0.0.0:9100` без токена не роняет основной HTTP-сервер, но
эндпоинт метрик не стартует и пишет ошибку в лог.

Пример с токеном и публикацией только на loopback хоста:

```sh
export NGINR_METRICS_TOKEN="$(openssl rand -hex 32)"   # Linux/Git Bash
docker run --rm --name nginr-health \
    --read-only --tmpfs /tmp:rw,noexec,nosuid,size=16m \
    --mount type=volume,src=nginr-data,dst=/var/lib/nginr \
    -e NGINR_METRICS_LISTEN=0.0.0.0:9100 \
    -e NGINR_METRICS_TOKEN \
    -p 127.0.0.1:8080:8080 -p 127.0.0.1:9100:9100 \
    nginr:dev

# Из другого терминала с тем же NGINR_METRICS_TOKEN:
curl -fsS http://127.0.0.1:9100/healthz
curl -fsS -H "Authorization: Bearer $NGINR_METRICS_TOKEN" http://127.0.0.1:9100/metrics
curl -fsS -H "Authorization: Bearer $NGINR_METRICS_TOKEN" http://127.0.0.1:9100/metrics/prometheus
```

`/healthz` не даёт метрик и специально оставлен без авторизации, но
публиковать его на недоверенном интерфейсе без внешней защиты не следует.
`/metrics` без токена или с неверным токеном возвращает `401`.
`NGINR_METRICS_TOKEN` передавайте из secret store/окружения, не
записывайте в Dockerfile, compose или README буквальным значением. В
логи токен не пишется (проверено).

Loopback-listener без токена (`NGINR_METRICS_LISTEN=127.0.0.1:9100`)
доступен только процессам внутри network namespace контейнера; для
внешней HTTP-проверки используйте `0.0.0.0:9100` + токен и публикацию
`127.0.0.1:9100:9100` (или sidecar в том же namespace). Оркестратору
следует настроить внешний HTTP healthcheck на `/healthz`; готовый
`HEALTHCHECK` в образ не добавлялся. Для периодических снимков метрик в
лог есть `NGINR_METRICS_INTERVAL_MS` (не включает HTTP-listener
самостоятельно, см. `docs/user.md`).

## Обновление 2026-12-16: multi-arch OCI (amd64 + arm64) реально собран и проверен

Независимый rust_subagent D2 завершён успешно, **изменений в репозитории не было**; временные артефакты после проверки очищены.

- `docker buildx build` реально собрал `linux/amd64` + `linux/arm64` с `VERSION=0.1.0`, `NGINR_BUILD_COMMIT=1074256974f71138968ac1fe4c82751057350429`; arm64-сборка под QEMU заняла ~12 мин.
- OCI tarball — 84 371 456 байт; manifest list sha256:59ae2dd6916d020bae31b746bb0c6a92e4a2452d669850a26c5e12e094cc78a8. В OCI index 4 записи: `linux/amd64` manifest sha256:dafb11c4cab31a3e95c8f271a7b3bd9b827b7dc4fc8583f7fed4c0c16703c4e9 (7 layers), `linux/arm64` manifest sha256:8a834ceadeb63b22a1419433767a1ecfdea55178ee0dee252adb7b125af9d79f (7 layers) и 2 provenance attestations. Все blob digest пересчитаны и совпали; OCI layout 1.0.0.
- Конфиг обоих образов: `User=10001:10001`, `Entrypoint=/usr/sbin/nginr`, `Cmd=/etc/nginr/nginr.conf`, labels `version=0.1.0`, `revision=1074256974f71138968ac1fe4c82751057350429`.
- ARM64 запущен под QEMU из OCI layers: `--version` печатает точный commit, `--test` OK, `GET /` → 200 (309-байтная стартовая страница), `/nonexistent` →404. AMD64 существующий образ с тем же commit запущен: `GET /` →200 (309 байт).
- **Осторожно про non-root runtime:** arm64 runtime smoke выполнялся как root (контейнер по умолчанию); UID 10001 подтверждён для обоих образов статически по config, non-root runtime smoke по-прежнему подтверждён только для amd64. Не заявлять arm64 non-root runtime.
- **D2 всё ещё не принят:** остаются registry push/digest pin, реальные cosign sign/verify, запуск CI, LICENSE/legal и прочие пункты ниже; multi-arch сборка и QEMU smoke закрывают только бывший пробел arm64 build/run.

## Проверено и что остаётся

Проверено 2026-12-15 на Windows-хосте (Docker Desktop 4.98.0, Docker Engine
29.9.2, BuildKit 0.34.0, buildx `desktop-linux`, `linux/amd64`). Бинарник
собран из снимка исходников `HEAD`
`1074256974f71138968ac1fe4c82751057350429` и этой OCI-обвязки;
параллельные незакоммиченные изменения других агентов в `src/` в снимок
не входили. Локальный образ для проверки: `nginr:release-d2`
(`sha256:f2dab33d8d9a7075ce07c861386ddada18c75442b4eee8fef7f8eb8fd6414b96`,
размер 165 665 232 байт). Это **локальный** ID/индекс, не опубликованный
registry digest.

- [`scripts/build-oci.ps1`](../../scripts/build-oci.ps1) с `-ImageTag
  nginr:release-d2 -Arch amd64` реально собрал образ через `--load`
  (exit 0, Rust release-сборка `cargo build --locked --release --bin nginr`).
  `docker buildx build --check` для Dockerfile: `Check complete, no warnings
  found`, exit 0.
- `docker image inspect`: `User=10001:10001`,
  `Entrypoint=/usr/sbin/nginr`, `Cmd=/etc/nginr/nginr.conf`,
  `StopSignal=SIGTERM`, `ExposedPorts=8080/tcp,8443/tcp,8443/udp`,
  `Volumes=/var/lib/nginr`. Env содержит только `PATH`, `HOME` и
  `NO_COLOR=1`; `Healthcheck` отсутствует; labels
  `org.opencontainers.image.version=0.1.0` и
  `...revision=1074256974f71138968ac1fe4c82751057350429`.
- `docker run --rm IMAGE --version` печатает
  `nginr 0.1.0 (commit 1074256974f71138968ac1fe4c82751057350429)`;
  `--test /etc/nginr/nginr.conf` — exit 0 и «проверена успешно» от UID
  10001. В runtime `id` = `uid=10001(nginr) gid=10001(nginr)`,
  `/usr/sbin/nginr` — `0755 root:root`, конфиг — `0644 root:root`,
  `/var/lib/nginr/www` и `cache` — `0750 nginr:nginr`. `cargo`, `rustc`,
  `python3`, `curl`, `wget` отсутствуют в PATH; `/build`, `/src`,
  `/usr/local/cargo` в runtime отсутствуют. `ldd` показывает libc/libm/
  libgcc_s (glibc 2.36), `ca-certificates` установлен.
- Битый конфиг (смонтированный `bad.conf`): и `IMAGE --test /smoke/bad.conf`,
  и `IMAGE /smoke/bad.conf` завершаются с кодом 1 и сообщением
  `конфиг не разобран: ... ожидался ';'`; сервер не стартует.
- Read-only smoke: `docker run -d --read-only --tmpfs
  /tmp:rw,noexec,nosuid,size=16m --mount
  type=volume,src=<vol>,dst=/var/lib/nginr -p 127.0.0.1::8080 IMAGE`.
  `GET /` вернул `200 OK` и стартовую страницу (309 байт). Под UID 10001
  запись в `/var/lib/nginr/www/probe.txt` и `/tmp/nginr-probe` удалась,
  `GET /probe.txt` вернул `200` и `volume-ok`; `touch /etc/nginr/probe`
  получил read-only error. В логах видны стартовые info-сообщения в stdout
  и stderr без ANSI; `docker stop -t 15` отправил SIGTERM, контейнер вышел
  с `ExitCode=0` за ~0.4 с (не 137/не по таймауту).
- Health/metrics с `NGINR_METRICS_LISTEN=0.0.0.0:9100` и случайным
  `NGINR_METRICS_TOKEN`: `GET /healthz` → `200 ok` без токена;
  `/metrics` без токена → `401`, с неверным → `401`, с
  `Authorization: Bearer <token>` → `200 application/json` (7182 байта);
  `/metrics/prometheus` с токеном → `200 text/plain; version=0.0.4` (34 004
  байта); основной `GET /` → `200`. Токен не найден в `docker logs`;
  остановка по SIGTERM → exit 0. Без токена при
  `NGINR_METRICS_LISTEN=0.0.0.0:9100` основной `GET /` всё равно `200`,
  в логе ERROR `... без NGINR_METRICS_TOKEN ... только на loopback ...
  HTTP-эндпоинт метрик отключён`, процесс не падает и штатно
  останавливается. Loopback-listener без токена отдельным контейнерным
  тестом не проверялся.
- `docker compose -f packaging/oci/compose.yaml config --quiet` — exit 0.
  Пример реально запущен через временный override с портом
  `127.0.0.1:18081:8080` (порт 8080 на хосте был занят): `GET /` → 200,
  внутри UID 10001, rootfs read-only, `/tmp` и `/var/lib/nginr` writable,
  `docker compose down -v` — exit 0. Штатный проброс `127.0.0.1:8080:8080`
  в этом прогоне не проверялся.
- BuildKit attestations проверены без registry: raw `docker buildx build
  --load --platform linux/amd64 --file Dockerfile.release --build-arg
  VERSION=0.1.0 --build-arg NGINR_BUILD_COMMIT=<sha> --tag
  nginr:release-d2-attest --sbom=true --provenance=mode=max .` в этой среде
  завершился exit 0 (scanner `docker/buildkit-syft-scanner`). В `docker
  save` OCI-индексе найден attestation-манифест с двумя in-toto-слоями:
  SPDX-2.3 SBOM (92 пакета, 2 361 477 байт) и SLSA provenance v1 (22 332
  байта). Это доказывает генерацию данных локально, но не публикацию и не
  получение их обратно из registry.
- Linux-скрипт: `sh -n scripts/build-oci.sh` — OK, `--help` — OK; с
  stub-`docker` в контейнере проверены сформированные аргументы
  (`--platform linux/amd64 --load`; для multiarch/attest — создание
  `nginr-oci-builder`, `--platform linux/amd64,linux/arm64 --push
  --sbom=true --provenance=mode=max`) и exit 2 для запрещённых комбинаций.
  Реальная сборка через `.sh` на Linux не запускалась.

**На 2026-12-15 не проверено (исторический срез):** сборка/запуск `linux/arm64`; **обновление 2026-12-16:** multi-arch build и QEMU-запуск arm64 подтверждены выше. На 2026-12-20 локальный образ `nginr:release-pin` ответил на 8443: HTTPS HTTP/2 200 и HTTP/3 200 с тестовым сертификатом. Всё ещё не проверено: реальный push в registry, digest pin опубликованного образа, реальная подпись cosign OCI-образа и её проверка, запуск CI, rootless Docker/Podman, Kubernetes/OpenShift. Список оставшихся работ для полного D2 — ниже.

### Подпись и CI: добавлены только скрипты и шаблон (2026-12-15)

- `scripts/sign-release.sh` и `scripts/sign-release.ps1` поддерживают
  `cosign-image REF...` (`cosign sign --yes --key …`, только digest
  `@sha256:<64 hex>`), `verify-image` (публичный ключ), `cosign-blob` и
  GPG-подпись deb/rpm. Ключ только внешний; путь/GPG home внутри репозитория
  отклоняется; `--dry-run`/`-DryRun` печатает команды. **Реальной подписи
  OCI-образа нет**: `cosign-image` и `verify-image` проверены только
  `--dry-run` (нет registry/образа для подписи). `cosign-blob` проверен на
  cosign v3.1.6 с одноразовым тестовым ключом: bundle `.sigstore.json`
  (3835 байт, mediaType `application/vnd.dev.sigstore.bundle.v0.3+json`,
  1 tlog entry и timestamp), `cosign verify-blob --key … --bundle …` → OK,
  порча блоба отклоняется. Это тестовая подпись блоба, не релизная подпись;
  для key-based `sign-blob` v3 обращался к TUF (без сети — ошибка), так что
  подпись не офлайн.
- `packaging/ci/release.gitlab-ci.yml` подключён к `.gitlab-ci.yml`.
  `release:deb` и `release:rpm` вручную собирают и подписывают пакеты на
  ветке и на теге. `release:oci` остаётся manual только для тега,
  собирает `linux/amd64` с `--load` и не делает push и cosign-подпись.
- D2 по-прежнему не принят: multi-arch сборка и arm64 QEMU smoke подтверждены 2026-12-16 (выше), но registry digest, реальная cosign-подпись OCI, проверка attestations после публикации и запуск CI отсутствуют; LICENSE/legal также открыт.

## Что остаётся для полного D2

- Multi-arch OCI index двух платформ собран, arm64 QEMU smoke пройден 2026-12-16 (выше); для принятия D2 остаётся подписать и опубликовать индекс.
- Публикация в реальный registry, получение и фиксация digest в примерах;
  проверка, что registry сохраняет и отдаёт BuildKit SBOM/provenance.
- Cosign: реальная подпись и проверка OCI-образа keyless/ключом, политика
  identity/issuer, ротация ключей; скрипты `scripts/sign-release.*` и тест
  `cosign-blob` на одноразовом ключе добавлены, но ни подписи OCI-образа, ни
  ключей в репозитории сейчас нет.
- CI-задания сборки уже подключены к `.gitlab-ci.yml` и ничего не публикуют.
  Защищённые секреты registry, публикация и release notes остаются внешними.
- Выбор лицензии и `LICENSE`/`NOTICE` (блокер D1/public release), проверка
  лицензий зависимостей.
- Проверка обновлений базовых образов, rootless Docker/Podman,
  Kubernetes/OpenShift smoke и нагрузочные проверки.
  Digest базовых образов release закреплён 2026-12-20; локальный TLS/HTTP3
  smoke того же дня прошёл.

## Сканирование уязвимостей 2026-12-20

Локальный образ `nginr:release-scan` собран из коммита `9880107`
(`linux/amd64`, Debian 12.15) и просканирован
`scripts/scan-oci.ps1` закреплённым
`aquasec/trivy@sha256:ab70a02200597efa04748f210f793936eb647cbcdb0ea69cc30b226d6f5a22c7`.
Сканер смотрел только уязвимости пакетов ОС: в runtime нет `Cargo.lock`,
поэтому языковых файлов 0. Зависимости Rust по-прежнему проверяет `cargo audit`.

Итог Trivy: 227 находок (UNKNOWN 10, LOW 97, MEDIUM 110, HIGH 9, CRITICAL 1).
CRITICAL — `zlib1g` `CVE-2023-45853`, статус Debian `will_not_fix`. HIGH:
`dpkg` `CVE-2026-91094`, `gzip` `CVE-2026-41992`, `libacl1` `CVE-2026-54369`,
`libsystemd0`/`libudev1` `CVE-2026-16742`, `libtinfo6`/`ncurses-base`/`ncurses-bin`
`CVE-2025-69720`, `perl-base` `CVE-2026-9538`. Это пакеты базового
`debian:bookworm-slim`, не код `nginr`. Образ не объявляется свободным от
уязвимостей. Повтор:

```powershell
./scripts/build-oci.ps1 -ImageTag nginr:release-scan
./scripts/scan-oci.ps1 -Image nginr:release-scan
```

До этого D2 считать **частично реализованным, не принятым**: multi-arch сборка/arm64 QEMU smoke подтверждены 2026-12-16, но подпись, публикация/digest pin и CI не подтверждены.
