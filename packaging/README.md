# Сборка пакетов и OCI-образа nginr (deb/rpm/OCI)

Статус: **шаблоны и инструменты, не готовый релиз**. Это практический шаг по
D0/D1 из [docs/distribution-plan.md](../docs/distribution-plan.md), а не закрытие
D1. Публичный релиз по-прежнему заблокирован выбором лицензии владельцем
(`LICENSE`/`NOTICE`/copyright), подписью и полным Linux smoke с systemd.
Отдельная OCI-часть D2 реализована для `linux/amd64` и проверена smoke-тестами
(см. [packaging/oci/README.md](oci/README.md)), но D2 не принят: arm64,
публикация с digest pin, cosign-подпись и CI не подтверждены.
`.gitlab-ci.yml` в этом изменении не менялся; CI-задания для упаковки и OCI
ещё не подключены.

## Состав

| Файл | Что делает / куда устанавливается |
|---|---|
| `packaging/nfpm.yaml` | Шаблон nFPM для `.deb` и `.rpm`: метаданные, conffile, systemd/sysusers/tmpfiles, man, документация, maintainer-скрипты. |
| `packaging/nginr.conf` | Default-конфигурация → `/etc/nginr/nginr.conf`; на deb это conffile, на rpm `%config(noreplace)`. |
| `packaging/systemd/nginr.service` | → `/usr/lib/systemd/system/nginr.service`. |
| `packaging/systemd/nginr.tmpfiles.conf` | → `/usr/lib/tmpfiles.d/nginr.conf`; создаёт `/var/lib/nginr`, `/var/lib/nginr/www`, `/var/log/nginr` с `0750 nginr:nginr`. |
| `packaging/systemd/nginr.sysusers.conf` | → `/usr/lib/sysusers.d/nginr.conf`; системный пользователь/группа `nginr`, shell `/usr/sbin/nologin`. |
| `packaging/deb/postinst`, `prerm`, `postrm` | Debian maintainer scripts (подключаются через `scripts` в nfpm.yaml). |
| `packaging/rpm/*.sh` | RPM `%pre`, `%post`, `%preun`, `%postun`, `%posttrans` (подключаются через `overrides.rpm.scripts` и `rpm.scripts.posttrans`). |
| `scripts/sbom.py` | Детерминированный CycloneDX 1.5 SBOM из `Cargo.lock`/`Cargo.toml`, только stdlib, Python ≥ 3.11 (`tomllib`). |
| `scripts/release_checksums.py` | Детерминированные SHA-256 checksums для каталога артефактов, только stdlib. |
| `scripts/test_release_tools.py` | `unittest` для обоих инструментов; внешних зависимостей нет. |
| `Dockerfile.release` (корень) | Отдельный multi-stage release-образ: `rust:1.100.1-bookworm` → `debian:bookworm-slim`, только runtime-бинарник и CA-сертификаты, UID/GID `10001`, конфиг `/etc/nginr/nginr.conf`, volume `/var/lib/nginr`. |
| `packaging/oci/*` | Default-конфиг и стартовая страница контейнера, `compose.yaml`, подробный [README OCI](oci/README.md) с командами и результатами проверки. |
| `scripts/build-oci.ps1`, `scripts/build-oci.sh` | Обёртки `docker buildx build` для Windows PowerShell и POSIX sh: `--load` по умолчанию, multiarch/push/attest по явным флагам. |

Устанавливаемые пути согласованы с планом: `/usr/sbin/nginr`,
`/etc/nginr/nginr.conf`, `/etc/nginr/conf.d/`,
`/usr/share/doc/nginr/examples/`, `/usr/share/doc/nginr/`,
`/usr/share/man/man8/nginr.8.gz`, `/usr/share/man/man5/nginr.5.gz`,
`/var/lib/nginr/`, `/var/log/nginr/`.

`LICENSE`/`NOTICE`/copyright в пакет пока не входят: сначала владелец должен
выбрать лицензию и юридическую политику для зависимостей. В `nfpm.yaml` для
них оставлено место (закомментированный `LICENSE`), а поля `maintainer` и
`license` содержат явные заглушки `PLACEHOLDER` /
`OWNER-LICENSE-DECISION-PENDING`. **Сборку с этими заглушками нельзя
публиковать.** nFPM не проверяет их сам, поэтому перед RC нужно заменить
обе строки и добавить файлы лицензии в `contents`.

## Предпосылки

- Linux-хост сборки под нужную архитектуру (`amd64`/`arm64`), Rust `1.100.1`
  из `rust-toolchain.toml`, системный линкер и компилятор C для `ring`.
  Сборка бинарника: `cargo build --locked --release`.
- `nfpm` 2.x (шаблон проверен на 2.49.2). `cargo-deb`, `cargo-generate-rpm` и
  `rpmbuild` для этого пути **не нужны**.
- `gzip` (с `-n`), Python ≥ 3.11, `git`. Для проверки пакетов:
  `dpkg-deb`/`dpkg`, `rpm`/`dnf`; для проверки подписей и репозиториев позже
  понадобятся `gpg`/`rpm --addsign`/`createrepo_c`/`cosign`.
- `promtool` для сборки пакетов **не нужен**; он может понадобиться отдельно
  для проверки Prometheus-метрик и в текущий smoke не входит.
- Для smoke с реальным systemd — одноразовая VM или контейнер с systemd как
  PID 1 (обычный Docker-контейнер без systemd недостаточен).

## Поведение сервиса и пакета

- Unit: `Type=simple`, `User=nginr`, `Group=nginr`,
  `ExecStart=/usr/sbin/nginr /etc/nginr/nginr.conf`,
  `ExecStartPre=/usr/sbin/nginr --test /etc/nginr/nginr.conf`,
  `Restart=on-failure`, `RestartSec=5s`, `LimitNOFILE=65536`.
  `ExecReload` намеренно отсутствует: reload-сигнала пока нет, используйте
  `systemctl restart nginr`.
- Привилегии: только `CAP_NET_BIND_SERVICE` через `AmbientCapabilities` и
  `CapabilityBoundingSet`; сервис работает не от root. Остальная изоляция:
  `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`,
  `PrivateDevices`, `ProtectKernel*`, `ProtectClock`, `ProtectHostname`,
  `RestrictSUIDSGID`, `LockPersonality`, `RestrictRealtime`.
  Запись разрешена только в `ReadWritePaths=/var/lib/nginr /var/log/nginr`.
- Default-конфиг слушает только `127.0.0.1:8080`, пишет
  `access_log`/`error_log` в `/var/log/nginr/`, а документы берёт из
  `/var/lib/nginr/www` (каталог создаётся, но пуст: положите туда `index.html`
  или поправьте `root`/`listen`). Для портов 80/443 нужен
  `CAP_NET_BIND_SERVICE` (он выдан unit'ом) и явное изменение `listen`.
- `nginr --test` проверяет конфиг, но может открыть/создать файлы журналов.
  Поэтому postinst/`%post` запускают его от имени `nginr` (через `runuser` или
  `su`), а при отсутствии обоих инструментов пропускают проверку с
  предупреждением. В минимальном Fedora-контейнере без `util-linux` это
  именно тот случай; после установки `util-linux` проверка работает.
- **Пакет никогда не включает и не запускает сервис** — ни в контейнере, ни на
  обычной системе. postinst/`%post` создают пользователя, каталоги, делают
  `systemctl daemon-reload` только если systemd является живым менеджером и
  это не контейнер (`container`, `/.dockerenv`, `/run/.containerenv`,
  `systemd-detect-virt`). Включение и запуск — явные действия администратора:

  ```sh
  systemctl enable --now nginr
  systemctl status nginr
  journalctl -u nginr
  ```

- После изменения `/etc/nginr/nginr.conf` (или включённых файлов) нужен
  `systemctl restart nginr`. Upgrade не перезапускает уже запущенный сервис.
- `prerm`/`%preun` останавливают запущенный сервис только при удалении
  (`remove`/`%preun 0`). Если сервис был включён вручную, перед удалением
  выполните `systemctl disable nginr`.
- Debian `purge` удаляет `/var/lib/nginr` и `/var/log/nginr`, а также пустые
  `/etc/nginr/conf.d` и `/etc/nginr`; пользовательские файлы в `/etc/nginr`
  вне conffile сохраняются. Системный пользователь `nginr` не удаляется.
  RPM erase (аналога purge нет) оставляет `/var/lib/nginr` и `/var/log/nginr`;
  изменённый conffile RPM сохраняет как `nginr.conf.rpmsave`.

## Команды сборки (deb/rpm)

Выполнять из корня репозитория на Linux-хосте нужной архитектуры. `dist/` —
генерируемый каталог, его не нужно коммитить.

```sh
set -eu

# 1. Версия, ревизия пакета, архитектура и воспроизводимая дата.
NGINR_VERSION="$(python3 -c 'import tomllib; print(tomllib.load(open("Cargo.toml", "rb"))["package"]["version"])')"
: "${NGINR_VERSION:?empty Cargo.toml version}"
export NGINR_VERSION
export NGINR_RELEASE=1          # увеличивать для rebuild той же версии
export NGINR_ARCH=amd64         # nfpm/Go arch; для arm64-хоста: arm64
export SOURCE_DATE_EPOCH="$(git log -1 --format=%ct)"

# 2. Релизный бинарник под эту архитектуру. Коммит попадёт в --version.
NGINR_BUILD_COMMIT="$(git rev-parse HEAD)" cargo build --locked --release
test -x target/release/nginr

# 3. Сжать man-страницы (nfpm не сжимает их сам). Флаг -n убирает имя/время.
mkdir -p dist/man
gzip -9n -c docs/man/nginr.8 > dist/man/nginr.8.gz
gzip -9n -c docs/man/nginr.5 > dist/man/nginr.5.gz

# 4. Пакеты. Пути в nfpm.yaml относительны корня репозитория.
nfpm package --config packaging/nfpm.yaml --packager deb --target dist/
nfpm package --config packaging/nfpm.yaml --packager rpm --target dist/

# 5. SBOM и контрольные суммы (перегенерировать после изменения состава dist/).
python3 scripts/sbom.py --version "$NGINR_VERSION" --output dist/sbom.cdx.json
python3 scripts/release_checksums.py dist --output dist/SHA256SUMS
```

Ожидаемые имена: `nginr_<version>-<release>_<arch>.deb` и
`nginr-<version>-<release>.<x86_64|aarch64>.rpm`. Для `arm64` nFPM сам
переводит Go-архитектуру в `arm64` для deb и `aarch64` для rpm.

Перед публикацией убедиться, что заглушки заменены:

```sh
! grep -n -E 'PLACEHOLDER|OWNER-LICENSE-DECISION-PENDING' packaging/nfpm.yaml
```

### Проверка собранных пакетов

```sh
# Debian
dpkg-deb -I dist/nginr_*.deb
dpkg-deb -c dist/nginr_*.deb
dpkg-deb -e dist/nginr_*.deb /tmp/nginr-deb-control
cat /tmp/nginr-deb-control/conffiles
sed -n '1,40p' /tmp/nginr-deb-control/postinst

# RPM
rpm -qip dist/nginr-*.rpm
rpm -qlp dist/nginr-*.rpm
rpm -qp --configfiles dist/nginr-*.rpm
rpm -qp --scripts dist/nginr-*.rpm
rpm -qp --requires dist/nginr-*.rpm

# Контрольные суммы (пути внутри файла относительны dist/)
(cd dist && sha256sum -c SHA256SUMS)
```

## SBOM и checksums

`scripts/sbom.py` читает `Cargo.lock` версий 3/4 и `Cargo.toml` (никаких
`cargo metadata`, сети или внешних библиотек). Корневой компонент `nginr`
лежит в `metadata.component` (версия из `Cargo.toml`, переопределяется
`--version`), все остальные пакеты lock — в `components` (сейчас 195 + корень =
196 записей lock). У каждого компонента есть `name`, `version`, `purl`
`pkg:cargo/<name>@<version>` (name/version percent-encoded по правилам PURL,
например `+` в версии → `%2B`) и детерминированный `bom-ref` (обычно совпадает
с purl; при совпадении имени/версии из разных source добавляется стабильный
суффикс). `hashes` берутся из `checksum` lock (SHA-256 для registry-пакетов),
`source` сохранён в свойстве `nginr:cargo:source`. Граф `dependencies`
содержит прямые рёбра из массивов `dependencies` Cargo.lock, включая корень.
В `metadata.properties` записаны SHA-256 `Cargo.lock`, имя файла и
`nginr:license-status=pending-owner-decision`.

Поля `licenses`/`license` намеренно отсутствуют: лицензии зависимостей ещё не
проверены владельцем. В выводе нет timestamp, hostname, абсолютных путей и
переменных окружения; JSON сортируется по ключам (`indent=2`, UTF-8, LF,
завершающий перевод строки), `serialNumber` — детерминированный UUID.
Например:

```sh
python3 scripts/sbom.py --output dist/sbom.cdx.json
python3 scripts/sbom.py --version 0.1.0 --output dist/sbom.cdx.json
```

`scripts/release_checksums.py ARTIFACT_DIR [--output FILE]` рекурсивно обходит
каталог, берёт только регулярные файлы (не symlink), сортирует по
POSIX-относительному пути и печатает строки `<sha256>  <path>` с LF. Не
включаются сам output-файл и файлы с именами `SHA256SUMS`,
`SHA256SUMS.txt`, `SHA256SUM`, `SHA256SUM.txt` или суффиксами `.sha256`,
`.sha256sum`, `.sha256sums`, `.sha256.txt` (без учёта регистра). Остальные
артефакты, включая `sbom.cdx.json` и будущие `.asc`/`.sig`, включаются.
Пустой каталог даёт пустой файл. Без `--output` (или с `--output -`) вывод
идёт в stdout.

## Проверки инструментов

```sh
python3 -m unittest scripts.test_release_tools -v
python3 -m py_compile scripts/sbom.py scripts/release_checksums.py scripts/test_release_tools.py

# PyYAML не является зависимостью проекта; если он есть в окружении:
python3 -c 'import yaml; yaml.safe_load(open("packaging/nfpm.yaml", encoding="utf-8")); print("nfpm.yaml: YAML OK")'

# Синтаксис shell-скриптов (на Linux; подойдёт dash из Debian):
for f in packaging/deb/postinst packaging/deb/prerm packaging/deb/postrm packaging/rpm/*.sh; do
    dash -n "$f"
done
```

CI в `.gitlab-ci.yml` эти команды пока не запускает — подключение остаётся
задачей отдельного изменения.

## tar.gz — позже, не реализовано

Сборщика tar.gz в репозитории нет; команда ниже — **план, а не проверенная
часть этого изменения**.

- tar.gz (после выбора `LICENSE`/`NOTICE`, чтобы архив не нарушал требования
  плана; пример для `x86_64`):

  ```sh
  # черновик, не автоматизирован:
  stage="$(mktemp -d)"
  install -D -m 0755 target/release/nginr "$stage/bin/nginr"
  install -D -m 0644 README.md "$stage/README.md"
  install -D -m 0644 docs/user.md "$stage/docs/user.md"
  install -D -m 0644 config.example.conf "$stage/config.example.conf"
  # install -D -m 0644 LICENSE NOTICE "$stage/"   # после решения владельца
  tar --sort=name --mtime="@${SOURCE_DATE_EPOCH}" --owner=0 --group=0 \
      --numeric-owner -C "$stage" -czf \
      "dist/nginr-v${NGINR_VERSION}-linux-x86_64-gnu.tar.gz" .
  ```

## OCI — практическая часть D2 (частично проверено)

`Dockerfile.release` в корне — отдельный release-образ (не bench):
multi-stage сборка `rust:1.100.1-bookworm` (точный тег, совпадает с
`rust-toolchain.toml`) → `debian:bookworm-slim`; в runtime
`/usr/sbin/nginr`, `/etc/nginr/nginr.conf`, стартовая страница в
`/var/lib/nginr/www`, non-root UID/GID `10001:10001`, `VOLUME
["/var/lib/nginr"]`, `ENTRYPOINT ["/usr/sbin/nginr"]`,
`CMD ["/etc/nginr/nginr.conf"]`, `STOPSIGNAL SIGTERM`, `EXPOSE
8080/tcp 8443/tcp 8443/udp` (по умолчанию слушается только HTTP 8080).
Конфиг не пишет файловых логов: `access_log off; error_log stderr info;`,
stdout-tracing продублирован в stderr; `NO_COLOR=1`. HEALTHCHECK в образе
нет: `/healthz` и `/metrics` включаются только явными
`NGINR_METRICS_LISTEN`/`NGINR_METRICS_TOKEN`; не-loopback listener без
токена не стартует, но основной HTTP-сервер продолжает работать.
Скрипты сборки: `scripts/build-oci.ps1` (Windows PowerShell 5.1+) и
`scripts/build-oci.sh` (POSIX sh); они не содержат ключей и не читают
registry credentials. Точные команды сборки, multiarch/attest, cosign и
digest pin — в [packaging/oci/README.md](oci/README.md).

**Проверено (Windows-хост, Docker Desktop 4.98.0 / Engine 29.9.2 /
BuildKit 0.34.0, `linux/amd64`, 2026-12-15; исходники HEAD `1074256...`):**

- `scripts/build-oci.ps1 -ImageTag nginr:release-d2 -Arch amd64` реально
  собрал образ (`--load`, `cargo build --locked --release`), `--check`
  Dockerfile без предупреждений. `docker image inspect` подтвердил
  `User=10001:10001`, entrypoint/cmd, EXPOSE, VOLUME, labels `version=0.1.0`
  и `revision=1074256974f71138968ac1fe4c82751057350429`, отсутствие
  Healthcheck и отсутствие cargo/rustc/python3/curl/wget в runtime.
- `IMAGE --version` → `nginr 0.1.0 (commit 1074256...)` (commit встроен на
  этапе компиляции); `IMAGE --test /etc/nginr/nginr.conf` → exit 0 от UID
  10001; битый конфиг в `--test` и в run-mode → exit 1, сервер не стартует.
- Read-only rootfs + tmpfs `/tmp` + named volume `/var/lib/nginr`:
  `GET /` → `200 OK` (стартовая страница), запись в volume и `/tmp` от UID
  10001 работает, `GET /probe.txt` → `200`, запись в `/etc/nginr` получает
  read-only error; `docker stop` (SIGTERM) → `ExitCode=0` за ~0.4 с, не 137.
  Стартовые info-логи видны в stdout и stderr без ANSI.
- С `NGINR_METRICS_LISTEN=0.0.0.0:9100` + случайным
  `NGINR_METRICS_TOKEN`: `/healthz` → `200 ok` без токена; `/metrics` без
  токена/с неверным → `401`, с `Authorization: Bearer` → `200` JSON;
  `/metrics/prometheus` с токеном → `200`; токен в `docker logs` не найден;
  остановка → exit 0. Без токена на не-loopback: основной `GET /` → 200,
  в логе ERROR об отключённом metrics endpoint, штатная остановка → exit 0.
- `docker compose ... config --quiet` → exit 0; compose-пример реально
  запущен с временным override порта `127.0.0.1:18081:8080` (хост-порт 8080
  был занят): `GET /` → 200, UID 10001, rootfs read-only, `/tmp` и volume
  writable; `down -v` → exit 0.
- Raw `docker buildx build --load --sbom=true --provenance=mode=max` в этой
  среде создал локальный attestation-манифест: при `docker save` в OCI
  индексе найдены in-toto слои SPDX-2.3 SBOM (92 пакета, 2 361 477 байт) и
  SLSA provenance v1 (22 332 байта). Это локальная генерация, **не** push в
  registry, не получение из registry и не подпись cosign.
- `sh -n scripts/build-oci.sh` и `--help` — OK; stub-`docker` подтвердил
  аргументы локальной и multiarch/attest сборки и exit 2 для запрещённых
  комбинаций. Реальный `.sh`-билд на Linux не запускался.

**Ещё pending для D2:** фактическая сборка/запуск `linux/arm64` (в индексах
базовых образов arm64 есть, но образ не собирался; QEMU/эмуляция не
тестировались); push в настоящий registry, получение и фиксация registry
digest в примерах; проверка attestations после публикации; cosign-подпись и
её проверка (подписей и ключей нет); CI-задания, release notes и
автоматизация публикации; TLS/8443/HTTP3, rootless Docker/Podman,
Kubernetes/OpenShift; сканирование уязвимостей и фиксация digest базовых
образов. **D2 не считать принятым до закрытия этих пунктов.**

## Что проверено, а что ещё нет

Проверено в окружении подготовки (Windows-хост, Python 3.12.5, PyYAML 6.0.2;
Docker daemon `linux/amd64`; локально на Windows нет `nfpm`, `cargo-deb`,
`cargo-generate-rpm`, `rpmbuild`, `dpkg`, `rpm`, `promtool`,
`systemd-analyze`, `gpg`):

- `python -m unittest scripts.test_release_tools -v`: **16 tests OK** в
  `python:3.12-slim` (Linux) и на Windows (там 1 symlink-тест пропущен без
  прав на symlink); `py_compile` — OK; `yaml.safe_load(nfpm.yaml)` — OK.
- `cargo build --locked --release` в контейнере `rust:1.100.1-bookworm` —
  OK (собран Linux ELF `target/release/nginr`, ~29 МБ). В этом smoke-бинарнике
  `NGINR_BUILD_COMMIT` не задавался, поэтому `--version` печатает
  `nginr 0.1.0` без commit hash; команда сборки выше его задаёт.
- nFPM 2.49.2 (скачан во временный каталог, не в репозиторий) собрал
  `nginr_0.1.0-1_amd64.deb` и `nginr-0.1.0-1.x86_64.rpm` с реальным Linux
  бинарником. `dpkg-deb -c/-e` подтвердили conffile и наличие
  postinst/prerm/postrm; `rpm -qp --configfiles/--scripts` — конфиг и 5
  scriptlets. Пакеты собраны вне репозитория и в коммит не входят.
- Контейнер `debian:bookworm-slim`: установка через apt, создание
  `nginr:nginr`, каталоги `0750`, бинарник `0755`, конфиг `0644`,
  `runuser -u nginr -- nginr --test` — OK, отсутствие enable-симлинка,
  запуск от `nginr` через `setpriv` (без systemd) и HTTP-ответ
  `HTTP/1.1 404 Not Found` из пустого docroot, логи `nginr:nginr`,
  reinstall с `--force-confold` сохранил правку conffile, `dpkg --purge`
  удалил `/etc/nginr/nginr.conf`, `/etc/nginr`, `/var/lib/nginr`,
  `/var/log/nginr` и оставил пользователя.
- Контейнер `fedora:latest` (Fedora 45): после установки `util-linux`
  локальный RPM установился, `rpm -V nginr` чистый, `--test` и запуск от
  `nginr` через `setpriv` работают, `rpm -Uvh --replacepkgs --nosignature`
  сохранил изменённый conffile, `dnf remove` удалил пакет и оставил
  `.rpmsave` и системного пользователя. Без `util-linux`
  `runuser`/`su` отсутствуют: `%post` штатно предупреждает и пропускает
  `--test`. Неподписанный локальный RPM потребовал `--nosignature`.
- `systemd-analyze verify` (Debian 12, systemd 252) для unit завершился
  `verify_exit=0` после снятия docker-исключения `/usr/share/man/*`
  (`systemd-analyze security --offline=yes` — уровень 4.9, OK).
  `systemd-tmpfiles --create` и `systemd-sysusers --dry-run` с нашими
  конфигами — OK.
- SBOM на реальном `Cargo.lock` (196 пакетов, 195 components + корень,
  SHA-256 lock `3a530bb0…` на момент проверки) прошёл валидацию
  официальной CycloneDX 1.5 JSON Schema без ошибок; повторный вывод
  побайтно совпал. Checksums: повторный запуск совпал, `sha256sum -c`
  подтвердил deb/rpm/SBOM.
- OCI `linux/amd64`: release-образ, non-root/read-only/tmpfs/volume,
  HTTP, SIGTERM, битый конфиг, `/healthz` и token-protected metrics,
  compose-пример, локальные BuildKit SPDX/SLSA attestations — подробности
  и точные результаты в [packaging/oci/README.md](oci/README.md).

**Ещё не проверено / не сделано:**

- Реальный запуск unit'а через systemd как PID 1 (start/stop/reload-restart,
  чтение логов, `AmbientCapabilities=CAP_NET_BIND_SERVICE` при bind на 80/443,
  `ReadWritePaths`/`ProtectSystem` под systemd) на чистых Debian 12,
  Ubuntu 22.04/24.04, Fedora, Rocky/Alma. Контейнеры выше работали без
  systemd и проверяли только пакетные скрипты, бинарник и конфиг.
- Upgrade `vN → vN+1` в чистых дистрибутивах, `apt-get install -f`, purge
  с пользовательскими файлами в `/etc/nginr`, полный `rpm -V` после
  изменения conffile, SELinux-контексты/порты, OpenSUSE.
- Подпись пакетов (GPG/debsign/rpm --addsign), подпись/аттестация SBOM и
  checksums, apt/rpm repo metadata (`InRelease`, `Packages`, `repomd.xml`),
  ключи и их ротация. Ключей в репозитории нет.
- `LICENSE`, `NOTICE`, copyright, выбор лицензии и редистрибутивная
  проверка зависимостей; `maintainer`/`license` в `nfpm.yaml` — заглушки.
- Фикс glibc baseline: сейчас `Depends` только `ca-certificates`; ограничение
  `libc6 (>= X)`/`glibc >= X` нужно добавить после выбора baseline.
- `arm64`/`aarch64` сборка и smoke; воспроизводимость байт-в-байт (deb/rpm
  diffoscope, повторная сборка Cargo с `--remap-path-prefix`), подпись и
  `SOURCE_DATE_EPOCH` для всех артефактов.
- tar.gz, OCI `arm64`/публикация/digest pin/cosign-подпись, `.gitlab-ci.yml`
  и CI-матрица, публикация.

До закрытия этих пунктов D1 и D2 не считать принятыми; документация и
шаблоны выше дают воспроизводимую отправную точку, но не заменяют приёмку
на подписанном Linux-релизе.
