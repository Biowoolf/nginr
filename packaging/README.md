# Сборка пакетов, архивов и OCI-образа nginr (deb/rpm/OCI/tar.gz/zip)

Статус: **шаблоны, инструменты и проверенные локальные прототипы; не готовый
релиз, D2 не принят**. Сборки Windows и macOS (D3) отложены, пока нет
отдельного решения и возможности подписи. Локальный остаток D1 закрыт
проверками 2026-12-20. Публичный релиз по-прежнему ждёт публикации и
хостинга. Локальная матрица дистрибутивов 2026-12-20 описана ниже.
Прогон того же дня закрыл systemd в VM Fedora 41, SELinux Enforcing
на этой VM и сравнение повторной сборки: одно окружение
`rust:1.100.1-bookworm` совпало, WSL Ubuntu 26.04 с тем же
`rustc 1.100.1` дал другие байты. Корневой
`LICENSE` — MIT, copyright Andrew Volkomorov. Корневой `NOTICE`
перечисляет сторонние crate из `Cargo.lock`.
В проверках 2026-12-15 получены: реальный
systemd как PID 1 в privileged Docker (Debian 12 и Fedora 45), побайтное
совпадение двух чистых `cargo build --locked --release`, а также двух сборок
deb/rpm, SBOM и SHA256SUMS. Скрипты `scripts/sign-release.sh`/`.ps1`
подписывают только внешним ключом. GitLab-задания `release:deb` и
`release:rpm` после сборки вызывают `scripts/ci-sign-packages.sh` и
подписывают пакеты ключами из переменных GitLab. Шаблон
`packaging/ci/release.gitlab-ci.yml` подключён к `.gitlab-ci.yml` и ничего
не публикует. Политика версий и security rebuild — в
[docs/release-policy.md](../docs/release-policy.md).
Отдельная OCI-часть D2 реализована: `linux/amd64` и `linux/arm64` реально собраны multi-arch buildx (arm64 через QEMU, ~12 мин) и проверены smoke-тестами 2026-12-16 (см. [packaging/oci/README.md](oci/README.md)); но D2 не принят: публикация с digest pin и cosign-подпись образа ещё не сделаны.
Пакетные задания в `.gitlab-ci.yml` ручные на ветке и на теге, подписывают
deb/rpm и ничего не публикуют. `release:oci` остаётся только для тега.

Добавлен `scripts/build-archives.py` (только stdlib): детерминированные
`tar.gz` для Linux и `zip` для Windows (см. раздел «tar.gz и zip» ниже). D1 и
D3 это не закрывает: подписи и публикации архивов нет,
реальные `aarch64`/musl-бинарники не собирались, Windows MSI/winget и
установка zip на чистой Windows-машине не проверялись.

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
| `scripts/build-archives.py` | Детерминированные release-архивы, только stdlib: Linux `tar.gz`, Windows `zip`. Бинарник → `bin/nginr`/`bin/nginr.exe`, рядом README, `docs/user.md`, `docs/man/**`, примеры конфига, `LICENSE` (обязателен), `NOTICE` и `CHANGELOG*` при наличии. `--allow-missing-license` — только для непубликуемого прототипа. |
| `packaging/tar/README.md` | Короткие примеры команд и раскладка tar.gz/zip; полное описание, доказательство и ограничения — в разделе «tar.gz и zip» ниже. |
| `scripts/test_release_tools.py` | `unittest` для sbom, checksums и build-archives; внешних зависимостей нет. |
| `Dockerfile.release` (корень) | Отдельный multi-stage release-образ: `rust:1.100.1-bookworm` и `debian:bookworm-slim` закреплены digest multi-arch index, только runtime-бинарник и CA-сертификаты, UID/GID `10001`, конфиг `/etc/nginr/nginr.conf`, volume `/var/lib/nginr`. |
| `packaging/oci/*` | Default-конфиг и стартовая страница контейнера, `compose.yaml`, подробный [README OCI](oci/README.md) с командами и результатами проверки. |
| `scripts/build-oci.ps1`, `scripts/build-oci.sh` | Обёртки `docker buildx build` для Windows PowerShell и POSIX sh: `--load` по умолчанию, multiarch/push/attest по явным флагам. |
| `scripts/scan-oci.ps1`, `scripts/scan-oci.sh` | Сканируют уже собранный локальный OCI-образ закреплённым Trivy. Не публикуют и не подписывают. |
| `scripts/sign-release.sh`, `scripts/sign-release.ps1` | Подпись **только внешним ключом** оператора: `deb` → detached `.deb.asc` (gpg), `rpm` → встроенная GPG-подпись (`rpmsign --addsign`), `cosign-image`/`cosign-blob`/`verify-image` → cosign. `--dry-run`/`-DryRun`, `--help`/`-Help`. Ключи не генерирует и не хранит; без `GNUPGHOME`/key-id/`--key-ref` и с ключом внутри репозитория отказывается работать (exit 2). |
| `scripts/ci-fetch-nfpm.sh` | Качает закреплённый nFPM 2.49.2 с GitHub, проверяет SHA-256 и распаковывает бинарник. Если задана переменная `github_token`, передаёт её как Bearer и не печатает. Если загрузка не удалась, берёт `packaging/vendor` или кэш с тем же хешем. |
| `scripts/test_ci_fetch_nfpm.py` | `unittest` для nFPM в GitLab CI: загрузка с GitHub первая, `github_token` не попадает в лог, архив в репозитории запасной, отказ при чужом хеше. |
| `packaging/vendor/nfpm_2.49.2_Linux_x86_64.tar.gz` | Официальный архив nFPM 2.49.2 с закреплённым SHA-256. Запасной источник, если GitHub недоступен. |
| `scripts/ci-sign-packages.sh` | Загружает ключи GitLab во внешний каталог и подписывает собранные deb/rpm. При `CI_DEBUG_TRACE` отказывается работать. Ничего не публикует. |
| `scripts/test_ci_sign_packages.py` | `unittest` для подписи пакетов в GitLab CI: исходники заданий и живая подпись учебного deb. |
| `scripts/build-apt-repo.py` | Локальный flat apt-репозиторий: `Packages`, `Packages.gz`, `Release`. Канал `--suite stable\|rc\|security`. Ключи не создаёт и ничего не публикует. |
| `scripts/build-rpm-repo.py` | Локальный rpm-репозиторий через `createrepo_c`. Канал `--suite stable\|rc\|security`. |
| `scripts/sign-repo.py` | Подпись `InRelease`/`Release.gpg` и `repodata/repomd.xml.asc` внешним `GNUPGHOME`. GPG home внутри checkout отвергается. |
| `packaging/ci/policy-rc.d` | Для CI и контейнера: выход 101, maintainer-скрипты не запускают и не останавливают сервис. |
| `scripts/test_repo_tools.py` | `unittest` для сборки apt-репозитория и отказа подписи без внешнего ключа. |
| `scripts/release_policy.py` | Проверяет SemVer, тег `vX.Y.Z` или `vX.Y.Z-rc.N`, канал toolchain `1.100.1` и план security rebuild. Тег не создаёт, не подписывает и не публикует. |
| `scripts/test_release_policy.py` | `unittest` для политики выпуска. |
| `scripts/build-github-pages-repos.py` | Собирает apt/rpm деревья каналов `stable`/`rc`/`security` для GitHub Pages из скачанных пакетов. Может подписать метаданные внешним ключом. Ничего не загружает. |
| `scripts/test_github_pages_repos.py` | `unittest` для раскладки GitHub Pages и проверки, что workflow релиза не содержит ключей. |
| `.github/workflows/release.yml` | На теге собирает и подписывает amd64 deb/rpm, пушит OCI и выкладывает GitHub Release и Pages. Ручной запуск по умолчанию не публикует. Секреты только из GitHub Actions. |
| `packaging/ci/release.gitlab-ci.yml` | Подключён к `.gitlab-ci.yml`. Manual-задания `release:deb`, `release:rpm`, `release:sbom` и `release:checksums` идут на ветке и на тегах `vX.Y.Z` / `vX.Y.Z-rc.N`. После сборки deb/rpm подписываются. `release:oci` остаётся только для тега. Ничего не публикует. На ветке секреты проверяет job `release-keys-check`. |

Устанавливаемые пути согласованы с планом: `/usr/sbin/nginr`,
`/etc/nginr/nginr.conf`, `/etc/nginr/conf.d/`,
`/usr/share/doc/nginr/examples/`, `/usr/share/doc/nginr/`,
`/usr/share/man/man8/nginr.8.gz`, `/usr/share/man/man5/nginr.5.gz`,
`/var/lib/nginr/`, `/var/log/nginr/`.

Пакет кладёт корневой `LICENSE` в `/usr/share/doc/nginr/LICENSE`.
`maintainer` — `Andrew Volkomorov <me@biowoolf.ru>`, `license` — `MIT`.
Пакет кладёт корневой `NOTICE` в `/usr/share/doc/nginr/NOTICE`.
Публикация по-прежнему ждёт реальной подписи выпущенных артефактов.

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

## Воспроизводимость: фактические результаты (2026-12-15)

Снимок: `git archive HEAD` для `bc982acfcf7ea19619548fede9ee984e0598c8d2`
(незакоммиченный Rust других агентов не использовался), Linux-контейнер
`rust:1.100.1-bookworm` (rustc 1.100.1 / 20ddd0171, cargo 1.100.1 /
3acc79c0c, GNU ld 2.40), Docker Engine 29.9.2, `linux/amd64`.

Окружение одинаковое для двух сборок: `NGINR_BUILD_COMMIT=bc982acfcf7ea19619548fede9ee984e0598c8d2`,
`VERSION=0.1.0`, `SOURCE_DATE_EPOCH=1797346652` (`git log -1 --format=%ct`).
Две сборки запущены в разных контейнерах, каждая в чистом каталоге `target`
(общим был только кэш скачанных crates в volume). Результат:
`sha256(nginr)` = `7607e473d0a313fb418d18a6248d04c5e9550d9c3b4d7ced62d9ebbe1feb53a3`
в обеих, размер 29 114 008 байт; `nginr --version` →
`nginr 0.1.0 (commit bc982acfcf7ea19619548fede9ee984e0598c8d2)`.
Сборка не была офлайн/hermetic: rustup при каждом запуске синхронизировал
канал 1.100.1 и докачивал компоненты из `rust-toolchain.toml`, crates
качались из сети (вторая сборка использовала кэш). Это доказывает совпадение
на этом образе/хосте, а не для любого будущего окружения; для настоящей
hermetic-сборки нужны фиксация digest базового образа и rustup/cargo-кэша.

`VERSION` и `SOURCE_DATE_EPOCH` в текущем Rust-коде не читаются (`build.rs`
нет; `env!`/`option_env!` в `src/` использует только `CARGO_PKG_VERSION` и
`NGINR_BUILD_COMMIT`). Поэтому на бинарник влияет `NGINR_BUILD_COMMIT`, а
`SOURCE_DATE_EPOCH` важен для упаковки: без него nFPM 2.49.2 дал другие
SHA-256 пакетов (deb `2078418272…`, rpm `59fdd27f…`), с ним две сборки с
интервалом 2 с побайтно совпали (`cmp` exit 0):

| Артефакт | SHA-256 (две сборки совпали) | Размер |
|---|---|---|
| `nginr_0.1.0-1_amd64.deb` | `c4e8c8696bcf928eb5e664d517601cd31f2ba065c2e65627e6d93daaf1f5127f` | 10 115 660 |
| `nginr-0.1.0-1.x86_64.rpm` | `08fcb6a51d67d36dd8493b7b46d20b5e6417d550b287f5c5c1fe5468f3e4815a` | 10 393 360 |
| `sbom.cdx.json` (два запуска) | `475db93e9b4e124fd16d76c085b1cd1ec0c17ad26aaf6863f0bbb326d988539a` | — |
| `SHA256SUMS` (два запуска) | `5dac8e6333dd2a1a7473c5cb39511aa0dabf714257bb0512dcb2f2474302e9f1` | — |

`sha256sum -c dist/SHA256SUMS` → все 5 строк `OK` (deb, rpm, man ×2, SBOM).
Это воспроизводимость **одного и того же** окружения сборки; arm64, другие
хосты/версии nFPM, diffoscope-разбор и cross-host воспроизводимость не
проверялись. nFPM 2.49.2 скачан во временный каталог; SHA-256 Linux-архива
`494554fc9105c0bcea5c5e8e6cb9b4ac155ff5b22f27501c9e9e8d8803ca1c15` сверен
с `checksums.txt` релиза.

## SBOM и checksums

`scripts/sbom.py` читает `Cargo.lock` версий 3/4 и `Cargo.toml` (никаких
`cargo metadata`, сети или внешних библиотек). Корневой компонент `nginr`
лежит в `metadata.component` (версия из `Cargo.toml`, переопределяется
`--version`), все остальные пакеты lock — в `components` (сейчас 200 + корень =
201 запись lock). У каждого компонента есть `name`, `version`, `purl`
`pkg:cargo/<name>@<version>` (name/version percent-encoded по правилам PURL,
например `+` в версии → `%2B`) и детерминированный `bom-ref` (обычно совпадает
с purl; при совпадении имени/версии из разных source добавляется стабильный
суффикс). `hashes` берутся из `checksum` lock (SHA-256 для registry-пакетов),
`source` сохранён в свойстве `nginr:cargo:source`. Граф `dependencies`
содержит прямые рёбра из массивов `dependencies` Cargo.lock, включая корень.
В `metadata.properties` записаны SHA-256 `Cargo.lock`, имя файла и
`nginr:license-status=mit`.

Поля `licenses`/`license` в SBOM по-прежнему отсутствуют: генератор читает
только `Cargo.lock` и `Cargo.toml`. Инвентарь лицензий crate — корневой
`NOTICE`. В выводе нет timestamp, hostname, абсолютных путей и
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

## Подпись релиза: скрипты и задания GitLab, публикация отдельно

Добавлены `scripts/sign-release.sh` и `scripts/sign-release.ps1` (одинаковый
набор команд). Они ничего не публикуют и не генерируют ключи:

| Команда | Что делает | Обязательный внешний ключ |
|---|---|---|
| `deb FILE...` | `gpg --detach-sign --armor` → `FILE.asc`, затем `gpg --verify` | `GNUPGHOME`/`--gpg-home` вне репозитория + `NGINR_DEB_KEY_ID`/`--key-id` |
| `rpm FILE...` | `rpmsign --addsign --define "_gpg_name …" --define "_gpg_path …"` | `GNUPGHOME`/`--gpg-home` вне репозитория + `NGINR_RPM_KEY_ID`/`--key-id` |
| `cosign-image REF...` | `cosign sign --yes --key REF REF` (только `@sha256:<64 hex>`) | `NGINR_COSIGN_KEY_REF`/`--key-ref` |
| `cosign-blob FILE...` | `cosign sign-blob --yes --key REF --bundle FILE.sigstore.json FILE` | `NGINR_COSIGN_KEY_REF`/`--key-ref` |
| `verify-image REF...` | `cosign verify --key PUB REF` | `NGINR_COSIGN_PUB_REF`/`--pub-ref` |

Проверки: `--dry-run`/`-DryRun` печатает команды, не меняя файлы;
отсутствие инструмента/ключа/каталога `GNUPGHOME`, ключ или GPG home внутри
репозитория, неверный тип файла и образ без digest → exit 2 до подписи.
Ключевой материал не печатается; `COSIGN_PASSWORD` передаётся только
окружением самому cosign. `deb` — это detached `.asc` рядом с пакетом, а
**не** подпись apt-репозитория (`InRelease`/`Release.gpg`); `rpm` — встроенная
GPG-подпись пакета. Подпись метаданных репозитория делает `scripts/sign-repo.py`.
Attestations cosign и публикация не реализованы. GitLab CI кладёт ключи в
переменные `NGINR_GPG_PRIVATE_KEY`, `NGINR_COSIGN_KEY` и `NGINR_COSIGN_PUB`
(File, armored text или Base64) и пароль в `NGINR_GPG_PASSPHRASE`.
`scripts/ci-load-release-keys.sh` пишет их во внешний каталог и печатает
только пути. Если видимый пароль не открывает ключ, загрузчик повторяет
проверку с завершающим CR: так открывается ключ, созданный из Windows-файла
с CRLF, когда GitLab Masked хранит строку без этого символа.
`scripts/ci-sign-packages.sh` вызывает этот загрузчик и подписывает пакеты
задания. Если на runner нет `rpmsign`, rpm подписывается в контейнере
`fedora:41` с копией GPG home в записываемый каталог. Проверка rpm
импортирует открытый ключ во временную базу и требует `signatures OK`.
Примеры (ключи — только внешние, не из репозитория):

```sh
# проверить наличие инструмента/ключа и напечатать команды, ничего не меняя
GNUPGHOME=/secure/gnupg NGINR_RPM_KEY_ID=0123456789ABCDEF \
    sh scripts/sign-release.sh --dry-run rpm dist/*.rpm

# реальная подпись deb (создаст dist/*.deb.asc) и OCI-образа по digest
GNUPGHOME=/secure/gnupg NGINR_DEB_KEY_ID=0123456789ABCDEF \
    sh scripts/sign-release.sh deb dist/*.deb
NGINR_COSIGN_KEY_REF=/secure/cosign.key \
    sh scripts/sign-release.sh cosign-image registry.example/nginr@sha256:<digest>
```

Что реально проверено (2026-12-15) — только на **одноразовых тестовых
ключах** во временных каталогах вне репозитория; это не релизные подписи и не
ключи проекта:

- `sh -n scripts/sign-release.sh` OK; 15 CLI-проверок (1 `--help` + 14
  отказов exit 2: нет GNUPGHOME/key-id/key-ref/инструмента, GNUPGHOME или
  key-ref внутри репозитория, пустой GNUPGHOME без секретного ключа, неверное
  расширение, missing key file) — 0 неожиданных кодов.
- Debian-контейнер: временный RSA-3072 ключ в `/tmp/.../gnupg`;
  `scripts/sign-release.sh deb` → exit 0, создан `test.deb.asc` (659 байт),
  `gpg --verify` → Good signature (exit 0); изменение `.deb` на 1 байт →
  `BAD signature` (exit 1); сам `.deb` SHA-256 не изменился.
- Fedora 45: временный ключ, `rpm-sign 6.1.0`; `scripts/sign-release.sh rpm`
  → exit 0, SHA-256 RPM изменился; в заголовке появилась
  `Header OpenPGP V4 RSA/SHA512 signature, key ID 56804614a0add566`.
  Отдельный временный rpm-keyring после импорта публичного ключа: `rpm
  --dbpath … --checksig` → `digests signatures OK` (exit 0).
- cosign v3.1.6: `scripts/sign-release.sh cosign-blob` с временным ключом →
  `blob.txt.sigstore.json` (3835 байт, mediaType
  `application/vnd.dev.sigstore.bundle.v0.3+json`, внутри 1 tlog entry и
  `timestampVerificationData`), `cosign verify-blob --key … --bundle …` →
  exit 0, порча блоба → exit 1. cosign v3 пишет только bundle; `.sig`
  появляется лишь при непустом выводе (cosign v2). Для key-based
  `sign-blob` v3 в этом тесте обращался к TUF (без сети — ошибка), а bundle
  содержит tlog/timestamp: подпись не офлайн. `cosign-image` и
  `verify-image` проверены только `--dry-run`: настоящего registry/образа
  для реальной подписи нет.
- PowerShell 5.1: `-Help` exit 0; отсутствие ключа → exit 2; `-DryRun` со
  stub-инструментами печатает те же команды для deb/rpm/cosign-blob/
  cosign-image/verify-image; mutable-тег отклоняется (exit 2).
- Реальных релизных GPG/cosign-ключей, подписанных артефактов, registry push
  и проверки подписи из registry **нет**. `packaging/ci/release.gitlab-ci.yml`
  подписей не содержит. Позже шаблон подключён к `.gitlab-ci.yml`; на
  2026-12-15 ни одно задание ещё не запускалось.

## Проверки инструментов

```sh
python3 -m unittest scripts.test_release_tools -v
python3 -m py_compile scripts/sbom.py scripts/release_checksums.py scripts/build-archives.py scripts/test_release_tools.py

# PyYAML не является зависимостью проекта; если он есть в окружении:
python3 -c 'import yaml; yaml.safe_load(open("packaging/nfpm.yaml", encoding="utf-8")); print("nfpm.yaml: YAML OK")'

# Синтаксис shell-скриптов (на Linux; подойдёт dash из Debian):
for f in packaging/deb/postinst packaging/deb/prerm packaging/deb/postrm packaging/rpm/*.sh; do
    dash -n "$f"
done
sh -n scripts/sign-release.sh

# Шаблон release-CI, уже подключённый к .gitlab-ci.yml:
python3 -c 'import yaml; yaml.safe_load(open("packaging/ci/release.gitlab-ci.yml", encoding="utf-8")); print("release.gitlab-ci.yml: YAML OK")'
```

`packaging/ci/release.gitlab-ci.yml` подключён к `.gitlab-ci.yml`.
Пакетные задания ручные на ветке и на теге, подписывают deb/rpm и ничего
не публикуют. `release:oci` остаётся только для тега.

## tar.gz и zip — детерминированные архивы (реализовано; D1/D3 не приняты)

`scripts/build-archives.py` (только stdlib) собирает архивы релиза для
allowlist целей:

- Linux `tar.gz`: `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`,
  `x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl`,
  `i686-unknown-linux-gnu`, `armv7-unknown-linux-gnueabihf`;
- Windows `zip`: `x86_64-pc-windows-msvc`, `aarch64-pc-windows-msvc`,
  `i686-pc-windows-msvc`.

Формат по умолчанию выбирается по target; `--format tar.gz|zip` переопределяет
его. Имя результата — `nginr-v<version>-<target>.tar.gz` или `.zip`; `--version`
принимает SemVer `X.Y.Z` с `-prerelease`/`+build` и необязательной ведущей `v`,
остальные значения отклоняются. Неизвестные target отклоняются (exit 2).

В архиве один корневой каталог `nginr-v<version>-<target>/`:

- `bin/nginr` (0755) или `bin/nginr.exe` (0755) для Windows-целей — имя в
  архиве определяется target, а не именем исходного файла;
- `README.md`, `docs/user.md`, `docs/man/**` (0644);
- `config.example.conf`, `config.example.toml` — если есть в корне;
- `LICENSE` — обязателен; `NOTICE`, `CHANGELOG.md`/`CHANGELOG`/`CHANGELOG.txt`
  — если есть в корне.

`LICENSE` в корне репозитория требуется по умолчанию: без него скрипт печатает
`build-archives.py: error: LICENSE not found ...` и выходит с кодом 2, ничего не
создавая. `--allow-missing-license` — только явный флаг для **непубликуемого
прототипа/репетиции**: он разрешает архив без `LICENSE` и печатает
предупреждение в stderr, но не создаёт и не подменяет лицензию; `NOTICE`, если
он есть, всё равно включается. Корневой `LICENSE` теперь есть.

Детерминизм:

- tar (PAX): отдельные записи для каталогов (0755) и файлов, всё отсортировано
  по POSIX-имени; у всех `uid=gid=0`, `uname=gname=root`, одна и та же
  `mtime = --commit-epoch` (иначе `SOURCE_DATE_EPOCH`; если нет ни того, ни
  другого — фиксированный fallback `315532800`, 1980-01-01T00:00:00Z, а не
  текущее время); бинарник 0755, документы 0644;
- gzip-обёртка: `gzip.GzipFile(filename="", mtime=0, compresslevel=9)`;
  FNAME не записывается (`flags=0`), mtime в заголовке нулевой; путь/имя
  выходного файла на байты не влияет;
- zip: все записи получают одинаковое DOS-время из того же epoch (UTC, чётные
  секунды, ограничение формата 1980–2107), Unix-режимы (`create_system=3`,
  `external_attr` = `0100755`/`0100644`/`040755`), только прямые слэши,
  файлы — `ZIP_DEFLATED` уровня 9, каталоги — `ZIP_STORED` 0755;
- mtime исходных файлов, wall-clock и каталог вывода не влияют на байты.

`--commit HEX` (7–64 hex) проверяется и печатается в сводке, но в архив не
встраивается и байты не меняет. `--print-sha256`/`--sha256` печатает только
SHA-256 архива, `--quiet` — ничего; по умолчанию печатается сводка с
`archive:`, `sha256:`, `format:`, `version:`, `target:`, `epoch:` (и `commit:`).
`--repo-root DIR` позволяет читать документацию/`LICENSE` из другого снимка
репозитория.

Пример для Linux (подставить epoch коммита):

```sh
python3 scripts/build-archives.py \
    --binary target/release/nginr --version 0.1.0 \
    --target x86_64-unknown-linux-gnu --out dist \
    --commit "$(git rev-parse HEAD)" \
    --commit-epoch "$(git show -s --format=%ct HEAD)"
tar -tzf dist/nginr-v0.1.0-x86_64-unknown-linux-gnu.tar.gz
```

Для Windows: `--binary target\release\nginr.exe --version 0.1.0 --target
x86_64-pc-windows-msvc --out dist` — формат `zip` выбирается по target.

### Проверено 2026-12-15

- `python -m unittest scripts.test_release_tools -v` (Windows-хост, Python
  3.12.5): **28 tests OK, 1 skipped** (тот же symlink-тест checksums без прав
  Windows). 16 старых тестов не изменены; новые проверяют побайтную
  повторяемость при разных `time.time`, mtime исходников и каталоге вывода,
  раскладку/режимы/uid/gid/uname/gname/mtime tar, отсутствие filename/mtime в
  gzip-заголовке, zip-префикс `.exe`, POSIX-пути, режимы, фиксированные
  timestamp и deflate, обязательность `LICENSE`, `--allow-missing-license` и
  `NOTICE`, валидацию version/target/commit/format/epoch. `py_compile` — OK.
- **Windows zip (реальный PE):** существующий `target/debug/nginr.exe`
  (`--version` → `nginr 0.1.0`), документация и `--repo-root` — из
  `git archive HEAD` снимка, `--allow-missing-license`, `--commit-epoch
  1797348521` (`git show -s --format=%ct HEAD`), commit `437c8b8…`. Две
  сборки в разные каталоги с интервалом дали один SHA-256
  `cd60a1206fc10132cb53387691ef5302ce8ae7e42a9a6c566ac8726fa93520e4`
  (11 709 687 bytes). `zipfile.testzip()` → `None`; внутри
  `.../bin/nginr.exe` (37 294 080 bytes) — распакованный exe отвечает
  `nginr 0.1.0`; документация/примеры/`docs/man` на месте; записи имеют
  `0755`/`0100755`/`0100644`, время `(2026, 12, 15, 15, 28, 40)`.
- **Linux tar.gz (реальный ELF из HEAD):** из `git archive HEAD` в контейнере
  `rust:1.100.1-bookworm` с `NGINR_BUILD_COMMIT=437c8b8b908c6077a0864d4666e5109ec5b59df8`
  выполнен `cargo build --locked --release --bin nginr` (55,57 s; ELF
  29 561 960 bytes, SHA-256 `4ba5fa6e…e16d6b`, `--version` →
  `nginr 0.1.0 (commit 437c8b8…)`). Сборщик: `--repo-root` = тот же снимок,
  `--allow-missing-license`, `--commit-epoch 1797348521`. Две сборки → один
  SHA-256
  `f1a77ea34809d1ad9ec79703d867ae8503efe732cb795b8ec9f101a1bb32ada7`
  (10 047 357 bytes). `tar -tzf` (bsdtar) показывает только
  `nginr-v0.1.0-x86_64-unknown-linux-gnu/{,README.md,bin/nginr,config.example.conf,config.example.toml,docs/user.md,docs/man/nginr.5,docs/man/nginr.8}`;
  gzip-заголовок `1f8b08000000000002ff` (flags=0, mtime=0); у всех членов
  tar `uid=gid=0`, `root/root`, `mtime=1797348521`, каталоги 0755, бинарник
  0755, документы 0644; извлечённый бинарник побайтно равен собранному ELF и
  в `debian:bookworm-slim` печатает `nginr 0.1.0 (commit 437c8b8…)`.
  `LICENSE` внутри нет — это prototype-архив.

**Ограничения проверки:** побайтная воспроизводимость доказана для одинаковых
входных файлов и одного окружения (Python 3.12.5/zlib хоста); gzip/deflate-поток
зависит от версии zlib/Python, кросс-хост и кросс-версийная воспроизводимость не
проверялась. Скрипт включает байты документов как есть и не пересобирает
бинарник: Windows-чекаут с CRLF даёт другие байты, чем `git archive HEAD` с LF,
а реальный Linux-архив собран только для `x86_64-unknown-linux-gnu`;
`aarch64`/musl/i686/armv7 и Windows `aarch64`/`i686` проверены только
валидацией/юнит-тестами на синтетике, не реальными бинарниками. Нет подписи
архивов, SBOM/checksums рядом с ними, публикации, CI-задания, MSI/winget,
установки/запуска сервиса на чистой Windows-машине. glibc floor 2.34 измерен
2026-12-20. **D1 и D3 не приняты.**

## OCI — практическая часть D2 (multi-arch проверен, D2 не принят)

`Dockerfile.release` в корне — отдельный release-образ (не bench):
multi-stage сборка `rust:1.100.1-bookworm` (точный тег, совпадает с
`rust-toolchain.toml`, digest index закреплён) → `debian:bookworm-slim`
(digest index закреплён); в runtime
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

**Обновление 2026-12-16 — multi-arch OCI реально собран и проверен:** независимый rust_subagent D2 завершён, без изменений репозитория; временные артефакты удалены. `docker buildx build` собрал `linux/amd64` + `linux/arm64` с `VERSION=0.1.0`, `NGINR_BUILD_COMMIT=1074256974f71138968ac1fe4c82751057350429`; arm64 под QEMU ~12 мин. OCI tarball 84 371 456 байт; manifest list sha256:59ae2dd6916d020bae31b746bb0c6a92e4a2452d669850a26c5e12e094cc78a8; index 4 entries: amd64 manifest sha256:dafb11c4cab31a3e95c8f271a7b3bd9b827b7dc4fc8583f7fed4c0c16703c4e9 (7 layers), arm64 manifest sha256:8a834ceadeb63b22a1419433767a1ecfdea55178ee0dee252adb7b125af9d79f (7 layers), +2 provenance attestations; все blob digest пересчитаны и совпали; OCI layout 1.0.0. Config обоих: User10001:10001, Entrypoint /usr/sbin/nginr, Cmd /etc/nginr/nginr.conf, labels version0.1.0/revision commit. ARM64 под QEMU из OCI layers: --version точный commit, --test OK, GET / →200 (309b), /nonexistent →404; amd64 существующий образ с тем же commit работает, GET / →200 (309b). **Осторожно:** arm64 runtime smoke выполнялся как root (контейнер по умолчанию); UID10001 подтверждён для обоих образов статически по config, non-root runtime smoke подтверждён только для amd64.

**Ещё pending для D2:** multi-arch сборка и QEMU arm64 smoke подтверждены 2026-12-16 (выше); остаются push в настоящий registry, получение/фиксация registry digest в примерах; проверка attestations после публикации; реальная cosign-подпись OCI-образа и её проверка (добавлены только скрипты `scripts/sign-release.*`; проверен `cosign-blob` на одноразовом ключе и dry-run image-команд, подписей и ключей нет); release notes и автоматизация публикации; rootless Docker/Podman, Kubernetes/OpenShift. Шаблон `packaging/ci/release.gitlab-ci.yml` подключён и ничего не публикует. Локальное сканирование Trivy, smoke TLS/8443 HTTP/2 и HTTP/3 и pin digest базовых образов выполнены 2026-12-20. **D2 не считать принятым до закрытия оставшихся пунктов.**

## Проверено 2026-12-15: systemd как PID 1 (Debian 12, Fedora 45)

Снимок исходников: `git archive HEAD` для `bc982acfcf7ea19619548fede9ee984e0598c8d2`,
без незакоммиченных изменений `src/`. Docker Engine 29.9.2 (Docker Desktop),
Linux-контейнеры `linux/amd64`, cgroup v2, ядро 6.18.58.1-microsoft-standard-WSL2.

Образы для теста (временные, не в репозитории): `debian:bookworm-slim` +
`systemd systemd-sysv dbus util-linux ca-certificates curl iproute2 procps gnupg`
(systemd 252.39-1~deb12u2) и `fedora:latest` (Fedora 45) + `systemd dbus
util-linux curl iproute2 procps-ng gnupg2` (systemd 262.2-1.fc45). Оба
запущены как PID 1 с `--privileged --cgroupns=host --tmpfs /run --tmpfs /tmp
-v /sys/fs/cgroup:/sys/fs/cgroup:rw`, команда Debian `/sbin/init`, Fedora
`/usr/lib/systemd/systemd`; `systemctl is-system-running` → `running`.

Для каждого дистрибутива (отдельные контейнеры) выполнено:

- установка: Debian `dpkg -i nginr_0.1.0-1_amd64.deb` → exit 0; Fedora
  `rpm -ivh --nosignature nginr-0.1.0-1.x86_64.rpm` → exit 0. Сразу после
  неё сервис **не** включён и **не** запущен: `systemctl is-enabled nginr` →
  `disabled` (exit 1), `systemctl is-active nginr` → `inactive` (exit 3).
  Maintainer-скрипты в контейнере пропускают daemon-reload, поэтому
  `systemctl daemon-reload` выполнен вручную → exit 0.
- `systemctl enable nginr` → exit 0, симлинк в
  `/etc/systemd/system/multi-user.target.wants/nginr.service`; `start` →
  exit 0, через 2 с `is-active` → `active`, `MainPID` 166 (Debian) / 168
  (Fedora), `ps`: `nginr:nginr`, UID/GID 997 (динамически выделенные).
  В `/proc/PID/status`: `CapInh/CapPrm/CapEff/CapBnd/CapAmb` =
  `0000000000000400` (только CAP_NET_BIND_SERVICE), `NoNewPrivs: 1`;
  `systemctl show`: `AmbientCapabilities=cap_net_bind_service`,
  `CapabilityBoundingSet=cap_net_bind_service`, `ProtectSystem=strict`,
  `NoNewPrivileges=yes`, `ReadWritePaths=/var/lib/nginr /var/log/nginr`,
  `ExecReload` пуст, `CanReload=no`.
- `ExecStartPre=/usr/sbin/nginr --test ...` → `status=0/SUCCESS`.
  `GET http://127.0.0.1:8080/` → `200 OK` (в пустой docroot положен тестовый
  index.html; без него был бы 404).
- `systemctl reload nginr` → exit 3:
  `Failed to reload nginr.service: Job type reload is not applicable for unit
  nginr.service.`; `ExecReload=''`, `CanReload=no`. Reload не обещается.
- `systemctl restart nginr` → exit 0, MainPID сменился 166→226 (Debian) /
  168→231 (Fedora), `active`, HTTP 200. `stop` → exit 0, `is-active` exit 3
  (`inactive`), процесса нет, `curl` exit 7. `start` → exit 0, `active`.
  `disable` → exit 0, `is-enabled` exit 1 (`disabled`), симлинк wants
  удалён.
- `journalctl -u nginr` показывает `Starting nginr.service...`, строку
  `nginr: конфигурация /etc/nginr/nginr.conf проверена успешно` от
  `--test`, `Started nginr.service...`; есть записи start/stop/restart.
- Порт 80 без root: в контейнере по умолчанию
  `net.ipv4.ip_unprivileged_port_start=0`, поэтому тест был бы
  недоказателен. Выполнено `sysctl -w net.ipv4.ip_unprivileged_port_start=1024`,
  `listen` в конфиге заменён на `127.0.0.1:80`, `systemctl restart nginr`
  → exit 0, `active`, процесс всё ещё UID/GID 997 `nginr`, `CapAmb=0x400`,
  `GET http://127.0.0.1:80/` → 200, `ss -ltnp` показывает `nginr` на
  `127.0.0.1:80`. Контроль: после `systemctl stop` запуск
  `runuser -u nginr -- /usr/sbin/nginr /etc/nginr/nginr.conf` (тот же
  конфиг, без systemd capabilities) завершился exit 1 с
  `не удалось слушать 127.0.0.1:80: Permission denied (os error 13)`.
  После теста конфиг восстановлен, `restart` → HTTP 200 на 8080.
- `sha256sum /usr/sbin/nginr` в обоих контейнерах =
  `7607e473…` (совпадает с собранным бинарником); `rpm -V nginr` →
  exit 0. `dpkg -V nginr` в `debian:bookworm-slim` перечисляет только
  отсутствующие `/usr/share/doc/*` и `/usr/share/man/*`: это следствие
  `/etc/dpkg/dpkg.cfg.d/docker` (path-exclude slim-образа), а не пакета;
  `dpkg-deb -c` показывает эти файлы внутри архива.

**Ограничения этой проверки:** только Docker Desktop/Windows-хост,
`--privileged` и cgroup v2, ядро WSL2; Debian 12 и Fedora 45 (`amd64`)
запускались как контейнер с systemd PID 1, а не полноценная VM/железо.
`systemctl daemon-reload` после установки запускался вручную (скрипты
пакета в контейнере его намеренно пропускают). Прогон 2026-12-15 не
включал Ubuntu, Rocky/Alma, openSUSE, SELinux и upgrade через systemd.
Эти пункты частично закрыты матрицей 2026-12-20 ниже. Firewall и реальная
сеть по-прежнему не проверялись. Все тестовые контейнеры удалены после
прогона.

## Матрица дистрибутивов 2026-12-20

Снимок: пакеты коммита `988010780858140e261838779ded1e80dbbf0d5f`,
`NGINR_VERSION=0.1.0`, `SOURCE_DATE_EPOCH=1797793262`. Хост — Windows,
Docker Engine 29.9.2. amd64-пакеты собраны в `rust:1.100.1-bookworm`.
arm64-бинарник собран там же под QEMU (`uname -m` = `aarch64`, ELF
`e_machine` 183), nFPM 2.49.2 `Linux_arm64` сверен с SHA-256
`c8fbda66464c76d0dff238ac6edbca5d818c14b333a10611f7dd9a492b7cefde`.
Пакеты не подписаны и не публиковались. `dist/` в коммит не входит.

На чистых amd64-образах `dpkg -i` без `ca-certificates` оставляет пакет
ненастроенным. `apt-get install -f` ставит зависимость и завершает
настройку. После этого `--version` показывает commit, `--test` проходит,
upgrade `0.1.0-1` → `0.1.0-2` сохраняет правку `# matrix-edit`,
пользователь `nginr` создаётся, сервис сам не включается.

| Образ | Пакет | Результат |
|---|---|---|
| `ubuntu:22.04` | deb amd64 | install через `dpkg -i` + `apt-get install -f`, upgrade, conffile сохранён |
| `ubuntu:24.04` | deb amd64 | то же |
| `debian:bookworm-slim` | deb amd64 | то же |
| `fedora:41` | rpm x86_64 | `rpm -Uvh --nosignature`, upgrade, conffile сохранён |
| `rockylinux:9` | rpm x86_64 | то же |
| `almalinux:9` | rpm x86_64 | то же; после правки conffile `rpm -V` → `S.5....T.  c /etc/nginr/nginr.conf` |
| `opensuse/leap:15.6` | rpm x86_64 | `rpm -Uvh --nosignature`, upgrade, conffile сохранён |
| `debian:bookworm-slim` arm64/QEMU | deb arm64 | install + `apt-get install -f`, upgrade, `Architecture: arm64` |
| `ubuntu:24.04` arm64/QEMU | deb arm64 | то же |
| `rockylinux:9` arm64/QEMU | rpm aarch64 | install/upgrade, `rpm -q` → `nginr-0.1.0-2.aarch64` |

Размеры локальных артефактов этого прогона: `nginr_0.1.0-1_amd64.deb`
13 002 936 байт, `nginr-0.1.0-1.x86_64.rpm` 13 382 437 байт,
`nginr_0.1.0-1_arm64.deb` 13 171 940 байт, `nginr-0.1.0-1.aarch64.rpm`
13 471 832 байт. Ревизии `-1` и `-2` одного формата совпали по размеру.

systemd как PID 1 дополнительно проверен 2026-12-20 в privileged Docker
на Ubuntu 24.04 и Rocky Linux 9 (`amd64`). После `dpkg -i` / `rpm -Uvh`
сервис `disabled` и `inactive`. После ручного `daemon-reload`, `enable` и
`start`: процесс `nginr`, `CapAmb`/`CapBnd` только `CAP_NET_BIND_SERVICE`,
`NoNewPrivs=1`, `GET /` → 200. `systemctl reload` на Ubuntu завершился
кодом 3. Upgrade до `0.1.0-2` сохранил правку conffile, после `restart`
HTTP снова 200. Это контейнер с systemd PID 1, не VM и не железо.

SELinux: в Docker Desktop на Rocky Linux 9 и Fedora 41 `getenforce` →
`Disabled`. Установленные файлы показывают контекст `?`. Enforcing-политику,
порты и метки на живой системе с SELinux этот контейнерный прогон не проверял.

## Проверено 2026-12-20: VM, SELinux Enforcing и повторная сборка

Пакеты собраны из коммита `adccc85cab9c10e26e904d45ea2b31e418002f9d`
в `rust:1.100.1-bookworm`, `SOURCE_DATE_EPOCH=1797798880`, nFPM 2.49.2.
Бинарник Docker: SHA-256 `804b8c3a054916a1a52840c71aa4f85474846c5a373d3a670961003913c42461`,
36 733 760 байт, `--version` показывает этот коммит.
`dist/nginr_0.1.0-1_amd64.deb` — `6c96595cfda501dc11945c9ab56c9b18d5ad0ce72837c843250f73d6d66e0e14`.
`dist/nginr-0.1.0-1.x86_64.rpm` — `35035a69205ee0eacffdcfa15910e668e0e2034a5e67a1b2fa4a8df1b9ee2225`.
Пакеты не подписаны и не публиковались.

Повторная сборка в том же контейнере `rust:1.100.1-bookworm` дала те же
SHA-256 бинарника, deb и rpm (`cmp` совпал). Это воспроизводимость одного
окружения, не двух физических хостов.

Вторая сборка того же коммита выполнена в WSL Ubuntu 26.04.1 LTS:
`rustc 1.100.1`, `gcc 15.2.0`, glibc 2.43, nFPM 2.49.2, тот же epoch.
Бинарник WSL: SHA-256 `14eff65550da05f1bc8c0e67a05d36d3ba2e7806f18bf666291594d18bd06817`,
36 737 136 байт, `--version` показывает тот же коммит. В динамических
символах есть `__stack_chk_fail`; у бинарника bookworm этого символа нет.
deb WSL — `a8e9badf82f0ea8d8805e2378aec779e1a6c4989fa461029409743c7e20e3846`,
rpm WSL — `07e8110892340b846282cb890673945a2b814bf0b5286be3aef5832c3850a24e`.
Хеши с Docker не совпали. Побайтовая воспроизводимость держится на
закреплённом образе bookworm. Два разных физических хоста в этом прогоне
не использовались.

WSL Ubuntu 26.04.1: PID 1 — `systemd`. Это WSL2, не облачная VM и не
железо. Пакет `0.1.0-1` установился, сервис сам не включился. После
ручного `enable` и `start` процесс шёл от `nginr` с
`CAP_NET_BIND_SERVICE` и `NoNewPrivileges`. Пустой `/var/lib/nginr/www`
дал 403, отсутствующий файл — 404, после `index.html` — 200. Upgrade до
`0.1.0-2` сохранил `# wsl-vm-edit`, после рестарта HTTP снова 200.

Fedora Cloud 41 в QEMU/WHPX: PID 1 — `systemd`, `getenforce` →
`Enforcing`. RPM `0.1.0-1` установился, сервис сам не включился. После
ручного `enable` и `start` процесс шёл от пользователя `nginr`, HTTP 200.
Повторный прогон: downgrade до `0.1.0-1`, правка `# fedora-vm-edit`,
upgrade до `0.1.0-2` сохранил эту строку, после `restart` HTTP 200.
Пакет своей политики SELinux
не ставит. Метки по умолчанию: `/usr/sbin/nginr` — `bin_t`,
`/etc/nginr/nginr.conf` — `etc_t`, unit — `systemd_unit_file_t`,
`/var/lib/nginr/www/index.html` — `var_lib_t`, журналы — `var_log_t`.
Процесс: `system_u:system_r:unconfined_service_t:s0`. В
`/var/log/audit/audit.log` одна запись AVC, к `nginr` она не относится.
Отдельный порт 443, firewall и пользовательские файлы вне этих путей
этот прогон не проверял.

Локальные проверки D1 этим прогоном закрыты. Подпись выпущенных
артефактов и публикация остаются решением владельца. Побайтовое
совпадение на двух физических хостах не доказано.

## Что проверено, а что ещё нет

Проверено в окружении подготовки (Windows-хост, Python 3.12.5, PyYAML 6.0.2;
Docker daemon `linux/amd64`; локально на Windows нет `nfpm`, `cargo-deb`,
`cargo-generate-rpm`, `rpmbuild`, `dpkg`, `rpm`, `promtool`,
`systemd-analyze`, `gpg`):

- `python -m unittest scripts.test_release_tools -v`: **28 tests OK** в
  `python:3.12-slim` (Linux, без пропусков) и на Windows (там 1 symlink-тест
  checksums пропущен без прав на symlink); `py_compile` — OK;
  `yaml.safe_load(nfpm.yaml)` — OK.
- `cargo build --locked --release` в контейнере `rust:1.100.1-bookworm` —
  OK (собран Linux ELF `target/release/nginr`, ~29 МБ); ранее smoke-бинарник
  собирался без `NGINR_BUILD_COMMIT`, поэтому `--version` печатал
  `nginr 0.1.0` без commit hash. В проверке 2026-12-15 commit
  `bc982acfcf7ea19619548fede9ee984e0598c8d2` встроен, `--version` его
  показывает (см. «Воспроизводимость…» выше).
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
- Архивы: см. раздел «tar.gz и zip» выше — реальный Windows zip из
  `target/debug/nginr.exe` и Linux tar.gz из ELF, собранного в Docker из
  `git archive HEAD`, дважды дали одинаковый SHA-256; извлечённые бинарники
  работают (`--version`). Оба архива собраны с `--allow-missing-license`
  (прототипы, без `LICENSE`).
- OCI `linux/amd64`: release-образ, non-root/read-only/tmpfs/volume,
  HTTP, SIGTERM, битый конфиг, `/healthz` и token-protected metrics,
  compose-пример, локальные BuildKit SPDX/SLSA attestations — подробности
  и точные результаты в [packaging/oci/README.md](oci/README.md).

**Ещё не проверено / не сделано:**

- systemd PID 1 проверен в privileged Docker на Debian 12, Fedora 45,
  Ubuntu 24.04 и Rocky Linux 9 (`amd64`), в WSL Ubuntu 26.04 и в VM
  Fedora 41. Остаются openSUSE с живым systemd, bind на 443/TLS, firewall
  и `ReadWritePaths` с пользовательскими файлами.
- Матрица install/upgrade 2026-12-20 закрыла Ubuntu 22.04/24.04, Debian 12,
  Fedora 41, Rocky 9, AlmaLinux 9, openSUSE Leap 15.6 и arm64 smoke на
  Debian, Ubuntu и Rocky под QEMU. SELinux Enforcing проверен на VM
  Fedora 41 с метками по умолчанию. Остаётся purge с пользовательскими
  файлами в `/etc/nginr`.
- Реальная подпись релизным ключом: скрипты `scripts/sign-release.*` есть,
  но проверены только на одноразовых тестовых ключах; `cosign-image`/
  `verify-image` — только dry-run. Нет подписи OCI-образа, подписи/аттестации
  SBOM/checksums релизным ключом, публичный хостинг apt/rpm, ключей владельца
  и их ротации. Локальные `InRelease`/`Packages`/`repomd.xml` на временном
  ключе и локальном HTTP проверены 2026-12-20. Ключей в репозитории нет.
- Корневой `NOTICE` перечисляет crate из `Cargo.lock`. `LICENSE` — MIT,
  copyright Andrew Volkomorov; `nfpm.yaml` указывает того же maintainer
  и лицензию MIT.
- glibc baseline: релизный бинарник с bookworm требует символы до `GLIBC_2.34`.
  Пакет зависит от `libc6 (>= 2.34)` / `glibc >= 2.34`. На Debian 12
  (glibc 2.36) бинарник и `--version` работают; на Debian 11 (glibc 2.31)
  загрузчик отвергает `GLIBC_2.32`/`2.33`/`2.34`, а `dpkg -i` не настраивает
  пакет.
- arm64/aarch64 deb/rpm собраны и проверены smoke 2026-12-20 под QEMU.
  Повторная сборка того же дня в `rust:1.100.1-bookworm` совпала побайтно.
  Сборка коммита `adccc85` в WSL Ubuntu 26.04 с `gcc 15` дала другие SHA-256.
  Остаются герметичная воспроизводимость rustup/cargo-кэша,
  diffoscope-разбор deb/rpm, `--remap-path-prefix` и совпадение на двух
  физических хостах.
- Архивы (D1/D3): корневой `LICENSE` и `NOTICE` есть. Ранее
  реальные архивы собирались только с `--allow-missing-license`.
  Нет подписи архивов (GPG/minisign/cosign), SBOM/checksums рядом с ними,
  публикации и CI-задания. Нет реальных сборок и smoke для
  `aarch64`/`aarch64-musl`/`i686`/`armv7` и Windows `aarch64`/`i686`; Windows
  MSI/winget/service wrapper, установка и запуск на чистой Windows-машине не
  проверялись. Кросс-хост/кросс-zlib побайтная воспроизводимость не доказана.
  glibc floor 2.34 измерен 2026-12-20.
- OCI публикация/digest pin/cosign-подпись OCI (multi-arch сборка и arm64 QEMU smoke подтверждены 2026-12-16), реальный запуск шаблона `packaging/ci/release.gitlab-ci.yml` в CI и CI-матрица, публикация, release notes.

До закрытия этих пунктов D2 и D3 не считать принятыми; документация и
шаблоны выше дают воспроизводимую отправную точку, но не заменяют приёмку
на подписанном Linux-релизе. Локальный остаток D1 закрыт проверками
2026-12-20.

## Локальная сборка deb/rpm 2026-12-17 (прототип, не для публикации)

В контейнере `rust:1.100.1-bookworm` установлен nFPM `2.49.2`, релизный бинарник собран из коммита `9a8f84353b0559a91ddd27eb02e9f0280cb010e7` (`NGINR_VERSION=0.1.0`, `NGINR_RELEASE=1`, `NGINR_ARCH=amd64`, `SOURCE_DATE_EPOCH` из последнего коммита). Сжаты man-страницы `gzip -9n`, выполнены `nfpm package --packager deb` и `--packager rpm`.

Получены и проверены `dpkg-deb -I/-c` и `rpm -qip/-qlp/--configfiles`:

- `dist/nginr_0.1.0-1_amd64.deb` — 11 815 574 байт;
- `dist/nginr-0.1.0-1.x86_64.rpm` — 12 152 226 байт.

Пакеты содержат `/usr/sbin/nginr`, `/etc/nginr/nginr.conf` (conffile/`%config(noreplace)`), `/etc/nginr/conf.d`, systemd unit, sysusers/tmpfiles, man8/man5, README/user/examples. `dist/` — генерируемый каталог, добавлен в `.gitignore` и не коммитится. Пакеты **не подписаны и не публиковались**. Этот прогон 2026-12-17 ещё собирал прототип с заглушками maintainer и license. Сейчас `nfpm.yaml` указывает `Andrew Volkomorov <me@biowoolf.ru>` и `MIT`. Публиковать пакеты без реальной подписи выпущенных артефактов по-прежнему нельзя. Прогон 2026-12-17 не ставил пакет в чистые Debian/Fedora VM с systemd; `rpm -qip` на файле подтверждает метаданные, но не установку. VM Fedora 41 с systemd и SELinux Enforcing проверена 2026-12-20, см. раздел выше.
