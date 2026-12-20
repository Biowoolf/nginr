# План распространения и упаковки nginr

Статус на 2026-12-20: локальные прототипы deb/rpm, Linux-архивов, OCI и apt/rpm уже есть, публичный релиз не принят. Матрица install/upgrade на Ubuntu, Debian, Fedora, Rocky, AlmaLinux и openSUSE, arm64 smoke под QEMU, systemd PID 1 на Ubuntu 24.04, Rocky 9, WSL Ubuntu 26.04 и VM Fedora 41, SELinux Enforcing на этой VM выполнены локально. Повторная сборка в `rust:1.100.1-bookworm` совпала побайтно; сборка того же коммита в WSL Ubuntu 26.04 дала другие SHA-256. GitLab на ветке и на теге вручную собирает и подписывает deb/rpm и ничего не публикует. Сборки Windows и macOS отложены решением владельца: их вернут, если понадобятся и когда появится возможность подписи. Это отдельный от функциональной совместимости nginx трек.

## 1. Цель

Дать пользователю воспроизводимо устанавливаемый, обновляемый и проверяемый `nginr` без сборки из исходников:

- `deb` для Debian/Ubuntu и совместимых;
- `rpm` для Fedora/RHEL-семейства/openSUSE;
- tar.gz архивы для Linux x86_64/aarch64 (glibc и, отдельно, статический musl);
- подписанные multi-arch OCI-образы;
- Windows MSI/zip и, при наличии спроса, winget;
- macOS tar.gz/pkg и Homebrew formula — после появления поддерживаемого macOS CI;
- при желании сообщества — Alpine apk, Arch AUR, Debian/Ubuntu PPA, Fedora COPR/OBS, но только из подписанных исходных релизов и воспроизводимой сборки.

Каждый артефакт должен иметь SHA-256, GPG-подпись или Sigstore attestation, SBOM (CycloneDX/SPDX), понятную лицензию и воспроизводимый исходный тег.

## 2. Релизная инженерия (предусловия D0)

1. **Версионирование.** SemVer `MAJOR.MINOR.PATCH`; тег `vX.Y.Z` в git, `nginr --version` печатает версию и commit hash (сейчас проверить/добавить флаг). Отдельно версия конфига/совместимости nginx и версия протокола метрик.
2. **CLI-контракт.** `nginr --version`, `nginr --help`, `nginr --test <config>` (проверить конфиг без запуска сервера; ошибки с кодом возврата), `nginr --print-default-config` (пример). Пакетные postinst/CI используют `--test`.
3. **Воспроизводимость.** `Cargo.lock` обязателен, сборка с `--locked --release`, фиксированный Rust toolchain из `rust-toolchain.toml`, одинаковые SOURCE_DATE_EPOCH/флаги; в артефакт сохранять commit, профиль, версии rustc/линкера, хеш исходников. Цель — побайтовая воспроизводимость deb/rpm/tar (если инструмент не позволяет — документировать поля даты/архива и проверять diffoscope).
4. **Лицензия/юридические файлы.** Добавить LICENSE (выбрать владельцем), NOTICE третьих компонентов, copyright. Пакет ставит документацию в `/usr/share/doc/nginr/`, man-страницы `nginr(8)`/`nginr(5)` и примеры без секретов.
5. **SBOM и уязвимости.** Генерировать CycloneDX/SPDX из Cargo.lock; `cargo audit` уже настроен. Хранить SBOM с релизом; политика embargo/private report по [SECURITY.md](../SECURITY.md).
6. **Каналы обновлений.** Stable — только теги, Beta/RC — отдельный prerelease-канал; security patch — same-version rebuild с новым package revision (`-1`, `-2`).

## 3. Общие правила файловой системы и сервиса

- Исполняемый файл: `/usr/sbin/nginr` (или `/usr/libexec/nginr/nginr` + symlink) для deb/rpm; один статический бинарник без runtime-зависимости от Rust toolchain; динамическая связка с glibc должна быть явно указана в зависимостях пакета.
- Конфигурация: основной `/etc/nginr/nginr.conf`, каталог `/etc/nginr/conf.d/`, примеры `/usr/share/doc/nginr/examples/`. Пакет не должен молча перезаписывать пользовательский конфиг: conffile-семантика dpkg/rpm, при первом install создаётся default (если порт занят — postinst не запускает сервис и сообщает).
- Данные/кэш: `/var/lib/nginr/` (кэш, состояния), логи nginx-style `/var/log/nginr/`; каталоги создаются tmpfiles/systemd-tmpfiles и пакетными scripts с правами пользователя `nginr`.
- Пользователь/группа: системный `nginr` без shell/home; bind на 80/443 через `AmbientCapabilities=CAP_NET_BIND_SERVICE`, а не запуск от root (документировать, что часть привилегированных функций может требовать root/иной capability).
- Systemd unit `nginr.service`: `Type=simple` (или `notify` после реализации sd_notify), foreground-процесс, `Restart=on-failure`, `RestartSec`, `LimitNOFILE`, `NoNewPrivileges=true`, `PrivateTmp=true`, `ProtectSystem=strict`, `ProtectHome`, `ReadWritePaths=/var/lib/nginr /var/log/nginr /tmp/nginr-cache`, `CapabilityBoundingSet=CAP_NET_BIND_SERVICE`, `ExecStart=/usr/sbin/nginr /etc/nginr/nginr.conf`, `ExecReload` только после реализации reload (сейчас restart). Проверить, что текущий nginx-style конфиг с путями `/var/...` валиден.
- OpenRC/systemd-free (Alpine) unit/скрипт — отдельно, после появления apk-канала.
- Состояние PID/health: не полагаться на pidfile nginx; systemd управляет процессом. Для контейнеров — `--health`/HTTP health endpoint (уже есть metrics `/healthz` при включённом listener; в контейнере метрики слушать на loopback/внутреннем порту).
- Syslog: сейчас `access_log syslog:` не реализован (P2 gap), поэтому пакетная документация использует файловые логи/journal stdout; не обещать syslog до реализации.

## 4. Форматы пакетов

### 4.1 Debian/Ubuntu `.deb` (первая очередь)

- Сборка через `cargo-deb` или эквивалентный control-скрипт в CI; архитектуры `amd64`, `arm64`; control fields: Package, Version (upstream-version + Debian revision), Architecture, Depends (libc6 (>= версия glibc), ca-certificates; libssl не нужен — rustls), Replaces/Conflicts продумать только при совместимом имени пакета (не конфликтовать с `nginx` без необходимости), Recommends `systemd`.
- Содержимое: бинарник, `/etc/nginr/nginr.conf` как conffile, примеры, man, unit, tmpfiles, docs, лицензия.
- Maintainer scripts: `preinst` проверяет миграцию старого бинарника; `postinst` создаёт пользователя/каталоги (или tmpfiles), проверяет конфиг `nginr --test`, `systemctl daemon-reload`; автозапуск не включать в CI/контейнере (policy-rc.d), в обычной установке — только если конфиг валиден. `prerm`/`postrm` аккуратно останавливают сервис; purge удаляет state/log, но не пользовательские конфиги вне conffile.
- Локальные тесты: `dpkg -i` в чистых Debian12/Ubuntu24.04/22.04 контейнерах, `apt-get install -f`, upgrade previous→new, purge/reinstall, проверка conffile при изменённом конфиге, `systemctl` (в systemd-enabled CI/VM), запуск под non-root и capability.
- Репозиторий: сначала GitHub/GitLab Releases + `apt` flat repo (Packages + Release signed InRelease); позже PPA/Launchpad или собственный aptly/aptly-publish. Ключ подписи хранить в CI secret, публичная часть в docs.

### 4.2 RHEL/Fedora/openSUSE `.rpm` (первая очередь)

- `cargo-generate-rpm` или nfpm/rpmbuild по spec; архитектуры x86_64/aarch64; поля Name, Version, Release, License, URL, Summary, Requires (glibc, ca-certificates), Group; changelog.
- `%files`: `/usr/sbin/nginr`, `%config(noreplace) /etc/nginr/nginr.conf`, doc/man/unit/tmpfiles; `%pre`/`%post` user/dirs/systemctl, `%preun`/`%postun`, `%posttrans` daemon-reload.
- Проверки: `rpm -qp --requires/--files`, `rpm -Uvh`/`dnf install` в чистых Fedora и Rocky/Alma/RHEL-UBI (где доступно), upgrade/rollback, `rpm -V` после изменения conffile, SELinux-политика (если RHEL enforcing: контекст файлов/портов, иначе документировать). Подпись `rpm --addsign` GPG; repo metadata `createrepo_c`, repomd подпись.
- Ветки repo: `rpm/el9`, `rpm/el10`, `rpm/fedoraN`; отдельные ключи/подписи или общий release key с ротацией.

### 4.3 Архивы и статические сборки

- `nginr-vX.Y.Z-linux-x86_64-gnu.tar.gz`, `...-aarch64-gnu.tar.gz`, `...-aarch64-musl.tar.gz` (musl static для Alpine/универсальных окружений); tar содержит бинарник `bin/nginr`, `README`, `LICENSE`, `docs/user.md`, пример конфига, unit/tmpfiles? unit лучше в пакетах, но можно examples/systemd.
- Проверка checksums SHA-256 + minisign/GPG `.sig`/`.asc`, reproducible archive deterministic tar metadata.
- Windows: `nginr-vX.Y.Z-x86_64-pc-windows-msvc.zip`; MSI через WiX или cargo-wix (установка в `C:\Program Files\nginr`, конфиг `C:\ProgramData\nginr\nginr.conf`, service Windows через winsw/SCM helper — отдельная задача, сервисный wrapper должен поддерживать graceful shutdown). Пока MSI может ставить только CLI+example без сервиса; чётко документировать. winget manifest после стабильного имени.
- macOS: собрать `x86_64-apple-darwin`/`aarch64-apple-darwin` на macOS runner, tar.gz/pkg, Homebrew tap formula с SHA256; подпись/notarization Developer ID, если есть аккаунт; иначе checksum+brew source build. macOS service launchd — поздняя очередь.

### 4.4 OCI/Docker-образы

- Multi-stage `Dockerfile.release` (отдельно от bench-образа): runtime distroless/debian-slim или scratch/static musl; non-root UID/GID, `/etc/nginr/nginr.conf` default, `/var/lib/nginr`, `/var/log/nginr`, `EXPOSE 8080/8443/8443/udp` (по конфигу), `VOLUME` cache/config при необходимости, `ENTRYPOINT ["/usr/sbin/nginr"]`, `CMD ["/etc/nginr/nginr.conf"]`, signal SIGTERM graceful.
- Multi-arch manifest `linux/amd64`, `linux/arm64`; теги `vX.Y.Z`, `X.Y`, `latest` только stable; digest pin в документации; SBOM/provenance (`docker buildx --attest`), cosign keyless/ключ.
- Для контейнера логировать в stdout или файл по конфигу; healthcheck по opts HTTP metrics `/healthz` (не включать metrics listener по умолчанию без явного env).
- Сравнить размер/поверхность атаки с scratch/musl; не тащить rust/cargo/python в runtime.

## 5. CI/CD релизный конвейер

1. Только тег `v*` или ручной `workflow_dispatch` создаёт release; PR-сборки пакетов не публикуются.
2. Jobs: Linux-native/cross build matrix (x86_64, aarch64), Windows build, macOS build; `cargo test --locked` + `audit` до упаковки; проверка воспроизводимости повторной сборкой и сравнением checksums/SBOM.
3. Package jobs: deb, rpm, apk (optional), tar.gz, MSI/zip, OCI multi-arch. Каждый job запускает install/upgrade/uninstall smoke в соответствующем чистом контейнере/VM и сохраняет JUnit/логи.
4. Signing: GPG key per repo or shared with rotation, cosign for OCI/tar, checksums. Ключи только CI protected variables/OIDC, не в репозитории; публичные ключи и fingerprint в docs/user.md, release notes.
5. Publish: GitLab/GitHub Release artifacts + apt/rpm repo + OCI registry; generate release notes/changelog from git; attach SBOM, provenance, SHA256SUMS, signatures; no mutable tag overwrite (immutable tags/digests).
6. Post-release smoke: clean install from published repo on supported distro matrix; `nginr --test`, `--version`, systemd start/stop, simple HTTP/HTTPS, access log, uninstall; automatic version check. Rollback procedure.

## 6. Матрица приёмки

| Артефакт | Минимальные проверки |
|---|---|
| deb | Debian12, Ubuntu24.04/22.04: install, `--version`, `--test`, systemd start/stop, HTTP, upgrade vN→vN+1, purge; conffile сохранён |
| rpm | Fedora current, Rocky/Alma 9/10 (по доступности): то же + `rpm -V`, repo metadata/подпись, SELinux notes |
| tar.gz | checksums/signature, запуск без установки, статический musl на Alpine, glibc version floor |
| Windows zip/MSI | install/uninstall/upgrade, `--version`/`--test`, запуск процесса, корректный stop, нет админ-прав для CLI |
| OCI | amd64/arm64 manifest, non-root, read-only rootfs с volume cache, SIGTERM graceful, health, SBOM/signature, no secrets |
| источники | `cargo test`, `cargo clippy`, `cargo audit`, reproducible rebuild, SBOM matches Cargo.lock |

## 7. Приоритеты и оценки

- **D0 (S/M):** версия/`--version`/`--test`/LICENSE/man/SBOM/reproducibility groundwork — до первых бинарных релизов.
- **D1 (M):** deb + rpm + systemd unit + tmpfiles + tar.gz x86_64/aarch64 + подписи/checksums + CI матрица — первый публичный релиз.
- **D2 (M):** OCI multi-arch signed/attested, release notes/site инструкции.
- **D3 (M):** Windows zip/MSI (+winget после стабильного шаблона); macOS tar/Homebrew после macOS runner.
- **D4 (M/L):** собственные apt/rpm репозитории + автоматическое обновление; Alpine apk/Arch AUR/COPR/OBS — по спросу.
- **D5 (S/M):** post-release smoke/rollback automations, ключ-ротация, политика security rebuilds.

## 8. Риски и открытые решения

- Динамическая зависимость glibc: релизный бинарник, собранный на Debian 12, требует символы до `GLIBC_2.34`. Пакет объявляет `libc6 (>= 2.34)`. На glibc 2.36 бинарник запускается, на glibc 2.31 — нет.
- `systemctl reload` нельзя честно обещать, пока нет reload-сигнала; unit использует restart, а nginx-совместимый reload добавить отдельной задачей.
- Порт 80/443: CAP_NET_BIND_SERVICE+AmbientCapabilities vs root; проверить на systemd distro; контейнеры слушают непривилегированные порты.
- Пакет не должен автоматически включать сервис в контейнерах/CI (policy-rc.d, systemctl mask), иначе postinst может повиснуть/запустить сервер без конфигурации.
- Windows service wrapper и macOS service — отдельные платформенные обвязки, их отсутствие не скрывать под «MSI установлен».
- Лицензия и юридическая политика редистрибуции зависимостей (webpki roots, ring, image, XSLT и др.) должна быть проверена владельцем до публикации.
- Ключи подписи/доступ к репозиториям — организационная задача; до неё артефакты можно публиковать как unsigned RC с явным предупреждением, но stable-релиз без подписи не считать готовым.

**Рекомендуемый первый спринт:** D0 (CLI/license/SBOM/reproducibility) + D1 (deb/rpm/tar/systemd + CI smoke) параллельно с P0/P1 функциональной совместимости; OCI и Windows — следующими после стабилизации формата конфига и graceful shutdown.
