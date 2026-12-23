# Сборка пакетов, архивов и OCI-образа nginr

Этот документ описывает сборку пакетов deb и rpm, архивов `tar.gz` и `zip`, OCI-образа, SBOM, контрольных сумм и подписи. Установка и запуск на Linux, Windows и macOS — в [корневом README](../README.md).

Лицензия пакета — MIT, copyright Andrew Volkomorov. Сопровождающий: `Andrew Volkomorov <me@biowoolf.ru>`. Сторонние crate перечислены в корневом `NOTICE`. Политика версий — в [docs/release-policy.md](../docs/release-policy.md).

Пакеты и OCI-образ собираются для Linux. На Windows и macOS сервер собирают из исходников.

Скрипты `scripts/sign-release.sh` и `scripts/sign-release.ps1` подписывают пакеты и образ.

## Состав

| Файл | Что делает / куда устанавливается |
|---|---|
| `packaging/nfpm.yaml` | Шаблон nFPM для `.deb` и `.rpm`: метаданные, conffile, systemd, документация. |
| `packaging/nginr.conf` | Конфигурация по умолчанию → `/etc/nginr/nginr.conf`. |
| `packaging/systemd/nginr.service` | → `/usr/lib/systemd/system/nginr.service`. |
| `packaging/systemd/nginr.tmpfiles.conf` | Создаёт `/var/lib/nginr`, `/var/lib/nginr/www`, `/var/log/nginr`. |
| `packaging/systemd/nginr.sysusers.conf` | Системный пользователь и группа `nginr`. |
| `scripts/sbom.py` | CycloneDX SBOM из `Cargo.lock` и `Cargo.toml`. |
| `scripts/release_checksums.py` | SHA-256 файлов каталога артефактов. |
| `scripts/build-archives.py` | Архивы Linux `tar.gz` и Windows `zip`. |
| `Dockerfile.release` | Release-образ: бинарник, CA-сертификаты, UID `10001`. |
| `packaging/oci/` | Конфиг образа, стартовая страница, Compose. Подробности: [oci/README.md](oci/README.md). |
| `scripts/build-oci.ps1`, `scripts/build-oci.sh` | Сборка OCI через `docker buildx build`. |
| `scripts/sign-release.sh`, `scripts/sign-release.ps1` | Подпись deb, rpm и OCI внешним ключом. |
| `scripts/build-apt-repo.py`, `scripts/build-rpm-repo.py` | Локальные репозитории apt и rpm. |
| `scripts/sign-repo.py` | Подпись метаданных репозитория внешним ключом. |

Пакет ставит:

- `/usr/sbin/nginr`
- `/etc/nginr/nginr.conf`
- `/usr/share/doc/nginr/`
- `/var/lib/nginr/`, `/var/log/nginr/`

## Предпосылки

- Linux-хост нужной архитектуры (`amd64` или `arm64`)
- Rust `1.100.1`, Cargo, системный линкер и компилятор C
- nFPM 2.49.2
- `gzip`, Python 3.11 или новее, Git
- для проверки пакетов: `dpkg-deb`, `rpm`
- для подписи: `gpg`, `rpmsign`, `cosign`

## Сервис пакета

Unit запускает `/usr/sbin/nginr /etc/nginr/nginr.conf` от пользователя `nginr`. Перед стартом выполняется `nginr --test`. После правки конфигурации: `systemctl reload nginr`. Unit посылает SIGHUP, процесс перечитывает тот же файл и оставляет живые клиентские сессии открытыми.

Пакет сам сервис не включает и не запускает. Включение:

```sh
systemctl enable --now nginr
systemctl status nginr
journalctl -u nginr
```

Конфигурация по умолчанию слушает `127.0.0.1:8080`, пишет журналы в `/var/log/nginr/` и берёт документы из `/var/lib/nginr/www`. Перед выходом в сеть поправьте `listen` и `root`.

Debian `purge` удаляет `/var/lib/nginr` и `/var/log/nginr`. RPM erase эти каталоги оставляет. Изменённый conffile RPM сохраняется как `nginr.conf.rpmsave`.

## Сборка deb и rpm

Команды выполняются из корня репозитория на Linux-хосте нужной архитектуры.

```sh
set -eu

NGINR_VERSION="$(python3 -c 'import tomllib; print(tomllib.load(open("Cargo.toml", "rb"))["package"]["version"])')"
export NGINR_VERSION
export NGINR_RELEASE=1
export NGINR_ARCH=amd64
export SOURCE_DATE_EPOCH="$(git log -1 --format=%ct)"

NGINR_BUILD_COMMIT="$(git rev-parse HEAD)" cargo build --locked --release

nfpm package --config packaging/nfpm.yaml --packager deb --target dist/
nfpm package --config packaging/nfpm.yaml --packager rpm --target dist/

python3 scripts/sbom.py --version "$NGINR_VERSION" --output dist/sbom.cdx.json
python3 scripts/release_checksums.py dist --output dist/SHA256SUMS
```

Имена пакетов: `nginr_<version>-<release>_<arch>.deb` и `nginr-<version>-<release>.<x86_64|aarch64>.rpm`. Для arm64 задайте `NGINR_ARCH=arm64`.

Проверка состава:

```sh
dpkg-deb -I dist/nginr_*.deb
dpkg-deb -c dist/nginr_*.deb
rpm -qip dist/nginr-*.rpm
rpm -qlp dist/nginr-*.rpm
(cd dist && sha256sum -c SHA256SUMS)
```

Установка:

```sh
sudo dpkg -i dist/nginr_0.1.0-1_amd64.deb
# или: sudo rpm -Uvh dist/nginr-0.1.0-1.x86_64.rpm
```

На чистой Debian или Ubuntu после `dpkg -i` может понадобиться `sudo apt-get install -f`, если ещё нет `ca-certificates`.

## SBOM и контрольные суммы

```sh
python3 scripts/sbom.py --output dist/sbom.cdx.json
python3 scripts/release_checksums.py dist --output dist/SHA256SUMS
```

SBOM перечисляет crate из `Cargo.lock`. Контрольные суммы — строки `<sha256>  <path>`.

## Подпись

```sh
GNUPGHOME=/secure/gnupg NGINR_DEB_KEY_ID=0123456789ABCDEF \
    sh scripts/sign-release.sh deb dist/*.deb
GNUPGHOME=/secure/gnupg NGINR_RPM_KEY_ID=0123456789ABCDEF \
    sh scripts/sign-release.sh rpm dist/*.rpm
NGINR_COSIGN_KEY_REF=/secure/cosign.key \
    sh scripts/sign-release.sh cosign-image registry.example/nginr@sha256:<digest>
```

Зашифрованный ключ cosign открывается паролем из `COSIGN_PASSWORD` или `NGINR_COSIGN_PASSWORD`. `--dry-run` печатает команды и файлы не меняет. Подпись метаданных apt/rpm делает `scripts/sign-repo.py`. `GNUPGHOME` должен лежать вне этого репозитория.

## Архивы tar.gz и zip

`scripts/build-archives.py` собирает архив с бинарником, README, руководством, примером конфигурации, `LICENSE` и `NOTICE`.

Linux:

```sh
python3 scripts/build-archives.py \
    --binary target/release/nginr --version 0.1.0 \
    --target x86_64-unknown-linux-gnu --out dist \
    --commit "$(git rev-parse HEAD)" \
    --commit-epoch "$(git show -s --format=%ct HEAD)"
```

Windows:

```powershell
python scripts/build-archives.py `
    --binary target\release\nginr.exe --version 0.1.0 `
    --target x86_64-pc-windows-msvc --out dist `
    --commit "$(git rev-parse HEAD)" `
    --commit-epoch "$(git show -s --format=%ct HEAD)"
```

Цели Linux: `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`, musl, `i686-unknown-linux-gnu`, `armv7-unknown-linux-gnueabihf`. Цели Windows: `x86_64-pc-windows-msvc`, `aarch64-pc-windows-msvc`, `i686-pc-windows-msvc`.

## OCI

```sh
sh scripts/build-oci.sh --tag nginr:dev --arch amd64
```

На Windows:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\build-oci.ps1 -ImageTag nginr:dev -Arch amd64
```

Запуск, Compose, multi-arch и публикация — в [oci/README.md](oci/README.md).

## Локальные репозитории

```sh
python3 scripts/build-apt-repo.py dist/*.deb --out dist/apt --suite rc
python3 scripts/build-rpm-repo.py dist/*.rpm --out dist/rpm --suite rc
```

Канал: `stable`, `rc` или `security`. Подробности: [repo/README.md](repo/README.md).
