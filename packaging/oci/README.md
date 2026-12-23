# OCI-образ nginr

Образ собирается для `linux/amd64` и `linux/arm64`. Внутри — бинарник `/usr/sbin/nginr`, конфигурация `/etc/nginr/nginr.conf` и документы `/var/lib/nginr/www`. Процесс работает от пользователя `10001`.

Сборка пакетов описана в [packaging/README.md](../README.md). Запуск контейнера — в [корневом README](../../README.md).

## Состав

| Файл | Назначение |
|---|---|
| `Dockerfile.release` | Multi-stage сборка: `rust:1.100.1-bookworm` → `debian:bookworm-slim`. |
| `packaging/oci/nginr.conf` | Конфиг образа: HTTP на `0.0.0.0:8080`, корень `/var/lib/nginr/www`. |
| `packaging/oci/www/index.html` | Стартовая страница. |
| `packaging/oci/compose.yaml` | Compose: read-only rootfs, tmpfs `/tmp`, volume `/var/lib/nginr`, порт `127.0.0.1:8080`. |
| `scripts/build-oci.ps1` | Сборка из Windows PowerShell. |
| `scripts/build-oci.sh` | Сборка из POSIX sh. |
| `scripts/sign-release.sh`, `scripts/sign-release.ps1` | Подпись образа внешним ключом cosign. |

## Что внутри образа

- Бинарник `/usr/sbin/nginr`. `ENTRYPOINT ["/usr/sbin/nginr"]`, `CMD ["/etc/nginr/nginr.conf"]`.
- Пользователь `10001:10001`. Процесс не root.
- `/var/lib/nginr` — volume. Для `--read-only` смонтируйте этот volume и tmpfs `/tmp`.
- По умолчанию слушается порт 8080. Сертификатов в образе нет.
- Журнал идёт в stdout и stderr. Файловых журналов нет.
- Остановка: `SIGTERM`.
- HTTP-эндпоинт метрик по умолчанию выключен.

Образ публикации: `docker.io/biowoolf86/nginr`.

## Сборка

Из корня репозитория. Нужен Docker с Buildx.

Windows:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\build-oci.ps1 `
    -ImageTag nginr:dev -Arch amd64
```

Linux:

```sh
sh scripts/build-oci.sh --tag nginr:dev --arch amd64
```

Для `arm64` на amd64-хосте нужен QEMU или отдельный arm64 builder.

Прямой вызов:

```sh
commit="$(git rev-parse HEAD)"
docker buildx build --load --platform linux/amd64 \
    --file Dockerfile.release \
    --build-arg VERSION=0.2.0 \
    --build-arg NGINR_BUILD_COMMIT="$commit" \
    --tag nginr:dev .
```

## Multi-arch и публикация

Сначала выполните `docker login`.

```sh
sh scripts/build-oci.sh --tag "$REGISTRY/nginr:0.2.0" --version 0.2.0 \
    --commit "$commit" --multiarch --push --attest
```

Windows:

```powershell
$registry = "registry.example"
$version = "0.2.0"
$commit = (git rev-parse HEAD).Trim()
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\build-oci.ps1 `
    -ImageTag "$registry/nginr:$version" -Version $version -Commit $commit `
    -MultiArch -Push -Attest
```

После публикации используйте digest индекса:

```sh
docker buildx imagetools inspect "$REGISTRY/nginr:0.2.0"
docker pull "$REGISTRY/nginr@sha256:$DIGEST"
docker run --rm "$REGISTRY/nginr@sha256:$DIGEST" --version
```

Подпись:

```sh
NGINR_COSIGN_KEY_REF=/secure/cosign.key \
    sh scripts/sign-release.sh cosign-image "$REGISTRY/nginr@sha256:$DIGEST"
```

Зашифрованный ключ открывается паролем из `COSIGN_PASSWORD` или `NGINR_COSIGN_PASSWORD`.

## Запуск

```sh
docker volume create nginr-data
docker run --rm --name nginr \
    --read-only --tmpfs /tmp:rw,noexec,nosuid,size=16m \
    --mount type=volume,src=nginr-data,dst=/var/lib/nginr \
    -p 127.0.0.1:8080:8080 \
    nginr:dev
```

Проверка конфигурации:

```sh
docker run --rm nginr:dev --test /etc/nginr/nginr.conf
docker run --rm nginr:dev --version
```

Свой конфиг или сайт:

```sh
docker run --rm --read-only --tmpfs /tmp \
    --mount type=volume,src=nginr-data,dst=/var/lib/nginr \
    -v "$PWD/my-nginr.conf:/etc/nginr/nginr.conf:ro" \
    -p 127.0.0.1:8080:8080 nginr:dev
```

Для TLS добавьте `listen 8443 ssl`, сертификат и ключ, смонтируйте их только для чтения и опубликуйте `-p 127.0.0.1:8443:8443`. Для HTTP/3 опубликуйте также UDP.

### Compose

```sh
docker compose -f packaging/oci/compose.yaml up -d
docker compose -f packaging/oci/compose.yaml logs -f nginr
docker compose -f packaging/oci/compose.yaml down
```

Образ по умолчанию — `nginr:dev`. Другой задаёт `NGINR_IMAGE`. Сначала соберите образ: в Compose нет `build:`.

## Health и метрики

`NGINR_METRICS_LISTEN` по умолчанию не задан. `/healthz` отвечает без дополнительной проверки. `/metrics` и `/metrics/prometheus` закрываются `NGINR_METRICS_TOKEN`. Заданный токен должен быть длиной от 16 до 4096 видимых ASCII-символов без пробелов. Без этой переменной слушатель разрешён только на петлевом адресе.

```sh
docker run --rm --name nginr-health \
    --read-only --tmpfs /tmp:rw,noexec,nosuid,size=16m \
    --mount type=volume,src=nginr-data,dst=/var/lib/nginr \
    -e NGINR_METRICS_LISTEN=127.0.0.1:9100 \
    -p 127.0.0.1:8080:8080 -p 127.0.0.1:9100:9100 \
    nginr:dev

curl -fsS http://127.0.0.1:9100/healthz
curl -fsS http://127.0.0.1:9100/metrics
```
