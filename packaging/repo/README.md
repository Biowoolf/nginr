# Локальные apt и rpm репозитории nginr

Скрипты собирают метаданные apt и rpm и подписывают их.

## Сборка

```sh
python3 scripts/build-apt-repo.py dist/*.deb --out /tmp/nginr-apt --suite rc
python3 scripts/build-rpm-repo.py dist/*.rpm --out /tmp/nginr-rpm --suite rc
```

Канал задаёт `--suite`: `stable`, `rc` или `security`. По умолчанию `rc`.
`build-rpm-repo.py` требует `createrepo_c`.

## Подпись

Скрипт ключи не создаёт. `GNUPGHOME` должен лежать вне этого репозитория.

```sh
GNUPGHOME=/secure/gnupg NGINR_REPO_KEY_ID=0123456789ABCDEF \
    python3 scripts/sign-repo.py apt /tmp/nginr-apt
GNUPGHOME=/secure/gnupg NGINR_REPO_KEY_ID=0123456789ABCDEF \
    python3 scripts/sign-repo.py rpm /tmp/nginr-rpm
```

Пакет `.rpm` подписывается отдельно: `scripts/sign-release.sh rpm`.
