# Локальные apt и rpm репозитории nginr

Это локальная часть PKG-D4. Скрипты собирают метаданные и подписывают их
временным или операторским ключом вне checkout. Публичный хостинг, домены и
ключи владельца сюда не входят. D4 не принят.

## Сборка

```sh
python3 scripts/build-apt-repo.py dist/*.deb --out /tmp/nginr-apt --suite rc
python3 scripts/build-rpm-repo.py dist/*.rpm --out /tmp/nginr-rpm --suite rc
```

Канал задаёт `--suite`: `stable`, `rc` или `security`. По умолчанию `rc`.
`build-rpm-repo.py` требует `createrepo_c`.

## Подпись

`GNUPGHOME` должен быть вне репозитория. Скрипт ключи не создаёт.

```sh
GNUPGHOME=/secure/gnupg NGINR_REPO_KEY_ID=0123456789ABCDEF \
    python3 scripts/sign-repo.py apt /tmp/nginr-apt
GNUPGHOME=/secure/gnupg NGINR_REPO_KEY_ID=0123456789ABCDEF \
    python3 scripts/sign-repo.py rpm /tmp/nginr-rpm
```

Пакет `.rpm` подписывается отдельно: `scripts/sign-release.sh rpm`.

## Проверка 2026-12-20

Временный ключ лежал вне checkout. Репозитории отдавались локальным HTTP.

- Debian 12: `apt-get install nginr` поставил `0.1.0-1`, `--version` и
  `--test` прошли, сервис не стартовал. Обновление до `0.1.0-2` сохранило
  правку `# local-edit` в `/etc/nginr/nginr.conf`.
- Без открытого ключа `apt-get update` отверг `InRelease`.
- Fedora 41: `dnf install nginr` с `gpgcheck=1` и `repo_gpgcheck=1`
  поставил подписанный `0.1.0-1`, `--version` и `--test` прошли.
- `python -m unittest scripts.test_repo_tools -v` — 6 tests OK.

`packaging/ci/policy-rc.d` возвращает 101. Его ставят в CI и контейнер как
`/usr/sbin/policy-rc.d`.
