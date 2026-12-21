# Сборка и публикация на GitHub

Репозиторий RC: `https://github.com/Biowoolf/nginr`. Рабочий remote проекта остаётся GitLab. Этот документ описывает подготовленные workflow. Публичный тег, включение GitHub Pages и сами секреты задаёт владелец. Workflow не создаёт тег сам.

## Что уже лежит в репозитории

- `.github/workflows/ci.yml` — fmt, clippy, тесты, Python и `cargo audit`.
- `.github/workflows/release.yml` — на теге `vX.Y.Z` или `vX.Y.Z-rc.N` собирает amd64 deb/rpm, подписывает их, собирает OCI, создаёт GitHub Release и выкладывает apt/rpm на GitHub Pages.
- Ручной запуск `workflow_dispatch` по умолчанию только собирает и подписывает. Публикация включается флагом `publish`.
- Каналы репозиториев: стабильный тег → `stable`, кандидат → `rc`, ревизия пакета 2 и выше → `security`.
- Образ: `docker.io/biowoolf86/nginr`. Сборки Windows и macOS в этот контур не входят.

GitHub Releases хранят файлы пакетов. Установка через `apt` и `dnf` идёт с GitHub Pages: `https://biowoolf.github.io/nginr/`. Перед первой выкладкой в настройках репозитория Pages нужно выбрать источник GitHub Actions.

## Секреты GitHub Actions

Имена секретов совпадают с переменными GitLab. Значения в репозиторий, логи и чат не кладутся.

Обязательные для подписи пакетов и метаданных репозитория:

- `NGINR_GPG_PRIVATE_KEY` — закрытый ключ OpenPGP, armored-текст, Base64 этого текста или файл.
- `NGINR_GPG_PASSPHRASE` — пароль этого ключа.

Обязательные для подписи OCI:

- `NGINR_COSIGN_KEY` — закрытый ключ cosign.
- `NGINR_COSIGN_PUB` — открытый ключ cosign.

Обязательные для push образа:

- `DOCKERHUB_USER` — пользователь Docker Hub.
- `DOCKERHUB_TOKEN` — токен Docker Hub с правом записи в `biowoolf86/nginr`.

`GITHUB_TOKEN` GitHub выдаёт сам. Отдельный секрет для скачивания nFPM не нужен.

Не класть в секреты GitHub: открытый ключ вместо закрытого, пароль в том же секрете, что и ключ, и любые значения в файлы репозитория.

## Что сделать владельцу перед первой публикацией

1. Зеркалировать или запушить дерево в `Biowoolf/nginr`.
2. Создать секреты из списка выше.
3. Включить Pages с источником GitHub Actions.
4. Создать тег `v0.1.0-rc.1` или стабильный `v0.1.0`, когда открытых задач релиза не останется.

До этого шага workflow можно запустить вручную с `publish = false`: пакеты останутся артефактами прогона.
