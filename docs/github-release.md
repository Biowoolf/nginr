# Сборка и публикация на GitHub

Репозиторий: `https://github.com/Biowoolf/nginr`. Этот документ описывает подготовленные workflow. Публичный тег и включение GitHub Pages задаёт владелец. Workflow не создаёт тег сам.

## Что уже лежит в репозитории

- `.github/workflows/ci.yml` — fmt, clippy, тесты, Python и `cargo audit`.
- `.github/workflows/release.yml` — на теге `vX.Y.Z` или `vX.Y.Z-rc.N` собирает amd64 deb/rpm, подписывает их, собирает OCI, создаёт GitHub Release и выкладывает apt/rpm на GitHub Pages.
- Ручной запуск `workflow_dispatch` по умолчанию только собирает и подписывает. Публикация включается флагом `publish`.
- Каналы репозиториев: стабильный тег → `stable`, кандидат → `rc`, ревизия пакета 2 и выше → `security`.
- Образ: `docker.io/biowoolf86/nginr`. Сборки Windows и macOS в этот контур не входят.

GitHub Releases хранят файлы пакетов. Установка через `apt` и `dnf` идёт с GitHub Pages: `https://biowoolf.github.io/nginr/`. Источник Pages — GitHub Actions. Сайт выкладывает release workflow: отдельная публикация README через Jekyll затирает каталоги apt и rpm. Задания релиза читают секреты окружения `secrets`: `NGINR_GPG_PRIVATE_KEY`, `NGINR_GPG_PASSPHRASE`, `NGINR_COSIGN_KEY`, `NGINR_COSIGN_PUB`, `NGINR_COSIGN_PASSWORD`, `DOCKERHUB_USER` и `DOCKERHUB_TOKEN`. Окружение `github-pages` должно разрешать выкладку с тега `v*` и с ветки `external-tests`, иначе Pages не примет публикацию.

## Что сделать владельцу перед первой публикацией

1. Зеркалировать или запушить дерево в `Biowoolf/nginr`.
2. Включить Pages с источником GitHub Actions.
3. Создать тег `v0.1.0-rc.1` или стабильный `v0.1.0`, когда открытых задач релиза не останется.

До этого шага workflow можно запустить вручную с `publish = false`: пакеты останутся артефактами прогона.
