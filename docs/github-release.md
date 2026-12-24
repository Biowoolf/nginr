# Сборка и публикация на GitHub

Репозиторий: `https://github.com/Biowoolf/nginr`. Этот документ описывает workflow сборки и публикации. Публичный тег задаёт владелец. Workflow не создаёт тег сам.

## Что уже лежит в репозитории

- `.github/workflows/ci.yml` — fmt, clippy, тесты, Python и `cargo audit`.
- `.github/workflows/coverage.yml` — покрытие строк.
- `.github/workflows/external-stand.yml` — внешний стенд.
- `.github/workflows/pages-stand.yml` — бейджи, графики и дерево Pages стенда.
- `.github/workflows/release.yml` — на теге `vX.Y.Z` или `vX.Y.Z-rc.N` собирает amd64 deb/rpm, подписывает их, собирает OCI, создаёт GitHub Release и выкладывает apt/rpm на GitHub Pages.
- Ручной запуск `workflow_dispatch` релиза по умолчанию только собирает и подписывает. Публикация включается флагом `publish`.
- Каналы репозиториев: стабильный тег → `stable`, кандидат → `rc`, ревизия пакета 2 и выше → `security`. Pages собирает эти каналы из всех GitHub Release: прошлый тег не обязан совпадать с текущей версией `Cargo.toml`.
- Повторный запуск того же тега обновляет файлы существующего GitHub Release и публикует его, если удаление тега сделало релиз черновиком.
- Сборка Pages сохраняет живые `bench/`, `coverage/`, `coverage.json` и `stand.json`: каталоги заменяются целиком, а не копируются внутрь уже созданных заглушек.
- Релиз скачивает эти файлы даже если HTML на них не ссылается, берёт отчёт External stand того же коммита и публикует сравнение с нагрузкой, бейджи покрытия и стенда.
- Образ: `docker.io/biowoolf86/nginr`. Сборки Windows и macOS в этот контур не входят.

GitHub Pages уже включены с источником GitHub Actions: `https://biowoolf.github.io/nginr/`. Корень сайта открывает описание проекта и документацию. Пакеты лежат на `https://biowoolf.github.io/nginr/packages/`. Там же остаются ключ репозитория, бейджи и графики покрытия и сравнения. Каталоги `apt/` и `rpm/` появятся после публикации релиза с `publish`. Источник Pages — GitHub Actions. Сайт выкладывает release workflow и Pages stand: отдельная публикация README через Jekyll затирает каталоги apt и rpm.

Задания релиза читают секреты окружения `secrets`: `NGINR_GPG_PRIVATE_KEY`, `NGINR_GPG_PASSPHRASE`, `NGINR_COSIGN_KEY`, `NGINR_COSIGN_PUB`, `NGINR_COSIGN_PASSWORD`, `DOCKERHUB_USER` и `DOCKERHUB_TOKEN`. Окружение `github-pages` должно разрешать выкладку с тега `v*`, с ветки `external-tests` и ручной запуск на `main`, иначе Pages не примет публикацию.

Pages stand сам запускается на push в `external-tests`. Pull request собирает дерево без публикации. На `main` публикацию стенда запускают вручную.

## Что сделать владельцу перед публикацией пакетов

1. Держать зеркало `Biowoolf/nginr` на актуальном `main`.
2. Запустить release workflow с `publish`, когда нужно выложить apt/rpm и GitHub Release.

До этого шага workflow можно запустить вручную с `publish = false`: пакеты останутся артефактами прогона. Тег `v0.1.0-rc.1` уже существует; новый тег создаёт только владелец.
