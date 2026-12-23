# Участие в разработке

## Ветки и коммиты

- Изменения делайте в отдельной ветке от `main`; не пушьте и не сливайте её без явной просьбы владельца.
- Сообщение коммита собирает `scripts/commit.ps1`: параметры `-Added`, `-Changed`, `-Deprecated`, `-Removed`, `-Fixed` и `-Security` становятся пунктами разделов Keep a Changelog 1.1.0. Пустые разделы не входят в сообщение. Скрипт коммитит уже подготовленный индекс и не добавляет второго автора.
- Один коммит — одно логическое изменение. Не коммитьте артефакты прогонов и файлы из `target/` и `tmp/`.

## Обязательные проверки

Из корня репозитория перед отправкой изменений:

```powershell
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
python -m unittest scripts.test_compare_backends scripts.test_locust_common scripts.test_external_stand scripts.test_release_tools scripts.test_repo_tools scripts.test_ci_release_keys scripts.test_ci_sign_packages scripts.test_ci_fetch_nfpm scripts.test_release_policy scripts.test_scan_oci scripts.test_check_docs_links scripts.test_github_pages_repos scripts.test_pages_docs -v
python scripts/check_docs_links.py
```

Все команды должны завершиться с кодом 0. Предупреждение clippy — ошибка. На Windows полный прогон удобнее запускать последовательно: `cargo test --locked -- --test-threads=1`. Сокет `unix:` и поведение только для Linux дополнительно проверяются в Docker скриптом `scripts/test-linux.ps1`.

Python-тесты стенда не требуют Docker или Locust. Изменение стенда, сценариев Locust, упаковки или проверки ссылок сопровождается его тестами.

## Документация

- Поведение модуля описывается в `docs/components/<имя>.md`; указатель — `docs/components/_index.md`. Страница обновляется в том же изменении, что и код.
- Пользовательские изменения — в `docs/user.md`; синтаксис и параметры директив — в `docs/directives/`; схема запроса и новые функции — в `docs/architecture.md`.
- Каждый коммит, меняющий поведение, API, зависимости, сборку, CI, упаковку, документацию или тесты, в том же коммите дополняет раздел `[Unreleased]` в корневом [CHANGELOG.md](CHANGELOG.md). Формат — Keep a Changelog 1.1.0, заголовки разделов — `Добавлено`, `Изменено`, `Устарело`, `Удалено`, `Исправлено`, `Безопасность`. При выпуске записи переносятся в раздел версии с датой.
- Документация на русском; ссылки на файлы — относительные и проверенные.
