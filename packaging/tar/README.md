# tar.gz и zip: детерминированные release-архивы

Сборщик — [`scripts/build-archives.py`](../../scripts/build-archives.py), только
stdlib (Python ≥ 3.11). Полное описание, ограничения и журнал проверки — в
[packaging/README.md](../README.md), раздел «tar.gz и zip».

Статус: **инструмент реализован, архивы проверены локально; D1/D3 не приняты.**
В репозитории пока нет `LICENSE`, поэтому по умолчанию сборка отказывает
(exit 2). `--allow-missing-license` разрешает только непубликуемый
прототип/репетицию и не создаёт файл лицензии. Подписи, SBOM/checksums рядом
с архивами, публикации и CI-задания для них нет.

## Пример для Linux

```sh
python3 scripts/build-archives.py \
    --binary target/release/nginr \
    --version 0.1.0 \
    --target x86_64-unknown-linux-gnu \
    --out dist \
    --commit "$(git rev-parse HEAD)" \
    --commit-epoch "$(git show -s --format=%ct HEAD)"
# пока LICENSE отсутствует, добавить: --allow-missing-license
tar -tzf dist/nginr-v0.1.0-x86_64-unknown-linux-gnu.tar.gz
```

## Пример для Windows (PowerShell)

```powershell
python scripts/build-archives.py --binary target\release\nginr.exe `
    --version 0.1.0 --target x86_64-pc-windows-msvc --out dist `
    --commit-epoch (git show -s --format=%ct HEAD)
# пока LICENSE отсутствует, добавить: --allow-missing-license
Expand-Archive dist\nginr-v0.1.0-x86_64-pc-windows-msvc.zip -DestinationPath dist\unpacked
```

`--format tar.gz|zip` переопределяет формат, который по умолчанию выбирается по
target: Linux → `tar.gz`, Windows → `zip`. Имя результата —
`nginr-v<version>-<target>.<ext>`. `--print-sha256` (синоним `--sha256`)
печатает только SHA-256 архива, `--quiet` — ничего; по умолчанию печатается
сводка с путём, SHA-256, версией, target и epoch.

## Раскладка

Один корневой каталог `nginr-v<version>-<target>/`:

- `bin/nginr` (0755) или `bin/nginr.exe` (0755) для Windows-целей;
- `README.md`, `docs/user.md`, `docs/man/**` (0644);
- `config.example.conf`, `config.example.toml` — если есть в корне;
- `LICENSE` — обязателен; `NOTICE`, `CHANGELOG.md`/`CHANGELOG`/`CHANGELOG.txt`
  — если есть в корне.

## Детерминизм и проверка

- tar: записи отсортированы, `uid=gid=0`, `uname=gname=root`, 0755 у каталогов
  и бинарника, 0644 у документов, `mtime` = `--commit-epoch` (иначе
  `SOURCE_DATE_EPOCH`, иначе фиксированный `315532800`);
- gzip: `gzip.GzipFile(filename="", mtime=0, compresslevel=9)` — без имени файла
  и с нулевым mtime в заголовке;
- zip: фиксированное DOS-время из того же epoch (UTC, чётные секунды), Unix-
  режимы, прямые слэши, deflate уровня 9.

Проверено 2026-12-15: `python -m unittest scripts.test_release_tools` — 28 tests
OK на Linux (`python:3.12-slim`, без пропусков) и на Windows (1 symlink-тест
пропущен); две сборки реального Windows zip дали одинаковый SHA-256
`cd60a1206fc10132cb53387691ef5302ce8ae7e42a9a6c566ac8726fa93520e4`, две
сборки Linux tar.gz из ELF, собранного в Docker из `git archive HEAD`, —
`f1a77ea34809d1ad9ec79703d867ae8503efe732cb795b8ec9f101a1bb32ada7`.
Извлечённые бинарники отвечают на `--version`. 2026-12-20 zip распакован в
чистый каталог: `--version`, `--test` и GET `/` прошли. Это не установка на
чистой Windows-машине. Подробности и ограничения
(один хост/версия zlib, только реальный `x86_64` Linux и Windows `x86_64`,
лицензия и подписи отсутствуют) — в [packaging/README.md](../README.md).
