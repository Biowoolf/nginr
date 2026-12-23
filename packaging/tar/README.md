# tar.gz и zip: детерминированные release-архивы

Сборщик — [`scripts/build-archives.py`](../../scripts/build-archives.py), только
stdlib (Python ≥ 3.11). Полное описание — в
[packaging/README.md](../README.md), раздел «tar.gz и zip».

Архив кладёт бинарник, README, `docs/user.md`, пример конфигурации, `LICENSE` и `NOTICE`.

## Пример для Linux

```sh
python3 scripts/build-archives.py \
    --binary target/release/nginr \
    --version 0.2.0 \
    --target x86_64-unknown-linux-gnu \
    --out dist \
    --commit "$(git rev-parse HEAD)" \
    --commit-epoch "$(git show -s --format=%ct HEAD)"
tar -tzf dist/nginr-v0.2.0-x86_64-unknown-linux-gnu.tar.gz
```

## Пример для Windows (PowerShell)

```powershell
python scripts/build-archives.py --binary target\release\nginr.exe `
    --version 0.2.0 --target x86_64-pc-windows-msvc --out dist `
    --commit-epoch (git show -s --format=%ct HEAD)
Expand-Archive dist\nginr-v0.2.0-x86_64-pc-windows-msvc.zip -DestinationPath dist\unpacked
```

`--format tar.gz|zip` переопределяет формат, который по умолчанию выбирается по
target: Linux → `tar.gz`, Windows → `zip`. Имя результата —
`nginr-v<version>-<target>.<ext>`. `--print-sha256` (синоним `--sha256`)
печатает только SHA-256 архива, `--quiet` — ничего; по умолчанию печатается
сводка с путём, SHA-256, версией, target и epoch.

## Раскладка

Один корневой каталог `nginr-v<version>-<target>/`:

- `bin/nginr` (0755) или `bin/nginr.exe` (0755) для Windows-целей;
- `README.md`, `docs/user.md` (0644);
- `config.example.conf` — если есть в корне;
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

Одинаковые входные файлы и один epoch дают одинаковые байты архива.
