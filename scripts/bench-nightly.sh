#!/usr/bin/env bash
# Ночной smoke-бенчмарк nginr (Linux + Docker + Locust).
#
# Запускается из .github/workflows/nightly-bench.yml и .gitlab-ci.yml
# (job bench-nightly) после сборки образа:
#   BENCH_IMAGE=nginr-bench:ci bash scripts/bench-nightly.sh
# Переменные: BENCH_SCENARIO (http|reply|access|vars|extra|acme),
# BENCH_USERS (1..500), BENCH_SECONDS (5..900), BENCH_IMAGE, BENCH_PORT,
# BENCH_CONTAINER, BENCH_RUN_DIR, BENCH_PYTHON (python или python3).
#
# Сценарий берётся из configs/compare, конфиг переписывается так же, как в
# scripts/compare.ps1 для bridge-сети Docker. Полное сравнение с nginx и
# отчёты остаются в scripts/compare.ps1 (Windows/PowerShell).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

IMAGE="${BENCH_IMAGE:-nginr-bench:ci}"
SCENARIO="${BENCH_SCENARIO:-http}"
USERS="${BENCH_USERS:-50}"
DURATION="${BENCH_SECONDS:-60}"
PORT="${BENCH_PORT:-18081}"
CONTAINER="${BENCH_CONTAINER:-nginr-bench-ci}"
RUN_DIR="${BENCH_RUN_DIR:-$ROOT/tmp/ci}"
BENCH_DIR="$RUN_DIR/bench"

export PYTHONUTF8=1

# В docker:27-cli (Alpine) есть только python3, в других окружениях — python.
PYTHON="${BENCH_PYTHON:-}"
if [[ -z "$PYTHON" ]]; then
    if command -v python >/dev/null 2>&1; then
        PYTHON="python"
    elif command -v python3 >/dev/null 2>&1; then
        PYTHON="python3"
    else
        echo "не найден ни python, ни python3" >&2
        exit 1
    fi
fi

if [[ ! "$SCENARIO" =~ ^(http|reply|access|vars|extra|acme)$ ]]; then
    echo "BENCH_SCENARIO='$SCENARIO' не поддерживается; допустимы: http reply access vars extra acme" >&2
    exit 2
fi
case "$SCENARIO" in
    http|reply) READY_PATH="/hello.txt" ;;
    access|vars) READY_PATH="/" ;;
    extra) READY_PATH="/clip.bin" ;;
    acme) READY_PATH="/.well-known/acme-challenge/idle" ;;
esac
if [[ ! "$USERS" =~ ^[0-9]+$ ]] || (( 10#$USERS < 1 || 10#$USERS > 500 )); then
    echo "BENCH_USERS='$USERS' должен быть целым в диапазоне 1..500" >&2
    exit 2
fi
if [[ ! "$DURATION" =~ ^[0-9]+$ ]] || (( 10#$DURATION < 5 || 10#$DURATION > 900 )); then
    echo "BENCH_SECONDS='$DURATION' должен быть целым в диапазоне 5..900" >&2
    exit 2
fi
if [[ ! "$PORT" =~ ^[0-9]+$ ]] || (( 10#$PORT < 1 || 10#$PORT > 65535 )); then
    echo "BENCH_PORT='$PORT' должен быть целым в диапазоне 1..65535" >&2
    exit 2
fi
USERS=$((10#$USERS))
DURATION=$((10#$DURATION))
PORT=$((10#$PORT))

if ! command -v docker >/dev/null 2>&1; then
    echo "docker не найден" >&2
    exit 1
fi
if ! "$PYTHON" -c "import locust, h2" >/dev/null 2>&1; then
    echo "нужны Python-зависимости: $PYTHON -m pip install -r .github/requirements-ci.txt" >&2
    exit 1
fi

mkdir -p "$BENCH_DIR"
rm -f "$RUN_DIR/${SCENARIO}_stats.csv" "$RUN_DIR/${SCENARIO}_stats_history.csv" \
    "$RUN_DIR/${SCENARIO}_failures.csv" "$RUN_DIR/${SCENARIO}_exceptions.csv" \
    "$RUN_DIR/${SCENARIO}-status.json"

CONFIG="$BENCH_DIR/$SCENARIO.nginr.conf"
# Правки те же, что в compare.ps1: слушать 0.0.0.0:8080 внутри контейнера,
# root — абсолютный /compare/www, allow — для адресов docker-сети.
# tr убирает возможный CR из файла конфигурации.
sed \
    -e 's/127\.0\.0\.1:18081/0.0.0.0:8080/' \
    -e 's|root www;|root /compare/www;|' \
    -e 's|allow 127\.0\.0\.1;|allow 127.0.0.1; allow 10.0.0.0/8; allow 172.16.0.0/12; allow 192.168.0.0/16;|' \
    "$ROOT/configs/compare/$SCENARIO.nginr.conf" | tr -d '\r' > "$CONFIG"
if ! grep -q 'listen 0\.0\.0\.0:8080;' "$CONFIG"; then
    echo "не удалось переписать listen в $CONFIG" >&2
    exit 1
fi

cleanup() {
    docker logs "$CONTAINER" > "$RUN_DIR/docker.log" 2>&1 || true
    docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
}
trap cleanup EXIT

# Git Bash/MSYS по умолчанию переписывает «/compare» и «/bench» в Windows-пути
# ещё до передачи аргументов docker.exe. Для запуска на Windows из Git Bash
# отключаем эту конвертацию только для docker run и сами передаём тома в
# Windows-форме; на Linux эти переменные остаются обычными путями.
DOCKER_RUN=(docker)
MOUNT_CONFIGS="$ROOT/configs/compare"
MOUNT_BENCH_DIR="$BENCH_DIR"
if command -v cygpath >/dev/null 2>&1 && [[ "${OSTYPE:-}" == msys* || "${OSTYPE:-}" == cygwin* ]]; then
    DOCKER_RUN=(env MSYS_NO_PATHCONV=1 docker)
    MOUNT_CONFIGS="$(cygpath -w "$MOUNT_CONFIGS")"
    MOUNT_BENCH_DIR="$(cygpath -w "$MOUNT_BENCH_DIR")"
fi

docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
"${DOCKER_RUN[@]}" run -d --name "$CONTAINER" \
    -p "127.0.0.1:${PORT}:8080" \
    -w /compare \
    -e "RUST_LOG=${BENCH_RUST_LOG:-info}" \
    -v "$MOUNT_CONFIGS:/compare:ro" \
    -v "$MOUNT_BENCH_DIR:/bench:ro" \
    "$IMAGE" "/bench/$SCENARIO.nginr.conf" > "$RUN_DIR/container-id.txt"

ready=0
for _ in $(seq 1 80); do
    if curl -fsS --max-time 2 "http://127.0.0.1:${PORT}${READY_PATH}" >/dev/null 2>&1; then
        ready=1
        break
    fi
    running="$(docker inspect -f '{{.State.Running}}' "$CONTAINER" 2>/dev/null || true)"
    if [[ "$running" != "true" ]]; then
        echo "контейнер $CONTAINER остановился до готовности" >&2
        break
    fi
    sleep 0.5
done
if [[ "$ready" -ne 1 ]]; then
    echo "nginr не начал отвечать на 127.0.0.1:${PORT} за 40 секунд; docker logs:" >&2
    docker logs "$CONTAINER" >&2 || true
    exit 1
fi

echo "Locust: scenario=$SCENARIO users=$USERS duration=${DURATION}s port=$PORT"
# --exit-code-on-error не задаём: значение по умолчанию 1, поэтому любая
# ошибка запроса или несовпадение с cases.py роняют ночной job.
locust_status=0
NGINR_STATUS_PATH="$RUN_DIR/${SCENARIO}-status.json" "$PYTHON" -m locust \
    -f "$ROOT/locust/$SCENARIO.py" \
    --headless -u "$USERS" -r "$USERS" -t "${DURATION}s" \
    --host "http://127.0.0.1:${PORT}" \
    --csv "$RUN_DIR/$SCENARIO" \
    --only-summary --stop-timeout 10 || locust_status=$?

if [[ -f "$RUN_DIR/${SCENARIO}_stats.csv" ]]; then
    echo "--- ${SCENARIO}_stats.csv ---"
    cat "$RUN_DIR/${SCENARIO}_stats.csv"
fi
if [[ "$locust_status" -ne 0 ]]; then
    echo "Locust завершился с кодом $locust_status: есть ошибки/неуспешные проверки" >&2
    exit "$locust_status"
fi
if [[ ! -s "$RUN_DIR/${SCENARIO}_stats.csv" ]]; then
    echo "Locust не создал $RUN_DIR/${SCENARIO}_stats.csv" >&2
    exit 1
fi
echo "Smoke пройден: $SCENARIO, пользователей $USERS, ${DURATION}s"
