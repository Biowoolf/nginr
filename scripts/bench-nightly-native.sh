#!/usr/bin/env bash
# Ночной smoke-бенчмарк nginr без Docker: Linux/shell executor и Git Bash.
#
# Запускается из .gitlab-ci.yml (job bench-nightly):
#   cargo build --release --locked --bin nginr
#   bash scripts/bench-nightly-native.sh
# Переменные: BENCH_SCENARIO (http|reply|access|vars|extra|acme),
# BENCH_USERS (1..500), BENCH_SECONDS (5..900), BENCH_PORT, BENCH_BIN,
# BENCH_RUN_DIR, BENCH_PYTHON (python или python3), BENCH_RUST_LOG.
# Конфиг переписывается в абсолютный root и выбранный порт; бинарник nginr
# запускается отдельным процессом на loopback, Locust работает с хоста.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

# GitLab shell executor и before_script ставят зависимости в проектный
# .ci-python (PEP668-safe pip --target). Подключаем его прямо здесь, не
# полагаясь на экспорт PYTHONPATH родительским shell'ом. -S отключает
# системные site-packages: namespace-пакет zope из target не должен
# проигрывать системному regular-пакету zope, где нет zope.event.
PYTHON_FLAGS=()
if [[ -d "$ROOT/.ci-python" ]]; then
    export PYTHONPATH="$ROOT/.ci-python"
    PYTHON_FLAGS=(-S)
fi

SCENARIO="${BENCH_SCENARIO:-http}"
USERS="${BENCH_USERS:-50}"
DURATION="${BENCH_SECONDS:-60}"
PORT="${BENCH_PORT:-18081}"
RUN_DIR="${BENCH_RUN_DIR:-$ROOT/tmp/ci}"
BENCH_DIR="$RUN_DIR/bench"
EXE=""
CONFIG_ROOT="$ROOT/configs/compare/www"

export PYTHONUTF8=1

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

case "$(uname -s)" in
    MINGW*|MSYS*|CYGWIN*)
        EXE=".exe"
        if command -v cygpath >/dev/null 2>&1; then
            CONFIG_ROOT="$(cygpath -m "$CONFIG_ROOT")"
        fi
        ;;
esac
BIN="${BENCH_BIN:-$ROOT/target/release/nginr$EXE}"

if [[ ! -x "$BIN" ]]; then
    echo "бинарник nginr не найден или не исполняемый: $BIN (соберите cargo build --release --locked --bin nginr)" >&2
    exit 1
fi
if ! command -v curl >/dev/null 2>&1; then
    echo "curl не найден (нужен для проверки готовности)" >&2
    exit 1
fi
if ! "$PYTHON" "${PYTHON_FLAGS[@]}" -c "import locust, h2"; then
    echo "нужны Python-зависимости: $PYTHON -m pip install --break-system-packages --target .ci-python -r .github/requirements-ci.txt" >&2
    echo "python=$PYTHON flags=${PYTHON_FLAGS[*]:-} PYTHONPATH=${PYTHONPATH:-<пусто>} ROOT=$ROOT" >&2
    exit 1
fi

mkdir -p "$BENCH_DIR"
rm -f "$RUN_DIR/${SCENARIO}_stats.csv" "$RUN_DIR/${SCENARIO}_stats_history.csv" \
    "$RUN_DIR/${SCENARIO}_failures.csv" "$RUN_DIR/${SCENARIO}_exceptions.csv" \
    "$RUN_DIR/${SCENARIO}-status.json" "$RUN_DIR/server.log"

CONFIG="$BENCH_DIR/$SCENARIO.native.conf"
# tr убирает возможный CR из файла конфигурации.
sed \
    -e "s/127\.0\.0\.1:18081/127.0.0.1:${PORT}/" \
    -e "s|root www;|root ${CONFIG_ROOT};|" \
    "$ROOT/configs/compare/$SCENARIO.nginr.conf" | tr -d '\r' > "$CONFIG"
if ! grep -q "listen 127\.0\.0\.1:${PORT};" "$CONFIG"; then
    echo "не удалось переписать listen в $CONFIG" >&2
    exit 1
fi

SERVER_PID=""
cleanup() {
    if [[ -n "$SERVER_PID" ]] && kill -0 "$SERVER_PID" 2>/dev/null; then
        kill "$SERVER_PID" 2>/dev/null || true
        wait "$SERVER_PID" 2>/dev/null || true
    fi
}
trap cleanup EXIT

echo "Старт nginr: $BIN $CONFIG"
RUST_LOG="${BENCH_RUST_LOG:-info}" "$BIN" "$CONFIG" > "$RUN_DIR/server.log" 2>&1 &
SERVER_PID=$!

ready=0
for _ in $(seq 1 80); do
    if curl -fsS --max-time 2 "http://127.0.0.1:${PORT}${READY_PATH}" >/dev/null 2>&1; then
        ready=1
        break
    fi
    if ! kill -0 "$SERVER_PID" 2>/dev/null; then
        echo "nginr остановился до готовности; server.log:" >&2
        cat "$RUN_DIR/server.log" >&2 || true
        exit 1
    fi
    sleep 0.5
done
if [[ "$ready" -ne 1 ]]; then
    echo "nginr не начал отвечать на 127.0.0.1:${PORT} за 40 секунд; server.log:" >&2
    cat "$RUN_DIR/server.log" >&2 || true
    exit 1
fi

echo "Locust (native): scenario=$SCENARIO users=$USERS duration=${DURATION}s port=$PORT"
locust_status=0
NGINR_STATUS_PATH="$RUN_DIR/${SCENARIO}-status.json" "$PYTHON" "${PYTHON_FLAGS[@]}" -m locust \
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
echo "Smoke пройден (native): $SCENARIO, пользователей $USERS, ${DURATION}s"
