#!/usr/bin/env bash
# Perfilado practico del Laboratorio 4.
#
# Uso:
#   scripts/profile.sh --mode vulnerable --entries 10000
#   scripts/profile.sh --mode fixed --entries 10000
#
# Arranca la app con -Xmx128m, ejecuta la carga, captura jcmd, GC log, heap
# histogram y deja todo en evidencias/. No usa cargas que tumben la maquina.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
EVID="$ROOT/evidencias"
MODE="vulnerable"
PORT=""
ENTRIES="10000"
XMX="128m"

usage() {
    sed -n '2,10p' "$0"
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --mode) MODE="$2"; shift 2 ;;
        --port) PORT="$2"; shift 2 ;;
        --entries) ENTRIES="$2"; shift 2 ;;
        --xmx) XMX="$2"; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Opcion desconocida: $1" >&2; usage; exit 2 ;;
    esac
done

if [[ "$MODE" != "vulnerable" && "$MODE" != "fixed" ]]; then
    echo "--mode debe ser vulnerable o fixed" >&2
    exit 2
fi

if [[ -z "$PORT" ]]; then
    if [[ "$MODE" == "vulnerable" ]]; then PORT=18080; else PORT=18081; fi
fi

MODULE="$ROOT/$MODE"
mkdir -p "$EVID"
LOG="$EVID/app-$MODE.log"
GC_LOG="$EVID/gc-$MODE.log"
PID=""

cleanup() {
    if [[ -n "$PID" ]] && kill -0 "$PID" 2>/dev/null; then
        kill -TERM "$PID" 2>/dev/null || true
        for _ in $(seq 1 25); do
            kill -0 "$PID" 2>/dev/null || break
            sleep 0.2
        done
        kill -KILL "$PID" 2>/dev/null || true
        wait "$PID" 2>/dev/null || true
    fi
}
trap cleanup EXIT INT TERM

echo "== Compilando $MODE =="
mvn -q -f "$MODULE/pom.xml" -DskipTests package || exit 1

echo "== Arrancando $MODE en 127.0.0.1:$PORT (Xmx=$XMX) =="
rm -f "$LOG" "$GC_LOG"
PORT="$PORT" java \
    -Xms64m -Xmx"$XMX" \
    -XX:NativeMemoryTracking=summary \
    -Xlog:gc*:file="$GC_LOG":time,uptime,level,tags \
    -cp "$MODULE/target/classes" com.devsecops.lab4.Main > "$LOG" 2>&1 &
PID=$!

READY=0
for _ in $(seq 1 100); do
    if ! kill -0 "$PID" 2>/dev/null; then
        echo "El proceso termino al arrancar. Revisa $LOG" >&2
        exit 1
    fi
    if curl -fsS "http://127.0.0.1:$PORT/health" >/dev/null 2>&1; then
        READY=1
        break
    fi
    sleep 0.2
done
if [[ "$READY" -ne 1 ]]; then
    echo "El servidor no respondio en el puerto $PORT. Revisa $LOG" >&2
    exit 1
fi

echo "== Evidencia inicial =="
curl -fsS "http://127.0.0.1:$PORT/api/stats" > "$EVID/stats-before-$MODE.json"
jcmd "$PID" GC.heap_info > "$EVID/heap-info-before-$MODE.txt" 2>&1 || true

echo "== Carga: $ENTRIES entradas =="
python3 "$ROOT/scripts/load_test.py" \
    --base-url "http://127.0.0.1:$PORT" \
    --mode search \
    --entries "$ENTRIES" | tee "$EVID/load-test-$MODE.txt"

echo "== Evidencia posterior =="
curl -fsS "http://127.0.0.1:$PORT/api/stats" > "$EVID/stats-after-$MODE.json"
jcmd "$PID" GC.run > "$EVID/gc-run-$MODE.txt" 2>&1 || true
jcmd "$PID" GC.heap_info > "$EVID/heap-info-after-$MODE.txt" 2>&1 || true
jcmd "$PID" GC.class_histogram > "$EVID/heap-histogram-$MODE.txt" 2>&1 || true
jcmd "$PID" Thread.print > "$EVID/threads-$MODE.txt" 2>&1 || true
jcmd "$PID" VM.flags > "$EVID/vm-flags-$MODE.txt" 2>&1 || true
jcmd "$PID" VM.native_memory summary > "$EVID/native-memory-$MODE.txt" 2>&1 || true

echo "== Listo. Evidencia en $EVID =="
echo "stats-after-$MODE.json, heap-histogram-$MODE.txt, gc-$MODE.log"
