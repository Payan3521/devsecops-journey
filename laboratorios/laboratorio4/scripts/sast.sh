#!/usr/bin/env bash
# SAST del Laboratorio 4: SpotBugs + FindSecBugs y busqueda de patrones.
# Deja XML, resumen legible y el resultado de spotbugs:check en evidencias/.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
EVID="$ROOT/evidencias"
mkdir -p "$EVID"
SUMMARY="$EVID/sast-resumen.txt"
: > "$SUMMARY"

summarize() {
    local mode="$1"
    local xml="$ROOT/$mode/target/spotbugsXml.xml"
    local out="$EVID/sast-$mode.txt"
    cp "$xml" "$EVID/spotbugs-$mode.xml"
    python3 - "$mode" "$xml" > "$out" <<'PY'
import sys
import xml.etree.ElementTree as ET

mode, path = sys.argv[1], sys.argv[2]
root = ET.parse(path).getroot()
bugs = root.findall("BugInstance")
print(f"SpotBugs + FindSecBugs: {mode}")
print(f"Hallazgos: {len(bugs)}")
for bug in bugs:
    cls = bug.find("Class")
    src = bug.find("SourceLine")
    classname = cls.get("classname") if cls is not None else "?"
    line = src.get("start") if src is not None else "?"
    print(f"- {bug.get('type')} (prioridad {bug.get('priority')}) "
          f"en {classname}:{line}")
PY
    {
        echo "== $mode =="
        cat "$out"
        echo
    } >> "$SUMMARY"
}

echo "== SpotBugs + FindSecBugs =="
for mode in vulnerable fixed; do
    echo "-- $mode --"
    mvn -q -f "$ROOT/$mode/pom.xml" spotbugs:spotbugs \
        > "$EVID/spotbugs-$mode-maven.log" 2>&1
    if [[ $? -ne 0 ]]; then
        echo "spotbugs:spotbugs fallo en $mode; revisa spotbugs-$mode-maven.log" >&2
        exit 1
    fi
    summarize "$mode"
    grep -RInE \
        'static final Map|readAllBytes|newCachedThreadPool|Integer\.MAX_VALUE|Long\.MAX_VALUE|new FileInputStream|MAX_ITERATIONS|MAX_BYTES' \
        "$ROOT/$mode/src/main/java" > "$EVID/patrones-$mode.txt" 2>/dev/null || true
done

echo "== spotbugs:check =="
set +e
mvn -q -f "$ROOT/vulnerable/pom.xml" spotbugs:check \
    > "$EVID/spotbugs-check-vulnerable.txt" 2>&1
VULN_RC=$?
mvn -q -f "$ROOT/fixed/pom.xml" spotbugs:check \
    > "$EVID/spotbugs-check-fixed.txt" 2>&1
FIXED_RC=$?
set -e

{
    echo "spotbugs:check vulnerable -> exit=$VULN_RC (se espera != 0 por el hallazgo intencional)"
    echo "spotbugs:check fixed      -> exit=$FIXED_RC (se espera 0)"
} | tee -a "$SUMMARY"

if [[ "$FIXED_RC" -ne 0 ]]; then
    echo "La version corregida no pasa spotbugs:check" >&2
    exit 1
fi

echo "Resumen en $SUMMARY"
