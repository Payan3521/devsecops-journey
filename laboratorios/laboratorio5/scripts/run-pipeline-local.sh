#!/usr/bin/env bash
# Pipeline DevSecOps local del Laboratorio 5.
#
# Uso:
#   ./scripts/run-pipeline-local.sh vulnerable   # se espera que falle el gate
#   ./scripts/run-pipeline-local.sh fixed        # se espera que pase el gate
#   ./scripts/run-pipeline-local.sh all          # ejecuta ambos y genera resumen
#
# No requiere semgrep, trivy, gitleaks ni ZAP: usa los scripts portables del lab.

set -u

LAB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SCRIPTS="$LAB_DIR/scripts"
TARGET="${1:-all}"
THRESHOLD="${GATE_THRESHOLD:-HIGH}"

if [[ "$TARGET" != "vulnerable" && "$TARGET" != "fixed" && "$TARGET" != "all" ]]; then
  echo "Uso: $0 [vulnerable|fixed|all]" >&2
  exit 2
fi

if ! command -v python3 >/dev/null 2>&1; then
  echo "python3 es obligatorio" >&2
  exit 2
fi

run_stage() {
  local label="$1"
  shift
  echo "==> $label"
  "$@" 2>&1 | tee -a "$LOG"
  return "${PIPESTATUS[0]}"
}

run_target() {
  local target="$1"
  local app="$LAB_DIR/$target"
  local out="$LAB_DIR/evidencias/$target"
  mkdir -p "$out"
  rm -f "$out"/*.json "$out"/*.md "$out"/*.log
  local log="$out/pipeline.log"
  LOG="$log"
  : > "$LOG"

  echo
  echo "############################################################"
  echo "# Pipeline local: $target"
  echo "############################################################"

  run_stage "[$target] build + test" \
    python3 "$SCRIPTS/build-test.py" --app-dir "$app" --report "$out/build-test.json"
  local build_rc=$?

  run_stage "[$target] SAST" \
    python3 "$SCRIPTS/sast.py" --target "$app" --report "$out/sast.json"
  local sast_rc=$?

  run_stage "[$target] SCA" \
    python3 "$SCRIPTS/sca-scan.py" --app-dir "$app" --report "$out/sca.json"
  local sca_rc=$?

  run_stage "[$target] secret scanning" \
    python3 "$SCRIPTS/secret-scan.py" --target "$app" --report "$out/secret-scan.json"
  local secret_rc=$?

  run_stage "[$target] IaC scanning" \
    python3 "$SCRIPTS/iac-scan.py" --target "$app" --report "$out/iac-scan.json"
  local iac_rc=$?

  run_stage "[$target] DAST" \
    python3 "$SCRIPTS/dast.py" --app-dir "$app" --report "$out/dast.json"
  local dast_rc=$?

  run_stage "[$target] quality gate ($THRESHOLD)" \
    python3 "$SCRIPTS/quality-gate.py" --reports-dir "$out" --threshold "$THRESHOLD"
  local gate_rc=$?

  echo "[$target] resumen de etapas: build=$build_rc sast=$sast_rc sca=$sca_rc " \
       "secret=$secret_rc iac=$iac_rc dast=$dast_rc gate=$gate_rc" | tee -a "$LOG"
  return "$gate_rc"
}

if [[ "$TARGET" == "all" ]]; then
  run_target vulnerable
  VULN_RC=$?
  run_target fixed
  FIXED_RC=$?

  python3 "$SCRIPTS/render-summary.py" --evidencias "$LAB_DIR/evidencias"

  echo
  echo "############################################################"
  echo "# Resultado global"
  echo "#   vulnerable gate rc=$VULN_RC (se espera 1 = FAIL)"
  echo "#   fixed      gate rc=$FIXED_RC (se espera 0 = PASS)"
  echo "#   evidencia: $LAB_DIR/evidencias/resumen.md"
  echo "############################################################"

  if [[ "$VULN_RC" -eq 0 ]]; then
    echo "ADVERTENCIA: la versión vulnerable pasó el gate; revisar reglas." >&2
  fi
  [[ "$FIXED_RC" -eq 0 ]]
  exit $?
fi

run_target "$TARGET"
exit $?
