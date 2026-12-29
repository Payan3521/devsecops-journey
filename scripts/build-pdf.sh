#!/usr/bin/env bash
# build-pdf.sh — empaqueta los apuntes de una semana en un PDF.
#
# Uso:
#   ./scripts/build-pdf.sh <numero-semana> [titulo...] [--remove-sources]
#
# Ejemplos:
#   ./scripts/build-pdf.sh 2 "Redes y Linux"
#   ./scripts/build-pdf.sh 2 "Redes y Linux" --remove-sources
#
# - Toma todos los .md de teoria/ (orden alfabético por ruta) y los une.
# - Si no hay un archivo con "portada" en el nombre, añade una portada
#   automática con scripts/portada.tex.
# - Genera pdfs/semana<N>.pdf.
# - Con --remove-sources borra los .md de teoria/ tras un build correcto.
#
# Requiere: pandoc, xelatex (TeX Live), pdfinfo (poppler) y python3.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

REMOVE=0
ARGS=()
for a in "$@"; do
  case "$a" in
    --remove-sources) REMOVE=1 ;;
    -h|--help) sed -n '2,20p' "$0"; exit 0 ;;
    *) ARGS+=("$a") ;;
  esac
done

if [[ ${#ARGS[@]} -lt 1 ]]; then
  echo "Uso: $0 <numero-semana> [titulo...] [--remove-sources]" >&2
  exit 1
fi

WEEK="${ARGS[0]}"
if [[ ! "$WEEK" =~ ^[0-9]+$ ]]; then
  echo "El número de semana debe ser numérico: $WEEK" >&2
  exit 1
fi
TITLE="${ARGS[*]:1}"
[[ -n "$TITLE" ]] || TITLE="Semana $WEEK"

for cmd in pandoc xelatex pdfinfo python3; do
  command -v "$cmd" >/dev/null || { echo "Falta dependencia: $cmd" >&2; exit 1; }
done

TEORIA="$ROOT/teoria"
OUT="$ROOT/pdfs/semana${WEEK}.pdf"
HEADER="$ROOT/scripts/header.tex"
PORTADA="$ROOT/scripts/portada.tex"
BUILD="$(mktemp -d "${TMPDIR:-/tmp}/semana-${WEEK}.XXXXXX")"
trap 'rm -rf "$BUILD"' EXIT

mkdir -p "$TEORIA"
mapfile -d '' FILES < <(find "$TEORIA" -type f -name '*.md' -print0 | sort -z)
if [[ ${#FILES[@]} -eq 0 ]]; then
  echo "No hay archivos .md en $TEORIA. Escribe la teoría de la semana primero." >&2
  exit 1
fi

# ¿La semana trae su propia portada?
OWN_COVER=0
for f in "${FILES[@]}"; do
  base="$(basename "$f" | tr '[:upper:]' '[:lower:]')"
  [[ "$base" == *portada* ]] && OWN_COVER=1
done

WEEK="$WEEK" TITLE="$TITLE" OWN_COVER="$OWN_COVER" \
BUILD="$BUILD" PORTADA="$PORTADA" \
python3 - "${FILES[@]}" <<'PY'
import os
import sys

week = os.environ["WEEK"]
title = os.environ["TITLE"]
own = os.environ["OWN_COVER"] == "1"
build = os.environ["BUILD"]
portada = os.environ["PORTADA"]
files = sys.argv[1:]

parts = []
if not own:
    with open(portada, encoding="utf-8") as fh:
        cover = fh.read().replace("__TITULO__", title).replace("__SEMANA__", week)
    parts.append("```{=latex}\n" + cover.rstrip() + "\n```\n")
for path in files:
    with open(path, encoding="utf-8") as fh:
        parts.append(fh.read().rstrip() + "\n")
with open(os.path.join(build, "semana.md"), "w", encoding="utf-8") as out:
    out.write("\n\n".join(parts))
PY

# Header con el título de la semana.
TITLE="$TITLE" HEADER="$HEADER" BUILD="$BUILD" python3 - <<'PY'
import os

title = os.environ["TITLE"]
src = os.environ["HEADER"]
dst = os.path.join(os.environ["BUILD"], "header.tex")
with open(src, encoding="utf-8") as fh:
    text = fh.read()
old = "pdftitle={Guia de estudio: DevSecOps y AppSec}"
new = "pdftitle={" + title + "}"
with open(dst, "w", encoding="utf-8") as fh:
    fh.write(text.replace(old, new, 1))
PY

echo "Semana $WEEK · $TITLE"
echo "Fuentes: ${#FILES[@]} archivo(s) de $TEORIA"
for f in "${FILES[@]}"; do
  echo "  + ${f#$ROOT/}"
done

pandoc "$BUILD/semana.md" \
  -s -o "$BUILD/semana.tex" \
  -N --highlight-style=tango \
  -H "$BUILD/header.tex"

for _ in 1 2 3; do
  ( cd "$BUILD" && xelatex -interaction=nonstopmode semana.tex >/dev/null 2>&1 || true )
done

if [[ ! -f "$BUILD/semana.pdf" ]]; then
  echo "xelatex no generó el PDF. Últimas líneas del log:" >&2
  tail -40 "$BUILD/semana.log" >&2 || true
  exit 1
fi

mkdir -p "$ROOT/pdfs"
cp "$BUILD/semana.pdf" "$OUT"
PAGES="$(pdfinfo "$OUT" | awk '/^Pages:/{print $2}')"
echo "OK: ${OUT#$ROOT/} ($PAGES páginas)"

if [[ $REMOVE -eq 1 ]]; then
  echo "Eliminando fuentes .md de $TEORIA ..."
  find "$TEORIA" -type f -name '*.md' -delete
  find "$TEORIA" -mindepth 1 -type d -empty -delete
  echo "teoria/ queda vacía para la próxima semana."
fi
