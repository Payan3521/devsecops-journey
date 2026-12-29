# devsecops-journey

Notas y laboratorios del recorrido DevSecOps.

## Teoría por semanas

Cada semana se estudia desde un PDF consolidado:

- [Semana 1 — Fundamentos de AppSec](pdfs/semana1.pdf)

El flujo es **Markdown → PDF → limpiar `teoria/`**:

1. Escribe los apuntes de la semana en `teoria/` (un `.md` por bloque; opcionalmente un `00-portada.md`).
2. Genera el PDF:

   ```bash
   ./scripts/build-pdf.sh 2 "Redes y Linux"
   ```

3. Revisa `pdfs/semana2.pdf`.
4. Cuando esté validado, borra las fuentes y deja `teoria/` limpia:

   ```bash
   ./scripts/build-pdf.sh 2 "Redes y Linux" --remove-sources
   ```

El script toma todos los `.md` de `teoria/` en orden alfabético, aplica la
plantilla de `scripts/header.tex`, añade una portada automática
(`scripts/portada.tex`) si la semana no trae la suya y compila con
`pandoc` + `xelatex`. Requiere `pandoc`, TeX Live con `xelatex` y `poppler`.

## Laboratorios

1. [Laboratorio 1 — Fundamentos de AppSec: auditoría de un login](laboratorios/laboratorio1/README.md)
2. [Laboratorio 2 — Dependencias y cadena de suministro](laboratorios/laboratorio2/README.md)
3. [Laboratorio 3 — Modelado de amenazas y detección](laboratorios/laboratorio3/README.md)
4. [Laboratorio 4 — Calidad, recursos y DoS](laboratorios/laboratorio4/README.md)
5. [Laboratorio 5 — Pipeline DevSecOps](laboratorios/laboratorio5/README.md)

[Roadmap y matriz de cobertura](laboratorios/ROADMAP.md)

## Cómo estudiar este repositorio

1. Lee la teoría del bloque que vas a estudiar.
2. Abre el laboratorio correspondiente y lee su `README.md`.
3. Estudia los artefactos en orden: auditoría → plan → código `vulnerable/` → `fixed/` → tests/evidencias.
4. Reconstruye el razonamiento sin mirar la solución: ¿qué evidencia llevó a cada hallazgo?
5. Cuando domines los 5, pide los laboratorios de evaluación (nuevos, sin solución).
