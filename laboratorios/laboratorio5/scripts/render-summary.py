#!/usr/bin/env python3
"""Genera evidencias/resumen.md a partir de los reportes JSON del pipeline."""

from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

SCANNERS = [
    ("build-test", "build-test"),
    ("sast", "SAST"),
    ("sca", "SCA"),
    ("secret-scan", "Secret scan"),
    ("iac-scan", "IaC"),
    ("dast", "DAST"),
]


def load(path: Path) -> dict:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}


def cell(value: object) -> str:
    return str(value if value is not None else "-").replace("|", "\\|")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--evidencias", required=True)
    args = parser.parse_args()

    root = Path(args.evidencias).resolve()
    lines = [
        "# Evidencias del pipeline DevSecOps — Laboratorio 5",
        "",
        f"Generado: `{datetime.now(timezone.utc).isoformat()}`",
        "",
        "Ejecución local con `scripts/run-pipeline-local.sh all`. "
        "La versión vulnerable debe fallar el quality gate; la corregida debe pasarlo.",
        "",
        "## Resultado del quality gate",
        "",
        "| Target | Resultado | Umbral | Hallazgos | Bloqueantes | CRITICAL | HIGH | MEDIUM | LOW |",
        "|---|---|---|---:|---:|---:|---:|---:|---:|",
    ]

    events: dict[str, dict] = {}
    for target in ("vulnerable", "fixed"):
        target_dir = root / target
        gate = load(target_dir / "quality-gate.json")
        events[target] = gate
        severity = gate.get("by_severity", {})
        result = "PASS" if gate.get("passed") else "FAIL"
        lines.append(
            f"| {target} | **{result}** | {cell(gate.get('threshold'))} | "
            f"{gate.get('total_findings', 0)} | {gate.get('blocking_findings_count', 0)} | "
            f"{severity.get('CRITICAL', 0)} | {severity.get('HIGH', 0)} | "
            f"{severity.get('MEDIUM', 0)} | {severity.get('LOW', 0)} |"
        )

    lines.extend([
        "",
        "## Hallazgos por etapa",
        "",
        "| Target | Build/test | SAST | SCA | Secret scan | IaC | DAST |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ])
    for target in ("vulnerable", "fixed"):
        target_dir = root / target
        row = [target]
        for scanner, _ in SCANNERS:
            if scanner == "build-test":
                data = load(target_dir / "build-test.json")
                row.append(data.get("status", "-"))
            else:
                data = load(target_dir / f"{scanner}.json")
                row.append(str(len(data.get("findings") or [])))
        lines.append("| " + " | ".join(row) + " |")

    for target in ("vulnerable", "fixed"):
        lines.extend([
            "",
            f"## Detalle: {target}",
            "",
        ])
        for scanner, label in SCANNERS:
            if scanner == "build-test":
                continue
            data = load(root / target / f"{scanner}.json")
            findings = data.get("findings") or []
            if not findings:
                lines.append(f"- **{label}**: sin hallazgos.")
                continue
            lines.extend([
                f"### {label} ({len(findings)})",
                "",
                "| Severidad | Regla / ID | Archivo | Título |",
                "|---|---|---|---|",
            ])
            for item in findings:
                location = item.get("file") or "-"
                if item.get("line"):
                    location += f":{item['line']}"
                rule = item.get("rule") or item.get("id") or item.get("vulnerability") or "-"
                title = cell(item.get("title") or item.get("vulnerability") or "")
                lines.append(
                    f"| {cell(item.get('severity'))} | {cell(rule)} | "
                    f"{cell(location)} | {title} |"
                )
            lines.append("")

    lines.append("")
    lines.extend([
        "## Reproducir",
        "",
        "```bash",
        "cd laboratorios/laboratorio5",
        "./scripts/run-pipeline-local.sh vulnerable   # gate FAIL esperado",
        "./scripts/run-pipeline-local.sh fixed        # gate PASS esperado",
        "./scripts/run-pipeline-local.sh all          # regenera este resumen",
        "```",
        "",
        "Los reportes completos están en `evidencias/vulnerable/` y `evidencias/fixed/`.",
        "",
    ])

    output = root / "resumen.md"
    output.write_text("\n".join(lines), encoding="utf-8")
    print(f"Resumen generado: {output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
