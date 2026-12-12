#!/usr/bin/env python3
"""Quality gate: falla el pipeline si existen hallazgos sobre el umbral.

Lee todos los reportes JSON del directorio, agrega hallazgos y compara su
severidad con el umbral. Escribe quality-gate.json y quality-gate.md.

Uso:
    python3 scripts/quality-gate.py --reports-dir evidencias/vulnerable --threshold HIGH
"""

from __future__ import annotations

import argparse
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

LEVELS = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
RANK = {level: index + 1 for index, level in enumerate(LEVELS)}


def severity_rank(severity: str) -> int:
    return RANK.get(str(severity).upper(), 0)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--reports-dir", required=True)
    parser.add_argument("--threshold", default="HIGH", choices=LEVELS)
    parser.add_argument("--report", help="Ruta del JSON de salida")
    parser.add_argument("--markdown", help="Ruta del resumen Markdown")
    args = parser.parse_args()

    reports_dir = Path(args.reports_dir).resolve()
    report_path = Path(args.report) if args.report else reports_dir / "quality-gate.json"
    markdown_path = Path(args.markdown) if args.markdown else report_path.with_suffix(".md")
    threshold_rank = RANK[args.threshold]

    reports = []
    all_findings = []
    for path in sorted(reports_dir.glob("*.json")):
        if path.name.startswith("quality-gate"):
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            print(f"Quality gate: ignorando {path.name}: {exc}")
            continue
        if not isinstance(data, dict) or "findings" not in data:
            continue
        scanner = data.get("scanner", path.stem)
        reports.append({"file": path.name, "scanner": scanner,
                        "total": len(data.get("findings") or [])})
        status = str(data.get("status", "OK")).upper()
        if status in {"FAIL", "ERROR"}:
            all_findings.append({
                "id": f"GATE-{scanner.upper()}",
                "severity": "CRITICAL",
                "rule": "GATE-STAGE-FAILED",
                "title": f"La etapa {scanner} terminó en estado {status}",
                "file": path.name,
                "scanner": scanner,
            })
        for finding in data.get("findings") or []:
            item = dict(finding)
            item["scanner"] = scanner
            all_findings.append(item)

    counts = Counter(str(item.get("severity", "UNKNOWN")).upper() for item in all_findings)
    blocking = [
        item for item in all_findings
        if severity_rank(item.get("severity", "")) >= threshold_rank
    ]
    blocking.sort(
        key=lambda item: (-severity_rank(item.get("severity", "")),
                          item.get("scanner", ""), item.get("id", ""))
    )
    passed = bool(reports) and not blocking
    reason = "sin hallazgos sobre el umbral" if passed else (
        "no hay reportes para evaluar" if not reports
        else f"{len(blocking)} hallazgo(s) >= {args.threshold}"
    )

    result = {
        "scanner": "quality-gate",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "threshold": args.threshold,
        "passed": passed,
        "reason": reason,
        "reports_evaluated": reports,
        "total_findings": len(all_findings),
        "blocking_findings_count": len(blocking),
        "by_severity": {level: counts.get(level, 0) for level in LEVELS},
        "blocking_findings": [
            {
                "id": item.get("id") or item.get("finding_id"),
                "severity": item.get("severity"),
                "scanner": item.get("scanner"),
                "rule": item.get("rule"),
                "title": item.get("title"),
                "file": item.get("file"),
                "line": item.get("line"),
            }
            for item in blocking
        ],
    }

    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    lines = [
        f"# Quality gate — {'PASS' if passed else 'FAIL'}",
        "",
        f"- Umbral: **{args.threshold}**",
        f"- Hallazgos totales: **{len(all_findings)}**",
        f"- Hallazgos bloqueantes: **{len(blocking)}**",
        f"- Resultado: **{'PASA' if passed else 'FALLA'}** ({reason})",
        f"- Reportes evaluados: {len(reports)}",
        "",
        "| Severidad | Total |",
        "|---|---:|",
    ]
    for level in reversed(LEVELS):
        lines.append(f"| {level} | {counts.get(level, 0)} |")

    if blocking:
        lines.extend([
            "",
            "## Hallazgos bloqueantes",
            "",
            "| Severidad | Scanner | Regla | Archivo | Título |",
            "|---|---|---|---|---|",
        ])
        for item in blocking:
            location = item.get("file") or "-"
            if item.get("line"):
                location += f":{item['line']}"
            title = str(item.get("title") or "").replace("|", "\\|")[:100]
            lines.append(
                f"| {item.get('severity')} | {item.get('scanner')} | "
                f"{item.get('rule') or item.get('id') or '-'} | {location} | {title} |"
            )

    markdown_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    print(f"Quality gate: {'PASS' if passed else 'FAIL'} — {reason}")
    print(f"  Reportes: {len(reports)}, hallazgos: {len(all_findings)}, "
          f"bloqueantes >= {args.threshold}: {len(blocking)}")
    print(f"  Evidencia: {report_path} / {markdown_path}")
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
