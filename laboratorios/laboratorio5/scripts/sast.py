#!/usr/bin/env python3
"""SAST portable: reglas de patrones para el código del Laboratorio 5.

No sustituye a Semgrep/CodeQL; sirve para que el pipeline sea ejecutable sin
instalar herramientas externas. Escribe un reporte JSON con hallazgos.

Uso:
    python3 scripts/sast.py --target vulnerable --report evidencias/vulnerable/sast.json
"""

from __future__ import annotations

import argparse
import json
import re
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]

RULES = [
    {
        "id": "SAST-JAVA-001",
        "pattern": re.compile(r"Runtime\.getRuntime\(\)\.exec\s*\("),
        "severity": "HIGH",
        "cwe": "CWE-78",
        "title": "Ejecución de comandos del sistema con entrada no validada",
        "remediation": "Evitar el shell; usar ProcessBuilder con lista de argumentos y validar/allowlist.",
    },
    {
        "id": "SAST-JAVA-002",
        "pattern": re.compile(r"SELECT[^\n]*\+\s*[A-Za-z_][A-Za-z0-9_]*"),
        "severity": "HIGH",
        "cwe": "CWE-89",
        "title": "Consulta SQL construida por concatenación",
        "remediation": "Usar PreparedStatement y parámetros enlazados; nunca concatenar entrada.",
    },
    {
        "id": "SAST-JAVA-003",
        "pattern": re.compile(r"\bnew\s+Random\s*\("),
        "severity": "MEDIUM",
        "cwe": "CWE-330",
        "title": "Generador pseudoaleatorio no criptográfico",
        "remediation": "Usar java.security.SecureRandom para tokens y valores sensibles.",
    },
    {
        "id": "SAST-JAVA-004",
        "pattern": re.compile(r"\.printStackTrace\s*\("),
        "severity": "MEDIUM",
        "cwe": "CWE-209",
        "title": "Traza de excepción expuesta o registrada sin control",
        "remediation": "Registrar un mensaje genérico y devolver un error sin detalles internos.",
    },
    {
        "id": "SAST-JAVA-005",
        "pattern": re.compile(r"MessageDigest\.getInstance\s*\(\s*\"(?:MD5|SHA-1)\""),
        "severity": "MEDIUM",
        "cwe": "CWE-327",
        "title": "Algoritmo criptográfico débil",
        "remediation": "Usar SHA-256 o superior; para contraseñas, bcrypt/argon2.",
    },
]

SKIP_DIRS = {".git", "target", "evidencias", "node_modules"}


def scan_file(path: Path, root: Path) -> list[dict]:
    findings: list[dict] = []
    try:
        lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return findings

    for lineno, line in enumerate(lines, start=1):
        for rule in RULES:
            if rule["pattern"].search(line):
                findings.append(
                    {
                        "id": rule["id"],
                        "severity": rule["severity"],
                        "cwe": rule["cwe"],
                        "title": rule["title"],
                        "file": str(path.relative_to(root)),
                        "line": lineno,
                        "evidence": line.strip()[:160],
                        "remediation": rule["remediation"],
                    }
                )
    return findings


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--target", required=True, help="Directorio de la aplicación")
    parser.add_argument("--report", required=True, help="Ruta del reporte JSON")
    args = parser.parse_args()

    root = Path(args.target).resolve()
    files = [
        path
        for path in root.rglob("*.java")
        if not any(part in SKIP_DIRS for part in path.relative_to(root).parts)
    ]

    findings: list[dict] = []
    for path in sorted(files):
        findings.extend(scan_file(path, root))

    for index, finding in enumerate(findings, start=1):
        finding["finding_id"] = f"SAST-{index:03d}"

    counts = Counter(f["severity"] for f in findings)
    report = {
        "scanner": "sast",
        "tool": "sast.py (reglas de patrones)",
        "target": root.name,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "files_scanned": len(files),
        "summary": {
            "total": len(findings),
            "by_severity": {severity: counts.get(severity, 0) for severity in SEVERITIES},
        },
        "findings": findings,
    }

    report_path = Path(args.report)
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    print(f"SAST: {len(files)} archivos, {len(findings)} hallazgos -> {report_path}")
    for finding in findings:
        print(f"  [{finding['severity']}] {finding['id']} {finding['file']}:{finding['line']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
