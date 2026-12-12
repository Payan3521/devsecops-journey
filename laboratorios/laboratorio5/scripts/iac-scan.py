#!/usr/bin/env python3
"""IaC scanning portable para Dockerfile y manifiestos Kubernetes.

Reglas mínimas alineadas con CIS Docker Benchmark y Pod Security Standards.
No requiere trivy/checkov/kubesec.

Uso:
    python3 scripts/iac-scan.py --target vulnerable --report evidencias/vulnerable/iac-scan.json
"""

from __future__ import annotations

import argparse
import json
import re
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
SKIP_DIRS = {".git", "target", "evidencias", "node_modules"}


def finding(rule: str, severity: str, cwe: str, title: str, path: Path, root: Path,
            line: int, remediation: str) -> dict:
    return {
        "rule": rule,
        "severity": severity,
        "cwe": cwe,
        "title": title,
        "file": str(path.relative_to(root)),
        "line": line,
        "remediation": remediation,
    }


def scan_dockerfile(path: Path, root: Path) -> list[dict]:
    lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    findings: list[dict] = []

    from_lines = [(i + 1, line) for i, line in enumerate(lines)
                  if re.match(r"^\s*FROM\s+", line, re.IGNORECASE)]
    for lineno, line in from_lines:
        tokens = [token for token in line.split() if not token.startswith("--")]
        image = tokens[1] if len(tokens) > 1 else ""
        if not image or "@" in image:
            continue
        last_part = image.rsplit("/", 1)[-1]
        tag = last_part.split(":", 1)[1] if ":" in last_part else ""
        if not tag or tag == "latest":
            findings.append(finding(
                "IAC-DOCKER-001", "HIGH", "CWE-1104",
                "Imagen base sin versión fija o usando :latest",
                path, root, lineno,
                "Fijar una versión inmutable (idealmente por digest) y actualizarla con revisión.",
            ))

    user_lines = [(i + 1, line) for i, line in enumerate(lines)
                  if re.match(r"^\s*USER\s+", line, re.IGNORECASE)]
    if not user_lines:
        findings.append(finding(
            "IAC-DOCKER-002", "HIGH", "CWE-250",
            "El contenedor no define un usuario sin privilegios",
            path, root, 1,
            "Crear un usuario no root y declararlo con USER.",
        ))
    else:
        for lineno, line in user_lines:
            if re.match(r"^\s*USER\s+(root|0)\s*$", line, re.IGNORECASE):
                findings.append(finding(
                    "IAC-DOCKER-003", "HIGH", "CWE-250",
                    "El contenedor se ejecuta como root",
                    path, root, lineno,
                    "Usar USER app (UID no 0) y aplicar el principio de menor privilegio.",
                ))

    for lineno, line in enumerate(lines, start=1):
        if re.match(r"^\s*ADD\s+", line, re.IGNORECASE):
            findings.append(finding(
                "IAC-DOCKER-004", "MEDIUM", "CWE-16",
                "Uso de ADD en lugar de COPY",
                path, root, lineno,
                "Usar COPY; ADD solo si se necesita descomprimir o descargar URLs.",
            ))

    if not any(re.match(r"^\s*HEALTHCHECK\s+", line, re.IGNORECASE) for line in lines):
        findings.append(finding(
            "IAC-DOCKER-005", "LOW", "CWE-693",
            "Dockerfile sin HEALTHCHECK",
            path, root, 1,
            "Definir HEALTHCHECK para que el orquestador detecte fallos.",
        ))

    return findings


def first_line(lines: list[str], pattern: str) -> int:
    regex = re.compile(pattern, re.IGNORECASE)
    for index, line in enumerate(lines, start=1):
        if regex.search(line):
            return index
    return 1


def scan_yaml(path: Path, root: Path) -> list[dict]:
    lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    text = "\n".join(lines)
    findings: list[dict] = []

    for index, line in enumerate(lines, start=1):
        match = re.match(r"^\s*image:\s*(\S+)", line)
        if match:
            image = match.group(1).strip("\"'")
            last_part = image.rsplit("/", 1)[-1]
            tag = last_part.split(":", 1)[1] if ":" in last_part else ""
            if not tag or tag == "latest":
                findings.append(finding(
                    "IAC-K8S-001", "HIGH", "CWE-1104",
                    "Imagen de contenedor sin versión fija o usando :latest",
                    path, root, index,
                    "Fijar una versión inmutable de la imagen.",
                ))

    if re.search(r"(?im)^\s*privileged:\s*true\s*$", text):
        findings.append(finding(
            "IAC-K8S-002", "CRITICAL", "CWE-250",
            "Contenedor privilegiado",
            path, root, first_line(lines, r"^\s*privileged:\s*true"),
            "Deshabilitar privileged y eliminar capabilities innecesarias.",
        ))

    if re.search(r"(?im)^\s*hostNetwork:\s*true\s*$", text):
        findings.append(finding(
            "IAC-K8S-003", "HIGH", "CWE-284",
            "Pod con hostNetwork habilitado",
            path, root, first_line(lines, r"^\s*hostNetwork:\s*true"),
            "Usar la red del cluster y Services; evitar hostNetwork.",
        ))

    if not re.search(r"(?im)^\s*runAsNonRoot:\s*true\s*$", text):
        findings.append(finding(
            "IAC-K8S-004", "MEDIUM", "CWE-250",
            "No se exige runAsNonRoot",
            path, root, 1,
            "Definir securityContext.runAsNonRoot: true y un UID no root.",
        ))

    if not re.search(r"(?im)^\s*readOnlyRootFilesystem:\s*true\s*$", text):
        findings.append(finding(
            "IAC-K8S-005", "LOW", "CWE-732",
            "Sistema de archivos raíz escribible",
            path, root, 1,
            "Definir readOnlyRootFilesystem: true y montar volúmenes escribibles solo si hacen falta.",
        ))

    if not re.search(r"(?im)^\s*resources:\s*$", text):
        findings.append(finding(
            "IAC-K8S-006", "LOW", "CWE-770",
            "Contenedor sin requests/limits de recursos",
            path, root, 1,
            "Definir requests y limits de CPU/memoria.",
        ))

    return findings


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--target", required=True, help="Directorio de la aplicación/IaC")
    parser.add_argument("--report", required=True, help="Ruta del reporte JSON")
    args = parser.parse_args()

    root = Path(args.target).resolve()
    findings: list[dict] = []
    files_scanned = 0

    for path in sorted(root.rglob("*")):
        if not path.is_file() or any(part in SKIP_DIRS for part in path.relative_to(root).parts):
            continue
        if path.name.lower().startswith("dockerfile"):
            files_scanned += 1
            findings.extend(scan_dockerfile(path, root))
        elif path.suffix.lower() in {".yaml", ".yml"}:
            text = path.read_text(encoding="utf-8", errors="ignore")
            if re.search(r"(?im)^\s*kind:\s*(Deployment|Pod|DaemonSet|StatefulSet)\s*$", text):
                files_scanned += 1
                findings.extend(scan_yaml(path, root))

    for index, item in enumerate(findings, start=1):
        item["finding_id"] = f"IAC-{index:03d}"

    counts = Counter(f["severity"] for f in findings)
    report = {
        "scanner": "iac-scan",
        "tool": "iac-scan.py (reglas Dockerfile/Kubernetes)",
        "target": root.name,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "files_scanned": files_scanned,
        "summary": {
            "total": len(findings),
            "by_severity": {severity: counts.get(severity, 0) for severity in SEVERITIES},
        },
        "findings": findings,
    }

    report_path = Path(args.report)
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    print(f"IaC scan: {files_scanned} archivos, {len(findings)} hallazgos -> {report_path}")
    for item in findings:
        print(f"  [{item['severity']}] {item['file']}:{item['line']} {item['rule']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
