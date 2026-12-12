#!/usr/bin/env python3
"""Secret scanning portable basado en reglas (sin gitleaks/trufflehog).

Detecta tokens, claves y contraseñas hardcodeadas en código, propiedades,
Dockerfiles y manifiestos. Enmascara el valor en el reporte.

Uso:
    python3 scripts/secret-scan.py --target vulnerable --report evidencias/vulnerable/secret-scan.json
"""

from __future__ import annotations

import argparse
import json
import re
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
RANK = {severity: index for index, severity in enumerate(SEVERITIES)}

PATTERNS = [
    {
        "rule": "SECRET-GITHUB-TOKEN",
        "regex": re.compile(r"ghp_[A-Za-z0-9]{30,}"),
        "severity": "CRITICAL",
        "cwe": "CWE-798",
        "title": "Token de GitHub hardcodeado",
    },
    {
        "rule": "SECRET-AWS-ACCESS-KEY",
        "regex": re.compile(r"AKIA[0-9A-Z]{16}"),
        "severity": "CRITICAL",
        "cwe": "CWE-798",
        "title": "Access key de AWS hardcodeada",
    },
    {
        "rule": "SECRET-PRIVATE-KEY",
        "regex": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
        "severity": "HIGH",
        "cwe": "CWE-321",
        "title": "Clave privada en el repositorio",
    },
    {
        "rule": "SECRET-HARDCODED-CREDENTIAL",
        "regex": re.compile(
            r"(?i)(?:^|[._\s-])(password|passwd|pwd|api[_-]?key|token|secret)"
            r"\s*[=:]\s*([^\s#;]{6,})"
        ),
        "severity": "HIGH",
        "cwe": "CWE-798",
        "title": "Credencial hardcodeada",
        "value_group": 2,
    },
]

YAML_ENV_NAME = re.compile(
    r"(?i)^\s*-?\s*name:\s*([A-Z0-9_]*(?:PASSWORD|TOKEN|SECRET|API_KEY)[A-Z0-9_]*)\s*$"
)
YAML_VALUE = re.compile(r"^\s*value:\s*(.+?)\s*$")
SCAN_SUFFIXES = {
    ".java", ".properties", ".yaml", ".yml", ".xml", ".tf", ".sh",
    ".env", ".txt", ".conf", ".json",
}
SKIP_DIRS = {".git", "target", "evidencias", "node_modules"}


def is_placeholder(value: str) -> bool:
    cleaned = value.strip().strip("\"'").strip()
    lowered = cleaned.lower()
    if cleaned.startswith(("${", "$", "{{", "<", "%")):
        return True
    markers = ("changeme", "redacted", "placeholder", "your_", "xxx", "****", "<", "todo")
    return any(marker in lowered for marker in markers)


def mask(value: str) -> str:
    cleaned = value.strip().strip("\"'")
    if len(cleaned) <= 6:
        return "***"
    return f"{cleaned[:4]}...{cleaned[-2:]}"


def line_finding(path: Path, root: Path, lineno: int, rule: dict, value: str) -> dict:
    return {
        "rule": rule["rule"],
        "severity": rule["severity"],
        "cwe": rule["cwe"],
        "title": rule["title"],
        "file": str(path.relative_to(root)),
        "line": lineno,
        "evidence": mask(value),
        "remediation": "Rotar el secreto, eliminarlo del historial y cargarlo desde variables/gestor de secretos.",
    }


def scan_file(path: Path, root: Path) -> list[dict]:
    try:
        lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return []

    findings: list[dict] = []
    direct: dict[int, tuple[dict, str]] = {}

    for index, line in enumerate(lines):
        candidates: list[tuple[int, dict, str]] = []
        for rule in PATTERNS:
            for match in rule["regex"].finditer(line):
                value = match.group(rule.get("value_group", 0))
                if is_placeholder(value):
                    continue
                candidates.append((RANK[rule["severity"]], rule, value))
        if candidates:
            candidates.sort(key=lambda item: item[0])
            _, rule, value = candidates[0]
            direct[index + 1] = (rule, value)

    for lineno, (rule, value) in direct.items():
        findings.append(line_finding(path, root, lineno, rule, value))

    # YAML: detectar "name: DB_PASSWORD" seguido de "value: <literal>".
    for index, line in enumerate(lines):
        env_match = YAML_ENV_NAME.match(line)
        if not env_match or index + 1 >= len(lines):
            continue
        value_match = YAML_VALUE.match(lines[index + 1])
        target_line = index + 2
        if (value_match and target_line not in direct
                and not is_placeholder(value_match.group(1))):
            rule = {
                "rule": "SECRET-YAML-PLAINTEXT",
                "severity": "HIGH",
                "cwe": "CWE-798",
                "title": "Secreto en texto plano en manifiesto YAML",
            }
            findings.append(line_finding(path, root, target_line, rule, value_match.group(1)))

    findings.sort(key=lambda item: item["line"])
    return findings


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--target", required=True, help="Directorio a escanear")
    parser.add_argument("--report", required=True, help="Ruta del reporte JSON")
    args = parser.parse_args()

    root = Path(args.target).resolve()
    files = []
    for path in root.rglob("*"):
        if not path.is_file() or any(part in SKIP_DIRS for part in path.relative_to(root).parts):
            continue
        if path.name == "Dockerfile" or path.suffix.lower() in SCAN_SUFFIXES:
            files.append(path)

    findings: list[dict] = []
    for path in sorted(files):
        findings.extend(scan_file(path, root))

    for index, finding in enumerate(findings, start=1):
        finding["finding_id"] = f"SECRET-{index:03d}"

    counts = Counter(f["severity"] for f in findings)
    report = {
        "scanner": "secret-scan",
        "tool": "secret-scan.py (reglas regex)",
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

    print(f"Secret scan: {len(files)} archivos, {len(findings)} hallazgos -> {report_path}")
    for finding in findings:
        print(f"  [{finding['severity']}] {finding['file']}:{finding['line']} {finding['rule']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
