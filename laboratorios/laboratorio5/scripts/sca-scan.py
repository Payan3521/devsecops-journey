#!/usr/bin/env python3
"""SCA portable basado en OSV.dev y, como respaldo, una base local mínima.

Lee las dependencias directas del pom.xml, consulta OSV y escribe un reporte
JSON. Si no hay red, aplica reglas locales para las dependencias del laboratorio.

Uso:
    python3 scripts/sca-scan.py --app-dir vulnerable --report evidencias/vulnerable/sca.json
    python3 scripts/sca-scan.py --app-dir fixed --report evidencias/fixed/sca.json --offline
"""

from __future__ import annotations

import argparse
import json
import re
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
NS = {"m": "http://maven.apache.org/POM/4.0.0"}
OSV_BATCH = "https://api.osv.dev/v1/querybatch"
OSV_VULN = "https://api.osv.dev/v1/vulns/"

# Respaldo determinista para ejecutar el laboratorio sin red.
KNOWN_VULNS = {
    ("org.apache.logging.log4j", "log4j-core", "2.14.1"): [
        {
            "id": "CVE-2021-44228",
            "severity": "CRITICAL",
            "cvss": "10.0",
            "cwe": "CWE-502",
            "title": "Log4Shell: ejecución remota de código vía JNDI lookup",
        },
        {
            "id": "CVE-2021-45046",
            "severity": "CRITICAL",
            "cvss": "9.0",
            "cwe": "CWE-502",
            "title": "Log4Shell: bypass parcial de la mitigación inicial",
        },
    ]
}


def read_dependencies(pom_path: Path) -> list[dict]:
    tree = ET.parse(pom_path)
    root = tree.getroot()
    dependencies = []
    for dep in root.findall(".//m:dependency", NS):
        group = (dep.findtext("m:groupId", default="", namespaces=NS) or "").strip()
        artifact = (dep.findtext("m:artifactId", default="", namespaces=NS) or "").strip()
        version = (dep.findtext("m:version", default="", namespaces=NS) or "").strip()
        if group and artifact and version and "${" not in version:
            dependencies.append(
                {"group": group, "artifact": artifact, "version": version,
                 "coordinate": f"{group}:{artifact}"}
            )
    return dependencies


def post_json(url: str, payload: dict) -> dict:
    data = json.dumps(payload).encode("utf-8")
    request = urllib.request.Request(
        url, data=data, headers={"Content-Type": "application/json"}
    )
    with urllib.request.urlopen(request, timeout=20) as response:
        return json.load(response)


def get_json(url: str) -> dict:
    with urllib.request.urlopen(url, timeout=20) as response:
        return json.load(response)


def severity_from(vuln: dict) -> tuple[str, str]:
    database = vuln.get("database_specific", {}) or {}
    raw = str(database.get("severity", "")).upper()
    if raw in SEVERITIES:
        return raw, ""

    score = ""
    for item in vuln.get("severity", []) or []:
        candidate = str(item.get("score", ""))
        match = re.search(r"(\d+(?:\.\d+)?)$", candidate)
        if match:
            score = match.group(1)
            break
    try:
        value = float(score)
    except ValueError:
        return "MEDIUM", score
    if value >= 9.0:
        return "CRITICAL", score
    if value >= 7.0:
        return "HIGH", score
    if value >= 4.0:
        return "MEDIUM", score
    return "LOW", score


def cwes_from(vuln: dict) -> str:
    database = vuln.get("database_specific", {}) or {}
    cwes = list(database.get("cwe_ids") or [])
    for weakness in vuln.get("weaknesses", []) or []:
        for description in weakness.get("description", []) or []:
            if description.get("value"):
                cwes.append(description["value"])
    return ", ".join(sorted(set(cwes))) or "-"


def dependency_line(pom_text: str, artifact: str) -> int:
    pattern = re.compile(rf"<artifactId>\s*{re.escape(artifact)}\s*</artifactId>")
    for index, line in enumerate(pom_text.splitlines(), start=1):
        if pattern.search(line):
            return index
    return 1


def scan_online(dependencies: list[dict]) -> list[dict] | None:
    queries = [
        {"package": {"name": dep["coordinate"], "ecosystem": "Maven"},
         "version": dep["version"]}
        for dep in dependencies
    ]
    try:
        batch = post_json(OSV_BATCH, {"queries": queries})
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
        print(f"SCA: OSV no disponible ({exc}); se usa la base local.")
        return None

    findings: list[dict] = []
    cache: dict[str, dict] = {}
    for dep, result in zip(dependencies, batch.get("results", [])):
        for reference in result.get("vulns", []) or []:
            vuln_id = reference.get("id", "")
            if vuln_id not in cache:
                try:
                    cache[vuln_id] = get_json(OSV_VULN + vuln_id)
                except (urllib.error.URLError, TimeoutError, OSError, ValueError):
                    cache[vuln_id] = {"id": vuln_id}
            vuln = cache[vuln_id]
            severity, cvss = severity_from(vuln)
            aliases = vuln.get("aliases", []) or []
            cves = [alias for alias in aliases if alias.startswith("CVE-")]
            if vuln_id.startswith("CVE-"):
                cves.insert(0, vuln_id)
            findings.append({
                "dependency": dep["coordinate"],
                "version": dep["version"],
                "vulnerability": vuln_id,
                "cve": ", ".join(dict.fromkeys(cves)) or "-",
                "severity": severity,
                "cvss": cvss,
                "cwe": cwes_from(vuln),
                "title": (vuln.get("summary") or vuln_id).replace("\n", " ")[:160],
            })
    return findings


def scan_offline(dependencies: list[dict]) -> list[dict]:
    findings: list[dict] = []
    for dep in dependencies:
        for item in KNOWN_VULNS.get((dep["group"], dep["artifact"], dep["version"]), []):
            findings.append({
                "dependency": dep["coordinate"],
                "version": dep["version"],
                "vulnerability": item["id"],
                "cve": item["id"],
                "severity": item["severity"],
                "cvss": item["cvss"],
                "cwe": item["cwe"],
                "title": item["title"],
            })
    return findings


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--app-dir", required=True, help="Directorio con pom.xml")
    parser.add_argument("--report", required=True, help="Ruta del reporte JSON")
    parser.add_argument("--offline", action="store_true", help="No consultar OSV.dev")
    args = parser.parse_args()

    app_dir = Path(args.app_dir).resolve()
    pom_path = app_dir / "pom.xml"
    dependencies = read_dependencies(pom_path)

    findings = None if args.offline else scan_online(dependencies)
    online = findings is not None
    if findings is None:
        findings = scan_offline(dependencies)

    pom_text = pom_path.read_text(encoding="utf-8")
    for index, item in enumerate(findings, start=1):
        item["id"] = f"SCA-{index:03d}"
        item["file"] = "pom.xml"
        item["line"] = dependency_line(pom_text, item["dependency"].split(":", 1)[1])
        item["remediation"] = (
            f"Actualizar {item['dependency']} a una versión corregida y volver a ejecutar SCA."
        )

    counts = Counter(f["severity"] for f in findings)
    report = {
        "scanner": "sca",
        "tool": "sca-scan.py (OSV.dev + base local)",
        "target": app_dir.name,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "online": online,
        "dependencies": dependencies,
        "summary": {
            "total": len(findings),
            "by_severity": {severity: counts.get(severity, 0) for severity in SEVERITIES},
        },
        "findings": findings,
    }

    report_path = Path(args.report)
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    print(f"SCA: {len(dependencies)} dependencias, {len(findings)} hallazgos "
          f"({'OSV' if online else 'offline'}) -> {report_path}")
    for item in findings:
        print(f"  [{item['severity']}] {item['dependency']} {item['version']} -> {item['vulnerability']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
