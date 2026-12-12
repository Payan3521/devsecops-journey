#!/usr/bin/env python3
"""Consulta OSV.dev usando un SBOM CycloneDX y muestra CVE, CVSS y CWE.

Uso:
    python3 scripts/osv-scan.py vulnerable/target/bom.json
    python3 scripts/osv-scan.py fixed/target/bom.json

Solo usa la biblioteca estándar de Python 3.
"""

import json
import sys
import urllib.request

OSV_BATCH = "https://api.osv.dev/v1/querybatch"
OSV_VULN = "https://api.osv.dev/v1/vulns/"


def post_json(url, payload):
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url, data=data, headers={"Content-Type": "application/json"}
    )
    with urllib.request.urlopen(req, timeout=60) as resp:
        return json.load(resp)


def get_json(url):
    with urllib.request.urlopen(url, timeout=60) as resp:
        return json.load(resp)


def components_from_bom(path):
    with open(path, encoding="utf-8") as fh:
        bom = json.load(fh)

    result = []
    for comp in bom.get("components", []):
        group = comp.get("group", "")
        name = comp.get("name", "")
        version = comp.get("version", "")
        if not name or not version:
            continue
        purl = comp.get("purl", "")
        if "pkg:maven/" in purl:
            coordinate = purl.split("pkg:maven/", 1)[1].split("@", 1)[0]
            group, name = coordinate.split("/", 1)
        elif not group:
            continue
        result.append((f"{group}:{name}", version))
    return result


def cvss_of(vuln):
    for sev in vuln.get("severity", []) or []:
        if sev.get("type", "").startswith("CVSS"):
            return sev.get("score", "")
    db = vuln.get("database_specific", {}) or {}
    return db.get("severity", "")


def cwes_of(vuln):
    db = vuln.get("database_specific", {}) or {}
    cwes = db.get("cwe_ids") or []
    if cwes:
        return ", ".join(cwes)
    for weakness in vuln.get("weaknesses", []) or []:
        for desc in weakness.get("description", []) or []:
            if desc.get("value"):
                cwes.append(desc["value"])
    return ", ".join(sorted(set(cwes))) or "-"


def main():
    if len(sys.argv) != 2:
        print(__doc__)
        return 2

    components = components_from_bom(sys.argv[1])
    if not components:
        print("No se encontraron componentes Maven en el SBOM.")
        return 1

    queries = [
        {"package": {"name": coord, "ecosystem": "Maven"}, "version": version}
        for coord, version in components
    ]
    batch = post_json(OSV_BATCH, {"queries": queries})

    rows = []
    for (coord, version), result in zip(components, batch.get("results", [])):
        for ref in result.get("vulns", []) or []:
            vuln = get_json(OSV_VULN + ref["id"])
            aliases = vuln.get("aliases", []) or []
            cves = [a for a in aliases if a.startswith("CVE-")]
            rows.append(
                {
                    "component": coord,
                    "version": version,
                    "osv": vuln.get("id", ref["id"]),
                    "cve": ", ".join(cves) or "-",
                    "cvss": cvss_of(vuln),
                    "cwe": cwes_of(vuln),
                    "summary": (vuln.get("summary") or "").replace("\n", " ")[:70],
                }
            )

    rows.sort(key=lambda r: (r["component"], r["cve"]))

    print(f"Componentes analizados: {len(components)}")
    print(f"Hallazgos: {len(rows)}\n")

    current = None
    for r in rows:
        if r["component"] != current:
            current = r["component"]
            print(f"== {r['component']} {r['version']}")
        print(f"  CVE:  {r['cve']}")
        print(f"  CWE:  {r['cwe']}")
        print(f"  CVSS: {r['cvss']}")
        if r["summary"]:
            print(f"  Resumen: {r['summary']}")
        print()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
