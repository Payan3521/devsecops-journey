#!/usr/bin/env python3
"""Mini DAST portable para el Laboratorio 5.

Levanta la app Java, ejecuta comprobaciones HTTP básicas y genera un reporte
JSON. No usa OWASP ZAP; cubre cabeceras, XSS reflejado, manejo de errores y
exposición de endpoints sensibles.

Uso:
    python3 scripts/dast.py --app-dir vulnerable --report evidencias/vulnerable/dast.json
"""

from __future__ import annotations

import argparse
import http.client
import json
import socket
import subprocess
import time
import urllib.parse
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
MAIN_CLASS = "com.devsecops.lab5.App"


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def http_get(port: int, path: str, headers: dict | None = None) -> tuple[int, dict, str]:
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    connection.request("GET", path, headers=headers or {})
    response = connection.getresponse()
    body = response.read(65536).decode("utf-8", errors="replace")
    response_headers = {key.lower(): value for key, value in response.getheaders()}
    connection.close()
    return response.status, response_headers, body


def ensure_classes(app_dir: Path) -> Path:
    classes = app_dir / "target" / "classes"
    if (classes / "com" / "devsecops" / "lab5" / "App.class").exists():
        return classes
    sources = sorted((app_dir / "src" / "main" / "java").rglob("*.java"))
    if not sources:
        raise RuntimeError(f"No hay fuentes Java en {app_dir}")
    classes.mkdir(parents=True, exist_ok=True)
    command = ["javac", "--release", "17", "-d", str(classes), *map(str, sources)]
    result = subprocess.run(command, capture_output=True, text=True, timeout=120)
    if result.returncode != 0:
        raise RuntimeError(f"javac falló: {result.stderr.strip()}")
    return classes


def wait_until_ready(port: int, process: subprocess.Popen, timeout: float = 12.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if process.poll() is not None:
            stdout, stderr = process.communicate(timeout=2)
            raise RuntimeError(
                f"La app terminó antes de estar lista.\nstdout={stdout}\nstderr={stderr}"
            )
        try:
            status, _, _ = http_get(port, "/health")
            if status == 200:
                return
        except (ConnectionError, OSError):
            pass
        time.sleep(0.2)
    raise RuntimeError("Timeout esperando /health")


def add(findings: list[dict], rule: str, severity: str, title: str, cwe: str,
        evidence: str, remediation: str) -> None:
    findings.append({
        "rule": rule,
        "severity": severity,
        "title": title,
        "cwe": cwe,
        "evidence": evidence,
        "remediation": remediation,
    })


def run_checks(port: int) -> list[dict]:
    findings: list[dict] = []

    _, headers, _ = http_get(port, "/health")
    required = {
        "x-content-type-options": "nosniff",
        "x-frame-options": "DENY",
        "content-security-policy": None,
        "referrer-policy": None,
    }
    missing = []
    for header, expected in required.items():
        if header not in headers or (expected and expected.lower() not in headers[header].lower()):
            missing.append(header)
    if missing:
        add(findings, "DAST-HEADERS-001", "MEDIUM",
            "Faltan cabeceras de seguridad HTTP", "CWE-693",
            "Ausentes o débiles: " + ", ".join(missing),
            "Añadir CSP, X-Content-Type-Options, X-Frame-Options y Referrer-Policy.")

    payload = "<script>alert(1)</script>"
    status, _, body = http_get(port, "/search?q=" + urllib.parse.quote(payload))
    if status == 200 and payload in body:
        add(findings, "DAST-XSS-001", "HIGH",
            "Entrada reflejada sin escapar (XSS reflejado)", "CWE-79",
            f"GET /search devolvió el payload sin codificar: {payload}",
            "Escapar la salida según el contexto HTML y validar la entrada.")

    status, _, body = http_get(port, "/error")
    markers = ["java.lang.", "Exception", "at com.devsecops", "password="]
    if status >= 500 and any(marker in body for marker in markers):
        add(findings, "DAST-ERROR-001", "HIGH",
            "Manejo de errores verboso con detalles internos", "CWE-209",
            f"HTTP {status} y cuerpo con traza/detalles internos.",
            "Devolver un error genérico y registrar los detalles solo del lado servidor.")

    status, _, body = http_get(port, "/admin")
    if status == 200 and "administraci" in body.lower():
        add(findings, "DAST-AUTH-001", "HIGH",
            "Endpoint de administración sin autenticación", "CWE-306",
            "GET /admin respondió 200 sin credenciales.",
            "Exigir autenticación y autorización; devolver 401/403 por defecto.")

    status, _, body = http_get(port, "/debug")
    if status == 200 and ("API_TOKEN=" in body or "DB_PASSWORD=" in body):
        add(findings, "DAST-DEBUG-001", "CRITICAL",
            "Endpoint de depuración expone secretos", "CWE-200",
            "GET /debug respondió 200 con tokens/credenciales.",
            "Eliminar el endpoint en producción y restringir diagnósticos.")

    return findings


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--app-dir", required=True, help="Directorio de la app Java")
    parser.add_argument("--report", required=True, help="Ruta del reporte JSON")
    args = parser.parse_args()

    app_dir = Path(args.app_dir).resolve()
    classes = ensure_classes(app_dir)
    port = free_port()
    process = subprocess.Popen(
        ["java", "-cp", str(classes), MAIN_CLASS, "--port", str(port)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )

    findings: list[dict] = []
    error = None
    try:
        wait_until_ready(port, process)
        findings = run_checks(port)
    except Exception as exc:  # noqa: BLE001 - se reporta el fallo del escáner
        error = str(exc)
    finally:
        process.terminate()
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=3)

    for index, item in enumerate(findings, start=1):
        item["id"] = f"DAST-{index:03d}"
    counts = Counter(f["severity"] for f in findings)
    report = {
        "scanner": "dast",
        "tool": "dast.py (mini DAST portable)",
        "target": app_dir.name,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "target_url": f"http://127.0.0.1:{port}",
        "status": "ERROR" if error else "OK",
        "error": error,
        "summary": {
            "total": len(findings),
            "by_severity": {severity: counts.get(severity, 0) for severity in SEVERITIES},
        },
        "findings": findings,
    }

    report_path = Path(args.report)
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    if error:
        print(f"DAST: error -> {error}")
        return 2
    print(f"DAST: {len(findings)} hallazgos -> {report_path}")
    for item in findings:
        print(f"  [{item['severity']}] {item['rule']} {item['title']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
