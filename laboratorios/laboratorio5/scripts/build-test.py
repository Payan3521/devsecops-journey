#!/usr/bin/env python3
"""Build + smoke test portable (Maven y, si no está, javac).

Uso:
    python3 scripts/build-test.py --app-dir vulnerable --report evidencias/vulnerable/build-test.json
"""

from __future__ import annotations

import argparse
import json
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path


def run(command: list[str], cwd: Path, timeout: int = 180) -> tuple[int, str]:
    result = subprocess.run(command, cwd=cwd, capture_output=True, text=True, timeout=timeout)
    output = (result.stdout + result.stderr).strip()
    return result.returncode, output


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--app-dir", required=True)
    parser.add_argument("--report", required=True)
    args = parser.parse_args()

    app_dir = Path(args.app_dir).resolve()
    started = time.monotonic()
    checks = []

    build_cmd = ["mvn", "-q", "-f", str(app_dir / "pom.xml"), "-DskipTests", "package"]
    build_rc, build_output = run(build_cmd, app_dir)
    build_tool = "maven"
    if build_rc != 0:
        build_tool = "javac (fallback)"
        classes = app_dir / "target" / "classes"
        classes.mkdir(parents=True, exist_ok=True)
        sources = sorted((app_dir / "src" / "main" / "java").rglob("*.java"))
        build_rc, build_output = run(
            ["javac", "--release", "17", "-d", str(classes), *map(str, sources)], app_dir
        )
    checks.append({
        "name": "build",
        "tool": build_tool,
        "status": "PASS" if build_rc == 0 else "FAIL",
        "output": build_output[-2000:],
    })

    test_rc = 1
    test_output = "build falló; no se ejecutó el smoke test"
    if build_rc == 0:
        test_rc, test_output = run(
            ["java", "-cp", str(app_dir / "target" / "classes"),
             "com.devsecops.lab5.App", "--self-test"],
            app_dir,
            timeout=30,
        )
        if test_rc == 0 and "SELF_TEST_OK" not in test_output:
            test_rc = 1
            test_output += "\nNo se encontró SELF_TEST_OK"
    checks.append({
        "name": "smoke-test",
        "status": "PASS" if test_rc == 0 else "FAIL",
        "output": test_output[-2000:],
    })

    passed = build_rc == 0 and test_rc == 0
    report = {
        "scanner": "build-test",
        "tool": "build-test.py (Maven/javac + smoke test)",
        "target": app_dir.name,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "duration_s": round(time.monotonic() - started, 2),
        "status": "PASS" if passed else "FAIL",
        "summary": {"total": 0, "by_severity": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}},
        "checks": checks,
        "findings": [],
    }

    report_path = Path(args.report)
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    print(f"Build/test [{app_dir.name}]: {report['status']} en {report['duration_s']}s")
    for check in checks:
        print(f"  {check['name']}: {check['status']}")
    if not passed:
        print(build_output[-800:])
        print(test_output[-800:])
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
