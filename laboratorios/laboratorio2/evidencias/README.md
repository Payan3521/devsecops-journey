# Evidencias — Laboratorio 2

| Archivo | Qué demuestra |
|---|---|
| `baseline-tests-vulnerable.txt` | 2/2 tests en verde antes de tocar dependencias |
| `baseline-tests-fixed.txt` | 2/2 tests en verde después de actualizar |
| `dependency-tree-vulnerable.txt` | Versiones reales con CVEs (log4j 2.14.1, commons-text 1.9, etc.) |
| `dependency-tree-fixed.txt` | Versiones remediadas (log4j 2.26.1, commons-text 1.15.0, etc.) |
| `sbom-vulnerable.json` | SBOM CycloneDX del estado inicial |
| `sbom-fixed.json` | SBOM CycloneDX del estado corregido |
| `osv-vulnerable.txt` | 31 hallazgos OSV en el estado inicial |
| `osv-fixed.txt` | 0 hallazgos OSV en el estado corregido |

> OSV se usó como SCA rápido. OWASP Dependency-Check queda configurado en el `pom.xml` para quien quiera ejecutarlo con la base NVD completa.
