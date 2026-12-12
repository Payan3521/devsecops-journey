# Re-auditoría de dependencias — Laboratorio 2 (fixed)

## 1. Resumen

| Métrica | Vulnerable | Fixed |
|---|---:|---:|
| Componentes Maven analizados | 8 | 8 |
| Hallazgos OSV | 31 | **0** |
| CVEs críticos/altos | 5+ | 0 |
| Tests | 2/2 | 2/2 |

## 2. Cierre por hallazgo

| ID | Dependencia | CVE | Versión vulnerable | Versión fixed | Evidencia | Estado |
|---|---|---|---:|---:|---|---|
| D-01 | log4j-api / log4j-core | CVE-2021-44228 + familia | 2.14.1 | 2.26.1 | `evidencias/osv-fixed.txt`, `dependency-tree-fixed.txt` | **Cerrado** |
| D-02 | commons-text | CVE-2022-42889 | 1.9 | 1.15.0 | OSV 0, tests verdes | **Cerrado** |
| D-03 | jackson-databind | CVE-2022-42003/42004 | 2.13.0 | 2.23.0 | OSV 0, tests verdes | **Cerrado** |
| D-04 | commons-io | CVE-2024-47554 | 2.6 | 2.22.0 | OSV 0 | **Cerrado** |
| D-05 | commons-lang3 (transitiva) | CVE-2025-48924 | 3.11 | 3.20.0 (vía commons-text 1.15.0) | tree fixed | **Cerrado por actualización transitiva** |

## 3. Evidencia

- `../evidencias/dependency-tree-vulnerable.txt`
- `../evidencias/dependency-tree-fixed.txt`
- `../evidencias/osv-vulnerable.txt`
- `../evidencias/osv-fixed.txt`
- `../evidencias/sbom-vulnerable.json`
- `../evidencias/sbom-fixed.json`

## 4. Riesgo residual

- **Nuevos CVEs**: toda dependencia puede recibir un CVE mañana. El control debe ser continuo (SCA en CI, no una foto única).
- **Uso de interpolación**: actualizar commons-text elimina el CVE, pero si en el futuro se interpolan plantillas controladas por el usuario, sigue siendo un riesgo de diseño. La mitigación real es no interpolar plantillas no confiables.
- **DoS por payloads**: actualizar Jackson reduce CVEs conocidos, pero una app real debe limitar tamaño de request/JSON en la capa HTTP o en el parser.
- **Dependencias no usadas**: commons-io se actualiza por higiene; en un proyecto real también se evaluaría eliminarla si no se usa.

## 5. Lecciones

- **CVSS ≠ riesgo**: Log4Shell es 10.0 y aquí es crítico por presencia + uso de logging; otros CVEs críticos pueden no ser explotables si la función vulnerable no se invoca.
- **La versión declarada no siempre es la resuelta**: hay que mirar `dependency:tree`.
- **Actualizar no es cerrar**: el cierre exige re-escanear y comparar.
- **Una dependencia vulnerable no usada** sigue siendo deuda técnica y superficie; se prioriza distinto que una usada con input externo.
