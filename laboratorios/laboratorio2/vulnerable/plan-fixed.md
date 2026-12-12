# Plan de corrección — Laboratorio 2 (dependencias)

## Criterio de prioridad

- **P1**: riesgo crítico/alto con componente usado por la app y exposición plausible.
- **P2**: riesgo medio o alto condicionado a función/configuración no usada directamente.
- **P3**: higiene, transitivas y hardening.

## Plan

| Prioridad | ID | Dependencia | CVE/CWE | Cambio propuesto | Riesgo residual | Criterio de aceptación | Evidencia de cierre |
|---|---|---|---|---|---|---|---|
| P1 | D-01 | log4j-api/log4j-core | CVE-2021-44228 familia / CWE-502,CWE-20 | Actualizar a 2.26.1 | CVEs futuros; necesidad de monitoreo continuo | `dependency:tree` muestra 2.26.1 y OSV no reporta CVEs para esa versión | `evidencias/osv-fixed.txt` |
| P1 | D-02 | commons-text | CVE-2022-42889 / CWE-94 | Actualizar a 1.15.0 | Uso de interpolación debe revisarse; validar que no se interpolan plantillas no confiables | OSV sin CVE para 1.15.0; tests pasan | `evidencias/osv-fixed.txt`, `mvn test` |
| P1 | D-03 | jackson-databind | CVE-2022-42003/42004 / CWE-400 | Actualizar a 2.23.0 | DoS por payloads grandes: limitar tamaño en capa HTTP en apps reales | OSV sin CVEs; tree resuelve 2.23.0; tests pasan | `dependency-tree-fixed.txt` |
| P2 | D-04 | commons-io | CVE-2024-47554 / CWE-400 | Actualizar a 2.22.0 | Superficie de IO debe limitarse por diseño | OSV limpio; tests pasan | `osv-fixed.txt` |
| P3 | D-05 | commons-lang3 (transitiva) | CVE-2025-48924 / CWE-674 | Subir por actualización de commons-text | Transitivas nuevas pueden aparecer | tree muestra versión actualizada | `dependency-tree-fixed.txt` |

## Pasos de remediación

1. Actualizar versiones en `fixed/pom.xml`.
2. Ejecutar `mvn test`.
3. Ejecutar `mvn dependency:tree` y confirmar versiones resueltas.
4. Regenerar SBOM.
5. Ejecutar OSV/Dependency-Check.
6. Comparar antes/después y documentar.

## Definition of Done

- [x] No quedan hallazgos P1 abiertos sin justificación.
- [x] Los tests pasan.
- [x] El SBOM refleja las versiones corregidas.
- [x] El reporte OSV posterior muestra 0 hallazgos para componentes auditados.
- [x] `fixed/Auditoria-Dependencias.md` documenta el cierre.
