# Auditoría de dependencias — Laboratorio 2 (vulnerable)

## 0. Alcance y método

- **Activo**: integridad y disponibilidad del reporte generado; confidencialidad/integridad del entorno si una dependencia permite ejecución remota.
- **Superficie**: dependencias directas y transitivas declaradas en `pom.xml`; uso real en `ReportService.java`.
- **Herramientas**: `mvn test`, `mvn dependency:tree`, CycloneDX SBOM, `scripts/osv-scan.py` (OSV.dev). OWASP Dependency-Check está documentado en el README pero no se ejecutó completo aquí porque la descarga inicial de la NVD es pesada; el lab incluye el comando y el plugin configurado.
- **Fecha**: 2026-12-03.
- **Fuera de alcance**: infraestructura, despliegue, TLS, secretos, host.

## 1. Baseline

```bash
cd vulnerable
mvn test
mvn dependency:tree
mvn org.cyclonedx:cyclonedx-maven-plugin:2.9.1:makeAggregateBom
python3 ../scripts/osv-scan.py target/bom.json
```

Resultado:

- Tests: **2/2 en verde**.
- Dependencias directas relevantes:
  - `com.fasterxml.jackson.core:jackson-databind:2.13.0`
  - `org.apache.commons:commons-text:1.9`
  - `org.apache.logging.log4j:log4j-api:2.14.1`
  - `org.apache.logging.log4j:log4j-core:2.14.1`
  - `commons-io:commons-io:2.6`
- Transitiva relevante: `org.apache.commons:commons-lang3:3.11` (traída por commons-text).

Evidencias: `../evidencias/dependency-tree-vulnerable.txt`, `../evidencias/sbom-vulnerable.json`, `../evidencias/osv-vulnerable.txt`.

## 2. SBOM

- Archivo: `evidencias/sbom-vulnerable.json` (CycloneDX 1.5).
- Componentes Maven analizados por OSV: **8**.
- Observación: el SBOM muestra versiones resueltas reales; `jackson-core` y `jackson-annotations` aparecen como transitivas de `jackson-databind`.

## 3. Hallazgos

| ID | Dependencia (CPE/paquete) | Versión | CVE | CVSS base (vector) | CWE | Directa/transitiva | ¿Lo usa la app? | ¿Expuesto? | Riesgo real | Decisión |
|---|---|---:|---|---|---|---|---|---|---|---|
| D-01 | `cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*` / `log4j-core` | 2.14.1 | CVE-2021-44228 (+ familia Log4Shell) | 10.0 (`AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H`) | CWE-20, CWE-400, CWE-502 | Directa | Sí, logger activo | Depende de input logueado/config JNDI | **Crítico** | Actualizar |
| D-02 | `cpe:2.3:a:apache:commons_text:1.9:*:*:*:*:*:*:*` / `commons-text` | 1.9 | CVE-2022-42889 | 9.8 (`AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`) | CWE-94 | Directa | Sí, `StringSubstitutor.replace` | Input llega por JSON | **Alto** | Actualizar |
| D-03 | `cpe:2.3:a:fasterxml:jackson-databind:2.13.0:*:*:*:*:*:*:*` / `jackson-databind` | 2.13.0 | CVE-2022-42003, CVE-2022-42004 + otros DoS | 7.5 (`AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H`) | CWE-400/CWE-502 | Directa | Sí, `readTree` | JSON externo | **Alto** | Actualizar |
| D-04 | `cpe:2.3:a:apache:commons_io:2.6:*:*:*:*:*:*:*` / `commons-io` | 2.6 | CVE-2024-47554, CVE-2021-29425 | 7.5 / 5.3 | CWE-400, CWE-20 | Directa | Sí, `loadReport` lee archivo | Ruta/entrada local | **Medio** | Actualizar |
| D-05 | `cpe:2.3:a:apache:commons_lang:3.11:*:*:*:*:*:*:*` / `commons-lang3` | 3.11 | CVE-2025-48924 | 6.5 (`AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N` según OSV) | CWE-674 | Transitiva | Indirecta vía commons-text | Bajo | **Bajo/Medio** | Actualizar por transitiva |

### D-01 — Log4Shell y familia Log4j (CVE-2021-44228)

- **Evidencia**: `dependency-tree-vulnerable.txt` muestra `log4j-core:2.14.1`; `osv-scan.py` reporta CVE-2021-44228, 45046, 45105, 44832, entre otros.
- **CPE**: `cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*`.
- **CVE**: `CVE-2021-44228` (crítico) y familia relacionada.
- **CVSS base**: 10.0 (`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H`).
- **CWE**: CWE-20, CWE-400, CWE-502 (según NVD/OSV).
- **Uso en el proyecto**: `ReportService` hace `log.info("Reporte parseado para owner={}", node.path("owner").asText("unknown"));`. El dato logueado proviene del JSON.
- **CIA**: C, I, A.
- **Probabilidad en este contexto**: Media-Alta. La clase vulnerable está presente y se usa; la explotación completa depende de configuración/entorno/JNDI, pero la versión es notoriamente peligrosa.
- **Impacto**: Alto/Crítico. Ejecución remota o compromiso del entorno.
- **Riesgo**: **Crítico**.
- **Decisión**: Actualizar a Log4j 2.x corregido (referencia: 2.26.1, verificado con OSV sin hallazgos).

### D-02 — Text4Shell en commons-text (CVE-2022-42889)

- **Evidencia**: `commons-text:1.9` directo; código usa `StringSubstitutor.replace(...)` con valores del reporte.
- **CPE**: `cpe:2.3:a:apache:commons_text:1.9:*:*:*:*:*:*:*`.
- **CVE**: `CVE-2022-42889`.
- **CVSS base**: 9.8 (`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`).
- **CWE**: CWE-94.
- **Uso en el proyecto**: se interpolan `${owner}`, `${project}`, etc. El mapa se construye con valores del JSON; no se pasa el JSON crudo como plantilla con lookups peligrosos habilitados por defecto en la misma forma que los ejemplos de explotación remota, pero la dependencia vulnerable está presente y la superficie de interpolación existe.
- **Probabilidad**: Media. El CVSS es crítico, pero la explotabilidad real depende de si datos controlados por atacante llegan a ser interpretados por interpoladores peligrosos. En este lab, el input sí llega desde JSON.
- **Impacto**: Alto. Potencial ejecución de código/contacto remoto según condiciones.
- **Riesgo**: **Alto** (no Crítico ciego: requiere análisis de uso; aun así se remedia).
- **Decisión**: Actualizar a 1.10+; referencia 1.15.0.

### D-03 — jackson-databind DoS/recursos (CVE-2022-42003, CVE-2022-42004)

- **Evidencia**: `jackson-databind:2.13.0`; OSV reporta múltiples CVEs, incluyendo 42003/42004.
- **CPE**: `cpe:2.3:a:fasterxml:jackson-databind:2.13.0:*:*:*:*:*:*:*`.
- **CVE**: `CVE-2022-42003`, `CVE-2022-42004`.
- **CVSS base**: 7.5 (`AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H`).
- **CWE**: CWE-400/CWE-502 según advisory.
- **Uso en el proyecto**: `mapper.readTree(json)` parsea JSON externo.
- **CIA**: Disponibilidad.
- **Probabilidad**: Media-Alta. La app parsea JSON; si el endpoint recibe input no confiable, el DoS es plausible.
- **Impacto**: Medio-Alto. Agotamiento de recursos.
- **Riesgo**: **Alto**.
- **Decisión**: Actualizar a 2.23.0 (verificado con OSV sin hallazgos al momento del laboratorio).

### D-04 — commons-io DoS/path issues (CVE-2024-47554)

- **Evidencia**: `commons-io:2.6`; OSV reporta CVE-2024-47554, CVE-2021-29425.
- **CPE**: `cpe:2.3:a:apache:commons_io:2.6:*:*:*:*:*:*:*`.
- **CVE**: `CVE-2024-47554`.
- **CVSS base**: 7.5 (DoS, `A:H`).
- **CWE**: CWE-400.
- **Uso en el proyecto**: `Files.readString(path)` en `loadReport`; commons-io está en el classpath pero el método no usa `FileUtils` vulnerable directamente. Aun así la dependencia vulnerable está presente.
- **Probabilidad**: Baja-Media. La función vulnerable específica no se usa directamente en el código actual.
- **Impacto**: Medio. Si se usara XmlStreamReader/entrada no confiable, DoS.
- **Riesgo**: **Medio**.
- **Decisión**: Actualizar a 2.22.0.

## 4. Falsos positivos / no aplicables

| Hallazgo reportado | Por qué no aplica o es dudoso | Evidencia |
|---|---|---|
| CVEs de jackson-databind por deserialización polimórfica/gadgets | El código usa `readTree` a `JsonNode`, no `enableDefaultTyping` ni deserialización polimórfica con tipos peligrosos. Se mantiene el riesgo por DoS y por higiene. | `ReportService.parseReport` usa `mapper.readTree` |
| Text4Shell como RCE inmediato sin condiciones | CVSS es crítico, pero la explotación depende de cómo se use la interpolación y de entradas controlables. Aquí hay interpolación con valores del JSON: se remedia igual. | `StringSubstitutor` en `renderSummary` |
| commons-io `XmlStreamReader` DoS | No se usa esa clase en el código actual. Se actualiza por reducción de superficie. | Búsqueda en código: no usa `XmlStreamReader` |

## 5. Conclusión

- Hallazgos confirmados: **5 componentes con CVEs relevantes**.
- Riesgo más alto: **D-01 Log4j 2.14.1** por impacto potencial y presencia de logging de datos de entrada.
- Acción prioritaria: actualizar Log4j, commons-text y jackson-databind; regenerar SBOM y re-escanear.

## 6. Referencias

- NVD CVE-2021-44228: https://nvd.nist.gov/vuln/detail/CVE-2021-44228
- NVD CVE-2022-42889: https://nvd.nist.gov/vuln/detail/CVE-2022-42889
- NVD CVE-2022-42003: https://nvd.nist.gov/vuln/detail/CVE-2022-42003
- OSV: https://osv.dev/
- Evidencias: `../evidencias/osv-vulnerable.txt`, `../evidencias/dependency-tree-vulnerable.txt`, `../evidencias/sbom-vulnerable.json`
