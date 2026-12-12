# Auditoría del pipeline DevSecOps — Laboratorio 5

## Resumen ejecutivo

Se auditó una mini API Java y su cadena de entrega. El estado inicial no tenía controles automatizados: el código, los secretos, las dependencias, el Dockerfile y el manifiesto de Kubernetes llegaban tal cual al despliegue. Se diseñó e implementó un pipeline local/CI con SAST, SCA, secret scanning, IaC scanning, DAST y un quality gate de severidad.

**Resultado:** el run sobre `vulnerable/` falla el gate con 22 hallazgos bloqueantes; el run sobre `fixed/` pasa con 0 hallazgos. La corrección está verificada con evidencia JSON reproducible.

## Alcance

- Aplicación Java/Maven de ejemplo (`vulnerable/` y `fixed/`).
- Código fuente, `pom.xml`, `application.properties`.
- `Dockerfile` y `k8s/deployment.yaml`.
- Pipeline local (`scripts/run-pipeline-local.sh`) y workflow de GitHub Actions.
- Quality gate con umbral `HIGH`.

Fuera de alcance: infraestructura cloud real, autenticación de la DAST, escaneo de historial Git completo y pruebas de penetración manuales.

## Metodología

1. **Baseline**: build y ejecución de la app.
2. **Inventario de controles**: qué etapas existían y cuáles faltaban.
3. **Análisis automatizado**: SAST, SCA, secretos, IaC y DAST.
4. **Triage**: severidad, CWE, explotabilidad y contexto.
5. **Remediación**: cambios en código, configuración y pipeline.
6. **Re-verificación**: mismo pipeline sobre `fixed/` y comparación de reportes.

## Hallazgos de pipeline (estado inicial)

| Control | Estado inicial | Riesgo | Estado final |
|---|---|---|---|
| Build/test automatizado | Inexistente | Artefactos rotos avanzan | `build-test.py` + smoke test |
| SAST | Inexistente | Defectos de código no detectados | 5 reglas, 4 hallazgos en vulnerable |
| SCA | Inexistente | Log4Shell sin control | OSV + respaldo local |
| Secret scanning | Inexistente | Credenciales en repo/imagen | 8 hallazgos en vulnerable |
| IaC scanning | Inexistente | Contenedor root/privilegiado | 10 hallazgos en vulnerable |
| DAST | Inexistente | XSS, auth y errores sin probar | 5 hallazgos en vulnerable |
| Quality gate | Inexistente | Nada bloquea la entrega | Falla con `>= HIGH` |
| Evidencia | Inexistente | Decisiones no auditables | JSON + Markdown por stage |

## Hallazgos consolidados de la aplicación

| ID | Severidad | Etapa | CWE | Hallazgo | Corrección |
|---|---|---|---|---|---|
| SAST-JAVA-001 | HIGH | SAST | CWE-78 | `Runtime.exec` con entrada | Sink eliminado |
| SAST-JAVA-002 | HIGH | SAST | CWE-89 | SQL por concatenación | Consulta parametrizada |
| SAST-JAVA-003 | MEDIUM | SAST | CWE-330 | `new Random()` | `SecureRandom` |
| SAST-JAVA-004 | MEDIUM | SAST | CWE-209 | Traza expuesta | Error genérico |
| SCA (2 CRITICAL) | CRITICAL | SCA | CWE-502 | Log4j 2.14.1 / Log4Shell | Log4j 2.26.1 |
| SECRET-GITHUB-TOKEN | CRITICAL | Secretos | CWE-798 | Token en código/propiedades/Docker/YAML | Variables de entorno |
| SECRET-HARDCODED | HIGH | Secretos | CWE-798 | Contraseña en claro | `DB_PASSWORD` del entorno |
| IAC-K8S-002 | CRITICAL | IaC | CWE-250 | Contenedor privilegiado | `privileged` eliminado |
| IAC-DOCKER-001/003 | HIGH | IaC | CWE-1104/250 | `latest` y root | Tag fijo + `USER app` |
| DAST-DEBUG-001 | CRITICAL | DAST | CWE-200 | `/debug` expone secretos | Endpoint eliminado |
| DAST-XSS-001 | HIGH | DAST | CWE-79 | Entrada reflejada | Escapado HTML |
| DAST-AUTH-001 | HIGH | DAST | CWE-306 | `/admin` sin auth | `401` sin token |
| DAST-ERROR-001 | HIGH | DAST | CWE-209 | Error verboso | Respuesta genérica |
| DAST-HEADERS-001 | MEDIUM | DAST | CWE-693 | Sin cabeceras | CSP, nosniff, DENY, etc. |

## Causa raíz

1. **Ausencia de controles en el pipeline**: la seguridad era una revisión manual, no un gate.
2. **Secretos tratados como configuración**: valores literales en código, propiedades, Dockerfile y YAML.
3. **Dependencias sin seguimiento**: versión vulnerable de Log4j fijada sin SCA.
4. **Configuración insegura por defecto**: `latest`, root, privilegios y red del host.
5. **Manejo de errores y endpoints de diagnóstico**: información interna expuesta.
6. **Falta de pruebas dinámicas**: defectos visibles solo al ejecutar la app.

## Diseño del pipeline implementado

```
build/test
   ├── SAST          → sast.json
   ├── SCA           → sca.json
   ├── secret scan   → secret-scan.json
   ├── IaC scan      → iac-scan.json
   └── DAST          → dast.json
                         ↓
                  quality-gate.py
                  (HIGH/CRITICAL bloquean)
                         ↓
                 quality-gate.json/md
```

- Cada scanner devuelve un contrato JSON común (`scanner`, `summary`, `findings`).
- El gate agrega todos los reportes y falla si hay severidad `>= HIGH` o una etapa en `FAIL/ERROR`.
- En GitHub Actions los scanners son jobs paralelos y sus reportes se recolectan como artefactos.

## Resultados de re-verificación

Comando:

```bash
./scripts/run-pipeline-local.sh all
```

| Target | Build | SAST | SCA | Secretos | IaC | DAST | Gate |
|---|---:|---:|---:|---:|---:|---:|---|
| vulnerable | PASS | 4 | 8 | 8 | 10 | 5 | **FAIL** (22 bloqueantes) |
| fixed | PASS | 0 | 0 | 0 | 0 | 0 | **PASS** |

Evidencia:

- [`evidencias/vulnerable/quality-gate.md`](evidencias/vulnerable/quality-gate.md)
- [`evidencias/fixed/quality-gate.md`](evidencias/fixed/quality-gate.md)
- [`evidencias/resumen.md`](evidencias/resumen.md)
- JSON completos en [`evidencias/`](evidencias/)

## Verificación de cierre

- [x] El pipeline se ejecuta de punta a punta sin herramientas externas.
- [x] La versión vulnerable falla el gate con código de salida 1.
- [x] La versión corregida pasa el gate con código de salida 0.
- [x] Los secretos ya no están presentes en `fixed/`.
- [x] La dependencia vulnerable fue actualizada y SCA no reporta hallazgos.
- [x] Dockerfile y Kubernetes cumplen las reglas mínimas.
- [x] DAST confirma cabeceras, escapado, auth y error genérico.
- [x] Cada etapa deja evidencia JSON/Markdown.

## Riesgos residuales y recomendaciones

| Riesgo residual | Impacto | Mitigación recomendada |
|---|---|---|
| SAST por patrones | Cobertura limitada | Integrar Semgrep/CodeQL con reglas del lenguaje |
| SCA solo directas | Transitivas sin analizar | SBOM CycloneDX + OSV/Dependency-Check |
| OSV depende de red | Sin red baja cobertura | Cache local/offline y base NVD espejada |
| Secretos ficticios | No prueba rotación real | Proceso de rotación y escaneo de historial |
| DAST básica | Sin crawling ni auth | ZAP baseline/full scan en staging |
| IaC mínimo | Sin Terraform/Helm | Checkov/Trivy + políticas OPA |
| Imagen por tag | Tag mutable | Fijar por digest y firmar con cosign |
| Excepciones | Pueden saltarse el gate | Excepciones con dueño, justificación y caducidad |

## Conclusión

El laboratorio demuestra un pipeline **ejecutable, reproducible y auditable**: los mismos controles que fallan sobre el código vulnerable pasan sobre la versión corregida. El quality gate convierte la seguridad en una decisión objetiva y la evidencia permite justificar cada bloqueo o aprobación. El siguiente paso natural es sustituir los scripts educativos por herramientas de industria manteniendo el contrato de reportes, el umbral y la revisión humana de excepciones.
