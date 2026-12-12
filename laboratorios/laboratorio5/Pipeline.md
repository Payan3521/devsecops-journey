# Pipeline DevSecOps — diseño y stages

## Objetivo

Automatizar los controles de seguridad sobre cada cambio y **bloquear la entrega** cuando aparece un hallazgo por encima del riesgo aceptado. El pipeline es el mismo para las dos versiones del lab; lo que cambia es el código analizado.

```
build/test → SAST → SCA → secret scan → IaC scan → DAST → quality gate
                              \_______________________/
                                 reportes JSON
```

En local las etapas se ejecutan en secuencia con `scripts/run-pipeline-local.sh`. En GitHub Actions se reparten en jobs con artefactos, tal como muestra `.github/workflows/devsecops.yml`.

## Principios aplicados

- **Shift left**: los controles corren en cada push/PR, no solo antes de producción.
- **Fail closed**: el gate falla ante hallazgos `HIGH`/`CRITICAL` o ante una etapa rota.
- **Evidencia**: cada stage escribe un JSON reproducible; el gate agrega y decide.
- **Paralelización**: en CI, SAST/SCA/secretos/IaC/DAST pueden correr en paralelo tras el build.
- **Menor privilegio**: workflow con `permissions: contents: read`.
- **Sin dependencias ocultas**: los scripts usan la biblioteca estándar de Python y herramientas del JDK.

## Stages

### 1. Build & test

**Objetivo:** compilar y ejecutar un smoke test antes de analizar.

```bash
python3 scripts/build-test.py \
  --app-dir vulnerable \
  --report evidencias/vulnerable/build-test.json
```

- Usa Maven (`mvn -DskipTests package`) y, si no está, `javac` como respaldo.
- Ejecuta `java ... App --self-test`.
- Reporte: `build-test.json` con `status: PASS/FAIL`.
- Si falla, el gate lo convierte en bloqueante (severidad `CRITICAL`).

### 2. SAST (Static Application Security Testing)

**Objetivo:** detectar patrones inseguros en el código sin ejecutarlo.

```bash
python3 scripts/sast.py --target vulnerable --report evidencias/vulnerable/sast.json
```

Reglas implementadas:

| Regla | Severidad | CWE | Qué detecta |
|---|---|---|---|
| `SAST-JAVA-001` | HIGH | CWE-78 | `Runtime.exec` con entrada no validada |
| `SAST-JAVA-002` | HIGH | CWE-89 | SQL por concatenación |
| `SAST-JAVA-003` | MEDIUM | CWE-330 | `new Random()` para valores sensibles |
| `SAST-JAVA-004` | MEDIUM | CWE-209 | `printStackTrace` con posible fuga |
| `SAST-JAVA-005` | MEDIUM | CWE-327 | MD5/SHA-1 |

En el run vulnerable aparecen 4 hallazgos; en fixed, 0. Semgrep/CodeQL darían más cobertura, pero la lógica del gate no cambia.

### 3. SCA (Software Composition Analysis)

**Objetivo:** detectar dependencias vulnerables.

```bash
python3 scripts/sca-scan.py \
  --app-dir vulnerable \
  --report evidencias/vulnerable/sca.json
```

- Parsea las dependencias directas de `pom.xml`.
- Consulta `api.osv.dev` en lote y obtiene CVE/CVSS/CWE.
- Sin red, aplica la base local del lab (`log4j-core 2.14.1`).
- Reporte con `dependency`, `version`, `vulnerability`, `cve`, `severity`, `cwe`.

Resultado vulnerable: `log4j-core 2.14.1` con 8 avisos OSV, incluidos **2 CRITICAL** (Log4Shell y su bypass). Fixed usa `2.26.1` y no tiene hallazgos.

### 4. Secret scanning

**Objetivo:** impedir credenciales en el repositorio o en artefactos de despliegue.

```bash
python3 scripts/secret-scan.py \
  --target vulnerable \
  --report evidencias/vulnerable/secret-scan.json
```

Reglas: token GitHub (`ghp_…`), access key AWS (`AKIA…`), clave privada, credencial hardcodeada y `value:` literal en YAML. Los valores se **enmascaran** en el reporte.

Resultado vulnerable: 8 hallazgos en `App.java`, `application.properties`, `Dockerfile` y `k8s/deployment.yaml`. Fixed: secretos desde variables de entorno/`secretKeyRef`.

> En un incidente real, detectar no basta: hay que **rotar** el secreto y limpiar el historial.

### 5. IaC scanning

**Objetivo:** revisar la configuración de contenedores y Kubernetes antes del despliegue.

```bash
python3 scripts/iac-scan.py \
  --target vulnerable \
  --report evidencias/vulnerable/iac-scan.json
```

Reglas Dockerfile: imagen `latest`/sin tag, `USER root` o ausencia de usuario, `ADD`, falta de `HEALTHCHECK`.
Reglas Kubernetes: imagen mutable, `privileged`, `hostNetwork`, falta de `runAsNonRoot`, `readOnlyRootFilesystem` y `resources`.

Resultado vulnerable: 10 hallazgos (1 CRITICAL, 5 HIGH). Fixed: 0.

### 6. DAST (Dynamic Application Security Testing)

**Objetivo:** probar la aplicación en ejecución por HTTP.

```bash
python3 scripts/dast.py \
  --app-dir vulnerable \
  --report evidencias/vulnerable/dast.json
```

El script:

1. Compila si hace falta y elige un puerto libre.
2. Levanta `com.devsecops.lab5.App`.
3. Espera `/health`.
4. Comprueba cabeceras de seguridad, XSS reflejado en `/search`, fuga de traza en `/error`, `/admin` sin autenticación y `/debug`.
5. Detiene el proceso siempre (`finally`).

Resultado vulnerable: 5 hallazgos, incluido `/debug` exponiendo secretos (CRITICAL). Fixed: 0.

> Es una mini DAST educativa, no un reemplazo de ZAP. No hace crawling, fuzzing ni autenticación compleja.

### 7. Quality gate

**Objetivo:** decidir si el artefacto avanza.

```bash
python3 scripts/quality-gate.py \
  --reports-dir evidencias/vulnerable \
  --threshold HIGH
```

- Lee todos los `*.json` (excepto su propio reporte).
- Ordena severidades `LOW < MEDIUM < HIGH < CRITICAL`.
- Falla si hay hallazgos `>= threshold`.
- Falla también si un reporte tiene `status: FAIL/ERROR`.
- Genera `quality-gate.json` y `quality-gate.md`.

Resultados reales:

| Target | Total | Bloqueantes | Gate |
|---|---:|---:|---|
| vulnerable | 35 | 22 | **FAIL** |
| fixed | 0 | 0 | **PASS** |

## Formato de reporte

Todos los scanners comparten una forma mínima:

```json
{
  "scanner": "sast",
  "target": "vulnerable",
  "summary": { "total": 4, "by_severity": { "CRITICAL": 0, "HIGH": 2 } },
  "findings": [
    {
      "id": "SAST-JAVA-002",
      "severity": "HIGH",
      "rule": "SAST-JAVA-002",
      "title": "Consulta SQL construida por concatenación",
      "file": "src/main/java/com/devsecops/lab5/App.java",
      "line": 69,
      "cwe": "CWE-89",
      "remediation": "Usar PreparedStatement..."
    }
  ]
}
```

Esto permite cambiar el scanner (por ejemplo, Semgrep) manteniendo el gate y los reportes.

## CI/CD en GitHub Actions

`.github/workflows/devsecops.yml` define:

- `build-test`: compila y sube el reporte.
- `sast`, `sca`, `secret-scan`, `iac-scan`, `dast`: jobs en paralelo que suben artefactos.
- `quality-gate`: descarga todos los reportes con `download-artifact`, ejecuta el gate y publica el resumen en el step summary.

Disparadores: push/PR que toquen `laboratorios/laboratorio5/**` y `workflow_dispatch`.

- Por defecto analiza `fixed` (debe pasar).
- Si se lanza manualmente con `target: vulnerable`, el job de gate **falla a propósito**: es la demostración del control.

El workflow no instala Semgrep/Trivy/Gitleaks/ZAP porque el objetivo es mostrar el **diseño del pipeline** con herramientas portables. En un entorno real se sustituyen los scripts por las acciones oficiales y se mantiene el mismo contrato de reportes y gate.

## Limitaciones y siguientes pasos

- SAST de patrones: cobertura limitada; migrar a Semgrep/CodeQL.
- SCA: solo dependencias directas Maven; añadir SBOM CycloneDX y escaneo de transitivas.
- Secretos: reglas regex; añadir entropía y escaneo del historial.
- IaC: reglas mínimas; añadir Checkov/Trivy y Terraform.
- DAST: sin autenticación ni crawling; integrar ZAP baseline/full scan.
- Producción: proteger ramas, requerir revisión, firmar artefactos, fijar imágenes por digest y gestionar excepciones con caducidad.
