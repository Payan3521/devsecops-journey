# Evidencias del pipeline DevSecOps — Laboratorio 5

Generado: `2026-12-04T04:32:30.020400+00:00`

Ejecución local con `scripts/run-pipeline-local.sh all`. La versión vulnerable debe fallar el quality gate; la corregida debe pasarlo.

## Resultado del quality gate

| Target | Resultado | Umbral | Hallazgos | Bloqueantes | CRITICAL | HIGH | MEDIUM | LOW |
|---|---|---|---:|---:|---:|---:|---:|---:|
| vulnerable | **FAIL** | HIGH | 35 | 22 | 8 | 14 | 10 | 3 |
| fixed | **PASS** | HIGH | 0 | 0 | 0 | 0 | 0 | 0 |

## Hallazgos por etapa

| Target | Build/test | SAST | SCA | Secret scan | IaC | DAST |
|---|---:|---:|---:|---:|---:|---:|
| vulnerable | PASS | 4 | 8 | 8 | 10 | 5 |
| fixed | PASS | 0 | 0 | 0 | 0 | 0 |

## Detalle: vulnerable

### SAST (4)

| Severidad | Regla / ID | Archivo | Título |
|---|---|---|---|
| HIGH | SAST-JAVA-002 | src/main/java/com/devsecops/lab5/App.java:69 | Consulta SQL construida por concatenación |
| MEDIUM | SAST-JAVA-004 | src/main/java/com/devsecops/lab5/App.java:85 | Traza de excepción expuesta o registrada sin control |
| HIGH | SAST-JAVA-001 | src/main/java/com/devsecops/lab5/App.java:128 | Ejecución de comandos del sistema con entrada no validada |
| MEDIUM | SAST-JAVA-003 | src/main/java/com/devsecops/lab5/App.java:135 | Generador pseudoaleatorio no criptográfico |

### SCA (8)

| Severidad | Regla / ID | Archivo | Título |
|---|---|---|---|
| MEDIUM | SCA-001 | pom.xml:22 | Apache Log4j Core: Silent log event loss in XmlLayout due to unescaped XML 1.0 forbidden characters |
| MEDIUM | SCA-002 | pom.xml:22 | Apache Log4j Core: `verifyHostName` attribute silently ignored in TLS configuration |
| CRITICAL | SCA-003 | pom.xml:22 | Incomplete fix for Apache Log4j vulnerability |
| MEDIUM | SCA-004 | pom.xml:22 | Improper Input Validation and Injection in Apache Log4j2 |
| MEDIUM | SCA-005 | pom.xml:22 | Apache Log4j 1 to Log4j 2 bridge: silent log event loss in Log4j1XmlLayout due to unescaped XML 1.0 forbidden characters |
| CRITICAL | SCA-006 | pom.xml:22 | Remote code injection in Log4j |
| HIGH | SCA-007 | pom.xml:22 | Apache Log4j2 vulnerable to Improper Input Validation and Uncontrolled Recursion |
| MEDIUM | SCA-008 | pom.xml:22 | Apache Log4j does not verify the TLS hostname in its Socket Appender |

### Secret scan (8)

| Severidad | Regla / ID | Archivo | Título |
|---|---|---|---|
| HIGH | SECRET-HARDCODED-CREDENTIAL | Dockerfile:7 | Credencial hardcodeada |
| CRITICAL | SECRET-GITHUB-TOKEN | Dockerfile:8 | Token de GitHub hardcodeado |
| HIGH | SECRET-YAML-PLAINTEXT | k8s/deployment.yaml:25 | Secreto en texto plano en manifiesto YAML |
| CRITICAL | SECRET-GITHUB-TOKEN | k8s/deployment.yaml:27 | Token de GitHub hardcodeado |
| CRITICAL | SECRET-GITHUB-TOKEN | src/main/java/com/devsecops/lab5/App.java:28 | Token de GitHub hardcodeado |
| HIGH | SECRET-HARDCODED-CREDENTIAL | src/main/java/com/devsecops/lab5/App.java:29 | Credencial hardcodeada |
| CRITICAL | SECRET-GITHUB-TOKEN | src/main/resources/application.properties:2 | Token de GitHub hardcodeado |
| HIGH | SECRET-HARDCODED-CREDENTIAL | src/main/resources/application.properties:3 | Credencial hardcodeada |

### IaC (10)

| Severidad | Regla / ID | Archivo | Título |
|---|---|---|---|
| HIGH | IAC-DOCKER-001 | Dockerfile:2 | Imagen base sin versión fija o usando :latest |
| HIGH | IAC-DOCKER-003 | Dockerfile:11 | El contenedor se ejecuta como root |
| MEDIUM | IAC-DOCKER-004 | Dockerfile:5 | Uso de ADD en lugar de COPY |
| LOW | IAC-DOCKER-005 | Dockerfile:1 | Dockerfile sin HEALTHCHECK |
| HIGH | IAC-K8S-001 | k8s/deployment.yaml:20 | Imagen de contenedor sin versión fija o usando :latest |
| CRITICAL | IAC-K8S-002 | k8s/deployment.yaml:22 | Contenedor privilegiado |
| HIGH | IAC-K8S-003 | k8s/deployment.yaml:17 | Pod con hostNetwork habilitado |
| MEDIUM | IAC-K8S-004 | k8s/deployment.yaml:1 | No se exige runAsNonRoot |
| LOW | IAC-K8S-005 | k8s/deployment.yaml:1 | Sistema de archivos raíz escribible |
| LOW | IAC-K8S-006 | k8s/deployment.yaml:1 | Contenedor sin requests/limits de recursos |

### DAST (5)

| Severidad | Regla / ID | Archivo | Título |
|---|---|---|---|
| MEDIUM | DAST-HEADERS-001 | - | Faltan cabeceras de seguridad HTTP |
| HIGH | DAST-XSS-001 | - | Entrada reflejada sin escapar (XSS reflejado) |
| HIGH | DAST-ERROR-001 | - | Manejo de errores verboso con detalles internos |
| HIGH | DAST-AUTH-001 | - | Endpoint de administración sin autenticación |
| CRITICAL | DAST-DEBUG-001 | - | Endpoint de depuración expone secretos |


## Detalle: fixed

- **SAST**: sin hallazgos.
- **SCA**: sin hallazgos.
- **Secret scan**: sin hallazgos.
- **IaC**: sin hallazgos.
- **DAST**: sin hallazgos.

## Reproducir

```bash
cd laboratorios/laboratorio5
./scripts/run-pipeline-local.sh vulnerable   # gate FAIL esperado
./scripts/run-pipeline-local.sh fixed        # gate PASS esperado
./scripts/run-pipeline-local.sh all          # regenera este resumen
```

Los reportes completos están en `evidencias/vulnerable/` y `evidencias/fixed/`.
