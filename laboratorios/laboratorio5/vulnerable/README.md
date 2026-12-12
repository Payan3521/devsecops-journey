# Versión vulnerable

Mini API Java con defectos **intencionales** para alimentar el pipeline. No usar en producción.

## Ejecutar

```bash
cd laboratorios/laboratorio5

python3 scripts/build-test.py \
  --app-dir vulnerable \
  --report evidencias/vulnerable/build-test.json

./scripts/run-pipeline-local.sh vulnerable
```

Resultado esperado: **quality gate FAIL** (código de salida 1).

## Defectos incluidos

### Código (`src/main/java/com/devsecops/lab5/App.java`)

| Línea | Defecto | Detecta |
|---|---|---|
| 28-29 | Token GitHub y contraseña hardcodeados | Secret scan |
| 69 | SQL construido por concatenación | SAST CWE-89 |
| 85 | Traza de excepción devuelta al cliente | SAST CWE-209 / DAST |
| 128 | `Runtime.exec("ping ... " + host)` | SAST CWE-78 |
| 135 | `new Random()` para un identificador | SAST CWE-330 |

### Configuración

- `src/main/resources/application.properties`: `app.api.token` y `db.password` en claro.
- `pom.xml`: `log4j-core 2.14.1` (Log4Shell y avisos relacionados).
- `Dockerfile`: `FROM ...:latest`, `ADD`, `USER root`, secretos en `ENV`, sin `HEALTHCHECK`.
- `k8s/deployment.yaml`: `hostNetwork: true`, `privileged: true`, imagen `latest`, secretos en `value`, sin `runAsNonRoot`, sin `readOnlyRootFilesystem`, sin `resources`.

### Endpoints

| Endpoint | Comportamiento inseguro |
|---|---|
| `/search?q=` | Refleja la entrada sin escapar (XSS) y concatena SQL |
| `/error` | Devuelve la traza Java y la contraseña de BD |
| `/admin` | Responde 200 sin autenticación |
| `/debug` | Expone `API_TOKEN` y `DB_PASSWORD` |
| `/health` | Responde sin cabeceras de seguridad |

## Evidencia

[`../evidencias/vulnerable/`](../evidencias/vulnerable/) contiene los reportes del run real:

- 4 hallazgos SAST
- 8 avisos SCA
- 8 secretos
- 10 hallazgos IaC
- 5 hallazgos DAST
- **22 bloqueantes** con umbral `HIGH`

> Los secretos son ficticios (`ghp_FAKE...`, `SuperSecret123!`). Aun así, un escáner real los trataría como credenciales y obligaría a rotarlos.
