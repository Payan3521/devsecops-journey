# Versión corregida

Misma funcionalidad que `vulnerable/`, con los controles aplicados. El pipeline la usa como referencia de cierre: **quality gate PASS**.

## Ejecutar

```bash
cd laboratorios/laboratorio5

python3 scripts/build-test.py \
  --app-dir fixed \
  --report evidencias/fixed/build-test.json

./scripts/run-pipeline-local.sh fixed
```

Resultado esperado: **PASS** (código de salida 0) y 0 hallazgos en todos los scanners.

## Correcciones

| Riesgo | Corrección |
|---|---|
| Secretos hardcodeados | Se leen de `API_TOKEN`, `DB_PASSWORD` y `ADMIN_TOKEN` del entorno; `application.properties` usa `${...}` |
| SQL injection | Consulta parametrizada (`WHERE name = ?`); la entrada no se concatena |
| XSS reflejado | `escapeHtml()` antes de escribir HTML |
| Traza expuesta | Respuesta genérica `{"error":"internal_error"}`; detalle solo en logs |
| `/admin` abierto | Exige `Authorization: Bearer` y comparación con `ADMIN_TOKEN` |
| `/debug` | Eliminado; responde 404 |
| Cabeceras ausentes | CSP, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, HSTS y `Cache-Control` |
| Aleatoriedad débil | `SecureRandom` |
| Comando del sistema | Se eliminó el sink de `Runtime.exec` |
| Dependencia vulnerable | `log4j-core 2.26.1` |
| Dockerfile inseguro | Versión fija, `COPY`, usuario `app`, `HEALTHCHECK`, sin secretos `ENV` |
| Kubernetes inseguro | `runAsNonRoot`, `allowPrivilegeEscalation: false`, `readOnlyRootFilesystem`, capabilities `ALL` eliminadas, `secretKeyRef`, `resources`, sin `hostNetwork` |

## Evidencia

[`../evidencias/fixed/`](../evidencias/fixed/) contiene el run real:

- Build/test: PASS
- SAST: 0
- SCA: 0
- Secret scan: 0
- IaC: 0
- DAST: 0
- **Quality gate: PASS**

## Verificación manual opcional

```bash
cd fixed
mvn -q -DskipTests package
ADMIN_TOKEN=demo java -cp target/classes com.devsecops.lab5.App --port 18080
curl -i http://127.0.0.1:18080/health
curl -i 'http://127.0.0.1:18080/search?q=%3Cscript%3Ealert(1)%3C/script%3E'
curl -i http://127.0.0.1:18080/admin
```

Comprobar: cabeceras presentes, payload escapado, `/admin` devuelve 401 y `/debug` devuelve 404.
