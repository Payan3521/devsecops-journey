# Detecciones — telemetría, Sigma y validación

## 0. Objetivo

Convertir los hallazgos del Lab 1 en **señales observables**. La app vulnerable casi no registra eventos de autenticación: solo un `warn` cuando falla el bloqueo y un `error` con stack trace en el `500`. Este documento define qué debería registrar, cómo detectarlo con Sigma y cómo probar las reglas sin depender de un SIEM.

## 1. Qué loguear

Usamos un esquema JSON estructurado, alineado con nombres tipo ECS, para que las reglas sean portables.

| Evento | Campos mínimos | Cuándo se emite | Nunca incluir |
|---|---|---|---|
| `user_login` | `@timestamp`, `event.id`, `event.category=authentication`, `event.action=user_login`, `event.outcome`, `event.reason`, `source.ip`, `user.name`, `user.role`, `url.path`, `http.request.method`, `http.response.status_code`, `user_agent`, `request.id` | Cada intento de login, éxito o fallo | `password`, hash, body completo sin redactar |
| `token_issued` | timestamp, `event.action=token_issued`, `user.name`, `user.role`, `token.jti`, `token.exp`, `source.ip` | Tras autenticación correcta | Token completo, secreto HMAC |
| `token_used` | timestamp, `event.action=token_used`, `event.outcome`, `event.reason`, `user.name`, `user.role`, `token.jti`, `source.ip`, `url.path`, `http.response.status_code` | Cada uso de `/api/me` | Header `Authorization` completo |
| `console_access` | timestamp, `event.action=console_access`, `url.path`, `http.response.status_code`, `source.ip` | Acceso a `/h2-console` | Credenciales de BD |
| `app_error` | timestamp, `event.action=app_error`, `error.type`, `error.message` (interno), `request.id`, `url.path` | Excepción no controlada | Stack trace o SQL en la respuesta al cliente |

**Regla de oro:** el log puede contener el **motivo** del fallo (`usuario_no_encontrado`, `cuenta_inactiva`, `contrasena_incorrecta`) para detectar enumeración, pero no la contraseña ni el token. El cuerpo HTTP solo se registra en un WAF con campos sensibles redactados (`password: "***"`).

### Ejemplo de evento

```json
{
  "@timestamp": "2026-12-03T10:05:00Z",
  "event": {
    "id": "evt-010",
    "category": "authentication",
    "action": "user_login",
    "outcome": "failure",
    "reason": "contrasena_incorrecta"
  },
  "source": {"ip": "203.0.113.88"},
  "user": {"name": "ana", "role": "ADMIN"},
  "url": {"path": "/api/login"},
  "app": {"auth": {"reason": "contrasena_incorrecta"}},
  "http": {
    "request": {
      "method": "POST",
      "body": {"content": "{\"username\":\"x' UNION SELECT ...\",\"password\":\"***\"}"}
    },
    "response": {"status_code": 401}
  }
}
```

## 2. Catálogo de detecciones

| ID | Regla Sigma | Lógica | Umbral / ventana | ATT&CK | Severidad | Evidencia esperada |
|---|---|---|---|---|---|---|
| D-01 | [`sigma/sqli_login.yml`](sigma/sqli_login.yml) | `POST /api/login` + body con patrones `' or `, `union select`, `sleep(`, `information_schema`, `--` | Por evento | T1190 | Alta | `evt-010`, `evt-011` |
| D-02 | [`sigma/brute_force_login.yml`](sigma/brute_force_login.yml) | Fallos de `user_login` agrupados por `source.ip`; excluye loopback y red administrativa | `count > 4` en `5m` | T1110, T1110.001 | Media | `evt-004…008` |
| D-03 | [`sigma/user_enumeration.yml`](sigma/user_enumeration.yml) | Fallo de login con `app.auth.reason` = `usuario_no_encontrado` o `cuenta_inactiva` | Por evento; el SIEM puede agrupar por IP | T1589, T1087 | Baja | `evt-012…015` |
| D-04 | [`sigma/admin_token_external.yml`](sigma/admin_token_external.yml) | `token_used` exitoso, `user.role=ADMIN`, `source.ip` fuera de `10.20.0.0/16` | Por evento | T1078 | Alta | `evt-016` |
| D-05 | [`sigma/h2_console_access.yml`](sigma/h2_console_access.yml) | `url.path` empieza por `/h2-console` y respuesta `200` | Por evento | T1190, T1046 (parcial) | Alta | `evt-009` |

### Por qué estas reglas

- **D-01** detecta el vector exacto del Lab 1 (H-01), no una firma genérica de “SQLi”. Los patrones son deliberadamente simples para que se entiendan; en producción se complementan con un WAF y reglas de anomalía.
- **D-02** usa agregación Sigma (`count() by source.ip`) porque un solo fallo no es fuerza bruta. El `timeframe` es parte de la regla.
- **D-03** aprovecha que la versión vulnerable **distingue** los motivos (H-06). Si se corrige con mensajes genéricos, esta regla deja de disparar; es una detección que también verifica el fix.
- **D-04** vigila el activo más sensible: un token ADMIN usado fuera de la red administrativa. El filtro `cidr` es una allowlist, no una verdad absoluta.
- **D-05** cubre la consola H2 (H-03), una superficie que `fixed/` elimina.

## 3. Consultas y alertas simples

### Splunk (SPL)

```spl
index=auth event.action=user_login event.outcome=failure
| stats count by source.ip
| where count > 4
```

```spl
index=auth event.action=user_login
  app.auth.reason IN ("usuario_no_encontrado", "cuenta_inactiva")
| stats dc(user.name) as usuarios count by source.ip
| where usuarios >= 3
```

```spl
index=web url.path="/api/login" http.request.method=POST
| search http.request.body.content="*union select*"
  OR http.request.body.content="*' or *"
  OR http.request.body.content="*sleep(*"
```

```spl
index=auth event.action=token_used user.role=ADMIN event.outcome=success
| where NOT cidrmatch("10.20.0.0/16", source.ip)
```

```spl
index=web url.path="/h2-console*" http.response.status_code=200
```

### Elastic (KQL)

```text
event.action: "user_login" and event.outcome: "failure"
```

```text
event.action: "token_used" and user.role: "ADMIN" and event.outcome: "success"
  and not source.ip: "10.20.0.0/16"
```

Para umbrales en Elastic, usa una regla de detección con `threshold` (por ejemplo, 5 eventos por `source.ip` en 5 minutos); KQL por sí sola no agrega.

### Lectura rápida del JSONL

```bash
jq -c 'select(."x-expected-rules" | length > 0)' evidencias/logs-simulados.jsonl
```

## 4. Cómo validar

### 4.1 Validación automática (recomendada)

```bash
cd laboratorios/laboratorio3
python3 scripts/validate_sigma.py
```

Qué comprueba:

1. **YAML y esquema:** campos obligatorios, UUID, fecha, `logsource`, `detection`, `tags`, `falsepositives`, `level`.
2. **Condiciones:** que `selection`/`filter` existan, que las agregaciones tengan `timeframe` y que la sintaxis sea interpretable.
3. **Matching:** evalúa las 5 reglas contra los 18 eventos y compara con el campo de test `x-expected-rules`.
4. **Resultado:** falla con código 1 ante cualquier error de esquema, falso positivo o falso negativo.

Salida esperada (resumen real en [`evidencias/validacion.txt`](evidencias/validacion.txt)):

```text
[OK] sqli-login: 2 evento(s): evt-010, evt-011
[OK] brute-force: 5 evento(s): evt-004, evt-005, evt-006, evt-007, evt-008
[OK] user-enumeration: 4 evento(s): evt-012, evt-013, evt-014, evt-015
[OK] admin-token-external: 1 evento(s): evt-016
[OK] h2-console-access: 1 evento(s): evt-009
Resumen: 13 coincidencias esperadas, 13 obtenidas, 0 FP, 0 FN
Resultado: OK
```

### 4.2 Probar una regla o un conjunto de eventos

```bash
# Solo una regla
python3 scripts/validate_sigma.py sigma/sqli_login.yml

# Otro archivo de eventos (mismo esquema JSONL)
python3 scripts/validate_sigma.py sigma --events /ruta/a/mis-eventos.jsonl
```

Para un evento nuevo, añade `x-expected-rules` con el `x-lab3-id` de la regla que debería dispararse:

```json
{"@timestamp":"2026-12-03T11:00:00Z","event":{"id":"evt-019","category":"authentication","action":"user_login","outcome":"failure"},"source":{"ip":"203.0.113.200"},"url":{"path":"/api/login"},"x-expected-rules":["brute-force"]}
```

> `x-expected-rules` es metadato de test, no parte del esquema de producción. El validador lo ignora al evaluar Sigma.

### 4.3 Validación manual contra un SIEM

1. Exporta los logs de la app a JSONL con los campos de la sección 1.
2. Reemplaza `evidencias/logs-simulados.jsonl` con tu exporte (o usa `--events`).
3. Ajusta `timeframe` y umbrales según el volumen real.
4. Confirma primero un **caso positivo** (payload SQLi, 5 fallos, ADMIN externo) y luego un **caso negativo** (login normal, ADMIN desde `10.20.0.0/16`).
5. Si una regla no dispara, revisa: nombre exacto del campo, tipo (string vs número), IP en formato CIDR y zona horaria de `@timestamp`.

### 4.4 Validación del YAML

El script usa **PyYAML** si está instalado; si no, su parser mínimo. Para una comprobación independiente del YAML:

```bash
python3 -c "import yaml,glob; [yaml.safe_load(open(f)) for f in glob.glob('sigma/*.yml')]; print('YAML OK')"
```

## 5. Playbook de respuesta

| Detección | Primer paso | Contención | Erradicación / verificación |
|---|---|---|---|
| D-01 SQLi | Confirmar payload y `request.id`; revisar si hubo `200` | Bloquear IP, activar WAF, revisar parámetros | Parametrizar consulta; re-ejecutar `SqlInjectionPocTest`; revisar datos |
| D-02 Fuerza bruta | Contar fallos por IP/usuario; buscar éxitos posteriores | Rate limit, bloquear IP, notificar al usuario | Rotar credenciales si hubo éxito; revisar lockout |
| D-03 Enumeración | Ver usuarios consultados y si son válidos | Rate limit; respuestas genéricas | Corregir H-06; validar que la regla deja de disparar |
| D-04 ADMIN externo | Identificar usuario, `jti`, hora y acción | Revocar token, forzar re-login, bloquear IP | Revisar `token_version`; buscar otros usos del mismo `jti` |
| D-05 Consola H2 | Confirmar acceso y SQL ejecutado | Cerrar consola, aislar host, rotar `sa` | Deshabilitar H2; usuario `app`; revisar integridad de datos |

**Orden de preservación:** no borres logs ni reinicies el servicio antes de exportar la evidencia; registra `event.id`, `source.ip`, `user.name`, `token.jti` y `request.id`.

## 6. Falsos positivos y tuning

- **D-01:** pruebas de seguridad autorizadas, contraseñas con `--` o textos que contengan `union select`. Redacta el body y excluye rangos de escaneo conocidos.
- **D-02:** usuarios que olvidan la contraseña; aplicaciones legítimas con reintentos. Ajusta el umbral y excluye IPs de monitoreo.
- **D-03:** errores de tipeo y cuentas desactivadas de empleados. Si el fix usa mensajes genéricos, la regla debe dejar de recibir `app.auth.reason`; es una señal de que el fix se aplicó.
- **D-04:** administradores en remoto sin VPN oallowlist desactualizada. Mantén la allowlist en configuración y documenta excepciones.
- **D-05:** acceso local durante mantenimiento. Excluye `127.0.0.1` solo si el host está aislado y el acceso está autorizado.

## 7. Límites

- El matching del validador es **simplificado**: no implementa toda la semántica de Sigma (correlaciones, `near`, listas de valores externas, `windash`, etc.).
- La agregación por `timeframe` se aproxima con ventanas sobre los eventos de prueba; un SIEM real usa su propio motor.
- No hay telemetría de endpoint, red, C2 ni integridad de archivos. Las reglas cubren la aplicación, no todo el host.
- Los logs de la app no existen en el Lab 1; este documento define el contrato y lo prueba con eventos simulados.

## 8. Referencias

- [Reglas Sigma del laboratorio](sigma/)
- [Eventos de prueba](evidencias/logs-simulados.jsonl)
- [Notas de evidencia](evidencias/notas-evidencia.md)
- Sigma: <https://sigmahq.io/>
- Sigma specification: <https://github.com/SigmaHQ/sigma-specification>
- MITRE ATT&CK: <https://attack.mitre.org/>
