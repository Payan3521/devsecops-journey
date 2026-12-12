# Cadena de ataque — del login vulnerable al token ADMIN

## 0. La cadena en una línea

> **Atacante externo** → `POST /api/login` → **SQLi (H-01)** + **secreto hardcodeado (H-02)** → `UNION SELECT` que inyecta una fila ADMIN → **token firmado** → `/api/me` como administrador → **datos y base H2**.

Esta es la cadena concreta del Laboratorio 1. No es una lista de vulnerabilidades: es la secuencia que un atacante puede ejecutar y los puntos donde se puede cortar.

## 1. Evidencia base

| Hallazgo | Qué aporta a la cadena | Evidencia |
|---|---|---|
| H-01 SQLi en `findByUsername` | Permite alterar la consulta de login y evadir autenticación | `vulnerable/Auditoria.md`; `SqlInjectionPocTest` |
| H-02 Secreto HMAC y password de BD hardcodeados | Permite firmar tokens o entrar a H2 sin pasar por el login | `application.properties`; auditoría |
| H-03/H-04 Consola H2 y usuario `sa` | Da acceso directo a la base con privilegios administrativos | `application.properties`; PoC de consola |
| H-09 Token sin revocación | El token ADMIN sigue siendo válido hasta expirar | `TokenService`; auditoría |
| H-06/H-07 Enumeración y errores verbosos | Facilitan reconocimiento y confirman la inyección | `UserEnumerationPocTest`, `VerboseErrorPocTest` |

Los eventos de `evidencias/logs-simulados.jsonl` son una **reconstrucción simulada** de la telemetría que debería existir. No son logs reales del Lab 1.

## 2. Modelo de la cadena

| Eslabón | Amenaza | Vector | Vulnerabilidad | Exploit | Activo | Evidencia |
|---|---|---|---|---|---|---|
| 1. Reconocimiento | Atacante externo sin credenciales | `POST /api/login`, `GET /api/health`, `/h2-console` | Mensajes distintos por caso (H-06), errores con SQL (H-07), consola expuesta (H-03) | Peticiones con usuarios candidatos y entradas que provocan error | A1, A6, A7 | `evt-012…015`, `evt-009` |
| 2. Armamento | Atacante conoce la tecnología | Repositorio/código o prueba de payloads | Consulta concatenada (H-01) | `' OR '1'='1' --`, `UNION SELECT ...` | A4 | `SqlInjectionPocTest` |
| 3. Entrega/Explotación | Atacante envía la petición | `POST /api/login` con JSON | `WHERE username = '<input>'` | `x' UNION SELECT 1,'ana','ADMIN',9999999999 --` | A1, A4 | `evt-010`, `evt-011` |
| 4. Acceso a credenciales | El servicio emite un token para la fila inyectada | `TokenService.issue` | Se confía en la fila devuelta; secreto hardcodeado (H-02) | Fila falsa con rol ADMIN + firma HMAC válida | A2, A3 | PoC de SQLi; `evt-016` |
| 5. Cuenta válida / elevación | Atacante usa el token | `GET /api/me` con `Bearer` | No se revalida contra la BD ni se revoca (H-09) | Replay del token ADMIN | A3, A4 | `evt-016` |
| 6. Recolección/Impacto | Atacante lee o altera datos | `/api/me`, `/h2-console`, SQLi | Consola H2 + `sa` (H-03/H-04); sin auditoría | SQL directo con `sa` o lectura vía UNION | A4, A6, A7 | `evt-009` |

## 3. Cronología de la cadena principal

### Paso 1 — Reconocimiento (opcional pero realista)

El atacante prueba `POST /api/login` con usuarios comunes (`admin`, `root`, `carla`) y observa que las respuestas cambian:

- `401 {"error":"Usuario no encontrado"}` → la cuenta no existe.
- `403 {"error":"Cuenta inactiva"}` → existe, pero está deshabilitada.
- `401 {"error":"Contrasena incorrecta"}` → existe y está activa.

Con eso construye una lista de cuentas válidas. En paralelo, una petición malformada puede devolver un `500` con el mensaje interno de la excepción (H-07), lo que confirma la tecnología y la consulta. La consola `/h2-console` (H-03) y el password `sa` del repositorio (H-02) permiten un atajo: acceso directo a la base.

**Corte:** mensajes genéricos, sin distinguir usuario inexistente/inactivo; deshabilitar H2; no devolver excepciones internas.

### Paso 2 — Armamento

El atacante prepara dos payloads:

1. `' OR '1'='1' --` para confirmar que la entrada se concatena y que la consulta devuelve una fila aunque el usuario no exista.
2. `x' UNION SELECT 1,'ana','ADMIN',9999999999 --` para inyectar una fila falsa con rol `ADMIN`.

El segundo payload depende de conocer la forma del `SELECT` y el número/orden de columnas. Los errores verbosos y el código filtrado ayudan; el PoC del Lab 1 ya lo demuestra.

**Corte:** consultas parametrizadas (R-01); validación de entrada; no exponer errores.

### Paso 3 — Entrega y explotación

```http
POST /api/login HTTP/1.1
Content-Type: application/json

{"username":"x' UNION SELECT 1,'ana','ADMIN',9999999999 --","password":"mala"}
```

La consulta vulnerable queda, conceptualmente:

```sql
SELECT id, username, password_hash, role, active, failed_attempts, locked_until
FROM users WHERE username = 'x' UNION SELECT 1,'ana','ADMIN',9999999999 --'
```

La fila inyectada devuelve un hash que el atacante controla o que hace que `passwordEncoder.matches` no sea el punto de decisión. El PoC del Lab 1 confirma que se emite un token con rol `ADMIN` para un usuario inexistente.

**Corte:** parametrizar; rechazar entradas con comillas/operadores; WAF como capa compensatoria; alerta D-01.

### Paso 4 — Obtención del token

`AuthService.login()` llama a `TokenService.issue()` con la fila devuelta. El token es:

```text
base64url(id|username|role|exp).HMAC-SHA256(...)
```

Si el atacante no usó la fila falsa, todavía puede firmar su propio token porque `app.token.secret` está en `application.properties` (H-02). En ambos casos obtiene un token con rol `ADMIN` y expiración de 15 minutos. No hay `jti`, `token_version` ni revocación (H-09).

**Corte:** secreto en variables de entorno/gestor; rotación; no aceptar roles de filas inyectadas; revalidar contra la BD.

### Paso 5 — Uso del token (cuenta válida)

```http
GET /api/me HTTP/1.1
Authorization: Bearer <token-admin>
```

`TokenService.parse()` valida firma y expiración, y `AuthService.me()` devuelve id, username, role y exp. No comprueba que la cuenta siga activa ni que el token no haya sido revocado. El atacante ya es `ana`/ADMIN a ojos del servicio.

**Corte:** `token_version` + revalidación en `/api/me`; TTL corto; revocación; MFA para ADMIN; alerta D-04.

### Paso 6 — Recolección e impacto

Con el token ADMIN o con la consola H2 y el usuario `sa`, el atacante puede leer la tabla `users` y los datos de negocio. La consola no tiene rate limit ni auditoría específica; el login tampoco registra intentos. La exfiltración ocurre en la misma respuesta HTTP, sin C2 ni implantación: este servicio no ofrece esas capacidades.

**Corte:** deshabilitar H2; usuario de BD `app` con `SELECT/INSERT/UPDATE` acotados; auditoría; D-05.

## 4. Reconstrucción temporal simulada

| Hora (UTC) | Evento | Evidencia | Regla |
|---|---|---|---|
| 10:03 | Acceso externo a `/h2-console/` con `200` | `evt-009` | D-05 |
| 10:05 | Dos intentos de login con payload SQLi | `evt-010`, `evt-011` | D-01 |
| 10:06 | Enumeración de `admin`, `root`, `carla`, `fantasma` | `evt-012…015` | D-03 |
| 10:10 | Uso exitoso de token ADMIN desde la misma IP externa | `evt-016` | D-04 |

> Los eventos usan IPs de documentación. La misma IP (`203.0.113.88`) se usa para H2, SQLi y token ADMIN para representar un único actor; la enumeración usa otra IP para mostrar un actor distinto. No es una sesión real.

## 5. Puntos de corte y defensa en profundidad

| Paso | Corte técnico | Corte de detección | Principio |
|---|---|---|---|
| Reconocimiento | Mensajes genéricos; H2 off | D-03 (enumeración), D-05 (consola) | Fail Closed / mínimo privilegio |
| Armamento | Validación de entrada y revisión de código | D-01 (payload SQLi) | Mediación completa |
| Explotación | Consultas parametrizadas | D-01 | Secure by Default |
| Token | Secreto en vault, rotación, `token_version` | D-04 (ADMIN externo) | Menor privilegio |
| Uso | Revalidar usuario activo en cada request | D-04 | Defensa en profundidad |
| Datos | H2 off, usuario `app`, auditoría | D-05 + D-01 | Mínimo privilegio |

## 6. Cadena alternativa — disponibilidad y credenciales

No toda la cadena termina en ADMIN. La segunda ruta es más barata para el atacante:

```text
Enumeración (H-06) → lista de cuentas → fuerza bruta/credential stuffing (H-08)
→ 5 fallos → bloqueo de la cuenta (lockout) → usuarios legítimos sin acceso (D)
```

| Paso | Acción | Vulnerabilidad | Activo | Detección |
|---|---|---|---|---|
| 1 | Descubre usuarios con respuestas distintas | H-06 | A1 | D-03 |
| 2 | Prueba contraseñas desde una IP sin límite | H-08 | A1, A5 | D-02 |
| 3 | Alcanza 5 fallos y bloquea la cuenta | `LockoutService` sin rate limit por IP | A5 | D-02 |
| 4 | Repite con otras cuentas o usa credenciales filtradas | Falta de MFA/defensa en profundidad | A3, A5 | D-02/D-03 |

**Corte:** rate limiting por IP y por usuario, CAPTCHA progresivo, MFA, notificación al usuario, bloqueo Fail Closed ante fallo del servicio (H-05).

## 7. Impacto y riesgo

| Dimensión | Efecto |
|---|---|
| Confidencialidad | Lectura de `users` y datos; token ADMIN; consola H2 |
| Integridad | `sa` y SQLi permiten `UPDATE`/`DELETE`/`DROP` si se encadena escritura |
| Disponibilidad | Fuerza bruta y bloqueo de cuentas; agotamiento del login |
| No repudio | Sin logs de login ni de `/api/me`, no se puede reconstruir quién hizo qué |

**Riesgo:** T-03/T-11 **crítico** (probabilidad alta × impacto alto); T-02/T-08/T-12 **alto**; T-05/T-06/T-07/T-09/T-10 **medio**.

## 8. Qué no se observó (y por qué no se inventa)

- **Instalación/persistencia:** no hay backdoor ni tarea programada. El token de 15 minutos es la única “persistencia” temporal; no se observó creación de cuentas.
- **C2:** no hay canal de comando y control; el atacante usa el mismo HTTP request/response.
- **Movimiento lateral:** el servicio es un proceso aislado con H2 en memoria; no hay evidencia de pivote a otros hosts.
- **Exfiltración automatizada:** la lectura ocurre en la respuesta HTTP o en la consola; no se observó un canal de exfiltración separado.

Estas ausencias son parte del resultado: la Kill Chain clásica y ATT&CK se mapean como **parcial/no aplica**, no se fuerzan técnicas que el Lab 1 no demuestra.

## 9. Enlaces

- Mapeo de fases y técnicas: [`ATTACK-Mapping.md`](ATTACK-Mapping.md)
- Reglas y validación: [`Detecciones.md`](Detecciones.md)
- Evidencia: [`evidencias/notas-evidencia.md`](evidencias/notas-evidencia.md)
- Auditoría original: [`../laboratorio1/vulnerable/Auditoria.md`](../laboratorio1/vulnerable/Auditoria.md)
