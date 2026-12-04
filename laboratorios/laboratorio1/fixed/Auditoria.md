# Re-auditoría — Login Service (versión corregida)

## 0. Alcance y método

- Revisión estática de `fixed/src/main/` contra los hallazgos de `../vulnerable/Auditoria.md`.
- Pruebas automatizadas con `mvn test` (**20 pruebas en verde**).
- Verificación manual del arranque real y de los payloads del ataque con `curl` contra `http://localhost:8081`.
- Fuera de alcance: TLS, infraestructura, MFA, escaneo de dependencias y rotación automática de secretos.

## Resultado general

| Métrica | Resultado |
|---|---|
| Hallazgos abiertos al inicio | 10 |
| Hallazgos cerrados | **10** |
| Pruebas automatizadas | **20 / 20** |
| Payloads de SQLi reproducidos | Bloqueados (`401`) |
| Consola H2 | No expuesta (`404`) |
| Arranque sin secretos | Falla a propósito |

## 1. Estado de los hallazgos

| ID | Hallazgo original | Estado | Evidencia |
|---|---|---|---|
| H-01 | Inyección SQL en `findByUsername` | **Cerrado** | Consulta con `?`; `SecurityTest.sqlInjectionPayloadsAreBlocked` |
| H-02 | Secretos hardcodeados | **Cerrado** | `${DB_ADMIN_PASSWORD}`, `${DB_APP_PASSWORD}`, `${TOKEN_SECRET}` sin default; arranque sin variables falla |
| H-03 | Consola H2 expuesta | **Cerrado** | `spring.h2.console.enabled=false`; `AuthFlowTest.h2ConsoleIsNotExposed` y `GET /h2-console → 404` |
| H-04 | Usuario de BD `sa` | **Cerrado** | Usuario `app` con solo `SELECT/INSERT/UPDATE`; `LeastPrivilegeTest` |
| H-05 | Fail Open en el bloqueo | **Cerrado** | Excepción de `LockoutService` → `503`; `SecurityTest.loginFailsClosedWhenLockoutServiceFails` |
| H-06 | Enumeración de usuarios | **Cerrado** | `Credenciales invalidas` para los tres casos; `SecurityTest.authenticationFailuresAreIndistinguishable` |
| H-07 | Error 500 con detalle interno | **Cerrado** | `Error interno` + detalle solo en logs; `ErrorHandlingTest.unexpectedErrorsDoNotLeakInternals` |
| H-08 | Sin rate limiting | **Cerrado** | `429` tras el límite por IP; `RateLimitTest.burstsAreRejectedWith429` |
| H-09 | Token sin revocación | **Cerrado** | `token_version` + revalidación de usuario activo; `TokenRevocationTest` |
| H-10 | Entradas sin validación | **Cerrado** | `@NotBlank` + `@Size`; `SecurityTest.blankInputIsRejected` y `oversizedInputIsRejected` |

## 2. Detalle de la verificación

### H-01 — SQL Injection

- **Antes**: `WHERE username = '" + username + "'"`.
- **Ahora**: `WHERE username = ?` con el valor como parámetro.
- **Evidencia manual**:

```bash
curl -s -w " [%{http_code}]\n" -X POST http://localhost:8081/api/login \
  -H 'Content-Type: application/json' \
  -d "{\"username\":\"' OR '1'='1' --\",\"password\":\"x\"}"
# {"error":"Credenciales invalidas"} [401]

curl -s -w " [%{http_code}]\n" -X POST http://localhost:8081/api/login \
  -H 'Content-Type: application/json' \
  -d "{\"username\":\"x' UNION SELECT 1,'a','b','c',TRUE,0,NULL,0 --\",\"password\":\"x\"}"
# {"error":"Credenciales invalidas"} [401]
```

- **Prueba**: `SecurityTest.sqlInjectionPayloadsAreBlocked`.

### H-02 — Secretos

- **Antes**: `app.token.secret=lab1-super-secret-signing-key-2026` y `spring.datasource.password=Lab2026!`.
- **Ahora**: los tres secretos se leen de variables de entorno y no tienen valor por defecto.
- **Evidencia**: arrancar sin variables produce `Could not resolve placeholder 'DB_ADMIN_PASSWORD'` y termina con código 1.
- **Nota**: `TOKEN_SECRET` además exige al menos 32 caracteres al construir `TokenService`.

### H-03 — Consola H2

- **Ahora**: `spring.h2.console.enabled=false`.
- **Evidencia**: `GET /h2-console` → `404 {"error":"No encontrado"}`. Se añadió manejo explícito de rutas inexistentes para no devolver un `500` genérico.

### H-04 — Mínimo privilegio en base de datos

- **Ahora**: `DataSourceConfig` crea el esquema y el usuario `app` con el administrador; la aplicación se conecta como `app`.
- **Privilegios**: `SELECT, INSERT, UPDATE` sobre `users`. Sin `DELETE`, sin `CREATE`, sin administración.
- **Evidencia** (`LeastPrivilegeTest`):
  - `SELECT COUNT(*) FROM users` funciona.
  - `DELETE FROM users WHERE 1 = 0` falla.
  - `CREATE TABLE should_not_exist (...)` falla.
- **Límite**: H2 en memoria no replica roles de PostgreSQL; la equivalencia real se hará en el Laboratorio 2.

### H-05 — Fail Closed

- **Antes**: el `catch` registraba el aviso y continuaba el login.
- **Ahora**: el `catch` registra el error y responde `503 Servicio no disponible`; no se evalúa la contraseña ni se emite token.
- **Evidencia**: `SecurityTest.loginFailsClosedWhenLockoutServiceFails` (con `@MockitoBean` que lanza excepción).

### H-06 — Enumeración de usuarios

- **Antes**: `Usuario no encontrado` (401), `Cuenta inactiva` (403), `Contrasena incorrecta` (401).
- **Ahora**: `401 {"error":"Credenciales invalidas"}` en los tres casos, incluida una cuenta bloqueada.
- **Mitigación de tiempo**: cuando el usuario no existe se ejecuta un hash “dummy” para reducir la diferencia temporal.
- **Evidencia**: `SecurityTest.authenticationFailuresAreIndistinguishable` y `lockedAccountReturnsGenericMessage`.

### H-07 — Errores verbosos

- **Ahora**: `GlobalExceptionHandler` responde `500 {"error":"Error interno"}`; el detalle queda solo en el log del servidor.
- **También**: JSON inválido y validación responden `400 {"error":"Solicitud invalida"}`.
- **Evidencia**: `ErrorHandlingTest.unexpectedErrorsDoNotLeakInternals` (simula un `RuntimeException` con texto `SQL: SELECT password_hash FROM users` y comprueba que no aparece en la respuesta).

### H-08 — Rate limiting

- **Ahora**: `RateLimitService` aplica una ventana fija por IP (`app.rate-limit.max-per-window`, `app.rate-limit.window-seconds`).
- **Evidencia**: `RateLimitTest.burstsAreRejectedWith429` con límite 3; el cuarto intento responde `429`.
- **Límite**: estado en memoria, válido para una sola instancia.

### H-09 — Revocación de token

- **Ahora**: la tabla `users` tiene `token_version`; el token incluye esa versión. `/api/me` busca al usuario, exige que siga activo y que la versión coincida.
- **Evidencia**:
  - `TokenRevocationTest.tokenIsRejectedAfterVersionChange` incrementa la versión y el token anterior recibe `401`.
  - `TokenRevocationTest.tokenIsRejectedAfterAccountIsDisabled` desactiva la cuenta y el token anterior recibe `401`.
- **Nota**: el payload sigue siendo base64 legible, pero solo contiene `id`, usuario, rol, expiración y versión; no incluye secretos. La confidencialidad no depende de ocultar el payload, sino de la firma HMAC y la revalidación.

### H-10 — Validación de entrada

- **Ahora**: `LoginRequest` usa `@NotBlank` y `@Size` (`username` ≤ 50, `password` ≤ 200); el controlador usa `@Valid`.
- **Evidencia**: `SecurityTest.blankInputIsRejected` y `oversizedInputIsRejected` → `400`.

## 3. Controles nuevos

| Control | Dónde |
|---|---|
| Consultas parametrizadas | `UserRepository`, `LockoutService` |
| Secretos por entorno + longitud mínima | `application.properties`, `TokenService` |
| Fail Closed | `AuthService.login` |
| Mensajes uniformes + hash dummy | `AuthService.login` |
| Errores genéricos y 404 correcto | `GlobalExceptionHandler` |
| Rate limiting por IP | `RateLimitService`, `AuthController` |
| Revocación por versión y estado | `TokenService`, `AuthService.me`, `UserRepository.findById` |
| Mínimo privilegio en BD | `DataSourceConfig`, `LeastPrivilegeTest` |
| Validación de entrada | `LoginRequest` |

## 4. Pruebas (20/20 en verde)

| Clase | Pruebas | Qué cubre |
|---|---|---|
| `AuthFlowTest` | 7 | Salud, login válido, password mala, `/api/me`, token manipulado, consola H2 |
| `SecurityTest` | 6 | SQLi, enumeración, Fail Closed, cuenta bloqueada, entradas vacías y largas |
| `RateLimitTest` | 1 | `429` al superar el límite |
| `TokenRevocationTest` | 2 | Cambio de versión y cuenta desactivada |
| `LeastPrivilegeTest` | 3 | Lectura permitida; `DELETE` y `CREATE` denegados |
| `ErrorHandlingTest` | 1 | Error 500 sin fuga de información |

## 5. Riesgos residuales y siguientes pasos

| Riesgo | Estado | Dónde se aborda |
|---|---|---|
| Rate limiter en memoria (una instancia) | Aceptado para el lab | Redis/API gateway en el Lab 2 |
| H2 en memoria y bootstrap con administrador | Aceptado para el lab | PostgreSQL con roles y migraciones (Flyway/Liquibase) en el Lab 2 |
| Rotación de secretos manual | Pendiente | Gestor de secretos/Vault |
| Sin MFA ni detección de login anómalo | Pendiente | Laboratorio de identidad |
| TLS y cabeceras de seguridad | Fuera de alcance | Laboratorio de despliegue |
| Escaneo de dependencias (CVE) | Fuera de alcance | Pipeline DevSecOps (Trivy/Semgrep/ZAP) |

## 6. Conclusión

Los 10 hallazgos de la auditoría original quedan cerrados y verificados con pruebas automatizadas y con la reproducción manual de los payloads. La funcionalidad se conserva (login, token y perfil) y los controles que ya estaban bien en la versión vulnerable (BCrypt, HMAC, expiración, consultas parametrizadas en el bloqueo) se mantienen.
