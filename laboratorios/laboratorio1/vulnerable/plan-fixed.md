# Plan de corrección — Login Service

Objetivo: cerrar los 10 hallazgos de `Auditoria.md` en una versión `fixed/`, sin romper la funcionalidad ni los controles que ya estaban bien (BCrypt, firma HMAC, expiración de token, consultas parametrizadas en `LockoutService`).

## Criterios de priorización

- **P1**: explotable sin autenticación y con impacto directo en confidencialidad/integridad.
- **P2**: exposición de infraestructura o fallo de un control de seguridad.
- **P3**: filtración de información o abuso de disponibilidad.
- **P4**: endurecimiento y deuda técnica.

## Tabla de cambios

| ID | Hallazgo | Cambio propuesto | Prioridad | Criterio de aceptación |
|---|---|---|---|---|
| H-01 | SQL Injection en `findByUsername` | Consulta parametrizada con `?` | P1 | `' OR '1'='1' --` y `UNION SELECT` → 401, sin token |
| H-02 | Secretos en `application.properties` | `TOKEN_SECRET`, `DB_ADMIN_PASSWORD` y `DB_APP_PASSWORD` por variables de entorno, sin valor por defecto | P1 | La app falla al arrancar si falta una variable |
| H-03 | Consola H2 expuesta | `spring.h2.console.enabled=false` | P2 | `/h2-console` → 404 |
| H-04 | Usuario de BD `sa` | Bootstrap crea usuario `app` con solo `SELECT, INSERT, UPDATE` sobre `users` | P2 | `DELETE FROM users WHERE 1=0` y `CREATE TABLE` fallan con ese usuario |
| H-05 | Fail Open en el bloqueo | Ante excepción de `LockoutService`, responder 503 y no continuar | P2 | Con el servicio caído, el login no emite token |
| H-06 | Enumeración de usuarios | Un único 401 `Credenciales invalidas` para usuario inexistente, inactivo o password incorrecta | P3 | Los tres casos devuelven el mismo código y cuerpo |
| H-07 | Error 500 con detalle interno | 500 genérico al cliente; detalle solo en el log del servidor | P3 | La respuesta no contiene SQL, tablas ni rutas |
| H-08 | Sin rate limiting | Ventana fija por IP en el controlador de login | P3 | Superado el límite → 429 |
| H-09 | Token sin revocación | Campo `token_version` en `users`; `/api/me` revalida existencia, estado activo y versión | P4 | Token de cuenta desactivada o versión anterior → 401 |
| H-10 | Entradas sin validación | Bean Validation: `@NotBlank`, `@Size` en `LoginRequest` | P4 | Vacío o exceso de longitud → 400 |

## Detalle por hallazgo

### H-01 — SQL Injection (P1)

- **Archivo**: `repository/UserRepository.java`.
- **Antes**: `... WHERE username = '" + username + "'"`.
- **Después**: `... WHERE username = ?` con `jdbc.query(sql, mapper, username)`.
- **Prueba**: `SecurityTest.sqlInjectionIsBlocked` y `sqlInjectionUnionIsBlocked`.
- **Riesgo residual**: ninguno esperado; se mantiene el uso de parámetros en todas las consultas.

### H-02 — Secretos hardcodeados (P1)

- **Archivo**: `application.properties`.
- **Antes**: `app.token.secret=...` y `spring.datasource.password=...`.
- **Después**: `app.token.secret=${TOKEN_SECRET}`, `app.db.admin-password=${DB_ADMIN_PASSWORD}`, `app.db.password=${DB_APP_PASSWORD}`.
- **Operación**: `README.md` documenta exportar las variables; `.env.example` solo lista nombres.
- **Prueba**: arranque sin variables → fallo de resolución de placeholder.
- **Riesgo residual**: rotación manual de secretos (fuera del alcance del lab).

### H-03 — Consola H2 (P2)

- **Cambio**: `spring.h2.console.enabled=false`.
- **Prueba**: `GET /h2-console` → 404.

### H-04 — Menor privilegio en BD (P2)

- **Cambio**: `config/DataSourceConfig.java` crea la base y el usuario `app` como administrador; la aplicación corre con `app`, que solo tiene `SELECT, INSERT, UPDATE` sobre `users`.
- **Prueba**: `LeastPrivilegeTest` intenta `DELETE` y `CREATE TABLE` con el usuario de la app y espera error.
- **Limitación**: H2 en memoria; en el Lab 2 se replicará con PostgreSQL y roles reales.

### H-05 — Fail Closed (P2)

- **Cambio**: `AuthService.login` ya no ignora la excepción: registra el error y responde `503 Servicio no disponible`; no se evalúa la contraseña ni se emite token.
- **Prueba**: `SecurityTest.loginFailsClosedWhenLockoutServiceFails` con `@MockitoBean`.

### H-06 — Enumeración (P3)

- **Cambio**: un solo mensaje `Credenciales invalidas` (401) para los tres casos; se ejecuta un hash “dummy” cuando el usuario no existe para reducir la diferencia de tiempo.
- **Prueba**: `SecurityTest.allAuthenticationFailuresLookTheSame`.

### H-07 — Errores verbosos (P3)

- **Cambio**: `GlobalExceptionHandler` responde `{"error":"Error interno"}` y registra el detalle solo en el servidor; se añaden handlers para JSON inválido y validación.
- **Prueba**: `SecurityTest.errorsDoNotLeakInternals`.

### H-08 — Rate limiting (P3)

- **Cambio**: `service/RateLimitService.java` con ventana fija por IP (`app.rate-limit.max-per-window`, `window-seconds`) y `429` al excederla.
- **Prueba**: `RateLimitTest` con límite bajo y una IP simulada.
- **Limitación**: estado en memoria, válido para una sola instancia.

### H-09 — Revocación de token (P4)

- **Cambio**: `users.token_version`; el token incluye la versión; `/api/me` valida usuario existente, activo y versión coincidente.
- **Prueba**: `TokenRevocationTest` incrementa la versión y verifica 401.

### H-10 — Validación de entrada (P4)

- **Cambio**: `LoginRequest` con `@NotBlank` y `@Size`; `@Valid` en el controlador.
- **Prueba**: `SecurityTest.invalidInputIsRejected`.

## Orden de ejecución

1. P1: H-01 y H-02 (sin ellos, el resto no importa).
2. P2: H-03, H-04 y H-05.
3. P3: H-06, H-07 y H-08.
4. P4: H-09 y H-10.
5. Re-auditoría y documentación.

## Definition of Done

- [x] Todos los hallazgos con su prueba asociada.
- [x] `mvn test` en `fixed/` en verde (20 pruebas).
- [x] Los PoC de `vulnerable/` siguen demostrando el fallo original (9 pruebas).
- [x] `fixed/Auditoria.md` marca cada H-xx como cerrado con evidencia.
- [x] `README.md` del laboratorio actualizado con el estado final.

> Estado: **plan ejecutado**. La versión corregida vive en `../fixed/`.
