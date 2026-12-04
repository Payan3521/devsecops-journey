# Auditoría rápida — Login Service (versión vulnerable)

## 0. Alcance y método

- Revisión estática del código y la configuración en `vulnerable/src/main/`.
- Pruebas dinámicas locales con `curl` contra `http://localhost:8080`.
- Fuera de alcance: escaneo de dependencias, TLS, infraestructura y sistemas de terceros.
- Las severidades son **cualitativas**; el cálculo CVSS y la priorización se hacen en `plan-fixed.md`.

## Resumen ejecutivo (5 líneas)

1. **Activo más valioso**: las credenciales de los usuarios (hashes BCrypt en H2), los tokens firmados y la cuenta con rol `ADMIN`.
2. **Superficie de ataque**: `POST /api/login` público, `GET /api/me`, la consola `/h2-console`, los mensajes de error, los logs y el archivo de configuración.
3. **CWE principal**: `CWE-89` (SQL Injection) en la búsqueda de usuario. Rompe **Confidencialidad** e **Integridad**; además hay `CWE-798`, `CWE-636`, `CWE-204`, `CWE-209`, `CWE-307` y `CWE-250`.
4. **Fail Closed / Menor privilegio**: se viola `Fail Closed` en `AuthService.login()` (el `catch` continúa con el login) y `Menor privilegio` con el usuario de BD `sa` y la consola H2 habilitada. Sí está bien aplicado el uso de parámetros `?` en `LockoutService` y en `insert`.
5. **Riesgo**: probabilidad **alta** (endpoint público, sin autenticación ni límite) × impacto **alto** (suplantación de cualquier usuario) = **Crítico**, prioridad 1.

## 1. Activo más valioso

| Activo | Por qué importa |
|---|---|
| Hashes de contraseña en la tabla `users` | Si se filtran, permiten *credential stuffing* y acceso a otros sistemas. |
| Token HMAC con rol `ADMIN` | Permite suplantar a un administrador mientras esté vigente (15 min). |
| Disponibilidad del servicio | Un bloqueo o abuso del login deja sin acceso a los usuarios legítimos. |

## 2. Superficie de ataque

- `POST /api/login`: público, acepta JSON, sin autenticación previa y sin límite de peticiones.
- `GET /api/me`: depende del header `Authorization`.
- `/h2-console`: consola web de la base de datos habilitada en la configuración.
- Mensajes de error y logs: canal secundario de información.
- `application.properties`: secretos, usuario de BD y rutas.
- Dependencias Maven (no analizadas en esta auditoría).

## 3. Hallazgos

| ID | Hallazgo | CWE | CIA | Principio | Severidad |
|---|---|---|---|---|---|
| H-01 | Inyección SQL al construir el `SELECT` con el `username` pegado al texto | CWE-89 | C + I | Mediación completa | **Crítico** |
| H-02 | Secreto de firma del token y password de BD en texto plano | CWE-798 | C + I | Secure by Default | **Crítico** |
| H-03 | Consola H2 expuesta (`/h2-console`) | CWE-489 / CWE-668 | C + I + D | Menor privilegio | **Alto** |
| H-04 | Usuario de base de datos `sa` (permisos administrativos) | CWE-250 | C + I + D | Menor privilegio | **Alto** |
| H-05 | Fail Open: si falla la consulta de bloqueo, el login continúa | CWE-636 | C + I | Fallo seguro | **Alto** |
| H-06 | Enumeración de usuarios mediante mensajes y códigos distintos | CWE-204 | C | — | **Medio** |
| H-07 | Respuesta 500 devuelve el mensaje interno de la excepción | CWE-209 | C | Fail seguro | **Medio** |
| H-08 | Sin rate limiting global; bloqueo basado solo en nombre de usuario | CWE-307 | D | Defensa en profundidad | **Medio** |
| H-09 | Token sin revocación y con payload legible en base64 | CWE-613 / CWE-200 | C | Mediación completa | **Medio** |
| H-10 | Sin validación de longitud ni formato en las entradas | CWE-20 | D + C | Secure by Default | **Bajo** |

### H-01 — Inyección SQL (CWE-89)

- **Ubicación**: `repository/UserRepository.java → findByUsername(String username)`.
- **Qué ocurre**: la consulta se arma como `... WHERE username = '" + username + "'"`. El valor del usuario se concatena dentro del texto SQL, en vez de pasar como parámetro `?`.
- **Evidencia observada**:

```bash
curl -i -X POST http://localhost:8080/api/login \
  -H "Content-Type: application/json" \
  -d '{"username":"x'"'"' OR '"'"'1'"'"'='"'"'1'"'"' --","password":"mala"}'
# HTTP 401  {"error":"Contrasena incorrecta"}
```

  Un usuario inexistente produce "Contraseña incorrecta" en lugar de "Usuario no encontrado": la consulta devolvió una fila aunque `x' OR '1'='1' --` no existe.
- **Impacto**: lectura de datos, evasión de autenticación y potencial escritura. Rompe Confidencialidad e Integridad.
- **Potencial (a validar con PoC)**: una consulta `UNION SELECT` podría inyectar una fila falsa con un hash conocido y obtener un token con rol `ADMIN`.

### H-02 — Secretos hardcodeados (CWE-798)

- **Ubicación**: `src/main/resources/application.properties`.
- **Qué ocurre**: `app.token.secret=lab1-super-secret-signing-key-2026` y `spring.datasource.password=Lab2026!` están en el repositorio.
- **Impacto**: quien tenga el código puede firmar tokens válidos para cualquier usuario/rol y conectarse a la BD. Rompe Confidencialidad e Integridad.

### H-03 — Consola H2 expuesta (CWE-489 / CWE-668)

- **Ubicación**: `application.properties` → `spring.h2.console.enabled=true`, `spring.h2.console.path=/h2-console`.
- **Evidencia**: en el arranque aparece `H2 console available at '/h2-console'`.
- **Impacto**: interfaz web directa a la BD con credenciales conocidas (H-02, H-04). Aumenta la superficie de ataque.

### H-04 — Usuario de BD con privilegios excesivos (CWE-250)

- **Ubicación**: `application.properties` → `spring.datasource.username=sa`.
- **Impacto**: el proceso de la app tiene privilegios administrativos sobre la base de datos; cualquier inyección o compromiso hereda esos permisos (`DROP`, esquema, etc.). Viola **Menor privilegio**.

### H-05 — Fail Open en el bloqueo (CWE-636)

- **Ubicación**: `service/AuthService.java → login()`, bloque `try { locked = lockout.isLocked(username); } catch (Exception e) { log.warn(...); }`.
- **Qué ocurre**: ante una excepción al consultar el estado de bloqueo, se registra un aviso pero `locked` queda en `false` y el flujo continúa.
- **Impacto**: si el servicio de bloqueo falla, se pueden seguir intentando contraseñas. Es exactamente el patrón "MAL (Fail Open)" del apunte de principios. **Confirmar con PoC** forzando una excepción en `LockoutService`.

### H-06 — Enumeración de usuarios (CWE-204)

- **Ubicación**: `service/AuthService.java → login()`.
- **Qué ocurre**: respuestas distintas según el caso:

| Caso | Código | Cuerpo |
|---|---|---|
| Usuario no existe | 401 | `{"error":"Usuario no encontrado"}` |
| Usuario inactivo | 403 | `{"error":"Cuenta inactiva"}` |
| Password incorrecta | 401 | `{"error":"Contrasena incorrecta"}` |

- **Evidencia parcial observada**: el caso de password incorrecta responde 401 con ese mensaje. Los otros dos se confirma leyendo el código y se validan en Postman.
- **Impacto**: un atacante puede descubrir qué cuentas existen y cuáles están inactivas. Rompe Confidencialidad.

### H-07 — Error con información interna (CWE-209)

- **Ubicación**: `web/GlobalExceptionHandler.java → handleUnexpected(Exception ex)`.
- **Qué ocurre**: ante cualquier excepción no controlada se devuelve `{"error": ex.getMessage()}` con HTTP 500.
- **Impacto**: puede exponer SQL, nombres de tablas o rutas internas. Pendiente de PoC con una entrada que provoque error de base de datos.

### H-08 — Sin rate limiting (CWE-307)

- **Ubicación**: `web/AuthController.java → login()` y `service/LockoutService.java`.
- **Qué ocurre**: no hay límite de peticiones por IP; el bloqueo depende solo del nombre de usuario y se guarda en memoria.
- **Impacto**: fuerza bruta, *credential stuffing* y bloqueo deliberado de cuentas de terceros. Rompe Disponibilidad.

### H-09 — Token sin revocación y payload legible (CWE-613 / CWE-200)

- **Ubicación**: `security/TokenService.java → issue()` y `parse()`.
- **Qué ocurre**: el payload es base64 con `id|username|role|exp`; solo se valida firma y expiración. No hay revocación ni comprobación de que el usuario siga activo en `/api/me`.
- **Lo que sí está bien**: HMAC-SHA256, expiración y comparación con `MessageDigest.isEqual` (constante en tiempo).
- **Impacto**: un token sigue siendo válido hasta expirar aunque la cuenta se desactive. Confidencialidad.

### H-10 — Entradas sin validación de formato/longitud (CWE-20)

- **Ubicación**: `web/AuthController.java → login()` solo verifica que no estén vacíos.
- **Impacto**: entradas muy largas o con caracteres especiales llegan hasta la consulta y a los mensajes de error. Disponibilidad y Confidencialidad.

## 4. Controles que sí están correctos

- Contraseñas guardadas con **BCrypt**, nunca en texto plano.
- Firma HMAC con comparación constante en tiempo y expiración del token.
- Consultas **parametrizadas** en `LockoutService` (`?`) y en `UserRepository.insert`.
- La cuenta inactiva se comprueba antes de emitir token.
- Forma de respuesta de error consistente (`{"error": "..."}`).
- Tests funcionales que cubren login, error de password y `/api/me`.

## 5. Riesgo y prioridad

| Hallazgo | Probabilidad | Impacto | Riesgo | Prioridad |
|---|---|---|---|---|
| H-01 SQLi | Alta (público, sin login, payload trivial) | Alto (suplantación y datos) | **Crítico** | 1 |
| H-02 Secretos | Media-Alta (requiere acceso al repo) | Crítico (firma de tokens y BD) | **Alto** | 2 |
| H-03 / H-04 BD y consola | Media | Alto | **Alto** | 3 |
| H-05 Fail Open | Media (depende de un fallo previo) | Alto | **Alto** | 4 |
| H-06 / H-07 / H-08 | Alta / Media / Alta | Medio | **Medio** | 5 |
| H-09 / H-10 | Media | Bajo-Medio | **Bajo** | 6 |

> CVSS mide severidad técnica; aquí el riesgo incluye exposición real. Por eso H-02 es crítico en severidad pero su probabilidad depende de quién vea el repositorio.

## 6. Evidencias validadas con JUnit

Los PoC están en `vulnerable/src/test/java/com/devsecops/lab1/poc/` y se ejecutan con `mvn test`. Pasan justamente porque documentan el comportamiento inseguro actual.

| Hallazgo | Prueba | Resultado esperado (versión vulnerable) |
|---|---|---|
| H-01 | `SqlInjectionPocTest` | `' OR '1'='1' --` devuelve una fila; `UNION SELECT` emite un token `ADMIN` para un usuario inexistente |
| H-05 | `FailOpenPocTest` | Con `LockoutService` lanzando excepción, el login responde `200` y emite token |
| H-06 | `UserEnumerationPocTest` | Tres mensajes/códigos distintos según el estado de la cuenta |
| H-07 | `VerboseErrorPocTest` | Un error de base de datos devuelve `500` con detalle interno (`SQL`) |

Estado de la suite de la versión vulnerable: **9 pruebas en verde** (4 funcionales + 5 PoC).

El plan de corrección está en `vulnerable/plan-fixed.md`; la versión corregida, sus 20 pruebas y la re-auditoría están en `../fixed/`.
