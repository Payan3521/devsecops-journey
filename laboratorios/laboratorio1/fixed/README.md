# Login Service (versión corregida) — Laboratorio 1

Versión corregida del servicio de autenticación del Laboratorio 1. Mantiene la misma API que `../vulnerable/`, pero cierra los 10 hallazgos documentados en `../vulnerable/Auditoria.md`.

> Material educativo. No usar en producción.

## Diferencias con la versión vulnerable

| Tema | `vulnerable/` | `fixed/` |
|---|---|---|
| Consulta de login | Concatenación de SQL | Consulta parametrizada (`?`) |
| Secretos | En `application.properties` | Variables de entorno obligatorias |
| Consola H2 | Habilitada en `/h2-console` | Deshabilitada |
| Usuario de BD | `sa` (administrador) | `app` con solo `SELECT/INSERT/UPDATE` |
| Fallo del bloqueo | Continúa el login (Fail Open) | Responde `503` (Fail Closed) |
| Mensajes de error | Distintos por caso | `Credenciales invalidas` para todos |
| Errores 500 | Devuelven el mensaje interno | Mensaje genérico; detalle solo en logs |
| Fuerza bruta | Sin límite por IP | `429` al superar el límite |
| Revocación de token | Sin revocación | `token_version` + revalidación en `/api/me` |
| Validación de entrada | Solo “no vacío” | Bean Validation (`@NotBlank`, `@Size`) |

## Stack

- Java 21
- Spring Boot 3.5
- Maven
- H2 en memoria
- BCrypt para contraseñas
- Bean Validation
- HMAC-SHA256 para tokens

## Requisitos

- JDK 21
- Maven 3.9+

## Variables de entorno (obligatorias)

La aplicación **no arranca** si falta alguna. No tienen valor por defecto a propósito.

| Variable | Uso |
|---|---|
| `DB_ADMIN_PASSWORD` | Contraseña del usuario `sa`; solo se usa al arrancar para crear el esquema y el usuario restringido. |
| `DB_APP_PASSWORD` | Contraseña del usuario `app`, con el que corre la aplicación. |
| `TOKEN_SECRET` | Clave de firma HMAC de los tokens. Debe tener al menos 32 caracteres. |

```bash
export DB_ADMIN_PASSWORD='una-clave-larga-para-admin'
export DB_APP_PASSWORD='otra-clave-larga-para-app'
export TOKEN_SECRET='clave-de-firma-de-al-menos-32-caracteres'
```

`.env.example` solo contiene nombres y valores de ejemplo; nunca subas un `.env` real.

## Ejecutar

```bash
cd laboratorios/laboratorio1/fixed
mvn spring-boot:run
```

La API queda en `http://localhost:8081`.

> El puerto 8081 permite levantar `vulnerable/` (8080) y `fixed/` (8081) al mismo tiempo para comparar respuestas.

## Cuentas de prueba

Todas usan la contraseña `Password123!`.

| Usuario | Rol   | Estado   |
|---------|-------|----------|
| `ana`   | ADMIN | Activa   |
| `bruno` | USER  | Activa   |
| `carla` | USER  | Inactiva |

Las cuentas se crean al arrancar; la base H2 vive en memoria y se reinicia en cada ejecución.

## Endpoints

### `GET /api/health`

```bash
curl -i http://localhost:8081/api/health
```

### `POST /api/login`

```bash
curl -i -X POST http://localhost:8081/api/login \
  -H "Content-Type: application/json" \
  -d '{"username":"ana","password":"Password123!"}'
```

Respuesta correcta:

```json
{
  "token": "<token>",
  "expiresIn": 900,
  "user": { "id": 1, "username": "ana", "role": "ADMIN" }
}
```

Todos los fallos de autenticación responden lo mismo:

```json
{ "error": "Credenciales invalidas" }
```

### `GET /api/me`

```bash
curl -i http://localhost:8081/api/me \
  -H "Authorization: Bearer <token>"
```

El token se revalida contra la base: si el usuario fue desactivado o su `token_version` cambió, responde `401`.

## Pruebas

```bash
mvn test
```

20 pruebas: flujo funcional, SQLi, Fail Closed, enumeración, validación, rate limiting, revocación de token, mínimo privilegio y errores sin fuga de información.

## Estructura

```
src/main/java/com/devsecops/lab1/
├── LoginServiceApplication.java
├── config/
│   ├── DataSourceConfig.java   # bootstrap admin + usuario restringido
│   └── DataInitializer.java    # cuentas de prueba
├── model/                      # DTOs, usuario y claims
├── repository/                 # consultas parametrizadas
├── security/                   # emisión/validación de tokens
├── service/                    # autenticación, bloqueo y rate limit
└── web/                        # controlador y manejo de errores
```

## Límites conocidos

- H2 en memoria: el usuario restringido demuestra el concepto, pero los roles reales se harán con PostgreSQL en el Laboratorio 2.
- El rate limiter es en memoria: válido para una sola instancia. En producción se usa Redis o un API gateway.
- El bootstrap de la base usa el usuario administrador solo al arrancar; en producción se separa en migraciones/roles.
- TLS, MFA, rotación automática de secretos y escaneo de dependencias quedan fuera del alcance de este laboratorio.
