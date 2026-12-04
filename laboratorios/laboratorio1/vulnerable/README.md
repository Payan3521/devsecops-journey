# Login Service — Laboratorio 1

Servicio de autenticación con usuario y contraseña que emite un token de acceso y expone el perfil del usuario autenticado. Forma parte del Laboratorio 1 de `devsecops-journey`.

> Material educativo. No usar en producción.

## Stack

- Java 21
- Spring Boot 3.5
- Maven
- H2 en memoria
- BCrypt para contraseñas

## Requisitos

- JDK 21
- Maven 3.9+

## Ejecutar

```bash
cd laboratorios/laboratorio1/vulnerable
mvn spring-boot:run
```

La API queda en `http://localhost:8080`.

## Cuentas de prueba

Todas usan la contraseña `Password123!`.

| Usuario | Rol   | Estado   |
|---------|-------|----------|
| `ana`   | ADMIN | Activa   |
| `bruno` | USER  | Activa   |
| `carla` | USER  | Inactiva |

Las cuentas se crean al arrancar la aplicación; la base H2 vive en memoria y se reinicia en cada ejecución.

## Endpoints

### `GET /api/health`

```bash
curl http://localhost:8080/api/health
```

### `POST /api/login`

```bash
curl -i -X POST http://localhost:8080/api/login \
  -H "Content-Type: application/json" \
  -d '{"username":"ana","password":"Password123!"}'
```

Respuesta esperada:

```json
{
  "token": "<token>",
  "expiresIn": 900,
  "user": { "id": 1, "username": "ana", "role": "ADMIN" }
}
```

### `GET /api/me`

```bash
curl -i http://localhost:8080/api/me \
  -H "Authorization: Bearer <token>"
```

## Pruebas

```bash
mvn test
```

## Estructura

```
src/main/java/com/devsecops/lab1/
├── LoginServiceApplication.java
├── config/DataInitializer.java
├── model/            # DTOs y modelo de usuario
├── repository/       # acceso a datos
├── security/         # emisión y validación de tokens
├── service/          # lógica de autenticación y bloqueo
└── web/              # controlador y manejo de errores
```
