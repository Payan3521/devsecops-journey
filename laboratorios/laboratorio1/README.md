# Laboratorio 1 — Fundamentos de AppSec: auditoría de un login

## ¿De qué trata?

Un servicio de autenticación en Java (Spring Boot) con un endpoint de login y un endpoint de perfil. El objetivo no es solo que funcione, sino **auditarlo, planificar su corrección, corregirlo y volver a auditarlo**. Es la primera entrega práctica del recorrido `devsecops-journey`.

## Objetivos de aprendizaje

- Identificar activos, superficie de ataque y propiedades de la tríada CIA en código real.
- Relacionar hallazgos con CWE, principios de diseño seguro y riesgo (Probabilidad × Impacto).
- Producir evidencia reproducible: revisión de código, peticiones HTTP y tests JUnit.
- Escribir un plan de corrección priorizado y verificarlo con una re-auditoría.

## Temas aplicados

| Tema (apunte) | Cómo se aplica aquí | Artefacto |
|---|---|---|
| [Tríada CIA y vocabulario de riesgo](../../teoria/triada-cia/Triada-CIA.md) | Clasificar cada hallazgo por propiedad rota y nombrar activo/superficie/amenaza/vulnerabilidad | `vulnerable/Auditoria.md` |
| [Cómo operan los ataques](../../teoria/como-operan-los-ataques/Como-Operan-Los-Ataques.md) | Explicar cómo se encadenan los hallazgos (secreto → acceso → escalada → datos) | `vulnerable/Auditoria.md` |
| [Estándares CWE/CVE/CVSS/CPE](../../teoria/estandares-identificacion-severidad/Estandares-Identificacion-Severidad.md) | Etiquetar cada hallazgo con su CWE y distinguir severidad técnica de riesgo | `vulnerable/Auditoria.md`, `vulnerable/plan-fixed.md` |
| [6 principios de diseño seguro](../../teoria/principios-diseno-seguro/Principios-Diseno-Seguro.md) | Revisar Fail Closed, Menor privilegio, Mediación completa y Secure by Default | `vulnerable/Auditoria.md`, `fixed/` |
| Riesgo = Probabilidad × Impacto | Priorizar qué se arregla primero | `vulnerable/plan-fixed.md` |
| Defensa en profundidad y triage | Capas compensatorias y criterio de cierre | `fixed/Auditoria.md` |

## Estructura

```
laboratorios/laboratorio1/
├── README.md              # este documento
├── de-que-trata.md        # borrador
├── vulnerable/
│   ├── README.md          # ejecución y cuentas de prueba
│   ├── Auditoria.md       # 10 hallazgos + evidencias PoC
│   ├── plan-fixed.md      # plan de corrección priorizado
│   └── src/               # código + tests funcionales y PoC
└── fixed/
    ├── README.md          # variables de entorno y ejecución
    ├── Auditoria.md       # re-auditoría: los 10 hallazgos cerrados
    ├── .env.example       # nombres de variables, sin secretos reales
    └── src/               # código corregido + 20 pruebas
```

## Flujo de trabajo

1. **Código base**: `vulnerable/` con el servicio funcionando y tests funcionales.
2. **Auditoría**: revisión estática + pruebas en Postman/curl → `vulnerable/Auditoria.md`.
3. **Plan**: hallazgo → cambio → prioridad → criterio de aceptación → `vulnerable/plan-fixed.md`.
4. **Corrección**: `fixed/` con los cambios y tests PoC que demuestran el antes y el después.
5. **Re-auditoría**: `fixed/Auditoria.md` con cada hallazgo marcado como cerrado.

## Cómo ejecutar

### Versión vulnerable (puerto 8080)

```bash
cd laboratorios/laboratorio1/vulnerable
mvn spring-boot:run      # http://localhost:8080
mvn test                 # 9 pruebas: 4 funcionales + 5 PoC
```

### Versión corregida (puerto 8081)

Requiere tres variables de entorno (la app no arranca sin ellas):

```bash
export DB_ADMIN_PASSWORD='una-clave-larga-para-admin'
export DB_APP_PASSWORD='otra-clave-larga-para-app'
export TOKEN_SECRET='clave-de-firma-de-al-menos-32-caracteres'

cd laboratorios/laboratorio1/fixed
mvn spring-boot:run      # http://localhost:8081
mvn test                 # 20 pruebas
```

Detalle completo en [`fixed/README.md`](fixed/README.md).

Cuentas de prueba (password `Password123!`): `ana` (ADMIN, activa), `bruno` (USER, activa), `carla` (USER, inactiva).

| Endpoint | Uso |
|---|---|
| `GET /api/health` | Comprobación de vida |
| `POST /api/login` | Autenticación; devuelve token, expiración y usuario |
| `GET /api/me` | Perfil del usuario autenticado (header `Authorization: Bearer <token>`) |

## Resultado

| Artefacto | Estado |
|---|---|
| `vulnerable/Auditoria.md` | 10 hallazgos con CWE, CIA, principio, evidencia y riesgo |
| `vulnerable/plan-fixed.md` | Plan priorizado P1–P4 con criterios de aceptación |
| `vulnerable/src/test/.../poc/` | 5 PoC que demuestran los fallos (9 pruebas en verde) |
| `fixed/` | Versión corregida con 20 pruebas en verde |
| `fixed/Auditoria.md` | Los 10 hallazgos marcados como cerrados con evidencia |

## Definition of Done

- [x] Servicio ejecutable con Maven y tests funcionales en verde
- [x] Auditoría con hallazgos, CWE, CIA, principio y evidencia
- [x] Plan de corrección priorizado
- [x] Versión `fixed/` con tests PoC y de seguridad
- [x] Re-auditoría con hallazgos cerrados
- [x] README del laboratorio y enlace desde el README raíz

> Laboratorio local: no usar estas técnicas contra sistemas de terceros sin autorización.
