# Modelo de amenazas — Login Service del Laboratorio 1

## 0. Resumen ejecutivo

El activo más valioso no es “la aplicación”, sino la combinación **credenciales + secreto de firma + rol ADMIN**. El Lab 1 demuestra que un atacante externo puede llegar al token ADMIN por dos caminos que se refuerzan: inyección SQL en `POST /api/login` (H-01) y secretos hardcodeados (H-02). La superficie es pequeña (dos endpoints de negocio, una consola H2 y los logs), pero la ausencia de telemetría hace que la mayoría de los pasos sean invisibles.

- **Riesgo principal**: SQLi → fila falsa con rol ADMIN → token válido → lectura de datos. Probabilidad alta × impacto alto = **crítico**.
- **Riesgo secundario**: enumeración + fuerza bruta sin rate limiting → credential stuffing, bloqueo de cuentas y agotamiento del login (H-06/H-08).
- **Brecha transversal**: no hay logs de autenticación ni de acceso a datos; sin evidencia no hay detección ni atribución.

## 1. Alcance y método

**Sistema bajo análisis:** servicio Spring Boot del [Laboratorio 1](../laboratorio1/README.md), versión `vulnerable/`, con contraste en `fixed/`.

**Dentro del alcance**

- `POST /api/login`, `GET /api/me`, `GET /api/health`.
- Emisión y validación del token HMAC (`id|username|role|exp`).
- Tabla `users`, bloqueo por intentos y consulta SQL.
- Configuración, secretos, consola H2 y mensajes de error.
- Logs de aplicación y su envío a un SIEM.

**Fuera del alcance**

- Hardening del host, TLS, firewall, MFA y respuesta a incidentes real.
- Dependencias Maven y cadena de suministro: se cubren en el [Laboratorio 2](../laboratorio2/README.md).
- Infraestructura de SIEM concreta: el modelo es agnóstico.

**Método**

1. Inventario de activos y clasificación CIA.
2. Superficie de ataque y límites de confianza.
3. Diagrama textual de flujo de datos (DFD).
4. STRIDE por componente y por flujo.
5. Catálogo de amenazas con evidencia del Lab 1 y riesgo.
6. Requisitos y controles derivados; brechas residuales.
7. Traducción a cadenas, ATT&CK y detecciones.

## 2. Activos

| ID | Activo | Por qué importa | CIA | Evidencia Lab 1 |
|---|---|---|---|---|
| A1 | Credenciales y hashes BCrypt de `users` | Permiten *credential stuffing* y reutilización en otros sistemas | C, I | H-01, H-02 |
| A2 | Secreto HMAC `app.token.secret` | Quien lo conoce firma tokens para cualquier usuario y rol | C, I | H-02 |
| A3 | Tokens emitidos y cuenta `ana` (ADMIN) | Suplantación de administrador mientras el token esté vigente | C, I | H-01, H-09 |
| A4 | Datos de usuarios en H2 | Lectura, alteración o borrado de información | C, I | H-01, H-03 |
| A5 | Disponibilidad del login | Bloqueo o saturación deja fuera a usuarios legítimos | D | H-08 |
| A6 | Logs y evidencia de auditoría | Sin ellos no hay detección, investigación ni no repudio | I | Brecha derivada |
| A7 | Configuración, consola H2 y usuario `sa` | Acceso directo a la base con privilegios administrativos | C, I, D | H-03, H-04 |

## 3. Superficie de ataque

| ID | Superficie | Exposición | Por qué es relevante |
|---|---|---|---|
| S1 | `POST /api/login` | Pública, sin autenticación ni rate limit | Entrada de SQLi, enumeración y fuerza bruta |
| S2 | `GET /api/me` | Requiere `Authorization: Bearer` | Replay de token y uso de rol ADMIN |
| S3 | `/h2-console` | Pública en la versión vulnerable | Interfaz web directa a la base |
| S4 | Respuestas de error | Públicas | Enumeración (H-06) y fuga de SQL/rutas (H-07) |
| S5 | Logs de aplicación | Internos, pero sin eventos de login | Fuente de detección y de posibles secretos |
| S6 | `application.properties` y repositorio | Depende de quién acceda al código | Secretos y password de BD en texto plano (H-02) |
| S7 | `GET /api/health` | Pública | Reconocimiento de tecnología y disponibilidad |
| S8 | Dependencias Maven | Repositorio y build | Fuerza de la cadena de suministro (fuera de este lab) |

## 4. Flujos de datos

```text
                 LÍMITE DE CONFIANZA TB1 (Internet)
   [Usuario / Atacante]
        │ F1: POST /api/login {username, password}
        ▼
 ┌──────────────────────────────────────────┐
 │ API Spring Boot :8080                    │
 │ AuthController → AuthService → TokenService│
 └──────────────────────────────────────────┘
        │ F2: SQL (username concatenado, H-01)      ▲ F3: filas / hash / estado
        ▼                                            │
 ┌──────────────────────────────────────────┐       │
 │ H2 en memoria · tabla users              │───────┘
 └──────────────────────────────────────────┘
        ▲ F10: UPDATE failed_attempts / locked_until
        │
 ┌──────────────────────────────────────────┐
 │ API                                      │
 └──────────────────────────────────────────┘
        │ F4: token + expiración + usuario          │ F7: logs (si existieran)
        ▼                                            ▼
   [Cliente / navegador]                        [SIEM / archivo]
        │ F5: GET /api/me + Bearer <token>
        ▼
 ┌──────────────────────────────────────────┐
 │ API                                      │
 └──────────────────────────────────────────┘
        │ F6: id, username, role, exp
        ▼
   [Cliente / navegador]

  LÍMITE TB2 (API → BD)        LÍMITE TB3 (API → logs)
  LÍMITE TB4 (operador → H2)   LÍMITE TB5 (repo/build → runtime)

   [Operador] ──F9: /h2-console──► [H2]  (TB4, credenciales sa conocidas)
   [Repo/Git] ──F8: properties/secretos──► [API]  (TB5)
```

| Flujo | Origen → destino | Datos | Límite | Observación |
|---|---|---|---|---|
| F1 | Usuario → API | usuario, contraseña | TB1 | Entrada no validada más allá de “no vacío” |
| F2 | API → BD | `SELECT ... WHERE username = '<input>'` | TB2 | Concatenación directa: H-01 |
| F3 | BD → API | hash, `active`, intentos, bloqueo | TB2 | La fila controla la decisión de login |
| F4 | API → cliente | token, TTL, resumen de usuario | TB1 | Token en base64 + firma HMAC |
| F5 | Cliente → API | `Authorization: Bearer` | TB1 | Sin comprobación de usuario activo ni revocación |
| F6 | API → cliente | id, username, role, exp | TB1 | El rol viene del token, no de la BD |
| F7 | API → SIEM | eventos de auth, errores, consola | TB3 | En el Lab 1 prácticamente no existe |
| F8 | Repo/build → API | secretos, URL, usuario de BD | TB5 | Secretos versionados: H-02 |
| F9 | Operador → H2 | credenciales `sa`, SQL arbitrario | TB4 | Consola habilitada: H-03/H-04 |
| F10 | API → BD | `UPDATE` de intentos y bloqueo | TB2 | Escritura sin auditoría |

## 5. Supuestos

- El atacante es externo, sin cuenta válida y con acceso de red a los puertos publicados.
- El token se transporta por HTTPS en producción; el laboratorio no evalúa TLS.
- `ana` (ADMIN) existe y es una cuenta activa; `bruno` es USER; `carla` está inactiva.
- El SIEM recibe logs estructurados; en la versión vulnerable esa telemetría **no está implementada**, por eso el Lab 3 la define y la simula.
- Las IPs de evidencia son de documentación; no representan infraestructura real.

## 6. STRIDE por componente y flujo

| Elemento | S — Spoofing | T — Tampering | R — Repudiation | I — Information disclosure | D — Denial of service | E — Elevation of privilege |
|---|---|---|---|---|---|---|
| **F1** Entrada de login | Credenciales robadas o *credential stuffing* (H-06/H-08) | Payload SQLi modifica la consulta (H-01) | Sin log de intento no se atribuye el acceso | Enumeración y errores filtran existencia de cuentas (H-06/H-07) | Fuerza bruta y bloqueo de cuentas (H-08) | Bypass de autenticación con SQLi (H-01) |
| **F2/F10** API ↔ BD | La API usa `sa`; un componente comprometido hereda identidad administrativa (H-04) | SQLi o consola alteran filas (H-01/H-03) | `UPDATE` de bloqueo y lecturas sin auditoría | Errores 500 con SQL y esquema (H-07) | Consultas costosas o `DROP` con `sa` (H-04) | `sa` permite operar como administrador de BD (H-04) |
| **F3/F4** Emisión de token | Token robado o firmado con el secreto filtrado (H-02) | El payload se puede modificar, pero la firma lo detecta; no hay revocación (H-09) | No hay `jti` ni registro de emisión | Payload `id\|user\|role\|exp` legible en base64 (H-09) | Emisión masiva sin rate limit (H-08) | Token con rol ADMIN inyectado o firmado (H-01/H-02) |
| **F5/F6** `/api/me` | Replay de token robado; no se comprueba cuenta activa (H-09) | Claims del token no se contrastan con la BD | Peticiones de perfil sin traza | Devuelve identidad y rol del portador | Flood de peticiones autenticadas | Rol ADMIN del token se acepta sin revalidar |
| **F7** Logs / SIEM | IP de origen falsificada si se confían cabeceras `X-Forwarded-For` | Inyección de líneas o borrado de logs | Sin logs no hay no repudio; es la mayor brecha | Secretos o tokens completos en logs | Log flood o agotamiento de disco | Acceso al SIEM o manipulación de retención |
| **F8** Configuración / repo | Suplantación del pipeline o del repositorio | Cambio de `token.secret` o de la URL de BD | Sin auditoría de cambios de configuración | Secretos en Git y en `application.properties` (H-02) | Config inválida impide arrancar | Credenciales de BD administrativas en el repo |
| **F9** Consola H2 | Credenciales `sa` conocidas o por defecto (H-02/H-04) | SQL arbitrario sobre la base (H-03) | La consola no registra quién ejecutó cada SQL | Volcado completo de tablas | Bloqueo o borrado de la BD | Acceso administrativo directo a H2 |

## 7. Catálogo de amenazas

| ID | STRIDE | Elemento | Amenaza concreta | Activo | Evidencia Lab 1 | CIA | Riesgo |
|---|---|---|---|---|---|---|---|
| T-01 | S | F1 | Atacante usa enumeración y credenciales filtradas para probar cuentas | A1, A3 | H-06, H-08 | C, I | **Alto** |
| T-02 | S | F3/F4 | Forja un token ADMIN con el secreto hardcodeado | A2, A3 | H-02 | C, I | **Alto** |
| T-03 | T | F1/F2 | Inyecta SQL y altera la consulta de autenticación | A4 | H-01 | C, I | **Crítico** |
| T-04 | T | F9/F2 | Entra a H2 con `sa` y modifica o borra datos | A4, A7 | H-03, H-04 | C, I, D | **Alto** |
| T-05 | R | F5/F7 | Actúa sin dejar traza porque no hay logs de login ni de perfil | A6 | Brecha derivada | I | **Medio** |
| T-06 | I | F1 | Distingue usuario inexistente, inactivo y password incorrecta | A1 | H-06 | C | **Medio** |
| T-07 | I | F1/F2 | Provoca un error y obtiene SQL, tablas o rutas internas | A4, A7 | H-07 | C | **Medio** |
| T-08 | I | F8 | Lee el repositorio y obtiene secreto de firma y password de BD | A2, A7 | H-02 | C, I | **Alto** |
| T-09 | I | F3/F4 | Decodifica el payload del token y lo reutiliza hasta expirar | A3 | H-09 | C | **Medio** |
| T-10 | D | F1 | Fuerza bruta o bloqueo deliberado de cuentas | A5 | H-08 | D | **Medio** |
| T-11 | E | F1/F3 | `UNION SELECT` inyecta una fila con rol ADMIN y obtiene token | A3 | H-01 + PoC | C, I | **Crítico** |
| T-12 | E | F9/F2 | Escala a administrador de BD vía `sa` o consola | A7 | H-03, H-04 | C, I, D | **Alto** |
| T-13 | E | F1 | Si falla el bloqueo, el login sigue y permite seguir intentando | A3, A5 | H-05 | C, I | **Alto** |

**Lectura de riesgo:** T-03/T-11 son críticos por exposición pública y efecto directo; T-02/T-08 son alto porque dependen de acceso al repositorio; T-05 es medio pero multiplica el impacto de todos los demás al eliminar la evidencia.

## 8. Requisitos y controles derivados

| ID | Requisito | Amenazas | Control en `fixed/` o Lab 3 | Detección |
|---|---|---|---|---|
| R-01 | Consultas parametrizadas y validación de entrada | T-03, T-11 | `UserRepository` con `?`, Bean Validation | D-01 |
| R-02 | Secretos fuera del código, rotables y de alta entropía | T-02, T-08 | Variables de entorno obligatorias; sin defaults | Secret scanning (fuera del runtime) |
| R-03 | Respuestas de autenticación genéricas | T-06, T-07 | `Credenciales invalidas`; error 500 genérico | D-03 |
| R-04 | Rate limiting por IP y bloqueo Fail Closed | T-01, T-10, T-13 | `RateLimitService`, `LockoutService` con `503` | D-02 |
| R-05 | Auditoría estructurada y redactada | T-05 | Lab 3 define el esquema; el Lab 1 no lo implementa | D-01…D-05 |
| R-06 | Revocación/revalidación de token y `token_version` | T-02, T-09 | `TokenService.update` y revalidación en `/api/me` | D-04 |
| R-07 | Consola H2 deshabilitada y usuario de BD sin privilegios | T-04, T-12 | `spring.h2.console.enabled=false`, usuario `app` | D-05 |
| R-08 | Mínimo privilegio y defensa en profundidad | T-04, T-12 | Separación admin/app, BCrypt, HMAC | — |
| R-09 | Monitoreo, alerta y respuesta | T-01…T-13 | Reglas Sigma, consultas y playbook | D-01…D-05 |

## 9. Riesgo residual y conclusiones

- La versión `fixed/` cierra los 10 hallazgos del Lab 1, pero **sin MFA** un token robado sigue siendo útil hasta expirar (15 min). Mitigación: `token_version`, TTL corto y revocación.
- La telemetría del Lab 1 es insuficiente; este laboratorio define el esquema, pero **implementarlo en la aplicación** queda como trabajo de integración.
- La consola H2 y el usuario `sa` desaparecen en `fixed/`; si se reutiliza el perfil vulnerable, la regla D-05 debe estar activa.
- El modelo no cubre C2, malware ni movimiento lateral porque el servicio no tiene esas capacidades; inventarlas sería un falso positivo de threat modeling.

## 10. Referencias

- [Auditoría del Lab 1 (vulnerable)](../laboratorio1/vulnerable/Auditoria.md)
- [Re-auditoría del Lab 1 (fixed)](../laboratorio1/fixed/Auditoria.md)
- [Tríada CIA y vocabulario de riesgo](../../teoria/triada-cia/Triada-CIA.md)
- [Cómo operan los ataques](../../teoria/como-operan-los-ataques/Como-Operan-Los-Ataques.md)
- OWASP Threat Modeling: <https://owasp.org/www-community/Threat_Modeling>
- STRIDE: <https://learn.microsoft.com/en-us/azure/security/develop/threat-modeling-tool-threats>
