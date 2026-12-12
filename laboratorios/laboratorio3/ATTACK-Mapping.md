# Mapeo a Cyber Kill Chain y MITRE ATT&CK

## 0. Cómo leer este documento

- **Cyber Kill Chain** responde *en qué fase del ataque clásico estamos*.
- **MITRE ATT&CK** responde *qué comportamiento observable ejecuta el atacante* y con qué identificador se escribe la detección.
- La [cadena de ataque](Attack-Chain.md) es la narrativa concreta; aquí se traduce a modelos y se mide la cobertura.

> ATT&CK no es una secuencia. Una misma acción puede pertenecer a varias tácticas y una técnica puede aparecer en fases distintas. El mapeo se hace contra lo que el Lab 1 **demuestra**, no contra lo que “podría pasar” en un ataque genérico.

## 1. Cyber Kill Chain

| # | Fase | Acción concreta en el Lab 1 | Evidencia / condición | Detección o control | Cobertura |
|---|---|---|---|---|---|
| 1 | Reconocimiento | Prueba `/api/health`, enumera usuarios con mensajes distintos y sondea `/h2-console` | H-06/H-07; `evt-009`, `evt-012…015` | D-03 (enumeración), D-05 (consola), rate limit | **Parcial** |
| 2 | Armamento | Construye `' OR '1'='1' --` y `UNION SELECT ...`; puede reutilizar el PoC del Lab 1 | `SqlInjectionPocTest`; no hay telemetría de preparación | Revisión de código, WAF, threat intel | **Sin cobertura** |
| 3 | Entrega | Envía `POST /api/login` con el payload en `username` | `evt-010`, `evt-011`; H-01 | D-01 (SQLi) | **Cubierta** |
| 4 | Explotación | La concatenación SQL ejecuta la inyección y devuelve una fila ADMIN | H-01 + PoC; `evt-010/011` | D-01; parametrización (R-01) | **Cubierta** |
| 5 | Instalación | No hay implante; el “acceso instalado” es un token válido 15 min | H-09; `evt-016` | Revalidación/revocación; D-04 | **Parcial / no aplica** |
| 6 | Comando y Control | No hay C2: el atacante usa HTTP directo contra la API | No observado | — | **No aplica** |
| 7 | Acciones sobre objetivos | Usa el token ADMIN en `/api/me` o entra a H2 para leer/alterar datos | H-03/H-04; `evt-009`, `evt-016` | D-04, D-05; menor privilegio | **Parcial** |

**Límite del modelo:** la Kill Chain asume un ataque lineal y perimetral. En una API, el atacante puede saltar de reconocimiento a explotación sin “entrega” clásica y la instalación puede ser solo un token. Sirve para comunicar el incidente, no para medir cobertura fina.

## 2. MITRE ATT&CK — técnicas observadas

| Táctica | Técnica | Nombre | Manifestación en el Lab 1 | Evidencia / condición | Detección | Cobertura |
|---|---|---|---|---|---|---|
| Reconnaissance | **T1595** | Active Scanning | Pruebas repetidas a `/api/login`, `/api/health` y `/h2-console` | `evt-009`; no hay evento de escaneo dedicado | Rate limit/WAF; sin regla específica | **Brecha** |
| Reconnaissance | **T1589** | Gather Victim Identity Information | Enumera `admin`, `root`, `carla`, `fantasma` por respuestas distintas | `evt-012…015`; H-06 | D-03 | **Cubierta** |
| Initial Access | **T1190** | Exploit Public-Facing Application | SQLi en `POST /api/login`; consola H2 expuesta | H-01, H-03; `evt-010/011` | D-01, D-05 | **Cubierta para el vector observado** |
| Credential Access | **T1110** | Brute Force | Cinco fallos desde la misma IP contra `ana` | `evt-004…008`; H-08 | D-02 | **Cubierta para misma IP** |
| Credential Access | **T1110.001** | Password Guessing | Reintentos de contraseña sobre una cuenta | `evt-004…008` | D-02 | **Cubierta** |
| Credential Access | **T1110.003** | Password Spraying | Probar una contraseña contra muchas cuentas | No está en la muestra; el rate limit por IP lo dificulta | D-02 (parcial, sin correlación por usuario) | **Parcial** |
| Credential Access | **T1110.004** | Credential Stuffing | Reutilizar credenciales filtradas; encaja con H-06/H-08 | No hay evidencia directa; condición: muchos usuarios/IP | D-02 + D-03 (parcial) | **Parcial** |
| Credential Access | **T1552** | Unsecured Credentials | Secreto HMAC y password de BD en el repositorio | H-02; `application.properties` | Secret scanning; sin detección runtime | **Brecha** |
| Credential Access | **T1552.001** | Credentials In Files | `app.token.secret` y `spring.datasource.password` en texto plano | H-02 | Secret scanning; sin regla Sigma | **Brecha** |
| Defense Evasion / Persistence / Privilege Escalation | **T1078** | Valid Accounts | Token con rol ADMIN usado desde red externa | `evt-016`; H-09 | D-04 | **Cubierta para ADMIN externo** |
| Discovery | **T1087** | Account Discovery | Enumeración de cuentas por mensajes/códigos | `evt-012…015`; H-06 | D-03 | **Cubierta** |
| Discovery | **T1046** | Network Service Discovery | Sondeo de `/h2-console` y endpoints | `evt-009`; H-03 | D-05 (solo acceso a H2, no escaneo) | **Parcial** |
| Collection | **T1005** | Data from Local System | Lectura de `users` y datos de la BD | H-01/H-03/H-04; `evt-009` | D-01/D-04 (detectan el vector, no el volumen) | **Parcial** |
| Impact | **T1489** | Service Stop | Bloqueo de cuentas o agotamiento del login | H-08; no hay evento de caída | Sin regla específica; D-02 es señal previa | **Brecha** |
| Impact | **T1531** | Account Access Removal | Lockout deliberado de usuarios legítimos | H-08; `LockoutService` | Sin regla específica | **Brecha** |

## 3. Técnicas potenciales (no evidenciadas)

Estas técnicas son plausibles si el atacante consigue escritura en la BD, pero el Lab 1 **no las demuestra**. Se listan para no confundir “cobertura” con “posibilidad”:

| Técnica | Nombre | Por qué es potencial | Estado |
|---|---|---|---|
| T1485 | Data Destruction | `sa` y una SQLi de escritura podrían ejecutar `DROP`/`DELETE` | No evidenciado |
| T1098 | Account Manipulation | Una SQLi de escritura podría cambiar el rol de una cuenta | No evidenciado |
| T1136 | Create Account | Requiere escritura en `users`; no está en el PoC | No evidenciado |
| T1070 | Indicator Removal | La app no tiene logs que borrar; el SIEM sí podría ser objetivo | No evidenciado |

No se incluyen C2 (T1071/T1105) ni exfiltración por canal dedicado (T1041): el servicio no muestra ese comportamiento y forzarlo sería un falso positivo de threat modeling.

## 4. Cobertura de detección

| Regla | Técnicas que cubre | Fuerza | Límite |
|---|---|---|---|
| D-01 `sqli-login` | T1190 | Patrones de SQLi en el cuerpo del login | Solo payloads conocidos; ofuscación/encoding puede evadir |
| D-02 `brute-force` | T1110, T1110.001 | Umbral 5 fallos/IP/5 min | Ataque distribuido o *low-and-slow* no se detecta |
| D-03 `user-enumeration` | T1589, T1087 | Razón de fallo distinta por cuenta | No distingue un usuario legítimo que se equivoca |
| D-04 `admin-token-external` | T1078 | Rol ADMIN fuera de la red administrativa | Admin remoto legítimo genera falso positivo |
| D-05 `h2-console-access` | T1190, T1046 (parcial) | Acceso 200 a `/h2-console` | No detecta el escaneo previo ni el uso de la consola |

**Resumen:** 6 técnicas cubiertas, 4 parciales y 5 brechas en las 15 observadas. La cobertura es razonable para un servicio de dos endpoints, pero insuficiente para producción: faltan telemetría de escaneo, secret scanning en pipeline, detección de disponibilidad y control de volumen de datos.

## 5. Decisiones de mapeo

| Decisión | Justificación |
|---|---|
| T1110 se clasifica como **Credential Access** | Es la táctica ATT&CK de la técnica, aunque en Kill Chain se asocie a acceso inicial |
| T1078 cubre varios tácticas | Un token ADMIN es una cuenta válida usada para evasión, persistencia y elevación |
| T1190 se usa para SQLi y H2 | Ambos son superficies públicas explotables; H2 añade acceso con credenciales conocidas |
| No se mapea C2 | No hay canal de mando; el atacante usa la misma API |
| La enumeración se separa de la fuerza bruta | Son comportamientos distintos: T1589/T1087 vs T1110 |

## 6. Enlaces

- [Cadena de ataque concreta](Attack-Chain.md)
- [Reglas Sigma y validación](Detecciones.md)
- [Modelo de amenazas](Threat-Model.md)
- MITRE ATT&CK: <https://attack.mitre.org/>
- Lockheed Martin Cyber Kill Chain: <https://www.lockheedmartin.com/en-us/capabilities/cyber/cyber-kill-chain.html>
