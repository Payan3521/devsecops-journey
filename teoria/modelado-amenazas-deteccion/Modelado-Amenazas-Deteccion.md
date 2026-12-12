# Modelado de amenazas y detección: STRIDE, Kill Chain, ATT&CK y Sigma

Este apunte cubre cómo pasar de “hay vulnerabilidades” a “entiendo cómo me atacan, qué activo buscan y cómo lo detecto”.

## 1. Modelado de amenazas

**Threat modeling** es analizar un sistema antes o durante el desarrollo para identificar qué puede salir mal, qué tan grave sería y qué control lo reduce.

### Preguntas base

1. ¿Qué estamos construyendo?
2. ¿Qué puede salir mal?
3. ¿Qué vamos a hacer al respecto?
4. ¿Hicimos un buen trabajo?

### Artefactos mínimos

- **Activos**: qué vale proteger.
- **Superficie de ataque**: por dónde pueden entrar.
- **Flujo de datos**: cómo viaja la información.
- **Amenazas**: qué podría hacer un atacante.
- **Mitigaciones**: qué control reduce el riesgo.
- **Detecciones**: cómo sabríamos que está ocurriendo.

## 2. STRIDE

STRIDE es un modelo para clasificar amenazas.

| Letra | Amenaza | Propiedad violada | Ejemplo en login |
|---|---|---|---|
| **S** | Spoofing | Autenticidad | Token falsificado, credenciales robadas |
| **T** | Tampering | Integridad | Modificar payload, token, consulta SQL |
| **R** | Repudiation | No repudio | No hay logs suficientes para probar quién hizo qué |
| **I** | Information Disclosure | Confidencialidad | Mensajes distintos revelan usuarios, logs con secretos |
| **D** | Denial of Service | Disponibilidad | Brute force, payload grande, consumo de recursos |
| **E** | Elevation of Privilege | Autorización | SQLi que devuelve admin, token con rol manipulado |

STRIDE no es una lista de bugs: es una lente para no olvidar clases de amenaza.

## 3. Attack Chain, Cyber Kill Chain y MITRE ATT&CK

Son complementarios:

| Marco | Pregunta | Uso |
|---|---|---|
| **Attack Chain** | ¿Qué pasó en este incidente/caso concreto? | Narrativa y evidencia |
| **Cyber Kill Chain** | ¿En qué fase del ataque estamos? | Detección y punto de corte |
| **MITRE ATT&CK** | ¿Qué técnica/táctica estándar es? | Cobertura, hunting, detección, reporting |

### Cyber Kill Chain (7 fases)

1. Reconnaissance
2. Weaponization
3. Delivery
4. Exploitation
5. Installation
6. Command & Control
7. Actions on Objectives

### ATT&CK

ATT&CK describe **tácticas** (el porqué/objetivo) y **técnicas** (el cómo). Ejemplos relevantes:

- `T1190` Exploit Public-Facing Application
- `T1110` Brute Force
- `T1078` Valid Accounts
- `T1589` Gather Victim Identity Information (si aplica reconocimiento previo)

## 4. De amenaza a detección

No todo se previene; también hay que detectar.

| Capa | Pregunta | Ejemplo |
|---|---|---|
| **Prevención** | ¿Cómo evito que ocurra? | Prepared statements, rate limit, MFA |
| **Detección** | ¿Cómo sé que ocurrió o se intentó? | Logs, alertas, reglas Sigma |
| **Respuesta** | ¿Qué hago cuando ocurre? | Bloquear IP, revocar token, escalar incidente |

### Qué loguear

- Timestamp, servicio, entorno.
- IP/origen, user-agent, request id.
- Usuario/identificador (sin secretos).
- Endpoint, método, código de respuesta.
- Resultado de autenticación/autorización.
- Señales sospechosas: muchos 401, payloads anómalos, uso de token inválido.

**No loguear**: contraseñas, tokens completos, secretos, datos sensibles innecesarios.

## 5. Sigma

**Sigma** es un formato genérico para reglas de detección. La idea es escribir la regla una vez y convertirla a distintos backends (SIEM/queries).

### Campos comunes

```yaml
title: Nombre de la regla
id: uuid
status: experimental
description: Qué detecta
logsource:
  category: application
  product: miapp
detection:
  selection:
    endpoint: /api/login
    status: 401
  condition: selection
level: medium
```

### Buenas prácticas

- Regla clara y específica.
- Campos alineados con tus logs reales.
- Incluir falsos positivos esperados.
- Probar con eventos positivos y negativos.

## 6. STRIDE + detección

| Amenaza STRIDE | Señal detectable | Detección posible |
|---|---|---|
| Spoofing | Muchos logins fallidos, tokens inválidos | Regla de brute force / token abuse |
| Tampering | Patrones SQL/XSS en parámetros | Regla de payload sospechoso |
| Repudiation | Ausencia de logs | Control de auditoría, no una Sigma |
| Information Disclosure | Respuestas 500 con stacktrace, enumeración | Alertas por error verbose / patrones de enumeración |
| DoS | Pico de requests, latencia, errores | Rate/threshold alert |
| EoP | Acceso admin desde cuenta normal, cambio de rol | Alerta de autorización |

## 7. Checklist

- [ ] Activos identificados.
- [ ] Flujos de datos mapeados.
- [ ] Amenazas STRIDE evaluadas.
- [ ] Attack chain documentada.
- [ ] Técnicas ATT&CK mapeadas.
- [ ] Logs necesarios definidos.
- [ ] Reglas de detección probadas.

## Referencias

- Microsoft STRIDE: https://learn.microsoft.com/en-us/azure/security/develop/threat-modeling-tool-threats
- MITRE ATT&CK: https://attack.mitre.org/
- Cyber Kill Chain: https://www.lockheedmartin.com/en-us/capabilities/cyber/cyber-kill-chain.html
- Sigma: https://sigmahq.io/
