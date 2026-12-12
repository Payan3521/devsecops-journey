# Laboratorio 3 — Threat modeling, cadenas de ataque y detección

## ¿De qué trata?

Tomamos el servicio de login del [Laboratorio 1](../laboratorio1/README.md) como **sistema bajo análisis** y producimos los artefactos que faltaban alrededor del código: un modelo de amenazas, una cadena de ataque concreta, el mapeo a Cyber Kill Chain y MITRE ATT&CK, y detecciones Sigma listas para probar.

No se reescribe la aplicación: se referencia `../laboratorio1/vulnerable` (fallos) y `../laboratorio1/fixed` (mitigaciones). Los hallazgos H-01 a H-10 de [`vulnerable/Auditoria.md`](../laboratorio1/vulnerable/Auditoria.md) son la evidencia base.

> Todo el laboratorio es local y educativo. Los eventos son simulados con IPs de documentación (RFC 5737); no se ataca ningún sistema real.

## Objetivos de aprendizaje

- Pasar de una auditoría de código a un **modelo de amenazas** con activos, superficie, flujos y STRIDE.
- Construir una **cadena de ataque** que conecte amenaza → vector → vulnerabilidad → exploit → activo.
- Distinguir y usar juntos **Attack Chain**, **Cyber Kill Chain** y **MITRE ATT&CK**.
- Escribir **reglas Sigma** reales y validarlas contra eventos JSON.
- Diseñar telemetría y alertas sin loguear secretos ni datos sensibles.

## Temas aplicados

| Tema (apunte) | Cómo se aplica aquí | Artefacto |
|---|---|---|
| [Cómo operan los ataques](../../teoria/como-operan-los-ataques/Como-Operan-Los-Ataques.md) | Cadena concreta, 7 fases de Kill Chain y técnicas ATT&CK con identificadores | `Attack-Chain.md`, `ATTACK-Mapping.md` |
| [Tríada CIA y vocabulario de riesgo](../../teoria/triada-cia/Triada-CIA.md) | Activos, superficie, amenaza/vector/vulnerabilidad/exploit y Riesgo = Probabilidad × Impacto | `Threat-Model.md`, `Attack-Chain.md` |
| [Estándares CWE/CVE/CVSS/CPE](../../teoria/estandares-identificacion-severidad/Estandares-Identificacion-Severidad.md) | CWE de cada hallazgo enlazado al modelo de amenazas | `Threat-Model.md` |
| [6 principios de diseño seguro](../../teoria/principios-diseno-seguro/Principios-Diseno-Seguro.md) | Controles derivados: Fail Closed, menor privilegio, defensa en profundidad | `Threat-Model.md` |

## Estructura

```
laboratorios/laboratorio3/
├── README.md                 # este documento
├── Threat-Model.md           # activos, superficie, DFD y STRIDE
├── Attack-Chain.md           # cadena concreta basada en H-01/H-02/H-09
├── ATTACK-Mapping.md         # Kill Chain + MITRE ATT&CK y cobertura
├── Detecciones.md            # telemetría, reglas, consultas y validación
├── sigma/                    # 5 reglas Sigma en YAML
│   ├── sqli_login.yml
│   ├── brute_force_login.yml
│   ├── user_enumeration.yml
│   ├── admin_token_external.yml
│   └── h2_console_access.yml
├── scripts/
│   └── validate_sigma.py     # validador YAML + test de matching
└── evidencias/
    ├── logs-simulados.jsonl  # 18 eventos ECS-like con expectativas
    ├── validacion.txt        # salida reproducible del validador
    └── notas-evidencia.md    # trazabilidad evento → regla → hallazgo
```

## Resultados

| Artefacto | Contenido | Estado |
|---|---|---|
| `Threat-Model.md` | 7 activos, 8 superficies, 10 flujos, STRIDE por elemento, 13 amenazas y 9 requisitos | Completo |
| `Attack-Chain.md` | Cadena principal SQLi → token ADMIN → datos; cadena alternativa de fuerza bruta | Completo |
| `ATTACK-Mapping.md` | 7 fases Kill Chain, 15 técnicas/subtécnicas ATT&CK, cobertura y brechas | Completo |
| `Detecciones.md` | Esquema de logs, 5 detecciones, consultas Splunk/Elastic, playbook y validación | Completo |
| `sigma/` | 5 reglas con `id`, `logsource`, `detection`, `falsepositives`, `level` y tags ATT&CK | Validado |
| `scripts/validate_sigma.py` | Validación de campos + matching con agregación y `timeframe` | Validado |
| `evidencias/` | 18 eventos, 13 coincidencias, 0 FP, 0 FN | Validado |

## Cómo validar

Desde `laboratorios/laboratorio3`:

```bash
python3 scripts/validate_sigma.py
```

Forma explícita y equivalente:

```bash
python3 scripts/validate_sigma.py sigma --events evidencias/logs-simulados.jsonl
```

Salida esperada (resumida):

```text
== Validación Sigma · Laboratorio 3 ==
Cargador YAML: PyYAML            # o "parser mínimo" si no está instalado
Reglas encontradas: 5
[OK] sigma/sqli_login.yml -> sqli-login (...)
...
Eventos: 18 · evidencias/logs-simulados.jsonl
[OK] sqli-login: 2 evento(s): evt-010, evt-011
[OK] brute-force: 5 evento(s): evt-004, evt-005, evt-006, evt-007, evt-008
...
Resumen: 13 coincidencias esperadas, 13 obtenidas, 0 FP, 0 FN, 0 error(es) de validación.
Resultado: OK
```

El script:

1. Carga todos los `.yml`/`.yaml` de `sigma/`.
2. Verifica campos mínimos, UUID, fechas, `logsource`, `detection`, tags ATT&CK, niveles y referencias de condición.
3. Comprueba que cada `condition` apunte a selecciones existentes y que las agregaciones tengan `timeframe`.
4. Hace matching contra los eventos JSONL y compara con `x-expected-rules`.
5. Devuelve código de salida `1` si hay error de esquema, falso positivo o falso negativo.

### Dependencias

El validador funciona con la biblioteca estándar. Si `PyYAML` está instalado lo usa para parsear; si no, usa un parser mínimo incluido que cubre el subconjunto YAML de estas reglas.

```bash
# Opcional, solo para validar con PyYAML:
python3 -m pip install pyyaml
```

Para revisar una regla o un evento:

```bash
sed -n '1,80p' sigma/sqli_login.yml
head -n 3 evidencias/logs-simulados.jsonl
```

## Orden de lectura

1. `Threat-Model.md` — qué protegemos y qué puede fallar.
2. `Attack-Chain.md` — cómo se encadenan los fallos del Lab 1.
3. `ATTACK-Mapping.md` — cómo se ve eso en Kill Chain y ATT&CK.
4. `Detecciones.md` — qué registrar, qué alertar y cómo probarlo.
5. `evidencias/notas-evidencia.md` — trazabilidad y resultados.

## Alcance y límites

- **Dentro**: `POST /api/login`, `GET /api/me`, emisión/validación de token, tabla `users`, configuración/secretos, consola H2 y logs de la aplicación.
- **Fuera**: hardening de host, TLS, red, MFA, dependencias Maven (eso es el [Laboratorio 2](../laboratorio2/README.md)) y respuesta a incidentes real.
- Los eventos de `evidencias/` son **simulados** a partir de los PoC del Lab 1. No hace falta levantar el servicio para validar este laboratorio.
- El validador implementa solo los modificadores usados (`contains`, `startswith`, `endswith`, `cidr`, `re`, `exists`, `all`) y agregación `count() by`. No sustituye a pySigma/SIEM.

## Definition of Done

- [x] Modelo de amenazas con activos, superficie, DFD y STRIDE por componente/flujo
- [x] Cadena de ataque concreta con evidencia del Lab 1 y puntos de corte
- [x] Mapeo a las 7 fases de Cyber Kill Chain y a MITRE ATT&CK con cobertura/brechas
- [x] Telemetría mínima definida sin loguear contraseñas, tokens ni secretos
- [x] Al menos 3 reglas Sigma reales (aquí hay 5) y consultas de alerta
- [x] Validador Python y evidencias de matching (13/13, 0 FP, 0 FN)
- [x] Todo documentado en español y reproducible sin servicios externos

> Material educativo. No uses estas técnicas contra sistemas de terceros sin autorización por escrito.
