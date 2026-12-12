# Auditoría integrada — Laboratorio 3

Este documento consolida el modelado de amenazas, cadenas de ataque, mapeo ATT&CK y detecciones, y verifica su cierre contra los hallazgos del Lab 1.

## 1. Trazabilidad Hallazgo Lab 1 → Amenaza → Detección

| Lab 1 ID | Hallazgo | Amenaza STRIDE | Técnica ATT&CK | Regla Sigma | Estado en Lab 1 fixed |
|---|---|---|---|---|---|
| H-01 | SQLi en login | T (Tampering), E (EoP) | T1190 | sqli-login | **Cerrado** (consulta parametrizada) |
| H-02 | Secretos hardcodeados | I (Info Disclosure) | T1552 | — (no logueable) | **Cerrado** (variables de entorno) |
| H-03 | Consola H2 expuesta | I, T | T1190 | h2-console-access | **Cerrado** (deshabilitada) |
| H-04 | Usuario BD `sa` | E (EoP) | T1078 | — | **Cerrado** (usuario `app` least priv) |
| H-05 | Fail Open bloqueo | T, E | T1110 | — | **Cerrado** (Fail Closed) |
| H-06 | Enumeración usuarios | I | T1110, T1589 | user-enumeration | **Cerrado** (respuestas uniformes) |
| H-07 | Error verboso | I | T1190 | — (parte de sqli) | **Cerrado** (error genérico) |
| H-08 | Sin rate limiting | D (DoS) | T1110 | brute-force-login | **Cerrado** (rate limit + lockout) |
| H-09 | Token sin revocación | S, I, E | T1078 | admin-token-external | **Cerrado** (revocación + revalidación) |
| H-10 | Sin validación entrada | T, D | T1190 | sqli-login | **Cerrado** (Bean Validation) |

## 2. Cobertura de detección

| Regla Sigma | Hallazgos cubiertos | Eventos detectados en simulación | FP / FN |
|---|---|---|---|
| sqli-login | H-01, H-10 | 2 (evt-010, evt-011) | 0 / 0 |
| brute-force-login | H-06, H-08 | 5 (evt-004 a evt-008) | 0 / 0 |
| user-enumeration | H-06 | 4 (evt-012 a evt-015) | 0 / 0 |
| h2-console-access | H-03 | 1 (evt-009) | 0 / 0 |
| admin-token-external | H-09 | 1 (evt-016) | 0 / 0 |

**Total**: 13 coincidencias esperadas, 13 obtenidas, 0 FP, 0 FN.

## 3. Brechas de detección residuales (tras Lab 1 fixed)

| Brecha | Por qué no hay regla | Mitigación compensatoria |
|---|---|---|
| Uso de token revocado | El token se invalida en backend; no hay evento de "token rechazado por revocación" en logs actuales | Añadir log de revocación y regla Sigma |
| Acceso a `/api/me` con token de usuario inactivo | Revalidación en fixed; log genérico de 401 | Enriquecer log con razón (revocado/inactivo) |
| Configuración de entorno (secretos) | No se loguean secretos por diseño | Secret scanning en pipeline (Lab 5) |

## 4. Verificación

```bash
cd laboratorios/laboratorio3
python3 scripts/validate_sigma.py
```
Salida: **OK** — 5 reglas válidas, 13/13 coincidencias, 0 FP, 0 FN.

## 5. Conclusión

El modelado de amenazas, la cadena de ataque, el mapeo ATT&CK y las detecciones cubren los 10 hallazgos del Lab 1. La versión fixed del Lab 1 implementa controles que mitigan las amenazadas; las reglas Sigma detectan los intentos de explotación. Las 3 brechas residuales requieren telemetría adicional y controles de pipeline (Lab 5).
