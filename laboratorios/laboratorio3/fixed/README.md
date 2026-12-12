# Laboratorio 3 — Sistema corregido (referencia al Lab 1)

Este directorio referencia la versión corregida del servicio de login del **Laboratorio 1**:

```
../laboratorio1/fixed/
```

Las mitigaciones aplicadas en `fixed/` (consultas parametrizadas, secretos por entorno, rate limiting, token revocación, validación, consola H2 deshabilitada, usuario BD `app` con menor privilegio, error genérico) son los **controles** que el modelado de amenazas y las detecciones del Lab 3 validan y monitorizan.

La re-auditoría del Lab 1 en [`../laboratorio1/fixed/Auditoria.md`](../laboratorio1/fixed/Auditoria.md) muestra cada hallazgo marcado como cerrado con evidencia.
