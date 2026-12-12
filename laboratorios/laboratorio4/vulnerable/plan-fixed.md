# Plan de corrección — Laboratorio 4

## Criterio

- **P1**: explotable directamente por input de usuario, impacto alto en disponibilidad.
- **P2**: explotable con condiciones o impacto medio.

## Plan

| Prioridad | ID | Componente | Cambio | Criterio de aceptación | Verificación |
|---|---|---|---|---|---|
| P1 | Q-01 | `SearchService` | `BoundedCache` LRU max 100, validación clave ≤64 no blank | `BoundedCacheTest`: 10k inserts → 100 entradas; clave repetida no crece; clave >64 rechazo | JUnit + `spotbugs:check` |
| P1 | Q-02 | `CpuService` | Límite iteraciones ≤1000, rechazo si supera | `CpuLimitTest`: input 1000 ok; 1001 → excepción; tiempo <100 ms | JUnit |
| P1 | Q-05 | `PayloadService` | Límite body 1 MB, rechazo si supera | `PayloadLimitTest`: 500 KB ok; 2 MB → 413/excepción | JUnit |
| P2 | Q-03 | `DelayService` | Máximo 100 ms, rechazo si supera | `DelayLimitTest`: 50 ms ok; 200 ms → excepción; tiempo real <150 ms | JUnit |
| P2 | Q-04 | `ExportService` | `try-with-resources`, cierre garantizado | `ResourceLifecycleTest`: stream cerrado en éxito y error; SpotBugs 0 | JUnit + SpotBugs |
| P2 | Q-06 | `RequestGuard` + `QueryParams` | Validación temprana, timeouts en handlers | `RequestGuardTest`: parámetros inválidos → 400; handler timeout 2 s | JUnit |

## Pasos

1. Aplicar cambios en `fixed/src/`.
2. `mvn test` → 7/7 tests en verde.
3. `mvn spotbugs:check` → 0 hallazgos.
4. Documentar en `fixed/Auditoria.md`.

## Definition of Done

- [x] 7 tests en verde en `fixed/`.
- [x] SpotBugs 0 en `fixed/`.
- [x] 1 hallazgo en `vulnerable/` (resource leak).
- [x] `fixed/Auditoria.md` con 6 hallazgos cerrados.
