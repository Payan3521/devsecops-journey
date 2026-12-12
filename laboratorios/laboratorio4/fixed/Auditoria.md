# Re-auditoría — Laboratorio 4 (fixed)

## 1. Resumen

| Métrica | Vulnerable | Fixed |
|---|---:|---:|
| Hallazgos Q-01 a Q-06 | 6 | 0 |
| SpotBugs (FindSecBugs) | 1 Medium | 0 |
| Tests JUnit | 6 PoC | 7 funcionales + límites |
| Cache max entradas | ∞ | 100 |
| CPU max iteraciones | ∞ | 1000 |
| Delay max ms | ∞ | 100 |
| Payload max bytes | ∞ | 1 MB |
| Resource leak | Sí | No |

## 2. Cierre por hallazgo

| ID | Estado | Evidencia |
|---|---|---|
| Q-01 | **Cerrado** | `BoundedCache` LRU 100 entradas; `BoundedCacheTest` verifica límite, eviction y rechazo de claves inválidas. |
| Q-02 | **Cerrado** | `CpuService` valida `iterations <= 1000`; `CpuLimitTest` verifica rechazo y tiempo acotado. |
| Q-03 | **Cerrado** | `DelayService` valida `ms <= 100`; `DelayLimitTest` verifica rechazo y tiempo real. |
| Q-04 | **Cerrado** | `ExportService` usa `try-with-resources`; `ResourceLifecycleTest` + SpotBugs 0. |
| Q-05 | **Cerrado** | `PayloadService` límite 1 MB; `PayloadLimitTest` verifica 413/excepción en >1 MB. |
| Q-06 | **Cerrado** | `RequestGuard` + `QueryParams` validan y aplican timeout 2 s; `RequestGuardTest` + `HttpEndpointsFixedTest`. |

## 3. Evidencia

- `evidencias/vulnerable/test-output.txt` — 6 PoC.
- `evidencias/vulnerable/spotbugs.txt` — 1 hallazgo.
- `evidencias/fixed/test-output.txt` — 7 tests.
- `evidencias/fixed/spotbugs.txt` — 0 hallazgos.

## 4. Riesgo residual

- **Nuevos endpoints**: cualquier endpoint futuro debe seguir el patrón `RequestGuard` + validación + límites.
- **Dependencias**: el Lab no usa librerías externas con CVEs conocidos; SCA es responsabilidad del Lab 2.
- **Carga real**: los límites son conservadores para el lab; en producción hay que ajustar según capacidad y SLA.
- **Observabilidad**: falta métricas (latencia, cache hit rate, errores) para detectar abuso en producción.

## 5. Lecciones

- Un defecto de calidad (cache sin límite, leak, CPU) **es** una vulnerabilidad si el atacante controla el input.
- **Fail Closed** = límites por defecto, no "intentamos limitar y si falla seguimos".
- **SAST** (SpotBugs) encontró el leak que los tests no cubrían bien → defensa en profundidad.
- **Evidencia reproducible**: los tests PoC en vulnerable demuestran el problema; los tests en fixed demuestran la solución.
