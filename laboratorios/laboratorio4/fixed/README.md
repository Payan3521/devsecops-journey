# Laboratorio 4 — Versión corregida

## Correcciones aplicadas

| ID | Servicio | Cambio | Límite |
|---|---|---|---|
| Q-01 | `SearchService` → `BoundedCache` | LRU con `LinkedHashMap`, capacidad máxima | 100 entradas |
| Q-01 | `SearchService` | Validación de clave | ≤64 chars, no blank |
| Q-02 | `CpuService` | Límite de iteraciones | ≤1000 |
| Q-03 | `DelayService` | Límite de delay | ≤100 ms |
| Q-04 | `ExportService` | `try-with-resources` | Cierre garantizado |
| Q-05 | `PayloadService` | Límite de body | 1 MB |
| Q-06 | `RequestGuard` + `QueryParams` | Validación + timeout handler | 2 s |

## Ejecutar

```bash
mvn test                    # 7 tests en verde
mvn spotbugs:check          # 0 hallazgos
```

## Endpoints (puerto 8081)

Mismos que vulnerable, pero con validación y límites. Entradas inválidas → 400; exceso de límite → 413/excepción; timeout → 504.
