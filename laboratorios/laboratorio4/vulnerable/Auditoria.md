# Auditoría — Laboratorio 4 (vulnerable)

## 0. Alcance

- **Activo**: disponibilidad del servicio y uso razonable de recursos (memoria, CPU, descriptores).
- **Superficie**: endpoints HTTP `GET /search`, `POST /cpu`, `POST /delay`, `POST /export`, `POST /payload`, `GET /health`.
- **Herramientas**: revisión de código, JUnit PoC, SpotBugs + FindSecBugs.
- **Fuera**: TLS, red, dependencias (Lab 2), infraestructura.

## 1. Hallazgos

| ID | Defecto | CWE | CIA | Principio | Evidencia | Riesgo |
|---|---|---|---|---|---|---|
| Q-01 | Cache sin límite con clave de usuario | CWE-400, CWE-770 | D | Fail Closed, Secure by Default | `UnboundedCachePocTest` | **Alto** |
| Q-02 | CPU costosa sin límite de iteraciones | CWE-400, CWE-770 | D | Fail Closed | `CpuExhaustionPocTest` | **Alto** |
| Q-03 | Delay controlado por input sin máximo | CWE-400 | D | Fail Closed, Secure by Default | `DelayPocTest` | **Medio** |
| Q-04 | Resource leak: InputStream no cerrado | CWE-772, CWE-401 | D | Fail Closed, Menor privilegio | `ResourceLeakPocTest` + SpotBugs | **Medio** |
| Q-05 | Payload sin límite de tamaño | CWE-400, CWE-770 | D | Fail Closed, Secure by Default | `PayloadSizePocTest` | **Alto** |
| Q-06 | Sin validación de query/body, sin timeouts | CWE-400 | D | Defensa en profundidad | `HttpEndpointsPocTest` | **Medio** |

## 2. Detalle por hallazgo

### Q-01 — Cache sin límite (CWE-400, CWE-770)

- **Ubicación**: `service/SearchService.java` → `HashMap<String, SearchResult> cache` estático.
- **Qué ocurre**: cada clave distinta que el usuario envía en `/search?q=...` crea una entrada en la cache que nunca expira ni se evicta. 5.000 claves distintas ≈ 11 MB y crece sin tope.
- **Evidencia**: `UnboundedCachePocTest.cacheGrowsWithoutLimitForUserControlledKeys` → 5.000 entradas, `cacheEntries() == 5000`, `estimatedBytes() > 4 MB`.
- **Impacto**: un atacante puede enviar claves únicas masivamente → OOM o latencia extrema → DoS.
- **Principio violado**: Fail Closed (no hay límite por defecto), Secure by Default (cache ilimitada).

### Q-02 — CPU sin límite (CWE-400, CWE-770)

- **Ubicación**: `service/CpuService.java` → `compute(String input)` bucle `for (int i=0; i<iterations; i++)` donde `iterations` deriva del input.
- **Qué ocurre**: `/cpu?iterations=1000000` ejecuta un bucle costoso sin validación de máximo.
- **Evidencia**: `CpuExhaustionPocTest` → `compute("1000000")` tarda >500 ms y consume CPU; `compute("999999999")` sería catastrófico.
- **Impacto**: agotamiento de CPU, latencia para todos los usuarios → DoS.
- **Principio**: Fail Closed.

### Q-03 — Delay sin límite (CWE-400)

- **Ubicación**: `service/DelayService.java` → `delay(String ms)` hace `Thread.sleep(ms)`.
- **Qué ocurre**: `/delay?ms=3600000` bloquea el hilo 1 hora. Sin máximo, un par de peticiones agotan el pool de hilos del servidor.
- **Evidencia**: `DelayPocTest` → `delay("5000")` bloquea 5 s; `delay("999999999")` no validado.
- **Impacto**: agotamiento de hilos → DoS.
- **Principio**: Fail Closed, Secure by Default.

### Q-04 — Resource leak (CWE-772, CWE-401)

- **Ubicación**: `service/ExportService.java` → `export(String path)` abre `FileInputStream` y no lo cierra en todas las rutas (excepción antes del `close()`).
- **Evidencia**: `ResourceLeakPocTest` + **SpotBugs** → `OBL_UNSATISFIED_OBLIGATION` en línea 28.
- **Impacto**: descriptores de archivo no liberados → `Too many open files` → DoS.
- **Principio**: Fail Closed, Menor privilegio (recursos acotados).

### Q-05 — Payload sin límite (CWE-400, CWE-770)

- **Ubicación**: `service/PayloadService.java` → `handle(InputStream in)` lee todo el body en memoria sin límite.
- **Qué ocurre**: `POST /payload` con 100 MB → OOM.
- **Evidencia**: `PayloadSizePocTest` → body de 5 MB procesado sin rechazo; 50 MB también.
- **Impacto**: agotamiento de memoria → DoS.
- **Principio**: Fail Closed, Secure by Default.

### Q-06 — Sin validación ni timeouts (CWE-400)

- **Ubicación**: `web/QueryParams.java`, `Lab4Server.java` handlers.
- **Qué ocurre**: parámetros no validados (negativos, excesivos), sin timeouts en handlers.
- **Evidencia**: `HttpEndpointsPocTest` → endpoints aceptan valores inválidos.
- **Impacto**: amplifica Q-01 a Q-05.
- **Principio**: Defensa en profundidad.

## 3. SpotBugs

```
mvn spotbugs:check
```
- **Vulnerable**: 1 hallazgo `OBL_UNSATISFIED_OBLIGATION` (Medium) en `ExportService.export`.
- **Fixed**: 0 hallazgos.

## 4. Riesgo y prioridad

| Hallazgo | Prob. | Impacto | Riesgo | Prioridad |
|---|---|---|---|---|
| Q-01 Cache | Alta | Alto | **Alto** | P1 |
| Q-02 CPU | Alta | Alto | **Alto** | P1 |
| Q-05 Payload | Alta | Alto | **Alto** | P1 |
| Q-04 Leak | Media | Alto | **Medio** | P2 |
| Q-03 Delay | Media | Medio | **Medio** | P2 |
| Q-06 Validación | Alta | Medio | **Medio** | P2 |

## 5. Conclusión

Seis defectos de calidad que, al ser disparables por entrada de usuario, se convierten en vulnerabilidades de disponibilidad. La corrección exige límites explícitos, validación temprana y cierre de recursos garantizado.
