# Laboratorio 4 — Calidad, recursos y DoS

## ¿De qué trata?

Una aplicación Java mínima (HTTP server embebido) con **defectos de calidad que se vuelven vulnerabilidades de disponibilidad**: caché sin límite, CPU sin control, delay sin timeout, exportación sin cierre de recursos y payloads sin límite de tamaño.

El objetivo: **identificar, medir, corregir y verificar** con pruebas JUnit, SAST y profiling básico.

## Objetivos de aprendizaje

- Reconocer que un bug de calidad (fuga de memoria, CPU, recursos) puede ser un incidente de seguridad (CWE-400, CWE-401, CWE-770, CWE-772 → CIA-Disponibilidad).
- Escribir PoC que demuestren el problema sin tumbar la máquina.
- Aplicar límites: tamaño, TTL, eviction, timeouts, validación de entrada.
- Usar SAST (SpotBugs + FindSecBugs) como capa adicional.
- Medir con `jcmd`, heap histogram y `-Xlog:gc`.

## Temas aplicados

| Tema (apunte) | Cómo se aplica | Artefacto |
|---|---|---|
| [Calidad, recursos y DoS](../../teoria/calidad-recursos-dos/Calidad-Recursos-DoS.md) | CWE-400/401/770/772, profiling, límites, defensa en profundidad | `vulnerable/Auditoria.md`, `fixed/` |
| [6 principios de diseño seguro](../../teoria/principios-diseno-seguro/Principios-Diseno-Seguro.md) | Fail Closed (límites), menor privilegio (recursos acotados), secure by default | `plan-fixed.md` |

## Estructura

```
laboratorios/laboratorio4/
├── README.md
├── vulnerable/
│   ├── README.md
│   ├── Auditoria.md         # 6 hallazgos con CWE, evidencia y riesgo
│   ├── plan-fixed.md        # Plan priorizado
│   ├── pom.xml              # SpotBugs + FindSecBugs
│   ├── spotbugs-exclude.xml
│   └── src/
│       ├── main/java/...    # Código con 5 defectos
│       └── test/...         # 6 PoC que validan el comportamiento inseguro
├── fixed/
│   ├── README.md
│   ├── Auditoria.md         # Re-auditoría: 6 cerrados
│   ├── pom.xml
│   ├── spotbugs-exclude.xml
│   └── src/
│       ├── main/java/...    # Código con límites y validaciones
│       └── test/...         # 7 tests que verifican los límites
├── scripts/
│   └── profiling.sh         # Captura jcmd/heap/gc (opcional)
└── evidencias/
    ├── vulnerable/          # salidas de tests y SAST
    └── fixed/               # salidas de tests y SAST
```

## Defectos en la versión vulnerable

| ID | Servicio / Clase | Defecto | CWE | Evidencia (PoC) |
|---|---|---|---|---|
| Q-01 | `SearchService` | Cache `HashMap` estático sin límite, clave controlada por usuario | CWE-400, CWE-770 | `UnboundedCachePocTest` |
| Q-02 | `CpuService` | Bucle costoso (`hash-loop`) sin límite de iteraciones | CWE-400, CWE-770 | `CpuExhaustionPocTest` |
| Q-03 | `DelayService` | `Thread.sleep` controlado por input sin máximo | CWE-400 | `DelayPocTest` |
| Q-04 | `ExportService` | `InputStream` abierto y no cerrado en todas las rutas | CWE-772, CWE-401 | `ResourceLeakPocTest` + SpotBugs |
| Q-05 | `PayloadService` | Lectura de body sin límite de tamaño | CWE-400, CWE-770 | `PayloadSizePocTest` |
| Q-06 | `Lab4Server` / endpoints | Sin validación de query/body, sin timeouts | CWE-400 | `HttpEndpointsPocTest` |

## Correcciones en la versión fixed

- `BoundedCache` con `LinkedHashMap` LRU, capacidad máxima (100), validación de clave (≤64 chars, no blank).
- `CpuService`: límite de iteraciones (1000) y rechazo si input supera.
- `DelayService`: máximo 100 ms, rechazo si supera.
- `ExportService`: `try-with-resources`, cierre garantizado.
- `PayloadService`: límite 1 MB, rechazo si supera.
- `RequestGuard` / `QueryParams`: validación temprana, límites y timeouts en handlers.

## Cómo ejecutar

```bash
# Versión vulnerable (puerto 8080)
cd laboratorios/laboratorio4/vulnerable
mvn test                    # 6 PoC en verde (documentan el fallo)
mvn spotbugs:check          # 1 hallazgo: resource leak en ExportService

# Versión corregida (puerto 8081)
cd laboratorios/laboratorio4/fixed
mvn test                    # 7 tests en verde (verifican límites)
mvn spotbugs:check          # 0 hallazgos
```

## Profiling rápido (opcional)

```bash
# Levantar vulnerable y en otra terminal:
jcmd $(jps | grep Lab4Server | cut -d' ' -f1) GC.heap_info
jcmd <pid> GC.class_histogram | head -30
jcmd <pid> GC.class_histogram | grep -E '(SearchService|HashMap|byte\[])'
```

## Evidencias generadas

| Archivo | Qué demuestra |
|---|---|
| `evidencias/vulnerable/spotbugs.txt` | 1 bug OBL_UNSATISFIED_OBLIGATION en ExportService |
| `evidencias/fixed/spotbugs.txt` | 0 bugs |
| `evidencias/vulnerable/test-output.txt` | 6 PoC que pasan (comportamiento inseguro) |
| `evidencias/fixed/test-output.txt` | 7 tests que pasan (límites aplicados) |

## Definition of Done

- [x] 6 hallazgos con CWE, CIA y evidencia en `vulnerable/Auditoria.md`
- [x] Plan priorizado en `vulnerable/plan-fixed.md`
- [x] Versión fixed con límites y validaciones
- [x] 7 tests en `fixed/` que verifican los límites
- [x] SpotBugs: vulnerable = 1, fixed = 0
- [x] Re-auditoría en `fixed/Auditoria.md`
- [x] Evidencias guardadas

> Material educativo. No ejecutar pruebas de carga reales contra sistemas de terceros.
