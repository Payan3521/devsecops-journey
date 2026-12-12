# Calidad, recursos y DoS: cuando un bug de calidad se vuelve incidente

Este apunte cubre el Lab 4: cómo defectos de rendimiento/recursos pueden convertirse en vulnerabilidades de disponibilidad.

## 1. Calidad vs seguridad

La calidad y la seguridad se cruzan, pero no son idénticas.

| Pregunta | Calidad | Seguridad |
|---|---|---|
| ¿Funciona bien? | Sí | A veces no basta |
| ¿Falla bajo carga? | Defecto de rendimiento/fiabilidad | Puede ser DoS |
| ¿Puede un atacante dispararlo? | No siempre se pregunta | Pregunta central |
| ¿Qué propiedad CIA afecta? | Normalmente disponibilidad/fiabilidad | C/I/A según caso |

> Un problema de calidad es candidato a problema de seguridad cuando un atacante puede provocarlo a voluntad para afectar confidencialidad, integridad o disponibilidad.

## 2. Fugas de memoria y recursos en Java

En Java, el GC evita muchas fugas clásicas de C/C++, pero no evita **retención de recursos**.

### Casos comunes

- `static Map/List/Cache` que crece sin límite.
- `ThreadLocal` sin `remove()`.
- Conexiones, archivos, streams sin cerrar.
- Colas/tareas acumuladas.
- Objetos retenidos por listeners o referencias largas.

### Fuga de memoria vs fuga de recurso

| Tipo | Ejemplo | Riesgo |
|---|---|---|
| Memoria retenida | Cache sin límite | OOM, latencia, caída |
| Handles/recursos | Archivos/sockets sin cerrar | Agotamiento de descriptores |
| CPU | Regex catastrófica, bucles costosos | Degradación/DoS |
| Disco/logs | Logs sin rotación por input | Agotamiento de disco |

## 3. CWE relevantes

| CWE | Nombre | Ejemplo |
|---|---|---|
| **CWE-400** | Uncontrolled Resource Consumption | Endpoint que procesa entradas costosas sin límite |
| **CWE-401** | Missing Release of Memory after Effective Lifetime | Estructura que retiene objetos innecesarios |
| **CWE-770** | Allocation of Resources Without Limits or Throttling | Crear sesiones/cache entries por cada request |
| **CWE-772** | Missing Release of Resource after Effective Lifetime | No cerrar stream/conexión |

## 4. DoS por aplicación

No todo DoS es tráfico masivo de red. También puede ser **DoS lógico/aplicativo**:

- payloads muy grandes;
- campos muy largos;
- número ilimitado de requests costosos;
- claves controladas por usuario en caches sin límite;
- algoritmos caros;
- regex catastrófica.

La defensa no es solo infraestructura: también es diseño y código.

## 5. SAST

**SAST** (Static Application Security Testing) analiza código fuente/bytecode sin ejecutar la app.

### Qué encuentra bien

- Patrones inseguros conocidos.
- APIs peligrosas.
- Validaciones ausentes en ciertos patrones.
- Problemas de calidad con impacto de seguridad.

### Qué no encuentra bien

- Lógica de negocio compleja.
- Explotabilidad dependiente de contexto.
- Algunos problemas de rendimiento solo visibles en runtime.

### Herramientas en Java

- SpotBugs + FindSecBugs.
- PMD.
- Semgrep.
- SonarQube/SonarCloud.

## 6. Profiling y evidencia

Para problemas de recursos, la evidencia runtime importa.

| Herramienta | Para qué |
|---|---|
| `jcmd <pid> GC.heap_info` | Vista rápida del heap |
| `jcmd <pid> GC.class_histogram` | Objetos/clases que ocupan memoria |
| `jmap -dump` / heap dump | Análisis detallado (MAT) |
| `-Xlog:gc*` | Comportamiento del GC |
| Java Flight Recorder / JMC | Perfilado CPU/memoria/eventos |
| VisualVM | Inspección visual |
| JMeter/Gatling/k6 | Carga controlada |

En laboratorio, usa cargas **pequeñas y controladas**. La meta es demostrar el patrón, no tumbar tu equipo.

## 7. Mitigaciones

| Problema | Mitigación |
|---|---|
| Cache sin límite | Tamaño máximo, TTL, eviction (LRU/Caffeine) |
| Payload grande | Límite de tamaño, validación, rechazo temprano |
| Requests excesivas | Rate limiting, timeouts, cuotas |
| Recurso no liberado | try-with-resources, cierre explícito, pools |
| Trabajo costoso | Paginación, límites, async con cola acotada |

## 8. Checklist

- [ ] ¿Hay estructuras que crecen con input del usuario?
- [ ] ¿Hay límites de tamaño, tiempo, cantidad o tasa?
- [ ] ¿Puedo demostrar el crecimiento con evidencia?
- [ ] ¿La corrección conserva funcionalidad?
- [ ] ¿El test evita que el problema regrese?

## Referencias

- CWE-400: https://cwe.mitre.org/data/definitions/400.html
- CWE-770: https://cwe.mitre.org/data/definitions/770.html
- OWASP DoS Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Denial_of_Service_Cheat_Sheet.html
