# Laboratorio 4 — Versión vulnerable

## Defectos intencionales

| ID | Servicio | Defecto | CWE |
|---|---|---|---|
| Q-01 | `SearchService` | Cache `HashMap` estático sin límite, clave de usuario | CWE-400, CWE-770 |
| Q-02 | `CpuService` | Bucle costoso sin límite de iteraciones | CWE-400, CWE-770 |
| Q-03 | `DelayService` | `Thread.sleep` controlado por input sin máximo | CWE-400 |
| Q-04 | `ExportService` | `InputStream` no cerrado en todas las rutas | CWE-772, CWE-401 |
| Q-05 | `PayloadService` | Lectura de body sin límite de tamaño | CWE-400, CWE-770 |
| Q-06 | Endpoints | Sin validación de query/body, sin timeouts | CWE-400 |

## Ejecutar

```bash
mvn test                    # 6 PoC en verde
mvn spotbugs:check          # 1 hallazgo: resource leak
```

## Endpoints (puerto 8080)

| Método | Ruta | Descripción |
|---|---|---|
| GET | `/health` | Health check |
| GET | `/search?q=<clave>` | Busca en cache (crea entrada si no existe) |
| POST | `/cpu` | Body: `iterations=<n>` — bucle costoso |
| POST | `/delay` | Body: `ms=<n>` — sleep |
| POST | `/export` | Body: `path=<ruta>` — exporta archivo (leak) |
| POST | `/payload` | Body: cualquiera — eco sin límite |
