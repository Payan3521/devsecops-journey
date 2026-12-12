# Guía de ejecución — Laboratorio 2

Esta guía es el “cómo se hizo” del laboratorio. El resultado está en `vulnerable/Auditoria-Dependencias.md`, `vulnerable/plan-fixed.md` y `fixed/`; usa esta guía para estudiar el razonamiento paso a paso.

## Glosario mínimo

| Término | Qué es | Ejemplo |
|---|---|---|
| **SBOM** | Inventario de todos los componentes de software y sus versiones. | Un `bom.json` CycloneDX con 8 componentes. |
| **SCA** | *Software Composition Analysis*: escanear dependencias contra bases de vulnerabilidades. | Dependency-Check, Trivy, OSV-Scanner. |
| **CPE** | Identificador estándar de producto y versión. | `cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*` |
| **CVE** | Instancia pública de una vulnerabilidad en un producto concreto. | `CVE-2021-44228` (Log4Shell). |
| **CVSS** | Puntaje y vector de severidad técnica. | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H` = 10.0. |
| **CWE** | Tipo abstracto de debilidad. | `CWE-502` deserialización de datos no confiables. |
| **Triage** | Decidir si un hallazgo aplica, cuánto riesgo real tiene y qué hacer. | “El CVE existe, pero la función vulnerable no se usa”. |
| **Dependencia directa** | La declaras tú en el `pom.xml`. | `jackson-databind`. |
| **Dependencia transitiva** | La arrastra otra dependencia. | `jackson-core`, que viene con `jackson-databind`. |
| **purl** | Identificador de paquete usado por SBOM/OSV. | `pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.13.0` |

## Fase 0 — Alcance (10 min)

Antes de ejecutar nada, escribe en `vulnerable/Auditoria-Dependencias.md`:

- ¿Qué activo protege esta app? (datos que procesa, disponibilidad, integridad del reporte)
- ¿Qué dependencias directas declaraste?
- ¿Qué queda fuera? (infraestructura, secretos, código propio, despliegue)
- ¿Qué herramienta y qué fuente de datos vas a usar? (Dependency-Check/NVD, OSV, Trivy…)

**Criterio de salida:** puedes explicar en 5 líneas qué vas a auditar y qué no.

## Fase 1 — Baseline funcional (10 min)

```bash
cd vulnerable
mvn test
```

- ¿Cuántos tests hay y qué cubren?
- ¿La app compila y pasa?
- Guarda la salida en `../evidencias/baseline-tests.txt`.

**Por qué:** si luego actualizas una dependencia y algo falla, necesitas saber si el fallo es por el cambio o ya existía.

## Fase 2 — Inventario real (15 min)

No confíes solo en el `pom.xml`: Maven resuelve versiones transitivas.

```bash
mvn dependency:tree -Dverbose > ../evidencias/dependency-tree-vulnerable.txt
mvn org.cyclonedx:cyclonedx-maven-plugin:2.9.1:makeAggregateBom
cp target/bom.json ../evidencias/sbom-vulnerable.json
```

Completa una tabla como esta:

| Dependencia | Versión declarada | Versión resuelta | Directa/transitiva | ¿La usa tu código? |
|---|---|---|---|---|
| | | | | |

**Criterio de salida:** sabes qué componentes tienes realmente, no solo los que escribiste.

## Fase 3 — SCA (20–60 min según la NVD)

```bash
# Primera vez: descarga la NVD. Con API key gratuita es mucho más rápido.
mvn org.owasp:dependency-check-maven:12.1.0:check -DnvdApiKey="$NVD_API_KEY"
```

- Abre `target/dependency-check-report.html`.
- Identifica los hallazgos con CVSS más alto.
- No te quedes con el número: lee el CVE y el vector.

Ruta rápida complementaria:

```bash
cd ..
python3 scripts/osv-scan.py vulnerable/target/bom.json
```

**Criterio de salida:** tienes una lista de candidatos, no todavía “hallazgos confirmados”.

## Fase 4 — Cadena CPE → CVE → CVSS → CWE (30 min)

Por cada candidato relevante, completa:

1. **CPE**: ¿qué producto y versión identifica la NVD? Ejemplo: `cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*`.
2. **CVE**: identificador público. Ejemplo: `CVE-2021-44228`.
3. **CVSS**: puntaje y vector. No copiar solo el número; interpreta:
   - `AV`: red, adyacente, local, físico.
   - `AC`: complejidad del ataque.
   - `PR`: privilegios necesarios.
   - `UI`: interacción del usuario.
   - `S`: ¿el impacto cruza a otros componentes?
   - `C/I/A`: impacto en confidencialidad, integridad y disponibilidad.
4. **CWE**: tipo de debilidad. Ejemplo: `CWE-502` deserialización, `CWE-94` inyección de código, `CWE-400` consumo de recursos.
5. **Uso real**: ¿tu código llama a la función vulnerable? ¿Con datos de entrada? ¿La configuración necesaria está activa?

**Regla:** un CVE no es un hallazgo confirmado hasta que respondas “¿aplica a mi contexto?”.

### Dónde obtener cada dato

- **CPE**: en la página NVD del CVE, sección *Known Affected Software Configurations*. También puedes buscar el producto en `https://nvd.nist.gov/products/cpe`.
- **CVE**: en `https://nvd.nist.gov/vuln/detail/CVE-XXXX-XXXXX` o en el advisory del proyecto.
- **CVSS**: en la misma página NVD, sección *Metrics*; lee el vector, no solo el número.
- **CWE**: en la página NVD, sección *Weakness Enumeration*; si no aparece, usa `https://cwe.mitre.org`.

> Ojo: OSV puede dar un CVSS de GitHub Advisory distinto al de NVD. Si difieren, anota la fuente y explica cuál usas para priorizar.

## Fase 5 — Riesgo real (15 min)

Para cada candidato, decide:

| Pregunta | Si la respuesta es… | Efecto |
|---|---|---|
| ¿La función vulnerable se invoca? | No | Probabilidad baja / no aplicable |
| ¿La entrada es controlable por un atacante? | No | Probabilidad baja |
| ¿Requiere configuración no presente? | Sí | Probabilidad baja |
| ¿Hay control compensatorio? | Sí | Impacto o probabilidad reducidos |
| ¿Afecta confidencialidad, integridad o disponibilidad? | Sí | Impacto según CIA |

Luego asigna:

- **Probabilidad**: Alta / Media / Baja.
- **Impacto**: Alto / Medio / Bajo.
- **Riesgo**: Crítico / Alto / Medio / Bajo.
- **Decisión**: Actualizar / Mitigar / Aceptar / No aplicable.

**Criterio de salida:** puedes defender por qué un CVSS 9.8 puede ser “Alto” y no “Crítico” en tu contexto, o viceversa.

## Fase 6 — Plan y corrección (30–45 min)

Completa `vulnerable/plan-fixed.md` y luego trabaja en `fixed/`.

Orden recomendado:

1. Actualiza primero la dependencia con mayor riesgo real. Puedes apoyarte en:
   ```bash
   mvn versions:display-dependency-updates
   ```
2. Ejecuta `mvn test`.
3. Verifica la versión resuelta con `mvn dependency:tree`.
4. Regenera SBOM.
5. Vuelve a escanear.
6. Documenta el antes/después.

**No basta con cambiar el número de versión:** demuestra que la versión nueva se resolvió y que el escaneo cambió.

## Fase 7 — Re-auditoría (20 min)

Completa `fixed/Auditoria-Dependencias.md`:

- Compara métricas antes/después.
- Marca cada hallazgo como Cerrado / Mitigado / Aceptado.
- Explica el riesgo residual.
- Responde: ¿qué diferencia viste entre CVSS y riesgo real?

## Cómo leer un vector CVSS (chuleta)

Ejemplo: `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`

| Métrica | Valor | Lectura |
|---|---|---|
| AV | N (Network) | Atacable por red |
| AC | L (Low) | Sin condiciones especiales |
| PR | N (None) | Sin autenticación |
| UI | N (None) | Sin interacción de la víctima |
| S | U (Unchanged) | El impacto no sale del componente |
| C | H (High) | Confidencialidad alta |
| I | H (High) | Integridad alta |
| A | H (High) | Disponibilidad alta |

> El CVSS mide **severidad técnica base**. Tu riesgo suma exposición, uso real, controles y valor del activo.
>
> Algunos CVEs modernos usan **CVSS 4.0**. La idea es la misma, pero cambian las métricas: `AT` (attack requirements), `VC/VI/VA` (impacto vulnerable) y `SC/SI/SA` (impacto en sistemas posteriores). Si te aparece un vector 4.0, no lo fuerces al formato 3.1: anota la versión y interpreta sus métricas.

## Errores comunes

- Copiar el CVSS sin leer el vector.
- Tratar un CVE transitivo como si fuera una dependencia directa.
- Marcar “corregido” sin volver a escanear.
- Ignorar que una versión nueva puede traer otro CVE.
- Confundir CWE (tipo de fallo) con CVE (instancia concreta).
- Decir “no aplica” sin justificar qué función o configuración falta.

## Evidencias guardadas

```
evidencias/
├── baseline-tests-vulnerable.txt
├── baseline-tests-fixed.txt
├── dependency-tree-vulnerable.txt
├── dependency-tree-fixed.txt
├── sbom-vulnerable.json
├── sbom-fixed.json
├── osv-vulnerable.txt
└── osv-fixed.txt
```

> Dependency-Check puede añadir `dc-vulnerable.html/json` y `dc-fixed.html/json`; no se incluyeron porque la descarga inicial de NVD es pesada. El plugin y los comandos quedan listos en el `pom.xml` y el README.

## Definition of Done

- [x] Alcance escrito.
- [x] Baseline ejecutado y guardado.
- [x] SBOM generado.
- [x] SCA ejecutado (OSV; Dependency-Check documentado).
- [x] Al menos 3 hallazgos con CPE/CVE/CVSS/CWE y análisis de uso real.
- [x] Plan priorizado por riesgo.
- [x] `fixed/` actualizado y con tests en verde.
- [x] Re-escaneo con comparación antes/después.
- [x] Re-auditoría con riesgos residuales.
