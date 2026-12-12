# Laboratorio 2 — Dependencias y cadena de suministro

## ¿De qué trata?

Una pequeña aplicación Java (CLI) con dependencias Maven deliberadamente desactualizadas. El objetivo es **identificar, clasificar y remediar vulnerabilidades en dependencias**: generar un SBOM, escanear, leer la cadena **CPE → CVE → CVSS → CWE**, hacer triage por riesgo real y producir una versión corregida con evidencia antes/después.

> El foco es el **grafo de dependencias**, no la lógica de negocio. La app es mínima a propósito: parsea un JSON, renderiza un resumen y registra un log. Eso te obliga a preguntarte si el CVE “aplica” realmente a este uso.

## Objetivos de aprendizaje

- Generar y leer un SBOM (CycloneDX).
- Ejecutar un análisis SCA y entender sus hallazgos.
- Distinguir **CWE** (tipo de fallo) de **CVE** (instancia pública) de **CPE** (producto/versión) y **CVSS** (severidad técnica).
- Hacer triage: no todo CVE crítico es riesgo crítico en tu contexto.
- Documentar remediación con evidencia reproducible.

## Temas aplicados

| Tema (apunte) | Cómo se aplica aquí | Artefacto |
|---|---|---|
| [Estándares CWE/CVE/CVSS/CPE](../../teoria/estandares-identificacion-severidad/Estandares-Identificacion-Severidad.md) | Identificar la cadena completa por hallazgo | `vulnerable/Auditoria-Dependencias.md` |
| [Tríada CIA y vocabulario de riesgo](../../teoria/triada-cia/Triada-CIA.md) | Evaluar impacto CIA y riesgo real, no solo CVSS | `vulnerable/Auditoria-Dependencias.md` |
| [Principios de diseño seguro](../../teoria/principios-diseno-seguro/Principios-Diseno-Seguro.md) | Defensa en profundidad, valores por defecto seguros, menor privilegio en el triage | `vulnerable/plan-fixed.md` |
| Riesgo = Probabilidad × Impacto | Priorizar qué actualizar primero | `vulnerable/plan-fixed.md` |

## Estructura

```
laboratorios/laboratorio2/
├── README.md
├── GUIA.md                          # paso a paso y criterios
├── vulnerable/
│   ├── README.md
│   ├── Auditoria-Dependencias.md   # auditoría resuelta
│   ├── plan-fixed.md               # plan priorizado resuelto
│   ├── pom.xml
│   └── src/
├── fixed/
│   ├── README.md
│   ├── Auditoria-Dependencias.md   # re-auditoría resuelta
│   ├── pom.xml                     # dependencias corregidas
│   └── src/
├── scripts/
│   └── osv-scan.py                 # consulta rápida a OSV.dev
└── evidencias/                     # guarda aquí reportes/salidas
```

## Flujo de trabajo

1. **Baseline**: `mvn test` + árbol de dependencias.
2. **SBOM**: CycloneDX.
3. **SCA**: OSV/Dependency-Check.
4. **Triage**: CPE → CVE → CVSS → CWE + uso real.
5. **Plan**: priorización en `vulnerable/plan-fixed.md`.
6. **Fix**: actualización en `fixed/` + re-escaneo.
7. **Re-auditoría**: cierre en `fixed/Auditoria-Dependencias.md`.

El resultado ya está aplicado; usa el flujo para estudiar cómo se llegó a él.

## Comandos base

### Versión vulnerable

```bash
cd laboratorios/laboratorio2/vulnerable
mvn test
mvn dependency:tree -Dverbose
mvn org.cyclonedx:cyclonedx-maven-plugin:2.9.1:makeAggregateBom
mvn org.owasp:dependency-check-maven:12.1.0:check
```

Los reportes aparecen en `target/`:
- `target/dependency-check-report.html`
- `target/bom.json` / `target/bom.xml`

> La primera ejecución de Dependency-Check descarga la base de datos NVD; puede tardar bastante. Si tienes una API key gratuita de NVD, pásala en la línea de comandos:
>
> ```bash
> export NVD_API_KEY='tu-api-key'
> mvn org.owasp:dependency-check-maven:12.1.0:check -DnvdApiKey="$NVD_API_KEY"
> ```
>
> Así la descarga baja de decenas de minutos a pocos minutos.

### Ruta rápida con OSV (sin esperar la NVD)

El SBOM también se puede consultar contra [OSV.dev](https://osv.dev), que devuelve CVE, CVSS y CWE sin descargar la base NVD:

```bash
cd laboratorios/laboratorio2
python3 scripts/osv-scan.py vulnerable/target/bom.json
```

Úsalo como **complemento**, no como sustituto: OSV no te da CPE ni el detalle de producto/versión de la NVD, y el objetivo del lab es aprender también esa parte. La idea es que compares ambas fuentes y detectes diferencias de cobertura.

### Versión corregida

```bash
cd laboratorios/laboratorio2/fixed
mvn test
mvn org.owasp:dependency-check-maven:12.1.0:check
```

## Resultado

| Artefacto | Estado |
|---|---|
| `vulnerable/Auditoria-Dependencias.md` | 5 hallazgos con CPE/CVE/CVSS/CWE, uso real y triage |
| `vulnerable/plan-fixed.md` | Plan P1–P3 con criterios de aceptación |
| `fixed/pom.xml` | Dependencias actualizadas y verificadas |
| `fixed/Auditoria-Dependencias.md` | Cierre con comparación antes/después |
| `evidencias/` | SBOM, dependency tree y salidas OSV antes/después |

**Verificación:** `vulnerable` 2/2 tests; `fixed` 2/2 tests; OSV vulnerable = 31 hallazgos; OSV fixed = 0 hallazgos.

## Reglas del laboratorio

- No copies CVSS sin leer el vector: explica qué significa en este contexto.
- No marques “corregido” solo por subir versión: vuelve a escanear.
- Si un CVE no aplica realmente, documéntalo como **aceptado/mitigado/no aplicable** con justificación.
- No uses estos datos para atacar sistemas de terceros.

## Pista de metodología

Usa la misma disciplina del Lab 1: **alcance → baseline → superficie → hipótesis/evidencia → clasificación → plan → fix → re-auditoría**. En este lab la “superficie” principal es el grafo de dependencias.

El paso a paso completo está en [`GUIA.md`](GUIA.md).
