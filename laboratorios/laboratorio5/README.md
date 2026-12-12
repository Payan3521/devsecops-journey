# Laboratorio 5 — Pipeline DevSecOps

## ¿De qué trata?

Convertir los hallazgos de los labs anteriores en **controles automáticos dentro de un pipeline**: build/test, SAST, SCA, secret scanning, IaC scanning, DAST y un **quality gate** que decide si el artefacto puede avanzar.

El laboratorio incluye dos versiones de una mini API Java:

- `vulnerable/`: defectos intencionales en código, secretos, dependencia, Dockerfile y Kubernetes.
- `fixed/`: las mismas funcionalidades con los controles corregidos.

No se asume que Semgrep, Trivy, Gitleaks, Checkov o ZAP estén instalados. Los scripts del lab implementan comprobaciones portables en Python/Bash; el workflow de GitHub Actions muestra cómo se encadenarían en CI/CD.

## Resultado esperado

| Versión | SAST | SCA | Secretos | IaC | DAST | Gate HIGH |
|---|---:|---:|---:|---:|---:|---|
| `vulnerable` | 4 | 8 | 8 | 10 | 5 | **FAIL** (22 bloqueantes) |
| `fixed` | 0 | 0 | 0 | 0 | 0 | **PASS** |

Evidencia reproducible: [`evidencias/resumen.md`](evidencias/resumen.md).

## Temas aplicados

| Tema | Dónde se aplica |
|---|---|
| SAST | `scripts/sast.py`, reglas sobre `App.java` |
| SCA / cadena de suministro | `scripts/sca-scan.py`, OSV + respaldo local |
| Secret scanning | `scripts/secret-scan.py`, código/propiedades/Dockerfile/YAML |
| IaC scanning | `scripts/iac-scan.py`, Dockerfile y Kubernetes |
| DAST | `scripts/dast.py`, app levantada y probada por HTTP |
| Quality gate | `scripts/quality-gate.py`, umbral configurable |
| CI/CD | `.github/workflows/devsecops.yml` |

## Estructura

```
laboratorio5/
├── README.md
├── Pipeline.md                    # explicación de cada stage
├── Auditoria-Pipeline.md          # auditoría y verificación de cierre
├── .github/workflows/
│   └── devsecops.yml              # pipeline CI/CD de ejemplo
├── vulnerable/
│   ├── README.md
│   ├── pom.xml                    # log4j-core 2.14.1 (vulnerable)
│   ├── Dockerfile                 # latest, ADD, root, sin HEALTHCHECK
│   ├── k8s/deployment.yaml        # privilegiado, latest, hostNetwork
│   └── src/...
├── fixed/
│   ├── README.md
│   ├── pom.xml                    # log4j-core 2.26.1
│   ├── Dockerfile                 # pin, COPY, usuario no root, healthcheck
│   ├── k8s/deployment.yaml        # securityContext y límites
│   └── src/...
├── scripts/
│   ├── build-test.py
│   ├── sast.py
│   ├── sca-scan.py
│   ├── secret-scan.py
│   ├── iac-scan.py
│   ├── dast.py
│   ├── quality-gate.py
│   ├── render-summary.py
│   └── run-pipeline-local.sh
└── evidencias/
    ├── vulnerable/                # reportes JSON/MD del run que falla
    ├── fixed/                     # reportes JSON/MD del run que pasa
    └── resumen.md
```

## Requisitos

- Python 3.10+
- Java 17+ (probado con Java 21)
- Maven 3.9+ (si falta, `build-test.py` y `dast.py` usan `javac` como respaldo)
- Red opcional: SCA consulta OSV.dev; sin red usa una base local mínima.

## Ejecución rápida

```bash
cd laboratorios/laboratorio5

# Ambos targets; la vulnerable falla el gate y la fixed lo pasa.
./scripts/run-pipeline-local.sh all

# Un target concreto (código de salida = resultado del gate)
./scripts/run-pipeline-local.sh vulnerable   # rc 1 esperado
./scripts/run-pipeline-local.sh fixed        # rc 0 esperado
```

Cada ejecución deja logs y reportes en `evidencias/<target>/`. El comando `all` regenera [`evidencias/resumen.md`](evidencias/resumen.md).

## Quality gate

`scripts/quality-gate.py` agrega todos los reportes JSON, cuenta hallazgos por severidad y falla si alguno es igual o superior al umbral:

```bash
python3 scripts/quality-gate.py \
  --reports-dir evidencias/vulnerable \
  --threshold HIGH
```

Umbral por defecto: `HIGH`. Es configurable con `--threshold` o `GATE_THRESHOLD` en el pipeline local. Una etapa en estado `FAIL`/`ERROR` también bloquea el gate.

## Documentación

- [`Pipeline.md`](Pipeline.md): diseño, stage por stage, reportes y CI/CD.
- [`Auditoria-Pipeline.md`](Auditoria-Pipeline.md): auditoría, causa raíz y verificación de cierre.
- [`vulnerable/README.md`](vulnerable/README.md): defectos intencionales.
- [`fixed/README.md`](fixed/README.md): correcciones aplicadas.
- [`evidencias/resumen.md`](evidencias/resumen.md): resultados reales del run.

> Los secretos del lab son ficticios y están diseñados para ser detectados. No reutilices estos patrones en repositorios reales.
