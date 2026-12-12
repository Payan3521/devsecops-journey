# Roadmap de laboratorios

Cinco laboratorios para aplicar todos los conceptos de `teoria/`. Los laboratorios 1–5 están resueltos y sirven como referencia de estudio. Después se pueden crear laboratorios de evaluación sin solución.

## Los 5 laboratorios

| Lab | Tema | Producto principal |
|---|---|---|
| [Lab 1](laboratorio1/README.md) | Fundamentos de AppSec: auditoría de un login | Auditoría, plan, vulnerable/fixed, PoC JUnit |
| [Lab 2](laboratorio2/README.md) | Dependencias y cadena de suministro | SBOM, SCA, CPE/CVE/CVSS/CWE, plan de actualización |
| [Lab 3](laboratorio3/README.md) | Modelado de amenazas y detección | Threat model STRIDE, Attack Chain, ATT&CK, Sigma |
| [Lab 4](laboratorio4/README.md) | Calidad, recursos y DoS | Prueba controlada, profiling, SAST, corrección |
| [Lab 5](laboratorio5/README.md) | Pipeline DevSecOps | SAST/SCA/secrets/DAST/IaC + quality gate |

## Matriz de cobertura

| Término / tema | Lab 1 | Lab 2 | Lab 3 | Lab 4 | Lab 5 |
|---|:---:|:---:|:---:|:---:|:---:|
| CIA | ✅ | ✅ | ✅ | ✅ | ✅ |
| Activo / superficie de ataque | ✅ | ✅ | ✅ | ✅ | ✅ |
| Amenaza / vector / vulnerabilidad / exploit | ✅ | | ✅ | | |
| Attack Chain | | | ✅ | | |
| Cyber Kill Chain | | | ✅ | | |
| MITRE ATT&CK | | | ✅ | | |
| CWE | ✅ | ✅ | ✅ | ✅ | ✅ |
| CVE / CVSS / CPE | | ✅ | | | ✅ |
| Menor privilegio | ✅ | ✅ | | ✅ | ✅ |
| Fail Closed | ✅ | | ✅ | ✅ | ✅ |
| Valores por defecto seguros | ✅ | ✅ | | ✅ | ✅ |
| Defensa en profundidad | ✅ | ✅ | ✅ | ✅ | ✅ |
| Separación de privilegios | | | ✅ | | ✅ |
| Riesgo / triage | ✅ | ✅ | ✅ | ✅ | ✅ |
| Fugas de memoria / recursos | | | | ✅ | |
| SAST / SCA / DAST / secretos / IaC | | ✅ | | ✅ | ✅ |
| Quality gate / CI/CD | | | | | ✅ |

## Secuencia recomendada de estudio

1. Lee la teoría enlazada desde el [README raíz](../README.md).
2. Estudia el laboratorio en este orden: `README.md` → artefactos de auditoría/plan → código `vulnerable/` → `fixed/` → tests/evidencias.
3. Repite el flujo en papel o en una copia aparte sin mirar la solución.
4. Cuando termines los 5, pide los laboratorios de evaluación.

## Fase de evaluación (posterior)

La idea es crear 5 laboratorios nuevos, similares pero no idénticos, **sin solución**, para comprobar aprendizaje. No forman parte de esta entrega.
