# Estándares de identificación y severidad (la sopa de siglas)

Cuando corras escáneres como Trivy, Semgrep u OWASP ZAP en tus proyectos, todos sus reportes vendrán etiquetados con estas cuatro siglas. No las confundas.

## 1. Las cuatro siglas

| Sigla | Nombre completo | Qué identifica exactamente | Ejemplo real en tu stack |
|---|---|---|---|
| **CWE** | Common Weakness Enumeration | El **tipo** de fallo abstracto en el código o diseño (la categoría del error de programación). | `CWE-89` = Inyección SQL. `CWE-798` = Credenciales quemadas (hardcoded) en el código. |
| **CVE** | Common Vulnerabilities and Exposures | Una **instancia específica y pública** de una vulnerabilidad descubierta en un producto o librería concreta. | `CVE-2021-44228` = la vulnerabilidad específica Log4Shell en Apache Log4j. |
| **CVSS** | Common Vulnerability Scoring System | El **puntaje numérico de severidad técnica** (de 0.0 a 10.0) calculado según facilidad de ataque e impacto en la tríada CIA. | `CVSS 9.8` (Critical) con vector `AV:N/AC:L/PR:N/...`: atacable por red, baja complejidad, sin privilegios previos. |
| **CPE** | Common Platform Enumeration | El **identificador estandarizado** de nombre y versión de un software, librería o sistema operativo. | `cpe:2.3:o:debian:debian_linux:12:*:*:*:*:*:*:*` (así cruzan los escáneres qué tienes instalado contra la base de datos de CVEs). |

## 2. Cómo encajan

- **CWE** es el patrón: "inyección SQL".
- **CVE** es el caso concreto: "esta versión de esta librería tiene esa debilidad".
- **CVSS** es la nota técnica de ese caso.
- **CPE** es la etiqueta que dice qué producto y versión tienes instalado.

Flujo mental de un escáner:

> CPE (qué tienes) → CVE (qué fallo público te afecta) → CWE (qué tipo de fallo es) → CVSS (cuán severo es técnicamente)

## 3. Bandas de CVSS

| Rango | Severidad |
|---|---|
| 9.0 – 10.0 | Critical |
| 7.0 – 8.9 | High |
| 4.0 – 6.9 | Medium |
| 0.1 – 3.9 | Low |
| 0.0 | None |

## 4. Nota de oro: CVSS mide severidad técnica, NO riesgo de negocio

Un CVE con CVSS 9.8 en una librería instalada en un contenedor cuya función vulnerable jamás es invocada por tu código y no recibe tráfico externo tiene **severidad alta**, pero **riesgo real bajo** para tu aplicación.

Para hacer *triage*, pregúntate:

1. ¿La función vulnerable se invoca realmente en tu código?
2. ¿El componente está expuesto a internet o a usuarios no confiables?
3. ¿Hay controles compensatorios (WAF, segmentación de red, ausencia de datos sensibles)?
4. ¿Qué impacto tendría en el negocio si se explota?

| Criterio | CVSS | Riesgo de negocio |
|---|---|---|
| Quién lo calcula | NVD / fabricante, con datos técnicos | Tu equipo, con el contexto real |
| Qué mide | Explotabilidad e impacto técnico | Exposición real + impacto en el negocio |
| Para qué sirve | Primer filtro de priorización | Decidir qué se arregla primero |

Saber hacer esa distinción (triage) es el pan de cada día en AppSec.
