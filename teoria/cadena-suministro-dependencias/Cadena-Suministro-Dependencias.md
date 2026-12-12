# Cadena de suministro y dependencias: SBOM, SCA y triage

La seguridad de una aplicación no depende solo de tu código: también depende de las librerías, imágenes, plugins y herramientas que traes. Este apunte define los conceptos que se aplican en el Laboratorio 2.

## 1. Idea central

> Tu aplicación es tu código + todo lo que ejecuta tu código.

Una vulnerabilidad en una dependencia puede volverse una vulnerabilidad de tu sistema, pero no siempre con el mismo riesgo. Por eso hay que inventariar, escanear y hacer triage.

## 2. Conceptos clave

| Concepto | Qué es | Herramienta/artefacto típico |
|---|---|---|
| **Dependencia directa** | La declaras explícitamente en `pom.xml`, `package.json`, etc. | `pom.xml` |
| **Dependencia transitiva** | Llega arrastrada por otra dependencia. | `mvn dependency:tree` |
| **SBOM** | Inventario de componentes, versiones y relaciones. | CycloneDX (`bom.json`) |
| **SCA** | Análisis de composición: compara componentes con bases de vulnerabilidades. | OWASP Dependency-Check, Trivy, OSV-Scanner |
| **CPE** | Identificador estándar de producto/versión. | NVD |
| **CVE** | Vulnerabilidad pública específica en un producto/versión. | NVD, advisory |
| **CVSS** | Severidad técnica base/temporal/ambiental. | Vector CVSS |
| **CWE** | Tipo de debilidad. | CWE/SARIF/advisory |
| **Triage** | Decisión basada en contexto: corregir, mitigar, aceptar o marcar no aplicable. | Auditoría |

## 3. SBOM

Un **SBOM** (Software Bill of Materials) responde: “¿qué lleva exactamente mi software?”.

### Por qué importa

- Sabes qué versiones reales se resolvieron.
- Puedes responder rápido ante un CVE nuevo.
- Puedes comparar antes/después de una remediación.
- Alimenta herramientas SCA y políticas de calidad.

### Formatos comunes

- **CycloneDX**: muy usado en AppSec/SCA.
- **SPDX**: común en cumplimiento/licencias.

### En Maven

```bash
mvn org.cyclonedx:cyclonedx-maven-plugin:2.9.1:makeAggregateBom
# genera target/bom.json y target/bom.xml
```

Campos útiles del SBOM: `group`, `name`, `version`, `purl`, `bom-ref`, hashes, dependencias.

## 4. SCA

**SCA** (Software Composition Analysis) cruza tu inventario con vulnerabilidades conocidas.

| Herramienta | Fuente/datos | Fortalezas | Limitación |
|---|---|---|---|
| **OWASP Dependency-Check** | NVD y otras fuentes | Integración Maven, reportes HTML/JSON, CPE/CVE | Primera descarga NVD lenta; puede haber falsos positivos por CPE |
| **Trivy** | NVD, OSV, advisories | Rápido, útil para contenedores, fs, repos, SBOM | La cobertura depende del target/ecosistema |
| **OSV-Scanner / OSV API** | OSV.dev | Rápido, usa purl/ecosistema, fácil de automatizar | No reemplaza la lectura de NVD/CPE cuando el lab pide esa cadena |

No existe una herramienta perfecta: la buena práctica es entender la fuente y validar el hallazgo.

## 5. La cadena CPE → CVE → CVSS → CWE

| Sigla | Pregunta que responde | Ejemplo |
|---|---|---|
| **CPE** | ¿Qué producto y versión es? | `cpe:2.3:a:apache:commons_text:1.9:*:*:*:*:*:*:*` |
| **CVE** | ¿Qué vulnerabilidad pública tiene esa versión? | `CVE-2022-42889` (Text4Shell) |
| **CVSS** | ¿Qué tan severa es técnicamente? | 9.8, `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` |
| **CWE** | ¿Qué tipo de debilidad es? | `CWE-94` Improper Control of Generation of Code |

**Lectura correcta:** el producto `commons-text 1.9` (CPE) tiene la vulnerabilidad pública `CVE-2022-42889` (CVE), con severidad técnica crítica 9.8 (CVSS), causada por una debilidad de tipo code injection/script evaluation (CWE).

## 6. Triage: CVSS no es riesgo

CVSS mide severidad técnica; el riesgo depende del contexto.

| Pregunta de triage | Si es “no” | Efecto típico |
|---|---|---|
| ¿La versión vulnerable está realmente presente? | Falso positivo / no aplicable | Cerrar |
| ¿La función vulnerable se invoca? | No hay ruta de uso | Bajar probabilidad |
| ¿La entrada llega desde un atacante? | Solo uso interno controlado | Bajar probabilidad |
| ¿Existe configuración requerida? | No está habilitada | Bajar probabilidad |
| ¿Hay control compensatorio? | WAF, aislamiento, validación | Bajar probabilidad/impacto |
| ¿El activo es crítico? | Sistema de prueba aislado | Bajar impacto |

> Riesgo = Probabilidad × Impacto. CVSS alimenta el análisis, pero no lo reemplaza.

## 7. Remediación

Orden habitual:

1. **Actualizar** la dependencia a una versión corregida.
2. **Eliminar** dependencias no usadas.
3. **Sobrescribir** una transitiva vulnerable si el padre aún no la corrige (`dependencyManagement` / override), con cuidado.
4. **Mitigar** si no puedes actualizar: deshabilitar función, validar entrada, aislar, WAF.
5. **Aceptar** temporalmente solo con justificación, dueño y fecha de revisión.

Después de remediar: `mvn test`, `dependency:tree`, SBOM nuevo, SCA nuevo, comparar antes/después.

## 8. Errores comunes

- Mirar solo dependencias directas y olvidar transitivas.
- Copiar CVSS sin leer el vector ni el contexto.
- Marcar “corregido” solo por cambiar `pom.xml` sin verificar la versión resuelta.
- Cerrar un CVE sin evidencia de re-escaneo.
- Confundir “no hay CVE” con “es seguro”.

## 9. Checklist rápida

- [ ] Tengo SBOM.
- [ ] Tengo árbol de dependencias.
- [ ] Corrí SCA.
- [ ] Clasifiqué hallazgos por CPE/CVE/CVSS/CWE.
- [ ] Hice triage por uso real.
- [ ] Remedié o justifiqué.
- [ ] Re-escaneé y comparé.

## Referencias

- NVD: https://nvd.nist.gov/
- CPE: https://nvd.nist.gov/products/cpe
- CVSS: https://www.first.org/cvss/
- CWE: https://cwe.mitre.org/
- CycloneDX: https://cyclonedx.org/
- OWASP Dependency-Check: https://owasp.org/www-project-dependency-check/
- Trivy: https://trivy.dev/
- OSV: https://osv.dev/
