# Pipeline DevSecOps: SAST, DAST, secretos, IaC y quality gates

Este apunte cubre el Lab 5: cómo llevar los controles de seguridad al ciclo de desarrollo y CI/CD.

## 1. Qué es DevSecOps

DevSecOps integra seguridad en el flujo de desarrollo y operación. No es “un escáner al final”: es una cadena de controles automáticos y decisiones.

> Objetivo: detectar problemas temprano, bloquear lo crítico y dejar evidencia.

## 2. Controles del pipeline

| Control | Cuándo corre | Qué busca | Ejemplos |
|---|---|---|---|
| **Secret scanning** | pre-commit/CI | Claves, tokens, passwords hardcodeados | Gitleaks, regex, detect-secrets |
| **SAST** | CI en cada push/PR | Patrones inseguros en código | Semgrep, SpotBugs, CodeQL |
| **SCA** | CI/build | CVEs en dependencias | Dependency-Check, Trivy, OSV |
| **IaC scan** | CI al cambiar infraestructura | Configuración insegura | Checkov, Trivy config, KICS |
| **Tests** | CI | Regresiones funcionales/seguridad | JUnit, pytest |
| **DAST** | staging/app levantada | Comportamiento inseguro en runtime | OWASP ZAP, nuclei, pruebas HTTP |
| **Quality gate** | fin de pipeline | Decidir si pasa o falla | SonarQube, script de política |

## 3. SAST vs DAST vs SCA

| Tipo | Mira | Ventaja | Límite |
|---|---|---|---|
| **SAST** | Código | Temprano, preciso en patrones | Falsos positivos, no ve runtime |
| **SCA** | Dependencias | Cubre cadena de suministro | CVE no siempre explotable |
| **DAST** | App ejecutándose | Ve comportamiento real | Tarde, cobertura parcial, necesita app arriba |

La combinación da defensa en profundidad.

## 4. Secret scanning

Secretos comunes: API keys, passwords, tokens, claves privadas, secrets de DB.

Buenas prácticas:

- No hardcodear secretos.
- Usar variables de entorno/secret managers.
- Bloquear en pre-commit y CI.
- Rotar el secreto expuesto; borrarlo del historial si ya se publicó.

Detectar no es suficiente: un secreto filtrado debe considerarse comprometido.

## 5. IaC scanning

Infrastructure as Code también tiene superficie de ataque.

Ejemplos:

- Dockerfile ejecutando como root.
- Imagen `latest` no fijada.
- Puertos o permisos excesivos.
- Buckets/servicios públicos por defecto.
- Secretos en manifiestos.

Escanear IaC evita que la inseguridad llegue al entorno.

## 6. Quality gates

Un **quality gate** convierte reportes en una decisión.

Ejemplo de política:

- Falla si hay algún secreto confirmado.
- Falla si hay vulnerabilidad Critical/High explotable.
- Falla si DAST encuentra endpoint sensible expuesto.
- Advierte en Medium; crea ticket.
- Permite Low con seguimiento.

La política debe ser explícita, versionada y ajustada al contexto.

## 7. CI/CD seguro

Controles mínimos:

- Pipeline se ejecuta en PR y en main.
- Artefactos/reportes se guardan.
- Dependencias y acciones fijadas por versión.
- Secretos del CI en secret store, no en logs.
- Permisos mínimos del workflow (`permissions:`).
- El gate bloquea merge/deploy cuando corresponde.

## 8. Evidencia

Un pipeline útil no solo dice “falló”: deja evidencia.

- Reporte SAST/SCA/secrets/DAST/IaC.
- Resumen por severidad.
- Archivo de decisión del quality gate.
- Log del run.

## 9. Checklist

- [ ] Build y tests corren.
- [ ] Secret scanning corre.
- [ ] SAST corre.
- [ ] SCA corre.
- [ ] IaC scan corre.
- [ ] DAST corre contra app levantada.
- [ ] Quality gate decide con política clara.
- [ ] Reportes quedan guardados.

## Referencias

- OWASP DevSecOps Guideline: https://owasp.org/www-project-devsecops-guideline/
- OWASP ASVS: https://owasp.org/www-project-application-security-verification-standard/
- NIST SSDF: https://csrc.nist.gov/projects/ssdf
