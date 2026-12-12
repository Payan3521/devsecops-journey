# Laboratorio 2 — Versión vulnerable (dependencias)

## Objetivo

Practicar SCA y triage. Este proyecto **compila y funciona**, pero incluye dependencias deliberadamente desactualizadas para que aprendas a identificar CPE/CVE/CVSS/CWE y a decidir qué arreglar primero.

## Ejecutar

```bash
mvn test

# Ejecutar la app (compila antes con mvn -q -DskipTests package)
java -cp "target/classes:$(mvn -q dependency:build-classpath -Dmdep.outputFile=/dev/stdout)" \
  com.devsecops.lab2.App
```

## Generar evidencia

```bash
mvn dependency:tree -Dverbose > ../evidencias/dependency-tree-vulnerable.txt
mvn org.cyclonedx:cyclonedx-maven-plugin:2.9.1:makeAggregateBom
cp target/bom.json ../evidencias/sbom-vulnerable.json
mvn org.owasp:dependency-check-maven:12.1.0:check
cp target/dependency-check-report.json ../evidencias/dc-vulnerable.json
cp target/dependency-check-report.html ../evidencias/dc-vulnerable.html
```

## Qué observar

- ¿Qué versión real se resolvió en el `dependency:tree`?
- ¿El CVE aplica a la dependencia directa o a una transitiva?
- ¿La app usa la función vulnerable? ¿Está expuesta?
- ¿Cuál es el CVSS base y cuál es el riesgo real en este contexto?

Completa `Auditoria-Dependencias.md` y `plan-fixed.md`.
