# Laboratorio 2 — Versión corregida

## Qué se corrigió

| Dependencia | Antes | Después | Motivo |
|---|---:|---:|---|
| `log4j-api` / `log4j-core` | 2.14.1 | 2.26.1 | CVE-2021-44228 y familia |
| `commons-text` | 1.9 | 1.15.0 | CVE-2022-42889 |
| `jackson-databind` | 2.13.0 | 2.23.0 | CVEs de DoS/recursos |
| `commons-io` | 2.6 | 2.22.0 | CVE-2024-47554 y otros |

## Verificación

```bash
mvn test
mvn dependency:tree > ../evidencias/dependency-tree-fixed.txt
mvn org.cyclonedx:cyclonedx-maven-plugin:2.9.1:makeAggregateBom
cp target/bom.json ../evidencias/sbom-fixed.json
cd ..
python3 scripts/osv-scan.py fixed/target/bom.json > evidencias/osv-fixed.txt
```

Resultado obtenido: **2/2 tests en verde** y **0 hallazgos OSV** para los 8 componentes Maven analizados.

## Criterio de cierre

No basta con “subí la versión”. Debes mostrar:

- versión anterior → nueva
- CVE afectado
- evidencia de que la versión nueva está resuelta
- evidencia de que el test funcional sigue en verde

## Nota

Las versiones elegidas se comprobaron contra OSV en el momento del laboratorio. En un proyecto real, el SCA debe correr en CI para detectar CVEs nuevos.
