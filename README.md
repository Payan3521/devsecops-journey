# devsecops-journey

Notas y laboratorios del recorrido DevSecOps.

## Teoría

1. [Tríada CIA y vocabulario de riesgo](teoria/triada-cia/Triada-CIA.md)
2. [Cómo operan los ataques: cadena de ataque, Kill Chain y MITRE ATT&CK](teoria/como-operan-los-ataques/Como-Operan-Los-Ataques.md)
3. [Estándares de identificación y severidad (la sopa de siglas)](teoria/estandares-identificacion-severidad/Estandares-Identificacion-Severidad.md)
4. [Referencia completa: numeración CWE/CVE/CVSS/CPE/CAPEC](teoria/estandares-identificacion-severidad/Referencia-Completa-Numeracion.md)
5. [Los 6 principios de diseño seguro (Saltzer & Schroeder)](teoria/principios-diseno-seguro/Principios-Diseno-Seguro.md)
6. [Cadena de suministro y dependencias: SBOM, SCA y triage](teoria/cadena-suministro-dependencias/Cadena-Suministro-Dependencias.md)
7. [Modelado de amenazas y detección: STRIDE, Kill Chain, ATT&CK y Sigma](teoria/modelado-amenazas-deteccion/Modelado-Amenazas-Deteccion.md)
8. [Calidad, recursos y DoS: cuando un bug de calidad se vuelve incidente](teoria/calidad-recursos-dos/Calidad-Recursos-DoS.md)
9. [Pipeline DevSecOps: SAST, DAST, secretos, IaC y quality gates](teoria/pipeline-devsecops/Pipeline-DevSecOps.md)

## Laboratorios

1. [Laboratorio 1 — Fundamentos de AppSec: auditoría de un login](laboratorios/laboratorio1/README.md)
2. [Laboratorio 2 — Dependencias y cadena de suministro](laboratorios/laboratorio2/README.md)
3. [Laboratorio 3 — Modelado de amenazas y detección](laboratorios/laboratorio3/README.md)
4. [Laboratorio 4 — Calidad, recursos y DoS](laboratorios/laboratorio4/README.md)
5. [Laboratorio 5 — Pipeline DevSecOps](laboratorios/laboratorio5/README.md)

[Roadmap y matriz de cobertura](laboratorios/ROADMAP.md)

## Cómo estudiar este repositorio

1. Lee la teoría del bloque que vas a estudiar.
2. Abre el laboratorio correspondiente y lee su `README.md`.
3. Estudia los artefactos en orden: auditoría → plan → código `vulnerable/` → `fixed/` → tests/evidencias.
4. Reconstruye el razonamiento sin mirar la solución: ¿qué evidencia llevó a cada hallazgo?
5. Cuando domines los 5, pide los laboratorios de evaluación (nuevos, sin solución).
