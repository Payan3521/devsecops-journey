# Cómo operan los ataques: cadena de ataque, Kill Chain y MITRE ATT&CK

Un incidente real rara vez es un solo clic: ocurre en pasos encadenados. Para modelarlo, detectarlo y frenarlo existen tres enfoques complementarios que conviene no confundir.

## 1. Cadena de ataque (Attack Chain): el caso concreto

Es la secuencia real de acciones de un incidente. Un ejemplo típico:

> Repo público con una llave olvidada → servidor de pruebas → root en Linux → base de datos de producción

1. Encuentran una llave olvidada en un repositorio público.
2. Entran al servidor de pruebas.
3. Escalan privilegios a `root` en Linux.
4. Pivotean a la base de datos de producción.

Cada eslabón es una oportunidad de detección y de corte:

| Paso | Qué hace el atacante | Dónde puedes cortar |
|---|---|---|
| 1 | Encuentra un secreto expuesto en Git | Secret scanning en el pipeline, rotación de credenciales |
| 2 | Usa esa llave para entrar a un entorno de pruebas | MFA, credenciales separadas por entorno |
| 3 | Escala a `root` en Linux | Mínimo privilegio, hardening y parches |
| 4 | Pivota hacia producción | Segmentación de red y permisos acotados en la base de datos |

## 2. Cyber Kill Chain (Lockheed Martin): el modelo lineal

Divide el ataque en **7 fases secuenciales**, en orden cronológico:

| # | Fase | Qué hace el atacante |
|---|---|---|
| 1 | Reconocimiento | Recopila información: dominios, empleados, tecnologías, credenciales filtradas. |
| 2 | Armamento (Weaponization) | Prepara el exploit o malware y el vector de entrega. |
| 3 | Entrega (Delivery) | Envía el arma: phishing, USB, web comprometida, API. |
| 4 | Explotación | Ejecuta el exploit y aprovecha la vulnerabilidad. |
| 5 | Instalación | Instala persistencia: backdoor, implante, tarea programada. |
| 6 | Comando y Control (C2) | Abre un canal para controlar el sistema comprometido. |
| 7 | Acciones sobre objetivos | Cumple el objetivo: robo, cifrado, exfiltración, borrado. |

La idea defensiva es simple: **si rompes cualquier eslabón de la cadena, frustras el ataque completo**. Su límite es que asume un ataque lineal y perimetral; en nube, APIs o con un insider, el atacante puede saltarse fases o ya estar dentro.

## 3. MITRE ATT&CK: el modelo matricial

La Kill Chain clásica se queda corta para ataques modernos porque los atacantes saltan de fase o ya están adentro. ATT&CK es una gran matriz basada en observaciones del mundo real:

- **Columnas = Tácticas**: el *qué* busca el atacante (Acceso Inicial, Ejecución, Persistencia, Escalada de Privilegios, Exfiltración…).
- **Celdas = Técnicas y Subtécnicas**: el *cómo* exacto lo logra (ej. `T1190`: Exploit Public-Facing Application).

Es el estándar que usarás para escribir reglas de detección y para medir qué técnicas cubre tu monitoreo.

## 4. Comparativa y uso conjunto

| Criterio | Cadena de ataque | Cyber Kill Chain | MITRE ATT&CK |
|---|---|---|---|
| Naturaleza | Narrativa de un incidente concreto | Modelo lineal por fases | Base de conocimiento de comportamiento |
| Granularidad | Pasos del caso | 7 fases | Tácticas → técnicas → subtécnicas |
| Fuerte en | Reconstruir y comunicar incidentes | Ataques perimetrales clásicos | Detección, threat hunting y cobertura |
| Límite | No es un estándar formal | Rígida; asume secuencia | No es una secuencia; requiere contexto |

En la práctica se complementan: la **cadena de ataque** cuenta qué pasó, la **Kill Chain** explica el ataque clásico por etapas y **ATT&CK** te da los identificadores de técnica con los que escribes y mapeas tus detecciones.
