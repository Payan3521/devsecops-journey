# Referencia completa: Numeración y siglas con números en AppSec

> **Para qué sirve**: cuando veas `CWE-79`, `CVE-2021-44228`, `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`, `CPE:2.3:a:apache:log4j:2.14.1`, sepas **qué es cada cosa, de dónde sale el número y qué significa**.

---

## 1. CWE — Common Weakness Enumeration (MITRE)

**Qué es**: Catálogo de **tipos de debilidades** (clases de bugs de diseño/código). No es una vulnerabilidad concreta, es la **categoría**.

**Quién lo mantiene**: MITRE (cwe.mitre.org)

**Formato**: `CWE-` + número entero (1–4 dígitos)

### Top 25 CWE más peligrosos (2023) — Los que verás todo el tiempo

| CWE | Nombre corto | Descripción | Labs donde aparece |
|-----|--------------|-------------|-------------------|
| **CWE-79** | Cross-Site Scripting (XSS) | Inyección de scripts en páginas web | Lab 1, Lab 5 |
| **CWE-89** | SQL Injection | Inyección de comandos SQL | Lab 1, Lab 3, Lab 5 |
| **CWE-798** | Hard-coded Credentials | Secretos en código/config | Lab 1, Lab 3, Lab 5 |
| **CWE-400** | Uncontrolled Resource Consumption | DoS por recursos sin límite | Lab 4 |
| **CWE-770** | Allocation of Resources Without Limits | Sin tope (memoria, CPU, hilos) | Lab 4 |
| **CWE-772** | Missing Release of Resource | Fuga: no cierras stream/handle | Lab 4 |
| **CWE-401** | Memory Leak | Memoria no liberada | Lab 4 |
| **CWE-20** | Improper Input Validation | Validación floja o nula | Lab 1, Lab 4, Lab 5 |
| **CWE-200** | Exposure of Sensitive Information | Fuga de datos en logs/errores | Lab 1, Lab 3, Lab 5 |
| **CWE-287** | Improper Authentication | Auth mal implementado | Lab 1, Lab 3 |
| **CWE-22** | Path Traversal | `../../etc/passwd` | Lab 5 |
| **CWE-78** | OS Command Injection | Inyección de comandos del SO | Lab 5 |
| **CWE-94** | Code Injection | `eval()`, `exec()` con input usuario | Lab 5 |
| **CWE-502** | Deserialization of Untrusted Data | Gadgets chains (Java, .NET) | Lab 2 (log4j) |
| **CWE-915** | Improperly Controlled Modification of Dynamically-Determined Object Attributes | Mass assignment / prototype pollution | Lab 5 |
| **CWE-119** | Buffer Overflow | Escritura fuera de límites | — |
| **CWE-190** | Integer Overflow/Wraparound | Matemáticas que revientan | — |
| **CWE-306** | Missing Authentication for Critical Function | Endpoint sin auth | Lab 5 |
| **CWE-311** | Missing Encryption of Sensitive Data | Datos en claro | Lab 2, Lab 5 |
| **CWE-319** | Cleartext Transmission | Sin TLS | Lab 5 |
| **CWE-326** | Inadequate Encryption Strength | Crypto débil (DES, MD5, SHA1) | Lab 2 |
| **CWE-327** | Use of Broken/Risky Cryptographic Algorithm | Algoritmo roto | Lab 2 |
| **CWE-330** | Use of Insufficiently Random Values | `Math.random()` para tokens | Lab 1 |
| **CWE-611** | Improper Restriction of XML External Entity (XXE) | XXE en parsers XML | Lab 5 |

### Categorías padre útiles (jerarquía)

```
CWE-707: Improper Neutralization → CWE-79 (XSS), CWE-89 (SQLi), CWE-78 (OS CMD)
CWE-400: Resource Management → CWE-770 (sin límite), CWE-772 (leak), CWE-401 (mem leak)
CWE-254: Security Features → CWE-287 (auth), CWE-269 (privilege), CWE-306 (missing auth)
CWE-200: Information Exposure → CWE-200 (genérico), CWE-532 (logs), CWE-598 (error pages)
CWE-20: Input Validation → CWE-20 (genérico), CWE-22 (path), CWE-94 (code inj)
```

### Cómo buscar
- Web: https://cwe.mitre.org/data/definitions/{NUM}.html (ej. cwe.mitre.org/data/definitions/79.html)
- API: https://cwe.mitre.org/data/xml/cwec_latest.xml.zip

---

## 2. CVE — Common Vulnerabilities and Exposures (MITRE/NVD)

**Qué es**: Identificador único de una **vulnerabilidad concreta** en un producto/versión específica.

**Quién lo mantiene**: MITRE (asigna IDs) + NVD (enriquece con CVSS, CPE, referencias)

**Formato**: `CVE-` + **año** + `-` + **secuencial** (mínimo 4 dígitos, hoy 5–6)

### Ejemplos reales de los labs

| CVE | Producto | Versión afectada | CWE asociado | Lab |
|-----|----------|------------------|--------------|-----|
| **CVE-2021-44228** | Apache Log4j2 | 2.0–2.14.1 | CWE-502 | Lab 2 |
| **CVE-2022-42889** | Apache Commons Text | 1.5–1.9 | CWE-94 | Lab 2 |
| **CVE-2022-42003** | Jackson Databind | <2.13.4 | CWE-502 | Lab 2 |
| **CVE-2024-47554** | Commons IO | <2.15.1 | CWE-400 | Lab 2 |

### Estructura en NVD (nvd.nist.gov)
- **ID**: CVE-2021-44228
- **Descripción**: "Log4j2 JNDI lookup allows RCE..."
- **CVSS v3.1**: 10.0 CRITICAL (AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H)
- **CPE**: `cpe:2.3:a:apache:log4j:*:*:*:*:*:*:*:*`
- **CWE**: CWE-502
- **Referencias**: advisories, commits, exploits

### Cómo buscar
- Web: https://nvd.nist.gov/vuln/detail/CVE-2021-44228
- API: https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2021-44228

---

## 3. CVSS — Common Vulnerability Scoring System (FIRST)

**Qué es**: **Puntuación numérica (0.0–10.0)** de severidad **técnica base** de una vulnerabilidad. No mide tu riesgo real (eso haces tú con contexto).

**Versiones**: v2.0 (antigua), **v3.1** (actual estándar), **v4.0** (nueva, adopción creciente)

**Quién lo mantiene**: FIRST (Forum of Incident Response and Security Teams)

### CVSS v3.1 — Vector y métricas

```
CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H
 |      |  |  |  |  |  | |  |  |  |
 |      |  |  |  |  |  | |  |  |  └─ Availability Impact (H/M/L/N)
 |      |  |  |  |  |  | |  |  └───── Integrity Impact (H/M/L/N)
 |      |  |  |  |  |  | |  └──────── Confidentiality Impact (H/M/L/N)
 |      |  |  |  |  |  | └─────────── Scope (C/U) — ¿afecta otros componentes?
 |      |  |  |  |  |  └───────────── User Interaction (N/R)
 |      |  |  |  |  └──────────────── Privileges Required (N/L/H)
 |      |  |  |  └─────────────────── Attack Complexity (L/H)
 |      |  |  └────────────────────── Attack Vector (N/A/L/P)
 |      |  └────────────────────────── Version
 |      └───────────────────────────── Prefix
```

### Métricas base (Base Score) — Lo que ves siempre

| Métrica | Valores | Qué significa |
|---------|---------|---------------|
| **AV** (Attack Vector) | **N**etwork, **A**djacent, **L**ocal, **P**hysical | Desde dónde se explota |
| **AC** (Attack Complexity) | **L**ow, **H**igh | Dificultad técnica |
| **PR** (Privileges Required) | **N**one, **L**ow, **H**igh | Qué acceso previo necesitas |
| **UI** (User Interaction) | **N**one, **R**equired | ¿La víctima debe hacer algo? |
| **S** (Scope) | **U**nchanged, **C**hanged | ¿Rompe el límite de privilegios? |
| **C** (Confidentiality) | **N**one, **L**ow, **H**igh | Lectura de datos |
| **I** (Integrity) | **N**one, **L**ow, **H**igh | Modificación de datos |
| **A** (Availability) | **N**one, **L**ow, **H**igh | Denegación de servicio |

### Puntuación final (Base Score)

| Rango | Etiqueta | Color |
|-------|----------|-------|
| 0.0 | None | ⚪ |
| 0.1–3.9 | **Low** | 🟢 |
| 4.0–6.9 | **Medium** | 🟡 |
| 7.0–8.9 | **High** | 🟠 |
| 9.0–10.0 | **Critical** | 🔴 |

> **Ejemplo Log4Shell**: `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H` = **10.0 Critical**
> - AV:N = remoto por red
> - AC:L = fácil
> - PR:N = sin credenciales
> - UI:N = sin interacción usuario
> - S:C = cambia scope (RCE)
> - C:H/I:H/A:H = impacto total CIA

### CVSS v4.0 (novedades 2023)
- Métricas nuevas: **AT** (Attack Requirements), **VC/VI/VA** (Vulnerable Conf/Inte/Avail), **SC/SI/SA** (Subsequent Conf/Inte/Avail)
- Elimina Scope (S), añade granularidad en impacto
- Si ves `CVSS:4.0/...`, **no lo conviertas a v3.1**: anota la versión e interpreta sus métricas

### Calculadoras oficiales
- Web: https://www.first.org/cvss/calculator/3.1
- CLI: `cvss` (Go), `cvss-calculator` (Python)

---

## 4. CPE — Common Platform Enumeration (NIST)

**Qué es**: **Identificador estructurado** de un producto (hardware, software, OS). Sirve para **matching automático**: "¿este CVE afecta a mi `log4j 2.14.1`?"

**Quién lo mantiene**: NIST

**Formato**: `cpe:2.3:` + 13 campos separados por `:`

### Estructura CPE 2.3

```
cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*
 |  | |  |       |    |
 |  | |  |       |    └─ Target hardware (usualmente *)
 |  | |  |       └────── Target software (usualmente *)
 |  | |  └───────────── Version
 |  | └──────────────── Product
 |  └────────────────── Vendor
 └───────────────────── Part (a=application, o=OS, h=hardware)
```

### Campos completos (WFN - Well-Formed Name)

| Pos | Campo | Ejemplo | Qué es |
|-----|-------|---------|--------|
| 1 | **Part** | `a` | a=app, o=OS, h=hardware |
| 2 | **Vendor** | `apache` | Fabricante |
| 3 | **Product** | `log4j` | Nombre del producto |
| 4 | **Version** | `2.14.1` | Versión exacta |
| 5 | **Update** | `*` | Service pack / update |
| 6 | **Edition** | `*` | Edición (enterprise, community) |
| 7 | **Language** | `*` | Idioma |
| 8 | **SW Edition** | `*` | Edición software |
| 9 | **Target SW** | `*` | Software objetivo (para plugins) |
| 10 | **Target HW** | `*` | Hardware objetivo |
| 11 | **Other** | `*` | Otros atributos |

### En la práctica (SCA)
```bash
# Tu SBOM dice:
"components": [{ "name": "log4j-api", "version": "2.14.1", "purl": "pkg:maven/org.apache.logging.log4j/log4j-api@2.14.1" }]

# Herramienta SCA convierte a CPE:
cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*

# NVD tiene CVE-2021-44228 con CPE vulnerable:
cpe:2.3:a:apache:log4j:*:*:*:*:*:*:*:*  (versiones < 2.15.0)

# Match → ALERTA
```

### Cómo buscar/validar
- NVD CPE Search: https://nvd.nist.gov/products/cpe/search
- Diccionario oficial: https://nvd.nist.gov/cpe.cfm

---

## 5. CWSS — Common Weakness Scoring System (MITRE)

**Qué es**: Puntuación de **peligrosidad intrínseca de un CWE** (no de una instancia). Sirve para priorizar **qué clases de bugs son peores en general**.

**Formato**: Puntuación 0–100 + factores (Base, Attack Surface, Environmental)

| CWE | CWSS típico | Por qué |
|-----|-------------|---------|
| CWE-89 (SQLi) | ~90 | Fácil, remoto, impacto total |
| CWE-79 (XSS) | ~75 | Común, impacto usuario |
| CWE-798 (Hardcoded) | ~65 | Fácil de encontrar, impacto alto |
| CWE-400 (Resource) | ~55 | Requiere contexto DoS |
| CWE-200 (Info leak) | ~45 | Depende del dato filtrado |

> **Úsalo**: para priorizar reglas SAST / formación / revisión de código. No sustituye a CVSS de un CVE concreto.

---

## 6. CAPEC — Common Attack Pattern Enumeration and Classification (MITRE)

**Qué es**: Catálogo de **patrones de ataque** (cómo explota un atacante una debilidad). Conecta **CWE → CAPEC → ATT&CK**.

**Formato**: `CAPEC-` + número

| CAPEC | Nombre | CWE relacionado | ATT&CK |
|-------|--------|-----------------|--------|
| **CAPEC-66** | SQL Injection | CWE-89 | T1190 |
| **CAPEC-23** | Command Injection | CWE-78 | T1059 |
| **CAPEC-63** | Cross-Site Scripting | CWE-79 | T1059.007 |
| **CAPEC-126** | Path Traversal | CWE-22 | T1005 |
| **CAPEC-586** | Object Injection / Deserialization | CWE-502 | T1068 |

---

## 7. MISP Taxonomies / Galaxy (para threat intel)

**Qué es**: Etiquetas estandarizadas para compartir IOCs, TTPs, sectores, etc.

| Taxonomía | Uso |
|-----------|-----|
| `misp-galaxy:mitre-attack-pattern` | Técnicas ATT&CK |
| `misp-galaxy:threat-actor` | Grupos APT |
| `misp-galaxy:ransomware` | Familias ransomware |
| `misp-galaxy:tool` | Cobalt Strike, Mimikatz, etc. |

---

## 8. Resumen visual: cómo se conectan todos

```
┌─────────────────────────────────────────────────────────────────────┐
│                    TU CÓDIGO / TU ENTORNO                           │
└─────────────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────────────┐
│  CWE (tipo de bug)        ←──  Encuentras "SQLi en login"          │
│  CWE-89                                                          │
└─────────────────────────────────────────────────────────────────────┘
                              │
               ┌──────────────┴──────────────┐
               ▼                             ▼
┌─────────────────────────┐     ┌─────────────────────────┐
│  CAPEC (patrón ataque)  │     │  CWSS (peligrosidad     │
│  CAPEC-66: SQLi         │     │  genérica del CWE-89)   │
└─────────────────────────┘     └─────────────────────────┘
               │
               ▼
┌─────────────────────────────────────────────────────────────────────┐
│  CVE (instancia real en librería que usas)                          │
│  CVE-2022-42003 en jackson-databind 2.13.0                          │
│  └─ CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H (9.8 CRITICAL)    │
│  └─ CPE: cpe:2.3:a:fasterxml:jackson-databind:2.13.0:*:*:*:*:*:*:* │
└─────────────────────────────────────────────────────────────────────┘
               │
               ▼
┌─────────────────────────────────────────────────────────────────────┐
│  ATT&CK (táctica/técnica del atacante)                              │
│  T1190 Exploit Public-Facing Application → Initial Access           │
└─────────────────────────────────────────────────────────────────────┘
               │
               ▼
┌─────────────────────────────────────────────────────────────────────┐
│  TU RESPUESTA: Mitigación + Detección (Sigma) + Quality Gate       │
└─────────────────────────────────────────────────────────────────────┘
```

---

## 9. Tabla rápida de consulta (imprime y ten a mano)

| Sigla | Qué identifica | Formato | Quién | Dónde buscar |
|-------|----------------|---------|-------|--------------|
| **CWE** | Tipo de debilidad (clase bug) | `CWE-79` | MITRE | cwe.mitre.org |
| **CVE** | Vulnerabilidad concreta | `CVE-2021-44228` | MITRE/NVD | nvd.nist.gov |
| **CVSS** | Severidad técnica (0–10) | `CVSS:3.1/AV:N/...` | FIRST | first.org/cvss |
| **CPE** | Producto/versión estructurado | `cpe:2.3:a:apache:log4j:2.14.1` | NIST | nvd.nist.gov/products/cpe |
| **CWSS** | Peligrosidad genérica del CWE | 0–100 | MITRE | cwe.mitre.org/cwss |
| **CAPEC** | Patrón de ataque | `CAPEC-66` | MITRE | capec.mitre.org |
| **ATT&CK** | Táctica/técnica adversario | `T1190` | MITRE | attack.mitre.org |
| **CWE-ID** | En tools SAST/SCA | `CWE-89` | — | — |

---

## 10. Comandos útiles para tu día a día

```bash
# Buscar CWE por nombre
curl -s "https://cwe.mitre.org/data/xml/cwec_latest.xml.zip" | \
  gunzip -c | grep -i "sql injection" | head -5

# Obtener detalles CVE desde NVD (requiere API key para rate limit alto)
curl -H "apiKey: $NVD_API_KEY" \
  "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2021-44228" | jq .

# Validar vector CVSS v3.1
cvss "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"

# Convertir purl (SBOM) a CPE aproximado
# pkg:maven/org.apache.logging.log4j/log4j-api@2.14.1
# → cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*

# Buscar CAPEC para un CWE
curl -s "https://capec.mitre.org/data/xml/capec_latest.xml.zip" | \
  gunzip -c | grep -B2 -A2 "CWE-89"
```

---

## 11. Errores comunes que evitar

| Error | Por qué es malo | Qué hacer |
|-------|-----------------|-----------|
| Decir "CWE-2021-44228" | Mezclas CWE con formato CVE | CWE no tiene año |
| Usar CVSS v2.0 en 2024 | Obsoleto, métricas distintas | Usa v3.1 o v4.0 |
| Copiar CVSS sin leer vector | 9.8 puede ser AV:L (local) vs AV:N (remoto) | **Siempre lee el vector** |
| Asumir CPE = nombre Maven | `log4j-api` ≠ `log4j-core` | CPE distingue producto exacto |
| Tratar CVE transitivo = directo | `commons-lang3` viene por `commons-text` | Mira `dependency:tree` |
| "CVSS 10 = riesgo crítico para mí" | CVSS ≠ riesgo (falta exposición, controles, valor activo) | Haz **triage contextual** |

---

> **Guárdalo**: `teoria/estandares-identificacion-severidad/Referencia-Completa-Numeracion.md`
>
> Cuando dudes: **abre este archivo, busca la sigla, mira la tabla**.