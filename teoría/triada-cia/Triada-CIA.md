# Tríada CIA y vocabulario de riesgo

Toda decisión de seguridad busca proteger tres propiedades fundamentales sobre tus datos y servicios —la **tríada CIA**— y se justifica y prioriza con el vocabulario de riesgo.

## 1. La tríada CIA: qué protegemos

| Propiedad | Qué garantiza | Fallo típico |
|---|---|---|
| **Confidencialidad** (Confidentiality) | Solo quien tiene permiso ve la información. | Un endpoint `/api/facturas/104` devuelve el PDF sin verificar si el usuario autenticado es el dueño de esa factura (**IDOR**). |
| **Integridad** (Integrity) | Los datos o el código no se alteran sin autorización ni de forma inadvertida. | Un usuario intercepta la petición del carrito, cambia `"precio": 50000` por `"precio": 1` y el backend lo procesa sin recalcularlo en el servidor. |
| **Disponibilidad** (Availability) | El sistema responde cuando los usuarios legítimos lo necesitan. | Un endpoint de búsqueda pesada o de generación de reportes no tiene rate limiting ni paginación; alguien lanza 500 peticiones concurrentes y tumba PostgreSQL. |

## 2. Vocabulario de riesgo: cómo lo nombramos

### 2.1 Elementos en juego

- **Activo (Asset)** — lo que tiene valor para el negocio y debes proteger: la base de datos de clientes, la llave privada de Stripe, la disponibilidad del contenedor del backend, el repositorio Git.
- **Superficie de ataque (Attack Surface)** — la suma de todos los puntos expuestos por donde alguien puede interactuar o intentar entrar: endpoints públicos de la API, puertos abiertos como el 22 o el 443 en Debian, formularios de subida de archivos, dependencias de terceros. A más código y puertos innecesarios expuestos, mayor superficie.

### 2.2 La cadena de ataque

Una amenaza alcanza un activo recorriendo un vector que explota una vulnerabilidad mediante un exploit:

> **Amenaza** → **Vector de ataque** → **Vulnerabilidad** → **Exploit** → **Activo**

- **Amenaza (Threat)** — el evento adverso potencial o el actor con intención y capacidad de causar daño: un atacante externo buscando robar credenciales, un bot de ransomware, un insider.
- **Vector de ataque (Attack Vector)** — el camino o medio específico para alcanzar la vulnerabilidad: un payload malicioso en el header HTTP `User-Agent`, un correo de phishing al desarrollador, un paquete npm infectado.
- **Vulnerabilidad (Vulnerability)** — el defecto o debilidad en el código, diseño o configuración que permite que la amenaza se materialice: concatenar variables directamente en una consulta SQL, dejar el puerto de Redis expuesto sin contraseña.
- **Exploit** — el código, comando, script o secuencia exacta de peticiones que aprovecha la vulnerabilidad para lograr un efecto no deseado: el payload `' OR 1=1--` o un script en Python que extrae las tablas.

## 3. Priorización: Riesgo = Probabilidad × Impacto

Esta es la relación con la que hablarás con líderes técnicos y de negocio:

$$\text{Riesgo} = \text{Probabilidad} \times \text{Impacto}$$

- **Probabilidad (Likelihood)** — qué tan factible es que exploten la vulnerabilidad: ¿está expuesta a internet sin login?, ¿ya existe un exploit público en GitHub?
- **Impacto (Impact)** — cuánto duele si ocurre: pérdida financiera, multa regulatoria, caída total del servicio, fuga de datos sensibles.
- **Riesgo (Risk)** — el nivel de exposición resultante.

| Escenario | Probabilidad | Impacto | Riesgo |
|---|---|---|---|
| Vulnerabilidad compleja en una herramienta interna aislada, sin datos sensibles | Baja | Bajo | **Bajo** |
| SQL Injection sin autenticación en el login principal | Alta | Alto | **Crítico** |

Criterio clave: el mismo defecto no vale lo mismo en todos los contextos; se prioriza por exposición real, no por una gravedad abstracta.
