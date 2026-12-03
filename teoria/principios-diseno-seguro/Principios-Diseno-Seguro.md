# Los 6 principios de diseño seguro (Saltzer & Schroeder aplicados a código hoy)

Estos principios son tu brújula de calidad y arquitectura de software. Cuando diseñes un sistema —en 7.º u 8.º semestre o en producción— revísalo contra estos seis puntos.

| # | Principio | Idea central |
|---|---|---|
| 1 | Menor privilegio | Solo los permisos mínimos indispensables para cada tarea. |
| 2 | Defensa en profundidad | Nunca depender de un único control de seguridad. |
| 3 | Mediación completa | Verificar cada acceso, siempre, sin asumir validaciones pasadas. |
| 4 | Fallo seguro / cerrado | Ante error o duda, denegar el acceso por defecto. |
| 5 | Valores por defecto seguros | La configuración de fábrica debe ser la más segura. |
| 6 | Separación de privilegios | Las acciones críticas no dependen de una sola condición o persona. |

## 1. Menor privilegio (Least Privilege)

Cada usuario, proceso, contenedor o pipeline debe tener únicamente los permisos mínimos indispensables para cumplir su tarea y nada más.

**En la práctica:**

- Tu contenedor Docker no corre como `root`.
- Tu aplicación web se conecta a PostgreSQL con un usuario que solo tiene `SELECT`, `INSERT` y `UPDATE` sobre las tablas de negocio (jamás `DROP TABLE` ni permisos de superusuario).
- Tu `GITHUB_TOKEN` en el pipeline arranca en solo lectura.

## 2. Defensa en profundidad (Defense in Depth)

Nunca dependas de un único control de seguridad. Asume que cualquier capa individual puede fallar y coloca barreras sucesivas independientes.

**En la práctica:** no confías solo en el firewall o el WAF. Tienes:

> Firewall en Debian (nftables) → proxy inverso con TLS → autenticación JWT → validación de esquemas en el controlador → consultas parametrizadas en la base de datos → contenedor sin privilegios.

Si falla una validación, las demás capas contienen el daño (*blast radius*).

## 3. Mediación completa (Complete Mediation)

Cada acceso a cada objeto debe ser verificado siempre, sin asumir permisos por validaciones pasadas o cachés mal diseñadas.

**En la práctica:** no basta con verificar que el usuario inició sesión al cargar el dashboard en React; cada petición individual posterior a la API (`GET`, `PUT`, `DELETE`) debe pasar por un middleware en el backend que valide sesión activa y permisos sobre ese recurso específico.

## 4. Fallo seguro / cerrado (Fail Closed / Fail-Safe Defaults)

Si ocurre una excepción, un timeout o un error inesperado durante una validación de seguridad, el sistema debe denegar el acceso por defecto, nunca abrir la puerta.

```python
# MAL (Fail Open): si el servicio de permisos lanza excepción, deja pasar
def verificar_acceso(usuario, recurso):
    try:
        return servicio_auth.tiene_permiso(usuario, recurso)
    except Exception:
        return True  # Abre la puerta ante el error
```

```python
# BIEN (Fail Closed): estado inicial cerrado
def verificar_acceso(usuario, recurso):
    permitido = False
    try:
        permitido = servicio_auth.tiene_permiso(usuario, recurso)
    except Exception as err:
        logger.error(f"Fallo verificando permisos: {err}")
        return False  # Ante cualquier duda o caída, se bloquea el acceso
    return permitido
```

## 5. Valores por defecto seguros (Secure by Default)

El software recién instalado o desplegado debe venir configurado de fábrica en su modo más seguro, sin exigir que el usuario o desarrollador active opciones ocultas.

**En la práctica:**

- Cuentas nuevas sin permisos administrativos.
- Endpoints nuevos cerrados por defecto, salvo que se declaren explícitamente como `@Public()`.
- Cookies con `HttpOnly` y `Secure` activados de serie en tu framework.
- Puertos de base de datos escuchando solo en `127.0.0.1`, nunca en `0.0.0.0`.

## 6. Separación de privilegios (Separation of Privileges / Duties)

Una acción crítica no debe depender de una sola condición, llave o persona; divide el poder para evitar puntos únicos de compromiso.

**En la práctica:**

- Autenticación multifactor (MFA: contraseña + código TOTP).
- Separar el token de acceso corto (*access token*) del de refresco (*refresh token*).
- En GitHub, exigir que quien escribe el código de un Pull Request no pueda aprobar su propio despliegue a producción (Branch Protection + Required Reviews).

## Checklist de revisión de arquitectura

- [ ] ¿Cada componente corre con el mínimo permiso necesario?
- [ ] ¿Hay al menos dos controles independientes en el camino crítico?
- [ ] ¿Cada petición revalida sesión y permisos sobre ese recurso específico?
- [ ] ¿Ante un error o timeout se deniega por defecto?
- [ ] ¿La configuración de fábrica es la más segura?
- [ ] ¿Las acciones críticas exigen más de una condición o persona?
