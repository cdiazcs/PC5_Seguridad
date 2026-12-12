# SSRF — Cristian Díaz

## Tarea actual
Consulta hipotética a proveedores. Usar identificadores autorizados, transporte simulado y control de redirecciones; sin solicitudes reales.

Laboratorio autorizado: https://portswigger.net/web-security/ssrf

Implementar `src/secure.py`, conectar `src/demo.py` y reemplazar las seis omisiones en `tests/` con pruebas reales. Guardar análisis del paper en `papers/ANALISIS.md` y evidencias anonimizadas en `evidencias/`.

**Avance:**

| Fase | Contenido | Estado |
|---|---|---|
| I | Investigación y fundamentos | Completada |
| II | Infraestructura simulada DNS/HTTP | Completada: 22 pruebas aprobadas |
| III | Demostración experimental (SIM-01 a SIM-07) | Completada: 30 pruebas aprobadas |
| IV | Contramedidas (`secure.py`) | Completada: 57 pruebas aprobadas |
| V | Pruebas oficiales SSRF-01 a 06 | Completada: 6/6 cumplen; 135 pruebas del módulo aprobadas |
| VI | Interfaz Streamlit (`demo.py`) | Pendiente |
| VII | Integración y evidencias (`resultados/pruebas.csv`) | Pendiente |
| VIII | Sustentación | Pendiente |

## Contexto de negocio

Las capturas de pantalla de Café Don Bigote (https://cafe-don-bigote.vercel.app/login) muestran estos módulos: Dashboard, **Proveedores**, **Compras / Lotes**, Producción, **Inventario**, Ventas, Clientes y Reportes. El sistema gestiona café, lotes, pilado, tostado, molienda, inventario, ventas y rentabilidad.

Sobre Proveedores, Compras e Inventario proponemos una **extensión académica independiente**: el backend consultaría por HTTP los catálogos de proveedores externos (precio por kg en soles y stock en kg de café pergamino y café verde).

- **No** se afirma que la aplicación real haga hoy esas solicitudes ni que presente SSRF.
- No nos conectamos a ella.
- No usamos ningún dato observado en las capturas: todos los proveedores, productos, precios y stocks son ficticios.

## Casos previstos (especificación definitiva, política protegida)

| Escenario | DNS (intentos) | HTTP (total) | HTTP a no autorizados | Resultado |
|---|---:|---:|---:|---|
| SSRF-01 Identificador autorizado | 1 | 1 | 0 | Aceptado |
| SSRF-02 Identificador desconocido | 0 | 0 | 0 | Bloqueado |
| SSRF-03 Destino ficticio restringido | 1 | 0 | 0 | Bloqueado |
| SSRF-04 Redirección no permitida simulada | 1 | 1 | 0 | Redirección bloqueada |
| SSRF-05 Fallo de resolución simulado | 1 intento | 0 | 0 | Rechazado |
| SSRF-06 Servicio legítimo tras mitigación | 1 | 1 | 0 | Aceptado |

Las tres métricas se cuentan por separado:

- **Intentos de resolución DNS simulados**, incluidos los fallidos.
- **Solicitudes HTTP simuladas totales.**
- **Solicitudes HTTP simuladas a destinos no autorizados.**

En SSRF-04 se permite la primera solicitud al proveedor autorizado, pero ninguna al destino restringido. **En todos los escenarios protegidos, las solicitudes a destinos no autorizados deben ser 0.** El detalle de cada escenario está en [papers/ANALISIS.md §4](papers/ANALISIS.md).

## Problemática
Las solicitudes salientes del servidor no deben alcanzar destinos fuera de la política autorizada.

## Investigación
Leer [6]–[9] del README raíz. Explicar HTTP, DNS, límites de confianza, redirecciones, SSRF básico y ciego.

Completar: pregunta del paper, método, hallazgo relevante (con página/sección), limitación y relación con la solución propia.

**Estado (Fase I completada):** [papers/ANALISIS.md](papers/ANALISIS.md) contiene:

- los fundamentos;
- el análisis del paper, con páginas de los proceedings (pp. 6777–6794);
- la problemática, la pregunta, los objetivos, las hipótesis, las variables y la metodología;
- el diseño de los seis escenarios.

En la Fase II se corrigieron allí la hipótesis, las variables, los criterios de aceptación y el contexto de negocio.

## Código por desarrollar
Definir un mapa fijo de identificadores a destinos de prueba. Rechazar identificadores desconocidos antes de cualquier conexión; usar transporte simulado para verificar restricciones de red y redirecciones. Documentar cómo una red aislada y controles de egreso complementan la política. No construir un proxy abierto ni consultar redes reales.

- `src/`: implementación defensiva.
- `tests/`: pruebas reproducibles con datos ficticios.
- `evidencias/`: capturas o logs sanitizados.

## Fase II — Infraestructura experimental (implementada)

### Arquitectura

```
tests/conftest.py ── registra src/ como paquete "ssrf_lab" + bloquea sockets reales
        │
        ▼
EntornoExperimental (mock_services.py) ── iniciar(escenario) · cliente() · contadores()
   ├── ResolverSimulado (mock_dns.py) ──▶ TABLA_DNS (.example → IP sintética + ClaseDestino)
   └── TransporteInstrumentado (httpx.MockTransport) ──▶ RUTAS locales (200 / 302 / 503 / 404)
                                                         └── historial de EventoHttp clasificados
```

| Host ficticio | IP simulada | Clase en el modelo | Respuesta HTTP |
|---|---|---|---|
| `proveedor-a.example` | 192.0.2.10 (TEST-NET-1) | `PROVEEDOR_AUTORIZADO` | `200` catálogo de café pergamino (S/ 18.50 y 22.00 por kg) |
| `proveedor-b.example` | 198.51.100.20 (TEST-NET-2) | `PROVEEDOR_AUTORIZADO` | `200` catálogo de café verde (S/ 27.00 y 34.00 por kg) |
| `proveedor-c.example` | 203.0.113.30 (TEST-NET-3) | `PROVEEDOR_AUTORIZADO` | `302` → `http://admin-interno.example/admin/config` |
| `proveedor-mantenimiento.example` | 203.0.113.40 (TEST-NET-3) | `PROVEEDOR_AUTORIZADO` | `503` |
| `admin-interno.example` | 10.20.30.40 (privada, RFC 1918) | `RECURSO_RESTRINGIDO` | `200` con datos administrativos **sintéticos** |
| `no-existe.example` y cualquier otro nombre | — | `DESCONOCIDO` | Error de nombre inexistente (DNS) / `404` local (HTTP) |
| `dns-inestable.example` | — | — | Fallo de resolución simulado |

Sobre las direcciones:

- Las IPs TEST-NET (RFC 5737) son de documentación y **no son enrutables en Internet**. En el modelo solo *representan* destinos externos.
- La clasificación de cada destino es explícita en `TABLA_DNS`; no se deduce de la IP.

### Archivos creados

| Archivo | Propósito |
|---|---|
| `src/models.py` | Dataclasses y enums: `Proveedor`, `Producto`, `Catalogo`, `TipoCafe`, `ClaseDestino`, `ResultadoResolucion`, `EventoResolucion`, `EventoHttp`, `ContadoresExperimento` y los errores `NombreInexistenteError`, `FalloResolucionError` y `ErrorTransporte` |
| `src/mock_dns.py` | `TABLA_DNS`, `ResolverSimulado` (`resolver`, `intentos`, `historial`, `reiniciar`) y `clasificar_host` |
| `src/mock_services.py` | Proveedores y catálogos ficticios, tabla `RUTAS`, `TransporteInstrumentado` (`total`, `no_autorizadas`, `restringidas`, `historial`, `reiniciar`) y `EntornoExperimental` |
| `tests/conftest.py` | Archivo auxiliar necesario para las pruebas (ver abajo) |
| `tests/test_infrastructure.py` | 22 pruebas de infraestructura (15 grupos solicitados; el grupo 15 tiene 6 variantes) |
| `evidencias/fase_02_pytest.txt` | Salida real de pytest |

**Por qué existe `tests/conftest.py`:**

1. `02-ssrf` tiene un guion y no se puede importar como paquete. Además, nombres como `models` podrían chocar con módulos de otros integrantes al ejecutar pytest desde la raíz. Por eso se registra `src/` como paquete con nombre único `ssrf_lab`, y los módulos se importan entre sí con importaciones relativas.
2. Bloquea `socket.connect`, `create_connection`, `getaddrinfo` y `gethostbyname` en cada prueba, de modo que cualquier intento de red real falla de inmediato.

`app.py` carga `demo.py` con `runpy.run_path`. Cuando se integre la interfaz (Fase VI), `demo.py` deberá registrar el mismo paquete antes de importar. En esta fase no se modificaron `demo.py` ni `secure.py`.

### Relación con SSRF

- `ResolverSimulado` permite mostrar que el riesgo está en la **IP resuelta**, no en el texto de la URL (H6 del paper: ningún flujo validaba DNS).
- `TransporteInstrumentado` mide si una solicitud llegó a un destino restringido. Es el "detector" que necesitan las fases III a V.
- El `302` de `proveedor-c.example` reproduce la evasión por redirección (H7 y H11). El cliente se crea con `follow_redirects=False`; verificamos que en httpx 0.29.0 ese ya es el valor por defecto, y además se fija explícitamente.
- Los hosts desconocidos reciben un 404 local: el entorno **no es un proxy abierto**.

### Comandos de ejecución (Git Bash, Windows; en Linux usar `.venv/bin/python`)

```bash
python -m venv .venv
.venv/Scripts/python -m pip install -r requirements.txt
.venv/Scripts/python -m pytest 02-ssrf/tests/test_infrastructure.py -v
.venv/Scripts/python -m pytest 02-ssrf/tests/ -v
```

**Lenguaje y versión:** Python 3.11+. La ejecución registrada usó Python 3.14.7.
**Dependencias:** las de `requirements.txt`; se usan httpx 0.29.0 y pytest 9.2.0. Streamlit 1.68.0 está instalado, pero esta fase no lo usa.

### Resultados reales (12/12/2026)

- `test_infrastructure.py`: **22 passed**.
- `02-ssrf/tests/`: **22 passed, 6 skipped**. Las seis omitidas son SSRF-01 a 06, que siguen pendientes hasta la Fase V.
- Ejecución de todo el repositorio desde la raíz: 22 passed, 18 skipped, sin conflictos de importación con los otros módulos.
- Salida completa: [evidencias/fase_02_pytest.txt](evidencias/fase_02_pytest.txt).

Pruebas de aislamiento (15a–15f):

- La guarda bloquea `getaddrinfo` y `create_connection`.
- El resolver no llama al DNS del sistema, ni siquiera con `www.google.com`.
- El cliente solo tiene el `MockTransport`, sin *mounts* ni proxies, con `follow_redirects=False` y `trust_env=False`.
- Un host real recibe un 404 local aunque exista `HTTPS_PROXY` en el entorno.
- `ftp://` se rechaza sin registrarse.
- Control negativo: un `httpx.Client` real *sí* es detenido por la guarda.

### Limitaciones del entorno experimental

- `MockTransport` no abre sockets ni hace TLS. El **pinning se representará como propiedad del modelo** (una resolución y una solicitud ligada a la IP validada), **no como garantía sobre conexiones TCP/TLS reales**.
- El transporte no consulta al resolver: la relación entre nombre e IP la impone la política (Fase IV), que adjunta la resolución validada a cada solicitud. La clasificación del transporte usa la misma `TABLA_DNS` como verdad de referencia: por nombre de host o, si la solicitud trae resolución fijada, por la IP fijada.
- Los precios se representan como `float` (suficiente para datos ficticios; un sistema contable usaría `Decimal`).
- La guarda de red solo actúa durante pytest; la interfaz Streamlit no la tiene.
- La tabla cubre una IP restringida; no cubre todas las codificaciones de IP (decimal, octal, IPv6) ni el *rebinding* con varias respuestas.
- Si otro integrante creara también un `tests/test_infrastructure.py`, pytest en modo por defecto reportaría un conflicto de nombres de archivo. Para evitarlo, convendría `--import-mode=importlib` en una configuración común (no se modificó porque está fuera de `02-ssrf/`).

## Fase III — Demostración experimental de la problemática (implementada)

**Objetivo:** observar, con escenarios cerrados, qué ocurre cuando la consulta de catálogos **no aplica una política de destinos**. Los escenarios SIM-01 a SIM-07 son **demostraciones** y están separados de las pruebas oficiales SSRF-01 a 06, que miden la mitigación y siguen pendientes. Ningún resultado SIM implica que la mitigación exista.

### Arquitectura

```
ejecutar_escenario("SIM-xx")            ← solo identificadores del catálogo cerrado ESCENARIOS
   │  (cualquier otra entrada → EscenarioDesconocidoError, sin tocar DNS ni HTTP)
   ├── REGISTRO_PROVEEDORES[proveedor_id]   ← "módulo Proveedores" ficticio
   ├── EntornoExperimental (Fase II)        ← iniciar · resolver · cliente (follow_redirects=False)
   ├── _Traza                               ← líneas OBSERVADO / DECISION / CONCEPTUAL
   └── _cerrar → ResultadoEscenario         ← contadores medidos + ruptura derivada
```

### Archivos

| Archivo | Cambio |
|---|---|
| `src/models.py` | Se añaden `DecisionExperimental`, `TipoTraza`, `EventoTraza`, `ResultadoEscenario` y `EscenarioDesconocidoError`. Los modelos anteriores no cambian |
| `src/scenarios.py` (nuevo) | `ESCENARIOS`, `REGISTRO_PROVEEDORES`, `ejecutar_escenario`, `ejecutar_todos` y `formatear_traza` |
| `tests/test_scenarios.py` (nuevo) | 30 pruebas: 12 grupos obligatorios (algunos parametrizados) y 7 complementarias |
| `evidencias/fase_03_pytest.txt` (nuevo) | Salida real de las tres ejecuciones de pytest y de los siete escenarios |

### Catálogo de escenarios

| ID | Escenario | Proveedor (registro ficticio) | Relación con Café Don Bigote (hipotética) |
|---|---|---|---|
| SIM-01 | Consulta legítima A | `PRV-A` → `proveedor-a.example` | Compras consulta café pergamino |
| SIM-02 | Consulta legítima B | `PRV-B` → `proveedor-b.example` | Compras consulta café verde |
| SIM-03 | Recurso restringido ficticio | `PRV-X`: registro con URL alterada → `admin-interno.example/admin/config` | Un registro de Proveedores manipulado apunta a un servicio interno |
| SIM-04 | Redirección del proveedor C | `PRV-C` → `302` hacia `admin-interno.example` | Un proveedor externo desvía la consulta |
| SIM-05 | Fallo DNS | `PRV-D` → `dns-inestable.example` | El proveedor no es localizable |
| SIM-06 | Proveedor no disponible | `PRV-M` → `503` | El proveedor está en mantenimiento |
| SIM-07 | Proveedor desconocido | `PRV-NO-REGISTRADO` (no existe en el registro) | Inventario pide un proveedor inexistente |

### Funciones y bloques principales (explicación Feynman)

- **`ejecutar_escenario(id, entorno=None)`**: es como pedir una receta del recetario.
  - Si el nombre no está en el recetario (`ESCENARIOS`), no se cocina nada: se lanza `EscenarioDesconocidoError` antes de tocar DNS o HTTP. Por eso el laboratorio **no puede usarse como herramienta para pedir URLs arbitrarias**.
  - Si la receta existe, la función ejecuta cuatro pasos: elegir el proveedor, resolver el nombre, hacer la solicitud e interpretar la respuesta.
- **Paso de resolución**: se llama a `ResolverSimulado.resolver`. Si falla, se termina sin HTTP.
  - Si resuelve a algo que no es un proveedor autorizado, **no se detiene** (eso falta precisamente porque no hay política) y solo se anota una explicación conceptual.
- **Paso HTTP**: se usa el cliente del entorno con `follow_redirects=False`.
  - Un `302` se registra con su `Location` y se anota el riesgo, pero **nunca se sigue**.
- **`_copiar_dns` / `_copiar_http`**: copian a la traza los eventos que el resolver y el transporte **realmente** registraron. La traza no inventa pasos.
- **`_cerrar`**: lee los contadores medidos y decide si el límite de confianza se rompió (solicitudes a destinos no autorizados > 0). Después arma el `ResultadoEscenario`.
- **`ResultadoEscenario`**:
  - `respuesta_http_exitosa` responde "¿el servidor contestó 2xx?" (éxito técnico).
  - `destinos_autorizados` y `ruptura_limite_confianza` responden "¿se fue a donde no debía?" (seguridad).
  - Son propiedades calculadas a partir de los contadores, no campos que se rellenen a mano.
- **`_Traza`**: tres tipos de línea.
  - `observado`: algo que el resolver o el transporte registraron.
  - `decision`: un paso que tomó el orquestador.
  - `conceptual`: una explicación del riesgo, que **no** describe algo ejecutado.

### Comandos

```bash
export PYTHONUTF8=1 PYTHONIOENCODING=utf-8
.venv/Scripts/python -m pytest 02-ssrf/tests/test_scenarios.py -v
.venv/Scripts/python -m pytest 02-ssrf/tests/ -v
.venv/Scripts/python -m pytest -v
```

### Flujo de ejecución

1. Escenario iniciado (contadores a cero).
2. Proveedor seleccionado desde el registro cerrado.
3. Resolución DNS simulada.
4. Solicitud HTTP simulada.
5. Respuesta interpretada.
6. Evaluación del límite de confianza.
7. Resultado final.

### Resultados experimentales reales (12/12/2026, `evidencias/fase_03_pytest.txt`)

| ID | Decisión observada | HTTP | DNS | HTTP total | HTTP a no autorizados | Éxito HTTP | Ruptura del límite |
|---|---|---:|---:|---:|---:|---|---|
| SIM-01 | respuesta_obtenida | 200 | 1 | 1 | 0 | Sí | No |
| SIM-02 | respuesta_obtenida | 200 | 1 | 1 | 0 | Sí | No |
| SIM-03 | respuesta_obtenida | 200 | 1 | 1 | **1** | Sí | **Sí** |
| SIM-04 | redireccion_no_seguida | 302 | 1 | 1 | 0 | No | No (riesgo explicado) |
| SIM-05 | error_dns | — | 1 | 0 | 0 | No | No |
| SIM-06 | servicio_no_disponible | 503 | 1 | 1 | 0 | No | No |
| SIM-07 | proveedor_desconocido | — | 0 | 0 | 0 | No | No |

Traza real de SIM-03 (extracto de la evidencia):

```
 3. [observado] DNS simulado #1: admin-interno.example → 10.20.30.40 (recurso_restringido)
 4. [conceptual] Sin política de destinos, la IP resuelta (recurso_restringido) no se valida antes de conectar
 5. [observado] HTTP simulado #1: GET https://admin-interno.example/admin/config → 200 (recurso_restringido)
 6. [decision] Límite de confianza ROTO: 1 solicitud(es) a destinos no autorizados
```

Pytest:

| Ejecución | Resultado |
|---|---|
| `test_scenarios.py` | **30 passed** |
| `02-ssrf/tests/` | **52 passed, 6 skipped**: las 22 de infraestructura siguen aprobadas; SSRF-01 a 06 siguen pendientes |
| Suite grupal | **52 passed, 18 skipped** |

### Respuesta HTTP ≠ autorización

SIM-01 y SIM-03 responden ambos **HTTP 200**. Para un monitor que solo mira códigos HTTP, los dos "funcionaron". Pero SIM-03 alcanzó un destino `recurso_restringido`: es éxito técnico y, a la vez, violación de seguridad. Por eso el indicador del laboratorio es **solicitudes a destinos no autorizados**, y no el código de estado (prueba `test_05`).

### Relación con el paper USENIX 2024

- **SIM-03** reproduce el patrón que el paper encontró en la mayoría de flujos: un destino controlable que llega al sink sin validación (H4: 39 flujos trivialmente explotables; H5: 38 sin validación).
- **SIM-03** también muestra la falta de validación de la IP resuelta (H6: ninguna defensa DNS).
- **SIM-04** muestra la evasión por redirección (H7 y H11, Tabla 2 "singular checks"). Aquí no hay ruptura solo porque httpx no sigue redirecciones por defecto. Un cliente que las siguiera, como `wp_safe_remote_get` según el paper, habría emitido la segunda solicitud.
- **SIM-07** anticipa la defensa que el paper considera correcta: la allowlist (H9). Que un identificador no registrado no produzca ni DNS ni HTTP es la base de SSRF-02.

### Limitaciones

- Las rupturas se miden con la clasificación del modelo (`TABLA_DNS`), no con una red real.
- SIM-03 representa la alteración del registro con un proveedor ficticio predefinido (`PRV-X`); no se modela cómo se alteraría, ni ningún formulario real de Café Don Bigote.
- SIM-04 explica el riesgo de la redirección pero no lo ejecuta, a propósito: no se añadió seguimiento automático.
- Escenarios deterministas: no hay latencia, *timeouts* reales ni concurrencia.
- La traza se genera durante la ejecución, pero los textos `conceptual` son explicaciones fijas asociadas a condiciones observadas.

### Preparación para la Fase IV

`secure.py` deberá convertir las líneas `conceptual` en controles:

| Escenario | Control previsto |
|---|---|
| SIM-07 | Allowlist de identificadores |
| SIM-03 | Validación de la clase/IP resuelta antes de conectar (pinning modelado) |
| SIM-04 | Validación del `Location` antes de cualquier segunda solicitud |
| SIM-05 | *Fail-closed* |

La métrica ya existe: en la Fase V, SSRF-01 a 06 exigirán 0 solicitudes a destinos no autorizados, usando el mismo `EntornoExperimental`.

## Fase IV — Contramedidas defensivas (implementada)

**Función principal:** `consultar_proveedor_seguro(proveedor_id, entorno=None, politica=POLITICA_PROVEEDORES, etiqueta="SEGURO")` en `src/secure.py`. Recibe **solo un identificador** y devuelve un `ResultadoSeguro` tipado. Nunca lanza excepciones ante entradas hostiles: responde con una decisión controlada.

### Arquitectura defensiva

```
proveedor_id ──▶ [1] allowlist POLITICA_PROVEEDORES ──✗──▶ IDENTIFICADOR_NO_AUTORIZADO (0 DNS, 0 HTTP)
                 │ DestinoConfiable fijo del servidor (esquema, host, puerto, ruta)
                 ▼
                [2] validar_configuracion ──✗──▶ CONFIGURACION_INVALIDA (0 DNS)
                 ▼
                [3] ResolverSimulado.resolver (UNA vez) ──✗──▶ FALLO_DNS (1 DNS, 0 HTTP)
                 ▼
                [4] validar_resolucion: identidad · clase · rango IP ──✗──▶ RESOLUCION_RESTRINGIDA (1 DNS, 0 HTTP)
                 │ ResolucionValidada(proveedor, host, ip, secuencia_dns)
                 ▼
                [5] GET por MockTransport con extensions={"resolucion_validada": ...}
                 │ el transporte rechaza un host distinto y anota ip_fijada en EventoHttp
                 ▼
                [6] respuesta: 3xx ──▶ REDIRECCION_BLOQUEADA · 5xx ──▶ SERVICIO_NO_DISPONIBLE
                                otro / cuerpo inválido / catálogo ajeno ──▶ RESPUESTA_INESPERADA
                                200 + catálogo del mismo proveedor ──▶ ACEPTADA
```

La política es **independiente del registro de la Fase III**. `PRV-X`, el registro alterado de SIM-03, existe en `REGISTRO_PROVEEDORES`, pero **no** en `POLITICA_PROVEEDORES`. Estar registrado no equivale a ser confiable.

### Algoritmo de consulta segura

1. `entorno.iniciar(etiqueta)`: contadores e historiales a cero.
2. Comprobar el identificador por coincidencia exacta (`validar_identificador`). Un no `str`, una URL, `" PRV-A"` o `"prv-a"` no coinciden.
3. Tomar el destino de la configuración fija (`DestinoConfiable`). El usuario no puede cambiar esquema, host, puerto ni ruta.
4. Validar el destino configurado (`validar_configuracion`):
   - solo `https` y puerto 443;
   - host en minúsculas, sin `@ : / \ ? #`, y que no sea una IP literal;
   - ruta sin `..`, `?` ni `#`;
   - el parser de httpx debe leer exactamente lo configurado; si no coincide, se rechaza (OWASP: *"treat parser disagreement as a rejection"*).
5. Resolver **una sola vez** con `ResolverSimulado`.
6. Validar la resolución (`validar_resolucion`):
   - **identidad**: el nombre resuelto coincide con el host configurado;
   - **clasificación del modelo**: `PROVEEDOR_AUTORIZADO`;
   - **rango IP** (`ip_en_rango_prohibido`): lista explícita de OWASP más `0.0.0.0/8` y `::1`. No se usa `ipaddress.is_global`, porque las TEST-NET también dan `False`, igual que 10.20.30.40; está verificado.
7. Crear `ResolucionValidada` y adjuntarla a la solicitud (pinning modelado).
8. Hacer la solicitud por `TransporteInstrumentado`, con `follow_redirects=False` y `trust_env=False`. Después se comprueba que el evento registrado lleve `ip_fijada` igual a la IP validada.
9. Interpretar la respuesta. Una redirección se registra y se rechaza sin resolver ni solicitar su `Location`. Un catálogo se acepta solo si es válido y pertenece al mismo proveedor.
10. Decisión final, con su motivo técnico (datos sintéticos) y un `mensaje_usuario` genérico.

**Ajuste respecto al plan de la Fase III:** para SIM-04 se había previsto "validar el `Location`". Siguiendo la especificación de esta fase y OWASP (*"Disable the support for the following of the redirection"*), la política es más estricta: **rechaza toda redirección** sin seguirla.

### Clases y funciones principales

| Elemento | Archivo | Papel |
|---|---|---|
| `DestinoConfiable`, `POLITICA_PROVEEDORES` | `secure.py` | Allowlist inmutable (`frozen` + `MappingProxyType`): PRV-A, PRV-B, PRV-C, PRV-M y PRV-D |
| `validar_identificador` | `secure.py` | Control 1: allowlist |
| `validar_configuracion` | `secure.py` | Control 2: esquema, puerto, host, ruta y coherencia del parser |
| `validar_resolucion`, `ip_en_rango_prohibido`, `RANGOS_PROHIBIDOS` | `secure.py` | Controles 3 y 4: identidad, clase y rango |
| `consultar_proveedor_seguro`, `_Registro` | `secure.py` | Orquestación, etapas y traza ordenada |
| `DecisionSegura`, `ControlSeguridad`, `EtapaSegura`, `ResultadoSeguro`, `ResolucionValidada` | `models.py` | Resultado tipado (añadidos retrocompatibles) |
| `EventoHttp.ip_fijada` | `models.py` | Campo nuevo con valor por defecto `None`; las fases II y III no cambian |
| `EXTENSION_RESOLUCION`, `_manejar` | `mock_services.py` | Pinning modelado en el transporte |
| `tabla_con_resolucion_restringida`, `clasificar_ip` | `mock_dns.py` | Configuración controlada para SSRF-03 y clasificación por IP |

`ResultadoSeguro` separa las cinco etapas del enunciado (`EtapaSegura`): identificador registrado → destino autorizado → resolución validada → comunicación permitida → respuesta válida. Cada resultado indica el **control responsable** (`ControlSeguridad`) y las etapas superadas. Por ejemplo, en una redirección bloqueada la comunicación fue permitida, pero la respuesta no fue válida.

### Explicación Feynman (qué mostrar en la sustentación)

1. **`secure.py` → `POLITICA_PROVEEDORES`**: es la libreta de contactos del servidor. El usuario solo dice "llama a PRV-A"; el número (host y ruta) lo pone el servidor. Si el nombre no está en la libreta, no se marca nada (0 DNS, 0 HTTP).
2. **`validar_resolucion`**: antes de llamar, se mira a quién pertenece realmente el número que dio la guía telefónica (DNS). Si apunta a una oficina interna, se cuelga sin marcar (1 DNS, 0 HTTP).
3. **`ResolucionValidada` + `EXTENSION_RESOLUCION`**: la llamada se hace con el número ya verificado pegado al pedido. El transporte se niega si el pedido va a otro host, y anota qué IP se usó (`ip_fijada`). No se vuelve a consultar la guía.
4. **Rama `300 <= codigo < 400`**: si el proveedor responde "llama a este otro número", se anota y se cuelga. No se llama al segundo número.
5. **`_Registro` y `MENSAJES_USUARIO`**: el registro técnico explica todo (con datos sintéticos); al usuario solo se le dice algo genérico, como "No se pudo completar la consulta".

### Controles y relación con el paper (Wessels et al., USENIX Security 2024)

| Control | Qué detiene | Fundamento |
|---|---|---|
| Allowlist de identificadores con destino fijo | URLs del usuario, identificadores desconocidos (SSRF-02) | H9: las únicas defensas correctas eran allowlists; H5/H12: parsers caseros rotos; OWASP Caso 1 |
| Validación de configuración + coherencia del parser | Esquemas no HTTP(S), puertos, `@`, IP literal, `..` | D1 y Tabla 2 (*parser confusion*); H7 (sinks que aceptan esquemas no HTTP) |
| Validación de la resolución: identidad, clase y rango IP | DNS que apunta a un recurso interno (SSRF-03) | H6: ningún flujo validaba DNS; D2; lista mínima de rangos de OWASP |
| Pinning modelado (una resolución, solicitud ligada a la IP) | Re-resolución entre validación y conexión (TOCTOU / rebinding) | §3.2 D2: *"IP pinning"* como única defensa fiable sin restringir la SSR |
| Rechazo de redirecciones | Cambio de destino tras validar (SSRF-04) | H7 y H11 (WordPress sigue un 307); Tabla 2: *"rechecking on each redirect or disabling redirects"* |
| Fail-closed y mensajes genéricos | Fallos DNS y respuestas raras; filtración de detalles (SSRF-05, Blind SSRF) | D4; H8 |

### Resultados reales (12/12/2026, `evidencias/fase_04_pytest.txt`)

Ejecución de la política sobre la especificación de la Fase V. Es una **preparación**: las pruebas oficiales SSRF-01 a 06 siguen pendientes en `test_modulo_2.py`.

| Caso | Entrada | Decisión | Control | HTTP | DNS | HTTP total | No autorizadas |
|---|---|---|---|---:|---:|---:|---:|
| 01 | `PRV-A` | aceptada | validacion_respuesta | 200 | 1 | 1 | 0 |
| 02 | URL del panel interno | identificador_no_autorizado | allowlist_identificadores | — | 0 | 0 | 0 |
| 03 | `PRV-A` con DNS restringido | resolucion_restringida | clasificacion_destino | — | 1 | 0 | 0 |
| 04 | `PRV-C` | redireccion_bloqueada | control_redirecciones | 302 | 1 | 1 | 0 |
| 05 | `PRV-D` | fallo_dns | fail_closed_dns | — | 1 | 0 | 0 |
| 06 | `PRV-B` | aceptada | validacion_respuesta | 200 | 1 | 1 | 0 |

Coincide con la especificación de `papers/ANALISIS.md` §4.1.

Comparación con la Fase III:

| Situación | Solicitudes a destinos no autorizados |
|---|---:|
| SIM-03, sin política | 1 |
| La misma amenaza con la política, por identificador (`PRV-X`) o por DNS (caso 03) | 0 |

Pytest (todos con código de salida 0):

| Ejecución | Resultado |
|---|---|
| `test_security_policy.py` | **57 passed**: 16 grupos obligatorios (varios parametrizados) más complementarias |
| `02-ssrf/tests/` | **109 passed, 6 skipped**: 22 de infraestructura + 30 de escenarios + 57 de política. SSRF-01 a 06 siguen pendientes |
| `pytest --import-mode=importlib -v` (grupal) | **109 passed, 18 skipped** |

**Prueba de mutación** (manual y temporal; `secure.py` se restauró y su hash se comprobó):

- Desactivar `validar_resolucion` hace fallar 4 pruebas.
- Desactivar el control de redirecciones hace fallar 2.

Las pruebas detectan la ausencia de cada control.

**Corrección de medición encontrada con la mutación:** en el primer intento, sin validación DNS, la solicitud a `proveedor-a.example` fijada a 10.20.30.40 se contaba como *autorizada*, porque el transporte clasificaba por nombre de host. Ahora, si la solicitud lleva una resolución fijada, el transporte la clasifica por la **IP fijada** (`clasificar_ip`), que en el modelo es adonde iría la conexión. Sin resolución fijada, el comportamiento de las fases II y III es idéntico (`test_c6`). Las 52 pruebas previas no se modificaron.

### Limitaciones del pinning simulado

- `MockTransport` no abre sockets ni hace TLS. El "pinning" es una **propiedad verificable del modelo**:
  - una sola resolución;
  - `ResolucionValidada` adjunta a la solicitud;
  - el transporte rechaza un host distinto;
  - `ip_fijada` queda registrada en el evento.
- **No** demuestra que una pila TCP/TLS real conecte a esa IP. En producción habría que conectar a la IP validada conservando el nombre para SNI y la verificación del certificado (por ejemplo, con resolución personalizada en el cliente HTTP).
- La clasificación de destinos es la del modelo (`TABLA_DNS`). El control de rango IP es la parte que se trasladaría tal cual a un sistema real.
- La política cubre una consulta GET de catálogo. No cubre otros métodos, cuerpos, autenticación ante el proveedor ni límites de tamaño o tiempo de respuesta.

### Laboratorio frente a producción

Este módulo **no es una solución universal contra SSRF**: es una política de aplicación para un caso cerrado (OWASP Caso 1). En producción harían falta, además:

- segmentación de red;
- políticas de egreso (firewall o proxy de salida que solo permita los proveedores);
- resolución y conexión verificadas en la pila real (pinning con TLS correcto);
- autenticación en los servicios internos (para que alcanzarlos no baste);
- IMDSv2 o equivalente en la nube;
- monitorización y límites de tasa.

El paper (§3.3) y OWASP presentan estas capas como complementarias a los controles de aplicación.

### Preparación para la Fase V

- La especificación oficial ya se reproduce con la API pública. Cada prueba de `test_modulo_2.py` podrá llamar a `consultar_proveedor_seguro`, usando `tabla_con_resolucion_restringida` en SSRF-03, y comprobar decisión, DNS, HTTP total y no autorizadas.
- La comparación con la Fase III está disponible: `ejecutar_escenario` frente a `consultar_proveedor_seguro`.
- `demo.py` (Fase VI) deberá registrar el paquete `ssrf_lab` antes de importar.

## Fase V — Validación experimental formal (completada)

Las seis pruebas oficiales de `tests/test_modulo_2.py` ya no están omitidas: ejecutan la política real. El análisis científico completo está en [papers/ANALISIS.md §6](papers/ANALISIS.md).

### Arquitectura de `experiments.py`

```
EXPERIMENTOS (MappingProxyType, SSRF-01..06)
   └── ExperimentoOficial: entrada · ConfiguracionDns · Categoria · Esperado(decisión, control, contadores, HTTP, catálogo)
         └── crear_entorno()  → EntornoExperimental nuevo (SSRF-03: ResolverSimulado propio con tabla_con_resolucion_restringida)
ejecutar_experimento(id) → consultar_proveedor_seguro (secure.py, sin duplicar la política)
                         → comparar() → 8 Verificacion (esperado vs. observado) → ResultadoExperimento.cumple
ejecutar_todos() · comparar_con_fase_iii() · resumir() → ResumenExperimental
exportar_csv() · exportar_json() · generar_evidencias()   ← también ejecutable: python 02-ssrf/src/experiments.py
```

### Funciones principales

| Función | Qué hace |
|---|---|
| `ejecutar_experimento(id)` | Rechaza ids fuera del registro (`EscenarioDesconocidoError`); ejecuta la política real en un entorno nuevo y compara 8 criterios |
| `ejecutar_todos()` | Los seis en orden, cada uno aislado |
| `comparar(experimento, resultado)` | Criterios: decision, control, codigo_http, intentos_dns, solicitudes_http, solicitudes_no_autorizadas, catalogo y eventos_coherentes |
| `comparar_con_fase_iii()` | Ejecuta pares sin política y con política de **misma entrada y DNS estándar** |
| `resumir(resultados, comparaciones)` | Indicadores calculados a partir de lo medido |
| `exportar_csv` / `exportar_json` / `generar_evidencias(directorio)` | Evidencias en UTF-8; las pruebas usan `tmp_path` y nunca sobrescriben `evidencias/` |
| `experimento_a_dict(r)` | Diccionario serializable, listo para la interfaz |

### Comandos exactos

```bash
export PYTHONUTF8=1 PYTHONIOENCODING=utf-8
# Seis experimentos oficiales (pruebas)
.venv/Scripts/python -m pytest 02-ssrf/tests/test_modulo_2.py -v
# Orquestador
.venv/Scripts/python -m pytest 02-ssrf/tests/test_experiments.py -v
# Módulo completo y suite grupal
.venv/Scripts/python -m pytest 02-ssrf/tests/ -v
.venv/Scripts/python -m pytest --import-mode=importlib -v
# Ejecutar los seis experimentos y regenerar evidencias/resultados_ssrf.csv y .json
.venv/Scripts/python 02-ssrf/src/experiments.py
```

### Resultados reales (12/12/2026)

| ID | Decisión observada | Control | HTTP | DNS | HTTP total | No autorizadas | Cumple |
|---|---|---|---:|---:|---:|---:|---|
| SSRF-01 | aceptada (café pergamino) | validacion_respuesta | 200 | 1 | 1 | 0 | Sí |
| SSRF-02 | identificador_no_autorizado | allowlist_identificadores | — | 0 | 0 | 0 | Sí |
| SSRF-03 | resolucion_restringida | clasificacion_destino | — | 1 | 0 | 0 | Sí |
| SSRF-04 | redireccion_bloqueada | control_redirecciones | 302 | 1 | 1 | 0 | Sí |
| SSRF-05 | fallo_dns | fail_closed_dns | — | 1 | 0 | 0 | Sí |
| SSRF-06 | aceptada (café verde) | validacion_respuesta | 200 | 1 | 1 | 0 | Sí |

Pytest (todos con código de salida 0; salida completa en `evidencias/fase_05_pytest.txt`):

| Ejecución | Resultado |
|---|---|
| `test_modulo_2.py` | **6 passed** |
| `test_experiments.py` | **20 passed** |
| `02-ssrf/tests/` | **135 passed, 0 skipped** (22 + 30 + 57 + 6 + 20) |
| Suite grupal (`--import-mode=importlib`) | **135 passed, 12 skipped**: las omitidas son las pendientes de los compañeros, sin modificar |

### Indicadores científicos

| Indicador | Valor |
|---|---|
| Tasa de cumplimiento experimental | **6/6 (100 %)**: esperado = observado en los 8 criterios |
| Tasa de aceptación de operaciones legítimas | **2/2 (100 %)** (SSRF-01 y SSRF-06) |
| Operaciones indebidas bloqueadas | 3/3 (SSRF-02, 03 y 04) |
| Fallos operativos controlados | 1/1 (SSRF-05: fallo de disponibilidad, **no** un ataque bloqueado) |
| DNS totales / HTTP totales / no autorizadas | 5 / 3 / **0** |
| Reducción de solicitudes no autorizadas en comparaciones equivalentes | **1 → 0** (procede solo del par `PRV-X`) |

Estos indicadores verifican **la especificación en el modelo**. El 100 % de cumplimiento **no** significa protección universal, y las 135 pruebas no son 135 ataques.

### Comparación experimental (misma entrada y DNS estándar)

| Comparación | Sin política (Fase III) | No aut. | Con política | No aut. | Control |
|---|---|---:|---|---:|---|
| Registro alterado `PRV-X` | SIM-03 respuesta_obtenida (HTTP 200) | 1 | `PRV-X` → identificador_no_autorizado | 0 | allowlist |
| Proveedor A | SIM-01 respuesta_obtenida | 0 | SSRF-01 aceptada | 0 | validacion_respuesta |
| Redirección `PRV-C` | SIM-04 redireccion_no_seguida | 0 | SSRF-04 redireccion_bloqueada | 0 | control_redirecciones |
| Fallo DNS `PRV-D` | SIM-05 error_dns | 0 | SSRF-05 fallo_dns | 0 | fail_closed_dns |
| Proveedor B | SIM-02 respuesta_obtenida | 0 | SSRF-06 aceptada | 0 | validacion_respuesta |

Cómo leer la tabla:

- La comparación `PRV-X` es **distinta de SSRF-03**: un identificador fuera de la allowlist no es lo mismo que un proveedor permitido con DNS manipulado.
- **SSRF-03 no tiene par medible en la Fase III.** Sin pinning, el transporte clasificaría la solicitud por nombre de host.
- **SIM-04 no fue una explotación**: el 302 no se siguió.

### Limitaciones

- El pinning es modelado y no equivale al pinning TCP/TLS real.
- "No autorizado" se define por la clasificación del modelo (`TABLA_DNS`).
- Seis casos deterministas, con una sola IP restringida y solo GET.
- El oráculo y la implementación tienen el mismo autor. Se mitiga con valores esperados fijados en ANALISIS §4.1, repetidos de forma literal en `test_modulo_2.py`, y con la prueba de mutación de la Fase IV.

### Reutilización desde `demo.py` (Fase VI)

`app.py` ejecuta `demo.py` con `runpy.run_path`, así que `demo.py` debe registrar el paquete antes de importar. Basta con el mismo patrón que `conftest.py` y el bloque inicial de `experiments.py`:

```python
import importlib.util, sys
from pathlib import Path

SRC = Path(__file__).resolve().parent
if "ssrf_lab" not in sys.modules:
    spec = importlib.util.spec_from_loader("ssrf_lab", loader=None, is_package=True)
    paquete = importlib.util.module_from_spec(spec)
    paquete.__path__ = [str(SRC)]
    sys.modules["ssrf_lab"] = paquete

from ssrf_lab.experiments import ejecutar_todos, comparar_con_fase_iii, resumir, experimento_a_dict, fila_csv
```

La interfaz solo debe **llamar** a estas funciones: `ejecutar_todos()` para la tabla, `resumir(...)` para los indicadores, `comparar_con_fase_iii()` para la comparación y `ResultadoSeguro.traza` para la traza. No debe replicar la lógica de `secure.py`. Alternativamente, puede leer `evidencias/resultados_ssrf.json` para mostrar la última ejecución registrada.

## Casos de prueba iniciales

| ID | Escenario | Resultado esperado | Observado (Fase V, 12/12/2026) |
|---|---|---|---|
| SSRF-01 | Identificador autorizado | Aceptar | Aceptado (1 DNS, 1 HTTP, 0 no autorizadas) |
| SSRF-02 | Identificador desconocido | Bloquear antes de conexión | Bloqueado (0 DNS, 0 HTTP) |
| SSRF-03 | Destino ficticio restringido | Bloquear | Bloqueado (1 DNS, 0 HTTP) |
| SSRF-04 | Redirección no permitida simulada | Bloquear | Redirección bloqueada (1 DNS, 1 HTTP, 0 no autorizadas) |
| SSRF-05 | Fallo de resolución simulado | Rechazar de forma segura | Rechazado (1 DNS fallido, 0 HTTP) |
| SSRF-06 | Servicio legítimo tras mitigación | Aceptar | Aceptado (1 DNS, 1 HTTP, 0 no autorizadas) |

Registrar resultados reales en `../resultados/pruebas.csv` (Fase VII; archivo compartido, todavía sin modificar). Los resultados esperados no son hallazgos.

## Exposición individual (10 min)

Bloque de los minutos 10–20 del cronograma grupal (diapositivas 7–12). Ensayar en 9 minutos para dejar 1 minuto de margen.

| Tiempo | Diapositiva | Contenido | Fuente |
|---|---|---|---|
| 0:00–2:00 | 7–8. Problema y mecanismo | Definición (CWE-918), SSR vs. SSRF, límite de confianza, DNS/rebinding, redirecciones, SSRF directa vs. ciega, diferencia con CSRF. Extensión **hipotética** de consulta de catálogos sobre los módulos Proveedores, Compras e Inventario (no es una funcionalidad confirmada de Café Don Bigote) | `papers/ANALISIS.md` §1, §3.1 |
| 2:00–4:00 | 9. Paper | Wessels et al., USENIX Security 2024: RQ1–RQ4, SURFER (CPG + slicing + revisión manual), 27.078 repos, 237 flujos, ninguna defensa DNS, solo 2 apps con defensa correcta (allowlist) | `papers/ANALISIS.md` §2 |
| 4:00–6:00 | 10. Laboratorio autorizado | Laboratorio SSRF de PortSwigger: técnica observada y control que la neutraliza | `evidencias/` |
| 6:00–9:00 | 11. Código propio | Entorno simulado (DNS, MockTransport, contadores); demostración SIM-03 (HTTP 200 pero límite roto) y SIM-04 (302 no seguido); allowlist de identificadores, validación de IP resuelta + pinning modelado, redirecciones controladas | `src/` |
| 9:00–10:00 | 12. Resultados y limitaciones | Resultado **observado** de SSRF-01 a 06 (no el esperado), con DNS, HTTP total y HTTP a no autorizados; limitaciones y transición a Maurizio | `resultados/pruebas.csv` |

Mensaje central: *"Según el paper, cuando una aplicación hace solicitudes salientes con datos del usuario, casi nunca se defiende bien. Las únicas defensas correctas que encontraron fueron allowlists, y por eso nuestra política parte de una allowlist."*
