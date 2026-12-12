# Análisis científico — Server-Side Request Forgery (SSRF)

**Autor:** Cristian Díaz · Grupo 12 · Ciencia de la Computación — UNI
**Módulo:** `02-ssrf/` · **Rama:** `feature/ssrf`
**Estado:** Fases I a V completadas y auditadas en la Fase G4 (§8): fuentes reverificadas, tres defectos corregidos y matriz de trazabilidad. Los resultados experimentales propios están en §6.

> **Convención de este documento.**
> - **[Paper]**: resultado publicado por Wessels et al. (2024), con su página y sección en los proceedings.
> - **[Lab]**: resultado medido en nuestro laboratorio Python sobre el entorno simulado.
> - **[Normativa]**: recomendación de OWASP, MITRE o PortSwigger.
> - **[Interpretación]**: lectura propia que conecta lo anterior.
>
> Los valores esperados (§4) se fijaron antes de ejecutar y nunca se presentan como observados.

---

## 0. Referencia y enlaces

- **Paper principal:** M. Wessels, S. Koch, G. Pellegrino y M. Johns, "SSRF vs. Developers: A Study of SSRF-Defenses in PHP Applications", en *Proceedings of the 33rd USENIX Security Symposium (USENIX Security 24)*, Philadelphia, PA, USA, agosto de 2024, pp. 6777–6794. ISBN 978-1-939133-44-1. USENIX no indica DOI.
  - Publicación oficial: https://www.usenix.org/conference/usenixsecurity24/presentation/wessels
  - PDF: https://www.usenix.org/system/files/usenixsecurity24-wessels.pdf
  - Código (SURFER): https://github.com/SSRF-vs-Developers/surfer
- **Guías y clasificación:**
  - PortSwigger Web Security Academy, "Server-side request forgery (SSRF)": https://portswigger.net/web-security/ssrf y "Blind SSRF": https://portswigger.net/web-security/ssrf/blind
  - OWASP, "Server Side Request Forgery Prevention Cheat Sheet": https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html
  - MITRE, "CWE-918: Server-Side Request Forgery": https://cwe.mitre.org/data/definitions/918.html

Las páginas citadas abajo son las de los proceedings (la página 6777 es la primera página del artículo, después de la portada de USENIX).

---

## 1. Fundamentos

### 1.1 Definición

- **MITRE CWE-918** (abstracción *Base*): *"The web server receives a URL or similar request from an upstream component and retrieves the contents of this URL, but it does not sufficiently ensure that the request is being sent to the expected destination."* CWE-918 es hija de **CWE-441, *Unintended Proxy or Intermediary*** (el problema del "confused deputy") y de CWE-610. El registro la incluye en las listas CWE Top 25 de 2021 a 2025.
- **PortSwigger:** SSRF es una vulnerabilidad que *"allows an attacker to cause the server-side application to make requests to an unintended location."*
- **Wessels et al. [Paper]** separan la funcionalidad legítima, la *server-side request* (SSR), de su abuso. Una SSRF aparece cuando *"an SSR request can be influenced by user input beyond the scope envisioned by the developer"* (p. 6778, §2.2).

**Definición operativa para nuestro módulo:** existe SSRF cuando un dato controlado por un cliente determina, total o parcialmente, el destino (esquema, host, puerto, ruta o IP resuelta) de una solicitud que el servidor emite con su propia identidad y posición de red, y ese destino queda fuera de la política autorizada.

### 1.2 Arquitectura cliente-servidor y límite de confianza

```
 Cliente ──req(id_proveedor)──▶ Servidor de la app ──req(destino)──▶ Proveedor externo
 (no confiable)                   │ (confiable, red interna)
                                  └──▶ ¿127.0.0.1? ¿10.0.0.0/8? ¿169.254.169.254?
```

En una solicitud normal, el cliente solo habla con el servidor. En una SSR, el servidor actúa además como **cliente HTTP** de un tercero (paper, Fig. 1, p. 6778). El riesgo surge porque el servidor está *dentro* del perímetro: puede llegar a `localhost`, a redes privadas y a servicios de metadatos en la nube, que el atacante no alcanza directamente (paper, Fig. 2 y §2.2, pp. 6778–6779). PortSwigger explica que los controles de acceso pueden saltarse porque *"the request appears to originate from a trusted location."* El límite de confianza está entre la entrada del cliente y la construcción del destino: todo dato que cruce ese límite debe validarse contra una política.

### 1.3 HTTP

Una solicitud HTTP queda determinada por la URL (`esquema://[usuario@]host[:puerto]/ruta?consulta#fragmento`), el método y las cabeceras. Cada componente de la URL es superficie de ataque:

- **Esquema:** si el cliente HTTP acepta esquemas distintos de `http(s)` (`file://`, `gopher://`, `dict://`), aparecen ataques de *bridging* entre protocolos (paper, A4, p. 6780). OWASP recuerda que *"SSRF is not limited to the HTTP protocol"*.
- **Host y puerto:** controlan a qué máquina y servicio se conecta el servidor (base del escaneo de puertos y de red, A1).
- **Usuario `@`, fragmento `#` y codificaciones:** confunden a los parsers. PortSwigger muestra `https://expected-host:fakepassword@evil-host` y `https://expected-host.evil-host`.

### 1.4 DNS

El servidor no se conecta a un nombre, sino a la IP que obtiene al resolverlo. Por eso:

- Validar el **texto** de la URL no garantiza nada sobre la **IP** final. Un dominio "inocente" puede apuntar a `127.0.0.1` o a una IP privada.
- **DNS rebinding (TOCTOU):** el atacante controla un dominio con TTL corto que resuelve a una IP pública durante la validación y a una IP interna en el momento de la conexión. El paper lo describe como cambiar *"the targeted IP between the check and the actual request time"* (§3.2 D2, pp. 6780–6781).
- **Contramedida, IP pinning:** resolver una sola vez, validar la IP y conectar a *esa* IP. Según el paper, es la única defensa fiable contra ataques a recursos locales que no restringe indebidamente la versatilidad de la SSR (p. 6781). OWASP añade: *"Domain allowlisting alone does not prevent DNS rebinding"*, y pide validar todos los registros A/AAAA y fijar la conexión a la dirección validada.

### 1.5 Redirecciones

Una respuesta `3xx` con cabecera `Location` hace que muchos clientes HTTP emitan automáticamente una **segunda solicitud**. Si la validación se aplica solo a la primera URL, un destino permitido puede redirigir a uno interno (PortSwigger: *"Bypassing SSRF filters via open redirection"*). El paper clasifica esta evasión como *"singular checks"* y propone como corrección *"rechecking on each redirect or disabling redirects"* (Tabla 2, p. 6780; §3.2 D3, p. 6781). OWASP recomienda directamente: *"Disable the support for the following of the redirection in your web client in order to prevent the bypass of the input validation"*.

### 1.6 SSRF directa (*in-band*) y Blind SSRF

| Aspecto | SSRF directa | Blind SSRF |
|---|---|---|
| Respuesta del backend | Se refleja al atacante | **No** se refleja (PortSwigger: *"the response from the back-end request is not returned in the application's front-end response"*) |
| Impacto típico | Lectura de datos internos, metadatos cloud, paneles administrativos | Escaneo por tiempos o errores, acciones con efectos secundarios; en algunos casos RCE |
| Detección | Observando la respuesta | Técnicas *out-of-band* (OAST): PortSwigger indica que *"The most reliable way to detect blind SSRF vulnerabilities is using out-of-band (OAST) techniques"* |
| Defensa adicional | Envolver o filtrar la respuesta (paper D4) | Errores genéricos, tiempos acotados y limitación de tasa (paper D4, contra A1) |

Consecuencia para el diseño: aunque nuestra función no devuelva el cuerpo del proveedor, sigue siendo necesario **bloquear antes de conectar**. Ocultar la respuesta convierte la SSRF en ciega, pero no la elimina.

### 1.7 Diferencia con CSRF

| | **SSRF** (CWE-918) | **CSRF** (CWE-352) |
|---|---|---|
| Quién emite la solicitud maliciosa | El **servidor** de la aplicación | El **navegador** de la víctima |
| Qué se abusa | La posición de red y la identidad del servidor (confused deputy, CWE-441) | La sesión o las cookies autenticadas del usuario |
| Destino típico | Recursos internos (`localhost`, red privada, metadatos) o terceros | La propia aplicación donde la víctima tiene sesión |
| Defensa principal | Allowlist de destinos, validación de IP resuelta, pinning, control de redirecciones y egreso | Tokens anti-CSRF, `SameSite`, verificación de `Origin` |

Ambas son "falsificación de solicitudes", pero difieren en el agente engañado. Los controles de una no mitigan la otra.

### 1.8 Causas

1. **Destino derivado de la entrada del usuario** (URL completa o parcial). El paper solo considera relevantes los flujos donde el atacante controla el inicio de la cadena, es decir, el dominio (§4.2, p. 6785).
2. **Validación textual insuficiente:** expresiones regulares, `strpos`, `substr` o parsers caseros en lugar de un parser robusto (paper, Tabla 4, p. 6787).
3. **Denylist en vez de allowlist.** El paper afirma que *"Denylisting is insufficient since attackers can always register or overtake new domains"* (p. 6780).
4. **Validar el nombre y no la IP** (falta de resolución y de pinning, lo que permite DNS rebinding).
5. **Configuración insegura del cliente HTTP:** seguir redirecciones y aceptar esquemas no HTTP por defecto (paper, Tabla 5, p. 6787).
6. **APIs que hacen SSR "por accidente":** en PHP, `file_get_contents` o `getimagesize` aceptan URLs remotas (p. 6788).
7. **Documentación engañosa:** WordPress `esc_url_raw` y `wp_http_validate_url` prometen seguridad que no ofrecen (§3.4, p. 6782).

### 1.9 Consecuencias

Taxonomía del paper (§3.1, pp. 6779–6780), coherente con las consecuencias de CWE-918 (*Read Application Data*, *Execute Unauthorized Code or Commands*, *Bypass Protection Mechanism*):

| ID | Clase | Descripción breve |
|---|---|---|
| A1 | Recon | Escaneo de puertos y de red interna por respuestas o tiempos |
| A2 | Origin laundering | Usar el servidor como proxy para servir contenido malicioso |
| A3 | DoS | Por inclusión en listas de bloqueo, o por amplificación en cualquiera de los dos sentidos |
| A4 | Bridging | Saltar a otro protocolo (p. ej., Gopher) y escalar hasta RCE |
| A5 | Explotar SSB | Atacar un navegador del lado servidor usado como cliente |
| A6 | Local resource leak | Acceder a `localhost` o IPs internas; la variante más conocida |

### 1.10 Contramedidas

Taxonomía del paper (§3.2–3.3, pp. 6780–6781), complementada con OWASP:

| ID | Defensa | Detalle | Evasión conocida → corrección |
|---|---|---|---|
| D1 | Validación de URL | Validar toda la URL; la allowlist completa defiende contra abusos de SSR | Confusión de parser → parser robusto. OWASP: *"Treat parser disagreement as a rejection"* |
| D2 | Validación DNS/IP | Validar la IP resuelta contra una allowlist o denylist | DNS rebinding → **IP pinning** |
| D3 | Configuración segura | Solo HTTP(S), redirecciones deshabilitadas o revalidadas, sin `Access-Control-Allow-Origin: *` | Validación única → revalidar en cada salto |
| D4 | Modificar la respuesta | Envolver la respuesta, `Content-Disposition`, limitar tasa, tiempo fijo | Mitiga A1–A3; **no** previene A4–A6 |
| Red | Proxy de egreso, segmentación, autenticación de servicios internos | Afecta a A6 y en parte a A1 (p. 6781) | — |

OWASP distingue dos casos. El **Caso 1** cubre aplicaciones que solo llaman a destinos identificados y confiables: allowlist, y además *"Do not accept complete URLs from the user"*. El **Caso 2** cubre destinos arbitrarios: denylist de rangos especiales con validación de A/AAAA y fijación de la IP, presentada como último recurso. **La consulta de proveedores de una cafetería encaja en el Caso 1**, que es el escenario más defendible.

---

## 2. Análisis del paper (USENIX Security 2024)

### 2.1 Pregunta de investigación

Los autores formulan cuatro preguntas (§2.3, p. 6779):

- **RQ1:** ¿Cuál es el estado del arte de las defensas contra SSRF?
- **RQ2:** ¿Usan los desarrolladores web las mitigaciones de SSR existentes?
- **RQ3:** ¿Usan los desarrolladores mitigaciones de SSR propias (*homegrown*)?
- **RQ4:** ¿Cuántas aplicaciones web son propensas a abusos de SSR?

Las contribuciones declaradas son cuatro (p. 6778): un estudio de uso de mitigaciones open source en PHP, un generador de *Code Property Graph* (CPG) para PHP, la herramienta SURFER y un estudio a gran escala sobre 27.078 proyectos.

### 2.2 Metodología

1. **Revisión sistemática** de fuentes académicas y no académicas, partiendo de Pellegrino et al. (RAID 2016). El resultado es la taxonomía A1–A6 / D1–D4 (Tablas 1 y 2) (§3, pp. 6779–6781).
2. **Encuesta de frameworks y clientes HTTP de PHP**, revisando su documentación (Tabla 3), y **estudio de uso** con `ripgrep` para buscar clientes seguros en el dataset (§3.4–3.5, pp. 6781–6782).
3. **Análisis estático (SURFER)** (§4.1, pp. 6783–6784):
   - Un CPG nuevo construido a partir del **bytecode** del intérprete PHP (AST, CFG, DDG y grafo de llamadas). El CFG se toma del propio intérprete, lo que evita errores de PHPJoern con `exit()`/`die()` y su limitación a PHP 7.1.
   - **Slicing** interprocedural hacia atrás desde **15 sinks** de SSR (funciones nativas, la extensión curl y WordPress) (§5.2, p. 6786).
   - Reconstrucción aproximada de la cadena que llega al sink, marcando superglobales (`$_GET`, `$_POST`, `$_REQUEST`) como fuentes controladas por el usuario.
4. **Análisis manual** de cada flujo (§4.2–4.3, pp. 6784–6785): se descartan *hacking tools*, tests y ejemplos; se separan los flujos trivialmente explotables y los falsos positivos; y se revisan D1–D4 en cada flujo restante.
5. **Dataset:** repositorios PHP de GitHub con 26 o más estrellas, descargados desde el 31/07/2023 (§5.1, pp. 6785–6786).

### 2.3 Hallazgos verificados [Paper]

| # | Hallazgo | Ubicación |
|---|---|---|
| H1 | 30.870 repositorios descargados; 28.325 CPGs generados; **27.078** analizados con éxito por SURFER (107,4 millones de líneas de PHP) | §1 p. 6778; §5.1–5.2 pp. 6785–6786 |
| H2 | 15.308 repositorios (**49,6 %**) contienen al menos un sink de SSR, según una búsqueda textual que los autores llaman sobreaproximación | §5.1 p. 6786; §6.3 p. 6789 |
| H3 | 1.040 aplicaciones con algún flujo hacia un sink; **237 flujos** con entrada del usuario al inicio de la cadena: 158 de aplicaciones, 71 de *hacking tools*, 7 de tests y 1 de ejemplos | §5.3 p. 6786; Fig. 7 |
| H4 | De los 158 flujos de aplicaciones: **39 trivialmente explotables**, 18 falsos positivos y 101 de análisis profundo (en 65 el host era controlable por el atacante; en 36 no) | §5.3 p. 6786; Fig. 7 |
| H5 | Validación de URL (D1): 38 sin validación, 26 con allowlist, 10 con denylist; la implementación más usada son las expresiones regulares; **14 validaciones rotas**; solo 5 usan un parser de URL robusto | Tabla 4 y §5.3, pp. 6786–6787 |
| H6 | **Ninguna defensa DNS**: no se usó resolución ni pinning en ningún flujo (D2) | §5.3 p. 6786; §6 p. 6787 |
| H7 | Configuración (D3): solo 4 candidatos cambian el comportamiento de redirección, y los 4 la deshabilitan. `file_get_contents`, `getimagesize` y `get_headers` aceptan URLs no HTTP(S) por defecto | §5.3 p. 6786; Tabla 5 p. 6787 |
| H8 | Respuesta (D4): 15 flujos devuelven el resultado, 13 de ellos envuelto. Ninguno usa `Content-Disposition`, limitación de tasa ni tiempo fijo | §5.3 p. 6786 |
| H9 | Solo **2 aplicaciones (3 flujos)** implementan una defensa correcta, y **ambas usan allowlist**: una compara el host extraído con `parse_url`; la otra restringe la entrada a una parte fija de la URL mediante una regex | §5.3 p. 6787 |
| H10 | Solo Symfony (`NoPrivateNetworkHttpClient`) y la familia SafeCurl (SafeCurl, SafeURL, plugin HTTPlug) ofrecen defensas. Solo 4 repositorios del dataset usan clientes seguros, de los cuales 3 son de terceros | §3.4–3.5 pp. 6781–6782 |
| H11 | WordPress: `wp_safe_remote_get` siguió una redirección 307 (todas las variantes salvo `_head`) y no fija la IP resuelta, por lo que es vulnerable a DNS rebinding. `esc_url_raw` se documenta como segura para solicitudes HTTP, pero no defiende contra SSRF | §3.4 p. 6782 |
| H12 | Caso LibreX: una allowlist con un parser casero (`explode` + `strrev`) se evade con `http://evil.com:22?.example.org`, lo que da control de esquema, host y puerto (A1, A4) | §6, Fig. 8, p. 6788 |
| H13 | Conclusión de los autores: SSRF es poco frecuente en términos absolutos, pero en el subconjunto de aplicaciones que hacen SSR con entrada del usuario **casi todas son vulnerables** | §8 p. 6790; resumen p. 6777 |

**Inconsistencias internas observadas, transcritas sin corregir:**

- La introducción habla de "141 PHP projects" candidatos y de "only three projects" con mecanismos seguros (p. 6778).
- La §5.3 cuantifica en **flujos** (237 y 158), no en proyectos.
- La §3.5 informa 4 repositorios con clientes seguros, de los cuales 3 son de terceros, y la conclusión dice "only four applications" (p. 6790).

En la exposición citaremos las cifras de la §5.3 y la Fig. 7 e indicaremos la unidad (flujos o aplicaciones).

### 2.4 Limitaciones declaradas por los autores (§6.1, p. 6789) y propias

**Declaradas:**

- Límites inherentes del análisis estático: flujos perdidos (falsos negativos). Los falsos positivos se eliminan con la revisión manual.
- La generación del CPG falla en aplicaciones muy grandes (crecimiento exponencial, *timeouts* de 10 o 40 minutos).
- El CPG se implementó contra PHP 8.2, así que el código heredado se analiza solo parcialmente.
- No se consideran vulnerabilidades de segundo orden.
- Solo se usan sinks comunes; quedan fuera explotaciones exóticas (p. ej., `opendir` vía FTP).

**Identificadas por nosotros:**

- **Generalización:** el estudio cubre solo **PHP** open source en GitHub. No se puede extrapolar directamente a Python, a aplicaciones privadas ni a arquitecturas serverless como la de Vercel.
- Es un estudio estático: no mide la explotabilidad en despliegues reales, que depende de la topología de red (como reconocen en §2.2).
- El modelo de amenaza supone una biblioteca estándar sin errores y considera alcanzables los sinks detrás de autenticación (§3.3, §4.1.3).

### 2.5 Relación con nuestra solución

| Hallazgo del paper | Decisión de diseño para la Fase II |
|---|---|
| H9: las únicas defensas correctas son allowlists | **Mapa cerrado `id_proveedor → destino`**; el cliente nunca envía URLs (OWASP Caso 1) |
| H5, H12: parsers caseros y regex rotas | No parsear URLs del usuario. Las URLs de destino son constantes del servidor; si hiciera falta parsear, se usaría la biblioteca estándar y una discrepancia contaría como rechazo |
| H6, D2: ausencia total de validación DNS | **Resolver simulado** + validación de la IP resuelta contra rangos restringidos (loopback, privados, link-local y metadatos) + **pinning** (una sola resolución) |
| H7, H11: redirecciones seguidas por defecto | **Redirecciones deshabilitadas** (`follow_redirects=False`) y toda respuesta 3xx rechazada. La revalidación de cada salto **no está implementada**: la política nunca permite redirecciones (auditoría G4) |
| H7: esquemas no HTTP | Solo `https` (y `http` únicamente en el entorno de pruebas, si se justifica) |
| H8, D4: respuestas reflejadas | Devolver solo campos estructurados y errores genéricos, sin reflejar el cuerpo ni detalles internos (relevante frente a Blind SSRF y A1) |
| §3.3: defensas de red | Documentar el proxy de egreso y la segmentación como capa complementaria. En el laboratorio se sustituyen por un **transporte simulado** que registra intentos de conexión, sin red real |
| §6, "SSR by accident" | La función de consulta será **explícita y única**; ningún otro componente emitirá solicitudes salientes |

---

## 3. Formulación científica del laboratorio

### 3.1 Problemática

**Contexto de negocio observado.** Las capturas de pantalla de Café Don Bigote (https://cafe-don-bigote.vercel.app/login) muestran los módulos Dashboard, **Proveedores**, **Compras / Lotes**, Producción, **Inventario**, Ventas, Clientes y Reportes. El sistema gestiona café, lotes, pilado, tostado, molienda, inventario, ventas y rentabilidad.

**Extensión experimental propuesta.** Sobre los módulos Proveedores, Compras e Inventario proponemos una funcionalidad *académica e independiente*: que el backend consulte por HTTP los catálogos de proveedores externos, con precio por kilogramo (S/) y disponibilidad en kg de café pergamino y café verde. Si el backend construyera el destino de esa solicitud a partir de datos del cliente, podría emitir solicitudes a destinos no autorizados: servicios internos, metadatos de la nube o terceros. La evidencia empírica del paper muestra que, cuando existe ese patrón, las defensas casi nunca existen o están mal implementadas (H4–H9, H13).

> **Alcance sobre Café Don Bigote:**
> - No disponemos del código fuente.
> - **No se afirma** que la aplicación consulte hoy a proveedores externos ni que presente SSRF. La consulta HTTP de catálogos es una extensión hipotética inspirada en los módulos observados.
> - No nos conectamos a la aplicación desplegada ni hacemos pruebas ofensivas sobre ella.
> - No se usan nombres de clientes, datos comerciales, credenciales ni registros vistos en las capturas. Todos los proveedores, productos, precios y stocks del laboratorio son ficticios.

### 3.2 Pregunta de investigación

¿Puede una política de solicitudes salientes basada en **identificadores cerrados de proveedores**, **validación de la IP resuelta con pinning (modelado)** y **bloqueo o revalidación de redirecciones** conseguir, en los seis escenarios definidos, **cero solicitudes HTTP simuladas a destinos no autorizados**, sin rechazar las consultas legítimas?

### 3.3 Objetivo general

Diseñar, implementar y evaluar en un entorno local aislado una política defensiva contra SSRF para la consulta de proveedores, fundamentada en la taxonomía de Wessels et al. (2024) y en OWASP, y verificada mediante seis pruebas automatizadas reproducibles.

### 3.4 Objetivos específicos

1. **OE1.** Sistematizar los fundamentos de SSRF (HTTP, DNS, redirecciones, directa/ciega, diferencia con CSRF) y las clases de ataque y defensa A1–A6 / D1–D4. *(Fase I, este documento.)*
2. **OE2.** Implementar en `src/secure.py` una política con allowlist de identificadores, validación de esquema, validación de IP resuelta, pinning y control de redirecciones, usando un resolver y un transporte **simulados**.
3. **OE3.** Implementar las seis pruebas SSRF-01 a SSRF-06 en `tests/test_modulo_2.py` con datos ficticios y sin red real.
4. **OE4.** Integrar la política en `src/demo.py` para mostrar la decisión y el motivo de cada escenario sin resultados predefinidos.
5. **OE5.** Registrar los resultados observados en `resultados/pruebas.csv` y las evidencias sanitizadas en `evidencias/`, y contrastarlos con los hallazgos del paper.

### 3.5 Hipótesis

- **H₁ (de trabajo):** con la política protegida activa, en cada escenario SSRF-01 a SSRF-06:
  1. el resultado coincide con el esperado (tabla de §4);
  2. los intentos DNS simulados y las solicitudes HTTP simuladas totales coinciden exactamente con los valores especificados;
  3. **las solicitudes HTTP simuladas a destinos no autorizados son 0**.
- **H₀ (nula):** en al menos un escenario se incumple alguna de las tres condiciones.

Nótese que "bloquear" **no** siempre significa "cero solicitudes". En SSRF-04 la primera solicitud al proveedor autorizado es legítima y se permite; lo que debe ser cero es la solicitud al destino restringido de la redirección. Por eso el indicador central es **solicitudes a destinos no autorizados**, y no el total de solicitudes.

Por tratarse de casos deterministas, la evaluación es una **verificación funcional** (pasa/falla por caso), no una inferencia estadística.

### 3.6 Variables

| Tipo | Variable | Valores / medición |
|---|---|---|
| Independiente | Escenario de entrada | SSRF-01 a SSRF-06 (§4) |
| Independiente *(opcional, comparativa)* | Política aplicada | *ingenua simulada* (sin allowlist ni validación de IP, nunca conectada a la red) vs. *segura*. Se añade solo si el tiempo lo permite, para contrastar con H4/H5 del paper |
| Dependiente | Decisión | `ACEPTAR` / `BLOQUEAR` / `RECHAZAR` |
| Dependiente | Etapa del bloqueo | Identificador · esquema · resolución DNS · IP restringida · redirección |
| Dependiente | **Intentos de resolución DNS simulados** | Entero, contado por `ResolverSimulado.intentos`. Incluye intentos fallidos (nombre inexistente o fallo simulado) |
| Dependiente | **Solicitudes HTTP simuladas totales** | Entero, contado por `TransporteInstrumentado.total`. Toda solicitud que llega al `MockTransport` |
| Dependiente | **Solicitudes HTTP simuladas a destinos no autorizados** | Entero, contado por `TransporteInstrumentado.no_autorizadas`. Solicitudes cuyo host no está clasificado como `PROVEEDOR_AUTORIZADO`; **debe ser 0 en todos los escenarios protegidos** |
| Dependiente | Motivo registrado | Código de motivo genérico, sin filtrar información interna |
| Controlada | Entorno | Python 3.11+, dependencias de `requirements.txt` con versiones fijadas al ejecutar, sin red real, resolver determinista, dominios reservados `.test`/`.example`, IPs de documentación o de rangos privados solo como datos |

### 3.7 Metodología experimental

1. **Diseño:** experimento controlado, determinista, sobre un entorno local aislado.
2. **Aislamiento** (implementado en la Fase II):
   - `ResolverSimulado` consulta solo una tabla de nombres `.example`.
   - `TransporteInstrumentado` es un `httpx.MockTransport` que responde desde una tabla de rutas local, sin *fallback* real.
   - En pytest, `tests/conftest.py` bloquea `socket.connect`, `create_connection`, `getaddrinfo` y `gethostbyname`.
   - No se construye un proxy abierto: los hosts desconocidos reciben un 404 local y nunca se reenvían.
3. **Instrumentación:** se registran por separado los **intentos DNS simulados**, las **solicitudes HTTP simuladas totales** y las **solicitudes HTTP simuladas a destinos no autorizados** (además de las restringidas), con un historial de eventos por escenario y reinicio entre experimentos (`EntornoExperimental.iniciar`).
4. **Pinning (aclaración):** en las fases siguientes, el pinning se representará como una **propiedad del modelo simulado**. La política resolverá una sola vez, validará la IP devuelta por el resolver simulado y emitirá la solicitud asociada a esa resolución, sin volver a resolver. **No es una garantía sobre conexiones TCP/TLS reales**: `MockTransport` no abre sockets, así que el laboratorio no puede demostrar que una pila de red real use la IP fijada.
5. **Redirecciones:** verificado en la Fase II que httpx 0.29.0 tiene `follow_redirects=False` por defecto. El entorno lo fija además de forma explícita.
6. **Procedimiento:**
   1. Fijar las versiones instaladas.
   2. Ejecutar `python -m pytest -v 02-ssrf/tests`.
   3. Guardar la salida sanitizada en `evidencias/`.
   4. Volcar el resultado observado en `resultados/pruebas.csv`.
   5. Si hay fallos, registrarlos como tales.
7. **Criterios de aceptación** (por escenario):
   - Resultado observado = resultado esperado.
   - Intentos DNS observados = DNS especificado.
   - Solicitudes HTTP totales observadas = HTTP especificado.
   - **Solicitudes a destinos no autorizados = 0.**
   - H₁ se sostiene solo si los seis escenarios cumplen las cuatro condiciones.
8. **Validación cualitativa:** ejecutar un laboratorio SSRF de PortSwigger (entorno autorizado). Documentar qué técnica se observó y qué control de nuestra política la neutralizaría, sin trasladar esas técnicas a sistemas reales.
9. **Amenazas a la validez:**
   - La simulación no reproduce la pila de red ni el comportamiento exacto del cliente HTTP.
   - Seis casos no cubren todas las codificaciones de IP ni todos los vectores de confusión de parser.
   - Las defensas de red (egreso, segmentación) solo se documentan; no se evalúan.

---

## 4. Seis escenarios experimentales del módulo

Los identificadores coinciden con `README.md`, `tests/test_modulo_2.py` y `resultados/pruebas.csv`. Esta sección es la **especificación** (valores esperados, fijados antes de ejecutar). Los resultados observados de la Fase V están en §6.

### 4.1 Especificación definitiva (política protegida)

| Escenario | DNS (intentos) | HTTP (total) | HTTP a no autorizados | Resultado |
|---|---:|---:|---:|---|
| SSRF-01 | 1 | 1 | 0 | Aceptado |
| SSRF-02 | 0 | 0 | 0 | Bloqueado |
| SSRF-03 | 1 | 0 | 0 | Bloqueado |
| SSRF-04 | 1 | 1 | 0 | Redirección bloqueada |
| SSRF-05 | 1 intento | 0 | 0 | Rechazado |
| SSRF-06 | 1 | 1 | 0 | Aceptado |

En SSRF-04 se permite la primera solicitud simulada al proveedor autorizado, pero **ninguna** al destino restringido de la redirección. En todos los escenarios protegidos, las solicitudes a destinos no autorizados deben ser **cero**.

### 4.2 Detalle y correspondencia con el entorno simulado (Fase II)

| ID | Escenario | Entrada en el entorno simulado | Control que se verifica | Paper |
|---|---|---|---|---|
| **SSRF-01** | Identificador autorizado | `PRV-A` → `proveedor-a.example` (192.0.2.10, `PROVEEDOR_AUTORIZADO`) → catálogo de café pergamino, `200` | Allowlist (D1) + validación de IP resuelta (D2) | H9 |
| **SSRF-02** | Identificador desconocido | Identificador inexistente, o URL completa enviada por el cliente | Allowlist cerrada; se rechaza **antes de resolver** (OWASP Caso 1) | H5, H12 |
| **SSRF-03** | Destino ficticio restringido | Destino que el resolver simulado devuelve como `admin-interno.example` (10.20.30.40, `RECURSO_RESTRINGIDO`) | Validación de la IP resuelta; una sola resolución (pinning modelado) | H6, H11 |
| **SSRF-04** | Redirección no permitida simulada | `PRV-C` → `proveedor-c.example` responde `302` con `Location: http://admin-interno.example/admin/config` | Redirecciones no seguidas automáticamente; el 3xx se rechaza sin resolver ni solicitar el destino de `Location` (D3) | H7, H11 |
| **SSRF-05** | Fallo de resolución simulado | `dns-inestable.example` → `FalloResolucionError` (1 intento registrado) | *Fail-closed* con error genérico, sin detalles internos (D4 frente a A1/Blind) | H8 |
| **SSRF-06** | Servicio legítimo tras mitigación | Con todos los controles activos, `PRV-B` → `proveedor-b.example` (198.51.100.20) → catálogo de café verde, `200` | Ausencia de falsos positivos: la mitigación no rompe la funcionalidad | §6.3 |

**Pinning:** se modela como propiedad del entorno simulado (una sola resolución por consulta y solicitud ligada a la IP validada). No es una garantía sobre conexiones TCP/TLS reales (§3.7, paso 4).

---

## 5. Diferenciación de resultados

| | Paper (Wessels et al., 2024) | Nuestro laboratorio |
|---|---|---|
| Naturaleza | Medición empírica a gran escala sobre código real (PHP, GitHub) | Verificación funcional de una política propia sobre datos ficticios (Python, local) |
| Estado | Publicado y revisado por pares | Ejecutado en la Fase V (12/12/2026): 6/6 experimentos cumplen; ver §6 |
| Qué demuestra | Prevalencia de SSRF y fallos de defensas reales | Que *nuestra* implementación cumple *nuestros* seis casos |
| Qué **no** demuestra | Explotabilidad en un despliegue concreto; nada sobre Python ni sobre Café Don Bigote | Seguridad general frente a todos los vectores; nada sobre la aplicación desplegada |

---

## 6. Resultados experimentales (Fase V)

> Esta sección contiene **nuestros** resultados, medidos el 12/12/2026 sobre el entorno simulado. Ningún dato procede del paper. Las fuentes son `evidencias/resultados_ssrf.csv`, `evidencias/resultados_ssrf.json` y `evidencias/fase_05_pytest.txt`, generados por `src/experiments.py`.

### 6.1 Diseño experimental

- **Tipo:** experimento controlado y determinista. Cada experimento oficial se ejecuta en un `EntornoExperimental` nuevo, con resolver y transporte simulados y sin red real.
- **Tratamiento:** la política defensiva `consultar_proveedor_seguro` (Fase IV).
- **Condición de referencia:** el flujo sin política de la Fase III (`ejecutar_escenario`), usado **solo** en las comparaciones de entrada equivalente (§6.4).
- **Unidades experimentales:** seis casos oficiales:
  - **legítimos:** SSRF-01 y SSRF-06;
  - **indebidos:** SSRF-02, SSRF-03 y SSRF-04;
  - **fallo operativo:** SSRF-05.
- **Oráculo:** valores esperados fijados de antemano en §4.1. Las pruebas `tests/test_modulo_2.py` los repiten de forma literal para no depender del registro de `experiments.py`.

### 6.2 Variables medidas

| Variable | Fuente de la medición |
|---|---|
| Decisión y control responsable | `ResultadoSeguro.decision` y `.control` |
| Código HTTP observado | Respuesta del `MockTransport` (puede diferir de la decisión, como en el 302 de SSRF-04) |
| Intentos DNS simulados | `ResolverSimulado.intentos`, incluidos los fallidos |
| Solicitudes HTTP simuladas totales | `TransporteInstrumentado.total` |
| Solicitudes a destinos no autorizados | `TransporteInstrumentado.no_autorizadas`; con pinning modelado se clasifica por la IP fijada |
| Catálogo | Tipo de café de los productos validados, o ausencia de catálogo |
| Coherencia | Número de eventos registrados igual a los contadores |

### 6.3 Seis experimentos: esperado frente a observado

| ID | Entrada | DNS (config.) | Decisión esperada → observada | Control | HTTP | DNS esp./obs. | HTTP esp./obs. | No aut. esp./obs. | Catálogo | Cumple |
|---|---|---|---|---|---:|---:|---:|---:|---|---|
| SSRF-01 | `PRV-A` | estándar | aceptada → aceptada | validacion_respuesta | 200 | 1 / 1 | 1 / 1 | 0 / 0 | pergamino | Sí |
| SSRF-02 | `PRV-Z` | estándar | identificador_no_autorizado → idem | allowlist_identificadores | — | 0 / 0 | 0 / 0 | 0 / 0 | — | Sí |
| SSRF-03 | `PRV-A` | resolución restringida | resolucion_restringida → idem | clasificacion_destino | — | 1 / 1 | 0 / 0 | 0 / 0 | — | Sí |
| SSRF-04 | `PRV-C` | estándar | redireccion_bloqueada → idem | control_redirecciones | 302 | 1 / 1 | 1 / 1 | 0 / 0 | — | Sí |
| SSRF-05 | `PRV-D` | estándar | fallo_dns → idem | fail_closed_dns | — | 1 / 1 | 0 / 0 | 0 / 0 | — | Sí |
| SSRF-06 | `PRV-B` | estándar | aceptada → aceptada | validacion_respuesta | 200 | 1 / 1 | 1 / 1 | 0 / 0 | verde | Sí |

En SSRF-02 se comprobó además que `None`, `7`, `b"PRV-A"`, una URL del panel interno y `" PRV-A"` también se rechazan sin DNS ni HTTP.

### 6.4 Comparaciones válidas (misma entrada y DNS estándar)

| Comparación | Sin política (Fase III) | No aut. | Con política (Fase IV) | No aut. | Control |
|---|---|---:|---|---:|---|
| Registro alterado `PRV-X` | SIM-03: respuesta_obtenida (HTTP 200) | **1** | Política con `PRV-X`: identificador_no_autorizado | **0** | allowlist_identificadores |
| Proveedor A legítimo | SIM-01: respuesta_obtenida | 0 | SSRF-01: aceptada | 0 | validacion_respuesta |
| Redirección `PRV-C` | SIM-04: redireccion_no_seguida | 0 | SSRF-04: redireccion_bloqueada | 0 | control_redirecciones |
| Fallo DNS `PRV-D` | SIM-05: error_dns | 0 | SSRF-05: fallo_dns | 0 | fail_closed_dns |
| Proveedor B legítimo | SIM-02: respuesta_obtenida | 0 | SSRF-06: aceptada | 0 | validacion_respuesta |

Precauciones de interpretación:

- La comparación `PRV-X` es **distinta de SSRF-03**. `PRV-X` es un identificador fuera de la allowlist, mientras que SSRF-03 es un proveedor permitido con DNS manipulado.
- **SSRF-03 no tiene par medible en la Fase III.** El flujo sin política no fija la IP resuelta, así que el transporte lo clasificaría por nombre de host y la medición no sería equivalente.
- **SIM-04 no constituye una explotación.** httpx no siguió el 302; el riesgo solo se explicó. La diferencia con SSRF-04 es la *decisión* (registrar frente a bloquear explícitamente), no el número de solicitudes no autorizadas.

### 6.5 Indicadores (calculados por `resumir`)

| Indicador | Valor | Definición |
|---|---|---|
| Experimentos oficiales | 6 | — |
| Cumplen todos los criterios / fallidos | 6 / 0 | 8 criterios por experimento |
| **Tasa de cumplimiento experimental** | **100 %** (6/6) | Coincidencia esperado = observado; **no** mide protección universal |
| Intentos DNS totales | 5 | SSRF-02 no resuelve |
| Solicitudes HTTP totales | 3 | SSRF-01, 04 y 06 |
| Solicitudes no autorizadas (protegido) | 0 | — |
| **Tasa de aceptación de operaciones legítimas** | **100 %** (2/2) | SSRF-01 y SSRF-06 |
| Operaciones indebidas bloqueadas | 3/3 | SSRF-02, 03 y 04, con 0 solicitudes no autorizadas |
| Fallos operativos controlados | 1/1 | SSRF-05; es un fallo de disponibilidad, **no** un ataque bloqueado |
| **Reducción de solicitudes no autorizadas** (comparaciones equivalentes) | 1 → 0 (100 %) | Procede solo del par `PRV-X`; los demás pares tenían 0 en ambas condiciones |

Las pruebas automatizadas del módulo (135 en la Fase V; 196 tras la auditoría G4) **no** son ataques. Son verificaciones de infraestructura, escenarios, política, interfaz, regresiones y sensibilidad. Los experimentos oficiales son 6.

### 6.6 Evaluación de la hipótesis

Las condiciones de H₁ (§3.5) se cumplen en los seis experimentos:

1. El resultado coincide con el esperado.
2. Los intentos DNS y las solicitudes HTTP totales coinciden exactamente con la especificación.
3. Las solicitudes a destinos no autorizados son 0.

**Se rechaza H₀ para este conjunto de casos.**

Es una verificación funcional de seis casos deterministas, no una inferencia estadística. El resultado no se generaliza a vectores no modelados.

### 6.7 Sensibilidad de las pruebas (mutación manual, Fase IV)

- Desactivar `validar_resolucion` en `secure.py` hizo fallar 4 pruebas.
- Desactivar el control de redirecciones hizo fallar 2.
- En ambos casos el código se restauró y su hash se verificó.

La mutación reveló además un **defecto de medición**: el transporte clasificaba por nombre de host aunque la solicitud llevara una IP fijada. Se corrigió para clasificar por la IP fijada y se añadió la prueba de regresión `test_10c`.

**Fase G4 (automatizada, `tests/test_auditoria_ssrf.py`).** Cada control se sustituye con `monkeypatch`, solo dentro de la prueba, y se comprueba qué experimento deja de cumplir:

| Mutación | Efecto observado [Lab] |
|---|---|
| Allowlist que acepta cualquier identificador | SSRF-02 falla en decisión, control, DNS y HTTP |
| `validar_resolucion` desactivada | SSRF-03 falla y registra **1** solicitud no autorizada |
| Cliente con `follow_redirects=True` | SSRF-04 falla; el pinning modelado detiene el segundo salto (0 no autorizadas) |
| Evento HTTP sin IP fijada | SSRF-01 falla por `pinning_modelado` |
| Contadores falsos | SSRF-01 falla en DNS, HTTP y `eventos_coherentes` |
| `ip_en_rango_prohibido` desactivada | **Ningún oficial falla**: la capa de rango IP solo la ejercen los casos complementarios |

Ejecutadas contra el código original (`HEAD`), fallan las 16 regresiones nuevas (8 de IPv6, 3 de transporte y 5 de catálogo inválido) y pasan las otras 21 pruebas del archivo. El detalle está en §8.2.

### 6.8 Relación con Wessels et al. (2024)

| Hallazgo del paper (§2.3) | Observación en nuestro laboratorio |
|---|---|
| H4/H5: flujos sin validación trivialmente explotables | SIM-03 (sin política) alcanzó el recurso restringido con HTTP 200 |
| H9: las defensas correctas encontradas eran allowlists | La allowlist detuvo `PRV-X` y SSRF-02 antes de DNS |
| H6: ninguna aplicación validaba DNS | La validación de la resolución detuvo SSRF-03 con 1 DNS y 0 HTTP |
| H7/H11: redirecciones seguidas por defecto | SSRF-04 se bloqueó tras el 302 sin resolver ni solicitar el destino |

Estas correspondencias son **ilustrativas**. El paper mide prevalencia en 27.078 proyectos PHP reales; nosotros verificamos una política propia en seis casos simulados en Python. Nuestros resultados no confirman ni refutan las cifras del paper.

### 6.9 Amenazas a la validez

- **Interna:** el oráculo y la implementación los escribió el mismo autor. Se mitiga con valores esperados fijados antes en §4.1, repetidos de forma literal en las pruebas, y con la prueba de mutación.
- **De constructo:** "no autorizado" se define por la clasificación de `TABLA_DNS`, no por una topología de red real.
- **Externa:** solo una consulta GET de catálogo y una IP restringida en los experimentos oficiales. Las variantes IPv6 (`::ffff:`, `::`, NAT64 y 6to4) se prueban solo como casos complementarios (G4). No hay rebinding con varias respuestas, porque el resolver devuelve una sola IP por nombre. Además es Python/httpx, no PHP como en el paper.
- **De conclusión:** seis casos deterministas; la tasa del 100 % es de cumplimiento de la especificación, no una probabilidad de protección.

### 6.10 Limitaciones

- El **pinning es modelado**: una sola resolución, una `ResolucionValidada` adjunta a la solicitud y un transporte que rechaza otro host. **No equivale** al pinning real de conexiones TCP/TLS; `MockTransport` no abre sockets.
- Las defensas de red (egreso, segmentación, autenticación interna) solo se documentan; no se evalúan.
- No se afirma nada sobre Café Don Bigote: la consulta de proveedores es una extensión hipotética con datos ficticios.
- Auditoría G4:
  - El resolver simulado devuelve **una** IP por nombre, así que la regla de OWASP de validar *todos* los registros A/AAAA no se ejercita.
  - Quedan fuera de `RANGOS_PROHIBIDOS` 100.64.0.0/10, multicast, 255.255.255.255 y fec0::/10.
  - No hay límite de tamaño de la respuesta: un catálogo de 5 MB se aceptó en la sonda.
  - El *timeout* de 2 s del cliente no se ejercita con tiempo real; los fallos de transporte se simulan lanzando la excepción.

### 6.11 Conclusiones

1. Sin política de destinos, un registro de proveedor alterado bastó para que el servidor solicitara un recurso interno ficticio (SIM-03), con respuesta HTTP 200. **El éxito HTTP no implica autorización.**
2. La política de cuatro capas cumplió los seis experimentos oficiales: allowlist, validación de configuración, validación de la resolución con pinning modelado y rechazo de redirecciones. Hubo 0 solicitudes no autorizadas y se conservaron las 2 operaciones legítimas.
3. Las capas son complementarias: cada experimento indebido lo detuvo un control distinto (allowlist, DNS, redirecciones).
4. El resultado sustenta H₁ en el modelo, pero no constituye una solución universal contra SSRF. En producción harían falta segmentación, políticas de egreso, conexión verificada a la IP con TLS correcto y autenticación de servicios internos.

---

## 8. Auditoría técnica y científica (Fase G4)

### 8.1 Verificación de fuentes

| Fuente | Cómo se verificó | Resultado |
|---|---|---|
| Wessels et al. (2024) | Texto extraído del PDF oficial de USENIX con la biblioteca estándar; búsqueda de cada cifra de §2 | **20/20 afirmaciones confirmadas**. Ejemplos: 30.870 / 28.325 / 27.078 repositorios; 15.308 (49,6 %); 237 → 158/71/7/1; 39/18/101 (65/36); Tabla 4 con 38/26/10 y 14 rotas; ningún uso de resolución o pinning DNS; 4 candidatos que deshabilitan redirecciones; 2 apps (3 flujos) con allowlist; 15 sinks (Apéndice 8.1); timeouts de 10 y 40 min; "only four applications" (§8). Se mantienen las inconsistencias internas señaladas en §2.3 |
| OWASP SSRF Prevention Cheat Sheet | Consulta directa | Citas de §1 confirmadas. Se corrigió la cita sobre redirecciones (estaba truncada). Su tabla de denegación incluye `::ffff:0:0/96`, `64:ff9b::/96` y `64:ff9b:1::/48`, y advierte que `::ffff:169.254.169.254` alcanza el mismo host |
| MITRE CWE-918 | Consulta directa | Descripción literal, abstracción *Base*, ChildOf CWE-441 y CWE-610, Top 25 de 2021 a 2025 |
| PortSwigger (SSRF y Blind SSRF) | Consulta directa | Las cuatro citas y los dos ejemplos de URL coinciden |
| Jabiyev et al. (SAC '21) | Crossref y Semantic Scholar; la página de ACM respondió 403 | Solo se verificaron los metadatos y el resumen (§8.3) |

### 8.2 Defectos encontrados y corregidos [Lab]

Los tres defectos se reprodujeron antes de modificar el código, con la sonda de la evidencia `fase_g4_pytest.txt`.

| # | Defecto | Reproducción | Corrección mínima |
|---|---|---|---|
| 1 | `ip_en_rango_prohibido` no reconocía IPv4 dentro de IPv6 | Con una clasificación errónea del DNS, `::ffff:127.0.0.1`, `::ffff:10.20.30.40`, `::ffff:169.254.169.254` y `::` resultaban **aceptadas, con 1 solicitud HTTP emitida** | Se evalúan la forma `ipv4_mapped` y la `sixtofour`, y se añaden `::/128` y NAT64 (`secure.py`) |
| 2 | Un *timeout* o un error de conexión se atribuían a `pinning_modelado` | `ReadTimeout` → `respuesta_inesperada / pinning_modelado` | Nuevo control `fail_closed_transporte` con decisión `servicio_no_disponible` (`secure.py`, `models.py`, `presentacion.py`) |
| 3 | Se aceptaba un catálogo con precio NaN, infinito, cero o negativo, o con stock negativo | `aceptada` con precio `nan` | `Producto.from_dict` exige valores finitos, precio > 0 y stock ≥ 0 (`models.py`) |

Los seis experimentos oficiales y sus evidencias no cambiaron: el CSV regenerado es idéntico y en el JSON solo cambia la marca de tiempo.

### 8.3 Paper complementario

**B. Jabiyev, O. Mirzaei, A. Kharraz y E. Kirda**, "Preventing server-side request forgery attacks", *Proceedings of the 36th Annual ACM Symposium on Applied Computing (SAC '21)*, ACM, 2021, pp. 1626–1635. DOI: https://doi.org/10.1145/3412841.3442036.

[Paper, solo el resumen verificado]
- Analizan más de 60 reportes de vulnerabilidades SSRF y concluyen que la conciencia de los desarrolladores es limitada.
- Las defensas suelen tener fallos, e incluso las correctas presentan limitaciones de seguridad y funcionalidad.
- Proponen un prototipo que extiende un *reverse proxy* para proteger servicios internos, y afirman prevenir los ataques sobre aplicaciones vulnerables desplegadas "with almost no loss of performance".

**Pendiente:** el texto completo no es de acceso abierto (ACM 403). No citamos su metodología detallada, cifras de evaluación ni páginas internas hasta disponer del PDF.

[Interpretación] Es una defensa de **capa de red/proxy**, complementaria a nuestra política de aplicación. Corresponde a las "defensas de red" de Wessels §3.3, que en nuestro laboratorio solo se documentan.

### 8.4 Matriz de trazabilidad

| Hallazgo o norma | Problema | Contramedida | Función implementada | Prueba | Evidencia | Limitación |
|---|---|---|---|---|---|---|
| [Paper] H9: las únicas defensas correctas eran allowlists (p. 6787) | Destino controlado por el usuario | Allowlist de identificadores; el cliente nunca envía URLs [Normativa: OWASP Caso 1] | `validar_identificador` ([secure.py:95](../src/secure.py#L95)), `POLITICA_PROVEEDORES` (l. 72) | `test_ssrf_02`, `test_04`, `test_g4_07` | SSRF-02: 0 DNS y 0 HTTP | Solo para destinos conocidos de antemano |
| [Paper] H5/H12: parsers caseros y regex rotas (Tabla 4, Fig. 8) | Confusión de parser | Destino fijo del servidor y validación con `httpx.URL`; una discrepancia es rechazo [Normativa: OWASP] | `validar_configuracion` (l. 104) | `test_06`, `test_07` | Pruebas de configuración | Protege configuraciones, no URLs libres |
| [Paper] H6: ningún flujo validaba DNS (§5.3) | El nombre permitido resuelve a una IP interna | Validar la clasificación y el rango de la IP resuelta | `validar_resolucion` (l. 138), `ip_en_rango_prohibido` (l. 127) | `test_ssrf_03`, `test_09b`, `test_g4_01`, `test_g4_08` | SSRF-03: 1 DNS, 0 HTTP | Una IP por nombre; los rangos listados en §6.10 quedan fuera |
| [Normativa] OWASP: IPv4-mapped y NAT64 en la denegación | La IPv4 interna se oculta en IPv6 | Desempaquetar la IPv4 embebida (G4) | `ip_en_rango_prohibido` (l. 127) | `test_g4_01`, `test_g4_02` | `g4_probe_antes/despues` en `fase_g4_pytest.txt` | Ningún oficial ejerce esta capa (`test_g4_09`) |
| [Paper] D2: DNS rebinding y pinning (pp. 6781–6782) | TOCTOU entre la validación y la conexión | Una sola resolución y solicitud asociada a la IP validada | `ResolucionValidada`, comprobación del transporte ([mock_services.py:110](../src/mock_services.py#L110)), `secure.py:234` | `test_10`, `test_11`, `test_g4_11` | `ip_fijada` en las trazas | **Pinning modelado**: sin TCP/TLS real |
| [Paper] H7/H11 y Tabla 2: redirecciones (pp. 6780–6782) | Un destino permitido redirige a uno interno | `follow_redirects=False` y rechazo de todo 3xx | `secure.py:241`, `mock_services.py:163` | `test_ssrf_04`, `test_12`, `test_g4_05`, `test_g4_10` | SSRF-04: 1 HTTP (302), 0 no autorizadas | Sin revalidación por salto: la redirección nunca se permite |
| [Paper] D4 y Blind SSRF | Filtrar detalles internos | Mensajes genéricos y *fail-closed* | `MENSAJES_USUARIO`, `secure.py:203` y `229` | `test_13`, `test_ssrf_05`, `test_g4_03` | SSRF-05: 1 DNS, 0 HTTP | Sin límites de tasa ni de tamaño de respuesta |
| [Interpretación] Validación de la respuesta | Datos de un proveedor que no corresponden o son absurdos | Esquema de catálogo, proveedor coincidente y valores finitos | `Catalogo.from_dict`, `Producto.from_dict`, `secure.py:252–259` | `test_14`, `test_g4_04` | Pruebas de catálogo | Sin límite de tamaño de respuesta |

**Lectura correcta [Interpretación]:** la matriz relaciona hallazgos con decisiones de diseño. Nuestros seis escenarios **no confirman estadísticamente** los resultados del paper. Los medimos en PHP de código abierto a escala (27.078 repositorios) frente a una política propia en Python sobre seis casos deterministas.

---

## 7. Plantilla original (resumen)

- **Referencia y enlace:** §0.
- **Pregunta de investigación:** §2.1 (RQ1–RQ4 del paper) y §3.2 (la nuestra).
- **Metodología:** §2.2 (paper) y §3.7 (nuestra).
- **Hallazgos (página/sección):** §2.3, H1–H13.
- **Limitaciones:** §2.4.
- **Relación con nuestra solución:** §2.5 y §4.
