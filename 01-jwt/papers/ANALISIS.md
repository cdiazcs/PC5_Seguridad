# Análisis científico — JWT Attacks

**Responsable:** Enoc Rosales · **Módulo:** 01-jwt · **Grupo 12 — UNI** · Fortalecido en la Fase G2 (12/12/2026)

> **Convención.** **[Paper]** marca un resultado publicado por Yang et al. (2026), con su página en el PDF oficial de NDSS. **[Lab]** marca un resultado medido por nosotros en el laboratorio local. Los resultados de una fuente nunca se presentan como si fueran de la otra.

## 1. Fuentes

- **Paper principal [1].** J. Yang, E. Wang, J. Chen, Q. Wang, Y. Zhang, H. Duan, W. Xie y B. Wang, "Token Time Bomb: Evaluating JWT Implementations for Vulnerability Discovery", *Network and Distributed System Security (NDSS) Symposium 2026*, San Diego, CA, USA, 23–27 de febrero de 2026. ISBN 979-8-9919276-8-0. DOI: [10.14722/ndss.2026.240697](https://dx.doi.org/10.14722/ndss.2026.240697).
  - Afiliaciones: Tsinghua University y National University of Defense Technology. J. Yang y E. Wang contribuyeron por igual (p. 1).
  - Verificado en la [página oficial](https://www.ndss-symposium.org/ndss-paper/token-time-bomb-evaluating-jwt-implementations-for-vulnerability-discovery/) y en el PDF oficial (18 páginas), leído el 12/12/2026. El DOI resuelve al PDF alojado por NDSS.
- **Referencias normativas** (verificadas en sus páginas oficiales):
  - IETF, [RFC 7519 — JSON Web Token](https://www.rfc-editor.org/rfc/rfc7519.html), M. Jones, J. Bradley y N. Sakimura, mayo de 2015.
  - IETF, [RFC 7518 — JSON Web Algorithms](https://www.rfc-editor.org/rfc/rfc7518.html), M. Jones, mayo de 2015.
  - IETF, [RFC 8725 — JWT Best Current Practices (BCP 225)](https://www.rfc-editor.org/rfc/rfc8725.html), Y. Sheffer, D. Hardt y M. Jones, febrero de 2020.
  - OWASP, [JSON Web Token Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_Cheat_Sheet.html).

## 2. Problemática

Un JWT firmado (JWS) se compone de tres partes: `header.payload.signature`. El payload está codificado en Base64URL, **no cifrado**: cualquiera puede leerlo y escribirlo. Solo la verificación de la firma, con una clave y un algoritmo que **decide el servidor**, prueba que el contenido no fue alterado. Los ataques JWT explotan los validadores que:
- confían en datos del propio token, como el algoritmo de la cabecera `alg`;
- aceptan formas no previstas;
- olvidan validar claims;
- confunden "token válido" con "acceso a todo".

- **[Paper]** Las implementaciones JWT han introducido vulnerabilidades *"such as signature verification bypass, token spoofing, and denial-of-service attacks"*, y *"there is a lack of systematic study for JWT implementations"* (p. 1, Resumen). Los métodos existentes *"rely on manual, ad hoc approaches"* (p. 1, §I).
- **[Paper]** Modelo de amenaza: un atacante remoto con acceso de caja negra que puede enviar JWT con estructura arbitraria y observar las respuestas (p. 3, §III-A).

## 3. Preguntas de investigación del paper

**[Paper]** (p. 1, §I; p. 3, §III-B):
- **RQ1:** ¿Cómo generar JWT que disparen sistemáticamente vulnerabilidades en las implementaciones?
- **RQ2:** ¿Cómo detectar automáticamente las vulnerabilidades JWT?
- **RQ3:** ¿Qué prevalencia tienen las vulnerabilidades en las implementaciones JWT reales?

**Pregunta propia del laboratorio:** ¿un validador en Python con PyJWT, configurado con una política del servidor (algoritmo fijo, cabecera y claims estrictos, y autorización separada), rechaza los seis escenarios oficiales por el **control correcto**, sin aceptar entradas fuera de la política?

## 4. Metodología del paper

**[Paper]**
- **JWTeemo** es un *fuzzer* basado en gramática (p. 4, §IV-A).
- **FBNF** (*Function-extended BNF*) extiende ABNF con las construcciones `FUNC` e `IF`. Con ellas modela operaciones como la firma HMAC/RSA y dependencias de contexto, por ejemplo que la firma depende del `alg` (p. 3, §III-B; p. 4, Listing 1).
- La generación se guía con **MCTS/UCT-Rand**: un camino se considera exitoso si más del 50 % de las implementaciones acepta el token (p. 7, Ec. 3).
- La detección usa dos mecanismos (p. 4, §III-B, RQ2; p. 7, Ec. 1–2):
  - un **analizador diferencial entre bibliotecas**: la misma entrada debería producir el mismo veredicto en todas;
  - un **detector de consumo de recursos**: un umbral μ + kσ sobre CPU y memoria.
- **Conjunto de datos:** las bibliotecas con ≥ 100 estrellas listadas en jwt.io para los 16 lenguajes principales de TIOBE. En total, **43 bibliotecas en 10 lenguajes** (p. 7, §V-A; Tabla IV, p. 16). Incluye **PyJWT 2.8.0** (Tabla IV, p. 16).
- **Entorno:** un servidor Ubuntu de 32 núcleos y 512 GB, con un *harness* por biblioteca (p. 7, §V-A). Las pruebas se hicieron en servidores locales, sin interferir con sitios reales (p. 14, §IX).

## 5. Resultados científicos (del paper, no nuestros)

**[Paper]** (p. 7, §V-B; Tabla I, p. 8):
- **Volumen del análisis:**
  - 100.000 JWT generados.
  - 9.383 provocaron inconsistencias, que se agruparon en 442 casos distintos.
  - 1.804 diferencias observables entre pares de implementaciones.
- **Hallazgos:** 31 vulnerabilidades nuevas en 17 bibliotecas (p. 1, §I), de las que 20 recibieron CVE (p. 2):

| Categoría | Casos | Efecto |
|---|---|---|
| Sign/Encryption Confusion | 2 | Falsificación de tokens |
| Algorithm Confusion | 2 | Falsificación de tokens |
| JWT Format Confusion (JWS en formato JSON) | 4 | Falsificación de tokens |
| Billion Hashes Attack (`p2c` en PBES2) | 10 | Denegación de servicio |
| Compression DoS (`zip`) | 13 | Denegación de servicio |

- El 71,9 % de las implementaciones con PBES2 presentó *Billion Hashes*, y el 86,7 % de las que soportan JWE presentó fallos de compresión (p. 7).
- **Confusión de algoritmos [Paper]:** el atacante cambia `alg` a HS256 y firma con la clave pública como secreto HMAC. Las implementaciones vulnerables *"select the HMAC algorithm based on the alg claim in the Header"* (p. 9, Fig. 5b).
- **Verificación de claims [Paper]:** 20 implementaciones comprueban `exp` automáticamente tras verificar la firma; las demás no lo hacen o solo ofrecen una interfaz que no se invoca. El paper lo considera un riesgo potencial (p. 9, "Different Claims Checker").
- **Casos reales [Paper]:**
  - Elusión de autenticación en Kubernetes por *JWT Format Confusion* (pp. 11–12, Caso 1).
  - El mismo patrón en OpenShift Telemeter, con CVE-2024-5037 (p. 12).
  - Denegación de servicio en Apache James, que descomprimía el payload antes de verificarlo (pp. 12–13, Caso 2).
- **Comparación [Paper]:** JWT Tool y JWT Editor solo detectaron *Algorithm Confusion* (p. 11, §V-D; Tabla III, p. 12).
- **Falsos positivos [Paper]:** 635 de las 1.804 diferencias (35,1 %) se debían a diferencias de soporte entre bibliotecas, no a fallos de seguridad (p. 9).
- **Causas raíz [Paper]** (p. 13, §VI-A):
  1. uso incorrecto de algoritmos y claves;
  2. implementación no estricta de la especificación (JWS en JSON, `zip` en JWS);
  3. falta de advertencias en la especificación.

  El paper añade que RFC 8725 *"is not actively maintained and has become outdated"*.
- **Sobre PyJWT [Paper]:** se evaluó la versión 2.8.0 (Tabla IV, p. 16) y **no aparece** en la Tabla I de vulnerabilidades (p. 8). Esto no prueba que sea invulnerable: solo que JWTeemo no le atribuyó ningún hallazgo en ese estudio. Nuestro laboratorio usa PyJWT 2.15.1, que es otra versión.

## 6. Limitaciones del paper

**[Paper]** (p. 13, §VI-C):
- Decidir si una discrepancia es una vulnerabilidad sigue requiriendo análisis manual.
- Las diferencias funcionales entre bibliotecas (algoritmos y soporte JWS/JWE) generan falsos positivos.
- Como trabajo futuro, los autores proponen usar LLM para agrupar las discrepancias.

**Limitaciones de nuestra interpretación:**
- El estudio evalúa bibliotecas, no aplicaciones concretas, y no dice nada sobre Café Don Bigote.
- Los porcentajes del paper no se pueden extrapolar a nuestro validador.

## 7. Relación con JWT y con nuestro código

| Hallazgo o norma | Decisión en `01-jwt/src/secure.py` | Verificación [Lab] |
|---|---|---|
| Confusión de algoritmos: el `alg` del token elige el algoritmo (Paper, p. 9). RFC 8725 §3.1: *"Libraries MUST enable the caller to specify a supported set of algorithms"* | `ALGORITMOS_PERMITIDOS = ("HS256",)` lo define el servidor. `_verificar_cabecera` solo **compara** `alg` con esa lista, y `jwt.decode(algorithms=[...])` nunca lee el algoritmo del token | JWT-06; `test_16_algoritmo_rechazado` (HS512, HS384, none); `test_16c` (cabecera falsificada) |
| RFC 7518 §3.6: *"Implementations MUST NOT accept Unsecured JWSs by default."* | `none` está fuera de la lista blanca | Variante "Algoritmo none"; `test_16` |
| RFC 7518 §3.2: clave ≥ tamaño del hash (256 bits para HS256, 512 bits para HS512). OWASP: *"Do not use a password as MAC secret."* | `LAB_SECRET_KEY` de 76 bytes, ficticia y etiquetada "LAB-ONLY". `CLAVE_PRUEBA_HS512` de 66 bytes | `test_sin_advertencia_de_longitud_de_clave`; la suite no emite advertencias |
| JWT Format Confusion (Paper, p. 9 y mitigación 2, p. 13) | `_verificar_formato` exige la forma compacta `header.payload.signature` en base64url y rechaza JWS en JSON | `test_04_token_malformado` (incluye JSON) |
| `zip` en JWS y descompresión previa a la verificación (Paper, pp. 10–13) | `CABECERAS_PERMITIDAS = {"alg", "typ"}` rechaza `zip`, `jku`, `kid`, `x5u` y `crit`. Además, el laboratorio no usa JWE | `test_16b_cabecera...` |
| Exceso de recursos (Paper, §V-B.2) | `MAX_TOKEN_BYTES = 4096` se comprueba antes de cualquier decodificación | `test_03_entrada_demasiado_extensa` |
| Validación automática de `exp` desigual (Paper, p. 9). RFC 7519 §4.1.4 y §7.2 | `require` incluye `exp`, `leeway=0` y `verify_exp=True` explícito | JWT-03; `test_15` |
| `nbf`, RFC 7519 §4.1.5 | Política: `nbf` es **opcional**; si aparece, debe haber llegado su momento (`verify_nbf=True`) | Variante "nbf futuro"; `test_15` |
| RFC 8725 §3.8 (emisor) y §3.9 (*"MUST validate the audience value"*) | `issuer` y `audience` fijos. Una lista `aud` se acepta solo si incluye la nuestra (RFC 7519 §4.1.3) | JWT-04; `test_13`; `test_14` |
| RFC 8725 §3.10, *Do Not Trust Received Claims* | `sub` debe ser texto no vacío de ≤ 64 caracteres; `role` debe pertenecer a la matriz | `test_06`; `test_07` |
| Un token válido no implica acceso total | `autorizar(payload, permiso)` está separado de `validate_token`; deniega por defecto ante roles o permisos desconocidos | JWT-05; `test_08` a `test_12` |
| RFC 8725 §3.11, *Use Explicit Typing* | Si aparece `typ`, debe ser `JWT` | `test_16b` (`typ: at+jwt`) |

**Lo que el laboratorio no reproduce:** usamos solo HMAC (HS256) y no admitimos JWE ni claves públicas. Por eso la confusión RS256→HS256, *Sign/Encryption Confusion*, *Billion Hashes* y *Compression DoS* **no son aplicables** a nuestra configuración. Lo que demostramos es el principio de defensa que el paper recomienda: restringir el algoritmo y la forma del token desde el servidor y no habilitar funciones innecesarias (p. 13, §VI-B).

## 8. Contramedidas propuestas

1. Lista blanca de algoritmos definida por el servidor; nunca derivar el algoritmo del token (RFC 8725 §3.1).
2. Rechazar `none` y cualquier parámetro de cabecera no usado: `jku`, `jwk`, `x5u`, `kid`, `zip`, `crit`.
3. Aceptar solo la serialización compacta (mitigación 2 del paper, p. 13).
4. Usar una clave aleatoria de al menos el tamaño del hash, guardada en un gestor de secretos y fuera del repositorio. La clave de este laboratorio es pública **a propósito** y ficticia.
5. Exigir `exp`, `iss`, `aud`, `sub` y `role`; validar sus tipos y valores; usar una tolerancia de reloj explícita.
6. Limitar el tamaño de la entrada antes de decodificar.
7. Separar autenticación y autorización mediante una matriz de permisos con denegación por defecto.
8. Usar errores específicos y controlados, sin trazas internas.
9. Fuera del alcance de este laboratorio: revocación, rotación de claves, protección contra la reutilización de tokens (`jti` y lista de bloqueo) y almacenamiento seguro en el cliente. OWASP cubre estos temas en *JWT revocation* y *Replay protection*.

## 9. Resultados experimentales propios [Lab]

Medidos el 12/12/2026 con Python 3.14.7 y PyJWT 2.15.1, en Windows. Fuentes: `evidencias/resultados_jwt.csv`, `evidencias/resultados_jwt.json` y `evidencias/fase_g2_pytest.txt`.

| ID | Escenario | Esperado | Observado | Firma | Control que decidió | Cumple |
|---|---|---|---|---|---|---|
| JWT-01 | Token válido y rol permitido (`consultar_inventario`) | Aceptar | Aceptar | Válida | Firma, claims y matriz superados | ✅ |
| JWT-02 | Payload alterado (rol a admin) sin volver a firmar | Rechazar | Rechazar | Inválida | HMAC-SHA256 | ✅ |
| JWT-03 | Token expirado | Rechazar | Rechazar | Válida | `exp` | ✅ |
| JWT-04 | Emisor incorrecto | Rechazar | Rechazar | Válida | `iss` | ✅ |
| JWT-05 | Empleado solicita `administrar_usuarios` | Denegar acceso | Denegar acceso | Válida | Matriz de permisos | ✅ |
| JWT-06 | Firmado con HS512 | Rechazar | Rechazar | No verificada | Lista blanca de algoritmos | ✅ |

- **Cumplimiento:** 6/6. Cumplir exige que coincidan tanto la decisión **como** el motivo; un rechazo por el control equivocado no cuenta. Además, 15 variantes de laboratorio fueron rechazadas cada una por su control específico (`test_19b`).
- **Pruebas:** 96 en el módulo JWT, 276 en la suite grupal, con 0 fallidas, 0 omitidas y 0 advertencias.
- **Defectos del validador original** corregidos en G2 (medidos antes del cambio):
  - `required_role="gerente"` concedía acceso;
  - se aceptaban `sub` vacío, el rol `superadmin` y el rol `["admin"]`;
  - no había límite de tamaño;
  - se aceptaba la cabecera `jku`;
  - un `except Exception` exponía mensajes internos.

Estos resultados verifican **nuestra** política en un entorno simulado. No confirman ni refutan las cifras del paper, que mide la prevalencia en 43 bibliotecas mediante *fuzzing* diferencial.

---

## Anexo — Alcance y observaciones del caso de estudio (texto original de Enoc Rosales)

**Caso de referencia:** Café Don Bigote Security Lab (https://cafe-don-bigote.vercel.app/login)

### 1. Alcance del Análisis
De acuerdo con los lineamientos del proyecto, el análisis del caso de estudio se limita estrictamente a lo siguiente:
*   **Acceso Público:** Solo contamos con el enlace de la página de inicio de sesión (login). No tenemos acceso al código fuente de la aplicación (caja negra).
*   **Observación Pasiva:** La única interacción permitida es observar el tráfico HTTP normal generado por el navegador (usando DevTools) durante un intento de inicio de sesión con una cuenta de prueba propia (si estuviera disponible y autorizada).
*   **Prohibición de Ataques:** **NO** se realizarán pruebas de penetración, inyecciones, fuerza bruta, ni ataques de manipulación de JWT (como *algorithm confusion* o *none algorithm*) directamente contra el entorno de producción del sitio web.

### 2. Observaciones del Tráfico Normal (JWT)
Basado en la observación de la arquitectura típica de aplicaciones web modernas (y simulada en nuestro laboratorio local), se identifica lo siguiente:
*   Al iniciar sesión exitosamente, el servidor backend genera un token JWT y lo envía al cliente.
*   El cliente almacena este token (usualmente en `localStorage` o cookies) y lo envía en la cabecera `Authorization: Bearer <token>` en peticiones posteriores.
*   El token visible en el tráfico (payload) no está cifrado, solo codificado en Base64. Por lo tanto, la información de claims (como `sub`, `role`, `exp`) es visible para cualquiera que intercepte el token.

### 3. Escenarios Hipotéticos vs. Realidad
*   **Hipotético:** En un escenario de ataque, un atacante podría intentar modificar el payload (ej. cambiar `"role": "empleado"` a `"role": "admin"`) y reenviar el token.
*   **Laboratorio (Mitigación):** Como no podemos probar esto en el sitio real, nuestro módulo `src/secure.py` demuestra cómo el servidor *debería* defenderse. Validando la firma criptográfica (HMAC), el servidor rechaza inmediatamente cualquier token cuyo payload haya sido alterado, ya que la firma ya no coincidirá.

### 4. Conclusión y Límites
*   **No afirmamos** que el sitio web de Café Don Bigote sea vulnerable a ataques JWT. Nuestro análisis se basa en la teoría, el paper de NDSS 2026 y nuestro laboratorio local independiente.
*   No utilizamos credenciales reales, tokens de producción ni datos personales en nuestras evidencias. Todo el código y las pruebas se ejecutaron con datos ficticios (`enoc-rosales` y claves locales).
*   *Nota G2:* la sección 2 describe la arquitectura típica; no registra una observación real de tráfico del sitio.
