# JWT — Enoc Rosales

Autenticación y autorización de empleados con tokens **ficticios** en un laboratorio local independiente. El módulo valida la firma y los claims, y comprueba los permisos por separado. No se conecta a Café Don Bigote ni a ningún sistema real.

Laboratorio autorizado de práctica: https://portswigger.net/web-security/jwt · Análisis del paper: [papers/ANALISIS.md](papers/ANALISIS.md)

## Arquitectura

```
01-jwt/src/
  secure.py     Política: validate_token (autenticación), autorizar (autorización), create_token, decode_unverified
  scenarios.py  Registro cerrado JWT-01..06 + variantes de laboratorio; resultados tipados (ResultadoJWT)
  demo.py       Interfaz Streamlit render(); app.py la carga con runpy
01-jwt/tests/
  test_modulo_1.py     Seis pruebas oficiales (sin cambios de lógica)
  test_politica_jwt.py Pruebas complementarias de la política
  test_demo_jwt.py     Pruebas gráficas con Streamlit AppTest
  conftest.py          Registra el paquete jwt_lab y bloquea la red real
```

`src/` se registra como el paquete `jwt_lab`, sin modificar `sys.path` (Fase G1), para que no choque con los `secure.py` de SSRF y de deserialización.

Orden de validación en `validate_token`:
1. Tipo, tamaño y estructura.
2. Cabecera y algoritmo (lista blanca).
3. Firma HMAC-SHA256.
4. `iss`, `aud`, `exp`, `nbf` y claims obligatorios.
5. `sub` y rol reconocidos.

Si se pide, después se aplica la autorización.

## Política de algoritmos y claves

- **El algoritmo lo decide el servidor:** `ALGORITMOS_PERMITIDOS = ("HS256",)`. La cabecera `alg` solo se **compara** con esa lista y `jwt.decode(algorithms=[...])` nunca la toma del token (RFC 8725 §3.1). Se rechazan `none`, HS384, HS512 y cualquier otro algoritmo.
- **Cabecera:** solo se admiten `alg` y `typ`; `typ`, si aparece, debe ser `JWT`. Se rechazan `kid`, `jku`, `jwk`, `x5u`, `zip` y `crit`.
- **Clave:** `LAB_SECRET_KEY` es **ficticia y pública** en el repositorio, está etiquetada `LAB-ONLY` y mide 76 bytes, por encima del mínimo de RFC 7518 §3.2. `SECRET_KEY` se conserva como alias por compatibilidad.
- **En producción** la clave sería aleatoria y se cargaría desde un gestor de secretos; nunca se guardaría en el repositorio. Este laboratorio no implementa esa carga.
- La prueba con HS512 usa `CLAVE_PRUEBA_HS512` (66 bytes, apropiada para HS512), así que el rechazo se debe al algoritmo y no a la clave. **La advertencia `InsecureKeyLengthWarning` ya no aparece**; no se suprimió ninguna advertencia.

## Validación de claims

| Claim | Regla |
|---|---|
| `exp` | Obligatorio; `leeway=0` (sin tolerancia) |
| `iss` | Debe ser exactamente `cafe-don-bigote-lab` |
| `aud` | Debe ser `empleados-uni`; una lista se acepta solo si la incluye (RFC 7519 §4.1.3) |
| `sub` | Texto no vacío de ≤ 64 caracteres |
| `role` | `empleado` o `admin`; cualquier otro valor o tipo se rechaza |
| `nbf` | **Opcional.** Si aparece, el token se rechaza mientras no llegue su momento |

**Límites de entrada:** el token debe ser texto, no vacío, de ≤ 4096 bytes y en forma compacta `header.payload.signature` en base64url. Un JWS en formato JSON se rechaza.

**Errores:**
- Un fallo de autenticación lanza `TokenInvalidoError`, que hereda de `ValueError`.
- Un fallo de autorización lanza `AccesoDenegadoError`, que hereda de `PermissionError`.

Ambos traen un `codigo` estable y un mensaje controlado, y son compatibles con las pruebas originales.

## Matriz de roles y permisos

> Matriz **hipotética del laboratorio**. No representa la configuración real de Café Don Bigote.

| Permiso | empleado | admin |
|---|:-:|:-:|
| consultar_inventario | ✅ | ✅ |
| registrar_venta | ✅ | ✅ |
| consultar_proveedores | ✅ | ✅ |
| administrar_proveedores | ⛔ | ✅ |
| consultar_reportes_financieros | ⛔ | ✅ |
| administrar_usuarios | ⛔ | ✅ |

- Los roles y permisos desconocidos se deniegan por defecto. Un token criptográficamente válido no da acceso a todo.
- `validate_token(token, required_role=...)` sigue funcionando: un rol cumple si tiene todos los permisos del rol requerido.
- Un `required_role` desconocido ahora **deniega** el acceso. Antes de G2 lo concedía.

## Funciones principales

| Función | Archivo y línea | Propósito |
|---|---|---|
| `validate_token(token, required_role=None)` | [secure.py:136](src/secure.py#L136) | Autenticación estricta |
| `jwt.decode(..., algorithms=...)` | [secure.py:147](src/secure.py#L147) | Lista blanca de algoritmos |
| `_verificar_cabecera` | [secure.py:112](src/secure.py#L112) | `alg` y cabecera frente a la política |
| `_verificar_claims` | [secure.py:126](src/secure.py#L126) | `sub` y rol |
| `autorizar(payload, permiso)` | [secure.py:197](src/secure.py#L197) | Autorización con denegación por defecto |
| `verificar_acceso(token, permiso)` | [secure.py:210](src/secure.py#L210) | Autenticación y luego autorización |
| `decode_unverified(token)` | [secure.py:89](src/secure.py#L89) | Lectura **no confiable**, solo para mostrar |
| `MATRIZ_PERMISOS` | [secure.py:47](src/secure.py#L47) | Política inmutable |
| `evaluar` y `ejecutar_experimento` | [scenarios.py:127](src/scenarios.py#L127) | Ejecutan el validador real |

## Escenarios oficiales y resultados reales

Generados por `scenarios.py` el 12/12/2026 con Python 3.14.7 y PyJWT 2.15.1 (ver `evidencias/resultados_jwt.csv` y `.json`):

| ID | Escenario | Esperado | Observado | Motivo | Cumple |
|---|---|---|---|---|---|
| JWT-01 | Token válido y rol permitido | Aceptar | Aceptar | Empleado autorizado para `consultar_inventario` | ✅ |
| JWT-02 | Firma inválida (payload alterado sin volver a firmar) | Rechazar | Rechazar | Firma inválida | ✅ |
| JWT-03 | Token expirado | Rechazar | Rechazar | Token expirado | ✅ |
| JWT-04 | Emisor incorrecto (la audiencia se cubre en `test_jwt_04` y `test_14`) | Rechazar | Rechazar | Emisor incorrecto | ✅ |
| JWT-05 | Token válido con permisos insuficientes | Denegar acceso | Denegar acceso | Empleado sin `administrar_usuarios` | ✅ |
| JWT-06 | Algoritmo no autorizado (HS512) | Rechazar | Rechazar | Algoritmo no autorizado | ✅ |

Un experimento solo **cumple** si coinciden la decisión y el motivo. Si el validador se sustituye por uno que acepta todo, cinco experimentos dejan de cumplir (`test_19`): los resultados no están fijados en el código.

**Pruebas:** 96 en el módulo (6 oficiales, 67 de política y 23 gráficas) y 276 en la suite grupal, con 0 fallidas, 0 omitidas y 0 advertencias. Salida completa en `evidencias/fase_g2_pytest.txt`.

## Comandos

```powershell
.venv/Scripts/python.exe -m pytest 01-jwt/tests/ -v          # módulo JWT
.venv/Scripts/python.exe -m pytest -v                         # suite grupal
.venv/Scripts/python.exe 01-jwt/src/scenarios.py              # regenera resultados_jwt.csv y .json
.venv/Scripts/python.exe -m streamlit run app.py --server.address 127.0.0.1 --browser.gatherUsageStats false
```

## Limitaciones

- Solo se usa HS256 (simétrico). No hay JWE ni claves públicas, así que la confusión RS256→HS256, *Billion Hashes* y *Compression DoS* del paper no aplican; se documentan en `ANALISIS.md`.
- No hay revocación, rotación de claves ni protección contra la reutilización (`jti`).
- La clave es ficticia y pública **a propósito**; no se implementó la carga desde un gestor de secretos.
- La matriz de permisos es hipotética.
- La interfaz se verificó con AppTest y con una prueba de humo HTTP local, no con un navegador automatizado.
- Las evidencias PNG anteriores de Enoc se conservan, pero corresponden a la versión previa al fortalecimiento.

## Guía de demostración (3 minutos)

1. **0:00–0:30 · Dashboard.** Mostrar que 6/6 cumplen y que los indicadores se calculan en vivo; pulsar "Reejecutar".
2. **0:30–1:00 · Fundamentos JWT.** Mostrar el token en tres colores. Señalar la advertencia: el payload se puede leer, pero esa lectura **no es confiable**.
3. **1:00–1:45 · Validación y contramedidas.** Generar "Payload alterado sin volver a firmar" y validarlo: lo rechaza el paso 3, la firma. Repetir con "Algoritmo none": lo rechaza el paso 2, antes de la criptografía.
4. **1:45–2:30 · Roles y permisos.** Con el rol `empleado`, `registrar_venta` se concede y `administrar_usuarios` se deniega, aunque la identidad está verificada. Con el rol `auditor`, el token se rechaza: denegación por defecto.
5. **2:30–3:00 · Resultados y código.** Mostrar la tabla con el control responsable de cada decisión y abrir `validate_token()`.

## Cómo defenderlo ante el profesor (método Feynman)

- **Idea en una frase:** el JWT es un carné con sello. Cualquiera puede leer el carné, pero solo el sello prueba que lo emitimos nosotros. Que el sello sea auténtico tampoco significa que el portador pueda hacer cualquier cosa.
- **¿Por qué no confiamos en `alg`?** Porque lo escribe quien envía el token. Si el servidor lo obedeciera, el atacante elegiría cómo se verifica su propio token. Ese es el patrón de confusión de algoritmos que el paper NDSS 2026 describe en la p. 9. Por eso el servidor fija HS256 y solo compara.
- **¿Por qué separar autenticación y autorización?** JWT-05 lo muestra: firma, emisor, audiencia y vigencia correctos, y aun así acceso denegado, porque la matriz no le da ese permiso al empleado.
- **¿Cómo sabemos que no está fijado en el código?** Cambiamos el validador por uno que acepta todo y la prueba detecta que cinco experimentos dejan de cumplir.
- **Lo que no afirmamos:** que Café Don Bigote use JWT o sea vulnerable. Todo ocurre en un laboratorio local con datos ficticios.
