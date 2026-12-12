# Insecure Deserialization — Maurizio Berdiales

Grupo 12 · Seguridad en Sistemas Informáticos · Ciencia de la Computación — UNI.
Fortalecido en la Fase G3 sobre la implementación original de Maurizio. Se conservan `Product`, `DeserializationError`, `MAX_INPUT_BYTES`, `parse_product_json`, el alias `parse_product` y las seis pruebas oficiales.

> **Escenario hipotético.** Se importan productos ficticios de una cafetería mediante JSON. No afirmamos que Café Don Bigote tenga esta vulnerabilidad, no nos conectamos a ningún sistema real y **no se reproduce ninguna ejecución remota de código** (RCE).

Laboratorio externo autorizado para practicar: https://portswigger.net/web-security/deserialization

## 1. Problemática

| Concepto | Qué es |
|---|---|
| Serialización | Convertir datos u objetos en bytes o texto para guardarlos o enviarlos. |
| Deserialización | El proceso inverso: de bytes a datos u objetos del programa. |
| Parsing JSON | Leer texto y obtener **solo datos simples** (dict, list, str, números, bool, null). |
| Reconstrucción de objetos | Crear instancias de clases a partir de la entrada; en este caso, el formato decide la clase. |
| Validación por esquema | Comparar los datos con un contrato fijo (`Product`) antes de usarlos. |
| Deserialización nativa insegura | `pickle`, Java `ObjectInputStream`, etc.: la entrada elige la clase, y al reconstruirla se ejecutan métodos (*gadgets*). |
| RCE | Consecuencia posible de lo anterior cuando existen *gadgets* encadenables. Aquí solo se explica. |
| Agotamiento de recursos | Entradas enormes, muy anidadas o con números gigantes que consumen CPU o memoria. |

**La defensa principal es de diseño.** Usamos un formato que no reconstruye objetos (JSON) y un esquema explícito definido por el servidor (Pydantic). La lista de marcadores como `__class__` solo produce un mensaje más claro; **no es la defensa**, porque las listas negras nunca están completas (ver [papers/ANALISIS.md](papers/ANALISIS.md) §8).

## 2. Arquitectura

```
03-deserialization/
├── src/
│   ├── secure.py      # pipeline defensivo: parse_product_json, Product, DeserializationError
│   ├── scenarios.py   # registro cerrado DES-01..06, 30 casos inertes, resultados tipados, exportación
│   └── demo.py        # interfaz Streamlit (render) con seis secciones
├── tests/
│   ├── conftest.py            # registra deserialization_lab y bloquea la red real
│   ├── test_modulo_3.py       # seis pruebas oficiales (originales)
│   ├── test_politica_des.py   # política, casos frontera, sensibilidad, exportación
│   └── test_demo_des.py       # interfaz con Streamlit AppTest
├── papers/ANALISIS.md         # Sayar et al. (TOSEM) y referencias normativas
└── evidencias/                # log histórico de Maurizio + evidencias G3
```

`src/` se registra como el paquete `deserialization_lab`, igual que `jwt_lab` y `ssrf_lab` (Fase G1). Por eso nunca se hace `import secure` ni se modifica `sys.path`. `app.py` carga `demo.py` con `runpy` y llama a `render()`.

## 3. Modelo `Product`

| Campo | Tipo estricto | Restricciones del esquema | Regla de negocio adicional |
|---|---|---|---|
| `name` | `str` | 1–100 caracteres | No puede quedar en blanco ni tener caracteres de control (categoría Unicode C) |
| `sku` | `str` | 1–50 caracteres | `[A-Z0-9]+(-[A-Z0-9]+)*`, p. ej. `CAFE-001` |
| `price` | `float` | `> 0`, `≤ 1 000 000`, finito | Como máximo 2 decimales (céntimos) |
| `quantity` | `int` | `0 ≤ q ≤ 100 000`; `true` no es una cantidad | — |

`extra="forbid"` rechaza cualquier campo no declarado y `strict=True` impide conversiones silenciosas: `"20"` no se convierte en 20.

## 4. Pipeline defensivo (orden real de `parse_product_json`)

| # | Etapa | Rechaza | Código | Categoría |
|---|---|---|---|---|
| 1 | Tipo de entrada | lo que no es `str` | `tipo_entrada` | tipo |
| 2 | Codificación UTF-8 | *surrogates* no codificables | `codificacion` | sintáctico |
| 3 | Tamaño en bytes | más de 8192 **bytes** UTF-8 | `tamano_excedido` | seguridad |
| 4 | Parser JSON estricto | vacío, sintaxis, claves duplicadas, enteros de más de 15 dígitos, NaN/Infinity/1e999, recursión | `entrada_vacia`, `sintaxis`, `clave_duplicada`, `numero_excesivo`, `numero_no_finito`, `anidamiento_excesivo` | sintáctico / seguridad / tipo |
| 5 | Objeto raíz | listas, textos o números en la raíz | `raiz_no_objeto` | estructura |
| 6 | Profundidad | más de 5 niveles | `anidamiento_excesivo` | seguridad |
| 7 | Marcadores de tipo | `__class__`, `py/object`, `@class`… (diagnóstico) | `tipo_arbitrario` | seguridad |
| 8 | Esquema Product | campos ausentes o desconocidos, tipos, rangos y longitudes | `campo_ausente`, `campo_desconocido`, `tipo_incorrecto`, `fuera_de_rango` | estructura / tipo / negocio |
| 9 | Reglas de negocio | nombre, SKU y decimales del precio | `nombre_invalido`, `sku_invalido`, `precio_decimales` | negocio |

En la interfaz, cada etapa se muestra como **completada**, **rechazó la operación** o **no ejecutada**. Una etapa solo figura como completada si el código avanzó más allá de ella. No se infiere nada que no haya ocurrido.

## 5. Funciones principales (para sustentar)

| Función | Ubicación | Qué demuestra |
|---|---|---|
| `parse_product_json` | [src/secure.py:115](src/secure.py#L115) | El pipeline completo; devuelve `Product` o `DeserializationError` |
| Tamaño en bytes | [src/secure.py:124](src/secure.py#L124) | Se mide `raw.encode("utf-8")`, no `len(raw)` |
| Hooks de `json.loads` | [src/secure.py:131](src/secure.py#L131) | Duplicados, enteros gigantes y no finitos se rechazan dentro del parser |
| `Product` | [src/secure.py:49](src/secure.py#L49) | Esquema cerrado del servidor |
| `_sin_duplicados` | [src/secure.py:77](src/secure.py#L77) | Evita la ambigüedad "gana el último valor" |
| `_profundidad` | [src/secure.py:103](src/secure.py#L103) | Recorrido iterativo sin recursión |
| `_verificar_reglas_de_negocio` | [src/secure.py:193](src/secure.py#L193) | Reglas separadas del esquema |
| `ejecutar_experimento` | [src/scenarios.py:183](src/scenarios.py#L183) | El resultado observado sale de ejecutar el validador |
| `resumir` / `exportar` | [src/scenarios.py:198](src/scenarios.py#L198) | Indicadores y evidencias CSV/JSON |

`DeserializationError` sigue heredando de `ValueError` y acepta el constructor original de un solo argumento. Ahora además lleva `codigo`, `categoria` y `etapa`.

## 6. Escenarios oficiales

Un escenario **cumple** solo si coinciden la decisión (Aceptar o Rechazar) **y** el control observado.

| ID | Escenario | Esperado | Control esperado |
|---|---|---|---|
| DES-01 | Objeto con esquema válido | Aceptar | Todas las etapas |
| DES-02 | Campo obligatorio ausente (`quantity`) | Rechazar | Esquema: campo obligatorio |
| DES-03 | Campo desconocido (`admin`) | Rechazar | Esquema: `extra="forbid"` |
| DES-04 | Tipo incorrecto (`price` como texto) | Rechazar | Esquema: tipos estrictos |
| DES-05 | Más de 8192 bytes UTF-8 con menos de 8192 caracteres | Rechazar | Límite de tamaño en bytes |
| DES-06 | Marcador `__type__` con una clase ficticia | Rechazar | Marcadores de tipo (diagnóstico) |

Además hay **30 casos complementarios inertes** en `scenarios.CASOS`: Unicode, 8192 y 8193 bytes exactos, claves duplicadas, NaN/1e999, booleanos como cantidad, SKU inválidos, anidamiento, marcadores, etc. Ninguno contiene código ni comandos: son datos.

## 7. Comandos

```powershell
# pruebas del módulo
.venv/Scripts/python.exe -m pytest 03-deserialization/tests/ -v
# ejecutar los seis experimentos y regenerar evidencias CSV/JSON
.venv/Scripts/python.exe -X utf8 03-deserialization/src/scenarios.py
# aplicación grupal
.venv/Scripts/python.exe -m streamlit run app.py --server.address 127.0.0.1 --browser.gatherUsageStats false
```

## 8. Pruebas

| Archivo | Pruebas | Qué cubre |
|---|---|---|
| `test_modulo_3.py` | 6 | Las seis pruebas oficiales originales |
| `test_politica_des.py` | 91 | Experimentos, coherencia decisión/control, 30 casos, límites de bytes, parser, profundidad, orden de las etapas, `Product`, reglas de negocio, mensajes, API original, ausencia de `pickle`/`eval` (AST), ausencia de efectos secundarios, exportación, red bloqueada |
| `test_demo_des.py` | 22 | AppTest: render, seis secciones, indicadores, ejecución individual y por lotes, importación válida e inválida, *pipeline*, exportación, aislamiento `des_`, `app.py` |

**Prueba de sensibilidad:** `test_resultados_dejan_de_cumplir_con_un_validador_incorrecto` reemplaza, solo dentro de la prueba, el validador por uno que acepta todo. En ese caso solo DES-01 sigue cumpliendo. Con un validador que rechaza todo por un motivo equivocado, ninguno cumple. Esto demuestra que los resultados no están fijados en el código.

Una *fixture* `autouse` bloquea DNS y cualquier socket que no sea de *loopback* durante todas las pruebas del módulo.

## 9. Evidencias

- `evidencias/des-01-a-des-06.log`: log histórico de Maurizio (conservado).
- `evidencias/resultados_des.csv` y `resultados_des.json`: generados por `scenarios.py`.
- `evidencias/fase_g3_pytest.txt`: salida real de las ejecuciones de la Fase G3.
- `../resultados/pruebas.csv`: filas DES-01..06.

## 10. Resultados reales (Fase G3)

| ID | Observado | Etapa decisiva | Motivo | Bytes | Cumple |
|---|---|---|---|---|---|
| DES-01 | Aceptar | Todas | Producto CAFE-001 aceptado | 74 | Sí |
| DES-02 | Rechazar | Esquema Product | Campo obligatorio ausente: quantity | 58 | Sí |
| DES-03 | Rechazar | Esquema Product | Campo desconocido no permitido: admin | 89 | Sí |
| DES-04 | Rechazar | Esquema Product | Tipo o valor incorrecto en: price | 76 | Sí |
| DES-05 | Rechazar | Tamaño en bytes | La entrada supera el límite de 8192 bytes | 8475 | Sí |
| DES-06 | Rechazar | Marcadores de tipo | No se permite solicitar tipos de objeto arbitrarios: \_\_type\_\_ | 110 | Sí |

Cumplimiento: 6/6. Módulo: 119 pruebas aprobadas. Los totales grupales están en `evidencias/fase_g3_pytest.txt`.

**Defectos del validador original corregidos en G3** (reproducidos antes de modificar el código):
- Las claves duplicadas se aceptaban con el último valor, de modo que `price` pasaba de 1 a 999999.
- Un entero de 5000 dígitos provocaba un `ValueError` no controlado.
- Un *surrogate* provocaba un `UnicodeEncodeError` no controlado.
- Se aceptaban nombres en blanco o con `\x00`, y SKU con espacios o `<b>`.
- No había control de profundidad.
- La entrada vacía se reportaba como un error de sintaxis.

## 11. Limitaciones

- No se reproduce ninguna cadena de *gadgets* ni RCE: la comparación con `pickle` o Java es conceptual.
- El paper estudia Java. Sus resultados no prueban que nuestra implementación Python sea segura; eso solo lo respaldan nuestras pruebas, que son finitas.
- Confiamos en el módulo `json` de CPython y en Pydantic, pero no los auditamos.
- La lista de marcadores es incompleta por naturaleza. Solo sirve de diagnóstico, porque la protección real la da `extra="forbid"`.
- Los productos importados viven solo en la sesión de Streamlit (máximo 20) y no hay base de datos.
- La navegación se validó con AppTest y con un *health check* del servidor, no con un navegador real.

## 12. Guía de demostración (3 minutos)

1. **0:00–0:30 · Dashboard.** Seis experimentos ejecutados de verdad, 6/6 cumplen, 1 aceptado y 5 rechazados. Pulsar "Reejecutar" para mostrar que el contador cambia.
2. **0:30–1:00 · Fundamentos.** Una lista de compras (JSON) frente a un control remoto (objeto nativo). Aclarar que el escenario es hipotético.
3. **1:00–1:45 · Contramedidas.** Elegir "Clave duplicada (price)" y pulsar "Analizar". El *pipeline* muestra 3 etapas completadas, el rechazo en el parser y el resto sin ejecutar.
4. **1:45–2:30 · Experimentos.** Ejecutar DES-05: 8475 bytes pero solo 4275 caracteres, rechazado por tamaño en **bytes**. Después DES-06: el marcador se rechaza, pero explicar que la defensa real es el esquema cerrado.
5. **2:30–3:00 · Importación.** Importar "Café molido (válido)" y luego "Campo extra (inválido)". Solo se muestra el `Product` que superó la validación.

## 13. Cada control explicado con el método Feynman

- **Tipo de entrada:** el portero solo deja pasar cartas (texto), no paquetes cerrados de los que no sabe qué contienen.
- **UTF-8 y tamaño en bytes:** medimos el peso de la carta en la balanza (bytes), no contando letras. Una "é" pesa el doble que una "e", así que 4275 letras pueden pesar 8475 bytes.
- **Parser JSON estricto:** leemos la carta con una gramática rígida. Si dice dos veces "precio" con valores distintos, no adivinamos cuál vale: la devolvemos. Tampoco aceptamos números que no caben en la calculadora (infinito o 5000 dígitos).
- **Objeto raíz y profundidad:** esperamos un formulario, no una lista, y no aceptamos muñecas rusas de 4000 capas que obliguen a abrir caja tras caja.
- **Marcadores de tipo:** si la carta dice "conviértete en la clase X", la rechazamos con un mensaje claro. Pero aunque no lo dijera, no podría lograrlo: JSON no sabe crear clases. El marcador es solo una alarma, no la cerradura.
- **Esquema Product:** un formulario con exactamente cuatro casillas, cada una con su tipo. Una casilla de más, una que falta o un "20" escrito como texto donde va un número hacen que se rechace.
- **Reglas de negocio:** el formulario está bien llenado, pero el contenido tiene que tener sentido para la cafetería: el nombre no puede estar en blanco, el SKU tiene que tener el formato de la tienda y el precio va en céntimos.

## 14. Exposición (8 min)

1. Problema y fundamento (2 min).
2. Paper principal (1 min).
3. Demostración controlada (2 min).
4. Código y mitigación (2 min).
5. Evidencia y limitación (1 min).
