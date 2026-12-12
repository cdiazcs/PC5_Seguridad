# Análisis del paper — Insecure Deserialization

> Convención: **[Paper]** = lo que afirma el estudio de Sayar et al. · **[Lab]** = lo que medimos en nuestro código.
> Ninguna cifra [Paper] se obtuvo en este laboratorio, y ningún resultado [Lab] se presenta como hallazgo del paper.

## 1. Información bibliográfica

| Campo | Dato | Verificación |
|---|---|---|
| Título | *An In-depth Study of Java Deserialization Remote-Code Execution Exploits and Vulnerabilities* | arXiv:2208.08173, p. 1 |
| Autores | Imen Sayar (University of Toulouse), Alexandre Bartel (Umeå University), Eric Bodden (Paderborn University), Yves Le Traon (University of Luxembourg) | arXiv, p. 1 |
| Publicación | ACM Transactions on Software Engineering and Methodology (TOSEM) | campo "Comments" de arXiv ("ACM Transactions on Software Engineering and Methodology, ACM, 2022") |
| DOI | https://doi.org/10.1145/3554732 | campo "Related DOI" de arXiv |
| Versión leída | arXiv v1, enviada el 17 ago 2022 | https://arxiv.org/abs/2208.08173 |
| Repositorio universitario | https://ris.uni-paderborn.de/record/33835 | **No accesible** (conexión rechazada al consultarlo) |

**Pendiente de verificación:** la página del DOI en ACM respondió 403. No pudimos confirmar el volumen, el número ni el rango de páginas de la versión TOSEM. **Todas las páginas citadas abajo son las de la versión arXiv**, que puede diferir de la versión editorial.

## 2. Problema de investigación

[Paper] La deserialización nativa de Java permite que bytes no confiables decidan qué clases se reconstruyen. Si en el *classpath* existen clases con métodos que se ejecutan durante la reconstrucción (*gadgets*), un atacante puede encadenarlas (*gadget chain*) hasta lograr ejecución remota de código (p. 1–4, §2.1). Además, el *cast* al tipo esperado ocurre **después** de deserializar, "too late" para impedir el ataque (p. 6). Los autores estudian cómo se realizan estos ataques, cómo se introducen y corrigen las debilidades y cuánto tardan en corregirse (resumen, p. 1).

## 3. Preguntas de investigación (p. 11)

- RQ1: ¿Con qué frecuencia aparecen las vulnerabilidades de deserialización?
- RQ2: ¿Cómo se introducen los *gadgets*?
- RQ3: ¿Cómo se corrigen las bibliotecas con *gadgets*?
- RQ4: ¿Cuál es el ciclo de vida de los *gadgets*?
- RQ5: ¿Cómo se corrigen las vulnerabilidades en aplicaciones reales?
- RQ6: ¿Qué tan fácil es automatizar filtros contra ataques de deserialización?

## 4. Metodología

- [Paper] Combina experimentos con *payloads* públicos de ysoserial y análisis manual de CVE.
- [Paper] Ejecutaron 256 515 experimentos (resumen, p. 1; p. 3). Las combinaciones abarcan 1 410 jars de 14 bibliotecas y 147 JVM: 137 de Oracle y 10 de IBM/OpenJDK (p. 8).
- [Paper] El entorno fue un servidor con 12 núcleos Xeon, 256 GB de RAM y Debian 10.4 (p. 9).
- [Paper] Buscaron "deserialization" y "deserialisation" en MITRE y obtuvieron 364 CVE en todos los lenguajes (p. 11).
- [Paper] Analizaron a mano 104 CVE de Java: 95 son vulnerabilidades reales (91,3 %), 8 casos de código no confiable y 1 descripción de *gadget* (p. 10–11, Fig. 5).

## 5. Modelo de amenaza

- **[Paper]** El atacante controla un flujo de bytes que la aplicación pasa a `ObjectInputStream.readObject()`. Basta con que las clases *gadget* estén en el *classpath*; el atacante no necesita subir código (§2.1, p. 4–6).
- **[Lab]** Nuestro escenario es **hipotético**: la importación de productos ficticios mediante texto JSON.
  - El atacante solo controla ese texto.
  - No existe ningún deserializador nativo en el flujo, así que el texto no puede elegir clases.
  - Los riesgos que sí cubrimos son: datos malformados o ambiguos (claves duplicadas), campos y tipos inesperados, marcadores que *pretenden* pedir un tipo, y agotamiento de recursos (tamaño, anidamiento, números gigantes).
  - **No afirmamos que Café Don Bigote tenga esta vulnerabilidad**, y no reproducimos RCE.

## 6. Hallazgos científicos

- [Paper] De los 34 *payloads* públicos de ysoserial, el estudio se centra en **19 ataques RCE**, "representing the majority of the ysoserial attacks" (p. 3).
- [Paper] Analizaron a mano 77 aplicaciones Java afectadas por las 95 CVE: 69 (89,6 %) tienen una sola CVE (p. 3, p. 20).
- [Paper] Corregir una debilidad tarda de meses a casi 12 años, y en promedio casi seis años (p. 3).
- [Paper] Solo 8 de 14 bibliotecas fueron corregidas: **6/14 (37,5 %) siguen sin corrección** (resumen, p. 1; p. 16).
- [Paper] 79 de las 104 CVE (76 %) se reportaron entre 2015 y 2020 (p. 12).
- [Paper] Para el **24,1 %** de las CVE, la "solución" fue un *workaround* y no un cambio de código. Un *workaround* puede perderse en un nuevo despliegue (p. 3).
- [Paper] Acciones de corrección en las 58 CVE que pudieron analizar (Fig. 11, p. 21):

  | Acción | Porcentaje |
  |---|---|
  | Desactivar la deserialización | 19 % |
  | *Allow list* | 19 % |
  | *Deny list* | 17,2 % |
  | Agregar comprobaciones | 13,8 % |
  | Actualizar bibliotecas | 12 % |
  | Proteger puertos | 6,9 % |
  | Fin de vida | 5,2 % |
  | Desactivar el protocolo | 5,2 % |
  | Cambiar la configuración | 1,7 % |

- [Paper] Actualizar bibliotecas "is not safe since the attacker could find another way to carry out the attack" (p. 22).
- [Paper] Quitar `java.io.Serializable` de las clases afectadas "prevents exploitation in every single case" (§4.2, p. 23).

## 7. Causas de las vulnerabilidades

- [Paper] Desarrolladores que siguen deserializando datos no confiables (§4.1, p. 23). Los autores lo atribuyen a desconocer las recomendaciones, a la falta de revisión de seguridad o a restricciones de código heredado.
- [Paper] *Gadgets* presentes en bibliotecas muy usadas. Por ejemplo, commons-collections permaneció insegura de 2004 a 2015 (§4.3, p. 23), y commons-beanutils tiene versiones con *gadgets* hasta la 1.9.4 (p. 28).
- [Paper] La comprobación de tipo ocurre después de reconstruir el objeto (p. 6).

## 8. Limitaciones de los mecanismos defensivos

- [Paper] Las *allow/deny lists* "are not fool-proof", porque la lista completa de *gadgets* es desconocida (p. 3).
- [Paper] RQ6, sobre los filtros JEP 290 (p. 22):
  - Los tipos genéricos (`ArrayList<Object>`, `Serializable`) vuelven inútiles las listas.
  - "In the lab, deserialization attacks can be trivially blocked when activating the filter. However, in practice setting up and maintaining these filters suppose that developers know in advance the types to deserialize…"
- Fuentes complementarias verificadas:
  - OWASP Deserialization Cheat Sheet: "Filtering does not make arbitrary untrusted deserialization safe."; sobre pickle: "this restriction reduces risk but does not make untrusted pickle data safe."
  - CWE-502: una *allowlist* no basta porque "new gadgets are constantly being discovered, so this alone is not a sufficient mitigation."
  - PortSwigger: "it is virtually impossible to implement validation or sanitization to account for every eventuality."

## 9. Contramedidas propuestas

- [Paper] Ante todo, no deserializar datos no confiables. El paper cita a OWASP: "the only safe architectural pattern is not to accept serialized objects from untrusted sources or to use serialization mediums that only permit primitive data types". También cita la guía Java SE: "Deserialization of untrusted data is inherently dangerous and should be avoided" (§4.1, p. 23).
- [Paper] Otras medidas son desactivar `Serializable` (§4.2) y las recomendaciones de §4.5 (p. 24).
- [Fuentes] OWASP: "Never unpickle untrusted data." y sus secciones "Using Alternative Data Formats" y "Only Deserialize Signed Data". PortSwigger: "deserialization of user input should be avoided unless absolutely necessary."

## 10. Relación con nuestro laboratorio

| Recomendación (fuente) | Implementación [Lab] | Ubicación |
|---|---|---|
| Medio que solo admite datos primitivos (OWASP citado en p. 23) | `json.loads` produce solo dict/list/str/números/bool/null | `secure.parse_product_json` |
| El tipo se decide antes, no después (p. 6) | El servidor fija `Product`; la entrada nunca nombra una clase | `secure.Product`, `extra="forbid"`, `strict=True` |
| Listas no infalibles (p. 3, 22) | `ARBITRARY_TYPE_KEYS` solo produce un **mensaje diagnóstico**; la defensa es el esquema cerrado | `secure.ARBITRARY_TYPE_KEYS` |
| Agotamiento de recursos (CWE-502, PortSwigger) | Límite de 8192 bytes UTF-8 antes del parser, profundidad ≤ 5, enteros ≤ 15 dígitos, rechazo de NaN/Infinity | `secure.MAX_INPUT_BYTES`, `MAX_DEPTH`, `MAX_INT_DIGITS` |
| Datos ambiguos | Rechazo de claves duplicadas en todos los niveles | `secure._sin_duplicados` |

## 11. Diferencias entre Java y Python

- Java `ObjectInputStream` ≈ Python `pickle`/`marshal`/`yaml.unsafe_load`. En ambos casos, el flujo de bytes decide qué se reconstruye y qué código se ejecuta: `readObject` en Java, `__reduce__` en Python.
- Python `json.loads` **no** reconstruye clases. El riesgo restante es de datos (validación, ambigüedad, recursos), no de ejecución de código.
- Por eso el hallazgo [Paper] sobre gadgets en el *classpath* **no se traslada** a nuestro flujo: no hay un deserializador nativo que reutilizar.
- La conclusión que sí se traslada es de diseño: elegir un formato sin reconstrucción y un esquema explícito, en lugar de filtrar.

## 12. Justificación de JSON y Pydantic

1. **JSON:** el formato carece de mecanismo para nombrar clases o métodos. Un marcador `"__class__"` es solo una clave de texto.
2. **Pydantic `strict=True` + `extra="forbid"`:** el contrato lo define el servidor. Los campos desconocidos se rechazan y los tipos no se convierten en silencio (por ejemplo, `"20"` no pasa a ser 20, y `true` no es una cantidad).
3. **Controles previos al parser** (tamaño en bytes) y **durante el parser** (hooks de `json.loads`). Así se limitan recursos y ambigüedad antes de construir estructuras grandes.
4. **Reglas de negocio** al final. Solo se aplican a datos ya tipados, lo que permite distinguir un error de negocio de uno de tipo o de estructura.

## 13. Limitaciones de la comparación

- El paper estudia **Java** y *payloads* ysoserial (limitación declarada en §5, p. 24). No dice nada directamente sobre Python, JSON ni Pydantic.
- Un estudio sobre Java **no demuestra** que nuestra implementación sea segura. Nuestra evidencia viene de nuestras pruebas, que son finitas.
- Las limitaciones del propio paper (§5, p. 24):
  - alcance limitado a ysoserial;
  - 4 de 95 parches inaccesibles (4,1 %);
  - una búsqueda por palabras clave que subestima el total.
- No reproducimos ninguna cadena de *gadgets*. La comparación con la deserialización nativa es **conceptual**.
- Pydantic y el módulo `json` de CPython son dependencias confiadas. No auditamos su código.

## 14. Resultados propios [Lab]

Resultados obtenidos al ejecutar `scenarios.py` y pytest (Fase G3, Python 3.14.7, Pydantic 2.14.4). Las cifras vienen de `evidencias/resultados_des.json` y `evidencias/fase_g3_pytest.txt`.

| ID | Esperado | Observado | Etapa decisiva | Código | Bytes UTF-8 | Cumple |
|---|---|---|---|---|---|---|
| DES-01 | Aceptar | Aceptar | Todas | ok | 74 | Sí |
| DES-02 | Rechazar | Rechazar | Esquema Product (Pydantic) | campo_ausente | 58 | Sí |
| DES-03 | Rechazar | Rechazar | Esquema Product (Pydantic) | campo_desconocido | 89 | Sí |
| DES-04 | Rechazar | Rechazar | Esquema Product (Pydantic) | tipo_incorrecto | 76 | Sí |
| DES-05 | Rechazar | Rechazar | Tamaño en bytes | tamano_excedido | 8475 (4275 caracteres) | Sí |
| DES-06 | Rechazar | Rechazar | Marcadores de tipo | tipo_arbitrario | 110 | Sí |

- Cumplimiento: 6/6 (100 %). Los 30 casos complementarios inertes devuelven el código esperado.
- Defectos del validador original que reproducimos y corregimos en G3:
  - Las claves duplicadas se aceptaban y se quedaba el último valor, de modo que `price` pasaba de 1 a 999999.
  - Un entero de 5000 dígitos provocaba un `ValueError` no controlado.
  - Un *surrogate* provocaba un `UnicodeEncodeError` no controlado.
  - Se aceptaban nombres en blanco o con caracteres de control, y SKU con espacios o etiquetas.
  - No había control de profundidad.
- Prueba de sensibilidad: si en una prueba se reemplaza el validador por uno que acepta todo, solo DES-01 sigue cumpliendo. Los resultados no están fijados en el código.
