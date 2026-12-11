# Café Don Bigote Security Lab — Grupo 12
Seguridad en Sistemas Informáticos | Ciencia de la Computación — UNI

**Exposición: 12/12/2026 · 30 minutos · Enoc Rosales, Cristian Díaz y Maurizio Berdiales.**

## Objetivo y alcance
Investigar JWT Attacks, SSRF e Insecure Deserialization; reproducir conceptos en laboratorios autorizados y validar contramedidas propias en un entorno local independiente.

Caso de referencia: https://cafe-don-bigote.vercel.app/login. Solo contamos con el enlace, no con el código fuente. Mostrar el login y, si hay autorización y cuenta propia, observar tráfico normal con DevTools. No probar ataques en producción ni afirmar que existen vulnerabilidades o JWT sin evidencia. Los escenarios de proveedores e importación son hipotéticos, no funcionalidades confirmadas. No usar tokens, credenciales ni datos reales en evidencias.

## Qué hará cada integrante

| Responsable | Investigación y laboratorio | Código propio | Responsabilidad grupal |
|---|---|---|---|
| Enoc Rosales — JWT | Autenticación, autorización, firma, claims, algoritmos; paper NDSS; laboratorio JWT de PortSwigger | Validador PyJWT con algoritmo fijo, firma, expiración, emisor, audiencia y permisos; seis pruebas | Presentar la web y mantener app.py |
| Cristian Díaz — SSRF | Solicitudes backend, SSRF directa/blind, DNS, redirecciones; paper USENIX; laboratorio SSRF | Política de proveedores autorizados y transporte HTTP simulado; seis pruebas | Integrar pruebas y consolidar resultados |
| Maurizio Berdiales — Deserialización | Serialización nativa, tipos, gadget chains, RCE; paper ACM; laboratorio de deserialización | Importador JSON con Pydantic, límites y tipos explícitos; seis pruebas | Consolidar conclusiones y presentación |

Cada integrante entrega: módulo ejecutable, seis pruebas, análisis de un paper (pregunta, metodología, hallazgos con página y limitaciones), evidencia de laboratorio, instrucciones de ejecución y seis diapositivas. Trabajar en la carpeta asignada; coordinar cambios a archivos compartidos.

## Cronograma exacto (30 minutos)

| Minuto | Responsable | Actividad |
|---|---|---|
| 00–01 | Enoc | Introducción y web real |
| 01–03 | Enoc | Teoría JWT |
| 03–04 | Enoc | Paper |
| 04–06 | Enoc | Laboratorio autorizado |
| 06–09 | Enoc | Código propio |
| 09–10 | Enoc | Resultados |
| 10–12 | Cristian | Teoría SSRF y escenario hipotético |
| 12–14 | Cristian | Paper |
| 14–16 | Cristian | Laboratorio autorizado |
| 16–19 | Cristian | Código propio |
| 19–20 | Cristian | Resultados |
| 20–22 | Maurizio | Teoría y escenario hipotético |
| 22–23 | Maurizio | Paper |
| 23–25 | Maurizio | Laboratorio autorizado |
| 25–28 | Maurizio | Código propio |
| 28–29 | Maurizio | Resultados |
| 29–30 | Maurizio | Conclusiones |

Si las preguntas cuentan dentro del tiempo, ensayar 9 minutos por persona y reservar 3 minutos.

## Estructura y contrato de integración

- `01-jwt/`, `02-ssrf/`, `03-deserialization/`: README, src, tests, evidencias y papers por integrante.
- `app.py`: interfaz Streamlit inicial, carga el módulo seleccionado mediante `render()` de su archivo `src/demo.py`.
- `src/secure.py`: implementar controles propios. `src/demo.py`: integrar controles en la interfaz; no hardcodear resultados.
- `tests/test_*.py`: seis pruebas por tema. Los archivos iniciales están omitidos mediante pytest.skip hasta implementar los casos.
- `resultados/pruebas.csv`: 18 escenarios pendientes; completar resultados observados y evidencia.
- `caso-estudio/`: alcance y observaciones de la web.
- `exposicion/`: guion y diapositivas propuestas.

## Arranque (Python 3.11+)

```bash
python -m venv .venv
source .venv/bin/activate  # Linux/macOS; Windows: .venv\Scripts\activate
python -m pip install -r requirements.txt
python -m streamlit run app.py
python -m pytest -v
```

La interfaz es una plantilla funcional de navegación; no incluye las mitigaciones ni ataques implementados. Las pruebas inicialmente aparecen omitidas, no aprobadas. Tras integrar, ejecutar pytest y registrar evidencia real; fijar versiones instaladas para reproducibilidad. No desplegar laboratorios vulnerables en internet.

## Criterio de finalización
18 pruebas implementadas y ejecutadas; tres papers leídos; tres laboratorios documentados; evidencia de resultados y limitaciones; ensayo completo de 30 minutos con capturas de respaldo. Una prueba que falla debe registrarse como tal. No confundir validación JSON con demostración de ejecución de código por deserialización insegura.

## Referencias del ZIP original


### 01 — JWT
- **[1] Paper principal:** J. Yang et al., “Token Time Bomb: Evaluating JWT Implementations for Vulnerability Discovery,” NDSS, 2026. [Publicación oficial, PDF, slides y video](https://www.ndss-symposium.org/ndss-paper/token-time-bomb-evaluating-jwt-implementations-for-vulnerability-discovery/) · [DOI](https://doi.org/10.14722/ndss.2026.240697). Estudiar metodología de evaluación, resultados y mitigaciones.
- **[2] Estándar:** IETF, [RFC 7519 — JSON Web Token](https://www.rfc-editor.org/rfc/rfc7519.html).
- **[3] Buenas prácticas:** IETF, [RFC 8725 — JWT Best Current Practices](https://www.rfc-editor.org/rfc/rfc8725.html). Revisar sección 3.
- **[4] Guía técnica:** OWASP, [JSON Web Token Cheat Sheet for Java](https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_Cheat_Sheet.html).
- **[5] Clasificación:** MITRE, [CWE-347](https://cwe.mitre.org/data/definitions/347.html).
- **Práctica:** [PortSwigger JWT](https://portswigger.net/web-security/jwt).

### 02 — SSRF
- **[6] Paper principal:** M. Wessels, S. Koch, G. Pellegrino y M. Johns, “SSRF vs. Developers: A Study of SSRF-Defenses in PHP Applications,” USENIX Security, 2024. [Publicación oficial, paper y material](https://www.usenix.org/conference/usenixsecurity24/presentation/wessels). Estudiar metodología, fallas en defensas y límites de generalización a otros lenguajes.
- **[7] Paper complementario:** B. Jabiyev, O. Mirzaei, A. Kharraz y E. Kirda, “Preventing Server-Side Request Forgery Attacks,” ACM SAC, 2021. [DOI](https://doi.org/10.1145/3412841.3442036) · [Publicación de los autores](https://theseclab.org/publications/sac21.pdf). Estudiar aislamiento y separación de responsabilidades.
- **[8] Guía técnica:** OWASP, [SSRF Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html).
- **[9] Clasificación:** MITRE, [CWE-918](https://cwe.mitre.org/data/definitions/918.html).
- **Práctica:** [PortSwigger SSRF](https://portswigger.net/web-security/ssrf).

### 03 — Deserialización insegura
- **[10] Paper principal:** I. Sayar, A. Bartel, E. Bodden y Y. Le Traon, “An In-depth Study of Java Deserialization Remote-Code Execution Exploits and Vulnerabilities,” ACM TOSEM, publicado en línea en 2022, volumen de 2023. [DOI](https://doi.org/10.1145/3554732) · [Repositorio universitario](https://ris.uni-paderborn.de/record/33835). Estudiar el modelo de amenaza, metodología, resultados y limitaciones de los parches.
- **[11] Guía técnica:** OWASP, [Deserialization Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Deserialization_Cheat_Sheet.html).
- **[12] Clasificación:** MITRE, [CWE-502](https://cwe.mitre.org/data/definitions/502.html).
- **Práctica:** [PortSwigger Insecure Deserialization](https://portswigger.net/web-security/deserialization).

Los papers fundamentan la problemática; RFC, OWASP y MITRE justifican los controles; PortSwigger es material didáctico, no un paper. Buscar trabajos adicionales en [Google Scholar](https://scholar.google.com/), [ACM](https://dl.acm.org/), [IEEE Xplore](https://ieeexplore.ieee.org/) y [DBLP](https://dblp.org/). No citar resultados sin leer el trabajo y anotar su sección o página. Referencias principales contrastadas con las páginas de publicación; queda pendiente la lectura integral por el equipo.


