"""Contenido fijo de las páginas grupales: estilos, papers, arquitectura y guion del modo exposición.

Los datos de los papers se copian de los papers/ANALISIS.md de cada integrante, con su página o sección.
"""

from __future__ import annotations

# Colores de la marca y de las series (pareja validada con el script de dataviz).
MARRON, MARRON_2, DORADO, BEIGE = "#251E16", "#392C20", "#DCAD4B", "#F3F0E7"
SERIE_1, SERIE_2 = "#9C5A24", "#DCAD4B"

# Estilos acotados a clases grupal-*: no tocan las interfaces de los módulos.
CSS = f"""
<style>
.grupal-hero{{background:{MARRON};border-left:6px solid {DORADO};border-radius:10px;padding:18px 22px;margin-bottom:10px}}
.grupal-hero h1{{color:{DORADO};margin:0;font-size:1.9rem;letter-spacing:.5px}}
.grupal-hero p{{color:{BEIGE};margin:4px 0 0 0}}
.grupal-aviso{{display:inline-block;margin-top:10px;background:{MARRON_2};color:{BEIGE};border:1px solid {DORADO};
  border-radius:6px;padding:4px 10px;font-size:.85rem}}
.grupal-marca{{background:{MARRON};border-radius:8px;padding:10px 12px;margin-bottom:8px}}
.grupal-marca b{{color:{DORADO};font-size:1.05rem}}.grupal-marca span{{color:{BEIGE};font-size:.8rem}}
.grupal-tema{{display:inline-block;background:{BEIGE};color:{MARRON};border:1px solid #d8d2c2;border-radius:12px;
  padding:2px 9px;margin:2px 3px 2px 0;font-size:.8rem}}
.grupal-nota{{background:{BEIGE};border-left:4px solid {DORADO};border-radius:6px;padding:8px 12px;color:{MARRON}}}
</style>
"""

ICONO_ESTADO = {"Cumple": "✅ Cumple", "No cumple": "❌ No cumple", "Pendiente": "○ Pendiente",
                "Error de ejecución": "⚠️ Error de ejecución"}

# Papers principales, tal como quedaron verificados en cada ANALISIS.md.
PAPERS = (
    {
        "modulo": "jwt", "analisis": "01-jwt/papers/ANALISIS.md",
        "titulo": "Token Time Bomb: Evaluating JWT Implementations for Vulnerability Discovery",
        "autores": "J. Yang, E. Wang, J. Chen, Q. Wang, Y. Zhang, H. Duan, W. Xie y B. Wang",
        "anio": "2026", "publicacion": "NDSS Symposium 2026, San Diego (CA)",
        "fuente": "https://doi.org/10.14722/ndss.2026.240697",
        "problema": "Las bibliotecas JWT introducen fallos como evasión de firma, suplantación de tokens y "
                    "denegación de servicio, y faltaba un estudio sistemático (p. 1).",
        "metodologia": "Fuzzer JWTeemo basado en gramática FBNF, guiado por MCTS, con análisis diferencial entre "
                       "43 bibliotecas de 10 lenguajes y un detector de consumo de recursos (pp. 3–7).",
        "hallazgos": "31 vulnerabilidades nuevas en 17 bibliotecas, 20 con CVE; confusión de algoritmos, de formato "
                     "y DoS por compresión o PBES2 (p. 1–2; Tabla I, p. 8). PyJWT 2.8.0 no figura en la Tabla I.",
        "limitaciones": "Decidir si una discrepancia es vulnerabilidad sigue siendo manual; 35,1 % de las "
                        "diferencias se debían a soporte distinto entre bibliotecas (pp. 9 y 13).",
        "codigo": "ALGORITMOS_PERMITIDOS y _verificar_cabecera (algoritmo fijado por el servidor), "
                  "_verificar_formato (solo forma compacta) y MAX_TOKEN_BYTES. Experimentos JWT-02 y JWT-06.",
    },
    {
        "modulo": "ssrf", "analisis": "02-ssrf/papers/ANALISIS.md",
        "titulo": "SSRF vs. Developers: A Study of SSRF-Defenses in PHP Applications",
        "autores": "M. Wessels, S. Koch, G. Pellegrino y M. Johns",
        "anio": "2024", "publicacion": "33rd USENIX Security Symposium, pp. 6777–6794",
        "fuente": "https://www.usenix.org/conference/usenixsecurity24/presentation/wessels",
        "problema": "¿Qué defensas contra SSRF existen y las usan los desarrolladores PHP? (RQ1–RQ4, §2.3, p. 6779).",
        "metodologia": "Revisión sistemática, encuesta de frameworks PHP y análisis estático con SURFER sobre "
                       "27.078 proyectos de GitHub, con revisión manual de cada flujo (§3–§5).",
        "hallazgos": "De 158 flujos de aplicaciones, 39 eran trivialmente explotables; ninguno usaba defensa DNS ni "
                     "pinning; solo 2 aplicaciones (3 flujos) se defendían bien y ambas con allowlist (§5.3, pp. 6786–6787).",
        "limitaciones": "Análisis estático con falsos negativos, solo PHP open source y sin medir explotabilidad en "
                        "despliegues reales (§6.1, p. 6789).",
        "codigo": "POLITICA_PROVEEDORES (allowlist), validar_resolucion e ip_en_rango_prohibido, pinning modelado y "
                  "cliente con follow_redirects=False. Experimentos SSRF-02, SSRF-03 y SSRF-04.",
    },
    {
        "modulo": "des", "analisis": "03-deserialization/papers/ANALISIS.md",
        "titulo": "An In-depth Study of Java Deserialization Remote-Code Execution Exploits and Vulnerabilities",
        "autores": "I. Sayar, A. Bartel, E. Bodden y Y. Le Traon",
        "anio": "2022 (en línea); volumen 2023", "publicacion": "ACM Transactions on Software Engineering and Methodology",
        "fuente": "https://doi.org/10.1145/3554732",
        "problema": "Cómo se explotan, introducen y corrigen las vulnerabilidades de deserialización nativa de Java "
                    "que llevan a RCE mediante gadget chains (resumen, p. 1).",
        "metodologia": "256.515 experimentos con payloads de ysoserial sobre 1.410 jars de 14 bibliotecas y 147 JVM, "
                       "más el análisis manual de 104 CVE de Java (pp. 3, 8 y 10–11, versión arXiv).",
        "hallazgos": "Corregir una debilidad tardó en promedio casi seis años; 6 de 14 bibliotecas siguen sin "
                     "corrección; las listas de permitidos y bloqueados no son infalibles (pp. 1, 3 y 16).",
        "limitaciones": "Solo Java y ysoserial; páginas de la versión arXiv; volumen y páginas de TOSEM pendientes de "
                        "verificación (§5, p. 24).",
        "codigo": "parse_product_json con json.loads estricto y Product (extra='forbid', strict=True); "
                  "ARBITRARY_TYPE_KEYS es solo diagnóstico. Experimentos DES-03 y DES-06.",
    },
)

ARQUITECTURA_DOT = f"""
digraph {{
  rankdir=TB; compound=true; nodesep=0.35; ranksep=0.45;
  node [shape=box, style="rounded,filled", fillcolor="{BEIGE}", color="{MARRON_2}", fontname="Helvetica", fontsize=11];
  edge [color="{MARRON_2}"];
  usuario [label="Usuario\\n(navegador local)", shape=ellipse, fillcolor="white"];
  subgraph cluster_app {{
    label="Proceso Streamlit (127.0.0.1) — límite de confianza: la entrada del usuario"; color="{DORADO}"; fontname="Helvetica";
    app [label="app.py\\nmenú y carga con runpy", fillcolor="{MARRON}", fontcolor="{DORADO}"];
    grupo [label="grupo/\\nadaptadores y Dashboard"];
    jwt [label="jwt_lab\\nvalidate_token → autorizar"];
    ssrf [label="ssrf_lab\\nconsultar_proveedor_seguro"];
    des [label="deserialization_lab\\nparse_product_json"];
    sim [label="Infraestructura simulada\\nResolverSimulado + MockTransport", fillcolor="white"];
  }}
  res [label="Resultados tipados\\nResultadoJWT / ResultadoExperimento / ResultadoDES"];
  evid [label="Evidencias\\nresultados/pruebas.csv y evidencias/", shape=folder];
  tests [label="pytest + AppTest\\nred real bloqueada", shape=component];
  usuario -> app [label="clic / datos ficticios"];
  app -> grupo; app -> jwt [label="render()"]; app -> ssrf; app -> des;
  grupo -> jwt [label="ejecutar_todos()", style=dashed]; grupo -> ssrf [style=dashed]; grupo -> des [style=dashed];
  ssrf -> sim [label="DNS y HTTP simulados"];
  jwt -> res; ssrf -> res; des -> res; res -> evid [label="exportar()"];
  tests -> jwt [style=dotted]; tests -> ssrf [style=dotted]; tests -> des [style=dotted]; tests -> app [style=dotted];
}}
"""

# Punto de validación de cada módulo y su funcionalidad hipotética en Café Don Bigote.
VALIDACIONES = (
    {"Módulo": "JWT", "Funcionalidad hipotética": "Acceso de empleados a inventario, ventas y reportes",
     "Dato no confiable": "Token recibido", "Punto de validación": "validate_token (firma, claims) y luego autorizar (permiso)"},
    {"Módulo": "SSRF", "Funcionalidad hipotética": "Consulta de catálogos de proveedores de café",
     "Dato no confiable": "Identificador de proveedor", "Punto de validación": "Allowlist, resolución validada, IP fijada y redirecciones bloqueadas"},
    {"Módulo": "DES", "Funcionalidad hipotética": "Importación de productos en JSON",
     "Dato no confiable": "Texto JSON del producto", "Punto de validación": "Tamaño en bytes, parser estricto, esquema Product y reglas de negocio"},
)

# Guion de 30 minutos: (bloque, minutos, página, claves de estado a preseleccionar, qué mostrar).
EXPOSICION = (
    ("Introducción grupal", "00:00–01:00", "Dashboard general", {},
     "Problema común: datos no confiables que cruzan un límite de confianza. Indicadores en vivo."),
    ("JWT — firma inválida", "06:00–07:30", "JWT — Enoc",
     {"jwt_seccion": "Experimentos oficiales", "jwt_exp_sel": "JWT-02"},
     "Payload alterado sin volver a firmar: la firma HMAC lo rechaza."),
    ("JWT — permisos insuficientes", "07:30–09:00", "JWT — Enoc",
     {"jwt_seccion": "Experimentos oficiales", "jwt_exp_sel": "JWT-05"},
     "Token válido que no da acceso a todo: la autorización es otro paso."),
    ("SSRF — resolución restringida", "16:00–17:30", "SSRF — Cristian",
     {"ssrf_seccion": "Contramedidas", "ssrf_ejemplo_sel": "SSRF-03"},
     "Proveedor permitido cuyo nombre resuelve a una IP interna: se bloquea antes del transporte."),
    ("SSRF — redirección", "17:30–19:00", "SSRF — Cristian",
     {"ssrf_seccion": "Contramedidas", "ssrf_ejemplo_sel": "SSRF-04"},
     "302 hacia un panel interno: no se sigue y no hay segunda solicitud."),
    ("DES — tipo arbitrario", "25:00–26:30", "Deserialización — Maurizio",
     {"des_seccion": "Experimentos oficiales", "des_exp_sel": "DES-06"},
     "Marcador inerte __type__: el esquema cerrado no reconstruye clases."),
    ("DES — importación válida e inválida", "26:30–28:00", "Deserialización — Maurizio",
     {"des_seccion": "Importación segura de productos"},
     "Mismo formulario: un producto válido se acepta y uno con campo extra se rechaza."),
    ("Resultados de los 18 experimentos", "28:00–29:00", "Resultados consolidados", {},
     "Tabla filtrable, gráficos y descargas que coinciden con lo mostrado."),
    ("Conclusiones", "29:00–30:00", "Arquitectura y seguridad", {},
     "Tres controles en tres límites de confianza; las pruebas son evidencia, no garantía absoluta."),
)
