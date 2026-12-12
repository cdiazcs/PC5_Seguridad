"""Interfaz Streamlit del módulo de deserialización (Maurizio Berdiales). app.py la carga con runpy y llama a render()."""

import importlib.util
import inspect
import json
import sys
from dataclasses import asdict
from datetime import datetime
from pathlib import Path

import pandas as pd
import streamlit as st

# Registra src/ como paquete "deserialization_lab" sin tocar sys.path (evita choques con otros secure.py).
if "deserialization_lab" not in sys.modules:
    _spec = importlib.util.spec_from_loader("deserialization_lab", loader=None, is_package=True)
    _paquete = importlib.util.module_from_spec(_spec)
    _paquete.__path__ = [str(Path(__file__).resolve().parent)]
    sys.modules["deserialization_lab"] = _paquete

from deserialization_lab.secure import DeserializationError, MAX_INPUT_BYTES, parse_product_json  # noqa: E402
from deserialization_lab import secure  # noqa: E402
from deserialization_lab import scenarios as sc  # noqa: E402

SECCIONES = ("Dashboard", "Fundamentos de deserialización", "Contramedidas y validación",
             "Experimentos oficiales", "Importación segura de productos", "Resultados y código")
MAX_INVENTARIO = 20

# Productos ficticios para la importación (no son productos ni precios reales).
PRESETS = {
    "Café molido (válido)": sc.PRODUCTO,
    "Café en grano (válido)": {"name": "Café en grano tostado medio", "sku": "GRANO-250", "price": 18.9, "quantity": 35},
    "Filtros de papel (válido)": {"name": "Filtros de papel N.º 4", "sku": "FILTRO-04", "price": 6.0, "quantity": 120},
    "Precio negativo (inválido)": {"name": "Café molido", "sku": "CAFE-001", "price": -1.0, "quantity": 20},
    "Campo extra (inválido)": {**sc.PRODUCTO, "descuento": 90},
}

# Estilos acotados a clases des-*: no alteran los módulos de los compañeros.
CSS = """
<style>
.des-hdr{background:#251E16;border-left:6px solid #DCAD4B;border-radius:10px;padding:16px 20px;margin-bottom:8px}
.des-hdr h2{color:#DCAD4B;margin:0;font-size:1.6rem}
.des-hdr p{color:#F3F0E7;margin:4px 0 0 0}
.des-aviso{display:inline-block;margin-top:10px;background:#392C20;color:#F3F0E7;border:1px solid #DCAD4B;
  border-radius:6px;padding:4px 10px;font-size:.85rem}
.des-card{background:#F3F0E7;border:1px solid #d8d2c2;border-radius:8px;padding:8px 10px;color:#251E16;
  margin-bottom:6px;min-height:66px;font-size:.85rem}
.des-completada{border-left:6px solid #2E7D32}.des-rechazo{border-left:6px solid #B3261E;background:#fbeaea}
.des-no_ejecutada{border-left:6px solid #9e9e9e;opacity:.6}
.des-feynman{background:#F3F0E7;border-left:4px solid #DCAD4B;border-radius:6px;padding:8px 12px;color:#251E16}
</style>
"""
ICONO = {"completada": "✅ Completada", "rechazo": "⛔ Rechazó la operación", "no_ejecutada": "○ No ejecutada"}


def render():
    # Configuramos el estilo y la cabecera del módulo.
    st.markdown(CSS, unsafe_allow_html=True)
    st.markdown(
        '<div class="des-hdr"><h2>DON BIGOTE — Insecure Deserialization Lab</h2>'
        "<p>Maurizio Berdiales | Grupo 12 | Ciencia de la Computación — UNI</p>"
        '<span class="des-aviso">Importación hipotética de productos ficticios. Solo JSON de datos; '
        "no se reconstruyen objetos nativos ni hay conexión con sistemas reales.</span></div>",
        unsafe_allow_html=True,
    )
    if "des_lote" not in st.session_state:
        _ejecutar_lote()
    seccion = st.radio("Sección", SECCIONES, horizontal=True, key="des_seccion", label_visibility="collapsed")
    {
        "Dashboard": _dashboard,
        "Fundamentos de deserialización": _fundamentos,
        "Contramedidas y validación": _contramedidas,
        "Experimentos oficiales": _experimentos,
        "Importación segura de productos": _importacion,
        "Resultados y código": _resultados,
    }[seccion]()


# --- utilidades ---

def _ejecutar_lote():
    resultados = sc.ejecutar_todos()  # ejecución real de parse_product_json, nunca valores fijos
    st.session_state["des_lote"] = {"resultados": resultados, "resumen": sc.resumir(resultados),
                                    "momento": datetime.now().strftime("%H:%M:%S")}
    st.session_state["des_ejecuciones"] = st.session_state.get("des_ejecuciones", 0) + 1


def _feynman(texto):
    st.markdown(f'<div class="des-feynman">💡 <b>En palabras simples:</b> {texto}</div>', unsafe_allow_html=True)


def _vista_previa(raw: str, limite: int = 300) -> str:
    return raw if len(raw) <= limite else raw[:limite] + f"… (+{len(raw) - limite} caracteres)"


def _pipeline(decision):
    estados = sc.estado_etapas(decision)
    for fila in (range(0, 5), range(5, len(secure.ETAPAS))):
        columnas = st.columns(5)
        for col, i in zip(columnas, fila):
            col.markdown(f'<div class="des-card des-{estados[i]}"><b>{i + 1}. {secure.ETAPAS[i]}</b><br>'
                         f"{ICONO[estados[i]]}</div>", unsafe_allow_html=True)
    st.caption("El orden de las etapas es el orden real del código de parse_product_json: una etapa solo figura "
               "como completada si el código avanzó más allá de ella.")


def _tabla(resultados):
    tabla = pd.DataFrame([asdict(r) for r in resultados])
    tabla["cumple"] = tabla["cumple"].map({True: "✅ Sí", False: "❌ No"})
    return tabla


def _mostrar_decision(decision, raw):
    c1, c2, c3 = st.columns(3)
    c1.metric("Bytes UTF-8", len(raw.encode("utf-8")) if isinstance(raw, str) else "—")
    c2.metric("Caracteres", len(raw) if isinstance(raw, str) else "—")
    c3.metric("Decisión", decision.observado)
    if decision.producto is not None:
        st.success("Producto aceptado: superó todas las etapas.")
        st.json(decision.producto.model_dump())
    else:
        st.error(f"Entrada rechazada: {decision.motivo}")
        st.markdown(f"**Categoría:** {decision.categoria} · **Control:** {sc.CONTROLES[decision.codigo]}")
    _pipeline(decision)


# --- 1. Dashboard ---

def _dashboard():
    lote = st.session_state["des_lote"]
    resumen = lote["resumen"]
    st.caption(f"Ejecución #{st.session_state['des_ejecuciones']} de los seis experimentos oficiales · {lote['momento']}")
    f1 = st.columns(3)
    f1[0].metric("Experimentos ejecutados", resumen["total"])
    f1[1].metric("Cumplen la especificación", f"{resumen['cumplen']}/{resumen['total']}")
    f1[2].metric("Tasa de cumplimiento", f"{resumen['tasa_cumplimiento']:.0%}")
    f2 = st.columns(3)
    f2[0].metric("Productos aceptados", resumen["aceptados"])
    f2[1].metric("Entradas rechazadas", resumen["rechazados"])
    f2[2].metric("Controles aplicados", resumen["controles_aplicados"])
    st.dataframe(_tabla(lote["resultados"])[["id", "descripcion", "esperado", "observado", "etapa_decisiva", "cumple"]],
                 hide_index=True, width="stretch")
    st.button("🔄 Reejecutar los seis experimentos", key="des_btn_dashboard", on_click=_ejecutar_lote)
    _feynman("recibir un pedido por escrito y anotarlo en un formulario con casillas fijas es seguro; "
             "dejar que el papel diga qué máquina encender no lo es. Aquí solo existen las casillas de Product.")


# --- 2. Fundamentos ---

CONCEPTOS = [
    ("Serialización", "Convertir datos u objetos en bytes o texto para guardarlos o enviarlos."),
    ("Deserialización", "Convertir esos bytes de vuelta en datos u objetos del programa."),
    ("Parsing JSON", "Leer texto JSON y obtener solo datos simples: dict, list, str, números, bool y null."),
    ("Reconstrucción de objetos", "Crear instancias de clases a partir de la entrada; el formato decide qué clase."),
    ("Validación por esquema", "Comparar los datos con un contrato fijo (Product) antes de usarlos."),
    ("Deserialización nativa insegura", "pickle, Java ObjectInputStream y similares: la entrada puede elegir la "
                                         "clase y disparar código de esa clase durante la reconstrucción."),
    ("Ejecución remota de código (RCE)", "Consecuencia posible de lo anterior si existen gadgets en el "
                                          "classpath o en el entorno. Aquí solo se explica; no se reproduce."),
    ("Agotamiento de recursos", "Entradas enormes, muy anidadas o con números gigantes que consumen CPU o memoria."),
]


def _fundamentos():
    st.markdown("#### Conceptos clave")
    st.dataframe(pd.DataFrame(CONCEPTOS, columns=["Concepto", "Significado"]), hide_index=True, width="stretch")
    c1, c2 = st.columns(2)
    c1.markdown("**Flujo inseguro (conceptual)**\n\n1. Bytes no confiables\n2. Deserializador nativo\n"
                "3. La entrada indica la **clase** a reconstruir\n4. Métodos de la clase se ejecutan al "
                "reconstruirla (*gadgets*)\n5. Riesgo de RCE o de efectos no previstos")
    c2.markdown("**Flujo de este laboratorio**\n\n1. Texto UTF-8 acotado\n2. `json.loads` estricto (solo datos)\n"
                "3. Un `dict` sin comportamiento\n4. `Product` con `extra='forbid'` y tipos estrictos\n"
                "5. Reglas de negocio y luego, solo entonces, se usa el producto")
    st.info("El escenario de importación de productos es hipotético. No afirmamos que Café Don Bigote tenga esta "
            "vulnerabilidad ni que este código reproduzca un ataque RCE.")
    _feynman("un JSON es una lista de compras: solo dice qué hay. Un objeto serializado nativo puede ser "
             "un control remoto: al abrirlo, el programa obedece botones que no eligió.")


# --- 3. Contramedidas ---

def _contramedidas():
    st.markdown("#### Pipeline defensivo con entradas inertes")
    caso = st.selectbox("Entrada de prueba (datos ficticios)", list(sc.CASOS), key="des_caso")
    raw, esperado = sc.CASOS[caso]
    st.code(_vista_previa(raw) or "(vacía)", language="json")
    if st.button("Analizar entrada", key="des_btn_analizar", type="primary"):
        st.session_state["des_analisis"] = (caso, sc.analizar(raw))
    analisis = st.session_state.get("des_analisis")
    if analisis is not None and analisis[0] == caso:
        _mostrar_decision(analisis[1], raw)
        st.caption(f"Código esperado por la política: `{esperado}` · observado: `{analisis[1].codigo}`")
    st.warning("La lista de marcadores (__class__, py/object, @class…) solo produce un mensaje más claro. "
               "La defensa real es no reconstruir objetos y exigir un esquema cerrado.")


# --- 4. Experimentos ---

def _experimentos():
    exp_id = st.selectbox("Experimento oficial", list(sc.EXPERIMENTOS), key="des_exp_sel",
                          format_func=lambda i: f"{i} — {sc.EXPERIMENTOS[i].descripcion}")
    uno, todos = st.columns(2)
    if uno.button("▶ Ejecutar experimento", key="des_btn_uno", type="primary"):
        st.session_state["des_individual"] = sc.ejecutar_experimento(exp_id)
    todos.button("▶▶ Ejecutar los seis experimentos", key="des_btn_todos", on_click=_ejecutar_lote)
    actual = st.session_state.get("des_individual")
    if actual is not None and actual.id == exp_id:
        entrada = sc.EXPERIMENTOS[exp_id].entrada
        st.markdown(f"#### {actual.id} — {actual.descripcion}")
        st.code(_vista_previa(entrada), language="json")
        c1, c2, c3 = st.columns(3)
        c1.metric("Esperado", actual.esperado)
        c2.metric("Observado", actual.observado)
        c3.metric("Cumple", "Sí" if actual.cumple else "No")
        st.markdown(f"**Motivo:** {actual.motivo}  \n**Control responsable:** {actual.control}  \n"
                    f"**Etapa decisiva:** {actual.etapa_decisiva} · **Bytes:** {actual.bytes_entrada} · "
                    f"**Caracteres:** {actual.caracteres_entrada}")
        _pipeline(sc.analizar(entrada))
    st.markdown("#### Último lote de los seis experimentos")
    st.dataframe(_tabla(st.session_state["des_lote"]["resultados"]), hide_index=True, width="stretch")


# --- 5. Importación ---

def _cargar_preset():
    st.session_state["des_json"] = json.dumps(PRESETS[st.session_state["des_preset"]], ensure_ascii=False, indent=2)


def _importacion():
    st.markdown("#### Importar un producto ficticio")
    st.caption("Los productos aceptados se guardan solo en la sesión (memoria); no hay base de datos.")
    st.selectbox("Producto de ejemplo", list(PRESETS), key="des_preset", on_change=_cargar_preset)
    if "des_json" not in st.session_state:
        _cargar_preset()
    raw = st.text_area("JSON del producto", height=200, key="des_json",
                       help=f"Máximo {MAX_INPUT_BYTES} bytes UTF-8. Solo datos: name, sku, price, quantity.")
    if st.button("Validar y importar", key="des_btn_importar", type="primary"):
        # El producto solo se muestra si superó todas las etapas.
        try:
            product = parse_product_json(raw)
        except DeserializationError as exc:
            st.error(str(exc))
            _pipeline(sc.analizar(raw))
        else:
            st.success("Producto aceptado")
            st.json(product.model_dump())
            inventario = st.session_state.setdefault("des_inventario", [])
            inventario.append(product.model_dump())
            del inventario[:-MAX_INVENTARIO]
    if st.session_state.get("des_inventario"):
        st.markdown("**Productos importados en esta sesión (temporal)**")
        st.dataframe(pd.DataFrame(st.session_state["des_inventario"]), hide_index=True, width="stretch")


# --- 6. Resultados y código ---

def _resultados():
    lote = st.session_state["des_lote"]
    tabla = _tabla(lote["resultados"])
    st.dataframe(tabla, hide_index=True, width="stretch")
    datos_json = json.dumps({"resumen": lote["resumen"], "experimentos": [asdict(r) for r in lote["resultados"]]},
                            ensure_ascii=False, indent=2)
    c1, c2 = st.columns(2)
    c1.download_button("Descargar CSV", tabla.to_csv(index=False).encode("utf-8"), "resultados_des.csv", "text/csv",
                       key="des_descarga_csv")
    c2.download_button("Descargar JSON", datos_json.encode("utf-8"), "resultados_des.json", "application/json",
                       key="des_descarga_json")
    st.markdown("#### Funciones importantes")
    st.markdown("- `parse_product_json(raw)`: pipeline completo; devuelve `Product` o lanza `DeserializationError`.\n"
                "- `Product`: esquema Pydantic con `extra='forbid'` y `strict=True`.\n"
                "- `_verificar_reglas_de_negocio`: nombre, SKU y precio en céntimos.\n"
                "- `scenarios.analizar` y `ejecutar_experimento`: traducen la decisión real a un resultado tipado.")
    for objeto in (secure.parse_product_json, secure.Product, secure._verificar_reglas_de_negocio):
        with st.expander(objeto.__name__):
            st.code(inspect.getsource(objeto), language="python")
    st.markdown("#### Restricciones y limitaciones")
    st.markdown(f"- Tamaño máximo {MAX_INPUT_BYTES} bytes UTF-8; profundidad máxima {secure.MAX_DEPTH}; enteros de "
                f"hasta {secure.MAX_INT_DIGITS} dígitos.\n- No se reproduce ninguna cadena de gadgets ni RCE: la "
                "comparación con la deserialización nativa es conceptual.\n- El escenario de importación es "
                "hipotético y los productos son ficticios.")
