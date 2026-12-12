"""Interfaz Streamlit del módulo SSRF. app.py la carga con runpy.run_path y llama a render()."""

import importlib.util
import sys
from pathlib import Path

import pandas as pd
import streamlit as st

# Registra src/ como paquete "ssrf_lab" sin tocar sys.path (evita choques con otros módulos).
SRC = Path(__file__).resolve().parent
if "ssrf_lab" not in sys.modules:
    _spec = importlib.util.spec_from_loader("ssrf_lab", loader=None, is_package=True)
    _paquete = importlib.util.module_from_spec(_spec)
    _paquete.__path__ = [str(SRC)]
    sys.modules["ssrf_lab"] = _paquete

from ssrf_lab import presentacion as pr  # noqa: E402
from ssrf_lab.experiments import EXPERIMENTOS, NOTA_SSRF_03, ejecutar_experimento, fila_csv  # noqa: E402
from ssrf_lab.scenarios import ESCENARIOS, ejecutar_escenario  # noqa: E402
from ssrf_lab.secure import consultar_proveedor_seguro, validar_identificador, validar_resolucion  # noqa: E402
from ssrf_lab import secure  # noqa: E402

SECCIONES = ("Dashboard", "Problemática SSRF", "Contramedidas", "Experimentos oficiales",
             "Resultados científicos", "Arquitectura y código")

# Colores de series validados con el script de dataviz (DNS, HTTP, no autorizadas).
COLOR_DNS, COLOR_HTTP, COLOR_NO_AUT = "#9C5A24", "#DCAD4B", "#B3261E"

EJEMPLOS = {
    "SSRF-01": "Proveedor legítimo (PRV-A)",
    "SSRF-02": "Identificador desconocido (PRV-Z)",
    "SSRF-03": "Resolución restringida (PRV-A + DNS manipulado)",
    "SSRF-04": "Redirección (PRV-C)",
    "SSRF-05": "Fallo DNS (PRV-D)",
}

# Estilos acotados a clases ssrf-*: no alteran los módulos de los compañeros.
CSS = """
<style>
.ssrf-hdr{background:#251E16;border-left:6px solid #DCAD4B;border-radius:10px;padding:16px 20px;margin-bottom:8px}
.ssrf-hdr h2{color:#DCAD4B;margin:0;font-size:1.6rem;letter-spacing:.5px}
.ssrf-hdr p{color:#F3F0E7;margin:4px 0 0 0}
.ssrf-aviso{display:inline-block;margin-top:10px;background:#392C20;color:#F3F0E7;border:1px solid #DCAD4B;
  border-radius:6px;padding:4px 10px;font-size:.85rem}
.ssrf-etapa{border-radius:8px;padding:8px 10px;margin-bottom:6px;font-size:.85rem;background:#F3F0E7;
  border:1px solid #d8d2c2;color:#392C20;min-height:62px}
.ssrf-completada{border-left:6px solid #2E7D32}
.ssrf-rechazo{border-left:6px solid #B3261E;background:#fbeaea}
.ssrf-no_ejecutada{opacity:.55;border-left:6px solid #9e9e9e}
.ssrf-feynman{background:#F3F0E7;border-left:4px solid #DCAD4B;border-radius:6px;padding:8px 12px;color:#251E16}
</style>
"""

ICONO_ETAPA = {pr.COMPLETADA: "✅ Completada", pr.RECHAZO: "⛔ Rechazó la operación", pr.NO_EJECUTADA: "○ No ejecutada"}
ICONO_TIPO = {"Aceptación": "✅", "Bloqueo de seguridad": "⛔", "Fallo operativo": "⚠️"}


def render():
    # Configuramos el estilo y la cabecera del módulo.
    st.markdown(CSS, unsafe_allow_html=True)
    st.markdown(
        '<div class="ssrf-hdr"><h2>DON BIGOTE — SSRF Security Lab</h2>'
        "<p>Cristian Díaz | Grupo 12 | Ciencia de la Computación — UNI</p>"
        '<span class="ssrf-aviso">Entorno experimental independiente. DNS y HTTP simulados. '
        "Sin conexiones a sistemas reales.</span></div>",
        unsafe_allow_html=True,
    )
    if "ssrf_lote" not in st.session_state:
        st.session_state["ssrf_lote"] = pr.ejecutar_lote()  # primera ejecución de los seis experimentos
        st.session_state["ssrf_ejecuciones"] = 1
    seccion = st.radio("Sección", SECCIONES, horizontal=True, key="ssrf_seccion", label_visibility="collapsed")
    {
        "Dashboard": _dashboard,
        "Problemática SSRF": _problematica,
        "Contramedidas": _contramedidas,
        "Experimentos oficiales": _experimentos,
        "Resultados científicos": _resultados,
        "Arquitectura y código": _arquitectura,
    }[seccion]()


# --- utilidades de interfaz ---

def _feynman(texto):
    st.markdown(f'<div class="ssrf-feynman">💡 <b>En palabras simples:</b> {texto}</div>', unsafe_allow_html=True)


def _reejecutar_lote():
    st.session_state["ssrf_lote"] = pr.ejecutar_lote()
    st.session_state["ssrf_ejecuciones"] = st.session_state.get("ssrf_ejecuciones", 0) + 1


def _ir(seccion, **valores):
    # Callback del modo exposición: cambia de sección y preselecciona un caso.
    st.session_state["ssrf_seccion"] = seccion
    for clave, valor in valores.items():
        st.session_state[clave] = valor


def _metricas_contadores(contadores, codigo_http):
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Intentos DNS", contadores.intentos_dns)
    c2.metric("Solicitudes HTTP", contadores.solicitudes_http)
    c3.metric("No autorizadas", contadores.solicitudes_no_autorizadas)
    c4.metric("Código HTTP", "—" if codigo_http is None else codigo_http)


def _tabla_lote(lote):
    tabla = pd.DataFrame([fila_csv(r) for r in lote["resultados"]])
    tabla["codigo_http"] = tabla["codigo_http"].astype(str)  # mezcla "" y enteros: se muestra como texto
    return tabla


# --- 1. Dashboard ---

def _dashboard():
    lote = st.session_state["ssrf_lote"]
    resumen = lote["resumen"]
    st.caption(f"Ejecución #{st.session_state['ssrf_ejecuciones']} de los seis experimentos oficiales · {lote['momento']}")
    fila1 = st.columns(4)
    fila1[0].metric("Experimentos ejecutados", resumen.total)
    fila1[1].metric("Cumplen la especificación", f"{resumen.cumplen}/{resumen.total}")
    fila1[2].metric("Tasa de cumplimiento", f"{resumen.tasa_cumplimiento:.0%}")
    fila1[3].metric("Solicitudes HTTP simuladas", resumen.solicitudes_http)
    fila2 = st.columns(4)
    fila2[0].metric("Solicitudes no autorizadas", resumen.solicitudes_no_autorizadas)
    fila2[1].metric("Legítimas aceptadas", f"{resumen.legitimas_aceptadas}/{resumen.legitimas_total}")
    fila2[2].metric("Indebidas bloqueadas", f"{resumen.indebidas_bloqueadas}/{resumen.indebidas_total}")
    fila2[3].metric("Fallos operativos controlados",
                    f"{resumen.fallos_operativos_controlados}/{resumen.fallos_operativos_total}")
    st.caption("Indicadores de los 6 experimentos oficiales ejecutados ahora. No son las pruebas pytest del módulo "
               "(evidencia abajo) ni los casos complementarios, y el cumplimiento no es un porcentaje de seguridad.")
    st.button("🔄 Ejecutar nuevamente los seis experimentos", key="ssrf_btn_dashboard", on_click=_reejecutar_lote)

    datos = pd.DataFrame([
        {"Experimento": r.experimento.id, "DNS": r.resultado.contadores.intentos_dns,
         "HTTP": r.resultado.contadores.solicitudes_http,
         "No autorizadas": r.resultado.contadores.solicitudes_no_autorizadas}
        for r in lote["resultados"]
    ])
    izquierda, derecha = st.columns([3, 2])
    with izquierda:
        st.markdown("**DNS, HTTP y solicitudes no autorizadas por experimento**")
        st.bar_chart(datos, x="Experimento", y=["DNS", "HTTP", "No autorizadas"],
                     color=[COLOR_DNS, COLOR_HTTP, COLOR_NO_AUT], stack=False, y_label="Cantidad")
    with derecha:
        st.markdown("**Vista de tabla**")
        st.dataframe(datos, hide_index=True, width="stretch")

    evidencia = pr.leer_evidencia_pytest()
    if evidencia:
        st.info(f"Evidencia histórica de pytest (no ejecutada por esta interfaz): **{evidencia['resumen']}** — "
                f"archivo `evidencias/{evidencia['archivo']}`, registrado el {evidencia['fecha']}.")
    _feynman("el servidor solo debe llamar a los proveedores de su libreta. Las tarjetas cuentan cuántas "
             "llamadas hizo y si alguna fue a un lugar prohibido (debe ser 0).")
    with st.expander("🎤 Modo exposición: recorrido de 3 minutos"):
        pasos = [
            ("1. Dashboard: indicadores en vivo", "Dashboard", {}),
            ("2. Problemática: SIM-03 (HTTP 200 sin autorización)", "Problemática SSRF", {"ssrf_sim_sel": "SIM-03"}),
            ("3. PRV-X sin política frente a con política", "Problemática SSRF", {"ssrf_sim_sel": "SIM-03"}),
            ("4. SSRF-03: etapa que bloquea la resolución", "Contramedidas", {"ssrf_ejemplo_sel": "SSRF-03"}),
            ("5. SSRF-04: control de redirecciones", "Contramedidas", {"ssrf_ejemplo_sel": "SSRF-04"}),
            ("6. Proveedor legítimo con catálogo", "Experimentos oficiales", {"ssrf_exp_sel": "SSRF-01"}),
            ("7. Ejecutar los seis experimentos", "Experimentos oficiales", {}),
            ("8. Resultados científicos", "Resultados científicos", {}),
        ]
        for i, (texto, seccion, valores) in enumerate(pasos):
            st.button(texto, key=f"ssrf_paso_{i}", on_click=_ir, args=(seccion,), kwargs=valores)


# --- 2. Problemática ---

def _problematica():
    _feynman("sin política, el servidor obedece cualquier dirección guardada. SIM-03 recibe un <b>200 OK</b> de un "
             "panel interno: la llamada «funcionó», pero nunca debió hacerse.")
    sim_id = st.selectbox("Escenario experimental (catálogo cerrado)", list(ESCENARIOS), key="ssrf_sim_sel",
                          format_func=lambda i: f"{i} — {ESCENARIOS[i].nombre}")
    r = ejecutar_escenario(sim_id)
    st.markdown(f"**{r.nombre}** · {r.descripcion_negocio}")
    _metricas_contadores(r.contadores, r.codigo_http)
    if r.ruptura_limite_confianza:
        st.error(f"⛔ Límite de confianza ROTO: decisión observada `{r.decision.value}` con HTTP {r.codigo_http}. "
                 f"Campos recibidos (solo nombres): {', '.join(r.campos_recibidos)}")
    else:
        st.success(f"✅ Límite de confianza respetado · decisión observada `{r.decision.value}`")
    if sim_id == "SIM-04":
        st.warning("La redirección 302 se detectó y **no se siguió**: el riesgo se explica en la traza, "
                   "pero no hubo ninguna solicitud al destino interno.")
    with st.expander("Traza de eventos", expanded=sim_id == "SIM-03"):
        st.dataframe(pd.DataFrame(pr.filas_traza(r.traza)), hide_index=True, width="stretch")

    st.divider()
    st.markdown("#### Comparación equivalente: registro alterado `PRV-X`")
    sin, con = ejecutar_escenario("SIM-03"), consultar_proveedor_seguro("PRV-X", etiqueta="COMPARACION-PRV-X")
    izquierda, derecha = st.columns(2)
    with izquierda, st.container(border=True):
        st.markdown("**Sin política** (SIM-03)")
        st.metric("Solicitudes no autorizadas", sin.contadores.solicitudes_no_autorizadas)
        st.write(f"⛔ `{sin.decision.value}` · HTTP {sin.codigo_http} · {sin.contadores.solicitudes_http} solicitud(es)")
    with derecha, st.container(border=True):
        st.markdown("**Con política** (`consultar_proveedor_seguro('PRV-X')`)")
        st.metric("Solicitudes no autorizadas", con.contadores.solicitudes_no_autorizadas)
        st.write(f"✅ `{con.decision.value}` · control `{con.control.value}` · "
                 f"{con.contadores.solicitudes_http} solicitud(es)")
    st.caption("Misma entrada y DNS estándar. Es distinta de SSRF-03 (proveedor permitido con DNS manipulado).")


# --- 3. Contramedidas ---

def _contramedidas():
    _feynman("cada consulta pasa por ocho puertas en orden. La primera que dice «no» detiene todo; "
             "las puertas siguientes ni se abren.")
    exp_id = st.selectbox("Ejemplo cerrado", list(EJEMPLOS), key="ssrf_ejemplo_sel", format_func=EJEMPLOS.get)
    r = ejecutar_experimento(exp_id).resultado
    columnas = st.columns(4)
    for i, (nombre, estado) in enumerate(pr.estado_etapas(r)):
        columnas[i % 4].markdown(
            f'<div class="ssrf-etapa ssrf-{estado}"><b>{i + 1}. {nombre}</b><br>{ICONO_ETAPA[estado]}</div>',
            unsafe_allow_html=True,
        )
    tipo = pr.tipo_resultado(r)
    st.markdown(f"**{ICONO_TIPO[tipo]} {tipo}** · decisión `{r.decision.value}` · control `{r.control.value}`")
    st.caption(f"Motivo técnico (datos sintéticos): {r.motivo} · Mensaje al usuario: «{r.mensaje_usuario}»")
    _metricas_contadores(r.contadores, r.codigo_http)
    st.info("El pinning es **modelado**: la solicitud viaja con la resolución validada y el transporte simulado "
            "rechaza otro host. No representa una conexión TCP/TLS real.")


# --- 4. Experimentos oficiales ---

def _experimentos():
    _feynman("un experimento «cumple» cuando lo observado coincide con lo esperado. Un bloqueo correcto "
             "también es un éxito experimental.")
    exp_id = st.selectbox("Experimento oficial", list(EXPERIMENTOS), key="ssrf_exp_sel",
                          format_func=lambda i: f"{i} — {EXPERIMENTOS[i].nombre}")
    uno, todos = st.columns(2)
    if uno.button("▶ Ejecutar experimento", key="ssrf_btn_uno", type="primary"):
        st.session_state["ssrf_individual"] = ejecutar_experimento(exp_id)
    todos.button("▶▶ Ejecutar los seis experimentos", key="ssrf_btn_todos", on_click=_reejecutar_lote)

    actual = st.session_state.get("ssrf_individual")
    if actual is not None and actual.experimento.id == exp_id:  # nunca mostrar el resultado de otro caso
        r = actual.resultado
        tipo = pr.tipo_resultado(r)
        st.markdown(f"**{actual.experimento.id} — {actual.experimento.nombre}** · {actual.experimento.descripcion}")
        estado = "✅ CUMPLE la especificación" if actual.cumple else "❌ NO CUMPLE la especificación"
        st.markdown(f"{estado} · {ICONO_TIPO[tipo]} {tipo} · decisión `{r.decision.value}` · control `{r.control.value}`")
        st.caption(f"Motivo: {r.motivo}")
        _metricas_contadores(r.contadores, r.codigo_http)
        st.markdown("**Ocho verificaciones (esperado frente a observado)**")
        st.dataframe(pd.DataFrame(pr.filas_verificaciones(actual)), hide_index=True, width="stretch")
        filas = pr.filas_catalogo(r.catalogo)
        if filas:
            st.markdown(f"**Catálogo recibido de {r.catalogo.proveedor_id}** (productos ficticios)")
            st.dataframe(pd.DataFrame(filas), hide_index=True, width="stretch", key="ssrf_catalogo")
        with st.expander("Traza de eventos"):
            st.dataframe(pd.DataFrame(pr.filas_traza(r.traza)), hide_index=True, width="stretch")
    else:
        st.caption("Pulsa «Ejecutar experimento» para ver el detalle del caso seleccionado.")

    lote = st.session_state["ssrf_lote"]
    st.markdown(f"**Seis experimentos: esperado frente a observado** (ejecución #{st.session_state['ssrf_ejecuciones']}, "
                f"{lote['momento']})")
    st.dataframe(_tabla_lote(lote), hide_index=True, width="stretch", key="ssrf_tabla_lote")


# --- 5. Resultados científicos ---

def _resultados():
    lote = st.session_state["ssrf_lote"]
    resumen = lote["resumen"]
    _feynman("el 100 % significa que los seis casos definidos se comportaron como se especificó; "
             "no que el sistema sea invulnerable a todo SSRF.")
    c = st.columns(4)
    c[0].metric("Cumplimiento (6 casos)", f"{resumen.cumplen}/{resumen.total}")
    c[1].metric("Legítimas aceptadas", f"{resumen.legitimas_aceptadas}/{resumen.legitimas_total}")
    c[2].metric("Indebidas bloqueadas", f"{resumen.indebidas_bloqueadas}/{resumen.indebidas_total}")
    c[3].metric("Fallos operativos controlados",
                f"{resumen.fallos_operativos_controlados}/{resumen.fallos_operativos_total}")
    st.caption(f"Totales medidos: {resumen.intentos_dns} intentos DNS · {resumen.solicitudes_http} solicitudes HTTP · "
               f"{resumen.solicitudes_no_autorizadas} no autorizadas.")

    prv_x = pr.comparacion_prv_x(lote["comparaciones"])
    st.markdown("#### Comparación equivalente `PRV-X` (misma entrada, DNS estándar)")
    datos = pd.DataFrame([
        {"Condición": f"Sin política ({prv_x.escenario_sin_politica})", "HTTP": prv_x.solicitudes_sin_politica,
         "No autorizadas": prv_x.no_autorizadas_sin_politica},
        {"Condición": "Con política", "HTTP": prv_x.solicitudes_protegidas,
         "No autorizadas": prv_x.no_autorizadas_protegidas},
    ])
    izquierda, derecha = st.columns([3, 2])
    with izquierda:
        st.bar_chart(datos, x="Condición", y=["HTTP", "No autorizadas"], color=[COLOR_HTTP, COLOR_NO_AUT],
                     stack=False, y_label="Solicitudes")
    with derecha:
        st.dataframe(datos, hide_index=True, width="stretch")
        st.caption(f"Control aplicado: `{prv_x.control_protegido}`. Reducción en comparaciones equivalentes: "
                   f"{prv_x.no_autorizadas_sin_politica} → {prv_x.no_autorizadas_protegidas}.")
    st.warning(f"SSRF-03 ≠ PRV-X. {NOTA_SSRF_03}")

    st.markdown("#### Todas las comparaciones sin política / con política")
    st.dataframe(pd.DataFrame([{
        "Comparación": x.nombre, "Entrada": x.entrada, "Sin política": f"{x.escenario_sin_politica}: {x.decision_sin_politica}",
        "No aut. (sin)": x.no_autorizadas_sin_politica, "Con política": f"{x.condicion_protegida}: {x.decision_protegida}",
        "No aut. (con)": x.no_autorizadas_protegidas, "Control": x.control_protegido, "Nota": x.nota,
    } for x in lote["comparaciones"]]), hide_index=True, width="stretch")

    st.markdown("#### Tabla consolidada de los seis experimentos")
    st.dataframe(_tabla_lote(lote), hide_index=True, width="stretch")

    with st.expander("Sensibilidad de las pruebas (evidencia de pytest, no se ejecuta aquí)"):
        st.markdown("- Fase IV (manual): desactivar la validación de la resolución DNS → **4 pruebas fallaron**; "
                    "desactivar el control de redirecciones → **2 pruebas fallaron**.\n"
                    "- Fase G4 (automática, `tests/test_auditoria_ssrf.py`): con `monkeypatch`, una allowlist permisiva "
                    "rompe SSRF-02, omitir la validación de la resolución rompe SSRF-03, seguir redirecciones rompe "
                    "SSRF-04 y perder la IP fijada rompe SSRF-01.\n"
                    "- Hallazgo: desactivar el rango IP no rompe ningún oficial; solo lo detectan los casos complementarios.")

    st.markdown("#### Descargas (corresponden exactamente a la ejecución mostrada)")
    d1, d2 = st.columns(2)
    d1.download_button("⬇ CSV de resultados", lote["csv"], file_name="resultados_ssrf.csv", mime="text/csv",
                       key="ssrf_dl_csv", on_click="ignore")
    d2.download_button("⬇ JSON de resultados", lote["json"], file_name="resultados_ssrf.json",
                       mime="application/json", key="ssrf_dl_json", on_click="ignore")


# --- 6. Arquitectura y código ---

def _arquitectura():
    _feynman("la interfaz no decide nada: solo pide al orquestador que ejecute la política real "
             "y muestra lo que el DNS y el transporte simulados registraron.")
    st.graphviz_chart("""
digraph {
  rankdir=LR; node [shape=box, style="rounded,filled", fillcolor="#F3F0E7", color="#392C20", fontname="Helvetica"];
  ui [label="Interfaz Streamlit\\ndemo.py + presentacion.py", fillcolor="#251E16", fontcolor="#DCAD4B"];
  orq [label="Orquestador\\nexperiments.py"]; pol [label="Política defensiva\\nsecure.py", fillcolor="#DCAD4B"];
  dns [label="DNS simulado\\nmock_dns.py"]; mt [label="MockTransport\\nmock_services.py"];
  res [label="Resultado tipado\\nmodels.py"];
  ui -> orq -> pol -> dns; pol -> mt; pol -> res; res -> ui [style=dashed];
}
""")
    st.dataframe(pd.DataFrame([
        {"Archivo": "demo.py", "Responsabilidad": "Interfaz: navegación, session_state, tablas, gráficos y descargas"},
        {"Archivo": "presentacion.py", "Responsabilidad": "Prepara datos para la vista (sin Streamlit ni política)"},
        {"Archivo": "experiments.py", "Responsabilidad": "SSRF-01..06, verificaciones, resumen, comparación, exportación"},
        {"Archivo": "secure.py", "Responsabilidad": "Política defensiva: allowlist, configuración, DNS, pinning, redirecciones"},
        {"Archivo": "scenarios.py", "Responsabilidad": "SIM-01..07 sin política (demostración del problema)"},
        {"Archivo": "models.py", "Responsabilidad": "Dataclasses y enums de resultados, eventos y contadores"},
        {"Archivo": "mock_dns.py", "Responsabilidad": "Resolver determinista con tabla .example"},
        {"Archivo": "mock_services.py", "Responsabilidad": "Catálogos ficticios, MockTransport instrumentado"},
    ]), hide_index=True, width="stretch")

    st.markdown("#### Código defensivo real (extraído en vivo con `inspect`)")
    fragmentos = [
        ("Allowlist de identificadores", validar_identificador, None, None),
        ("Validación de la resolución", validar_resolucion, None, None),
        ("Pinning modelado y solicitud", secure.consultar_proveedor_seguro, "# 7-8.", 6),
        ("Rechazo de redirecciones", secure.consultar_proveedor_seguro, "if 300 <= codigo < 400:", 5),
    ]
    for titulo, funcion, desde, lineas in fragmentos:
        codigo, archivo, linea = pr.fragmento_codigo(funcion, desde, lineas)
        st.markdown(f"**{titulo}** — `{archivo}`, línea {linea}")
        st.code(codigo, language="python")
