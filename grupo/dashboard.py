"""Páginas grupales de Streamlit. Todas las claves de estado usan el prefijo grupal_."""

from __future__ import annotations

from datetime import datetime

import altair as alt
import pandas as pd
import streamlit as st

from . import presentacion as p
from . import resultados as res
from .integracion import MODULOS, ROOT, cargar_experimentos

PAGINA = "grupal_pagina"
EJECUCIONES = "grupal_ejecuciones"


def encabezado():
    st.markdown(p.CSS, unsafe_allow_html=True)


def _ir(pagina, **valores):
    # Cambia de página y, si hace falta, preselecciona la sección de un módulo.
    st.session_state[PAGINA] = pagina
    for clave, valor in valores.items():
        st.session_state[clave] = valor


def _ejecutar(claves):
    st.session_state.setdefault(EJECUCIONES, {}).update(res.ejecutar(claves))


def _limpiar():
    st.session_state[EJECUCIONES] = {}


def _filas():
    # La primera visita ejecuta los 18 experimentos; después solo los botones lo hacen.
    if EJECUCIONES not in st.session_state:
        _ejecutar(tuple(MODULOS))
    return res.filas_actuales(st.session_state[EJECUCIONES])


def _errores():
    for ejecucion in st.session_state.get(EJECUCIONES, {}).values():
        if ejecucion.error:
            st.error(f"{MODULOS[ejecucion.clave].nombre}: error de ejecución controlado — {ejecucion.error}. "
                     "Los demás módulos sí terminaron.")


def _tabla(filas):
    tabla = pd.DataFrame([{
        "ID": f.id, "Módulo": f.modulo, "Escenario": f.escenario, "Tipo": f.tipo, "Esperado": f.esperado,
        "Observado": f.observado, "Control": f.control, "Motivo": f.motivo, "Etapa decisiva": f.etapa_decisiva,
        "Estado": p.ICONO_ESTADO[f.estado],
    } for f in filas])
    return tabla


def _barras(datos, series, titulo_y):
    # Barras agrupadas con el orden JWT, SSRF, DES y la pareja de colores validada.
    largo = datos.melt(id_vars="Módulo", value_vars=series, var_name="Serie", value_name=titulo_y)
    orden = [m.prefijo for m in MODULOS.values()]
    grafico = alt.Chart(largo).mark_bar(cornerRadiusTopLeft=4, cornerRadiusTopRight=4).encode(
        x=alt.X("Módulo:N", sort=orden, title="Módulo", axis=alt.Axis(labelAngle=0)),
        xOffset=alt.XOffset("Serie:N", sort=series),
        y=alt.Y(f"{titulo_y}:Q", title=titulo_y, axis=alt.Axis(tickMinStep=1)),
        color=alt.Color("Serie:N", sort=series, scale=alt.Scale(domain=series, range=[p.SERIE_1, p.SERIE_2]),
                        legend=alt.Legend(orient="bottom", title=None)),
        tooltip=["Módulo", "Serie", f"{titulo_y}:Q"],
    ).properties(height=260)
    st.altair_chart(grafico, width="stretch")


def _botones_ejecucion():
    columnas = st.columns([1.6, 1, 1, 1, 1.3])
    columnas[0].button("▶ Ejecutar los 18 experimentos", key="grupal_btn_todos", type="primary",
                       on_click=_ejecutar, args=(tuple(MODULOS),))
    for columna, clave in zip(columnas[1:4], MODULOS):
        columna.button(f"▶ Solo {MODULOS[clave].prefijo}", key=f"grupal_btn_{clave}", on_click=_ejecutar,
                       args=((clave,),))
    columnas[4].button("🧹 Limpiar resultados", key="grupal_btn_limpiar", on_click=_limpiar)


# --- 1. Dashboard general ---

def pagina_dashboard():
    st.markdown(
        '<div class="grupal-hero"><h1>DON BIGOTE — WEB SECURITY LAB</h1>'
        "<p>JWT Attacks | SSRF | Insecure Deserialization</p>"
        "<p>Universidad Nacional de Ingeniería — Ciencia de la Computación — Grupo 12</p>"
        '<span class="grupal-aviso">Laboratorio local e independiente. Datos, tokens, DNS y HTTP ficticios o simulados; '
        "sin conexión con la aplicación real de Café Don Bigote.</span></div>",
        unsafe_allow_html=True,
    )
    filas = _filas()
    resumen = res.resumir(filas)
    _botones_ejecucion()
    _errores()

    # Indicadores calculados con las filas de esta sesión.
    tasa = "—" if resumen["tasa_cumplimiento"] is None else f"{resumen['tasa_cumplimiento']:.0%}"
    f1 = st.columns(5)
    f1[0].metric("Módulos disponibles", f"{resumen['modulos_disponibles']}/{resumen['modulos_registrados']}")
    f1[1].metric("Experimentos oficiales", resumen["oficiales"])
    f1[2].metric("Ejecutados", resumen["ejecutados"])
    f1[3].metric("Cumplen", resumen["cumplen"])
    f1[4].metric("No cumplen", resumen["no_cumplen"])
    f2 = st.columns(5)
    f2[0].metric("Tasa de cumplimiento", tasa)
    f2[1].metric("Legítimos aceptados", f"{resumen['legitimos_aceptados']}/{resumen['legitimos_total']}")
    f2[2].metric("Indebidos rechazados", f"{resumen['indebidos_rechazados']}/{resumen['indebidos_total']}")
    f2[3].metric("Fallos controlados", f"{resumen['fallos_controlados']}/{resumen['fallos_total']}",
                 help="Fallos operativos (como un DNS que no responde) cerrados sin conectar.")
    f2[4].metric("Pendientes / errores", f"{resumen['pendientes']} / {resumen['errores']}")
    st.caption("La tasa mide cuántos experimentos se comportaron como se especificó. No es un porcentaje de "
               "seguridad: ninguna cantidad finita de casos demuestra que un sistema sea invulnerable.")

    # Tres tarjetas, una por integrante.
    columnas = st.columns(3)
    for columna, (clave, modulo) in zip(columnas, MODULOS.items()):
        propias = [f for f in filas if f.id.startswith(modulo.prefijo + "-")]
        cumplen = sum(f.estado == res.CUMPLE for f in propias)
        with columna, st.container(border=True):
            st.markdown(f"#### {modulo.nombre}")
            st.markdown("".join(f'<span class="grupal-tema">{t}</span>' for t in modulo.temas), unsafe_allow_html=True)
            st.markdown(f"**Responsable:** {modulo.responsable}  \n**Experimentos que cumplen:** {cumplen}/{len(propias)}")
            st.button(f"Ingresar al módulo {modulo.prefijo}", key=f"grupal_ir_{clave}", on_click=_ir,
                      args=(modulo.etiqueta,), width="stretch")

    _tipos_de_evidencia()


def _tipos_de_evidencia():
    st.markdown("#### Cuatro tipos de evidencia que no se mezclan")
    historial = res.historial_pytest()
    ultimo = historial[-1] if historial else None
    jwt_sc, ssrf_esc, des_sc = (cargar_experimentos("jwt"), _escenarios_ssrf(), cargar_experimentos("des"))
    c1, c2, c3, c4 = st.columns(4)
    with c1, st.container(border=True):
        st.markdown("**Pruebas automatizadas (pytest)**")
        if ultimo:
            st.metric("Última evidencia verificada", f"{ultimo['aprobadas']} passed")
            st.caption(f"Fase {ultimo['fase']} · {ultimo['fecha']} · `{ultimo['archivo']}`. Se lee del archivo; "
                       "la interfaz no ejecuta pytest.")
    with c2, st.container(border=True):
        st.markdown("**Experimentos oficiales**")
        st.metric("Registrados", 18)
        st.caption("JWT-01..06, SSRF-01..06 y DES-01..06, ejecutados en vivo con las funciones reales.")
    with c3, st.container(border=True):
        st.markdown("**Casos complementarios**")
        st.metric("Disponibles en las interfaces", len(jwt_sc.VARIANTES) + len(ssrf_esc) + len(des_sc.CASOS))
        st.caption(f"{len(jwt_sc.VARIANTES)} tokens JWT de laboratorio, {len(ssrf_esc)} escenarios SSRF sin política "
                   f"y {len(des_sc.CASOS)} entradas JSON inertes.")
    with c4, st.container(border=True):
        st.markdown("**Investigación científica**")
        st.metric("Papers analizados", len(p.PAPERS))
        st.caption("Sus cifras son del estudio original, no de este laboratorio.")
        st.button("Ver investigación", key="grupal_ir_investigacion", on_click=_ir, args=("Investigación científica",))


def _escenarios_ssrf():
    cargar_experimentos("ssrf")  # registra ssrf_lab antes de importar sus escenarios
    from ssrf_lab.scenarios import ESCENARIOS

    return ESCENARIOS


# --- 5. Resultados consolidados ---

def pagina_resultados():
    st.markdown("## Resultados consolidados")
    filas = _filas()
    _botones_ejecucion()
    _errores()

    # Filtros en una sola fila sobre la tabla.
    f1, f2, f3, f4 = st.columns(4)
    modulos = f1.multiselect("Módulo", [m.nombre for m in MODULOS.values()], key="grupal_f_modulo", placeholder="Todos")
    ids = f2.multiselect("Identificador", [f.id for f in filas], key="grupal_f_id", placeholder="Todos")
    estados = f3.multiselect("Estado", list(p.ICONO_ESTADO), key="grupal_f_estado", placeholder="Todos")
    tipos = f4.multiselect("Tipo de escenario", [res.LEGITIMO, res.INDEBIDO, res.FALLO], key="grupal_f_tipo",
                           placeholder="Todos")
    visibles = [f for f in filas if (not modulos or f.modulo in modulos) and (not ids or f.id in ids)
                and (not estados or f.estado in estados) and (not tipos or f.tipo in tipos)]
    st.caption(f"{len(visibles)} de {len(filas)} experimentos con los filtros actuales.")
    st.dataframe(_tabla(visibles), hide_index=True, width="stretch", key="grupal_tabla")

    if visibles:
        detalle = st.selectbox("Ver un experimento en detalle", [f.id for f in visibles], key="grupal_detalle")
        f = next(x for x in visibles if x.id == detalle)
        with st.container(border=True):
            st.markdown(f"**{f.id} — {f.escenario}** · {p.ICONO_ESTADO[f.estado]}")
            st.markdown(f"**Esperado:** `{f.esperado}` · **Observado:** `{f.observado}`  \n**Control:** {f.control}  \n"
                        f"**Motivo:** {f.motivo}  \n**Etapa decisiva:** {f.etapa_decisiva}  \n"
                        f"**Origen:** `{f.origen}` · {f.momento_ejecucion or 'sin ejecución'}")
            if f.detalles:
                st.json(f.detalles)

    _graficos(filas)
    _descargas(visibles)
    _historico()


def _graficos(filas):
    st.markdown("#### Gráficos de la ejecución actual")
    por_modulo = pd.DataFrame([{
        "Módulo": m.prefijo,
        "Cumple": sum(f.estado == res.CUMPLE for f in filas if f.id.startswith(m.prefijo + "-")),
        "No cumple o error": sum(f.estado in (res.NO_CUMPLE, res.ERROR) for f in filas if f.id.startswith(m.prefijo + "-")),
    } for m in MODULOS.values()])
    decisiones = pd.DataFrame([{
        "Módulo": m.prefijo,
        "Aceptados": sum(f.aceptado is True for f in filas if f.id.startswith(m.prefijo + "-")),
        "Rechazados": sum(f.aceptado is False for f in filas if f.id.startswith(m.prefijo + "-")),
    } for m in MODULOS.values()])
    izquierda, derecha = st.columns(2)
    with izquierda:
        st.markdown("**Cumplimiento por módulo**")
        _barras(por_modulo, ["Cumple", "No cumple o error"], "Experimentos")
        st.dataframe(por_modulo, hide_index=True, width="stretch")
    with derecha:
        st.markdown("**Casos aceptados y rechazados**")
        _barras(decisiones, ["Aceptados", "Rechazados"], "Experimentos")
        st.dataframe(decisiones, hide_index=True, width="stretch")
    st.markdown("**Controles aplicados** (el que decidió cada experimento)")
    st.dataframe(pd.DataFrame([{"ID": f.id, "Control": f.control, "Etapa decisiva": f.etapa_decisiva}
                               for f in filas if f.estado in (res.CUMPLE, res.NO_CUMPLE)]),
                 hide_index=True, width="stretch")


def _descargas(visibles):
    st.markdown("#### Exportación")
    momento = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    csv_bytes, json_bytes = res.exportar(visibles, res.resumir(visibles), momento)
    d1, d2 = st.columns(2)
    d1.download_button("⬇ CSV grupal", csv_bytes, "resultados_grupales.csv", "text/csv", key="grupal_dl_csv",
                       on_click="ignore")
    d2.download_button("⬇ JSON grupal", json_bytes, "resultados_grupales.json", "application/json",
                       key="grupal_dl_json", on_click="ignore")
    st.caption("Las descargas contienen exactamente las filas filtradas de la tabla y su origen. "
               "No sobrescriben ninguna evidencia del repositorio.")


def _historico():
    st.markdown("#### Evidencias históricas (solo lectura)")
    historial = res.historial_pytest()
    if historial:
        datos = pd.DataFrame([{"Fase": h["fase"], "Pruebas aprobadas": h["aprobadas"]} for h in historial])
        izquierda, derecha = st.columns([3, 2])
        with izquierda:
            st.markdown("**Evolución de la suite pytest por fase**")
            st.bar_chart(datos, x="Fase", y="Pruebas aprobadas", color=p.SERIE_1, y_label="Pruebas aprobadas")
        with derecha:
            st.dataframe(pd.DataFrame([{"Fase": h["fase"], "Resumen": h["linea"], "Fecha": h["fecha"],
                                        "Archivo": h["archivo"]} for h in historial]), hide_index=True, width="stretch")
    consolidado = res.leer_consolidado()
    st.markdown("**`resultados/pruebas.csv`** — estado original y normalizado")
    st.caption("JWT registró PASS; SSRF y DES registraron Aprobado; el CSV de SSRF usa CUMPLE. Aquí se muestran "
               "juntos como «Cumple» sin modificar el archivo.")
    st.dataframe(pd.DataFrame([{"ID": f["id"], "Escenario": f["escenario"], "Estado original": f["estado"],
                                "Estado normalizado": f["estado_normalizado"], "Evidencia": f["evidencia"]}
                               for f in consolidado]), hide_index=True, width="stretch")


# --- 6. Arquitectura y seguridad ---

def pagina_arquitectura():
    st.markdown("## Arquitectura y seguridad")
    st.graphviz_chart(p.ARQUITECTURA_DOT)
    st.markdown("#### Límites de confianza y puntos de validación")
    st.dataframe(pd.DataFrame(p.VALIDACIONES), hide_index=True, width="stretch")
    st.caption("Funcionalidades hipotéticas usadas como contexto. No afirmamos que existan ni que sean vulnerables "
               "en la aplicación real de Café Don Bigote.")
    st.markdown("#### Cómo se evita el choque entre los tres `secure.py`")
    st.markdown(
        "Python guarda cada módulo importado en `sys.modules` usando solo su **nombre**. Si dos carpetas tienen un "
        "`secure.py` y ambas hacen `import secure`, el segundo recibe el primero.\n\n"
        "Por eso cada `src/` se registra como un paquete con nombre propio: `jwt_lab.secure`, `ssrf_lab.secure` y "
        "`deserialization_lab.secure`. No se modifica `sys.path` y los nombres no pueden coincidir.")
    st.dataframe(pd.DataFrame([{"Módulo": m.nombre, "Carpeta": f"{m.carpeta}/src", "Paquete": m.paquete,
                                "Experimentos": f"{m.paquete}.{m.experimentos}"} for m in MODULOS.values()]),
                 hide_index=True, width="stretch")
    st.markdown('<div class="grupal-nota">Tres controles para tres límites de confianza: JWT decide '
                "<b>quién</b> pide y <b>qué</b> puede hacer; SSRF decide <b>a dónde</b> puede llamar el servidor; "
                "la deserialización segura decide <b>qué datos</b> se aceptan y nunca qué clase se construye.</div>",
                unsafe_allow_html=True)


# --- 7. Investigación científica ---

def pagina_investigacion():
    st.markdown("## Investigación científica")
    st.caption("Datos tomados de los papers/ANALISIS.md de cada integrante, con página o sección. "
               "Son resultados de los estudios originales, no de este laboratorio.")
    for paper in p.PAPERS:
        modulo = MODULOS[paper["modulo"]]
        with st.container(border=True):
            st.markdown(f"#### {modulo.nombre} — {modulo.responsable}")
            st.markdown(f"**{paper['titulo']}**  \n{paper['autores']} · {paper['anio']} · *{paper['publicacion']}*  \n"
                        f"Fuente original: {paper['fuente']}")
            c1, c2 = st.columns(2)
            c1.markdown(f"**Problema.** {paper['problema']}\n\n**Metodología.** {paper['metodologia']}")
            c2.markdown(f"**Hallazgos [Paper].** {paper['hallazgos']}\n\n**Limitaciones.** {paper['limitaciones']}")
            st.markdown(f"**Relación con nuestro código [Lab].** {paper['codigo']}")
            with st.expander(f"Análisis completo ({paper['analisis']})"):
                st.markdown((ROOT / paper["analisis"]).read_text(encoding="utf-8"))


# --- 8. Modo exposición ---

def pagina_exposicion():
    st.markdown("## Modo exposición (30 minutos)")
    st.caption("Cada botón abre la página real del módulo con el caso preseleccionado; no hay diapositivas "
               "dentro de la aplicación. El guion completo está en exposicion/GUION.md.")
    for i, (bloque, minutos, pagina, valores, idea) in enumerate(p.EXPOSICION):
        # El botón lleva solo el tiempo para que el texto no se corte.
        izquierda, derecha = st.columns([1, 4])
        izquierda.button(f"▶ {minutos}", key=f"grupal_exp_{i}", on_click=_ir, args=(pagina,),
                         kwargs=valores, width="stretch")
        derecha.markdown(f"**{bloque}** — {idea}  \n<small>Abre: {pagina}</small>", unsafe_allow_html=True)


PAGINAS = {
    "Dashboard general": pagina_dashboard,
    "Resultados consolidados": pagina_resultados,
    "Arquitectura y seguridad": pagina_arquitectura,
    "Investigación científica": pagina_investigacion,
    "Modo exposición": pagina_exposicion,
}
