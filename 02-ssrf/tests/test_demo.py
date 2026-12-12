"""Pruebas de la interfaz Streamlit del módulo SSRF (Fase VI) con streamlit.testing.v1.AppTest.

AppTest ejecuta el script en el mismo proceso, sin navegador ni servidor: la guarda de red de
conftest.py sigue activa durante todas estas pruebas.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import runpy
import socket
import sys
from pathlib import Path

import httpx
import pytest
from streamlit.testing.v1 import AppTest

from ssrf_lab import presentacion as pr
from ssrf_lab.experiments import DIRECTORIO_EVIDENCIAS, comparar_con_fase_iii, ejecutar_experimento, ejecutar_todos, fila_csv, resumir

SRC = Path(__file__).resolve().parents[1] / "src"
DEMO = SRC / "demo.py"
RAIZ = Path(__file__).resolve().parents[2]
SCRIPT = f'import runpy\nrunpy.run_path(r"{DEMO}")["render"]()\n'


def nueva_app() -> AppTest:
    return AppTest.from_string(SCRIPT, default_timeout=60).run()


def ir(at: AppTest, seccion: str) -> AppTest:
    return at.radio(key="ssrf_seccion").set_value(seccion).run()


def textos(at: AppTest) -> str:
    # Todo el texto visible de los elementos de texto de la app.
    elementos = [*at.markdown, *at.caption, *at.info, *at.warning, *at.error, *at.success]
    return "\n".join(str(e.value) for e in elementos)


def metricas(at: AppTest) -> dict[str, str]:
    return {m.label: m.value for m in at.metric}


def tablas_con(at: AppTest, columna: str) -> list:
    return [d.value for d in at.dataframe if columna in d.value.columns]


@pytest.fixture
def app() -> AppTest:
    at = nueva_app()
    assert not at.exception
    return at


# --- 1 a 4: carga e integración ---

def test_01_carga_demo_py():
    globales = runpy.run_path(str(DEMO))
    assert sys.modules["ssrf_lab"].__path__ == [str(SRC)]
    assert globales["SECCIONES"][0] == "Dashboard" and len(globales["SECCIONES"]) == 6


def test_02_existe_render():
    assert callable(runpy.run_path(str(DEMO))["render"])


def test_03_compatible_con_runpy_y_reevaluaciones():
    ruta_antes = list(sys.path)
    paquete = sys.modules["ssrf_lab"]
    for _ in range(3):  # Streamlit vuelve a ejecutar demo.py en cada interacción
        runpy.run_path(str(DEMO))
    assert sys.modules["ssrf_lab"] is paquete  # no se re-registra ni se duplica
    assert sys.path == ruta_antes  # sys.path global intacto


def test_04_renderizado_inicial(app):
    contenido = textos(app)
    assert "DON BIGOTE — SSRF Security Lab" in contenido
    assert "Cristian Díaz | Grupo 12 | Ciencia de la Computación — UNI" in contenido
    assert "DNS y HTTP simulados. Sin conexiones a sistemas reales." in contenido
    assert app.session_state["ssrf_ejecuciones"] == 1


# --- 5 a 7: ejecución y correspondencia ---

def test_05_ejecucion_individual(app):
    ir(app, "Experimentos oficiales")
    app.selectbox(key="ssrf_exp_sel").select("SSRF-04").run()
    app.button(key="ssrf_btn_uno").click().run()
    assert not app.exception
    actual = app.session_state["ssrf_individual"]
    assert actual.experimento.id == "SSRF-04" and actual.cumple
    assert metricas(app)["Código HTTP"] == "302"
    verificaciones = tablas_con(app, "Criterio")[0]
    assert len(verificaciones) == 8 and set(verificaciones["Cumple"]) == {"✅ Sí"}


def test_06_ejecucion_de_los_seis(app):
    ir(app, "Experimentos oficiales")
    momento_antes = app.session_state["ssrf_lote"]
    app.button(key="ssrf_btn_todos").click().run()
    assert app.session_state["ssrf_ejecuciones"] == 2
    lote = app.session_state["ssrf_lote"]
    assert lote is not momento_antes and len(lote["resultados"]) == 6
    tabla = tablas_con(app, "cumplimiento")[0]
    assert list(tabla["id"]) == [f"SSRF-0{i}" for i in range(1, 7)]


def test_07_datos_visualizados_coinciden_con_funciones_reales(app):
    resumen = resumir(ejecutar_todos(), comparar_con_fase_iii())  # cálculo independiente de la interfaz
    m = metricas(app)
    assert m["Experimentos ejecutados"] == str(resumen.total)
    assert m["Cumplen la especificación"] == f"{resumen.cumplen}/{resumen.total}"
    assert m["Tasa de cumplimiento"] == f"{resumen.tasa_cumplimiento:.0%}"
    assert m["Solicitudes HTTP simuladas"] == str(resumen.solicitudes_http)
    assert m["Solicitudes no autorizadas"] == str(resumen.solicitudes_no_autorizadas)
    assert m["Legítimas aceptadas"] == f"{resumen.legitimas_aceptadas}/{resumen.legitimas_total}"
    assert m["Indebidas bloqueadas"] == f"{resumen.indebidas_bloqueadas}/{resumen.indebidas_total}"


# --- 8 a 10: navegación y estado ---

def test_08_navegacion_entre_secciones(app):
    esperado = {
        "Dashboard": lambda a: "Experimentos ejecutados" in metricas(a),
        "Problemática SSRF": lambda a: a.selectbox(key="ssrf_sim_sel").value == "SIM-01",
        "Contramedidas": lambda a: "Validación del identificador" in textos(a),
        "Experimentos oficiales": lambda a: bool(tablas_con(a, "cumplimiento")),
        "Resultados científicos": lambda a: "Cumplimiento (6 casos)" in metricas(a),
        "Arquitectura y código": lambda a: len(a.code) == 4,
    }
    for seccion, comprobar in esperado.items():
        ir(app, seccion)
        assert not app.exception, seccion
        assert comprobar(app), seccion


def test_09_sin_catalogos_anteriores_en_escenarios_rechazados(app):
    ir(app, "Experimentos oficiales")
    app.selectbox(key="ssrf_exp_sel").select("SSRF-01").run()
    app.button(key="ssrf_btn_uno").click().run()
    assert len(tablas_con(app, "Precio por kg")[0]) == 2  # catálogo real de PRV-A
    app.selectbox(key="ssrf_exp_sel").select("SSRF-03").run()
    assert not tablas_con(app, "Precio por kg")  # al cambiar de caso no queda el catálogo anterior
    app.button(key="ssrf_btn_uno").click().run()
    assert app.session_state["ssrf_individual"].resultado.catalogo is None
    assert not tablas_con(app, "Precio por kg")


def test_10_estado_aislado_entre_sesiones():
    a, b = nueva_app(), nueva_app()
    ir(a, "Experimentos oficiales")
    a.button(key="ssrf_btn_uno").click().run()
    a.button(key="ssrf_btn_todos").click().run()
    assert a.session_state["ssrf_ejecuciones"] == 2 and "ssrf_individual" in a.session_state
    assert b.session_state["ssrf_ejecuciones"] == 1 and "ssrf_individual" not in b.session_state


# --- 11 y 12: exportación y aislamiento de red ---

def test_11_exportacion_coherente_con_lo_mostrado(app):
    huellas = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in DIRECTORIO_EVIDENCIAS.iterdir() if p.is_file()}
    lote = app.session_state["ssrf_lote"]
    for seccion in ("Resultados científicos", "Dashboard", "Resultados científicos"):
        ir(app, seccion)
    assert app.session_state["ssrf_lote"] is lote  # navegar no vuelve a ejecutar ni regenera descargas
    filas = list(csv.DictReader(io.StringIO(lote["csv"].decode("utf-8"))))
    assert filas == [{k: str(v) for k, v in fila_csv(r).items()} for r in lote["resultados"]]
    datos = json.loads(lote["json"].decode("utf-8"))
    assert [e["observado"]["contadores"]["solicitudes_http"] for e in datos["experimentos"]] == [
        r.resultado.contadores.solicitudes_http for r in lote["resultados"]]
    assert datos["resumen"]["cumplen"] == lote["resumen"].cumplen
    assert {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in DIRECTORIO_EVIDENCIAS.iterdir()
            if p.is_file()} == huellas  # evidencias históricas intactas


def test_12_sin_conexiones_externas(monkeypatch, bloquear_red_real):
    def prohibido(*args, **kwargs):
        raise AssertionError("se intentó usar el transporte HTTP real")

    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", prohibido)
    at = nueva_app()  # la guarda de conftest rechaza DNS y todo destino que no sea loopback
    for seccion in ("Problemática SSRF", "Contramedidas", "Experimentos oficiales", "Resultados científicos"):
        ir(at, seccion)
    ir(at, "Experimentos oficiales")  # los botones de ejecución solo existen en esta sección
    at.button(key="ssrf_btn_uno").click().run()
    at.button(key="ssrf_btn_todos").click().run()
    assert not at.exception
    # Lo único admitido fue el canal interno de asyncio/Streamlit dentro del propio equipo.
    assert all(direccion[0] in ("127.0.0.1", "::1") for direccion in bloquear_red_real)


# --- Complementarias ---

def test_c0_guarda_sigue_bloqueando_destinos_externos():
    with socket.socket() as s:
        with pytest.raises(RuntimeError, match="red real bloqueado"):
            s.connect(("192.0.2.10", 443))  # IP de proveedor ficticio: fuera de loopback
        with pytest.raises(RuntimeError, match="red real bloqueado"):
            s.connect(("localhost", 80))  # un nombre requeriría DNS
    with pytest.raises(RuntimeError, match="red real bloqueado"):
        socket.getaddrinfo("proveedor-a.example", 443)


@pytest.mark.parametrize(("exp_id", "esperado"), [
    ("SSRF-01", ["completada"] * 8),
    ("SSRF-02", ["rechazo"] + ["no_ejecutada"] * 7),
    ("SSRF-03", ["completada"] * 3 + ["rechazo"] + ["no_ejecutada"] * 4),
    ("SSRF-04", ["completada"] * 6 + ["rechazo", "no_ejecutada"]),
    ("SSRF-05", ["completada"] * 2 + ["rechazo"] + ["no_ejecutada"] * 5),
])
def test_c1_etapas_reflejan_lo_ocurrido(exp_id, esperado):
    r = ejecutar_experimento(exp_id).resultado
    assert [estado for _, estado in pr.estado_etapas(r)] == esperado


def test_c2_problematica_sim03_sin_valores_administrativos(app):
    ir(app, "Problemática SSRF")
    app.selectbox(key="ssrf_sim_sel").select("SIM-03").run()
    assert any("Límite de confianza ROTO" in e.value for e in app.error)
    contenido = textos(app) + "".join(d.value.to_string() for d in app.dataframe)
    assert "SINTETICA" not in contenido  # solo se muestran nombres de campos, nunca valores
    m = [x.value for x in app.metric if x.label == "Solicitudes no autorizadas"]
    assert m[-2:] == ["1", "0"]  # comparación PRV-X: sin política frente a con política
    app.selectbox(key="ssrf_sim_sel").select("SIM-04").run()
    assert any("no se siguió" in w.value for w in app.warning)


def test_c3_modo_exposicion_lleva_al_paso_indicado(app):
    app.button(key="ssrf_paso_3").click().run()
    assert app.radio(key="ssrf_seccion").value == "Contramedidas"
    assert app.selectbox(key="ssrf_ejemplo_sel").value == "SSRF-03"
    assert "⛔ Rechazó la operación" in textos(app)


def test_c4_fragmentos_de_codigo_son_reales():
    from ssrf_lab import secure

    fuente = Path(secure.__file__).read_text(encoding="utf-8").splitlines()
    codigo, archivo, linea = pr.fragmento_codigo(secure.consultar_proveedor_seguro, "if 300 <= codigo < 400:", 5)
    assert archivo == "secure.py"
    assert fuente[linea - 1].strip() == codigo.splitlines()[0].strip()


def test_c5_catalogo_formato_soles_y_evidencia_historica():
    filas = pr.filas_catalogo(ejecutar_experimento("SSRF-06").resultado.catalogo)
    assert [f["Precio por kg"] for f in filas] == ["S/ 27.00", "S/ 34.00"]
    assert pr.filas_catalogo(None) == []
    evidencia = pr.leer_evidencia_pytest()
    assert evidencia is not None and "passed" in evidencia["resumen"] and evidencia["fecha"] != "?"


def test_c6_integracion_con_app_py():
    at = AppTest.from_file(str(RAIZ / "app.py"), default_timeout=60).run()
    at.sidebar.radio[0].set_value("SSRF — Cristian").run()
    assert not at.exception
    assert "DON BIGOTE — SSRF Security Lab" in textos(at)
    at.sidebar.radio[0].set_value("JWT — Enoc").run()  # cambiar de módulo no rompe la app grupal
    assert not at.exception
