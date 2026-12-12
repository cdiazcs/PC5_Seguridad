"""Pruebas del Dashboard grupal: adaptadores, indicadores, errores parciales, filtros, exportación y navegación."""

from __future__ import annotations

import csv
import io
import json
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

from grupo import resultados as res
from grupo.integracion import MODULOS, cargar_experimentos

ROOT = Path(__file__).resolve().parents[1]
pytestmark = pytest.mark.usefixtures("red_grupal_bloqueada")


# --- Adaptadores ---

def test_adaptadores_copian_lo_que_devuelve_cada_modulo():
    ejecuciones = res.ejecutar()
    for clave, ejecucion in ejecuciones.items():
        assert ejecucion.error is None
        originales = cargar_experimentos(clave).ejecutar_todos()
        assert [f.id for f in ejecucion.filas] == [getattr(r, "id", None) or r.experimento.id for r in originales]
        assert [f.estado == res.CUMPLE for f in ejecucion.filas] == [r.cumple for r in originales]
    filas = res.filas_actuales(ejecuciones)
    assert len(filas) == 18 and len({f.id for f in filas}) == 18
    assert all(f.momento_ejecucion and f.origen.endswith("ejecutar_todos()") for f in filas)


def test_campos_especificos_de_cada_modulo():
    filas = {f.id: f for f in res.filas_actuales(res.ejecutar())}
    assert filas["JWT-02"].detalles["firma"] == "Inválida" and filas["JWT-05"].etapa_decisiva == "Autorización"
    assert filas["SSRF-04"].detalles["codigo_http"] == 302 and filas["SSRF-02"].detalles["intentos_dns"] == 0
    assert filas["SSRF-05"].tipo == res.FALLO and filas["SSRF-03"].etapa_decisiva == "Validación de la resolución"
    assert filas["DES-05"].detalles["bytes_entrada"] > 8192 and filas["DES-05"].etapa_decisiva == "Tamaño en bytes"


def test_validador_incorrecto_se_detecta(monkeypatch):
    # Un validador JWT que acepta todo debe hacer que los rechazos dejen de cumplir.
    sc = cargar_experimentos("jwt")
    monkeypatch.setattr(sc, "validate_token", lambda token: sc.decode_unverified(token))
    filas = {f.id: f for f in res.filas_actuales(res.ejecutar())}
    assert {i for i, f in filas.items() if f.estado == res.NO_CUMPLE} == {"JWT-02", "JWT-03", "JWT-04", "JWT-06"}
    assert all(f.estado == res.CUMPLE for i, f in filas.items() if not i.startswith("JWT"))
    resumen = res.resumir(list(filas.values()))
    assert resumen["cumplen"] == 14 and resumen["no_cumplen"] == 4


def test_error_de_un_modulo_no_detiene_a_los_demas(monkeypatch):
    def falla():
        raise RuntimeError("fallo simulado del módulo")

    monkeypatch.setattr(cargar_experimentos("ssrf"), "ejecutar_todos", falla)
    ejecuciones = res.ejecutar()
    assert "fallo simulado" in ejecuciones["ssrf"].error
    filas = res.filas_actuales(ejecuciones)
    ssrf = [f for f in filas if f.id.startswith("SSRF-")]
    assert len(ssrf) == 6 and all(f.estado == res.ERROR and f.aceptado is None for f in ssrf)
    resumen = res.resumir(filas)
    assert (resumen["errores"], resumen["cumplen"], resumen["modulos_disponibles"]) == (6, 12, 2)


def test_sin_ejecucion_todo_queda_pendiente():
    filas = res.filas_actuales({})
    resumen = res.resumir(filas)
    assert len(filas) == 18 and resumen["pendientes"] == 18
    assert resumen["ejecutados"] == 0 and resumen["tasa_cumplimiento"] is None


@pytest.mark.parametrize("texto, esperado", [
    ("PASS", res.CUMPLE), ("Aprobado", res.CUMPLE), ("CUMPLE", res.CUMPLE), ("NO CUMPLE", res.NO_CUMPLE),
    ("FAIL", res.NO_CUMPLE), ("ERROR", res.ERROR), ("Pendiente", res.PENDIENTE), ("", res.PENDIENTE),
    ("algo raro", res.PENDIENTE),
])
def test_normalizacion_de_estados(texto, esperado):
    assert res.normalizar_estado(texto) == esperado


def test_historial_pytest_coincide_con_las_evidencias():
    historial = {h["fase"]: h for h in res.historial_pytest()}
    assert {f: historial[f]["aprobadas"] for f in ("G1", "G2", "G3", "G4")} == {"G1": 186, "G2": 276, "G3": 389, "G4": 427}
    assert all(h["fallidas"] == 0 and h["fecha"] != "sin fecha" for h in historial.values())


def test_exportacion_csv_y_json_coherentes():
    filas = res.filas_actuales(res.ejecutar())[3:9]
    resumen = res.resumir(filas)
    csv_bytes, json_bytes = res.exportar(filas, resumen, "2026-01-01 00:00:00")
    filas_csv = list(csv.DictReader(io.StringIO(csv_bytes.decode("utf-8"))))
    datos = json.loads(json_bytes)
    assert [f["id"] for f in filas_csv] == [f["id"] for f in datos["experimentos"]] == [f.id for f in filas]
    assert [f["estado"] for f in filas_csv] == [f.estado for f in filas]
    assert datos["resumen"] == resumen and "sin red real" in datos["origen"]["descripcion"]


def test_consolidado_historico_no_cambia_al_ejecutar():
    antes = (ROOT / "resultados" / "pruebas.csv").read_bytes()
    res.ejecutar()
    assert (ROOT / "resultados" / "pruebas.csv").read_bytes() == antes
    assert all(f["estado_normalizado"] == res.CUMPLE for f in res.leer_consolidado())


# --- Interfaz (AppTest) ---

@pytest.fixture
def app() -> AppTest:
    at = AppTest.from_file(str(ROOT / "app.py"), default_timeout=90).run()
    assert not at.exception, at.exception
    return at


def metricas(at: AppTest) -> dict[str, str]:
    return {m.label: m.value for m in at.metric}


def test_dashboard_inicial_y_indicadores(app):
    assert app.sidebar.radio[0].value == "Dashboard general"
    resumen = res.resumir(res.filas_actuales(res.ejecutar()))
    m = metricas(app)
    assert m["Ejecutados"] == str(resumen["ejecutados"]) == "18"
    assert m["Cumplen"] == str(resumen["cumplen"])
    assert m["Legítimos aceptados"] == f"{resumen['legitimos_aceptados']}/{resumen['legitimos_total']}"
    assert m["Indebidos rechazados"] == f"{resumen['indebidos_rechazados']}/{resumen['indebidos_total']}"
    assert m["Última evidencia verificada"].endswith("passed")


def test_botones_limpiar_y_ejecutar_por_modulo(app):
    app.button(key="grupal_btn_limpiar").click().run()
    assert metricas(app)["Ejecutados"] == "0" and metricas(app)["Pendientes / errores"] == "18 / 0"
    app.button(key="grupal_btn_jwt").click().run()
    assert metricas(app)["Ejecutados"] == "6" and metricas(app)["Módulos disponibles"] == "1/3"
    app.button(key="grupal_btn_todos").click().run()
    assert metricas(app)["Ejecutados"] == "18" and not app.exception


def test_error_parcial_se_muestra_en_la_interfaz(monkeypatch, app):
    monkeypatch.setattr(cargar_experimentos("des"), "ejecutar_todos", lambda: 1 / 0)
    app.button(key="grupal_btn_todos").click().run()
    assert not app.exception
    assert any("ZeroDivisionError" in e.value for e in app.error)
    assert metricas(app)["Pendientes / errores"] == "0 / 6" and metricas(app)["Cumplen"] == "12"


def test_navegacion_completa_y_tarjetas(app):
    for pagina in app.sidebar.radio[0].options:
        app.sidebar.radio[0].set_value(pagina).run()
        assert not app.exception, (pagina, app.exception)
    app.sidebar.radio[0].set_value("Dashboard general").run()
    for clave, modulo in MODULOS.items():
        app.button(key=f"grupal_ir_{clave}").click().run()
        assert app.sidebar.radio[0].value == modulo.etiqueta and not app.exception
        app.sidebar.radio[0].set_value("Dashboard general").run()


def test_filtros_de_resultados(app):
    app.sidebar.radio[0].set_value("Resultados consolidados").run()
    app.multiselect(key="grupal_f_modulo").set_value([MODULOS["ssrf"].nombre]).run()
    app.multiselect(key="grupal_f_tipo").set_value([res.INDEBIDO]).run()
    assert "3 de 18 experimentos" in " ".join(c.value for c in app.caption)
    tabla = app.dataframe[0].value  # AppTest no expone la clave de los dataframes; es el primero de la página
    assert list(tabla["ID"]) == ["SSRF-02", "SSRF-03", "SSRF-04"]
    app.selectbox(key="grupal_detalle").set_value("SSRF-04").run()
    assert any("redireccion_bloqueada" in m.value for m in app.markdown)


def test_modo_exposicion_abre_el_caso(app):
    app.sidebar.radio[0].set_value("Modo exposición").run()
    app.button(key="grupal_exp_1").click().run()
    assert app.sidebar.radio[0].value == "JWT — Enoc"
    assert app.session_state["jwt_seccion"] == "Experimentos oficiales" and app.session_state["jwt_exp_sel"] == "JWT-02"
    app.button(key="jwt_btn_uno").click().run()
    assert app.session_state["jwt_individual"].id == "JWT-02" and not app.exception


def test_sin_conexiones_externas(app, red_grupal_bloqueada):
    for pagina in ("Resultados consolidados", "Investigación científica", "Dashboard general"):
        app.sidebar.radio[0].set_value(pagina).run()
    app.button(key="grupal_btn_todos").click().run()
    assert not app.exception
    assert all(d[0] in ("127.0.0.1", "::1") for d in red_grupal_bloqueada)
