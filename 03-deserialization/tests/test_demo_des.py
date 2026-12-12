"""Pruebas de la interfaz de deserialización con streamlit.testing.v1.AppTest (sin navegador ni servidor)."""

import csv
import io
import json
import runpy
import sys
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

from deserialization_lab import scenarios as sc
from deserialization_lab.secure import ETAPAS

DEMO = Path(__file__).resolve().parents[1] / "src" / "demo.py"
APP = Path(__file__).resolve().parents[2] / "app.py"
SCRIPT = f'import runpy\nrunpy.run_path(r"{DEMO}")["render"]()\n'
SECCIONES = ("Dashboard", "Fundamentos de deserialización", "Contramedidas y validación", "Experimentos oficiales",
             "Importación segura de productos", "Resultados y código")


def textos(at):
    elementos = [*at.markdown, *at.caption, *at.info, *at.warning, *at.error, *at.success, *at.code, *at.json]
    return "\n".join(str(e.value) for e in elementos)


def ir(at, seccion):
    at.radio(key="des_seccion").set_value(seccion).run()
    assert not at.exception, at.exception
    return at


def metricas(at):
    return {m.label: m.value for m in at.metric}


def importar(at, contenido):
    ir(at, "Importación segura de productos")
    at.text_area(key="des_json").input(contenido).run()
    at.button(key="des_btn_importar").click().run()
    assert not at.exception, at.exception
    return at


@pytest.fixture
def app():
    at = AppTest.from_string(SCRIPT, default_timeout=60).run()
    assert not at.exception, at.exception
    return at


def test_d01_carga_con_runpy_sin_tocar_sys_path():
    ruta_antes = list(sys.path)
    for _ in range(3):  # Streamlit reejecuta demo.py en cada interacción
        assert callable(runpy.run_path(str(DEMO))["render"])
    assert sys.path == ruta_antes and "secure" not in sys.modules


def test_d02_renderizado_inicial_e_indicadores_dinamicos(app):
    assert "Insecure Deserialization Lab" in textos(app) and "Maurizio Berdiales" in textos(app)
    resumen = sc.resumir(sc.ejecutar_todos())  # cálculo independiente de la interfaz
    m = metricas(app)
    assert m["Experimentos ejecutados"] == str(resumen["total"])
    assert m["Cumplen la especificación"] == f"{resumen['cumplen']}/{resumen['total']}"
    assert m["Tasa de cumplimiento"] == f"{resumen['tasa_cumplimiento']:.0%}"
    assert m["Productos aceptados"] == str(resumen["aceptados"]) == "1"
    assert m["Entradas rechazadas"] == str(resumen["rechazados"]) == "5"
    assert m["Controles aplicados"] == str(resumen["controles_aplicados"])


def test_d03_las_seis_secciones_renderizan(app):
    for seccion in SECCIONES:
        ir(app, seccion)
        assert "Maurizio Berdiales" in textos(app)
    ir(app, "Fundamentos de deserialización")
    assert "hipotético" in textos(app) and "no se reproduce" in app.dataframe[0].value.to_string()


def test_d04_indicadores_reflejan_el_validador_real(app, monkeypatch):
    # Si el validador se rompe, el Dashboard debe mostrarlo: los indicadores no son fijos.
    monkeypatch.setattr(sc, "parse_product_json", lambda raw: sc.Product(**sc.PRODUCTO))
    app.button(key="des_btn_dashboard").click().run()
    m = metricas(app)
    assert m["Cumplen la especificación"] == "1/6" and m["Productos aceptados"] == "6"
    assert app.session_state["des_ejecuciones"] == 2


@pytest.mark.parametrize("exp_id", list(sc.EXPERIMENTOS))
def test_d05_ejecucion_individual(app, exp_id):
    ir(app, "Experimentos oficiales")
    app.selectbox(key="des_exp_sel").set_value(exp_id).run()
    app.button(key="des_btn_uno").click().run()
    assert not app.exception
    esperado = sc.ejecutar_experimento(exp_id)
    m = metricas(app)
    assert (m["Esperado"], m["Observado"], m["Cumple"]) == (esperado.esperado, esperado.observado, "Sí")
    contenido = textos(app)
    assert esperado.motivo in contenido and esperado.control in contenido
    assert ("⛔" in contenido) == (esperado.observado == sc.RECHAZAR)  # una etapa rechazó solo si hubo rechazo


def test_d06_ejecucion_por_lotes(app):
    ir(app, "Experimentos oficiales")
    app.button(key="des_btn_todos").click().run()
    assert app.session_state["des_ejecuciones"] == 2
    tabla = app.dataframe[0].value
    assert list(tabla["id"]) == list(sc.EXPERIMENTOS) and set(tabla["cumple"]) == {"✅ Sí"}


def test_d07_producto_valido_importado(app):
    importar(app, sc.a_json(sc.PRODUCTO, name="Café de prueba", sku="PRUEBA-7"))
    assert any(s.value == "Producto aceptado" for s in app.success)
    assert app.json[0].value is not None and "PRUEBA-7" in textos(app)
    assert app.session_state["des_inventario"][-1]["sku"] == "PRUEBA-7"


@pytest.mark.parametrize(("contenido", "fragmento"), [
    (sc.a_json(sc.PRODUCTO, price=-1), "Valor fuera de rango"),
    (sc.a_json(sc.PRODUCTO, descuento=90), "Campo desconocido"),
    ('{"__class__": "modulo.ClaseFicticia"}', "tipos de objeto arbitrarios"),
    ("{no es json", "JSON"),
    ("", "vacía"),
])
def test_d08_producto_invalido_rechazado(app, contenido, fragmento):
    importar(app, contenido)
    assert not app.success and app.error and fragmento.lower() in app.error[0].value.lower()
    assert "⛔" in textos(app) and not app.json  # nunca se muestra un Product sin validar
    assert "des_inventario" not in app.session_state  # un rechazo no agrega nada al inventario


def test_d09_preset_carga_json_y_rechazo_controlado(app):
    ir(app, "Importación segura de productos")
    app.selectbox(key="des_preset").set_value("Campo extra (inválido)").run()
    assert json.loads(app.session_state["des_json"])["descuento"] == 90
    app.button(key="des_btn_importar").click().run()
    assert app.error and "descuento" in app.error[0].value


def test_d10_contramedidas_pipeline(app):
    ir(app, "Contramedidas y validación")
    app.selectbox(key="des_caso").set_value("Clave duplicada (price)").run()
    app.button(key="des_btn_analizar").click().run()
    contenido = textos(app)
    assert "clave_duplicada" in contenido
    assert contenido.count("✅ Completada") == 3 and contenido.count("⛔") == 1  # rechazo en el parser (etapa 4)
    assert contenido.count("○ No ejecutada") == len(ETAPAS) - 4


def test_d11_exportacion(app):
    ir(app, "Resultados y código")
    csv_btn = next(b for b in app.get("download_button") if b.proto.label == "Descargar CSV")
    json_btn = next(b for b in app.get("download_button") if b.proto.label == "Descargar JSON")
    assert csv_btn and json_btn
    # El contenido exportado coincide con el lote de la sesión.
    lote = app.session_state["des_lote"]
    assert [r.id for r in lote["resultados"]] == list(sc.EXPERIMENTOS)
    filas = list(csv.DictReader(io.StringIO(app.dataframe[0].value.to_csv(index=False))))
    assert len(filas) == 6 and all(f["cumple"] == "✅ Sí" for f in filas)
    assert "parse_product_json" in textos(app)


def test_d12_aislamiento_de_estado(app):
    ir(app, "Experimentos oficiales")
    app.button(key="des_btn_uno").click().run()
    importar(app, sc.a_json(sc.PRODUCTO))
    claves = list(app.session_state.keys())
    assert claves and all(k.startswith("des_") for k in claves), claves
    otra = AppTest.from_string(SCRIPT, default_timeout=60).run()  # sesión nueva: sin inventario ni resultados previos
    assert "des_inventario" not in otra.session_state and "des_individual" not in otra.session_state


def test_d13_compatibilidad_con_app_y_navegacion_grupal(red_bloqueada):
    at = AppTest.from_file(str(APP), default_timeout=60).run()
    for modulo, marca in [("Deserialización — Maurizio", "Maurizio Berdiales"), ("JWT — Enoc", "Enoc Rosales"),
                          ("SSRF — Cristian", "Cristian"), ("Deserialización — Maurizio", "Maurizio Berdiales")]:
        at.sidebar.radio[0].set_value(modulo).run()
        assert not at.exception, at.exception
        assert marca in "\n".join(str(e.value) for e in [*at.markdown, *at.caption, *at.title])
    ir(at, "Importación segura de productos")
    at.button(key="des_btn_importar").click().run()
    assert any(s.value == "Producto aceptado" for s in at.success)
    assert all(d[0] in ("127.0.0.1", "::1") for d in red_bloqueada)
