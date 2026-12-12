"""Pruebas de la interfaz JWT con streamlit.testing.v1.AppTest (sin navegador ni servidor)."""

import runpy
import sys
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

from jwt_lab import scenarios as sc

DEMO = Path(__file__).resolve().parents[1] / "src" / "demo.py"
APP = Path(__file__).resolve().parents[2] / "app.py"
SCRIPT = f'import runpy\nrunpy.run_path(r"{DEMO}")["render"]()\n'
SECCIONES = ("Dashboard", "Fundamentos JWT", "Validación y contramedidas", "Experimentos oficiales",
             "Roles y permisos", "Resultados y código")


def textos(at):
    elementos = [*at.markdown, *at.caption, *at.info, *at.warning, *at.error, *at.success]
    return "\n".join(str(e.value) for e in elementos)


def ir(at, seccion):
    at.radio(key="jwt_seccion").set_value(seccion).run()
    assert not at.exception, at.exception
    return at


def validar_variante(at, variante):
    ir(at, "Validación y contramedidas")
    at.selectbox(key="jwt_variante").select(variante).run()
    at.button(key="jwt_btn_generar").click().run()
    at.button(key="jwt_btn_validar").click().run()
    assert not at.exception
    return textos(at)


@pytest.fixture
def app():
    at = AppTest.from_string(SCRIPT, default_timeout=60).run()
    assert not at.exception, at.exception
    return at


def test_g01_carga_con_runpy_sin_tocar_sys_path():
    ruta_antes = list(sys.path)
    for _ in range(3):  # Streamlit reejecuta demo.py en cada interacción
        assert callable(runpy.run_path(str(DEMO))["render"])
    assert sys.path == ruta_antes and "secure" not in sys.modules


def test_g02_renderizado_inicial_e_indicadores_coherentes(app):
    contenido = textos(app)
    assert "JWT (JSON Web Tokens)" in contenido and "Enoc Rosales" in contenido
    resumen = sc.resumir(sc.ejecutar_todos())  # cálculo independiente de la interfaz
    m = {x.label: x.value for x in app.metric}
    assert m["Experimentos ejecutados"] == str(resumen["total"])
    assert m["Cumplen la especificación"] == f"{resumen['cumplen']}/{resumen['total']}"
    assert m["Tasa de cumplimiento"] == f"{resumen['tasa_cumplimiento']:.0%}"
    assert m["Aceptados"] == "1" and m["Rechazados (autenticación)"] == "4" and m["Denegados (autorización)"] == "1"


def test_g03_navegacion_interna_sin_campos_para_tokens_externos(app):
    for seccion in SECCIONES:
        ir(app, seccion)
        assert not app.text_area and not app.text_input  # no se pueden pegar tokens de otras aplicaciones


@pytest.mark.parametrize(("exp_id", "firma", "autorizacion"), [
    ("JWT-01", "Válida", "Concedida"), ("JWT-02", "Inválida", "No evaluada"),
    ("JWT-05", "Válida", "Denegada"), ("JWT-06", "No verificada (rechazo previo)", "No evaluada"),
])
def test_g04_ejecucion_individual(app, exp_id, firma, autorizacion):
    ir(app, "Experimentos oficiales")
    app.selectbox(key="jwt_exp_sel").select(exp_id).run()
    app.button(key="jwt_btn_uno").click().run()
    actual = app.session_state["jwt_individual"]
    assert actual.id == exp_id and actual.cumple and actual.firma == firma
    contenido = textos(app)
    assert firma in contenido and autorizacion in contenido and actual.control in contenido


def test_g05_ejecucion_de_los_seis(app):
    ir(app, "Experimentos oficiales")
    anterior = app.session_state["jwt_lote"]
    app.button(key="jwt_btn_todos").click().run()
    assert app.session_state["jwt_ejecuciones"] == 2 and app.session_state["jwt_lote"] is not anterior
    tabla = [d.value for d in app.dataframe if "cumple" in d.value.columns][0]
    assert list(tabla["id"]) == list(sc.EXPERIMENTOS) and set(tabla["cumple"]) == {"✅ Sí"}


@pytest.mark.parametrize(("variante", "mensaje"), [
    ("Payload alterado sin volver a firmar", "Firma inválida"),
    ("Algoritmo none (sin firma)", "Algoritmo no autorizado"),
    ("Token vacío", "Token vacío"),
    ("Texto que no es JWT", "Token malformado"),
    ("Token demasiado extenso", "Token demasiado extenso"),
    ("Rol desconocido (auditor)", "Rol desconocido"),
])
def test_g06_rechazo_de_entradas_invalidas(app, variante, mensaje):
    contenido = validar_variante(app, variante)
    assert f"Token rechazado: {mensaje}" in contenido and "Token VÁLIDO" not in contenido


def test_g07_resultado_legitimo_y_lectura_no_confiable(app):
    contenido = validar_variante(app, "Token legítimo (admin)")
    assert "Token VÁLIDO" in contenido and "'admin'" in contenido
    assert "NO CONFIABLE" in contenido and "Decodificar no es autenticar" in contenido


def test_g07b_validar_sin_token_no_falla(app):
    ir(app, "Validación y contramedidas")
    app.button(key="jwt_btn_validar").click().run()
    assert not app.exception and "Primero genera un token" in textos(app)


@pytest.mark.parametrize(("rol", "permiso", "autenticacion", "autorizacion", "decision"), [
    ("empleado", "registrar_venta", "Identidad verificada", "Concedida", "Aceptar"),
    ("empleado", "administrar_usuarios", "Identidad verificada", "Denegada", "Denegar acceso"),
    ("admin", "administrar_usuarios", "Identidad verificada", "Concedida", "Aceptar"),
    ("auditor (no reconocido)", "consultar_inventario", "Token rechazado", "No evaluada", "Rechazar"),
    ("admin", "exportar_base_de_datos (no reconocido)", "Identidad verificada", "Denegada", "Denegar acceso"),
])
def test_g08_roles_y_permisos(app, rol, permiso, autenticacion, autorizacion, decision):
    ir(app, "Roles y permisos")
    app.selectbox(key="jwt_rol_sel").select(rol).run()
    app.selectbox(key="jwt_permiso_sel").select(permiso).run()
    app.button(key="jwt_btn_acceso").click().run()
    contenido = textos(app)
    assert autenticacion in contenido and autorizacion in contenido and decision in contenido
    assert "no representa la configuración real de Café Don Bigote" in contenido


def test_g09_estado_aislado_con_prefijo_jwt(app):
    for seccion in SECCIONES:
        ir(app, seccion)
    validar_variante(app, "Token legítimo (empleado)")
    claves = list(app.session_state.keys())
    assert claves and all(k.startswith("jwt_") for k in claves), claves


def test_g10_compatible_con_app_py_y_navegacion_grupal(red_bloqueada):
    at = AppTest.from_file(str(APP), default_timeout=60).run()
    for etiqueta in ("JWT — Enoc", "SSRF — Cristian", "JWT — Enoc", "Deserialización — Maurizio", "JWT — Enoc"):
        at.sidebar.radio[0].set_value(etiqueta).run()  # el árbol cambia en cada ejecución
        assert not at.exception, at.exception
    for seccion in SECCIONES:
        ir(at, seccion)
    assert "jwt_lote" in at.session_state and "ssrf_lote" in at.session_state  # cada módulo con su estado
    assert all(d[0] in ("127.0.0.1", "::1") for d in red_bloqueada)
