"""Pruebas de integración del Grupo 12: aislamiento de imports y navegación de app.py.

Los órdenes de carga se prueban en procesos Python limpios (sys.modules vacío de módulos del lab),
porque dentro de pytest los conftest de cada módulo ya registraron sus paquetes.
"""

from __future__ import annotations

import itertools
import json
import runpy
import socket
import subprocess
import sys
from pathlib import Path

import httpx
import pytest
from streamlit.testing.v1 import AppTest

ROOT = Path(__file__).resolve().parents[1]
MODULOS = {  # nombre -> (carpeta, paquete, etiqueta en app.py, texto que identifica su interfaz)
    "jwt": ("01-jwt", "jwt_lab", "JWT — Enoc", "JWT (JSON Web Tokens)"),
    "ssrf": ("02-ssrf", "ssrf_lab", "SSRF — Cristian", "DON BIGOTE — SSRF Security Lab"),
    "des": ("03-deserialization", "deserialization_lab", "Deserialización — Maurizio", "Maurizio Berdiales"),
}

# Proceso hijo: carga los demo.py con runpy (igual que app.py) en el orden recibido y reporta en JSON.
HIJO = r'''
import json, runpy, sys
from pathlib import Path
root = Path(sys.argv[1]); carpetas = {"jwt": "01-jwt", "ssrf": "02-ssrf", "des": "03-deserialization"}
reporte = {"cargas": []}
for nombre in sys.argv[2:]:
    ruta_antes = list(sys.path)
    g = runpy.run_path(str(root / carpetas[nombre] / "src" / "demo.py"))
    if nombre == "jwt":
        tok = g["secure"].create_token(role="admin")
        uso = g["secure"].validate_token(tok, required_role="admin")["role"]
        origen = g["secure"].__file__
    elif nombre == "des":
        uso = g["parse_product_json"]('{"name":"Cafe","sku":"C-1","price":1.5,"quantity":1}').sku
        origen = sys.modules[g["parse_product_json"].__module__].__file__
    else:
        uso = g["secure"].validar_identificador.__name__
        origen = g["secure"].__file__
    reporte["cargas"].append({"nombre": nombre, "render": callable(g.get("render")), "uso": uso,
                              "origen": origen, "sys_path_intacto": sys.path == ruta_antes})
reporte["secure_global"] = "secure" in sys.modules
reporte["paquetes"] = {p: list(sys.modules[p].__path__) for p in ("jwt_lab", "ssrf_lab", "deserialization_lab")
                       if p in sys.modules}
print(json.dumps(reporte))
'''

ORDENES = [("jwt",), ("ssrf",), ("des",), ("jwt", "des"), ("des", "jwt"), *itertools.permutations(MODULOS)]


def src(nombre: str) -> Path:
    return ROOT / MODULOS[nombre][0] / "src"


def cargar_en_proceso_limpio(orden: tuple[str, ...]) -> dict:
    r = subprocess.run([sys.executable, "-c", HIJO, str(ROOT), *orden], capture_output=True, text=True,
                       encoding="utf-8", cwd=ROOT, timeout=120)
    assert r.returncode == 0, r.stderr  # el traceback completo aparece si falla
    return json.loads(r.stdout.strip().splitlines()[-1])


# --- Aislamiento de imports ---

@pytest.mark.parametrize("orden", ORDENES, ids=["->".join(o) for o in ORDENES])
def test_orden_de_carga_sin_colisiones(orden):
    reporte = cargar_en_proceso_limpio(orden)
    assert [c["nombre"] for c in reporte["cargas"]] == list(orden)
    for carga in reporte["cargas"]:
        nombre = carga["nombre"]
        assert carga["render"], f"{nombre}: falta render()"
        assert Path(carga["origen"]) == src(nombre) / "secure.py"  # procedencia del secure usado
        assert carga["sys_path_intacto"], f"{nombre}: modificó sys.path"
    assert {c["uso"] for c in reporte["cargas"] if c["nombre"] == "jwt"} <= {"admin"}
    assert {c["uso"] for c in reporte["cargas"] if c["nombre"] == "des"} <= {"C-1"}
    assert not reporte["secure_global"]  # nadie registra un módulo ambiguo llamado "secure"
    assert reporte["paquetes"] == {MODULOS[n][1]: [str(src(n))] for n in orden}


def test_reevaluaciones_en_el_mismo_proceso():
    ruta_antes = list(sys.path)
    primeras = {n: runpy.run_path(str(src(n) / "demo.py")) for n in MODULOS}
    paquetes = {n: sys.modules[MODULOS[n][1]] for n in MODULOS}
    for _ in range(3):  # Streamlit reejecuta demo.py en cada interacción y al cambiar de módulo
        for n in (*MODULOS, *reversed(list(MODULOS))):
            assert callable(runpy.run_path(str(src(n) / "demo.py"))["render"])
    assert sys.path == ruta_antes
    assert "secure" not in sys.modules
    assert {n: sys.modules[MODULOS[n][1]] for n in MODULOS} == paquetes  # no se re-registran
    jwt_secure, ssrf_secure = primeras["jwt"]["secure"], primeras["ssrf"]["secure"]
    des_secure = sys.modules["deserialization_lab.secure"]
    assert len({id(jwt_secure), id(ssrf_secure), id(des_secure)}) == 3
    assert hasattr(jwt_secure, "create_token") and not hasattr(jwt_secure, "parse_product_json")
    assert hasattr(des_secure, "parse_product_json") and not hasattr(des_secure, "create_token")
    assert hasattr(ssrf_secure, "validar_identificador") and not hasattr(ssrf_secure, "validate_token")


# --- Aplicación grupal (AppTest: mismo proceso, sin navegador ni servidor) ---

@pytest.fixture
def red_bloqueada(monkeypatch):
    """Bloquea DNS y todo socket no loopback; asyncio en Windows usa 127.0.0.1 internamente."""
    loopback: list[tuple] = []

    def prohibido(*args, **kwargs):
        raise RuntimeError("intento de red real bloqueado en la integración")

    def solo_loopback(original):
        def conectar(sock, direccion, *args):
            if isinstance(direccion, tuple) and direccion[0] in ("127.0.0.1", "::1"):
                loopback.append(direccion)
                return original(sock, direccion, *args)
            prohibido()
        return conectar

    monkeypatch.setattr(socket.socket, "connect", solo_loopback(socket.socket.connect))
    monkeypatch.setattr(socket.socket, "connect_ex", solo_loopback(socket.socket.connect_ex))
    for nombre in ("create_connection", "getaddrinfo", "gethostbyname", "gethostbyname_ex"):
        monkeypatch.setattr(socket, nombre, prohibido)
    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", prohibido)  # solo se admiten transportes simulados
    yield loopback


def textos(at: AppTest) -> str:
    elementos = [*at.title, *at.subheader, *at.markdown, *at.caption, *at.info, *at.success, *at.error,
                 *at.warning, *at.code, *at.json]
    return "\n".join(str(e.value) for e in elementos)


def ir(at: AppTest, nombre: str) -> AppTest:
    at.sidebar.radio[0].set_value(MODULOS[nombre][2]).run()
    assert not at.exception, at.exception
    return at


def boton(at: AppTest, etiqueta: str):
    return next(b for b in at.button if b.label == etiqueta)


@pytest.fixture
def app(red_bloqueada) -> AppTest:
    at = AppTest.from_file(str(ROOT / "app.py"), default_timeout=60).run()
    assert not at.exception, at.exception
    return at


def test_app_carga_cada_modulo(app):
    for nombre in MODULOS:
        contenido = textos(ir(app, nombre))
        assert MODULOS[nombre][3] in contenido
        for otro in MODULOS.keys() - {nombre}:
            assert MODULOS[otro][3] not in contenido  # solo se renderiza el módulo elegido


def test_cambio_repetido_entre_modulos(app):
    recorrido = ["jwt", "ssrf", "des", "jwt", "des", "ssrf", "jwt", "ssrf", "des"] * 2
    for nombre in recorrido:
        assert MODULOS[nombre][3] in textos(ir(app, nombre))


def test_resultados_de_un_modulo_no_aparecen_en_otro(app):
    ir(app, "des")
    app.radio(key="des_seccion").set_value("Importación segura de productos").run()  # la importación tiene su propia sección
    boton(app, "Validar y importar").click().run()
    assert "Producto aceptado" in textos(app)

    ir(app, "jwt")
    assert "Producto aceptado" not in textos(app) and "CAFE-001" not in textos(app)
    app.radio(key="jwt_seccion").set_value("Validación y contramedidas").run()  # solo tokens generados por el laboratorio
    boton(app, "Generar Token").click().run()
    token = app.session_state["jwt_token"]
    boton(app, "Validar Token").click().run()
    assert "Token VÁLIDO" in textos(app)

    for nombre in ("des", "ssrf"):
        contenido = textos(ir(app, nombre))
        assert token not in contenido and "Token VÁLIDO" not in contenido and "Producto aceptado" not in contenido
    claves = list(app.session_state.keys())  # estado de usuario y widgets con clave explícita
    assert all(k.startswith(("ssrf_", "jwt_", "des_", "grupal_")) for k in claves), claves  # cada módulo con estado usa su prefijo


def test_operaciones_sin_conexiones_externas(app, red_bloqueada):
    ir(app, "ssrf")  # el Dashboard ejecuta el lote inicial de los seis experimentos
    app.radio(key="ssrf_seccion").set_value("Experimentos oficiales").run()
    app.button(key="ssrf_btn_uno").click().run()
    app.button(key="ssrf_btn_todos").click().run()
    ir(app, "des")
    app.radio(key="des_seccion").set_value("Experimentos oficiales").run()
    app.button(key="des_btn_todos").click().run()
    app.radio(key="des_seccion").set_value("Importación segura de productos").run()
    boton(app, "Validar y importar").click().run()
    ir(app, "jwt")
    app.radio(key="jwt_seccion").set_value("Experimentos oficiales").run()
    app.button(key="jwt_btn_todos").click().run()
    app.radio(key="jwt_seccion").set_value("Validación y contramedidas").run()
    boton(app, "Generar Token").click().run()
    assert not app.exception
    assert all(d[0] in ("127.0.0.1", "::1") for d in red_bloqueada)
