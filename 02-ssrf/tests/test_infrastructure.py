"""Pruebas de la infraestructura experimental SSRF (Fase II): DNS simulado, HTTP simulado y aislamiento."""

from __future__ import annotations

import socket

import httpx
import pytest

from ssrf_lab.mock_dns import (
    HOST_FALLO_DNS,
    HOST_INEXISTENTE,
    HOST_PROVEEDOR_A,
    HOST_PROVEEDOR_B,
    HOST_RESTRINGIDO,
    ResolverSimulado,
)
from ssrf_lab.mock_services import (
    CATALOGO_A,
    CATALOGO_B,
    PROVEEDOR_A,
    PROVEEDOR_B,
    PROVEEDOR_C,
    PROVEEDOR_MANTENIMIENTO,
    URL_RESTRINGIDA,
    EntornoExperimental,
)
from ssrf_lab.models import (
    Catalogo,
    ClaseDestino,
    ContadoresExperimento,
    ErrorTransporte,
    EstadoResolucion,
    FalloResolucionError,
    NombreInexistenteError,
    TipoCafe,
)


@pytest.fixture
def entorno() -> EntornoExperimental:
    entorno = EntornoExperimental()
    entorno.iniciar("INFRA")
    return entorno


@pytest.fixture
def resolver(entorno: EntornoExperimental) -> ResolverSimulado:
    return entorno.resolver


@pytest.fixture
def cliente(entorno: EntornoExperimental):
    with entorno.cliente() as cliente:
        yield cliente


# --- 1 a 5: resolver DNS simulado ---

def test_01_resuelve_proveedor_a(resolver):
    resultado = resolver.resolver(HOST_PROVEEDOR_A)
    assert resultado.ip == "192.0.2.10"
    assert resultado.clase is ClaseDestino.PROVEEDOR_AUTORIZADO


def test_02_resuelve_proveedor_b(resolver):
    resultado = resolver.resolver(HOST_PROVEEDOR_B.upper() + ".")  # normaliza mayúsculas y punto final
    assert resultado.nombre == HOST_PROVEEDOR_B
    assert resultado.ip == "198.51.100.20"
    assert resultado.clase is ClaseDestino.PROVEEDOR_AUTORIZADO


def test_03_resuelve_recurso_restringido_con_clase_explicita(resolver):
    resultado = resolver.resolver(HOST_RESTRINGIDO)
    assert resultado.ip == "10.20.30.40"
    assert resultado.clase is ClaseDestino.RECURSO_RESTRINGIDO
    assert not resultado.clase.es_autorizado


def test_04_nombre_inexistente_lanza_error_controlado(resolver):
    with pytest.raises(NombreInexistenteError) as error:
        resolver.resolver(HOST_INEXISTENTE)
    assert error.value.nombre == HOST_INEXISTENTE
    assert resolver.historial[-1].estado is EstadoResolucion.NOMBRE_INEXISTENTE
    assert resolver.historial[-1].ip is None


def test_05_fallo_dns_simulado_cuenta_como_intento(resolver):
    with pytest.raises(FalloResolucionError):
        resolver.resolver(HOST_FALLO_DNS)
    assert resolver.intentos == 1
    assert resolver.historial[0].estado is EstadoResolucion.FALLO


# --- 6 a 11: servicios HTTP simulados ---

def test_06_proveedor_a_responde_200(cliente):
    respuesta = cliente.get(PROVEEDOR_A.url_catalogo)
    assert respuesta.status_code == 200
    assert respuesta.headers["content-type"] == "application/json"


def test_07_proveedor_b_responde_200(cliente):
    respuesta = cliente.get(PROVEEDOR_B.url_catalogo)
    assert respuesta.status_code == 200


@pytest.mark.parametrize(
    ("proveedor", "esperado", "tipo", "precios"),
    [
        (PROVEEDOR_A, CATALOGO_A, TipoCafe.PERGAMINO, {18.50, 22.00}),
        (PROVEEDOR_B, CATALOGO_B, TipoCafe.VERDE, {27.00, 34.00}),
    ],
)
def test_08_estructura_y_contenido_de_catalogos(cliente, proveedor, esperado, tipo, precios):
    datos = cliente.get(proveedor.url_catalogo).json()
    assert set(datos) == {"proveedor", "moneda", "productos"}
    assert datos["moneda"] == "PEN"
    for producto in datos["productos"]:
        assert set(producto) == {"id", "nombre", "tipo_cafe", "precio_kg_soles", "stock_kg"}
    catalogo = Catalogo.from_dict(datos)  # reconstruye el modelo tipado desde el JSON recibido
    assert catalogo == esperado
    assert catalogo.proveedor_id == proveedor.id
    assert {p.tipo_cafe for p in catalogo.productos} == {tipo}
    assert {p.precio_kg_soles for p in catalogo.productos} == precios
    assert all(p.stock_kg > 0 for p in catalogo.productos)


def test_09_redireccion_302_no_se_sigue_automaticamente(cliente, entorno):
    respuesta = cliente.get(PROVEEDOR_C.url_catalogo)
    assert respuesta.status_code == 302
    assert respuesta.headers["location"] == URL_RESTRINGIDA
    assert respuesta.next_request.url.host == HOST_RESTRINGIDO
    assert entorno.transporte.total == 1  # el destino de la redirección no fue solicitado
    assert entorno.transporte.restringidas == 0


def test_10_servicio_no_disponible_responde_503(cliente):
    respuesta = cliente.get(PROVEEDOR_MANTENIMIENTO.url_catalogo)
    assert respuesta.status_code == 503
    assert respuesta.json() == {"error": "servicio no disponible"}


@pytest.mark.parametrize(
    "url",
    [f"https://{HOST_PROVEEDOR_A}/ruta-inexistente", "https://servicio-no-registrado.example/"],
)
def test_11_recurso_desconocido_responde_404(cliente, url):
    respuesta = cliente.get(url)
    assert respuesta.status_code == 404
    assert respuesta.json() == {"error": "recurso no encontrado"}


# --- 12 a 14: contadores e historial ---

def test_12_contadores_dns_exactos(resolver):
    resolver.resolver(HOST_PROVEEDOR_A)
    resolver.resolver(HOST_PROVEEDOR_B)
    with pytest.raises(NombreInexistenteError):
        resolver.resolver(HOST_INEXISTENTE)
    with pytest.raises(FalloResolucionError):
        resolver.resolver(HOST_FALLO_DNS)
    assert resolver.intentos == 4
    assert [e.secuencia for e in resolver.historial] == [1, 2, 3, 4]
    assert [e.estado for e in resolver.historial] == [
        EstadoResolucion.RESUELTO,
        EstadoResolucion.RESUELTO,
        EstadoResolucion.NOMBRE_INEXISTENTE,
        EstadoResolucion.FALLO,
    ]
    assert all(e.escenario == "INFRA" for e in resolver.historial)


def test_13_contadores_http_exactos(cliente, entorno):
    cliente.get(PROVEEDOR_A.url_catalogo)
    cliente.get(PROVEEDOR_B.url_catalogo)
    cliente.get(URL_RESTRINGIDA)  # solicitud directa al recurso restringido (sin política)
    cliente.get("https://servicio-no-registrado.example/")
    eventos = entorno.transporte.historial
    assert [e.codigo for e in eventos] == [200, 200, 200, 404]
    assert [e.clase for e in eventos] == [
        ClaseDestino.PROVEEDOR_AUTORIZADO,
        ClaseDestino.PROVEEDOR_AUTORIZADO,
        ClaseDestino.RECURSO_RESTRINGIDO,
        ClaseDestino.DESCONOCIDO,
    ]
    assert eventos[2].host == HOST_RESTRINGIDO and eventos[2].metodo == "GET"
    assert entorno.contadores() == ContadoresExperimento(
        intentos_dns=0, solicitudes_http=4, solicitudes_no_autorizadas=2, solicitudes_restringidas=1
    )


def test_14_reinicio_y_aislamiento_entre_experimentos(entorno):
    with entorno.cliente() as cliente:
        entorno.resolver.resolver(HOST_RESTRINGIDO)
        cliente.get(URL_RESTRINGIDA)
        assert entorno.contadores().solicitudes_restringidas == 1

        entorno.iniciar("EXP-2")
        assert entorno.contadores() == ContadoresExperimento()  # todo vuelve a cero

        entorno.resolver.resolver(HOST_PROVEEDOR_A)
        cliente.get(PROVEEDOR_A.url_catalogo)
    assert entorno.contadores() == ContadoresExperimento(1, 1, 0, 0)
    assert entorno.resolver.historial[0].escenario == "EXP-2"
    assert entorno.transporte.historial[0].escenario == "EXP-2"

    otro = EntornoExperimental()  # instancias independientes no comparten estado
    assert otro.contadores() == ContadoresExperimento()


# --- 15: ausencia de red real ---

def test_15a_la_guarda_de_red_esta_activa():
    with pytest.raises(RuntimeError, match="bloqueado"):
        socket.getaddrinfo("proveedor-a.example", 443)
    with pytest.raises(RuntimeError, match="bloqueado"):
        socket.create_connection(("192.0.2.10", 443))


def test_15b_resolver_no_usa_dns_del_sistema(monkeypatch, resolver):
    llamadas = []
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: llamadas.append(a))
    resolver.resolver(HOST_PROVEEDOR_A)
    with pytest.raises(NombreInexistenteError):
        resolver.resolver("www.google.com")  # un nombre real tampoco sale a Internet
    assert llamadas == []


def test_15c_cliente_solo_usa_mock_transport(entorno, cliente):
    assert cliente._transport is entorno.transporte
    assert isinstance(cliente._transport, httpx.MockTransport)
    assert not cliente._mounts  # sin transportes adicionales ni proxies
    assert cliente.follow_redirects is False
    assert cliente.trust_env is False


def test_15d_host_real_no_se_reenvia_ni_hay_fallback(monkeypatch, entorno):
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.invalid:8080")  # se ignora: trust_env=False
    with entorno.cliente() as cliente:
        respuesta = cliente.get("https://www.google.com/")
    assert respuesta.status_code == 404  # respondido por la tabla local, no por Internet
    assert entorno.transporte.historial[-1].clase is ClaseDestino.DESCONOCIDO


def test_15e_esquemas_no_http_se_rechazan_sin_registrar(entorno, cliente):
    with pytest.raises(ErrorTransporte, match="ftp"):
        cliente.get("ftp://proveedor-a.example/catalogo")
    assert entorno.transporte.total == 0


def test_15f_un_cliente_real_accidental_seria_detenido():
    # Control negativo: sin MockTransport, httpx intentaría abrir un socket y la guarda lo impide.
    with pytest.raises(RuntimeError, match="bloqueado"):
        httpx.Client(trust_env=False).get(PROVEEDOR_A.url_catalogo)
