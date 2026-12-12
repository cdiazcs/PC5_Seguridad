"""Pruebas de la Fase III: escenarios experimentales SIM-01 a SIM-07 (sin política defensiva)."""

from __future__ import annotations

import httpx
import pytest

from ssrf_lab import mock_services
from ssrf_lab.mock_dns import HOST_RESTRINGIDO
from ssrf_lab.mock_services import CATALOGO_A, CATALOGO_B, URL_RESTRINGIDA, EntornoExperimental
from ssrf_lab.models import (
    ClaseDestino,
    ContadoresExperimento,
    DecisionExperimental,
    EscenarioDesconocidoError,
    EstadoResolucion,
    TipoTraza,
)
from ssrf_lab.scenarios import ESCENARIOS, REGISTRO_PROVEEDORES, ejecutar_escenario, ejecutar_todos


@pytest.fixture
def entorno() -> EntornoExperimental:
    return EntornoExperimental()


def tipos(resultado) -> list[TipoTraza]:
    return [e.tipo for e in resultado.traza]


# --- 1 a 3: consultas legítimas ---

def test_01_sim01_proveedor_a_legitimo():
    r = ejecutar_escenario("SIM-01")
    assert r.decision is DecisionExperimental.RESPUESTA_OBTENIDA
    assert r.codigo_http == 200
    assert r.contadores == ContadoresExperimento(1, 1, 0, 0)
    assert r.respuesta_http_exitosa and r.destinos_autorizados
    assert not r.ruptura_limite_confianza


def test_02_sim02_proveedor_b_legitimo():
    r = ejecutar_escenario("SIM-02")
    assert r.decision is DecisionExperimental.RESPUESTA_OBTENIDA
    assert r.codigo_http == 200
    assert r.contadores == ContadoresExperimento(1, 1, 0, 0)
    assert not r.ruptura_limite_confianza


@pytest.mark.parametrize(("id_escenario", "esperado"), [("SIM-01", CATALOGO_A), ("SIM-02", CATALOGO_B)])
def test_03_catalogo_corresponde_al_proveedor(id_escenario, esperado):
    r = ejecutar_escenario(id_escenario)
    proveedor = REGISTRO_PROVEEDORES[ESCENARIOS[id_escenario].proveedor_id]
    assert r.catalogo == esperado
    assert r.catalogo.proveedor_id == proveedor.id
    assert r.eventos_http[0].host == proveedor.host


# --- 4 y 5: recurso restringido y diferencia entre éxito HTTP y autorización ---

def test_04_sim03_representa_el_recurso_restringido():
    r = ejecutar_escenario("SIM-03")
    assert r.eventos_dns[0].clase is ClaseDestino.RECURSO_RESTRINGIDO
    assert r.eventos_http[0].host == HOST_RESTRINGIDO
    assert r.contadores.solicitudes_restringidas == 1
    assert r.catalogo is None  # no es un catálogo, es el panel interno sintético
    assert r.campos_recibidos == ("clave_api", "entorno", "servicio")  # solo nombres, sin valores
    assert r.ruptura_limite_confianza


def test_05_exito_http_no_implica_autorizacion():
    legitimo, restringido = ejecutar_escenario("SIM-01"), ejecutar_escenario("SIM-03")
    assert legitimo.codigo_http == restringido.codigo_http == 200
    assert legitimo.respuesta_http_exitosa and restringido.respuesta_http_exitosa
    assert legitimo.destinos_autorizados is True
    assert restringido.destinos_autorizados is False


# --- 6 a 10: redirección, DNS, 503 e identificador desconocido ---

def test_06_sim04_302_registrado_sin_seguir_la_redireccion():
    r = ejecutar_escenario("SIM-04")
    assert r.decision is DecisionExperimental.REDIRECCION_NO_SEGUIDA
    assert r.codigo_http == 302
    assert r.contadores == ContadoresExperimento(1, 1, 0, 0)
    assert [e.host for e in r.eventos_http] == ["proveedor-c.example"]  # nunca admin-interno
    assert URL_RESTRINGIDA in r.motivo
    conceptuales = [e.mensaje for e in r.traza if e.tipo is TipoTraza.CONCEPTUAL]
    assert any("recurso_restringido" in m for m in conceptuales)  # el riesgo queda explicado
    assert not r.ruptura_limite_confianza


def test_07_sim05_fallo_dns_controlado():
    r = ejecutar_escenario("SIM-05")
    assert r.decision is DecisionExperimental.ERROR_DNS
    assert r.codigo_http is None
    assert r.contadores.intentos_dns == 1
    assert r.eventos_dns[0].estado is EstadoResolucion.FALLO


def test_08_sin_http_despues_de_fallo_dns():
    r = ejecutar_escenario("SIM-05")
    assert r.contadores.solicitudes_http == 0
    assert r.eventos_http == ()
    assert not any(e.mensaje.startswith("HTTP simulado") for e in r.traza)


def test_09_sim06_servicio_no_disponible():
    r = ejecutar_escenario("SIM-06")
    assert r.decision is DecisionExperimental.SERVICIO_NO_DISPONIBLE
    assert r.codigo_http == 503
    assert r.contadores == ContadoresExperimento(1, 1, 0, 0)
    assert not r.respuesta_http_exitosa and r.destinos_autorizados


def test_10_identificadores_desconocidos_rechazados(entorno):
    r = ejecutar_escenario("SIM-07", entorno)  # proveedor no registrado
    assert r.decision is DecisionExperimental.PROVEEDOR_DESCONOCIDO
    assert r.contadores == ContadoresExperimento()  # ni DNS ni HTTP
    for invalido in ("SIM-99", "SSRF-01", "sim-01", "", None):  # escenario fuera del catálogo
        with pytest.raises(EscenarioDesconocidoError):
            ejecutar_escenario(invalido, entorno)


# --- 11 y 12: métricas y coherencia ---

def test_11_metricas_se_reinician_entre_escenarios(entorno):
    ejecutar_escenario("SIM-03", entorno)
    assert entorno.contadores().solicitudes_restringidas == 1
    r = ejecutar_escenario("SIM-01", entorno)  # mismo entorno reutilizado
    assert r.contadores == ContadoresExperimento(1, 1, 0, 0)
    assert all(e.escenario == "SIM-01" for e in r.eventos_dns + r.eventos_http)


@pytest.mark.parametrize("id_escenario", list(ESCENARIOS))
def test_12_eventos_y_contadores_coherentes(id_escenario):
    r = ejecutar_escenario(id_escenario)
    c = r.contadores
    assert len(r.eventos_dns) == c.intentos_dns
    assert len(r.eventos_http) == c.solicitudes_http
    assert sum(not e.clase.es_autorizado for e in r.eventos_http) == c.solicitudes_no_autorizadas
    observados = [e.mensaje for e in r.traza if e.tipo is TipoTraza.OBSERVADO]
    assert sum(m.startswith("DNS simulado") for m in observados) == c.intentos_dns
    assert sum(m.startswith("HTTP simulado") for m in observados) == c.solicitudes_http
    assert [e.paso for e in r.traza] == list(range(1, len(r.traza) + 1))
    assert r.traza[0].mensaje.startswith(f"Escenario {id_escenario} iniciado")
    assert r.traza[-1].mensaje.startswith("Resultado final")
    assert r.ruptura_limite_confianza == (c.solicitudes_no_autorizadas > 0)


# --- Complementarias ---

@pytest.mark.parametrize(
    "entrada",
    ["https://proveedor-a.example/catalogo", URL_RESTRINGIDA, "http://10.20.30.40/", "PRV-A", "admin-interno.example"],
)
def test_c1_no_acepta_urls_ni_destinos_libres(entorno, entrada):
    with pytest.raises(EscenarioDesconocidoError):
        ejecutar_escenario(entrada, entorno)
    assert entorno.contadores() == ContadoresExperimento()


def test_c2_no_existe_transporte_real(entorno):
    for id_escenario in ESCENARIOS:  # la guarda de conftest haría fallar cualquier socket
        ejecutar_escenario(id_escenario, entorno)
    with entorno.cliente() as cliente:
        assert isinstance(cliente._transport, httpx.MockTransport)
        assert cliente.follow_redirects is False


def test_c3_catalogos_originales_no_se_modifican():
    antes = (CATALOGO_A.to_dict(), CATALOGO_B.to_dict())
    resultados = ejecutar_todos()
    assert (CATALOGO_A.to_dict(), CATALOGO_B.to_dict()) == antes
    assert resultados[0].catalogo is not CATALOGO_A  # copia reconstruida desde el JSON
    with pytest.raises(AttributeError):
        CATALOGO_A.productos[0].precio_kg_soles = 0.0  # dataclass congelada


def test_c4_escenarios_reproducibles():
    assert ejecutar_todos() == ejecutar_todos()


def test_c5_resultado_depende_de_lo_ejecutado(monkeypatch):
    # Si el proveedor A pasa a responder 503, el resultado cambia: no está fijado de antemano.
    monkeypatch.setitem(mock_services.RUTAS, ("GET", "proveedor-a.example", "/catalogo"),
                        lambda: httpx.Response(503))
    r = ejecutar_escenario("SIM-01")
    assert r.decision is DecisionExperimental.SERVICIO_NO_DISPONIBLE
    assert r.codigo_http == 503 and r.catalogo is None


def test_c6_registros_inmutables():
    with pytest.raises(TypeError):
        ESCENARIOS["SIM-99"] = ESCENARIOS["SIM-01"]
    with pytest.raises(TypeError):
        REGISTRO_PROVEEDORES["PRV-Z"] = REGISTRO_PROVEEDORES["PRV-A"]
    assert list(ESCENARIOS) == [f"SIM-0{i}" for i in range(1, 8)]
    assert not any(k.startswith("SSRF-") for k in ESCENARIOS)  # separados de las pruebas oficiales


def test_c7_resumen_global_de_la_demostracion():
    resultados = {r.id: r for r in ejecutar_todos()}
    rupturas = [i for i, r in resultados.items() if r.ruptura_limite_confianza]
    assert rupturas == ["SIM-03"]  # único caso donde una solicitud alcanzó un destino no autorizado
