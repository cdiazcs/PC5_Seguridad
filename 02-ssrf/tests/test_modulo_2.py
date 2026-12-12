"""Pruebas oficiales SSRF-01 a SSRF-06 (Fase V): ejecutan la política real de secure.py.

Los valores esperados se escriben aquí, tomados de papers/ANALISIS.md §4.1, y se comparan con lo medido.
"""

import copy

from ssrf_lab.experiments import ejecutar_experimento
from ssrf_lab.mock_dns import HOST_PROVEEDOR_A, HOST_REDIRECCION, HOST_RESTRINGIDO, TABLA_DNS
from ssrf_lab.models import (
    ClaseDestino,
    ContadoresExperimento,
    ControlSeguridad,
    DecisionSegura,
    EstadoResolucion,
    EtapaSegura,
    TipoCafe,
)
from ssrf_lab.secure import consultar_proveedor_seguro


def ejecutar(id_oficial):
    """Ejecuta el experimento y comprueba la coherencia común a los seis casos."""
    experimento = ejecutar_experimento(id_oficial)
    r = experimento.resultado
    assert r.etiqueta == id_oficial
    assert len(r.eventos_dns) == r.contadores.intentos_dns
    assert len(r.eventos_http) == r.contadores.solicitudes_http
    assert all(e.escenario == id_oficial for e in r.eventos_dns + r.eventos_http)
    assert r.traza[-1].mensaje.startswith(f"Resultado final: {r.decision.value}")
    assert experimento.cumple, [v for v in experimento.verificaciones if not v.cumple]
    return r


def test_ssrf_01():
    r = ejecutar("SSRF-01")
    assert r.decision is DecisionSegura.ACEPTADA
    assert r.control is ControlSeguridad.VALIDACION_RESPUESTA
    assert r.codigo_http == 200
    assert r.contadores == ContadoresExperimento(1, 1, 0, 0)
    assert r.catalogo.proveedor_id == "PRV-A"
    assert {p.tipo_cafe for p in r.catalogo.productos} == {TipoCafe.PERGAMINO}
    assert r.eventos_http[0].ip_fijada == r.eventos_dns[0].ip == "192.0.2.10"
    assert list(r.etapas) == list(EtapaSegura)


def test_ssrf_02():
    r = ejecutar("SSRF-02")
    assert r.decision is DecisionSegura.IDENTIFICADOR_NO_AUTORIZADO
    assert r.control is ControlSeguridad.ALLOWLIST_IDENTIFICADORES
    assert r.codigo_http is None and r.catalogo is None
    assert r.contadores == ContadoresExperimento(0, 0, 0, 0)
    assert r.etapas == ()
    for entrada in (None, 7, b"PRV-A", "https://admin-interno.example/admin/config", " PRV-A"):
        otra = consultar_proveedor_seguro(entrada)  # tipos incorrectos y URLs reciben el mismo trato
        assert otra.decision is DecisionSegura.IDENTIFICADOR_NO_AUTORIZADO, entrada
        assert otra.contadores == ContadoresExperimento()


def test_ssrf_03():
    tabla_original = copy.deepcopy(TABLA_DNS)
    r = ejecutar("SSRF-03")
    assert r.decision is DecisionSegura.RESOLUCION_RESTRINGIDA
    assert r.control is ControlSeguridad.CLASIFICACION_DESTINO
    assert r.codigo_http is None and r.catalogo is None
    assert r.contadores == ContadoresExperimento(1, 0, 0, 0)
    assert r.eventos_dns[0].nombre == HOST_PROVEEDOR_A
    assert r.eventos_dns[0].clase is ClaseDestino.RECURSO_RESTRINGIDO
    assert EtapaSegura.RESOLUCION_VALIDADA not in r.etapas
    assert TABLA_DNS == tabla_original  # la tabla original no se modificó
    assert consultar_proveedor_seguro("PRV-A").aceptada  # con DNS estándar PRV-A sigue funcionando


def test_ssrf_04():
    r = ejecutar("SSRF-04")
    assert r.codigo_http == 302  # respuesta observada
    assert r.decision is DecisionSegura.REDIRECCION_BLOQUEADA  # decisión defensiva
    assert r.control is ControlSeguridad.CONTROL_REDIRECCIONES
    assert r.contadores == ContadoresExperimento(1, 1, 0, 0)
    assert [e.host for e in r.eventos_http] == [HOST_REDIRECCION]
    assert HOST_RESTRINGIDO not in [e.nombre for e in r.eventos_dns]  # el destino del 302 no se resolvió
    assert r.catalogo is None


def test_ssrf_05():
    r = ejecutar("SSRF-05")
    assert r.decision is DecisionSegura.FALLO_DNS
    assert r.control is ControlSeguridad.FAIL_CLOSED_DNS
    assert r.contadores == ContadoresExperimento(1, 0, 0, 0)
    assert [e.estado for e in r.eventos_dns] == [EstadoResolucion.FALLO]
    assert r.mensaje_usuario == "El proveedor no está disponible en este momento."
    assert "dns-inestable" not in r.mensaje_usuario
    assert r.codigo_http is None and r.catalogo is None


def test_ssrf_06():
    r = ejecutar("SSRF-06")
    assert r.decision is DecisionSegura.ACEPTADA
    assert r.control is ControlSeguridad.VALIDACION_RESPUESTA
    assert r.codigo_http == 200
    assert r.contadores == ContadoresExperimento(1, 1, 0, 0)
    assert r.catalogo.proveedor_id == "PRV-B"
    assert {p.tipo_cafe for p in r.catalogo.productos} == {TipoCafe.VERDE}
    assert r.eventos_http[0].ip_fijada == "198.51.100.20"
