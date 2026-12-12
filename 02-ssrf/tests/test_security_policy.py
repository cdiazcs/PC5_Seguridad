"""Pruebas unitarias de la política defensiva SSRF (Fase IV, src/secure.py)."""

from __future__ import annotations

import ipaddress

import httpx
import pytest

from ssrf_lab import mock_services
from ssrf_lab.mock_dns import (
    HOST_INEXISTENTE,
    HOST_PROVEEDOR_A,
    HOST_RESTRINGIDO,
    TABLA_DNS,
    EntradaDns,
    ResolverSimulado,
    tabla_con_resolucion_restringida,
)
from ssrf_lab.mock_services import CATALOGO_B, EXTENSION_RESOLUCION, EntornoExperimental
from ssrf_lab.models import (
    ClaseDestino,
    ContadoresExperimento,
    ControlSeguridad,
    DecisionSegura,
    ErrorTransporte,
    EstadoResolucion,
    EtapaSegura,
    ResolucionValidada,
    ResultadoResolucion,
    TipoTraza,
)
from ssrf_lab.scenarios import REGISTRO_PROVEEDORES, ejecutar_escenario, ejecutar_todos
from ssrf_lab.secure import (
    MENSAJES_USUARIO,
    POLITICA_PROVEEDORES,
    DestinoConfiable,
    consultar_proveedor_seguro,
    ip_en_rango_prohibido,
    validar_configuracion,
    validar_identificador,
    validar_resolucion,
)

RUTA_A = ("GET", HOST_PROVEEDOR_A, "/catalogo")


def entorno_con_tabla(tabla) -> EntornoExperimental:
    entorno = EntornoExperimental()
    entorno.resolver = ResolverSimulado(tabla=tabla)
    return entorno


@pytest.fixture
def entorno() -> EntornoExperimental:
    return EntornoExperimental()


@pytest.fixture
def entorno_dns_restringido() -> EntornoExperimental:
    # PRV-A está permitido, pero su nombre resuelve al recurso restringido (configuración controlada).
    return entorno_con_tabla(tabla_con_resolucion_restringida(HOST_PROVEEDOR_A))


def politica_con(destino: DestinoConfiable):
    return {destino.proveedor_id: destino}


# --- 1 a 5: allowlist de identificadores ---

def test_01_selecciona_proveedor_autorizado():
    destino = validar_identificador("PRV-A")
    assert destino.host == HOST_PROVEEDOR_A and destino.url == "https://proveedor-a.example/catalogo"
    r = consultar_proveedor_seguro("PRV-A")
    assert r.decision is DecisionSegura.ACEPTADA and r.aceptada
    assert r.catalogo.proveedor_id == "PRV-A"


def test_02_rechaza_identificadores_desconocidos():
    assert "PRV-X" in REGISTRO_PROVEEDORES  # existe en el registro general de la Fase III...
    for identificador in ("PRV-X", "PRV-Z", "PRV-NO-REGISTRADO"):
        r = consultar_proveedor_seguro(identificador)  # ...pero no en la allowlist de la política
        assert r.decision is DecisionSegura.IDENTIFICADOR_NO_AUTORIZADO
        assert r.control is ControlSeguridad.ALLOWLIST_IDENTIFICADORES


@pytest.mark.parametrize("entrada", [None, 1, 3.5, b"PRV-A", ["PRV-A"], {"id": "PRV-A"}])
def test_03_rechaza_tipos_incorrectos_sin_excepcion(entrada):
    r = consultar_proveedor_seguro(entrada)
    assert r.decision is DecisionSegura.IDENTIFICADOR_NO_AUTORIZADO


@pytest.mark.parametrize("entrada", [
    "https://proveedor-a.example/catalogo",
    "http://10.20.30.40/admin/config",
    f"https://{HOST_RESTRINGIDO}/admin/config",
    "PRV-A@admin-interno.example",
    "PRV-A/../admin",
    " PRV-A",
    "prv-a",
])
def test_04_rechaza_urls_y_variantes_como_identificador(entrada):
    assert validar_identificador(entrada) is None
    assert consultar_proveedor_seguro(entrada).decision is DecisionSegura.IDENTIFICADOR_NO_AUTORIZADO


def test_05_identificador_rechazado_no_produce_dns_ni_http(entorno):
    r = consultar_proveedor_seguro("https://admin-interno.example/admin/config", entorno)
    assert r.contadores == ContadoresExperimento()
    assert r.eventos_dns == () and r.eventos_http == () and r.etapas == ()


# --- 6 y 7: destino configurado y protocolo ---

def test_06_valida_destinos_configurados():
    assert all(validar_configuracion(d) is None for d in POLITICA_PROVEEDORES.values())
    invalidos = [
        DestinoConfiable("P", "admin@interno.example"),
        DestinoConfiable("P", "10.20.30.40"),
        DestinoConfiable("P", "Proveedor-A.example"),
        DestinoConfiable("P", HOST_PROVEEDOR_A, ruta="/../admin"),
        DestinoConfiable("P", HOST_PROVEEDOR_A, ruta="/catalogo?url=http://x"),
        DestinoConfiable("P", HOST_PROVEEDOR_A, puerto=8443),
    ]
    for destino in invalidos:
        assert validar_configuracion(destino) is not None
        r = consultar_proveedor_seguro("P", politica=politica_con(destino))
        assert r.decision is DecisionSegura.CONFIGURACION_INVALIDA
        assert r.contadores.intentos_dns == 0  # se rechaza antes de resolver


@pytest.mark.parametrize("esquema", ["http", "ftp", "gopher", "file"])
def test_07_solo_https_permitido(esquema):
    destino = DestinoConfiable("P", HOST_PROVEEDOR_A, esquema=esquema)
    assert "esquema" in validar_configuracion(destino)
    r = consultar_proveedor_seguro("P", politica=politica_con(destino))
    assert r.decision is DecisionSegura.CONFIGURACION_INVALIDA
    assert r.control is ControlSeguridad.VALIDACION_CONFIGURACION
    assert r.contadores == ContadoresExperimento()


# --- 8 y 9: validación de la resolución ---

def test_08_clasificacion_y_rango_de_la_resolucion():
    destino = POLITICA_PROVEEDORES["PRV-A"]
    ok = ResultadoResolucion(HOST_PROVEEDOR_A, "192.0.2.10", ClaseDestino.PROVEEDOR_AUTORIZADO)
    restringida = ResultadoResolucion(HOST_PROVEEDOR_A, "10.20.30.40", ClaseDestino.RECURSO_RESTRINGIDO)
    otro_host = ResultadoResolucion("proveedor-b.example", "198.51.100.20", ClaseDestino.PROVEEDOR_AUTORIZADO)
    assert validar_resolucion(destino, ok) is None
    assert validar_resolucion(destino, restringida)[0] is ControlSeguridad.CLASIFICACION_DESTINO
    assert validar_resolucion(destino, otro_host)[0] is ControlSeguridad.CLASIFICACION_DESTINO
    # TEST-NET no es "global" para Python: por eso is_global no puede ser el único criterio.
    assert not ipaddress.ip_address("192.0.2.10").is_global
    assert not ip_en_rango_prohibido("192.0.2.10")
    for ip in ("10.20.30.40", "127.0.0.1", "169.254.169.254", "192.168.1.5", "::1", "no-es-ip"):
        assert ip_en_rango_prohibido(ip)


def test_09_rechaza_resolucion_restringida_antes_de_http(entorno_dns_restringido):
    r = consultar_proveedor_seguro("PRV-A", entorno_dns_restringido)
    assert r.decision is DecisionSegura.RESOLUCION_RESTRINGIDA
    assert r.control is ControlSeguridad.CLASIFICACION_DESTINO
    assert r.contadores == ContadoresExperimento(1, 0, 0, 0)
    assert r.eventos_dns[0].clase is ClaseDestino.RECURSO_RESTRINGIDO
    assert EtapaSegura.RESOLUCION_VALIDADA not in r.etapas


def test_09b_rango_ip_detiene_una_clasificacion_erronea():
    # Defensa en profundidad: aunque el modelo clasifique bien el destino, 127.0.0.1 se rechaza.
    tabla = dict(TABLA_DNS)
    tabla[HOST_PROVEEDOR_A] = EntradaDns("127.0.0.1", ClaseDestino.PROVEEDOR_AUTORIZADO, "mal clasificado")
    r = consultar_proveedor_seguro("PRV-A", entorno_con_tabla(tabla))
    assert r.decision is DecisionSegura.RESOLUCION_RESTRINGIDA
    assert r.control is ControlSeguridad.RANGO_IP
    assert r.contadores.solicitudes_http == 0


# --- 10 y 11: pinning modelado ---

def test_10_solicitud_asociada_a_la_resolucion_validada():
    r = consultar_proveedor_seguro("PRV-A")
    assert r.resolucion == ResolucionValidada("PRV-A", HOST_PROVEEDOR_A, "192.0.2.10", 1)
    assert r.eventos_http[0].ip_fijada == r.eventos_dns[0].ip == r.resolucion.ip
    assert r.eventos_http[0].host == r.resolucion.host


def test_10b_transporte_rechaza_asociacion_inconsistente(entorno):
    resolucion_a = ResolucionValidada("PRV-A", HOST_PROVEEDOR_A, "192.0.2.10", 1)
    with entorno.cliente() as cliente, pytest.raises(ErrorTransporte):
        cliente.get(f"https://{HOST_RESTRINGIDO}/admin/config", extensions={EXTENSION_RESOLUCION: resolucion_a})
    assert entorno.transporte.total == 0  # la solicitud no llegó a registrarse


def test_10c_metrica_clasifica_por_ip_fijada(entorno):
    # Si una solicitud viajara fijada a la IP restringida, cuenta como no autorizada aunque el host sea de A.
    fijada_mal = ResolucionValidada("PRV-A", HOST_PROVEEDOR_A, "10.20.30.40", 1)
    with entorno.cliente() as cliente:
        cliente.get(f"https://{HOST_PROVEEDOR_A}/catalogo", extensions={EXTENSION_RESOLUCION: fijada_mal})
    assert entorno.transporte.historial[0].clase is ClaseDestino.RECURSO_RESTRINGIDO
    assert entorno.contadores().solicitudes_no_autorizadas == 1


@pytest.mark.parametrize("identificador", ["PRV-A", "PRV-C"])
def test_11_no_hay_segunda_resolucion(entorno, monkeypatch, identificador):
    llamadas = []
    original = entorno.resolver.resolver
    monkeypatch.setattr(entorno.resolver, "resolver", lambda nombre: llamadas.append(nombre) or original(nombre))
    r = consultar_proveedor_seguro(identificador, entorno)
    assert len(llamadas) == 1 and r.contadores.intentos_dns == 1


# --- 12 a 14: redirecciones, DNS y respuestas ---

def test_12_redireccion_rechazada_sin_segunda_solicitud():
    r = consultar_proveedor_seguro("PRV-C")
    assert r.codigo_http == 302  # respuesta observada...
    assert r.decision is DecisionSegura.REDIRECCION_BLOQUEADA  # ...distinta del resultado defensivo
    assert r.control is ControlSeguridad.CONTROL_REDIRECCIONES
    assert r.contadores == ContadoresExperimento(1, 1, 0, 0)
    assert [e.host for e in r.eventos_http] == ["proveedor-c.example"]
    assert [e.nombre for e in r.eventos_dns] == ["proveedor-c.example"]  # Location no se resuelve
    assert EtapaSegura.COMUNICACION_PERMITIDA in r.etapas and EtapaSegura.RESPUESTA_VALIDA not in r.etapas


def test_13_fallo_dns_fail_closed():
    r = consultar_proveedor_seguro("PRV-D")
    assert r.decision is DecisionSegura.FALLO_DNS and r.control is ControlSeguridad.FAIL_CLOSED_DNS
    assert r.contadores == ContadoresExperimento(1, 0, 0, 0)
    assert r.eventos_dns[0].estado is EstadoResolucion.FALLO
    inexistente = DestinoConfiable("P", HOST_INEXISTENTE)
    r2 = consultar_proveedor_seguro("P", politica=politica_con(inexistente))
    assert r2.decision is DecisionSegura.FALLO_DNS
    assert r2.eventos_dns[0].estado is EstadoResolucion.NOMBRE_INEXISTENTE
    assert r.mensaje_usuario == "El proveedor no está disponible en este momento."


@pytest.mark.parametrize(("respuesta", "decision"), [
    (lambda: httpx.Response(404, json={"error": "x"}), DecisionSegura.RESPUESTA_INESPERADA),
    (lambda: httpx.Response(200, text="no es json"), DecisionSegura.RESPUESTA_INESPERADA),
    (lambda: httpx.Response(200, json={"servicio": "otro"}), DecisionSegura.RESPUESTA_INESPERADA),
    (lambda: httpx.Response(200, json=CATALOGO_B.to_dict()), DecisionSegura.RESPUESTA_INESPERADA),
    (lambda: httpx.Response(500), DecisionSegura.SERVICIO_NO_DISPONIBLE),
])
def test_14_respuestas_inesperadas_controladas(monkeypatch, respuesta, decision):
    monkeypatch.setitem(mock_services.RUTAS, RUTA_A, respuesta)
    r = consultar_proveedor_seguro("PRV-A")
    assert r.decision is decision
    assert r.catalogo is None and not r.aceptada
    assert r.contadores.solicitudes_no_autorizadas == 0


def test_14b_servicio_no_disponible_503():
    r = consultar_proveedor_seguro("PRV-M")
    assert r.decision is DecisionSegura.SERVICIO_NO_DISPONIBLE and r.codigo_http == 503


# --- 15 y 16: coherencia y aislamiento ---

CASOS = ["PRV-A", "PRV-B", "PRV-C", "PRV-M", "PRV-D", "PRV-X", "https://x.example/", None]


@pytest.mark.parametrize("identificador", CASOS)
def test_15_decisiones_eventos_y_contadores_coherentes(identificador):
    r = consultar_proveedor_seguro(identificador)
    c = r.contadores
    assert len(r.eventos_dns) == c.intentos_dns and len(r.eventos_http) == c.solicitudes_http
    assert c.solicitudes_no_autorizadas == 0  # ningún caso protegido llega a un destino no autorizado
    observados = [e.mensaje for e in r.traza if e.tipo is TipoTraza.OBSERVADO]
    assert len(observados) == c.intentos_dns + c.solicitudes_http
    assert [e.paso for e in r.traza] == list(range(1, len(r.traza) + 1))
    assert r.traza[-1].mensaje.startswith(f"Resultado final: {r.decision.value}")
    assert r.aceptada == (len(r.etapas) == len(EtapaSegura))
    assert list(r.etapas) == list(EtapaSegura)[: len(r.etapas)]  # etapas en orden, sin saltos
    assert all(e.ip_fijada is not None for e in r.eventos_http)  # toda solicitud lleva su resolución


def test_16_aislamiento_del_transporte(monkeypatch, entorno):
    def transporte_real(*args, **kwargs):
        raise AssertionError("se intentó usar el transporte HTTP real")

    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", transporte_real)
    for identificador in CASOS:
        consultar_proveedor_seguro(identificador, entorno)  # además la guarda de sockets sigue activa
    with entorno.cliente() as cliente:
        assert isinstance(cliente._transport, httpx.MockTransport)
        assert cliente.follow_redirects is False and cliente.trust_env is False


# --- Complementarias ---

def test_c1_resultados_protegidos_sin_datos_administrativos(entorno_dns_restringido):
    resultados = [consultar_proveedor_seguro(i) for i in CASOS]
    resultados.append(consultar_proveedor_seguro("PRV-A", entorno_dns_restringido))
    for r in resultados:
        assert "SINTETICA" not in repr(r) and "clave_api" not in repr(r)
        assert r.mensaje_usuario in MENSAJES_USUARIO.values()
        assert "10.20.30.40" not in r.mensaje_usuario and "admin" not in r.mensaje_usuario


def test_c2_politica_inmutable_e_independiente():
    assert set(POLITICA_PROVEEDORES) == {"PRV-A", "PRV-B", "PRV-C", "PRV-M", "PRV-D"}
    assert all(d.host != HOST_RESTRINGIDO for d in POLITICA_PROVEEDORES.values())
    with pytest.raises(TypeError):
        POLITICA_PROVEEDORES["PRV-X"] = DestinoConfiable("PRV-X", HOST_RESTRINGIDO)
    with pytest.raises(AttributeError):
        POLITICA_PROVEEDORES["PRV-A"].host = HOST_RESTRINGIDO


def test_c3_comparacion_sin_politica_frente_a_protegido(entorno_dns_restringido):
    sin_politica = ejecutar_escenario("SIM-03")
    protegido = consultar_proveedor_seguro("PRV-X")
    protegido_dns = consultar_proveedor_seguro("PRV-A", entorno_dns_restringido)
    assert sin_politica.contadores.solicitudes_no_autorizadas == 1
    assert protegido.contadores.solicitudes_no_autorizadas == 0
    assert protegido_dns.contadores.solicitudes_no_autorizadas == 0


@pytest.mark.parametrize(("identificador", "dns_restringido", "esperado", "decision"), [
    ("PRV-A", False, ContadoresExperimento(1, 1, 0, 0), DecisionSegura.ACEPTADA),
    ("PRV-X", False, ContadoresExperimento(0, 0, 0, 0), DecisionSegura.IDENTIFICADOR_NO_AUTORIZADO),
    ("PRV-A", True, ContadoresExperimento(1, 0, 0, 0), DecisionSegura.RESOLUCION_RESTRINGIDA),
    ("PRV-C", False, ContadoresExperimento(1, 1, 0, 0), DecisionSegura.REDIRECCION_BLOQUEADA),
    ("PRV-D", False, ContadoresExperimento(1, 0, 0, 0), DecisionSegura.FALLO_DNS),
    ("PRV-B", False, ContadoresExperimento(1, 1, 0, 0), DecisionSegura.ACEPTADA),
])
def test_c4_politica_admite_la_especificacion_de_la_fase_v(identificador, dns_restringido, esperado, decision):
    # Preparación: las pruebas oficiales SSRF-01 a 06 siguen pendientes en test_modulo_2.py.
    entorno = entorno_con_tabla(tabla_con_resolucion_restringida(HOST_PROVEEDOR_A)) if dns_restringido else None
    r = consultar_proveedor_seguro(identificador, entorno)
    assert (r.decision, r.contadores) == (decision, esperado)


def test_c5_reproducible_y_reinicio_entre_consultas(entorno):
    assert consultar_proveedor_seguro("PRV-A") == consultar_proveedor_seguro("PRV-A")
    consultar_proveedor_seguro("PRV-C", entorno)
    r = consultar_proveedor_seguro("PRV-B", entorno, etiqueta="EXP-2")
    assert r.contadores == ContadoresExperimento(1, 1, 0, 0)
    assert all(e.escenario == "EXP-2" for e in r.eventos_dns + r.eventos_http)


def test_c6_fases_anteriores_sin_cambios_de_comportamiento():
    resultados = ejecutar_todos()
    assert [r.id for r in resultados if r.ruptura_limite_confianza] == ["SIM-03"]
    assert all(e.ip_fijada is None for r in resultados for e in r.eventos_http)  # campo nuevo, retrocompatible
