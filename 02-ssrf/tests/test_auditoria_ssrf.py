"""Auditoría SSRF: regresiones de defectos reproducidos, sensibilidad de los experimentos y consolidación."""

from __future__ import annotations

import csv
import math
from pathlib import Path

import httpx
import pytest

from ssrf_lab import experiments as ex
from ssrf_lab import mock_services
from ssrf_lab import presentacion as pr
from ssrf_lab import secure
from ssrf_lab.mock_dns import HOST_PROVEEDOR_A, TABLA_DNS, EntradaDns, ResolverSimulado
from ssrf_lab.mock_services import CATALOGO_A, EntornoExperimental, TransporteInstrumentado
from ssrf_lab.models import ClaseDestino, ContadoresExperimento, ControlSeguridad, DecisionSegura, EventoHttp

RAIZ = Path(__file__).resolve().parents[2]
RUTA_A = ("GET", HOST_PROVEEDOR_A, "/catalogo")


def con_ip(ip: str):
    # PRV-A mal clasificado como autorizado: solo la capa de rango IP puede detenerlo.
    tabla = dict(TABLA_DNS)
    tabla[HOST_PROVEEDOR_A] = EntradaDns(ip, ClaseDestino.PROVEEDOR_AUTORIZADO, "clasificación errónea")
    entorno = EntornoExperimental()
    entorno.resolver = ResolverSimulado(tabla=tabla)
    return secure.consultar_proveedor_seguro("PRV-A", entorno)


def criterios_fallidos(exp_id: str) -> set[str]:
    return {v.criterio for v in ex.ejecutar_experimento(exp_id).verificaciones if not v.cumple}


# --- C2: variantes IPv4/IPv6 (defecto reproducido en la auditoría) ---

@pytest.mark.parametrize("ip", ["::ffff:127.0.0.1", "::ffff:10.20.30.40", "::ffff:169.254.169.254",
                                "::ffff:192.168.0.1", "::", "64:ff9b::a14:1e28", "64:ff9b:1::a14:1e28",
                                "2002:a14:1e28::1"])
def test_g4_01_ipv6_con_ipv4_interna_se_bloquea_antes_del_transporte(ip):
    assert secure.ip_en_rango_prohibido(ip)
    r = con_ip(ip)
    assert r.decision is DecisionSegura.RESOLUCION_RESTRINGIDA and r.control is ControlSeguridad.RANGO_IP
    assert r.contadores.solicitudes_http == 0 and r.eventos_http == ()


@pytest.mark.parametrize("ip", ["192.0.2.10", "198.51.100.20", "203.0.113.30", "::ffff:192.0.2.10"])
def test_g4_02_ips_de_documentacion_siguen_representando_proveedores(ip):
    # El arreglo no debe ser tan amplio que rompa el diseño experimental (TEST-NET = destino externo).
    assert not secure.ip_en_rango_prohibido(ip)
    assert con_ip(ip).aceptada


# --- C5: fallos operativos (defectos reproducidos en la auditoría) ---

@pytest.mark.parametrize("error", [httpx.ReadTimeout("t"), httpx.ConnectTimeout("t"), httpx.ConnectError("c")])
def test_g4_03_fallo_de_transporte_se_atribuye_al_control_correcto(monkeypatch, error):
    def lanzar():
        raise error
    monkeypatch.setitem(mock_services.RUTAS, RUTA_A, lanzar)
    r = secure.consultar_proveedor_seguro("PRV-A")
    assert r.decision is DecisionSegura.SERVICIO_NO_DISPONIBLE
    assert r.control is ControlSeguridad.FAIL_CLOSED_TRANSPORTE  # antes: pinning_modelado, que no intervino
    assert r.catalogo is None and r.contadores.solicitudes_http == 0
    assert dict(pr.estado_etapas(r))["Comunicación HTTP simulada"] == pr.RECHAZO
    assert pr.tipo_resultado(r) == "Fallo operativo"


@pytest.mark.parametrize(("campo", "valor"), [("precio_kg_soles", math.nan), ("precio_kg_soles", math.inf),
                                              ("precio_kg_soles", -1.0), ("precio_kg_soles", 0.0),
                                              ("stock_kg", -5.0)])
def test_g4_04_catalogo_con_valores_invalidos_se_rechaza(monkeypatch, campo, valor):
    datos = CATALOGO_A.to_dict()
    datos["productos"][0][campo] = valor
    cuerpo = httpx.Response(200, content=str(datos).replace("'", '"').replace("nan", "NaN")
                            .replace("inf", "Infinity").encode(), headers={"content-type": "application/json"})
    monkeypatch.setitem(mock_services.RUTAS, RUTA_A, lambda: cuerpo)
    r = secure.consultar_proveedor_seguro("PRV-A")
    assert r.decision is DecisionSegura.RESPUESTA_INESPERADA and r.control is ControlSeguridad.VALIDACION_RESPUESTA
    assert r.catalogo is None


# Rangos especiales y respuestas enormes (pendientes documentados que luego se corrigieron).
@pytest.mark.parametrize("ip", ["100.64.0.1", "224.0.0.1", "240.0.0.1", "255.255.255.255", "fec0::1", "ff02::1"])
def test_g6_01_rangos_especiales_se_bloquean_antes_del_transporte(ip):
    r = con_ip(ip)
    assert r.control is ControlSeguridad.RANGO_IP and r.contadores.solicitudes_http == 0


def test_g6_02_respuesta_demasiado_grande_se_descarta(monkeypatch):
    datos = CATALOGO_A.to_dict()
    datos["relleno"] = "x" * (secure.MAX_RESPUESTA_BYTES + 1)
    monkeypatch.setitem(mock_services.RUTAS, RUTA_A, lambda: httpx.Response(200, json=datos))
    r = secure.consultar_proveedor_seguro("PRV-A")
    assert r.decision is DecisionSegura.RESPUESTA_INESPERADA and r.catalogo is None
    assert "bytes" in r.motivo and r.contadores.solicitudes_http == 1


# --- C4: redirecciones de cualquier tipo ---

@pytest.mark.parametrize("codigo", [301, 302, 303, 307, 308])
def test_g4_05_ninguna_redireccion_genera_segunda_resolucion_ni_solicitud(monkeypatch, codigo):
    monkeypatch.setitem(mock_services.RUTAS, RUTA_A, lambda: httpx.Response(
        codigo, headers={"Location": "http://admin-interno.example/admin/config"}))
    r = secure.consultar_proveedor_seguro("PRV-A")
    assert r.decision is DecisionSegura.REDIRECCION_BLOQUEADA
    assert r.contadores == ContadoresExperimento(1, 1, 0, 0)
    assert [e.host for e in r.eventos_http] == [HOST_PROVEEDOR_A]


# --- Actividad E: bloqueo previo al transporte frente a rechazo posterior a la respuesta ---

ETAPA_DECISIVA = {
    "SSRF-01": None, "SSRF-06": None,
    "SSRF-02": "Validación del identificador",
    "SSRF-03": "Validación de la resolución",
    "SSRF-04": "Control de redirecciones",
    "SSRF-05": "Resolución DNS simulada",
}


@pytest.mark.parametrize("exp_id", list(ex.EXPERIMENTOS))
def test_g4_06_etapa_decisiva_y_momento_del_rechazo(exp_id):
    r = ex.ejecutar_experimento(exp_id)
    estados = pr.estado_etapas(r.resultado)
    rechazo = [nombre for nombre, estado in estados if estado == pr.RECHAZO]
    assert rechazo == ([ETAPA_DECISIVA[exp_id]] if ETAPA_DECISIVA[exp_id] else [])
    antes_del_transporte = r.resultado.contadores.solicitudes_http == 0
    assert antes_del_transporte == (exp_id in ("SSRF-02", "SSRF-03", "SSRF-05"))
    if exp_id == "SSRF-04":  # rechazo posterior: hubo respuesta 302 del proveedor autorizado
        assert r.resultado.codigo_http == 302 and r.resultado.eventos_http[0].clase.es_autorizado


# --- Actividad F: sensibilidad (el defecto vive solo dentro de la prueba) ---

def test_g4_07_allowlist_permisiva_rompe_ssrf_02(monkeypatch):
    monkeypatch.setattr(secure, "validar_identificador", lambda *a, **k: secure.POLITICA_PROVEEDORES["PRV-A"])
    assert {"decision", "control", "intentos_dns", "solicitudes_http"} <= criterios_fallidos("SSRF-02")


def test_g4_08_sin_validar_la_resolucion_ssrf_03_alcanza_el_recurso_restringido(monkeypatch):
    monkeypatch.setattr(secure, "validar_resolucion", lambda *a, **k: None)
    r = ex.ejecutar_experimento("SSRF-03")
    assert not r.cumple and r.resultado.contadores.solicitudes_no_autorizadas == 1
    assert "solicitudes_no_autorizadas" in criterios_fallidos("SSRF-03")


def test_g4_09_rango_ip_no_lo_ejercen_los_seis_oficiales(monkeypatch):
    # Hallazgo de la auditoría: desactivar rango_ip no rompe ningún oficial; solo lo detectan las complementarias.
    monkeypatch.setattr(secure, "ip_en_rango_prohibido", lambda ip: False)
    assert all(r.cumple for r in ex.ejecutar_todos())
    assert con_ip("::ffff:127.0.0.1").aceptada


def test_g4_10_seguir_redirecciones_rompe_ssrf_04(monkeypatch):
    def cliente_inseguro(self):
        return httpx.Client(transport=self.transporte, follow_redirects=True, trust_env=False, timeout=2.0)
    monkeypatch.setattr(EntornoExperimental, "cliente", cliente_inseguro)
    r = ex.ejecutar_experimento("SSRF-04")
    assert not r.cumple and r.resultado.decision is not DecisionSegura.REDIRECCION_BLOQUEADA
    # Defensa en profundidad: el pinning modelado impide que el segundo salto llegue al destino interno.
    assert r.resultado.control is ControlSeguridad.PINNING_MODELADO
    assert r.resultado.contadores.solicitudes_no_autorizadas == 0


def test_g4_11_perder_la_asociacion_con_la_ip_validada_rompe_ssrf_01(monkeypatch):
    original = TransporteInstrumentado._manejar

    def sin_pinning(self, request):
        respuesta = original(self, request)
        e = self.historial[-1]
        self.historial[-1] = EventoHttp(e.secuencia, e.escenario, e.metodo, e.url, e.host, e.ruta, e.codigo,
                                        e.clase, ip_fijada=None)
        return respuesta
    monkeypatch.setattr(TransporteInstrumentado, "_manejar", sin_pinning)
    r = ex.ejecutar_experimento("SSRF-01")
    assert not r.cumple and r.resultado.control is ControlSeguridad.PINNING_MODELADO


def test_g4_12_contadores_falsos_se_detectan_por_coherencia(monkeypatch):
    monkeypatch.setattr(EntornoExperimental, "contadores", lambda self: ContadoresExperimento())
    assert {"intentos_dns", "solicitudes_http", "eventos_coherentes"} <= criterios_fallidos("SSRF-01")


# --- Actividad G: consolidación grupal ---

def leer_csv(ruta: Path) -> list[dict[str, str]]:
    with ruta.open(encoding="utf-8", newline="") as archivo:
        return list(csv.DictReader(archivo))


def test_g4_13_pruebas_csv_consolidado_coincide_con_la_ejecucion():
    filas = leer_csv(RAIZ / "resultados" / "pruebas.csv")
    ids = [f["id"] for f in filas]
    assert len(ids) == 18 == len(set(ids))
    assert sorted(i.split("-")[0] for i in ids) == ["DES"] * 6 + ["JWT"] * 6 + ["SSRF"] * 6
    assert all((RAIZ / f["evidencia"]).is_file() for f in filas)
    assert not [f["id"] for f in filas if f["estado"] == "Pendiente"]
    individuales = {f["id"]: f for f in leer_csv(RAIZ / "02-ssrf" / "evidencias" / "resultados_ssrf.csv")}
    for fila in (f for f in filas if f["id"].startswith("SSRF-")):
        vivo = ex.ejecutar_experimento(fila["id"])
        esperado = "Aprobado" if vivo.cumple else "Fallido"
        assert fila["estado"] == esperado and individuales[fila["id"]]["cumplimiento"] == "CUMPLE"
        assert vivo.resultado.decision.value in fila["resultado_observado"]
        assert vivo.resultado.control.value in fila["observaciones"]
        assert individuales[fila["id"]]["decision_observada"] == vivo.resultado.decision.value
