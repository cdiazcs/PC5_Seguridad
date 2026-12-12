"""Pruebas del orquestador de experimentos oficiales (Fase V, src/experiments.py)."""

from __future__ import annotations

import csv
import json

import httpx
import pytest

from ssrf_lab import experiments as exp
from ssrf_lab import mock_services
from ssrf_lab.mock_dns import HOST_PROVEEDOR_A, TABLA_DNS
from ssrf_lab.models import ContadoresExperimento, DecisionSegura, EscenarioDesconocidoError

IDS = ["SSRF-01", "SSRF-02", "SSRF-03", "SSRF-04", "SSRF-05", "SSRF-06"]


@pytest.fixture(scope="module")
def todos():
    return exp.ejecutar_todos()


@pytest.fixture(scope="module")
def comparaciones():
    return exp.comparar_con_fase_iii()


def test_01_existen_los_seis_identificadores_oficiales():
    assert list(exp.EXPERIMENTOS) == IDS
    with pytest.raises(TypeError):
        exp.EXPERIMENTOS["SSRF-07"] = exp.EXPERIMENTOS["SSRF-01"]  # registro inmutable


@pytest.mark.parametrize("entrada", ["SSRF-07", "SIM-03", "ssrf-01", "PRV-A", "https://x.example/", None])
def test_02_rechaza_identificadores_desconocidos(entrada):
    with pytest.raises(EscenarioDesconocidoError):
        exp.ejecutar_experimento(entrada)


def test_03_ejecucion_individual():
    r = exp.ejecutar_experimento("SSRF-04")
    assert r.experimento.id == "SSRF-04" and r.resultado.etiqueta == "SSRF-04"
    assert r.resultado.codigo_http == 302 and r.cumple
    assert {v.criterio for v in r.verificaciones} == {
        "decision", "control", "codigo_http", "intentos_dns", "solicitudes_http",
        "solicitudes_no_autorizadas", "catalogo", "eventos_coherentes",
    }


def test_04_ejecucion_completa(todos):
    assert [r.experimento.id for r in todos] == IDS
    assert all(r.cumple for r in todos)


def test_05_esperado_frente_a_observado(todos):
    for r in todos:
        esp, obs = r.experimento.esperado, r.resultado
        assert obs.decision is esp.decision and obs.control is esp.control
        assert obs.contadores == esp.contadores and obs.codigo_http == esp.codigo_http
        assert all(v.esperado == v.observado for v in r.verificaciones)


def test_06_metricas_agregadas_exactas(todos, comparaciones):
    resumen = exp.resumir(todos, comparaciones)
    assert resumen.total == 6 and resumen.cumplen == 6 and resumen.fallidos == 0
    assert resumen.tasa_cumplimiento == 1.0
    assert resumen.intentos_dns == sum(r.resultado.contadores.intentos_dns for r in todos) == 5
    assert resumen.solicitudes_http == sum(r.resultado.contadores.solicitudes_http for r in todos) == 3
    assert (resumen.legitimas_aceptadas, resumen.legitimas_total) == (2, 2)
    assert (resumen.indebidas_bloqueadas, resumen.indebidas_total) == (3, 3)
    assert (resumen.fallos_operativos_controlados, resumen.fallos_operativos_total) == (1, 1)
    assert resumen.no_autorizadas_sin_politica_equivalentes == 1
    assert resumen.no_autorizadas_protegidas_equivalentes == 0
    assert resumen.reduccion_no_autorizadas == 1.0


def test_07_cero_no_autorizadas_en_condiciones_protegidas(todos):
    assert sum(r.resultado.contadores.solicitudes_no_autorizadas for r in todos) == 0
    assert sum(r.resultado.contadores.solicitudes_restringidas for r in todos) == 0


def test_08_se_conservan_las_dos_consultas_legitimas(todos):
    legitimas = {r.experimento.id: r.resultado for r in todos if r.experimento.categoria is exp.Categoria.LEGITIMA}
    assert set(legitimas) == {"SSRF-01", "SSRF-06"}
    assert all(r.aceptada and r.catalogo is not None for r in legitimas.values())
    assert legitimas["SSRF-01"].catalogo.proveedor_id == "PRV-A"
    assert legitimas["SSRF-06"].catalogo.proveedor_id == "PRV-B"


def test_09_experimentos_independientes():
    a, b = exp.EXPERIMENTOS["SSRF-03"].crear_entorno(), exp.EXPERIMENTOS["SSRF-03"].crear_entorno()
    assert a.resolver is not b.resolver  # cada ejecución tiene su propio resolver
    exp.ejecutar_experimento("SSRF-03")
    despues = exp.ejecutar_experimento("SSRF-01")  # el DNS manipulado no contamina al siguiente
    assert despues.resultado.aceptada
    assert TABLA_DNS[HOST_PROVEEDOR_A].ip == "192.0.2.10"


def test_10_reproducibilidad():
    assert exp.ejecutar_todos() == exp.ejecutar_todos()
    assert exp.comparar_con_fase_iii() == exp.comparar_con_fase_iii()


def test_11_exportacion_csv_y_json_valida(tmp_path, todos, comparaciones):
    resumen = exp.resumir(todos, comparaciones)
    ruta_csv = exp.exportar_csv(todos, tmp_path / "r.csv")
    ruta_json = exp.exportar_json(todos, resumen, comparaciones, tmp_path / "r.json")
    with ruta_csv.open(encoding="utf-8", newline="") as archivo:
        filas = list(csv.DictReader(archivo))
    assert tuple(filas[0]) == exp.COLUMNAS_CSV
    assert [f["id"] for f in filas] == IDS
    assert all(f["cumplimiento"] == "CUMPLE" for f in filas)
    assert filas[3]["codigo_http"] == "302" and filas[1]["codigo_http"] == ""
    datos = json.loads(ruta_json.read_text(encoding="utf-8"))
    assert set(datos) == {"metadatos", "experimentos", "resumen", "comparaciones", "nota_ssrf_03"}
    assert [e["id"] for e in datos["experimentos"]] == IDS
    assert datos["experimentos"][0]["observado"]["contadores"] == {
        "intentos_dns": 1, "solicitudes_http": 1, "solicitudes_no_autorizadas": 0, "solicitudes_restringidas": 0,
    }
    assert datos["experimentos"][0]["observado"]["traza"]  # eventos y traza exportados
    assert datos["resumen"]["tasa_cumplimiento"] == 1.0
    texto = ruta_json.read_text(encoding="utf-8")
    assert "SINTETICA" not in texto and "clave_api" not in texto  # sin datos del panel interno


def test_12_comparacion_experimental_consistente(comparaciones):
    por_nombre = {c.nombre: c for c in comparaciones}
    prv_x = por_nombre["Registro alterado PRV-X"]
    assert (prv_x.entrada, prv_x.escenario_sin_politica, prv_x.equivalente) == ("PRV-X", "SIM-03", True)
    assert prv_x.no_autorizadas_sin_politica == 1 and prv_x.no_autorizadas_protegidas == 0
    assert prv_x.decision_protegida == DecisionSegura.IDENTIFICADOR_NO_AUTORIZADO.value
    assert prv_x.condicion_protegida != "SSRF-03"  # separada de SSRF-03
    assert "SSRF-03" not in {c.condicion_protegida for c in comparaciones}
    redireccion = por_nombre["Redirección PRV-C"]
    assert redireccion.no_autorizadas_sin_politica == 0  # SIM-04 no siguió el 302: no hubo explotación
    assert all(c.configuracion_dns == "estandar" for c in comparaciones)


def test_c1_detecta_resultado_inesperado(monkeypatch):
    # Si el proveedor A deja de devolver su catálogo, SSRF-01 debe marcarse como NO CUMPLE.
    monkeypatch.setitem(mock_services.RUTAS, ("GET", HOST_PROVEEDOR_A, "/catalogo"), lambda: httpx.Response(503))
    r = exp.ejecutar_experimento("SSRF-01")
    assert not r.cumple
    fallidos = {v.criterio for v in r.verificaciones if not v.cumple}
    assert {"decision", "codigo_http", "catalogo"} <= fallidos
    assert exp.resumir((r,)).fallidos == 1 and exp.fila_csv(r)["cumplimiento"] == "NO CUMPLE"


def test_c2_metricas_proceden_de_la_ejecucion(monkeypatch):
    # Cambiar la respuesta simulada cambia las métricas exportadas: no están fijadas de antemano.
    monkeypatch.setitem(mock_services.RUTAS, ("GET", HOST_PROVEEDOR_A, "/catalogo"),
                        lambda: httpx.Response(302, headers={"Location": "https://proveedor-b.example/catalogo"}))
    r = exp.ejecutar_experimento("SSRF-01")
    assert r.resultado.decision is DecisionSegura.REDIRECCION_BLOQUEADA
    assert exp.fila_csv(r)["codigo_http"] == 302
    assert r.resultado.contadores == ContadoresExperimento(1, 1, 0, 0)


def test_c3_las_pruebas_no_tocan_las_evidencias_oficiales(tmp_path):
    resumen, ruta_csv, ruta_json = exp.generar_evidencias(tmp_path)
    assert ruta_csv.parent == tmp_path and ruta_json.parent == tmp_path
    assert exp.DIRECTORIO_EVIDENCIAS != tmp_path and resumen.total == 6
