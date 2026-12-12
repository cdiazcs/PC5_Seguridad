"""Pruebas complementarias de la política de deserialización. Las seis oficiales siguen en test_modulo_3.py."""

import ast
import copy
import csv
import hashlib
import inspect
import json

import pytest
from pydantic import ValidationError

from deserialization_lab import scenarios as sc
from deserialization_lab import secure
from deserialization_lab.secure import ETAPAS, MAX_INPUT_BYTES, DeserializationError, Product, parse_product_json

CATEGORIAS = {secure.SINTACTICO, secure.ESTRUCTURA, secure.TIPO, secure.SEGURIDAD, secure.NEGOCIO}


def rechazo(raw):
    with pytest.raises(DeserializationError) as info:
        parse_product_json(raw)
    return info.value


# --- Experimentos oficiales y coherencia ---

def test_seis_experimentos_oficiales_cumplen():
    resultados = sc.ejecutar_todos()
    assert [r.id for r in resultados] == [f"DES-0{i}" for i in range(1, 7)]
    assert all(r.cumple for r in resultados), [(r.id, r.motivo) for r in resultados if not r.cumple]
    assert [r.codigo for r in resultados] == ["ok", "campo_ausente", "campo_desconocido", "tipo_incorrecto",
                                              "tamano_excedido", "tipo_arbitrario"]
    with pytest.raises(sc.EscenarioDesconocidoError):
        sc.ejecutar_experimento("DES-07")


def test_coherencia_entre_decision_motivo_y_control():
    for r in sc.ejecutar_todos():
        assert (r.observado == sc.ACEPTAR) == (r.codigo == "ok")
        assert r.control == sc.CONTROLES[r.codigo]
        assert r.etapas_completadas == (len(ETAPAS) if r.codigo == "ok" else ETAPAS.index(r.etapa_decisiva))
        assert r.bytes_entrada == len(sc.EXPERIMENTOS[r.id].entrada.encode("utf-8"))


def test_resultados_dejan_de_cumplir_con_un_validador_incorrecto(monkeypatch):
    # Validador roto que acepta todo: solo DES-01 sigue cumpliendo.
    monkeypatch.setattr(sc, "parse_product_json", lambda raw: Product(**sc.PRODUCTO))
    assert [r.id for r in sc.ejecutar_todos() if r.cumple] == ["DES-01"]

    # Validador que rechaza todo con un control equivocado: ninguno cumple, aunque DES-02..06 "rechacen".
    def rechaza_siempre(raw):
        raise DeserializationError("rechazo genérico", "sintaxis", secure.SINTACTICO, 3)
    monkeypatch.setattr(sc, "parse_product_json", rechaza_siempre)
    resultados = sc.ejecutar_todos()
    assert [r.observado for r in resultados[1:]] == [sc.RECHAZAR] * 5 and not any(r.cumple for r in resultados)


# --- Casos complementarios (entradas inertes) ---

@pytest.mark.parametrize("caso", list(sc.CASOS))
def test_casos_complementarios(caso):
    raw, esperado = sc.CASOS[caso]
    decision = sc.analizar(raw)
    assert decision.codigo == esperado, decision.motivo
    if esperado == "ok":
        assert decision.producto is not None and decision.etapa == len(ETAPAS)
    else:
        assert decision.categoria in CATEGORIAS and decision.producto is None


def test_las_cinco_categorias_de_error_aparecen():
    observadas = {sc.analizar(raw).categoria for raw, codigo in sc.CASOS.values() if codigo != "ok"}
    assert observadas == CATEGORIAS


# --- Tamaño en bytes UTF-8 ---

def test_limite_exacto_y_un_byte_mas():
    exacto, _ = sc.CASOS["Límite exacto de 8192 bytes"]
    assert len(exacto.encode("utf-8")) == MAX_INPUT_BYTES and parse_product_json(exacto).sku == "CAFE-001"
    excedido, _ = sc.CASOS["Entrada de 8193 bytes"]
    assert len(excedido.encode("utf-8")) == MAX_INPUT_BYTES + 1 and rechazo(excedido).codigo == "tamano_excedido"


def test_el_limite_se_mide_en_bytes_no_en_caracteres():
    raw = sc.a_json(sc.PRODUCTO, notas="é" * 4100)  # ~4170 caracteres, ~8270 bytes
    assert len(raw) < MAX_INPUT_BYTES < len(raw.encode("utf-8"))
    assert rechazo(raw).codigo == "tamano_excedido"


def test_unicode_valido_se_conserva():
    nombre = "Café de altura Ñuñoa — tostado ☕"
    assert parse_product_json(sc.a_json(sc.PRODUCTO, name=nombre)).name == nombre


def test_codificacion_invalida_controlada():
    assert rechazo('{"name":"\ud800","sku":"CAFE-001","price":1.5,"quantity":1}').codigo == "codificacion"


# --- Parser estricto ---

@pytest.mark.parametrize("raw", ["", "   ", "\n\t"])
def test_entrada_vacia(raw):
    assert rechazo(raw).codigo == "entrada_vacia"


@pytest.mark.parametrize("raw", ['{"name": ', "{name: 'x'}", '{"a":1,}', "﻿{}", "nul"])
def test_json_malformado(raw):
    assert rechazo(raw).codigo == "sintaxis"


@pytest.mark.parametrize("raw", [
    '{"name":"A","name":"B","sku":"CAFE-001","price":1.5,"quantity":1}',
    '{"name":"A","sku":"CAFE-001","price":1.5,"quantity":1,"x":{"k":1,"k":2}}',  # duplicada anidada
])
def test_claves_duplicadas_se_rechazan_antes_del_esquema(raw):
    assert rechazo(raw).codigo == "clave_duplicada"


@pytest.mark.parametrize("literal", ["NaN", "Infinity", "-Infinity", "1e999", "-1e999"])
def test_valores_no_finitos(literal):
    raw = '{"name":"Café","sku":"CAFE-001","price":' + literal + ',"quantity":1}'
    assert rechazo(raw).codigo == "numero_no_finito"


def test_entero_gigante_controlado():
    # El validador original lanzaba un ValueError no controlado (límite de conversión de enteros de Python).
    raw = '{"name":"Café","sku":"CAFE-001","price":1.5,"quantity":' + "9" * 5000 + "}"
    assert rechazo(raw).codigo == "numero_excesivo"


@pytest.mark.parametrize("raw", [None, 123, 1.5, b'{"name":"x"}', [], {}])
def test_entrada_que_no_es_texto(raw):
    assert rechazo(raw).codigo == "tipo_entrada"


# --- Estructura y profundidad ---

@pytest.mark.parametrize("raw", ["[]", '"texto"', "42", "null", "true"])
def test_raiz_que_no_es_objeto(raw):
    assert rechazo(raw).codigo == "raiz_no_objeto"


def test_profundidad_en_el_limite_y_por_encima():
    dentro = sc.a_json(sc.PRODUCTO, extra=json.loads("[" * (secure.MAX_DEPTH - 1) + "]" * (secure.MAX_DEPTH - 1)))
    fuera = sc.a_json(sc.PRODUCTO, extra=json.loads("[" * secure.MAX_DEPTH + "]" * secure.MAX_DEPTH))
    assert rechazo(dentro).codigo == "campo_desconocido"  # llega al esquema
    assert rechazo(fuera).codigo == "anidamiento_excesivo"


@pytest.mark.parametrize("raw", ["[" * 4000 + "]" * 4000, '{"a":' * 1300 + "1" + "}" * 1300])
def test_anidamiento_extremo_dentro_del_limite_de_bytes_controlado(raw):
    assert len(raw.encode("utf-8")) <= MAX_INPUT_BYTES
    assert rechazo(raw).codigo in ("raiz_no_objeto", "anidamiento_excesivo")


# --- Orden real del pipeline ---

@pytest.mark.parametrize(("raw", "codigo"), [
    ("{" * (MAX_INPUT_BYTES + 1), "tamano_excedido"),  # tamaño antes que sintaxis
    ('{"__class__":"x","name":"A","name":"B"}', "clave_duplicada"),  # parser antes que marcadores
    ('{"__type__":"modulo.ClaseFicticia"}', "tipo_arbitrario"),  # marcadores antes que campos ausentes
    (sc.a_json(sc.PRODUCTO, sku="cafe 001", extra=1), "campo_desconocido"),  # esquema antes que negocio
])
def test_orden_de_las_etapas(raw, codigo):
    assert rechazo(raw).codigo == codigo


def test_etapa_reportada_corresponde_al_codigo():
    etapa_de = {}
    for raw, codigo in sc.CASOS.values():
        decision = sc.analizar(raw)
        etapa_de.setdefault(codigo, set()).add(decision.etapa)
    assert all(len(e) == 1 for e in etapa_de.values()), etapa_de  # cada control vive en una sola etapa
    assert etapa_de["ok"] == {len(ETAPAS)}


# --- Product y reglas de negocio ---

def test_restricciones_de_product():
    assert Product.model_config["extra"] == "forbid" and Product.model_config["strict"] is True
    with pytest.raises(ValidationError):
        Product(name="Café", sku="CAFE-001", price=float("inf"), quantity=1)
    with pytest.raises(ValidationError):
        Product(name="Café", sku="CAFE-001", price=1.5, quantity=True)
    assert Product(name="Café", sku="CAFE-001", price=12, quantity=1).price == 12.0  # JSON: un solo tipo numérico


@pytest.mark.parametrize(("cambios", "codigo"), [
    ({"name": "Caf\u0000é"}, "nombre_invalido"),
    ({"name": "\t"}, "nombre_invalido"),
    ({"sku": "CAFE--001"}, "sku_invalido"),
    ({"sku": "-CAFE"}, "sku_invalido"),
    ({"sku": "CAFE_001"}, "sku_invalido"),
    ({"price": 0.001}, "precio_decimales"),
    ({"sku": "C" * 51}, "fuera_de_rango"),
])
def test_reglas_de_negocio(cambios, codigo):
    assert rechazo(sc.a_json(sc.PRODUCTO, **cambios)).codigo == codigo


@pytest.mark.parametrize("sku", ["CAFE-001", "GRANO-250", "A1", "TOSTADO-2026-B"])
def test_skus_validos(sku):
    assert parse_product_json(sc.a_json(sc.PRODUCTO, sku=sku)).sku == sku


# --- Mensajes, compatibilidad y ausencia de efectos ---

def test_mensajes_controlados():
    for raw, _ in sc.CASOS.values():
        motivo = sc.analizar(raw).motivo
        assert "Traceback" not in motivo and "pydantic" not in motivo.lower() and len(motivo) < 120


def test_compatibilidad_de_la_api_original():
    assert secure.parse_product is parse_product_json and issubclass(DeserializationError, ValueError)
    error = DeserializationError("mensaje")  # constructor original de un argumento
    assert str(error) == "mensaje" and error.codigo == "rechazado"


def test_codigo_defensivo_sin_mecanismos_de_reconstruccion_nativa():
    arbol = ast.parse(inspect.getsource(secure))  # analiza código real, no docstrings
    importados = {a.name.split(".")[0] for n in ast.walk(arbol) if isinstance(n, ast.Import) for a in n.names}
    importados |= {n.module.split(".")[0] for n in ast.walk(arbol) if isinstance(n, ast.ImportFrom) and n.module}
    llamados = {n.func.id for n in ast.walk(arbol) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)}
    assert not importados & {"pickle", "marshal", "shelve", "yaml", "importlib", "dill", "jsonpickle"}
    assert not llamados & {"eval", "exec", "compile", "__import__", "getattr", "globals"}


def test_sin_efectos_secundarios(tmp_path):
    huellas = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sc.DIRECTORIO_EVIDENCIAS.iterdir()
               if p.is_file()}
    producto, marcadores = copy.deepcopy(sc.PRODUCTO), set(secure.ARBITRARY_TYPE_KEYS)
    sc.ejecutar_todos()
    for raw, _ in sc.CASOS.values():
        sc.analizar(raw)
    assert sc.PRODUCTO == producto and secure.ARBITRARY_TYPE_KEYS == marcadores
    assert {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sc.DIRECTORIO_EVIDENCIAS.iterdir()
            if p.is_file()} == huellas  # ejecutar no escribe evidencias; solo exportar() lo hace


def test_exportacion_csv_y_json(tmp_path):
    ruta_csv, ruta_json = sc.exportar(tmp_path)
    filas = list(csv.DictReader(ruta_csv.open(encoding="utf-8")))
    datos = json.loads(ruta_json.read_text(encoding="utf-8"))
    assert [f["id"] for f in filas] == list(sc.EXPERIMENTOS)
    assert datos["resumen"]["cumplen"] == sum(f["cumple"] == "True" for f in filas) == 6
    assert datos["etapas"] == list(ETAPAS) and datos["entorno"]["max_input_bytes"] == MAX_INPUT_BYTES


def test_sin_conexiones_externas(red_bloqueada):
    sc.ejecutar_todos()
    for raw, _ in sc.CASOS.values():
        sc.analizar(raw)
    assert red_bloqueada == []  # el validador no abre sockets, ni siquiera a loopback
    import socket
    with pytest.raises(RuntimeError, match="red real bloqueado"):
        socket.getaddrinfo("cafe-don-bigote.vercel.app", 443)
