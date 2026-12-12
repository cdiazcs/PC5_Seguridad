"""Experimentos oficiales DES-01 a DES-06 ejecutados contra parse_product_json.

Uso directo (regenera evidencias/resultados_des.csv y .json):
    python 03-deserialization/src/scenarios.py
Todas las entradas son datos JSON inertes y ficticios; no hay red ni objetos ejecutables.
"""

from __future__ import annotations

if __package__ in (None, ""):  # ejecución directa: registra src/ como paquete "deserialization_lab"
    import importlib.util
    import sys
    from pathlib import Path

    if "deserialization_lab" not in sys.modules:
        _spec = importlib.util.spec_from_loader("deserialization_lab", loader=None, is_package=True)
        _paquete = importlib.util.module_from_spec(_spec)
        _paquete.__path__ = [str(Path(__file__).resolve().parent)]
        sys.modules["deserialization_lab"] = _paquete
    __package__ = "deserialization_lab"

import csv
import json
import platform
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from types import MappingProxyType

import pydantic

from .secure import ETAPAS, MAX_INPUT_BYTES, DeserializationError, Product, parse_product_json

ACEPTAR, RECHAZAR = "Aceptar", "Rechazar"
DIRECTORIO_EVIDENCIAS = Path(__file__).resolve().parents[1] / "evidencias"

# Control responsable según el código que realmente devolvió el validador.
CONTROLES = MappingProxyType({
    "ok": "Todas las etapas superadas: Product validado",
    "tipo_entrada": "Tipo de entrada (solo texto)",
    "codificacion": "Codificación UTF-8 estricta",
    "tamano_excedido": f"Límite de {MAX_INPUT_BYTES} bytes UTF-8",
    "entrada_vacia": "Entrada no vacía",
    "sintaxis": "Parser JSON estándar",
    "clave_duplicada": "Rechazo de claves duplicadas",
    "numero_excesivo": "Límite de dígitos en enteros",
    "numero_no_finito": "Solo números finitos (sin NaN ni Infinity)",
    "raiz_no_objeto": "Objeto JSON como raíz",
    "anidamiento_excesivo": "Límite de profundidad",
    "tipo_arbitrario": "Marcadores de tipo (diagnóstico; la defensa es el esquema)",
    "campo_ausente": "Esquema Product: campos obligatorios",
    "campo_desconocido": "Esquema Product: extra='forbid'",
    "tipo_incorrecto": "Esquema Product: tipos estrictos",
    "fuera_de_rango": "Esquema Product: longitudes y rangos",
    "nombre_invalido": "Regla de negocio: nombre",
    "sku_invalido": "Regla de negocio: política de SKU",
    "precio_decimales": "Regla de negocio: precio en céntimos",
})

PRODUCTO = {"name": "Café molido", "sku": "CAFE-001", "price": 12.5, "quantity": 20}


def a_json(datos: dict, **cambios) -> str:
    return json.dumps({**datos, **cambios}, ensure_ascii=False)


def _sin(campo: str) -> str:
    return a_json({k: v for k, v in PRODUCTO.items() if k != campo})


def _con_relleno(total_bytes: int) -> str:
    # Producto válido seguido de espacios hasta un tamaño exacto en bytes UTF-8.
    base = a_json(PRODUCTO)
    return base + " " * (total_bytes - len(base.encode("utf-8")))


class EscenarioDesconocidoError(ValueError):
    """Se pidió un experimento fuera del registro cerrado."""


@dataclass(frozen=True)
class ExperimentoDES:
    id: str
    descripcion: str
    esperado: str
    codigo_esperado: str
    entrada: str


@dataclass(frozen=True)
class ResultadoDES:
    id: str
    descripcion: str
    esperado: str
    observado: str
    bytes_entrada: int
    caracteres_entrada: int
    motivo: str
    codigo: str
    categoria: str
    control: str
    etapa_decisiva: str
    etapas_completadas: int
    cumple: bool


EXPERIMENTOS = MappingProxyType({e.id: e for e in (
    ExperimentoDES("DES-01", "Objeto con esquema válido", ACEPTAR, "ok", a_json(PRODUCTO)),
    ExperimentoDES("DES-02", "Campo obligatorio ausente (quantity)", RECHAZAR, "campo_ausente", _sin("quantity")),
    ExperimentoDES("DES-03", "Campo desconocido (admin)", RECHAZAR, "campo_desconocido", a_json(PRODUCTO, admin=True)),
    ExperimentoDES("DES-04", "Tipo de dato incorrecto (price como texto)", RECHAZAR, "tipo_incorrecto",
                   a_json(PRODUCTO, price="12.5")),
    ExperimentoDES("DES-05", "Entrada superior al límite (menos de 8192 caracteres, más de 8192 bytes UTF-8)", RECHAZAR,
                   "tamano_excedido", a_json(PRODUCTO, name="é" * 2000, notas="é" * 2200)),
    ExperimentoDES("DES-06", "Solicitud de tipo de objeto arbitrario (marcador inerte __type__)", RECHAZAR,
                   "tipo_arbitrario", a_json(PRODUCTO, __type__="modulo.ClaseFicticia")),
)})

# Casos complementarios: entradas inertes con el código que la política debe devolver.
CASOS = MappingProxyType({
    "JSON válido": (a_json(PRODUCTO), "ok"),
    "Texto Unicode válido": (a_json(PRODUCTO, name="Café de altura Ñuñoa — tostado ☕"), "ok"),
    "Límite exacto de 8192 bytes": (_con_relleno(MAX_INPUT_BYTES), "ok"),
    "Entrada de 8193 bytes": (_con_relleno(MAX_INPUT_BYTES + 1), "tamano_excedido"),
    "Unicode: 3000 'é' (3000 caracteres, 6000+ bytes)": (a_json(PRODUCTO, notas="é" * 3000) + " " * 2500,
                                                         "tamano_excedido"),
    "JSON vacío": ("", "entrada_vacia"),
    "JSON malformado": ('{"name": "Café molido", "sku": ', "sintaxis"),
    "Objeto raíz incorrecto (lista)": (json.dumps([PRODUCTO]), "raiz_no_objeto"),
    "Clave duplicada (price)": ('{"name":"Café","sku":"CAFE-001","price":1.5,"quantity":1,"price":999999}',
                                "clave_duplicada"),
    "Campo obligatorio ausente (sku)": (_sin("sku"), "campo_ausente"),
    "Campo adicional (descuento)": (a_json(PRODUCTO, descuento=50), "campo_desconocido"),
    "Tipo incompatible (quantity como texto)": (a_json(PRODUCTO, quantity="20"), "tipo_incorrecto"),
    "Cantidad booleana": (a_json(PRODUCTO, quantity=True), "tipo_incorrecto"),
    "Cantidad negativa": (a_json(PRODUCTO, quantity=-1), "fuera_de_rango"),
    "Cantidad fuera de rango (100001)": (a_json(PRODUCTO, quantity=100_001), "fuera_de_rango"),
    "Precio cero": (a_json(PRODUCTO, price=0.0), "fuera_de_rango"),
    "Precio negativo": (a_json(PRODUCTO, price=-3.5), "fuera_de_rango"),
    "Precio fuera de rango (1000000.01)": (a_json(PRODUCTO, price=1_000_000.01), "fuera_de_rango"),
    "Precio con 3 decimales": (a_json(PRODUCTO, price=12.345), "precio_decimales"),
    "Número no finito (NaN)": ('{"name":"Café","sku":"CAFE-001","price":NaN,"quantity":1}', "numero_no_finito"),
    "Número no finito (1e999)": ('{"name":"Café","sku":"CAFE-001","price":1e999,"quantity":1}', "numero_no_finito"),
    "Entero con 20 dígitos": ('{"name":"Café","sku":"CAFE-001","price":1.5,"quantity":' + "9" * 20 + "}",
                              "numero_excesivo"),
    "Nombre vacío": (a_json(PRODUCTO, name=""), "fuera_de_rango"),
    "Nombre en blanco": (a_json(PRODUCTO, name="   "), "nombre_invalido"),
    "Nombre demasiado largo (101)": (a_json(PRODUCTO, name="c" * 101), "fuera_de_rango"),
    "SKU inválido (minúsculas y espacio)": (a_json(PRODUCTO, sku="cafe 001"), "sku_invalido"),
    "Anidamiento excesivo (campo con 8 niveles)": (a_json(PRODUCTO, extra=json.loads("[" * 8 + "]" * 8)),
                                                   "anidamiento_excesivo"),
    "Marcador ficticio __class__": (a_json(PRODUCTO, __class__="modulo.ClaseFicticia"), "tipo_arbitrario"),
    "Marcador ficticio py/object": (a_json(PRODUCTO, **{"py/object": "modulo.ClaseFicticia"}), "tipo_arbitrario"),
    "Marcador ficticio @class": (a_json(PRODUCTO, **{"@class": "ejemplo.ClaseFicticia"}), "tipo_arbitrario"),
})


@dataclass(frozen=True)
class Decision:
    observado: str
    producto: Product | None
    motivo: str
    codigo: str
    categoria: str
    etapa: int  # índice de la etapa que decidió; len(ETAPAS) si todas se superaron


def analizar(raw) -> Decision:
    """Ejecuta el validador real y traduce su resultado a una decisión trazable."""
    try:
        producto = parse_product_json(raw)
    except DeserializationError as e:
        return Decision(RECHAZAR, None, str(e), e.codigo, e.categoria, e.etapa)
    return Decision(ACEPTAR, producto, f"Producto {producto.sku} aceptado", "ok", "", len(ETAPAS))


def estado_etapas(decision: Decision) -> list[str]:
    """completada / rechazo / no_ejecutada para cada etapa, según dónde se detuvo el código."""
    return ["completada" if i < decision.etapa else "rechazo" if i == decision.etapa else "no_ejecutada"
            for i in range(len(ETAPAS))]


def ejecutar_experimento(exp_id: str) -> ResultadoDES:
    if exp_id not in EXPERIMENTOS:
        raise EscenarioDesconocidoError(f"Experimento desconocido: {exp_id}")
    e = EXPERIMENTOS[exp_id]
    d = analizar(e.entrada)
    etapa = "Todas" if d.etapa == len(ETAPAS) else ETAPAS[d.etapa]
    return ResultadoDES(e.id, e.descripcion, e.esperado, d.observado, len(e.entrada.encode("utf-8")),
                        len(e.entrada), d.motivo, d.codigo, d.categoria, CONTROLES[d.codigo], etapa, d.etapa,
                        d.observado == e.esperado and d.codigo == e.codigo_esperado)


def ejecutar_todos() -> tuple[ResultadoDES, ...]:
    return tuple(ejecutar_experimento(i) for i in EXPERIMENTOS)


def resumir(resultados) -> dict:
    total = len(resultados)
    cumplen = sum(r.cumple for r in resultados)
    return {
        "total": total,
        "cumplen": cumplen,
        "tasa_cumplimiento": cumplen / total if total else 0.0,
        "aceptados": sum(r.observado == ACEPTAR for r in resultados),
        "rechazados": sum(r.observado == RECHAZAR for r in resultados),
        "controles_aplicados": len({r.control for r in resultados}),
    }


def exportar(directorio: Path = DIRECTORIO_EVIDENCIAS) -> tuple[Path, Path]:
    # Guardamos los resultados de los seis experimentos en CSV y JSON.
    resultados = ejecutar_todos()
    ruta_csv, ruta_json = directorio / "resultados_des.csv", directorio / "resultados_des.json"
    with ruta_csv.open("w", newline="", encoding="utf-8") as f:
        escritor = csv.DictWriter(f, fieldnames=list(asdict(resultados[0])))
        escritor.writeheader()
        escritor.writerows(asdict(r) for r in resultados)
    datos = {
        "generado_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "entorno": {"python": platform.python_version(), "pydantic": pydantic.VERSION,
                    "max_input_bytes": MAX_INPUT_BYTES},
        "etapas": list(ETAPAS),
        "resumen": resumir(resultados),
        "experimentos": [asdict(r) for r in resultados],
    }
    ruta_json.write_text(json.dumps(datos, ensure_ascii=False, indent=2), encoding="utf-8")
    return ruta_csv, ruta_json


if __name__ == "__main__":
    for r in ejecutar_todos():
        print(f"{r.id} {'CUMPLE' if r.cumple else 'NO CUMPLE'} | esperado={r.esperado} observado={r.observado} "
              f"| {r.bytes_entrada} bytes | etapa={r.etapa_decisiva} | {r.motivo}")
    print(*exportar(), sep="\n")
