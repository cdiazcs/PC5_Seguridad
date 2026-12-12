"""Validación estricta de JSON para la importación hipotética de productos.

Defensa principal: elegir un formato de DATOS (JSON) y un esquema explícito (Product). Nunca se
reconstruyen clases indicadas por la entrada: no hay pickle, marshal, eval, exec ni loaders dinámicos.
"""

import json
import math
import re
import unicodedata
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError


MAX_INPUT_BYTES = 8 * 1024
MAX_DEPTH = 5  # Product es plano (profundidad 1); se deja margen para errores de tipo legibles
MAX_INT_DIGITS = 15  # cantidad <= 100000 y precio <= 1e6: 15 dígitos sobran
SKU_PATTERN = re.compile(r"[A-Z0-9]+(?:-[A-Z0-9]+)*")  # p. ej. CAFE-001, TOSTADO-2026-B
PRICE_DECIMALS = 2  # precios en céntimos

# Etapas en el orden REAL de ejecución de parse_product_json.
ETAPAS = (
    "Tipo de entrada",
    "Codificación UTF-8",
    "Tamaño en bytes",
    "Parser JSON estricto",
    "Objeto raíz",
    "Profundidad",
    "Marcadores de tipo",
    "Esquema Product (Pydantic)",
    "Reglas de negocio",
)

# Categorías de error exigidas por la política.
SINTACTICO, ESTRUCTURA, TIPO, SEGURIDAD, NEGOCIO = "sintáctico", "estructura", "tipo", "seguridad", "negocio"


class DeserializationError(ValueError):
    """Entrada rechazada por el esquema seguro de deserialización."""

    def __init__(self, mensaje: str, codigo: str = "rechazado", categoria: str = ESTRUCTURA, etapa: int | None = None):
        super().__init__(mensaje)
        self.codigo = codigo
        self.categoria = categoria
        self.etapa = etapa  # índice en ETAPAS de la etapa que rechazó


class Product(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    name: str = Field(min_length=1, max_length=100)
    sku: str = Field(min_length=1, max_length=50)
    price: float = Field(gt=0, le=1_000_000, allow_inf_nan=False)
    quantity: int = Field(ge=0, le=100_000)


# Etiquetas de diagnóstico, NO la defensa: extra="forbid" rechaza cualquier campo no declarado.
ARBITRARY_TYPE_KEYS = {
    "__type__",
    "__class__",
    "__new__",
    "__reduce__",
    "object_type",
    "py/object",
    "py/reduce",
    "@class",
    "@type",
    "$type",
}


def _rechazo(mensaje: str, codigo: str, categoria: str, etapa: str) -> DeserializationError:
    return DeserializationError(mensaje, codigo, categoria, ETAPAS.index(etapa))


def _sin_duplicados(pares):
    # JSON permite claves repetidas y Python conserva la última: aquí se rechazan.
    claves = [clave for clave, _ in pares]
    repetidas = sorted({c for c in claves if claves.count(c) > 1})
    if repetidas:
        raise _rechazo(f"Clave JSON duplicada: {repetidas[0]}", "clave_duplicada", SEGURIDAD, "Parser JSON estricto")
    return dict(pares)


def _entero_acotado(texto: str) -> int:
    if len(texto.lstrip("-")) > MAX_INT_DIGITS:
        raise _rechazo("Número entero con demasiados dígitos", "numero_excesivo", SEGURIDAD, "Parser JSON estricto")
    return int(texto)


def _real_finito(texto: str) -> float:
    valor = float(texto)
    if not math.isfinite(valor):
        raise _rechazo("Número no finito no permitido", "numero_no_finito", TIPO, "Parser JSON estricto")
    return valor


def _constante_no_estandar(texto: str):
    raise _rechazo(f"Valor no permitido en JSON estándar: {texto}", "numero_no_finito", TIPO, "Parser JSON estricto")


def _profundidad(valor: Any) -> int:
    # Recorrido iterativo: no depende de la recursión de Python.
    maxima, pila = 0, [(valor, 1)]
    while pila:
        actual, nivel = pila.pop()
        if isinstance(actual, (dict, list)):
            maxima = max(maxima, nivel)
            hijos = actual.values() if isinstance(actual, dict) else actual
            pila.extend((h, nivel + 1) for h in hijos)
    return maxima


def parse_product_json(raw: str) -> Product:
    """Parsea JSON como un objeto Product sin reconstruir clases arbitrarias."""
    if not isinstance(raw, str):
        raise _rechazo("La entrada debe ser texto JSON", "tipo_entrada", TIPO, "Tipo de entrada")

    try:
        encoded = raw.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise _rechazo("La entrada no es texto UTF-8 válido", "codificacion", SINTACTICO, "Codificación UTF-8") from exc
    # Comprobamos el tamaño del JSON en bytes UTF-8, no en caracteres.
    if len(encoded) > MAX_INPUT_BYTES:
        raise _rechazo(f"La entrada supera el límite de {MAX_INPUT_BYTES} bytes", "tamano_excedido", SEGURIDAD,
                       "Tamaño en bytes")

    if not raw.strip():
        raise _rechazo("La entrada está vacía", "entrada_vacia", SINTACTICO, "Parser JSON estricto")
    # El parser rechaza claves duplicadas, números enormes y NaN mientras lee.
    try:
        payload: Any = json.loads(raw, object_pairs_hook=_sin_duplicados, parse_int=_entero_acotado,
                                  parse_float=_real_finito, parse_constant=_constante_no_estandar)
    except json.JSONDecodeError as exc:
        raise _rechazo("El JSON no tiene una sintaxis válida", "sintaxis", SINTACTICO, "Parser JSON estricto") from exc
    except RecursionError as exc:
        raise _rechazo("Anidamiento excesivo", "anidamiento_excesivo", SEGURIDAD, "Parser JSON estricto") from exc

    if not isinstance(payload, dict):
        raise _rechazo("La entrada debe ser un objeto JSON", "raiz_no_objeto", ESTRUCTURA, "Objeto raíz")

    if _profundidad(payload) > MAX_DEPTH:
        raise _rechazo(f"Anidamiento excesivo (máximo {MAX_DEPTH} niveles)", "anidamiento_excesivo", SEGURIDAD,
                       "Profundidad")

    keys = set(payload)
    forbidden = keys & ARBITRARY_TYPE_KEYS
    if forbidden:
        raise _rechazo(
            f"No se permite solicitar tipos de objeto arbitrarios: {sorted(forbidden)[0]}",
            "tipo_arbitrario", SEGURIDAD, "Marcadores de tipo",
        )

    # Validamos los datos del producto con el esquema cerrado.
    try:
        product = Product.model_validate(payload)
    except ValidationError as exc:
        codigo, categoria = _clasificar_validacion(exc)
        raise _rechazo(_format_validation_error(exc), codigo, categoria, "Esquema Product (Pydantic)") from exc

    _verificar_reglas_de_negocio(product)
    return product


def _format_validation_error(exc: ValidationError) -> str:
    first = exc.errors(include_url=False)[0]
    location = ".".join(str(part) for part in first["loc"]) or "objeto"
    error_type = first["type"]

    if error_type == "missing":
        return f"Campo obligatorio ausente: {location}"
    if error_type == "extra_forbidden":
        return f"Campo desconocido no permitido: {location}"
    if error_type in ("string_too_short", "string_too_long"):
        return f"Longitud fuera de rango en: {location}"
    if error_type.startswith("string"):
        return f"Tipo o formato incorrecto en: {location}"
    if error_type in ("greater_than", "greater_than_equal", "less_than", "less_than_equal"):
        return f"Valor fuera de rango en: {location}"
    return f"Tipo o valor incorrecto en: {location}"


def _clasificar_validacion(exc: ValidationError) -> tuple[str, str]:
    error_type = exc.errors(include_url=False)[0]["type"]
    if error_type == "missing":
        return "campo_ausente", ESTRUCTURA
    if error_type == "extra_forbidden":
        return "campo_desconocido", ESTRUCTURA
    if error_type in ("string_too_short", "string_too_long", "greater_than", "greater_than_equal",
                      "less_than", "less_than_equal"):
        return "fuera_de_rango", NEGOCIO
    return "tipo_incorrecto", TIPO


def _verificar_reglas_de_negocio(product: Product) -> None:
    # Reglas documentadas del laboratorio; se aplican sobre un Product ya tipado.
    etapa = "Reglas de negocio"
    if not product.name.strip() or any(unicodedata.category(c).startswith("C") for c in product.name):
        raise _rechazo("Nombre vacío o con caracteres de control", "nombre_invalido", NEGOCIO, etapa)
    if not SKU_PATTERN.fullmatch(product.sku):
        raise _rechazo("SKU inválido: use mayúsculas, dígitos y guiones (p. ej. CAFE-001)", "sku_invalido",
                       NEGOCIO, etapa)
    if round(product.price, PRICE_DECIMALS) != product.price:
        raise _rechazo(f"Precio con más de {PRICE_DECIMALS} decimales", "precio_decimales", NEGOCIO, etapa)


parse_product = parse_product_json
