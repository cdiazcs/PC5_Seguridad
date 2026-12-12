"""Validación estricta de JSON para la importación hipotética de productos."""

import json
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError


MAX_INPUT_BYTES = 8 * 1024


class DeserializationError(ValueError):
    """Entrada rechazada por el esquema seguro de deserialización."""


class Product(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    name: str = Field(min_length=1, max_length=100)
    sku: str = Field(min_length=1, max_length=50)
    price: float = Field(gt=0, le=1_000_000)
    quantity: int = Field(ge=0, le=100_000)


ARBITRARY_TYPE_KEYS = {
    "__type__",
    "__class__",
    "__new__",
    "__reduce__",
    "object_type",
    "py/object",
    "py/reduce",
}


def parse_product_json(raw: str) -> Product:
    """Parsea JSON como un objeto Product sin reconstruir clases arbitrarias."""
    if not isinstance(raw, str):
        raise DeserializationError("La entrada debe ser texto JSON")

    encoded = raw.encode("utf-8")
    if len(encoded) > MAX_INPUT_BYTES:
        raise DeserializationError(
            f"La entrada supera el límite de {MAX_INPUT_BYTES} bytes"
        )

    try:
        payload: Any = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise DeserializationError("El JSON no tiene una sintaxis válida") from exc

    if not isinstance(payload, dict):
        raise DeserializationError("La entrada debe ser un objeto JSON")

    keys = set(payload)
    forbidden = keys & ARBITRARY_TYPE_KEYS
    if forbidden:
        raise DeserializationError(
            f"No se permite solicitar tipos de objeto arbitrarios: {sorted(forbidden)[0]}"
        )

    try:
        return Product.model_validate(payload)
    except ValidationError as exc:
        raise DeserializationError(_format_validation_error(exc)) from exc


def _format_validation_error(exc: ValidationError) -> str:
    first = exc.errors(include_url=False)[0]
    location = ".".join(str(part) for part in first["loc"]) or "objeto"
    error_type = first["type"]

    if error_type == "missing":
        return f"Campo obligatorio ausente: {location}"
    if error_type == "extra_forbidden":
        return f"Campo desconocido no permitido: {location}"
    if error_type.startswith("string"):
        return f"Tipo o formato incorrecto en: {location}"
    return f"Tipo o valor incorrecto en: {location}"


parse_product = parse_product_json
