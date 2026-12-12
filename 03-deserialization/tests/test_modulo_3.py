import pytest
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from secure import MAX_INPUT_BYTES, DeserializationError, parse_product_json

def test_des_01():
    product = parse_product_json(
        '{"name":"Café molido","sku":"CAFE-001","price":12.5,"quantity":20}'
    )
    assert product.name == "Café molido"
    assert product.sku == "CAFE-001"
    assert product.price == 12.5
    assert product.quantity == 20

def test_des_02():
    with pytest.raises(DeserializationError, match="Campo obligatorio ausente"):
        parse_product_json(
            '{"name":"Café molido","sku":"CAFE-001","price":12.5}'
        )

def test_des_03():
    with pytest.raises(DeserializationError, match="Campo desconocido"):
        parse_product_json(
            '{"name":"Café molido","sku":"CAFE-001","price":12.5,"quantity":20,"admin":true}'
        )

def test_des_04():
    with pytest.raises(DeserializationError, match="Tipo o valor incorrecto"):
        parse_product_json(
            '{"name":"Café molido","sku":"CAFE-001","price":"12.5","quantity":20}'
        )

def test_des_05():
    with pytest.raises(DeserializationError, match="supera el límite"):
        parse_product_json(" " * (MAX_INPUT_BYTES + 1))

def test_des_06():
    with pytest.raises(DeserializationError, match="tipos de objeto arbitrarios"):
        parse_product_json(
            '{"name":"Café molido","sku":"CAFE-001","price":12.5,"quantity":20,"__type__":"module.RemoteObject"}'
        )
