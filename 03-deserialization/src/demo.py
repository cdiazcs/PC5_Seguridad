import importlib.util
import sys
from pathlib import Path

import streamlit as st

# Registra src/ como paquete "deserialization_lab" sin tocar sys.path (evita choques con otros secure.py).
if "deserialization_lab" not in sys.modules:
    _spec = importlib.util.spec_from_loader("deserialization_lab", loader=None, is_package=True)
    _paquete = importlib.util.module_from_spec(_spec)
    _paquete.__path__ = [str(Path(__file__).resolve().parent)]
    sys.modules["deserialization_lab"] = _paquete

from deserialization_lab.secure import DeserializationError, MAX_INPUT_BYTES, parse_product_json  # noqa: E402

def render():
    st.subheader('Deserialización')
    st.caption('Maurizio Berdiales')
    st.info('Importación hipotética de productos. JSON con esquema estricto, límites y tipos explícitos; evitar deserialización nativa no confiable.')

    example = """{
  "name": "Café molido",
  "sku": "CAFE-001",
  "price": 12.50,
  "quantity": 20
}"""
    raw = st.text_area(
        "JSON del producto",
        value=example,
        height=220,
        help=f"Máximo {MAX_INPUT_BYTES} bytes.",
    )

    if st.button("Validar y importar"):
        try:
            product = parse_product_json(raw)
        except DeserializationError as exc:
            st.error(str(exc))
        else:
            st.success("Producto aceptado")
            st.json(product.model_dump())
