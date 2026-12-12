import streamlit as st
import sys
from pathlib import Path

MODULE_DIR = Path(__file__).resolve().parent
if str(MODULE_DIR) not in sys.path:
    sys.path.insert(0, str(MODULE_DIR))

from secure import DeserializationError, MAX_INPUT_BYTES, parse_product_json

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
