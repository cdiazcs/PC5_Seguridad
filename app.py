from pathlib import Path
import runpy
import streamlit as st

ROOT = Path(__file__).resolve().parent
st.set_page_config(page_title="Café Don Bigote Security Lab")
st.title("Café Don Bigote Security Lab")
st.caption("Grupo 12 · UNI · Laboratorio local independiente")
st.info("Plantilla inicial: no conectada a la aplicación desplegada.")
modules = {"JWT — Enoc": "01-jwt", "SSRF — Cristian": "02-ssrf", "Deserialización — Maurizio": "03-deserialization"}
choice = st.sidebar.radio("Módulo", list(modules))
runpy.run_path(str(ROOT / modules[choice] / "src" / "demo.py"))["render"]()
