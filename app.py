"""Plataforma grupal DON BIGOTE — Web Security Lab (Grupo 12, UNI)."""

import importlib.util
import runpy
import sys
from pathlib import Path

import streamlit as st

ROOT = Path(__file__).resolve().parent

# Registramos grupo/ por nombre, igual que los tres módulos, sin tocar sys.path.
if "grupo" not in sys.modules:
    _spec = importlib.util.spec_from_file_location("grupo", ROOT / "grupo" / "__init__.py",
                                                   submodule_search_locations=[str(ROOT / "grupo")])
    sys.modules["grupo"] = importlib.util.module_from_spec(_spec)
    _spec.loader.exec_module(sys.modules["grupo"])

from grupo import dashboard  # noqa: E402
from grupo.integracion import MODULOS  # noqa: E402

st.set_page_config(page_title="DON BIGOTE — Web Security Lab", layout="wide")
dashboard.encabezado()

# El menú mezcla páginas grupales y los tres módulos; las etiquetas de módulo no cambian.
modulos = {m.etiqueta: m.carpeta for m in MODULOS.values()}
paginas = ["Dashboard general", *modulos, "Resultados consolidados", "Arquitectura y seguridad",
           "Investigación científica", "Modo exposición"]

with st.sidebar:
    st.markdown('<div class="grupal-marca"><b>DON BIGOTE — WEB SECURITY LAB</b><br>'
                "<span>JWT Attacks | SSRF | Insecure Deserialization</span></div>", unsafe_allow_html=True)
    eleccion = st.radio("Navegación", paginas, key="grupal_pagina")
    st.caption("UNI — Ciencia de la Computación — Grupo 12. Laboratorio local; no se conecta a la aplicación real.")

# Cada módulo conserva su propia interfaz render().
if eleccion in modulos:
    runpy.run_path(str(ROOT / modulos[eleccion] / "src" / "demo.py"))["render"]()
else:
    dashboard.PAGINAS[eleccion]()
