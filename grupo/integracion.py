"""Registro de los tres módulos y carga aislada de sus experimentos (sin tocar sys.path)."""

from __future__ import annotations

import importlib
import importlib.util
import sys
from dataclasses import dataclass
from pathlib import Path
from types import ModuleType

ROOT = Path(__file__).resolve().parents[1]


@dataclass(frozen=True)
class Modulo:
    clave: str
    nombre: str
    responsable: str
    carpeta: str
    paquete: str
    experimentos: str  # módulo que expone ejecutar_todos()
    etiqueta: str  # texto del menú lateral de app.py
    prefijo: str  # prefijo de los identificadores oficiales
    temas: tuple[str, ...]
    evidencia: str

    @property
    def src(self) -> Path:
        return ROOT / self.carpeta / "src"


MODULOS: dict[str, Modulo] = {m.clave: m for m in (
    Modulo("jwt", "JWT Attacks", "Enoc Rosales", "01-jwt", "jwt_lab", "scenarios", "JWT — Enoc", "JWT",
           ("Autenticación", "Autorización", "Firma", "Claims", "Roles y permisos"),
           "01-jwt/evidencias/resultados_jwt.csv"),
    Modulo("ssrf", "Server-Side Request Forgery", "Cristian Díaz", "02-ssrf", "ssrf_lab", "experiments",
           "SSRF — Cristian", "SSRF",
           ("Allowlist", "Resolución DNS simulada", "Validación de destinos", "Transporte simulado", "Redirecciones"),
           "02-ssrf/evidencias/resultados_ssrf.csv"),
    Modulo("des", "Insecure Deserialization", "Maurizio Berdiales", "03-deserialization", "deserialization_lab",
           "scenarios", "Deserialización — Maurizio", "DES",
           ("JSON", "Pydantic", "Esquema cerrado", "Límites de recursos", "Reglas de negocio"),
           "03-deserialization/evidencias/resultados_des.csv"),
)}


def registrar_paquete(nombre: str, carpeta: Path) -> ModuleType:
    """Registra una carpeta src/ como paquete con nombre propio; si ya existe, lo reutiliza."""
    if nombre not in sys.modules:
        spec = importlib.util.spec_from_loader(nombre, loader=None, is_package=True)
        paquete = importlib.util.module_from_spec(spec)
        paquete.__path__ = [str(carpeta.resolve())]
        sys.modules[nombre] = paquete
    return sys.modules[nombre]


def cargar_experimentos(clave: str) -> ModuleType:
    """Devuelve el módulo de experimentos real del integrante (scenarios.py o experiments.py)."""
    modulo = MODULOS[clave]
    registrar_paquete(modulo.paquete, modulo.src)
    return importlib.import_module(f"{modulo.paquete}.{modulo.experimentos}")
