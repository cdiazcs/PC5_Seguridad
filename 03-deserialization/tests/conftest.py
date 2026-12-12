"""Registra 03-deserialization/src como paquete 'deserialization_lab' para no importar un 'secure' ajeno."""

import importlib.util
import sys
from pathlib import Path

SRC = Path(__file__).resolve().parents[1] / "src"

if "deserialization_lab" not in sys.modules:
    _spec = importlib.util.spec_from_loader("deserialization_lab", loader=None, is_package=True)
    _paquete = importlib.util.module_from_spec(_spec)
    _paquete.__path__ = [str(SRC)]
    sys.modules["deserialization_lab"] = _paquete
