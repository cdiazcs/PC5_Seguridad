"""Configuración de pruebas JWT.

1. Registra 01-jwt/src como paquete 'jwt_lab' para que las pruebas no importen un 'secure' ajeno.
2. Bloquea DNS y todo socket no loopback; asyncio en Windows usa 127.0.0.1 internamente (AppTest).
"""

import importlib.util
import socket
import sys
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[1] / "src"

if "jwt_lab" not in sys.modules:
    _spec = importlib.util.spec_from_loader("jwt_lab", loader=None, is_package=True)
    _paquete = importlib.util.module_from_spec(_spec)
    _paquete.__path__ = [str(SRC)]
    sys.modules["jwt_lab"] = _paquete

LOOPBACK = ("127.0.0.1", "::1")


@pytest.fixture(autouse=True)
def red_bloqueada(monkeypatch):
    """Cualquier intento de red real falla de inmediato; devuelve las conexiones loopback admitidas."""
    loopback: list[tuple] = []

    def prohibido(*args, **kwargs):
        raise RuntimeError("intento de red real bloqueado en el laboratorio JWT")

    def solo_loopback(original):
        def conectar(sock, direccion, *args):
            if isinstance(direccion, tuple) and direccion[0] in LOOPBACK:
                loopback.append(direccion)
                return original(sock, direccion, *args)
            prohibido()
        return conectar

    monkeypatch.setattr(socket.socket, "connect", solo_loopback(socket.socket.connect))
    monkeypatch.setattr(socket.socket, "connect_ex", solo_loopback(socket.socket.connect_ex))
    for nombre in ("create_connection", "getaddrinfo", "gethostbyname", "gethostbyname_ex"):
        monkeypatch.setattr(socket, nombre, prohibido)
    yield loopback
