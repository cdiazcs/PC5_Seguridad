"""Configuración de las pruebas grupales: registra grupo/ y ofrece un bloqueo de red reutilizable."""

import importlib.util
import socket
import sys
from pathlib import Path

import httpx
import pytest

ROOT = Path(__file__).resolve().parents[1]

# Registramos grupo/ por nombre, igual que app.py, sin tocar sys.path.
if "grupo" not in sys.modules:
    _spec = importlib.util.spec_from_file_location("grupo", ROOT / "grupo" / "__init__.py",
                                                   submodule_search_locations=[str(ROOT / "grupo")])
    sys.modules["grupo"] = importlib.util.module_from_spec(_spec)
    _spec.loader.exec_module(sys.modules["grupo"])


@pytest.fixture
def red_grupal_bloqueada(monkeypatch):
    """Bloquea DNS, sockets no loopback y el transporte HTTP real; devuelve las conexiones loopback."""
    loopback: list[tuple] = []

    def prohibido(*args, **kwargs):
        raise RuntimeError("intento de red real bloqueado en las pruebas grupales")

    def solo_loopback(original):
        def conectar(sock, direccion, *args):
            # asyncio en Windows usa 127.0.0.1 internamente; nada más está permitido.
            if isinstance(direccion, tuple) and direccion[0] in ("127.0.0.1", "::1"):
                loopback.append(direccion)
                return original(sock, direccion, *args)
            prohibido()
        return conectar

    monkeypatch.setattr(socket.socket, "connect", solo_loopback(socket.socket.connect))
    monkeypatch.setattr(socket.socket, "connect_ex", solo_loopback(socket.socket.connect_ex))
    for nombre in ("create_connection", "getaddrinfo", "gethostbyname", "gethostbyname_ex"):
        monkeypatch.setattr(socket, nombre, prohibido)
    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", prohibido)
    yield loopback
