"""Configuración de pruebas del módulo SSRF.

1. Registra 02-ssrf/src como paquete 'ssrf_lab' ('02-ssrf' no es un nombre importable y
   un nombre único evita choques con módulos homónimos de otros integrantes).
2. Bloquea toda conexión y resolución de red real durante cada prueba. Solo se admite
   connect() a loopback: en Windows asyncio crea su canal interno con socketpair(), que
   se emula conectando a 127.0.0.1 (lo necesita AppTest de Streamlit). Nunca sale del equipo.
"""

from __future__ import annotations

import importlib.util
import socket
import sys
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[1] / "src"
PAQUETE = "ssrf_lab"


def _registrar_paquete() -> None:
    # Paquete sin __init__.py cuyo __path__ apunta a src/; permite 'from ssrf_lab.models import ...'.
    if PAQUETE in sys.modules:
        return
    spec = importlib.util.spec_from_loader(PAQUETE, loader=None, is_package=True)
    modulo = importlib.util.module_from_spec(spec)
    modulo.__path__ = [str(SRC)]
    sys.modules[PAQUETE] = modulo


_registrar_paquete()


class RedRealBloqueada(RuntimeError):
    """Se lanzó un intento de red real durante las pruebas."""


LOOPBACK = {"127.0.0.1", "::1"}
_CONNECT = socket.socket.connect
_CONNECT_EX = socket.socket.connect_ex


@pytest.fixture(autouse=True)
def bloquear_red_real(monkeypatch):
    """Cualquier socket externo o consulta DNS real provoca un error inmediato."""
    loopback: list[tuple] = []  # conexiones internas admitidas, para auditarlas

    def prohibido(*args, **kwargs):
        raise RedRealBloqueada("intento de red real bloqueado en el laboratorio SSRF")

    def solo_loopback(original):
        def conectar(sock, direccion, *args):
            # Solo IP literal de loopback; un nombre obligaría a resolver DNS y se rechaza.
            if isinstance(direccion, tuple) and direccion[0] in LOOPBACK:
                loopback.append(direccion)
                return original(sock, direccion, *args)
            prohibido()
        return conectar

    monkeypatch.setattr(socket.socket, "connect", solo_loopback(_CONNECT))
    monkeypatch.setattr(socket.socket, "connect_ex", solo_loopback(_CONNECT_EX))
    monkeypatch.setattr(socket, "create_connection", prohibido)
    monkeypatch.setattr(socket, "getaddrinfo", prohibido)
    monkeypatch.setattr(socket, "gethostbyname", prohibido)
    monkeypatch.setattr(socket, "gethostbyname_ex", prohibido)
    yield loopback
