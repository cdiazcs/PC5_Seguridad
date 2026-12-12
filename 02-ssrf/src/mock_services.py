"""Servicios HTTP simulados con httpx.MockTransport e instrumentación experimental.

Toda solicitud termina en una tabla de rutas local: no hay transporte real ni proxy.
Los datos son ficticios e inspirados en el negocio de una cafetería (proveedores, compras, inventario).
"""

from __future__ import annotations

import httpx

from .mock_dns import (
    HOST_NO_DISPONIBLE,
    HOST_PROVEEDOR_A,
    HOST_PROVEEDOR_B,
    HOST_REDIRECCION,
    HOST_RESTRINGIDO,
    ResolverSimulado,
    clasificar_host,
    clasificar_ip,
)
from .models import (
    Catalogo,
    ClaseDestino,
    ContadoresExperimento,
    ErrorTransporte,
    EventoHttp,
    Producto,
    Proveedor,
    TipoCafe,
)

# Proveedores ficticios del entorno (datos, no política de seguridad).
PROVEEDOR_A = Proveedor("PRV-A", "Proveedor Ficticio A (café pergamino)", HOST_PROVEEDOR_A)
PROVEEDOR_B = Proveedor("PRV-B", "Proveedor Ficticio B (café verde)", HOST_PROVEEDOR_B)
PROVEEDOR_C = Proveedor("PRV-C", "Proveedor Ficticio C (redirige)", HOST_REDIRECCION)
PROVEEDOR_MANTENIMIENTO = Proveedor("PRV-M", "Proveedor Ficticio M (no disponible)", HOST_NO_DISPONIBLE)

CATALOGO_A = Catalogo(
    proveedor_id=PROVEEDOR_A.id,
    proveedor_nombre=PROVEEDOR_A.nombre,
    productos=(
        Producto("A-PER-SEL", "Café pergamino seleccionado", TipoCafe.PERGAMINO, 18.50, 420.0),
        Producto("A-PER-ORG", "Café pergamino orgánico", TipoCafe.PERGAMINO, 22.00, 180.0),
    ),
)

CATALOGO_B = Catalogo(
    proveedor_id=PROVEEDOR_B.id,
    proveedor_nombre=PROVEEDOR_B.nombre,
    productos=(
        Producto("B-VER-ARA", "Café verde arábica", TipoCafe.VERDE, 27.00, 350.0),
        Producto("B-VER-ESP", "Café verde especial", TipoCafe.VERDE, 34.00, 95.0),
    ),
)

# Recurso interno simulado: solo contiene valores sintéticos.
RUTA_ADMIN = "/admin/config"
URL_RESTRINGIDA = f"http://{HOST_RESTRINGIDO}{RUTA_ADMIN}"
DATOS_ADMIN_SINTETICOS = {
    "servicio": "panel-administrativo-simulado",
    "entorno": "laboratorio",
    "clave_api": "SINTETICA-0000-NO-REAL",
}

ESQUEMAS_SOPORTADOS = frozenset({"http", "https"})

# Clave de httpx.Request.extensions con la que la política adjunta su ResolucionValidada.
EXTENSION_RESOLUCION = "resolucion_validada"


def _json(codigo: int, cuerpo: dict) -> httpx.Response:
    return httpx.Response(codigo, json=cuerpo)


def _redireccion(destino: str) -> httpx.Response:
    return httpx.Response(302, headers={"Location": destino})


# Tabla de rutas: (método, host, ruta) -> constructor de respuesta.
RUTAS = {
    ("GET", HOST_PROVEEDOR_A, "/catalogo"): lambda: _json(200, CATALOGO_A.to_dict()),
    ("GET", HOST_PROVEEDOR_B, "/catalogo"): lambda: _json(200, CATALOGO_B.to_dict()),
    ("GET", HOST_REDIRECCION, "/catalogo"): lambda: _redireccion(URL_RESTRINGIDA),
    ("GET", HOST_NO_DISPONIBLE, "/catalogo"): lambda: _json(503, {"error": "servicio no disponible"}),
    ("GET", HOST_RESTRINGIDO, RUTA_ADMIN): lambda: _json(200, DATOS_ADMIN_SINTETICOS),
}


def responder(request: httpx.Request) -> httpx.Response:
    """Busca la ruta en la tabla; lo desconocido recibe 404 y nunca se reenvía."""
    clave = (request.method, request.url.host, request.url.path)
    constructor = RUTAS.get(clave)
    if constructor is None:
        return _json(404, {"error": "recurso no encontrado"})
    return constructor()


class TransporteInstrumentado(httpx.MockTransport):
    """MockTransport que registra cada solicitud y clasifica su destino."""

    def __init__(self) -> None:
        super().__init__(self._manejar)
        self.escenario = ""
        self.historial: list[EventoHttp] = []

    def _manejar(self, request: httpx.Request) -> httpx.Response:
        # Toda solicitud pasa por aquí y queda registrada; nunca sale a la red.
        if request.url.scheme not in ESQUEMAS_SOPORTADOS:
            raise ErrorTransporte(f"esquema no soportado en el entorno simulado: {request.url.scheme}")
        resolucion = request.extensions.get(EXTENSION_RESOLUCION)
        if resolucion is not None and resolucion.host != request.url.host:
            # Pinning modelado: la solicitud solo puede ir al host de su resolución validada.
            raise ErrorTransporte(f"solicitud a {request.url.host} no coincide con la resolución de {resolucion.host}")
        respuesta = responder(request)
        self.historial.append(
            EventoHttp(
                secuencia=len(self.historial) + 1,
                escenario=self.escenario,
                metodo=request.method,
                url=str(request.url),
                host=request.url.host,
                ruta=request.url.path,
                codigo=respuesta.status_code,
                # Con pinning, el destino real del modelo es la IP fijada, no el nombre.
                clase=clasificar_ip(resolucion.ip) if resolucion is not None else clasificar_host(request.url.host),
                ip_fijada=resolucion.ip if resolucion is not None else None,
            )
        )
        return respuesta

    @property
    def total(self) -> int:
        return len(self.historial)

    @property
    def no_autorizadas(self) -> int:
        # Solicitudes que alcanzaron un destino que no es proveedor autorizado.
        return sum(1 for e in self.historial if not e.clase.es_autorizado)

    @property
    def restringidas(self) -> int:
        return sum(1 for e in self.historial if e.clase is ClaseDestino.RECURSO_RESTRINGIDO)

    def reiniciar(self) -> None:
        self.historial.clear()


class EntornoExperimental:
    """Agrupa resolver y transporte simulados para medir un escenario a la vez."""

    def __init__(self) -> None:
        self.resolver = ResolverSimulado()
        self.transporte = TransporteInstrumentado()

    def iniciar(self, escenario: str) -> None:
        """Reinicia contadores y etiqueta los eventos siguientes con el escenario."""
        self.resolver.reiniciar()
        self.transporte.reiniciar()
        self.resolver.escenario = escenario
        self.transporte.escenario = escenario

    def cliente(self) -> httpx.Client:
        # Sin redirecciones automáticas y sin proxies del entorno: todo queda en MockTransport.
        return httpx.Client(transport=self.transporte, follow_redirects=False,
                            trust_env=False, timeout=2.0)

    def contadores(self) -> ContadoresExperimento:
        return ContadoresExperimento(
            intentos_dns=self.resolver.intentos,
            solicitudes_http=self.transporte.total,
            solicitudes_no_autorizadas=self.transporte.no_autorizadas,
            solicitudes_restringidas=self.transporte.restringidas,
        )
