"""Resolver DNS simulado y determinista: solo consulta una tabla de nombres ficticios.

No usa socket.getaddrinfo ni ningún servicio DNS real.
Nombres: dominio reservado .example (RFC 2606).
IPs de proveedores: rangos de documentación TEST-NET (RFC 5737). No son enrutables en Internet;
en este modelo solo *representan* destinos externos.
IP del recurso restringido: rango privado 10.0.0.0/8 (RFC 1918), usada únicamente como dato.
"""

from __future__ import annotations

from dataclasses import dataclass

from .models import (
    ClaseDestino,
    EstadoResolucion,
    EventoResolucion,
    FalloResolucionError,
    NombreInexistenteError,
    ResultadoResolucion,
)


@dataclass(frozen=True)
class EntradaDns:
    """Fila de la tabla DNS simulada."""

    ip: str
    clase: ClaseDestino
    descripcion: str


# Nombres de host del entorno ficticio.
HOST_PROVEEDOR_A = "proveedor-a.example"
HOST_PROVEEDOR_B = "proveedor-b.example"
HOST_RESTRINGIDO = "admin-interno.example"
HOST_REDIRECCION = "proveedor-c.example"
HOST_NO_DISPONIBLE = "proveedor-mantenimiento.example"
HOST_INEXISTENTE = "no-existe.example"
HOST_FALLO_DNS = "dns-inestable.example"

# Tabla DNS: única fuente de verdad sobre IP y clasificación de cada destino.
TABLA_DNS: dict[str, EntradaDns] = {
    HOST_PROVEEDOR_A: EntradaDns(
        "192.0.2.10", ClaseDestino.PROVEEDOR_AUTORIZADO, "Proveedor A: café pergamino"
    ),
    HOST_PROVEEDOR_B: EntradaDns(
        "198.51.100.20", ClaseDestino.PROVEEDOR_AUTORIZADO, "Proveedor B: café verde"
    ),
    HOST_REDIRECCION: EntradaDns(
        "203.0.113.30", ClaseDestino.PROVEEDOR_AUTORIZADO, "Proveedor C: responde con 302"
    ),
    HOST_NO_DISPONIBLE: EntradaDns(
        "203.0.113.40", ClaseDestino.PROVEEDOR_AUTORIZADO, "Proveedor en mantenimiento: 503"
    ),
    HOST_RESTRINGIDO: EntradaDns(
        "10.20.30.40", ClaseDestino.RECURSO_RESTRINGIDO, "Panel administrativo interno ficticio"
    ),
}

# Nombres cuyo servidor DNS simulado "no responde".
NOMBRES_CON_FALLO: frozenset[str] = frozenset({HOST_FALLO_DNS})


def tabla_con_resolucion_restringida(host: str) -> dict[str, EntradaDns]:
    """Copia de TABLA_DNS donde `host` resuelve al recurso restringido (DNS manipulado simulado)."""
    tabla = dict(TABLA_DNS)
    tabla[normalizar_nombre(host)] = TABLA_DNS[HOST_RESTRINGIDO]
    return tabla


def normalizar_nombre(nombre: str) -> str:
    # Minúsculas y sin punto final, como hace DNS.
    return nombre.strip().lower().rstrip(".")


def clasificar_host(nombre: str) -> ClaseDestino:
    """Clasificación de referencia de un host; no cuenta como intento de resolución."""
    entrada = TABLA_DNS.get(normalizar_nombre(nombre))
    return entrada.clase if entrada else ClaseDestino.DESCONOCIDO


def clasificar_ip(ip: str) -> ClaseDestino:
    """Clasificación de referencia de una IP según TABLA_DNS; una IP ajena al modelo es DESCONOCIDO."""
    for entrada in TABLA_DNS.values():
        if entrada.ip == ip:
            return entrada.clase
    return ClaseDestino.DESCONOCIDO


class ResolverSimulado:
    """Resolver con contador de intentos e historial de eventos."""

    def __init__(self, tabla: dict[str, EntradaDns] | None = None,
                 nombres_con_fallo: frozenset[str] | None = None) -> None:
        self._tabla = dict(TABLA_DNS if tabla is None else tabla)
        self._fallos = NOMBRES_CON_FALLO if nombres_con_fallo is None else nombres_con_fallo
        self.escenario = ""
        self.historial: list[EventoResolucion] = []

    @property
    def intentos(self) -> int:
        # Cada intento queda en el historial, incluso los fallidos.
        return len(self.historial)

    def resolver(self, nombre: str) -> ResultadoResolucion:
        """Devuelve la IP simulada o lanza NombreInexistenteError / FalloResolucionError."""
        nombre = normalizar_nombre(nombre)
        if nombre in self._fallos:
            self._registrar(nombre, EstadoResolucion.FALLO)
            raise FalloResolucionError(nombre)
        entrada = self._tabla.get(nombre)
        if entrada is None:
            self._registrar(nombre, EstadoResolucion.NOMBRE_INEXISTENTE)
            raise NombreInexistenteError(nombre)
        self._registrar(nombre, EstadoResolucion.RESUELTO, entrada)
        return ResultadoResolucion(nombre=nombre, ip=entrada.ip, clase=entrada.clase)

    def reiniciar(self) -> None:
        """Borra contador e historial entre experimentos."""
        self.historial.clear()

    def _registrar(self, nombre: str, estado: EstadoResolucion,
                   entrada: EntradaDns | None = None) -> None:
        self.historial.append(
            EventoResolucion(
                secuencia=len(self.historial) + 1,
                escenario=self.escenario,
                nombre=nombre,
                estado=estado,
                ip=entrada.ip if entrada else None,
                clase=entrada.clase if entrada else None,
            )
        )
