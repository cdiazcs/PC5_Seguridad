"""Modelos de datos del laboratorio SSRF (consulta de proveedores de café, datos ficticios)."""

from __future__ import annotations

import math
from dataclasses import dataclass
from enum import Enum
from typing import Any


class TipoCafe(str, Enum):
    """Estados del café que se compran a proveedores."""

    PERGAMINO = "pergamino"
    VERDE = "verde"


class ClaseDestino(str, Enum):
    """Clasificación explícita de cada destino dentro del modelo simulado."""

    PROVEEDOR_AUTORIZADO = "proveedor_autorizado"
    RECURSO_RESTRINGIDO = "recurso_restringido"
    DESCONOCIDO = "desconocido"

    @property
    def es_autorizado(self) -> bool:
        # Solo los proveedores externos registrados cuentan como destino autorizado.
        return self is ClaseDestino.PROVEEDOR_AUTORIZADO


class EstadoResolucion(str, Enum):
    """Resultado de un intento de resolución DNS simulado."""

    RESUELTO = "resuelto"
    NOMBRE_INEXISTENTE = "nombre_inexistente"
    FALLO = "fallo"


@dataclass(frozen=True)
class Proveedor:
    """Proveedor externo de café (ficticio)."""

    id: str
    nombre: str
    host: str
    ruta_catalogo: str = "/catalogo"

    @property
    def url_catalogo(self) -> str:
        return f"https://{self.host}{self.ruta_catalogo}"


@dataclass(frozen=True)
class Producto:
    """Producto ofrecido por un proveedor."""

    id: str
    nombre: str
    tipo_cafe: TipoCafe
    precio_kg_soles: float
    stock_kg: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "nombre": self.nombre,
            "tipo_cafe": self.tipo_cafe.value,
            "precio_kg_soles": self.precio_kg_soles,
            "stock_kg": self.stock_kg,
        }

    @classmethod
    def from_dict(cls, datos: dict[str, Any]) -> Producto:
        # Falla con KeyError/ValueError si falta un campo o el tipo de café no existe.
        precio, stock = float(datos["precio_kg_soles"]), float(datos["stock_kg"])
        if not (math.isfinite(precio) and math.isfinite(stock)) or precio <= 0 or stock < 0:
            raise ValueError("precio o stock fuera de rango")  # G4: NaN, infinito o negativos
        return cls(
            id=str(datos["id"]),
            nombre=str(datos["nombre"]),
            tipo_cafe=TipoCafe(datos["tipo_cafe"]),
            precio_kg_soles=precio,
            stock_kg=stock,
        )


@dataclass(frozen=True)
class Catalogo:
    """Catálogo JSON que devuelve un proveedor."""

    proveedor_id: str
    proveedor_nombre: str
    productos: tuple[Producto, ...]
    moneda: str = "PEN"

    def to_dict(self) -> dict[str, Any]:
        return {
            "proveedor": {"id": self.proveedor_id, "nombre": self.proveedor_nombre},
            "moneda": self.moneda,
            "productos": [p.to_dict() for p in self.productos],
        }

    @classmethod
    def from_dict(cls, datos: dict[str, Any]) -> Catalogo:
        return cls(
            proveedor_id=str(datos["proveedor"]["id"]),
            proveedor_nombre=str(datos["proveedor"]["nombre"]),
            moneda=str(datos["moneda"]),
            productos=tuple(Producto.from_dict(p) for p in datos["productos"]),
        )


@dataclass(frozen=True)
class ResultadoResolucion:
    """Respuesta exitosa del resolver simulado."""

    nombre: str
    ip: str
    clase: ClaseDestino


@dataclass(frozen=True)
class EventoResolucion:
    """Registro de un intento de resolución (exitoso o fallido)."""

    secuencia: int
    escenario: str
    nombre: str
    estado: EstadoResolucion
    ip: str | None = None
    clase: ClaseDestino | None = None


@dataclass(frozen=True)
class EventoHttp:
    """Registro de una solicitud que llegó al transporte simulado."""

    secuencia: int
    escenario: str
    metodo: str
    url: str
    host: str
    ruta: str
    codigo: int
    clase: ClaseDestino
    ip_fijada: str | None = None  # IP de la resolución validada asociada (solo política segura)


@dataclass(frozen=True)
class ResolucionValidada:
    """Resolución aprobada por la política; acompaña a la solicitud (pinning modelado)."""

    proveedor_id: str
    host: str
    ip: str
    secuencia_dns: int


@dataclass(frozen=True)
class ContadoresExperimento:
    """Métricas de un experimento: DNS, HTTP total y HTTP a destinos no autorizados."""

    intentos_dns: int = 0
    solicitudes_http: int = 0
    solicitudes_no_autorizadas: int = 0
    solicitudes_restringidas: int = 0


class DecisionExperimental(str, Enum):
    """Desenlace observado de un escenario de la Fase III (sin política defensiva)."""

    RESPUESTA_OBTENIDA = "respuesta_obtenida"
    REDIRECCION_NO_SEGUIDA = "redireccion_no_seguida"
    ERROR_DNS = "error_dns"
    SERVICIO_NO_DISPONIBLE = "servicio_no_disponible"
    ERROR_HTTP = "error_http"
    PROVEEDOR_DESCONOCIDO = "proveedor_desconocido"


class TipoTraza(str, Enum):
    """Origen de cada línea de la traza."""

    OBSERVADO = "observado"      # copiado de un evento real del resolver o del transporte
    DECISION = "decision"        # paso tomado por el orquestador experimental
    CONCEPTUAL = "conceptual"    # explicación del riesgo; no describe algo ejecutado


@dataclass(frozen=True)
class EventoTraza:
    """Línea ordenada de la traza de un experimento."""

    paso: int
    tipo: TipoTraza
    mensaje: str


@dataclass(frozen=True)
class ResultadoEscenario:
    """Resultado de un escenario; la ruptura se deriva de los contadores, no se declara."""

    id: str
    nombre: str
    descripcion_negocio: str
    decision: DecisionExperimental
    motivo: str
    codigo_http: int | None
    contadores: ContadoresExperimento
    eventos_dns: tuple[EventoResolucion, ...]
    eventos_http: tuple[EventoHttp, ...]
    traza: tuple[EventoTraza, ...]
    catalogo: Catalogo | None = None
    campos_recibidos: tuple[str, ...] = ()

    @property
    def respuesta_http_exitosa(self) -> bool:
        # Éxito técnico: el servidor remoto respondió 2xx.
        return self.codigo_http is not None and 200 <= self.codigo_http < 300

    @property
    def destinos_autorizados(self) -> bool:
        # Autorización: ninguna solicitud llegó a un destino no autorizado.
        return self.contadores.solicitudes_no_autorizadas == 0

    @property
    def ruptura_limite_confianza(self) -> bool:
        return not self.destinos_autorizados


class DecisionSegura(str, Enum):
    """Desenlace de una consulta bajo la política defensiva (Fase IV)."""

    ACEPTADA = "aceptada"
    IDENTIFICADOR_NO_AUTORIZADO = "identificador_no_autorizado"
    CONFIGURACION_INVALIDA = "configuracion_invalida"
    RESOLUCION_RESTRINGIDA = "resolucion_restringida"
    FALLO_DNS = "fallo_dns"
    REDIRECCION_BLOQUEADA = "redireccion_bloqueada"
    SERVICIO_NO_DISPONIBLE = "servicio_no_disponible"
    RESPUESTA_INESPERADA = "respuesta_inesperada"


class ControlSeguridad(str, Enum):
    """Control que tomó la decisión final."""

    ALLOWLIST_IDENTIFICADORES = "allowlist_identificadores"
    VALIDACION_CONFIGURACION = "validacion_configuracion"
    FAIL_CLOSED_DNS = "fail_closed_dns"
    CLASIFICACION_DESTINO = "clasificacion_destino"
    RANGO_IP = "rango_ip"
    PINNING_MODELADO = "pinning_modelado"
    FAIL_CLOSED_TRANSPORTE = "fail_closed_transporte"  # G4: timeout o error de conexión simulados
    CONTROL_REDIRECCIONES = "control_redirecciones"
    VALIDACION_RESPUESTA = "validacion_respuesta"


class EtapaSegura(str, Enum):
    """Etapas que una consulta debe superar en orden."""

    IDENTIFICADOR_REGISTRADO = "identificador_registrado"
    DESTINO_AUTORIZADO = "destino_autorizado"
    RESOLUCION_VALIDADA = "resolucion_validada"
    COMUNICACION_PERMITIDA = "comunicacion_permitida"
    RESPUESTA_VALIDA = "respuesta_valida"


@dataclass(frozen=True)
class ResultadoSeguro:
    """Resultado de la consulta protegida; métricas tomadas del resolver y del transporte."""

    etiqueta: str
    proveedor_id: str
    decision: DecisionSegura
    control: ControlSeguridad
    motivo: str               # detalle técnico (solo datos sintéticos)
    mensaje_usuario: str      # mensaje genérico para mostrar
    codigo_http: int | None
    contadores: ContadoresExperimento
    etapas: tuple[EtapaSegura, ...]
    eventos_dns: tuple[EventoResolucion, ...]
    eventos_http: tuple[EventoHttp, ...]
    traza: tuple[EventoTraza, ...]
    resolucion: ResolucionValidada | None = None
    catalogo: Catalogo | None = None

    @property
    def aceptada(self) -> bool:
        return self.decision is DecisionSegura.ACEPTADA


class EscenarioDesconocidoError(ValueError):
    """El identificador no pertenece al catálogo cerrado de escenarios."""


class ErrorResolucion(Exception):
    """Error base del resolver simulado."""

    def __init__(self, nombre: str, mensaje: str) -> None:
        super().__init__(f"{mensaje}: {nombre}")
        self.nombre = nombre


class NombreInexistenteError(ErrorResolucion):
    """El nombre no existe en la tabla DNS simulada (equivalente a NXDOMAIN)."""

    def __init__(self, nombre: str) -> None:
        super().__init__(nombre, "nombre inexistente")


class FalloResolucionError(ErrorResolucion):
    """El servidor DNS simulado no respondió (equivalente a SERVFAIL/timeout)."""

    def __init__(self, nombre: str) -> None:
        super().__init__(nombre, "fallo de resolución simulado")


class ErrorTransporte(Exception):
    """Solicitud que el transporte simulado se niega a procesar."""
