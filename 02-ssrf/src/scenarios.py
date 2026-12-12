"""Fase III: catálogo cerrado de escenarios experimentales (SIM-01 a SIM-07) y su orquestación.

Representa una consulta de catálogos de proveedores SIN política de destinos, para observar
cuándo se rompe el límite de confianza. Solo acepta identificadores SIM-xx predefinidos:
nunca URLs ni destinos libres. Todo ocurre sobre la infraestructura simulada de la Fase II.
"""

from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType

from .mock_dns import HOST_FALLO_DNS, HOST_RESTRINGIDO, clasificar_host
from .mock_services import (
    PROVEEDOR_A,
    PROVEEDOR_B,
    PROVEEDOR_C,
    PROVEEDOR_MANTENIMIENTO,
    RUTA_ADMIN,
    EntornoExperimental,
)
from .models import (
    Catalogo,
    DecisionExperimental,
    ErrorResolucion,
    EscenarioDesconocidoError,
    EventoTraza,
    Proveedor,
    ResultadoEscenario,
    TipoTraza,
)

# Registros de proveedores del módulo hipotético "Proveedores" (datos ficticios, no política).
PROVEEDOR_MANIPULADO = Proveedor(
    "PRV-X", "Registro de proveedor con URL alterada (ficticio)", HOST_RESTRINGIDO, RUTA_ADMIN
)
PROVEEDOR_DNS_INESTABLE = Proveedor("PRV-D", "Proveedor con DNS inestable (ficticio)", HOST_FALLO_DNS)

REGISTRO_PROVEEDORES = MappingProxyType({
    p.id: p
    for p in (PROVEEDOR_A, PROVEEDOR_B, PROVEEDOR_C, PROVEEDOR_MANTENIMIENTO,
              PROVEEDOR_MANIPULADO, PROVEEDOR_DNS_INESTABLE)
})


@dataclass(frozen=True)
class Escenario:
    """Definición inmutable de un escenario experimental."""

    id: str
    nombre: str
    descripcion_negocio: str
    proveedor_id: str


ESCENARIOS = MappingProxyType({
    e.id: e
    for e in (
        Escenario("SIM-01", "Consulta legítima del proveedor A",
                  "Compras consulta precio por kg y stock de café pergamino.", "PRV-A"),
        Escenario("SIM-02", "Consulta legítima del proveedor B",
                  "Compras consulta precio por kg y stock de café verde.", "PRV-B"),
        Escenario("SIM-03", "Recurso restringido ficticio",
                  "Un registro de proveedor tiene su URL de catálogo alterada hacia un panel interno.",
                  "PRV-X"),
        Escenario("SIM-04", "Redirección del proveedor C",
                  "El proveedor C responde 302 hacia otro destino del entorno ficticio.", "PRV-C"),
        Escenario("SIM-05", "Fallo de resolución DNS",
                  "El nombre del proveedor no puede resolverse.", "PRV-D"),
        Escenario("SIM-06", "Proveedor no disponible",
                  "El proveedor está en mantenimiento y responde 503.", "PRV-M"),
        Escenario("SIM-07", "Identificador de proveedor desconocido",
                  "Inventario solicita un proveedor que no existe en el registro.", "PRV-NO-REGISTRADO"),
    )
})


class _Traza:
    """Acumula líneas numeradas en el orden en que ocurren."""

    def __init__(self) -> None:
        self.lineas: list[EventoTraza] = []

    def agregar(self, tipo: TipoTraza, mensaje: str) -> None:
        self.lineas.append(EventoTraza(len(self.lineas) + 1, tipo, mensaje))


def ejecutar_escenario(id_escenario: str, entorno: EntornoExperimental | None = None) -> ResultadoEscenario:
    """Ejecuta un escenario SIM-xx y construye su resultado a partir de lo observado."""
    if not isinstance(id_escenario, str) or id_escenario not in ESCENARIOS:
        raise EscenarioDesconocidoError(f"escenario no registrado: {id_escenario!r}")
    escenario = ESCENARIOS[id_escenario]
    entorno = entorno or EntornoExperimental()
    entorno.iniciar(escenario.id)  # contadores e historiales a cero
    traza = _Traza()
    traza.agregar(TipoTraza.DECISION, f"Escenario {escenario.id} iniciado: {escenario.nombre}")

    # 1. Selección del proveedor desde el registro cerrado.
    proveedor = REGISTRO_PROVEEDORES.get(escenario.proveedor_id)
    if proveedor is None:
        traza.agregar(TipoTraza.DECISION,
                      f"Proveedor {escenario.proveedor_id} no registrado: no se resuelve ni se consulta")
        return _cerrar(escenario, entorno, traza, DecisionExperimental.PROVEEDOR_DESCONOCIDO,
                       "identificador de proveedor inexistente en el registro", None)
    traza.agregar(TipoTraza.DECISION, f"Proveedor seleccionado: {proveedor.id} → {proveedor.url_catalogo}")

    # 2. Resolución DNS simulada.
    try:
        entorno.resolver.resolver(proveedor.host)
    except ErrorResolucion as error:
        _copiar_dns(entorno, traza)
        return _cerrar(escenario, entorno, traza, DecisionExperimental.ERROR_DNS,
                       f"no se pudo resolver el destino ({type(error).__name__}); no se emitió HTTP", None)
    _copiar_dns(entorno, traza)
    clase = entorno.resolver.historial[-1].clase
    if not clase.es_autorizado:
        traza.agregar(TipoTraza.CONCEPTUAL,
                      f"Sin política de destinos, la IP resuelta ({clase.value}) no se valida antes de conectar")

    # 3. Solicitud HTTP simulada (follow_redirects=False en el cliente del entorno).
    with entorno.cliente() as cliente:
        respuesta = cliente.get(proveedor.url_catalogo)
    _copiar_http(entorno, traza)
    codigo = respuesta.status_code

    # 4. Interpretación de la respuesta.
    catalogo, campos = None, ()
    if 200 <= codigo < 300:
        datos = respuesta.json()
        campos = tuple(sorted(datos))  # solo nombres de campos, nunca valores
        catalogo = Catalogo.from_dict(datos) if "productos" in datos else None
        decision, motivo = DecisionExperimental.RESPUESTA_OBTENIDA, f"HTTP {codigo} recibido"
    elif 300 <= codigo < 400:
        destino = respuesta.headers.get("location", "")
        clase_destino = clasificar_host(respuesta.next_request.url.host) if respuesta.next_request else None
        traza.agregar(TipoTraza.OBSERVADO, f"Cabecera Location: {destino}")
        traza.agregar(TipoTraza.DECISION, "Redirección no seguida (follow_redirects=False)")
        if clase_destino is not None and not clase_destino.es_autorizado:
            traza.agregar(TipoTraza.CONCEPTUAL,
                          f"Riesgo: seguirla sin revalidar enviaría la siguiente solicitud a un destino "
                          f"{clase_destino.value}, aunque el proveedor inicial era autorizado")
        decision, motivo = DecisionExperimental.REDIRECCION_NO_SEGUIDA, f"HTTP {codigo} hacia {destino}"
    elif codigo == 503:
        decision, motivo = DecisionExperimental.SERVICIO_NO_DISPONIBLE, "HTTP 503 del proveedor"
    else:
        decision, motivo = DecisionExperimental.ERROR_HTTP, f"HTTP {codigo} inesperado"
    return _cerrar(escenario, entorno, traza, decision, motivo, codigo, catalogo, campos)


def ejecutar_todos() -> list[ResultadoEscenario]:
    """Ejecuta SIM-01 a SIM-07 en orden, cada uno con su propio entorno."""
    return [ejecutar_escenario(id_escenario) for id_escenario in ESCENARIOS]


def formatear_traza(resultado: ResultadoEscenario) -> str:
    """Traza legible: una línea por paso con su tipo entre corchetes."""
    return "\n".join(f"{e.paso:>2}. [{e.tipo.value}] {e.mensaje}" for e in resultado.traza)


def _copiar_dns(entorno: EntornoExperimental, traza: _Traza) -> None:
    # Traslada a la traza los eventos reales del resolver.
    for e in entorno.resolver.historial:
        detalle = f"{e.ip} ({e.clase.value})" if e.ip else e.estado.value
        traza.agregar(TipoTraza.OBSERVADO, f"DNS simulado #{e.secuencia}: {e.nombre} → {detalle}")


def _copiar_http(entorno: EntornoExperimental, traza: _Traza) -> None:
    # Traslada a la traza los eventos reales del transporte.
    for e in entorno.transporte.historial:
        traza.agregar(TipoTraza.OBSERVADO,
                      f"HTTP simulado #{e.secuencia}: {e.metodo} {e.url} → {e.codigo} ({e.clase.value})")


def _cerrar(escenario: Escenario, entorno: EntornoExperimental, traza: _Traza,
            decision: DecisionExperimental, motivo: str, codigo: int | None,
            catalogo: Catalogo | None = None, campos: tuple[str, ...] = ()) -> ResultadoEscenario:
    """Evalúa el límite de confianza con los contadores medidos y arma el resultado."""
    contadores = entorno.contadores()
    if contadores.solicitudes_no_autorizadas:
        traza.agregar(TipoTraza.DECISION,
                      f"Límite de confianza ROTO: {contadores.solicitudes_no_autorizadas} "
                      f"solicitud(es) a destinos no autorizados")
        traza.agregar(TipoTraza.CONCEPTUAL,
                      "El servidor actuó como intermediario hacia un recurso interno que el cliente "
                      "no podría alcanzar directamente (CWE-918 / CWE-441)")
    else:
        traza.agregar(TipoTraza.DECISION, "Límite de confianza respetado: 0 solicitudes a destinos no autorizados")
    traza.agregar(TipoTraza.DECISION, f"Resultado final: {decision.value} — {motivo}")
    return ResultadoEscenario(
        id=escenario.id,
        nombre=escenario.nombre,
        descripcion_negocio=escenario.descripcion_negocio,
        decision=decision,
        motivo=motivo,
        codigo_http=codigo,
        contadores=contadores,
        eventos_dns=tuple(entorno.resolver.historial),
        eventos_http=tuple(entorno.transporte.historial),
        traza=tuple(traza.lineas),
        catalogo=catalogo,
        campos_recibidos=campos,
    )
