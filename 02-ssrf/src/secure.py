"""Política defensiva SSRF para consultar catálogos de proveedores de café.

Controles: allowlist de identificadores, destino fijo del servidor, una sola resolución DNS validada,
pinning modelado, redirecciones rechazadas y respuesta validada. El pinning es del modelo simulado:
MockTransport no abre sockets ni hace TLS.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from types import MappingProxyType

import httpx

from .mock_dns import (
    HOST_FALLO_DNS,
    HOST_NO_DISPONIBLE,
    HOST_PROVEEDOR_A,
    HOST_PROVEEDOR_B,
    HOST_REDIRECCION,
)
from .mock_services import EXTENSION_RESOLUCION, EntornoExperimental
from .models import (
    Catalogo,
    ControlSeguridad,
    DecisionSegura,
    ErrorResolucion,
    ErrorTransporte,
    EtapaSegura,
    EventoTraza,
    ResolucionValidada,
    ResultadoResolucion,
    ResultadoSeguro,
    TipoTraza,
)

ESQUEMAS_PERMITIDOS = frozenset({"https"})
PUERTOS_PERMITIDOS = frozenset({443})

# Rangos que nunca se contactan aunque el modelo los clasifique bien.
RANGOS_PROHIBIDOS = tuple(
    ipaddress.ip_network(red)
    for red in (
        "0.0.0.0/8", "10.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
        "192.168.0.0/16", "::/128", "::1/128", "fc00::/7", "fe80::/10",
        "64:ff9b::/96", "64:ff9b:1::/48",  # NAT64 traduce a IPv4 internas
        "100.64.0.0/10", "224.0.0.0/4", "240.0.0.0/4",  # espacio compartido, multicast, reservado y broadcast
        "fec0::/10", "ff00::/8",  # site-local antiguo y multicast IPv6
    )
)

MAX_RESPUESTA_BYTES = 64 * 1024  # un catálogo real del laboratorio ocupa menos de 1 KB


@dataclass(frozen=True)
class DestinoConfiable:
    """Destino fijado por el servidor: el usuario solo elige el identificador."""

    proveedor_id: str
    host: str
    ruta: str = "/catalogo"
    esquema: str = "https"
    puerto: int = 443

    @property
    def url(self) -> str:
        return f"{self.esquema}://{self.host}{self.ruta}"


# Allowlist de proveedores: el usuario elige el identificador y el servidor fija el destino.
POLITICA_PROVEEDORES: MappingProxyType[str, DestinoConfiable] = MappingProxyType({
    d.proveedor_id: d
    for d in (
        DestinoConfiable("PRV-A", HOST_PROVEEDOR_A),      # café pergamino
        DestinoConfiable("PRV-B", HOST_PROVEEDOR_B),      # café verde
        DestinoConfiable("PRV-C", HOST_REDIRECCION),      # autorizado, pero responde 302
        DestinoConfiable("PRV-M", HOST_NO_DISPONIBLE),    # autorizado, en mantenimiento
        DestinoConfiable("PRV-D", HOST_FALLO_DNS),        # autorizado, DNS inestable
    )
})

MENSAJES_USUARIO = MappingProxyType({
    DecisionSegura.ACEPTADA: "Catálogo obtenido.",
    DecisionSegura.IDENTIFICADOR_NO_AUTORIZADO: "Proveedor no disponible para consulta.",
    DecisionSegura.CONFIGURACION_INVALIDA: "No se pudo completar la consulta.",
    DecisionSegura.RESOLUCION_RESTRINGIDA: "No se pudo completar la consulta.",
    DecisionSegura.FALLO_DNS: "El proveedor no está disponible en este momento.",
    DecisionSegura.REDIRECCION_BLOQUEADA: "No se pudo completar la consulta.",
    DecisionSegura.SERVICIO_NO_DISPONIBLE: "El proveedor no está disponible en este momento.",
    DecisionSegura.RESPUESTA_INESPERADA: "No se pudo completar la consulta.",
})


def validar_identificador(proveedor_id: object,
                          politica: MappingProxyType[str, DestinoConfiable] = POLITICA_PROVEEDORES,
                          ) -> DestinoConfiable | None:
    """Coincidencia exacta con la allowlist; URLs, tipos raros o espacios no coinciden."""
    # Buscamos el proveedor registrado; cualquier otra cosa no coincide.
    if not isinstance(proveedor_id, str):
        return None
    return politica.get(proveedor_id)


def validar_configuracion(destino: DestinoConfiable) -> str | None:
    """Devuelve el motivo si el destino configurado no es seguro; None si es válido."""
    if destino.esquema not in ESQUEMAS_PERMITIDOS:
        return f"esquema no permitido: {destino.esquema}"
    if destino.puerto not in PUERTOS_PERMITIDOS:
        return f"puerto no permitido: {destino.puerto}"
    host = destino.host
    if not host or host != host.lower() or any(c in host for c in "@:/\\?# "):
        return "host con caracteres no permitidos"
    try:
        ipaddress.ip_address(host)
        return "se exige nombre de host, no IP literal"
    except ValueError:
        pass
    if not destino.ruta.startswith("/") or ".." in destino.ruta or any(c in destino.ruta for c in "?#@\\"):
        return "ruta no permitida"
    url = httpx.URL(destino.url)  # el parser debe leer exactamente lo configurado
    if (url.scheme, url.host, url.port or 443, url.path, url.userinfo) != (
            destino.esquema, host, destino.puerto, destino.ruta, b""):
        return "el parser interpreta un destino distinto al configurado"
    return None


def ip_en_rango_prohibido(ip: str) -> bool:
    """True si la IP cae en un rango prohibido; una IP mal formada también se rechaza."""
    try:
        direccion = ipaddress.ip_address(ip)
    except ValueError:
        return True
    # ::ffff:a.b.c.d y 6to4 llevan una IPv4 dentro; revisamos ambas formas.
    embebida = getattr(direccion, "ipv4_mapped", None) or getattr(direccion, "sixtofour", None)
    return any(d in red for d in (direccion, embebida) if d is not None for red in RANGOS_PROHIBIDOS)


def validar_resolucion(destino: DestinoConfiable,
                       resultado: ResultadoResolucion) -> tuple[ControlSeguridad, str] | None:
    """Comprueba identidad, clasificación del modelo y rango de la IP resuelta."""
    # Validamos la dirección antes de permitir cualquier conexión.
    if resultado.nombre != destino.host:
        return ControlSeguridad.CLASIFICACION_DESTINO, "la resolución no corresponde al host configurado"
    if not resultado.clase.es_autorizado:
        return ControlSeguridad.CLASIFICACION_DESTINO, f"destino resuelto clasificado como {resultado.clase.value}"
    if ip_en_rango_prohibido(resultado.ip):
        return ControlSeguridad.RANGO_IP, f"IP resuelta {resultado.ip} en rango prohibido"
    return None


class _Registro:
    """Acumula traza ordenada y etapas superadas de una consulta."""

    def __init__(self) -> None:
        self.traza: list[EventoTraza] = []
        self.etapas: list[EtapaSegura] = []

    def anotar(self, tipo: TipoTraza, mensaje: str) -> None:
        self.traza.append(EventoTraza(len(self.traza) + 1, tipo, mensaje))

    def superar(self, etapa: EtapaSegura) -> None:
        self.etapas.append(etapa)
        self.anotar(TipoTraza.DECISION, f"Etapa superada: {etapa.value}")


def consultar_proveedor_seguro(
    proveedor_id: object,
    entorno: EntornoExperimental | None = None,
    politica: MappingProxyType[str, DestinoConfiable] = POLITICA_PROVEEDORES,
    etiqueta: str = "SEGURO",
) -> ResultadoSeguro:
    """Consulta el catálogo de un proveedor aplicando la política; nunca lanza ante entradas hostiles."""
    entorno = entorno or EntornoExperimental()
    entorno.iniciar(etiqueta)  # 1. contadores e historiales a cero
    reg = _Registro()
    texto_id = str(proveedor_id)[:80]
    reg.anotar(TipoTraza.DECISION, f"Consulta segura iniciada para {texto_id!r}")

    def cerrar(decision: DecisionSegura, control: ControlSeguridad, motivo: str,
               codigo: int | None = None, resolucion: ResolucionValidada | None = None,
               catalogo: Catalogo | None = None) -> ResultadoSeguro:
        reg.anotar(TipoTraza.DECISION, f"Resultado final: {decision.value} (control: {control.value}) — {motivo}")
        return ResultadoSeguro(
            etiqueta=etiqueta, proveedor_id=texto_id, decision=decision, control=control,
            motivo=motivo, mensaje_usuario=MENSAJES_USUARIO[decision], codigo_http=codigo,
            contadores=entorno.contadores(), etapas=tuple(reg.etapas),
            eventos_dns=tuple(entorno.resolver.historial), eventos_http=tuple(entorno.transporte.historial),
            traza=tuple(reg.traza), resolucion=resolucion, catalogo=catalogo,
        )

    # 2-3. Identificador en la allowlist y destino fijo del servidor.
    destino = validar_identificador(proveedor_id, politica)
    if destino is None:
        return cerrar(DecisionSegura.IDENTIFICADOR_NO_AUTORIZADO, ControlSeguridad.ALLOWLIST_IDENTIFICADORES,
                      "identificador fuera de la allowlist; no se resuelve ni se conecta")
    reg.superar(EtapaSegura.IDENTIFICADOR_REGISTRADO)

    # 4. Destino configurado y esquema permitido.
    problema = validar_configuracion(destino)
    if problema:
        return cerrar(DecisionSegura.CONFIGURACION_INVALIDA, ControlSeguridad.VALIDACION_CONFIGURACION, problema)
    reg.superar(EtapaSegura.DESTINO_AUTORIZADO)

    # 5. Única resolución DNS simulada (fail-closed si falla).
    try:
        resultado = entorno.resolver.resolver(destino.host)
    except ErrorResolucion as error:
        _copiar_dns(entorno, reg)
        return cerrar(DecisionSegura.FALLO_DNS, ControlSeguridad.FAIL_CLOSED_DNS,
                      f"resolución fallida ({type(error).__name__}); no se emite HTTP")
    _copiar_dns(entorno, reg)

    # 6. Identidad, clasificación y rango de la IP resuelta.
    rechazo = validar_resolucion(destino, resultado)
    if rechazo:
        control, motivo = rechazo
        reg.anotar(TipoTraza.CONCEPTUAL, "Conectar aquí rompería el límite de confianza (SIM-03 sin política)")
        return cerrar(DecisionSegura.RESOLUCION_RESTRINGIDA, control, f"{motivo}; no se emite HTTP")
    resolucion = ResolucionValidada(destino.proveedor_id, resultado.nombre, resultado.ip,
                                    entorno.resolver.historial[-1].secuencia)
    reg.superar(EtapaSegura.RESOLUCION_VALIDADA)

    # 7-8. Solicitud asociada a la resolución validada; sin redirecciones automáticas.
    try:
        with entorno.cliente() as cliente:
            respuesta = cliente.get(destino.url, extensions={EXTENSION_RESOLUCION: resolucion})
    except ErrorTransporte as error:
        return cerrar(DecisionSegura.RESPUESTA_INESPERADA, ControlSeguridad.PINNING_MODELADO,
                      f"el transporte rechazó la solicitud ({type(error).__name__})", resolucion=resolucion)
    except httpx.HTTPError as error:  # timeout o conexión fallida: cerramos sin reintentar
        return cerrar(DecisionSegura.SERVICIO_NO_DISPONIBLE, ControlSeguridad.FAIL_CLOSED_TRANSPORTE,
                      f"fallo del transporte ({type(error).__name__}); sin reintentos", resolucion=resolucion)
    _copiar_http(entorno, reg)
    evento = entorno.transporte.historial[-1]
    if evento.ip_fijada != resolucion.ip or evento.host != resolucion.host:
        return cerrar(DecisionSegura.RESPUESTA_INESPERADA, ControlSeguridad.PINNING_MODELADO,
                      "la solicitud no quedó asociada a la resolución validada", evento.codigo, resolucion)
    reg.superar(EtapaSegura.COMUNICACION_PERMITIDA)

    # 9. Interpretación de la respuesta.
    codigo = respuesta.status_code
    # Evitamos seguir redirecciones: el nuevo destino no fue validado.
    if 300 <= codigo < 400:
        reg.anotar(TipoTraza.CONCEPTUAL, "Seguir la redirección cambiaría el destino ya validado (H7/H11 del paper)")
        return cerrar(DecisionSegura.REDIRECCION_BLOQUEADA, ControlSeguridad.CONTROL_REDIRECCIONES,
                      f"HTTP {codigo} recibido; redirección rechazada sin resolver ni solicitar su destino",
                      codigo, resolucion)
    if codigo >= 500:
        return cerrar(DecisionSegura.SERVICIO_NO_DISPONIBLE, ControlSeguridad.VALIDACION_RESPUESTA,
                      f"HTTP {codigo} del proveedor", codigo, resolucion)
    if codigo != 200:
        return cerrar(DecisionSegura.RESPUESTA_INESPERADA, ControlSeguridad.VALIDACION_RESPUESTA,
                      f"HTTP {codigo} no esperado", codigo, resolucion)
    # Una respuesta enorme se descarta antes de interpretarla.
    if len(respuesta.content) > MAX_RESPUESTA_BYTES:
        return cerrar(DecisionSegura.RESPUESTA_INESPERADA, ControlSeguridad.VALIDACION_RESPUESTA,
                      f"respuesta de más de {MAX_RESPUESTA_BYTES} bytes", codigo, resolucion)
    try:
        catalogo = Catalogo.from_dict(respuesta.json())
    except (ValueError, KeyError, TypeError):
        return cerrar(DecisionSegura.RESPUESTA_INESPERADA, ControlSeguridad.VALIDACION_RESPUESTA,
                      "el cuerpo no es un catálogo válido", codigo, resolucion)
    if catalogo.proveedor_id != destino.proveedor_id:
        return cerrar(DecisionSegura.RESPUESTA_INESPERADA, ControlSeguridad.VALIDACION_RESPUESTA,
                      "el catálogo pertenece a otro proveedor", codigo, resolucion)
    reg.superar(EtapaSegura.RESPUESTA_VALIDA)

    # 10. Decisión final.
    return cerrar(DecisionSegura.ACEPTADA, ControlSeguridad.VALIDACION_RESPUESTA,
                  f"catálogo de {destino.proveedor_id} validado", codigo, resolucion, catalogo)


def _copiar_dns(entorno: EntornoExperimental, reg: _Registro) -> None:
    # Eventos realmente registrados por el resolver.
    for e in entorno.resolver.historial:
        detalle = f"{e.ip} ({e.clase.value})" if e.ip else e.estado.value
        reg.anotar(TipoTraza.OBSERVADO, f"DNS simulado #{e.secuencia}: {e.nombre} → {detalle}")


def _copiar_http(entorno: EntornoExperimental, reg: _Registro) -> None:
    # Eventos realmente registrados por el transporte.
    for e in entorno.transporte.historial:
        reg.anotar(TipoTraza.OBSERVADO,
                   f"HTTP simulado #{e.secuencia}: {e.metodo} {e.url} → {e.codigo} "
                   f"({e.clase.value}, ip_fijada={e.ip_fijada})")
