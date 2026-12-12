"""Validación estricta de JWT y autorización por permisos (laboratorio ficticio, Grupo 12).

Autenticación (validate_token): ¿el token es auténtico, vigente y emitido para nosotros?
Autorización (autorizar): ¿esa identidad puede ejecutar esta operación concreta?
"""

import re
from datetime import datetime, timedelta, timezone
from types import MappingProxyType

import jwt
from jwt.exceptions import (
    DecodeError, ExpiredSignatureError, ImmatureSignatureError, InvalidAlgorithmError,
    InvalidAudienceError, InvalidIssuerError, InvalidSignatureError, InvalidTokenError,
    MissingRequiredClaimError,
)

# --- Configuración criptográfica (definida por el servidor, nunca por el token) ---

# Clave FICTICIA de laboratorio: es pública en el repositorio y jamás debe usarse en producción.
# 76 bytes: supera el mínimo de RFC 7518 §3.2 para HS256 (32) e incluso HS512 (64).
LAB_SECRET_KEY = "LAB-ONLY::grupo12-uni::cafe-don-bigote-ficticio::no-usar-en-produccion::2026"
SECRET_KEY = LAB_SECRET_KEY  # alias conservado por compatibilidad con las pruebas oficiales
ORIGEN_CLAVE = "ficticia de laboratorio (en producción se cargaría de un gestor de secretos)"

ALGORITHM = "HS256"  # Forzamos un único algoritmo para evitar ataques de confusión
ALGORITMOS_PERMITIDOS = (ALGORITHM,)  # lista blanca del servidor (RFC 8725 §3.1)
EXPECTED_ISSUER = "cafe-don-bigote-lab"
EXPECTED_AUDIENCE = "empleados-uni"

MAX_TOKEN_BYTES = 4096  # un JWT de este laboratorio ocupa ~300 bytes
MAX_SUB_LENGTH = 64
CLAIMS_OBLIGATORIOS = ("exp", "iss", "aud", "sub", "role")
CABECERAS_PERMITIDAS = frozenset({"alg", "typ"})  # sin kid/jku/jwk/x5u/zip/crit: no se usan aquí
_SEGMENTO = re.compile(r"[A-Za-z0-9_-]*")  # alfabeto base64url sin relleno

# --- Política de autorización (solo del laboratorio; no es la configuración real de Café Don Bigote) ---

PERMISOS = (
    "consultar_inventario",
    "registrar_venta",
    "consultar_proveedores",
    "administrar_proveedores",
    "consultar_reportes_financieros",
    "administrar_usuarios",
)
MATRIZ_PERMISOS = MappingProxyType({
    "empleado": frozenset(PERMISOS[:3]),
    "admin": frozenset(PERMISOS),
})
ROLES = tuple(MATRIZ_PERMISOS)


class TokenInvalidoError(ValueError):
    """Falla de autenticación: el token no se acepta. Hereda de ValueError por compatibilidad."""

    def __init__(self, mensaje: str, codigo: str):
        super().__init__(mensaje)
        self.codigo = codigo


class AccesoDenegadoError(PermissionError):
    """Falla de autorización: identidad válida sin permiso. Hereda de PermissionError por compatibilidad."""

    def __init__(self, mensaje: str, codigo: str):
        super().__init__(mensaje)
        self.codigo = codigo


def create_token(sub="enoc-rosales", role="empleado", issuer=EXPECTED_ISSUER,
                 audience=EXPECTED_AUDIENCE, exp_minutes=15, algorithm=ALGORITHM,
                 key=None, nbf_minutes=None, extra_claims=None):
    """Genera un JWT de prueba con datos ficticios (simula el servidor de login del laboratorio)."""
    ahora = datetime.now(timezone.utc)
    payload = {
        "sub": sub,
        "iss": issuer,
        "aud": audience,
        "role": role,
        "exp": ahora + timedelta(minutes=exp_minutes),
    }
    if nbf_minutes is not None:
        payload["nbf"] = ahora + timedelta(minutes=nbf_minutes)
    payload.update(extra_claims or {})
    # Si el test pide un algoritmo no autorizado, el validador lo rechazará
    return jwt.encode(payload, LAB_SECRET_KEY if key is None else key, algorithm=algorithm)


def decode_unverified(token: str) -> dict:
    """Lee el payload SIN validar la firma: información NO CONFIABLE, solo para mostrar en la interfaz."""
    if not isinstance(token, str) or len(token.encode("utf-8")) > MAX_TOKEN_BYTES:
        return {"error": "Entrada no legible como JWT"}
    try:
        return jwt.decode(token, options={"verify_signature": False})
    except InvalidTokenError as e:
        return {"error": str(e)}


def _verificar_formato(token) -> None:
    # Controles previos a la criptografía: tipo, tamaño y forma compacta header.payload.signature.
    if not isinstance(token, str):
        raise TokenInvalidoError("La entrada debe ser texto", "tipo_entrada")
    if not token:
        raise TokenInvalidoError("Token vacío", "token_vacio")
    if len(token.encode("utf-8")) > MAX_TOKEN_BYTES:
        raise TokenInvalidoError(f"Token demasiado extenso (máximo {MAX_TOKEN_BYTES} bytes)", "tamano_excedido")
    partes = token.split(".")
    if len(partes) != 3 or not partes[0] or not partes[1] or not all(_SEGMENTO.fullmatch(p) for p in partes):
        raise TokenInvalidoError("Token malformado: se espera header.payload.signature en base64url", "malformado")


def _verificar_cabecera(token: str) -> None:
    # Compara la cabecera con la política del servidor; el algoritmo de verificación nunca sale de aquí.
    try:
        cabecera = jwt.get_unverified_header(token)
    except DecodeError:
        raise TokenInvalidoError("Token malformado: cabecera ilegible", "malformado")
    if cabecera.get("alg") not in ALGORITMOS_PERMITIDOS:
        raise TokenInvalidoError("Algoritmo no autorizado", "algoritmo")
    if set(cabecera) - CABECERAS_PERMITIDAS:
        raise TokenInvalidoError("Cabecera con parámetros no admitidos", "cabecera")
    if cabecera.get("typ", "JWT") != "JWT":
        raise TokenInvalidoError("Tipo de token no admitido", "cabecera")


def _verificar_claims(payload: dict) -> None:
    # Tipos y valores que PyJWT no conoce: identidad no vacía y rol reconocido.
    sub = payload.get("sub")
    if not isinstance(sub, str) or not sub.strip() or len(sub) > MAX_SUB_LENGTH:
        raise TokenInvalidoError("Identificador de usuario (sub) inválido", "sub_invalido")
    role = payload.get("role")
    if not isinstance(role, str) or role not in MATRIZ_PERMISOS:
        raise TokenInvalidoError("Rol desconocido en el token", "rol_desconocido")
    # Las fechas deben ser números JSON (RFC 7519 §2, NumericDate); PyJWT acepta "123" como texto.
    for claim in ("exp", "nbf", "iat"):
        valor = payload.get(claim)
        if claim in payload and (isinstance(valor, bool) or not isinstance(valor, (int, float))):
            raise TokenInvalidoError(f"El claim {claim} debe ser numérico", "claim_invalido")


def validate_token(token: str, required_role: str = None) -> dict:
    """
    Valida estrictamente el token.
    Retorna el payload si es válido, o lanza una excepción con el motivo.
    """
    # Primero la forma y la cabecera; después la firma y los claims.
    _verificar_formato(token)
    _verificar_cabecera(token)
    try:
        payload = jwt.decode(
            token,
            SECRET_KEY,
            algorithms=list(ALGORITMOS_PERMITIDOS),  # CRÍTICO: Lista blanca de algoritmos
            issuer=EXPECTED_ISSUER,
            audience=EXPECTED_AUDIENCE,
            leeway=0,
            options={
                "require": list(CLAIMS_OBLIGATORIOS),  # Claims obligatorios
                "verify_exp": True,
                "verify_nbf": True,  # nbf es opcional; si viene, debe haber llegado su momento
                "verify_iss": True,
                "verify_aud": True,
                "verify_signature": True,
            }
        )
    except ExpiredSignatureError:
        raise TokenInvalidoError("Token expirado", "expirado")
    except ImmatureSignatureError:
        raise TokenInvalidoError("Token aún no válido (nbf o iat en el futuro)", "no_vigente")
    except InvalidSignatureError:
        raise TokenInvalidoError("Firma inválida", "firma_invalida")
    except InvalidAlgorithmError:
        raise TokenInvalidoError("Algoritmo no autorizado", "algoritmo")
    except InvalidIssuerError:
        raise TokenInvalidoError("Emisor incorrecto", "emisor")
    except InvalidAudienceError:
        raise TokenInvalidoError("Audiencia incorrecta", "audiencia")
    except MissingRequiredClaimError as e:
        raise TokenInvalidoError(f"Falta un claim obligatorio: {e.claim}", "claim_ausente")
    except DecodeError:
        raise TokenInvalidoError("Token malformado o firma inválida", "malformado")
    except InvalidTokenError:
        raise TokenInvalidoError("Token inválido: claims con tipo o valor incorrecto", "claim_invalido")

    _verificar_claims(payload)

    # Validación de Rol (Separada de la firma, como pide la buena práctica)
    if required_role is not None:
        verificar_rol(payload, required_role)
    return payload


def verificar_rol(payload: dict, required_role: str) -> None:
    """Compatibilidad: un rol cumple si tiene todos los permisos del rol requerido."""
    if required_role not in MATRIZ_PERMISOS:
        raise AccesoDenegadoError(f"Rol requerido desconocido: {required_role}", "rol_requerido_desconocido")
    user_role = payload.get("role")
    if not MATRIZ_PERMISOS[required_role] <= MATRIZ_PERMISOS.get(user_role, frozenset()):
        raise AccesoDenegadoError(f"Rol insuficiente. Se requiere {required_role}, tienes {user_role}",
                                  "rol_insuficiente")


def autorizar(payload: dict, permiso: str) -> str:
    """Comprueba un permiso sobre una identidad YA autenticada; deniega por defecto ante dudas."""
    # Comprobamos los permisos del usuario con la matriz del laboratorio.
    if permiso not in PERMISOS:
        raise AccesoDenegadoError(f"Permiso desconocido: {permiso}", "permiso_desconocido")
    rol = payload.get("role") if isinstance(payload, dict) else None
    permitidos = MATRIZ_PERMISOS.get(rol) if isinstance(rol, str) else None
    if permitidos is None:
        raise AccesoDenegadoError("Rol sin permisos definidos: acceso denegado por defecto", "rol_desconocido")
    if permiso not in permitidos:
        raise AccesoDenegadoError(f"Rol insuficiente: '{rol}' no tiene el permiso '{permiso}'", "permiso_insuficiente")
    return permiso


def verificar_acceso(token: str, permiso: str) -> dict:
    """Autenticación y luego autorización, en ese orden; retorna el payload verificado."""
    payload = validate_token(token)
    autorizar(payload, permiso)
    return payload
