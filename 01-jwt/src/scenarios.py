"""Experimentos oficiales JWT-01 a JWT-06 ejecutados contra el validador real de secure.py.

Uso directo (regenera evidencias/resultados_jwt.csv y .json):
    python 01-jwt/src/scenarios.py
Todos los tokens se generan aquí con datos y la clave ficticia del laboratorio; no hay red.
"""

from __future__ import annotations

if __package__ in (None, ""):  # ejecución directa: registra src/ como paquete "jwt_lab"
    import importlib.util
    import sys
    from pathlib import Path

    if "jwt_lab" not in sys.modules:
        _spec = importlib.util.spec_from_loader("jwt_lab", loader=None, is_package=True)
        _paquete = importlib.util.module_from_spec(_spec)
        _paquete.__path__ = [str(Path(__file__).resolve().parent)]
        sys.modules["jwt_lab"] = _paquete
    __package__ = "jwt_lab"

import base64
import csv
import json
import platform
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from types import MappingProxyType
from typing import Callable

import jwt

from .secure import (
    ALGORITHM, EXPECTED_AUDIENCE, EXPECTED_ISSUER, LAB_SECRET_KEY, PERMISOS, AccesoDenegadoError, TokenInvalidoError, autorizar, create_token,
    decode_unverified, validate_token,
)

ACEPTAR, RECHAZAR, DENEGAR = "Aceptar", "Rechazar", "Denegar acceso"
DIRECTORIO_EVIDENCIAS = Path(__file__).resolve().parents[1] / "evidencias"

# Control responsable según el código de motivo que realmente devolvió el validador.
CONTROLES = MappingProxyType({
    "ok": "Firma HS256, claims y matriz de permisos superados",
    "tipo_entrada": "Validación de tipo de entrada",
    "token_vacio": "Validación de entrada no vacía",
    "tamano_excedido": "Límite de tamaño (MAX_TOKEN_BYTES)",
    "malformado": "Estructura compacta header.payload.signature",
    "cabecera": "Lista blanca de parámetros de cabecera",
    "algoritmo": "Lista blanca de algoritmos del servidor (RFC 8725 §3.1)",
    "firma_invalida": "Verificación criptográfica HMAC-SHA256 (RFC 7515)",
    "expirado": "Validación de exp (RFC 7519 §4.1.4)",
    "no_vigente": "Validación de nbf (RFC 7519 §4.1.5)",
    "emisor": "Validación de iss (RFC 8725 §3.8)",
    "audiencia": "Validación de aud (RFC 8725 §3.9)",
    "claim_ausente": "Claims obligatorios",
    "claim_invalido": "Tipos de claims",
    "sub_invalido": "Identificador de usuario (sub)",
    "rol_desconocido": "Roles reconocidos por la política",
    "permiso_desconocido": "Permisos reconocidos por la política",
    "permiso_insuficiente": "Matriz de roles y permisos (autorización)",
    "rol_insuficiente": "Matriz de roles y permisos (autorización)",
    "rol_requerido_desconocido": "Denegación por defecto ante configuración inválida",
})


class EscenarioDesconocidoError(ValueError):
    """Se pidió un experimento fuera del registro cerrado."""


def _alterar_payload(token: str, **cambios) -> str:
    # Modifica el payload de un token PROPIO del laboratorio conservando la firma original.
    cabecera, carga, firma = token.split(".")
    datos = json.loads(base64.urlsafe_b64decode(carga + "=" * (-len(carga) % 4)))
    datos.update(cambios)
    nueva = base64.urlsafe_b64encode(json.dumps(datos, separators=(",", ":")).encode()).rstrip(b"=").decode()
    return f"{cabecera}.{nueva}.{firma}"


# Clave de prueba de 64 bytes para HS512 (RFC 7518 §3.2): el rechazo se debe al algoritmo, no a la clave.
CLAVE_PRUEBA_HS512 = "LAB-ONLY::clave-de-prueba-hs512::64-bytes-minimo::grupo12-uni-2026"


@dataclass(frozen=True)
class ExperimentoJWT:
    id: str
    descripcion: str
    esperado: str
    motivo_esperado: str
    permiso: str
    generar_token: Callable[[], str]


@dataclass(frozen=True)
class ResultadoJWT:
    id: str
    descripcion: str
    esperado: str
    observado: str
    autenticado: bool
    autorizado: bool | None  # None: no se evaluó porque la autenticación falló
    motivo: str
    codigo: str
    control: str
    firma: str
    permiso: str
    cumple: bool


EXPERIMENTOS = MappingProxyType({e.id: e for e in (
    ExperimentoJWT("JWT-01", "Token válido y rol permitido", ACEPTAR, "ok", "consultar_inventario",
                   lambda: create_token(role="empleado")),
    ExperimentoJWT("JWT-02", "Firma inválida: payload alterado (rol a admin) sin volver a firmar", RECHAZAR,
                   "firma_invalida", "administrar_usuarios",
                   lambda: _alterar_payload(create_token(role="empleado"), role="admin")),
    ExperimentoJWT("JWT-03", "Token expirado", RECHAZAR, "expirado", "consultar_inventario",
                   lambda: create_token(exp_minutes=-5)),
    ExperimentoJWT("JWT-04", "Emisor incorrecto", RECHAZAR, "emisor", "consultar_inventario",
                   lambda: create_token(issuer="emisor-ajeno-ficticio")),
    ExperimentoJWT("JWT-05", "Token válido con permisos insuficientes", DENEGAR, "permiso_insuficiente",
                   "administrar_usuarios", lambda: create_token(role="empleado")),
    ExperimentoJWT("JWT-06", "Algoritmo no autorizado (HS512)", RECHAZAR, "algoritmo", "consultar_inventario",
                   lambda: create_token(algorithm="HS512", key=CLAVE_PRUEBA_HS512)),
)})


def evaluar(token, permiso: str) -> tuple[str, bool, bool | None, str, str]:
    """Ejecuta autenticación y autorización reales; devuelve (decisión, authn, authz, motivo, código)."""
    # Primero verificamos que el token sea válido y solo después revisamos el permiso.
    try:
        payload = validate_token(token)
    except TokenInvalidoError as e:
        return RECHAZAR, False, None, str(e), e.codigo
    try:
        autorizar(payload, permiso)
    except AccesoDenegadoError as e:
        return DENEGAR, True, False, str(e), e.codigo
    return ACEPTAR, True, True, f"Identidad '{payload['sub']}' ({payload['role']}) autorizada para {permiso}", "ok"


def ejecutar_experimento(exp_id: str) -> ResultadoJWT:
    if exp_id not in EXPERIMENTOS:
        raise EscenarioDesconocidoError(f"Experimento desconocido: {exp_id}")
    e = EXPERIMENTOS[exp_id]
    observado, autenticado, autorizado, motivo, codigo = evaluar(e.generar_token(), e.permiso)
    return ResultadoJWT(e.id, e.descripcion, e.esperado, observado, autenticado, autorizado, motivo, codigo,
                        CONTROLES[codigo], estado_firma(codigo), e.permiso, observado == e.esperado and codigo == e.motivo_esperado)


def ejecutar_todos() -> tuple[ResultadoJWT, ...]:
    return tuple(ejecutar_experimento(i) for i in EXPERIMENTOS)


def token_de(exp_id: str) -> str:
    """Token del experimento, para visualizar su estructura en la interfaz."""
    if exp_id not in EXPERIMENTOS:
        raise EscenarioDesconocidoError(f"Experimento desconocido: {exp_id}")
    return EXPERIMENTOS[exp_id].generar_token()


def partes(token: str) -> dict:
    """Separa header, payload y firma; header y payload decodificados son datos NO verificados."""
    try:
        cabecera = jwt.get_unverified_header(token)
    except jwt.InvalidTokenError:
        cabecera = {"error": "cabecera ilegible"}
    segmentos = token.split(".") + ["", "", ""]
    return {"header": cabecera, "payload": decode_unverified(token), "signature": segmentos[2]}


def estado_firma(codigo: str) -> str:
    """PyJWT verifica la firma antes que los claims; un rechazo previo deja la firma sin verificar."""
    if codigo == "firma_invalida":
        return "Inválida"
    if codigo in ("tipo_entrada", "token_vacio", "tamano_excedido", "malformado", "cabecera", "algoritmo"):
        return "No verificada (rechazo previo)"
    return "Válida"


def _token_sin_firma() -> str:
    # alg "none": PyJWT exige clave None; RFC 7518 §3.6 prohíbe aceptarlo por defecto.
    return jwt.encode({"sub": "enoc-rosales", "role": "admin", "iss": EXPECTED_ISSUER,
                       "aud": EXPECTED_AUDIENCE, "exp": 4102444800}, None, algorithm="none")


def _token_sin_rol() -> str:
    datos = decode_unverified(create_token())
    datos.pop("role")
    return jwt.encode(datos, LAB_SECRET_KEY, algorithm=ALGORITHM)


# Registro cerrado de tokens generados por el propio laboratorio para la sección de validación.
VARIANTES = MappingProxyType({
    "Token legítimo (empleado)": lambda: create_token(role="empleado"),
    "Token legítimo (admin)": lambda: create_token(role="admin"),
    "Payload alterado sin volver a firmar": lambda: _alterar_payload(create_token(), role="admin"),
    "Firmado con HS512": lambda: create_token(algorithm="HS512", key=CLAVE_PRUEBA_HS512),
    "Algoritmo none (sin firma)": _token_sin_firma,
    "Token expirado": lambda: create_token(exp_minutes=-5),
    "Token aún no vigente (nbf futuro)": lambda: create_token(nbf_minutes=10),
    "Emisor ajeno": lambda: create_token(issuer="emisor-ajeno-ficticio"),
    "Audiencia ajena": lambda: create_token(audience="otra-app-ficticia"),
    "Sin claim role": _token_sin_rol,
    "Rol desconocido (auditor)": lambda: create_token(role="auditor"),
    "Identificador vacío": lambda: create_token(sub=""),
    "Texto que no es JWT": lambda: "cafe-don-bigote",
    "Token vacío": lambda: "",
    "Token demasiado extenso": lambda: "a" * 5000,
})


def resumir(resultados) -> dict:
    total = len(resultados)
    cumplen = sum(r.cumple for r in resultados)
    return {
        "total": total,
        "cumplen": cumplen,
        "tasa_cumplimiento": cumplen / total if total else 0.0,
        "aceptados": sum(r.observado == ACEPTAR for r in resultados),
        "rechazados_autenticacion": sum(r.observado == RECHAZAR for r in resultados),
        "denegados_autorizacion": sum(r.observado == DENEGAR for r in resultados),
    }


def fila_csv(r: ResultadoJWT) -> dict:
    fila = asdict(r)
    fila["autorizado"] = "" if r.autorizado is None else r.autorizado
    return fila


def exportar(directorio: Path = DIRECTORIO_EVIDENCIAS) -> tuple[Path, Path]:
    # Guardamos los resultados de los seis experimentos en CSV y JSON.
    resultados = ejecutar_todos()
    momento = datetime.now(timezone.utc).isoformat(timespec="seconds")
    ruta_csv, ruta_json = directorio / "resultados_jwt.csv", directorio / "resultados_jwt.json"
    with ruta_csv.open("w", newline="", encoding="utf-8") as f:
        escritor = csv.DictWriter(f, fieldnames=list(fila_csv(resultados[0])))
        escritor.writeheader()
        escritor.writerows(fila_csv(r) for r in resultados)
    datos = {
        "generado_utc": momento,
        "entorno": {"python": platform.python_version(), "pyjwt": jwt.__version__, "algoritmo": ALGORITHM},
        "resumen": resumir(resultados),
        "experimentos": [asdict(r) for r in resultados],
    }
    ruta_json.write_text(json.dumps(datos, ensure_ascii=False, indent=2), encoding="utf-8")
    return ruta_csv, ruta_json


if not {e.permiso for e in EXPERIMENTOS.values()} <= set(PERMISOS):  # registro coherente con la política
    raise RuntimeError("Un experimento usa un permiso fuera de la política")

if __name__ == "__main__":
    for r in ejecutar_todos():
        print(f"{r.id} {'CUMPLE' if r.cumple else 'NO CUMPLE'} | esperado={r.esperado} observado={r.observado} | {r.motivo}")
    print(*exportar(), sep="\n")
