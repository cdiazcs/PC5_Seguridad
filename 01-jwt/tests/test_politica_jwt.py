"""Pruebas complementarias de la política JWT. Las seis oficiales siguen en test_modulo_1.py."""

import csv
import json
import time

import jwt as pyjwt
import pytest

from jwt_lab import scenarios as sc
from jwt_lab import secure
from jwt_lab.secure import AccesoDenegadoError, TokenInvalidoError

AHORA = int(time.time())
BASE = {"sub": "enoc-rosales", "role": "empleado", "iss": secure.EXPECTED_ISSUER,
        "aud": secure.EXPECTED_AUDIENCE, "exp": AHORA + 600}


def firmar(claims=None, headers=None, quitar=(), **extra):
    datos = {**BASE, **(claims or {}), **extra}
    for clave in quitar:
        datos.pop(clave)
    return pyjwt.encode(datos, secure.LAB_SECRET_KEY, algorithm="HS256", headers=headers)


def codigo_de(token, **kwargs):
    with pytest.raises(TokenInvalidoError) as info:
        secure.validate_token(token, **kwargs)
    return info.value.codigo


# --- 1 a 4: entrada, tamaño y estructura ---

def test_01_token_vacio():
    assert codigo_de("") == "token_vacio"


@pytest.mark.parametrize("entrada", [None, 123, b"a.b.c", ["a", "b", "c"]])
def test_02_entrada_que_no_es_texto(entrada):
    assert codigo_de(entrada) == "tipo_entrada"


def test_03_entrada_demasiado_extensa():
    assert codigo_de("a" * (secure.MAX_TOKEN_BYTES + 1)) == "tamano_excedido"
    relleno = "x" * (secure.MAX_TOKEN_BYTES - 400)  # token firmado pero sobredimensionado
    assert codigo_de(firmar(extra_relleno=relleno * 2)) == "tamano_excedido"


@pytest.mark.parametrize("token", [
    "cafe-don-bigote", "a.b", "a.b.c.d", ".b.c", "a..c", "a$.b.c",
    '{"protected":"x","payload":"y","signature":"z"}',  # JWS en formato JSON (paper, p. 9 y p. 13)
])
def test_04_token_malformado(token):
    assert codigo_de(token) == "malformado"


# --- 5 a 9: claims, roles y permisos desconocidos ---

@pytest.mark.parametrize("claim", secure.CLAIMS_OBLIGATORIOS)
def test_05_claim_obligatorio_ausente(claim):
    with pytest.raises(TokenInvalidoError, match=f"Falta un claim obligatorio: {claim}") as info:
        secure.validate_token(firmar(quitar=(claim,)))
    assert info.value.codigo == "claim_ausente"


@pytest.mark.parametrize(("sub", "codigo"), [
    ("", "sub_invalido"), ("   ", "sub_invalido"), ("x" * (secure.MAX_SUB_LENGTH + 1), "sub_invalido"),
    (42, "claim_invalido"),
])
def test_06_identificador_de_usuario_invalido(sub, codigo):
    assert codigo_de(firmar(sub=sub)) == codigo


@pytest.mark.parametrize("rol", ["superadmin", "Admin", "", ["admin"]])
def test_07_rol_desconocido_se_rechaza_aunque_la_firma_sea_valida(rol):
    assert codigo_de(firmar(role=rol)) == "rol_desconocido"
    assert codigo_de(firmar(role=None)) == "claim_ausente"  # PyJWT trata null como claim ausente


@pytest.mark.parametrize("requerido", ["gerente", "", "ADMIN"])
def test_08_rol_requerido_desconocido_deniega_por_defecto(requerido):
    # El validador original concedía acceso a un empleado con required_role="gerente".
    with pytest.raises(AccesoDenegadoError) as info:
        secure.validate_token(secure.create_token(role="admin"), required_role=requerido)
    assert info.value.codigo == "rol_requerido_desconocido"


@pytest.mark.parametrize("permiso", ["exportar_base_de_datos", "", "Consultar_Inventario", None])
def test_09_permiso_desconocido(permiso):
    payload = secure.validate_token(secure.create_token(role="admin"))
    with pytest.raises(AccesoDenegadoError) as info:
        secure.autorizar(payload, permiso)
    assert info.value.codigo == "permiso_desconocido"


# --- 10 a 12: matriz de permisos ---

EMPLEADO = ("consultar_inventario", "registrar_venta", "consultar_proveedores")
SOLO_ADMIN = ("administrar_proveedores", "consultar_reportes_financieros", "administrar_usuarios")


@pytest.mark.parametrize("permiso", EMPLEADO)
def test_10_permiso_legitimo_de_empleado(permiso):
    assert secure.verificar_acceso(secure.create_token(role="empleado"), permiso)["role"] == "empleado"


@pytest.mark.parametrize("permiso", SOLO_ADMIN)
def test_11_permiso_administrativo_rechazado_para_empleado(permiso):
    with pytest.raises(AccesoDenegadoError, match="Rol insuficiente") as info:
        secure.verificar_acceso(secure.create_token(role="empleado"), permiso)
    assert info.value.codigo == "permiso_insuficiente"


@pytest.mark.parametrize("permiso", EMPLEADO + SOLO_ADMIN)
def test_12_admin_tiene_los_seis_permisos(permiso):
    assert secure.verificar_acceso(secure.create_token(role="admin"), permiso)["role"] == "admin"


def test_matriz_cerrada_y_compatibilidad_de_roles():
    assert set(secure.MATRIZ_PERMISOS) == {"empleado", "admin"}
    assert secure.MATRIZ_PERMISOS["empleado"] == frozenset(EMPLEADO)
    assert secure.MATRIZ_PERMISOS["admin"] == frozenset(EMPLEADO + SOLO_ADMIN)
    with pytest.raises(TypeError):
        secure.MATRIZ_PERMISOS["auditor"] = frozenset()  # inmutable en tiempo de ejecución
    assert secure.validate_token(secure.create_token(role="admin"), required_role="empleado")["role"] == "admin"
    payload_manipulado = {"sub": "x", "role": "superadmin"}  # autorizar sin autenticar también deniega
    with pytest.raises(AccesoDenegadoError):
        secure.autorizar(payload_manipulado, "consultar_inventario")


# --- 13 a 16: emisor, audiencia, tiempo y algoritmo ---

@pytest.mark.parametrize("iss", ["emisor-ajeno", "CAFE-DON-BIGOTE-LAB", ""])
def test_13_emisor_incorrecto(iss):
    assert codigo_de(firmar(iss=iss)) == "emisor"


def test_14_audiencia_incorrecta():
    assert codigo_de(firmar(aud="otra-app")) == "audiencia"
    assert codigo_de(firmar(aud=["otra-app"])) == "audiencia"
    # RFC 7519 §4.1.3: una lista se acepta si nos identifica.
    assert secure.validate_token(firmar(aud=["otra-app", secure.EXPECTED_AUDIENCE]))["sub"] == "enoc-rosales"


def test_15_expiracion_y_nbf():
    assert codigo_de(firmar(exp=AHORA - 1)) == "expirado"  # leeway=0: sin tolerancia
    assert codigo_de(firmar(nbf=AHORA + 600)) == "no_vigente"
    assert secure.validate_token(firmar(nbf=AHORA - 60))["role"] == "empleado"  # nbf ya cumplido


@pytest.mark.parametrize("claims", [{"exp": str(AHORA + 600)}, {"iat": str(AHORA)}, {"nbf": str(AHORA - 60)}])
def test_15b_fechas_como_texto_se_rechazan(claims):
    # PyJWT convierte "123" en número; RFC 7519 exige NumericDate.
    assert codigo_de(firmar(claims)) == "claim_invalido"


@pytest.mark.parametrize(("alg", "clave"), [
    ("HS512", sc.CLAVE_PRUEBA_HS512), ("HS384", sc.CLAVE_PRUEBA_HS512), ("none", None),
])
def test_16_algoritmo_rechazado(alg, clave):
    token = pyjwt.encode(BASE, clave, algorithm=alg)
    assert codigo_de(token) == "algoritmo"


@pytest.mark.parametrize("cabecera", [{"jku": "http://ficticio.invalid/k"}, {"kid": "../../clave"},
                                      {"zip": "DEF"}, {"typ": "at+jwt"}])
def test_16b_cabecera_con_parametros_no_admitidos(cabecera):
    assert codigo_de(firmar(headers=cabecera)) == "cabecera"


def test_16c_cabecera_con_alg_falsificado_no_elige_el_algoritmo():
    # Cabecera dice HS512 pero firma es HS256: el servidor no obedece al token.
    cab, carga, firma = firmar().split(".")
    falsa = pyjwt.utils.base64url_encode(b'{"alg":"HS512","typ":"JWT"}').decode()
    assert codigo_de(f"{falsa}.{carga}.{firma}") == "algoritmo"


# --- 17: lectura no verificada frente a autenticación ---

def test_17_lectura_no_verificada_no_autentica():
    alterado = sc.VARIANTES["Payload alterado sin volver a firmar"]()
    assert secure.decode_unverified(alterado)["role"] == "admin"  # se puede LEER lo que el atacante escribió
    assert codigo_de(alterado) == "firma_invalida"  # pero no se acepta
    assert "error" in secure.decode_unverified(None) and "error" in secure.decode_unverified("x" * 10_000)


# --- 18 a 20: escenarios oficiales ---

def test_18_seis_escenarios_oficiales():
    resultados = sc.ejecutar_todos()
    assert [r.id for r in resultados] == [f"JWT-0{i}" for i in range(1, 7)]
    assert all(r.cumple for r in resultados), [(r.id, r.motivo) for r in resultados if not r.cumple]
    assert [r.observado for r in resultados] == [sc.ACEPTAR, sc.RECHAZAR, sc.RECHAZAR, sc.RECHAZAR,
                                                 sc.DENEGAR, sc.RECHAZAR]
    with pytest.raises(sc.EscenarioDesconocidoError):
        sc.ejecutar_experimento("JWT-07")


def test_19_resultados_provienen_del_validador_real(monkeypatch):
    for r in sc.ejecutar_todos():
        assert r.autenticado == (r.observado != sc.RECHAZAR)
        assert r.autorizado == {sc.ACEPTAR: True, sc.DENEGAR: False, sc.RECHAZAR: None}[r.observado]
        assert r.control == sc.CONTROLES[r.codigo]
    # Un validador roto que acepta todo debe hacer fallar el cumplimiento: no hay resultados fijos.
    monkeypatch.setattr(sc, "validate_token", lambda token: {"sub": "x", "role": "admin"})
    rotos = sc.ejecutar_todos()
    assert [r.id for r in rotos if not r.cumple] == ["JWT-02", "JWT-03", "JWT-04", "JWT-05", "JWT-06"]


def test_19b_variantes_rechazadas_por_el_control_correcto():
    esperado = {"Token legítimo (empleado)": "ok", "Token legítimo (admin)": "ok",
                "Payload alterado sin volver a firmar": "firma_invalida", "Firmado con HS512": "algoritmo",
                "Algoritmo none (sin firma)": "algoritmo", "Token expirado": "expirado",
                "Token aún no vigente (nbf futuro)": "no_vigente", "Emisor ajeno": "emisor",
                "Audiencia ajena": "audiencia", "Sin claim role": "claim_ausente",
                "Rol desconocido (auditor)": "rol_desconocido", "Identificador vacío": "sub_invalido",
                "Texto que no es JWT": "malformado", "Token vacío": "token_vacio",
                "Token demasiado extenso": "tamano_excedido"}
    assert {n: sc.evaluar(f(), "consultar_inventario")[4] for n, f in sc.VARIANTES.items()} == esperado


def test_19c_exportacion_coherente(tmp_path):
    ruta_csv, ruta_json = sc.exportar(tmp_path)
    filas = list(csv.DictReader(ruta_csv.open(encoding="utf-8")))
    datos = json.loads(ruta_json.read_text(encoding="utf-8"))
    assert [f["id"] for f in filas] == list(sc.EXPERIMENTOS)
    assert datos["resumen"]["cumplen"] == sum(f["cumple"] == "True" for f in filas) == 6
    assert datos["entorno"]["algoritmo"] == "HS256"


def test_20_sin_conexiones_externas(red_bloqueada):
    sc.ejecutar_todos()
    for generar in sc.VARIANTES.values():
        sc.evaluar(generar(), "consultar_inventario")
    assert red_bloqueada == []  # la lógica JWT no abre ni un socket, ni siquiera a loopback
    with pytest.raises(RuntimeError, match="red real bloqueado"):
        import socket
        socket.getaddrinfo("cafe-don-bigote.vercel.app", 443)


def test_mensajes_controlados_sin_detalles_internos():
    for generar in sc.VARIANTES.values():
        _, _, _, motivo, _ = sc.evaluar(generar(), "consultar_inventario")
        assert "Error desconocido" not in motivo and "Traceback" not in motivo


def test_sin_advertencia_de_longitud_de_clave():
    import warnings
    with warnings.catch_warnings():
        warnings.simplefilter("error", pyjwt.warnings.InsecureKeyLengthWarning)
        sc.ejecutar_todos()
        pyjwt.encode(BASE, secure.SECRET_KEY, algorithm="HS512")  # mismo uso que test_jwt_06
