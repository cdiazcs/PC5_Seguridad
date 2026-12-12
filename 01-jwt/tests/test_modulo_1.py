import pytest
import sys
import os
from datetime import timedelta

# Asegurar que encuentra la carpeta src
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '../src')))
import secure

def test_jwt_01():
    """Token válido y rol permitido"""
    token = secure.create_token(role="empleado")
    payload = secure.validate_token(token, required_role="empleado")
    assert payload["sub"] == "enoc-rosales"
    assert payload["role"] == "empleado"

def test_jwt_02():
    """Firma inválida"""
    token = secure.create_token()
    # Alteramos el token agregando un carácter al final
    tampered_token = token + "x"
    with pytest.raises(ValueError, match="Firma inválida|malformado"):
        secure.validate_token(tampered_token)

def test_jwt_03():
    """Token expirado"""
    token = secure.create_token(exp_minutes=-5) # Expiró hace 5 min
    with pytest.raises(ValueError, match="expirado"):
        secure.validate_token(token)

def test_jwt_04():
    """Emisor o audiencia incorrectos"""
    # Token con emisor incorrecto
    token_bad_issuer = secure.create_token(issuer="atacante-malicioso")
    with pytest.raises(ValueError, match="Emisor incorrecto"):
        secure.validate_token(token_bad_issuer)
        
    # Token con audiencia incorrecta
    token_bad_audience = secure.create_token(audience="otra-app")
    with pytest.raises(ValueError, match="Audiencia incorrecta"):
        secure.validate_token(token_bad_audience)

def test_jwt_05():
    """Rol insuficiente con token válido"""
    # Creamos un token válido de empleado
    token = secure.create_token(role="empleado")
    # Intentamos hacer una acción de admin
    with pytest.raises(PermissionError, match="Rol insuficiente"):
        secure.validate_token(token, required_role="admin")

def test_jwt_06():
    """Algoritmo no autorizado"""
    # Intentamos firmar con 'none' o un alg distinto
    # PyJWT no permite firmar con 'none' fácilmente, así que forzamos un alg falso
    # o pasamos un token con cabecera alterada.
    # La forma más limpia con nuestra función es intentar generar con otro alg.
    import jwt as pyjwt
    payload = {"sub": "test", "iss": secure.EXPECTED_ISSUER, "aud": secure.EXPECTED_AUDIENCE, "role": "admin", "exp": 9999999999}
    # Firmamos con otro algoritmo (ej. HS512)
    bad_token = pyjwt.encode(payload, secure.SECRET_KEY, algorithm="HS512")
    
    with pytest.raises(ValueError, match="Algoritmo no autorizado|Firma inválida"):
        secure.validate_token(bad_token)