import jwt
from datetime import datetime, timedelta, timezone
from jwt.exceptions import (
    ExpiredSignatureError, InvalidAudienceError, InvalidIssuerError,
    InvalidSignatureError, InvalidAlgorithmError, DecodeError, MissingRequiredClaimError
)

# Configuración del laboratorio (Simulando Café Don Bigote)
SECRET_KEY = "cafe_don_bigote_super_secret_lab_key"
ALGORITHM = "HS256"  # Forzamos un único algoritmo para evitar ataques de confusión
EXPECTED_ISSUER = "cafe-don-bigote-lab"
EXPECTED_AUDIENCE = "empleados-uni"

def create_token(sub="enoc-rosales", role="empleado", issuer=EXPECTED_ISSUER, 
                 audience=EXPECTED_AUDIENCE, exp_minutes=15, algorithm=ALGORITHM):
    """Genera un JWT para pruebas (Simula el servidor de login)."""
    payload = {
        "sub": sub,
        "iss": issuer,
        "aud": audience,
        "role": role,
        "exp": datetime.now(timezone.utc) + timedelta(minutes=exp_minutes)
    }
    # Si el test pide un algoritmo no autorizado, PyJWT fallará aquí o al validar
    return jwt.encode(payload, SECRET_KEY, algorithm=algorithm)

def decode_unverified(token: str) -> dict:
    """Decodifica el token SIN validar firma. Útil para mostrar en la interfaz de Streamlit."""
    try:
        return jwt.decode(token, options={"verify_signature": False})
    except Exception as e:
        return {"error": str(e)}

def validate_token(token: str, required_role: str = None) -> dict:
    """
    Valida estrictamente el token.
    Retorna el payload si es válido, o lanza una excepción con el motivo.
    """
    try:
        payload = jwt.decode(
            token,
            SECRET_KEY,
            algorithms=[ALGORITHM],  # CRÍTICO: Lista blanca de algoritmos
            issuer=EXPECTED_ISSUER,
            audience=EXPECTED_AUDIENCE,
            options={
                "require": ["exp", "iss", "aud", "sub", "role"], # Claims obligatorios
                "verify_exp": True,
                "verify_iss": True,
                "verify_aud": True,
                "verify_signature": True,
            }
        )
    except ExpiredSignatureError:
        raise ValueError("Token expirado")
    except InvalidSignatureError:
        raise ValueError("Firma inválida")
    except InvalidAlgorithmError:
        raise ValueError("Algoritmo no autorizado")
    except InvalidIssuerError:
        raise ValueError("Emisor incorrecto")
    except InvalidAudienceError:
        raise ValueError("Audiencia incorrecta")
    except MissingRequiredClaimError as e:
        raise ValueError(f"Falta un claim obligatorio: {e}")
    except DecodeError:
        raise ValueError("Token malformado o firma inválida")
    except Exception as e:
        raise ValueError(f"Error desconocido: {str(e)}")

    # Validación de Rol (Separada de la firma, como pide la buena práctica)
    if required_role:
        user_role = payload.get("role")
        # Simulamos que 'admin' tiene acceso a todo, pero un 'empleado' no puede hacer acciones de admin
        if required_role == "admin" and user_role != "admin":
            raise PermissionError(f"Rol insuficiente. Se requiere {required_role}, tienes {user_role}")
            
    return payload