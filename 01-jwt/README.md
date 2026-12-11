# JWT — Enoc Rosales

## Tarea actual
Autenticación de empleados con tokens ficticios. Validar firma y claims; verificar rol por separado.

Laboratorio autorizado: https://portswigger.net/web-security/jwt

Implementar `src/secure.py`, conectar `src/demo.py` y reemplazar las seis omisiones en `tests/` con pruebas reales. Guardar análisis del paper en `papers/ANALISIS.md` y evidencias anonimizadas en `evidencias/`.

## Casos previstos
- JWT-01: Token válido y rol permitido → Aceptar
- JWT-02: Firma inválida → Rechazar
- JWT-03: Token expirado → Rechazar
- JWT-04: Emisor o audiencia incorrectos → Rechazar
- JWT-05: Rol insuficiente con token válido → Denegar acceso
- JWT-06: Algoritmo no autorizado → Rechazar

## Material inicial conservado
# JWT Attacks — Enoc Rosales

## Problemática
Identidad y permisos no deben aceptarse sin verificación criptográfica y autorización.

## Investigación
Leer [1]–[5] del README raíz. Explicar JWS, diferencia entre firma y cifrado, claims, algoritmo permitido y roles.

Completar: pregunta del paper, método, hallazgo relevante (con página/sección), limitación y relación con la solución propia.

## Código por desarrollar
Usar una biblioteca JWT mantenida. Configurar algoritmo y clave de confianza, verificar firma, expiración, emisor y audiencia; comprobar roles en el servidor. Usar claves y tokens de prueba generados localmente.

- `src/`: implementación defensiva.
- `tests/`: pruebas reproducibles con datos ficticios.
- `evidencias/`: capturas o logs sanitizados.

**Lenguaje y versión:** pendiente de decisión del equipo.  
**Dependencias:** pendiente.  
**Comando de ejecución y pruebas:** pendiente; completar al implementar.

## Casos de prueba iniciales

| ID | Escenario | Resultado esperado | Observado |
|---|---|---|---|
| JWT-01 | Token válido y rol permitido | Aceptar | Pendiente |
| JWT-02 | Firma inválida | Rechazar | Pendiente |
| JWT-03 | Token expirado | Rechazar | Pendiente |
| JWT-04 | Emisor o audiencia incorrectos | Rechazar | Pendiente |
| JWT-05 | Rol insuficiente con token válido | Denegar acceso | Pendiente |
| JWT-06 | Algoritmo no autorizado | Rechazar | Pendiente |

Registrar resultados reales en `../resultados/pruebas.csv`. Los resultados esperados no son hallazgos.

## Exposición (8 min)
1. Problema y fundamento (2 min).
2. Paper principal (1 min).
3. Demostración controlada (2 min).
4. Código y mitigación (2 min).
5. Evidencia y limitación (1 min).
