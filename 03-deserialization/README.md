# Deserialización — Maurizio Berdiales

## Tarea actual
Importación hipotética de productos. JSON con esquema estricto, límites y tipos explícitos; evitar deserialización nativa no confiable.

Laboratorio autorizado: https://portswigger.net/web-security/deserialization

Implementar `src/secure.py`, conectar `src/demo.py` y reemplazar las seis omisiones en `tests/` con pruebas reales. Guardar análisis del paper en `papers/ANALISIS.md` y evidencias anonimizadas en `evidencias/`.

## Casos previstos
- DES-01: Objeto con esquema válido → Aceptar
- DES-02: Campo obligatorio ausente → Rechazar
- DES-03: Campo desconocido → Rechazar
- DES-04: Tipo incorrecto → Rechazar
- DES-05: Entrada por encima del límite → Rechazar
- DES-06: Tipo de objeto arbitrario solicitado → Rechazar

## Material inicial conservado
# Insecure Deserialization — Maurizio Berdiales

## Problemática
La reconstrucción de objetos no confiables puede activar comportamientos no previstos; el esquema y los tipos deben restringirse antes de operaciones peligrosas.

## Investigación
Leer [10]–[12] del README raíz. Explicar serialización, reconstrucción, tipos, gadgets conceptuales y diferencia entre parsear datos y reconstruir objetos nativos.

Completar: pregunta del paper, método, hallazgo relevante (con página/sección), limitación y relación con la solución propia.

## Código por desarrollar
Implementar lectura de JSON a un esquema fijo, rechazar campos desconocidos, tipos incorrectos y datos excesivos, y evitar reconstrucción nativa de objetos no confiables. Contrastar conceptualmente con el modelo vulnerable o usar un laboratorio autorizado, sin ejecutar comandos del sistema.

- `src/`: implementación defensiva.
- `tests/`: pruebas reproducibles con datos ficticios.
- `evidencias/`: capturas o logs sanitizados.

**Lenguaje y versión:** Python 3.11+.
**Dependencias:** Pydantic 2, Streamlit y pytest (versiones fijadas en `requirements.txt`).
**Comando de ejecución:**
```powershell
py -3.11 -m venv .venv
.\\.venv\\Scripts\\Activate.ps1
python -m pip install -r requirements.txt
python -m streamlit run app.py
python -m pytest 03-deserialization/tests/test_modulo_3.py -v
```

## Casos de prueba iniciales

| ID | Escenario | Resultado esperado | Observado |
|---|---|---|---|
| DES-01 | Objeto con esquema válido | Aceptar | Aprobado |
| DES-02 | Campo obligatorio ausente | Rechazar | Aprobado |
| DES-03 | Campo desconocido | Rechazar | Aprobado |
| DES-04 | Tipo incorrecto | Rechazar | Aprobado |
| DES-05 | Entrada por encima del límite | Rechazar | Aprobado |
| DES-06 | Tipo de objeto arbitrario solicitado | Rechazar | Aprobado |

Registrar resultados reales en `../resultados/pruebas.csv`. Los resultados esperados no son hallazgos.

## Exposición (8 min)
1. Problema y fundamento (2 min).
2. Paper principal (1 min).
3. Demostración controlada (2 min).
4. Código y mitigación (2 min).
5. Evidencia y limitación (1 min).
