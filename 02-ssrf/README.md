# SSRF — Cristian Díaz

## Tarea actual
Consulta hipotética a proveedores. Usar identificadores autorizados, transporte simulado y control de redirecciones; sin solicitudes reales.

Laboratorio autorizado: https://portswigger.net/web-security/ssrf

Implementar `src/secure.py`, conectar `src/demo.py` y reemplazar las seis omisiones en `tests/` con pruebas reales. Guardar análisis del paper en `papers/ANALISIS.md` y evidencias anonimizadas en `evidencias/`.

## Casos previstos
- SSRF-01: Identificador autorizado → Aceptar
- SSRF-02: Identificador desconocido → Bloquear antes de conexión
- SSRF-03: Destino ficticio restringido → Bloquear
- SSRF-04: Redirección no permitida simulada → Bloquear
- SSRF-05: Fallo de resolución simulado → Rechazar de forma segura
- SSRF-06: Servicio legítimo tras mitigación → Aceptar

## Material inicial conservado
# SSRF — Cristian Díaz

## Problemática
Las solicitudes salientes del servidor no deben alcanzar destinos fuera de la política autorizada.

## Investigación
Leer [6]–[9] del README raíz. Explicar HTTP, DNS, límites de confianza, redirecciones, SSRF básico y ciego.

Completar: pregunta del paper, método, hallazgo relevante (con página/sección), limitación y relación con la solución propia.

## Código por desarrollar
Definir un mapa fijo de identificadores a destinos de prueba. Rechazar identificadores desconocidos antes de cualquier conexión; usar transporte simulado para verificar restricciones de red y redirecciones. Documentar cómo una red aislada y controles de egreso complementan la política. No construir un proxy abierto ni consultar redes reales.

- `src/`: implementación defensiva.
- `tests/`: pruebas reproducibles con datos ficticios.
- `evidencias/`: capturas o logs sanitizados.

**Lenguaje y versión:** pendiente de decisión del equipo.  
**Dependencias:** pendiente.  
**Comando de ejecución y pruebas:** pendiente; completar al implementar.

## Casos de prueba iniciales

| ID | Escenario | Resultado esperado | Observado |
|---|---|---|---|
| SSRF-01 | Identificador autorizado | Aceptar | Pendiente |
| SSRF-02 | Identificador desconocido | Bloquear antes de conexión | Pendiente |
| SSRF-03 | Destino ficticio restringido | Bloquear | Pendiente |
| SSRF-04 | Redirección no permitida simulada | Bloquear | Pendiente |
| SSRF-05 | Fallo de resolución simulado | Rechazar de forma segura | Pendiente |
| SSRF-06 | Servicio legítimo tras mitigación | Aceptar | Pendiente |

Registrar resultados reales en `../resultados/pruebas.csv`. Los resultados esperados no son hallazgos.

## Exposición (8 min)
1. Problema y fundamento (2 min).
2. Paper principal (1 min).
3. Demostración controlada (2 min).
4. Código y mitigación (2 min).
5. Evidencia y limitación (1 min).
