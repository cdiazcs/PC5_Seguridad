"""Fase VI: funciones puras que preparan datos para la interfaz (sin Streamlit).

Separadas de demo.py para poder probarlas sin el runtime de Streamlit. No contienen
política de seguridad: solo leen resultados producidos por experiments.py, secure.py y scenarios.py.
"""

from __future__ import annotations

import inspect
import re
from datetime import datetime
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any, Callable

from .experiments import (
    DIRECTORIO_EVIDENCIAS,
    Comparacion,
    ResultadoExperimento,
    comparar_con_fase_iii,
    ejecutar_todos,
    exportar_csv,
    exportar_json,
    resumir,
)
from .models import (
    Catalogo,
    ControlSeguridad,
    DecisionSegura,
    EstadoResolucion,
    EtapaSegura,
    EventoTraza,
    ResultadoSeguro,
)

# Etapas visuales de consultar_proveedor_seguro: (nombre, controles que pueden rechazar en ella).
ETAPAS_VISUALES: tuple[tuple[str, frozenset[ControlSeguridad]], ...] = (
    ("Validación del identificador", frozenset({ControlSeguridad.ALLOWLIST_IDENTIFICADORES})),
    ("Validación del destino configurado", frozenset({ControlSeguridad.VALIDACION_CONFIGURACION})),
    ("Resolución DNS simulada", frozenset({ControlSeguridad.FAIL_CLOSED_DNS})),
    ("Validación de la resolución", frozenset({ControlSeguridad.CLASIFICACION_DESTINO, ControlSeguridad.RANGO_IP})),
    ("Pinning modelado", frozenset({ControlSeguridad.PINNING_MODELADO})),
    ("Comunicación HTTP simulada", frozenset({ControlSeguridad.FAIL_CLOSED_TRANSPORTE})),
    ("Control de redirecciones", frozenset({ControlSeguridad.CONTROL_REDIRECCIONES})),
    ("Validación de respuesta", frozenset({ControlSeguridad.VALIDACION_RESPUESTA})),
)

COMPLETADA, RECHAZO, NO_EJECUTADA = "completada", "rechazo", "no_ejecutada"


def _superadas(r: ResultadoSeguro) -> list[bool]:
    # Qué etapas visuales ocurrieron de verdad, deducido de etapas, eventos y decisión.
    etapas = set(r.etapas)
    dns_ok = any(e.estado is EstadoResolucion.RESUELTO for e in r.eventos_dns)
    comunicacion = EtapaSegura.COMUNICACION_PERMITIDA in etapas
    return [
        EtapaSegura.IDENTIFICADOR_REGISTRADO in etapas,
        EtapaSegura.DESTINO_AUTORIZADO in etapas,
        dns_ok,
        EtapaSegura.RESOLUCION_VALIDADA in etapas,
        comunicacion and all(e.ip_fijada == r.resolucion.ip for e in r.eventos_http),
        comunicacion,
        comunicacion and r.decision is not DecisionSegura.REDIRECCION_BLOQUEADA,
        EtapaSegura.RESPUESTA_VALIDA in etapas,
    ]


def estado_etapas(r: ResultadoSeguro) -> list[tuple[str, str]]:
    """Cada etapa visual como completada, la que rechazó, o no ejecutada."""
    estados, rechazo_asignado = [], False
    for (nombre, controles), ocurrio in zip(ETAPAS_VISUALES, _superadas(r)):
        if ocurrio:
            estados.append((nombre, COMPLETADA))
        elif not rechazo_asignado and not r.aceptada and r.control in controles:
            estados.append((nombre, RECHAZO))
            rechazo_asignado = True
        else:
            estados.append((nombre, NO_EJECUTADA))
    return estados


def tipo_resultado(r: ResultadoSeguro) -> str:
    """Distingue aceptación, bloqueo de seguridad y fallo operativo."""
    if r.aceptada:
        return "Aceptación"
    if r.decision in (DecisionSegura.FALLO_DNS, DecisionSegura.SERVICIO_NO_DISPONIBLE):
        return "Fallo operativo"
    return "Bloqueo de seguridad"


def filas_catalogo(catalogo: Catalogo | None) -> list[dict[str, Any]]:
    """Productos del catálogo real con formato monetario peruano; vacío si no hay catálogo."""
    if catalogo is None:
        return []
    return [
        {
            "Producto": p.nombre,
            "Tipo de café": p.tipo_cafe.value,
            "Precio por kg": f"S/ {p.precio_kg_soles:,.2f}",
            "Stock disponible (kg)": p.stock_kg,
        }
        for p in catalogo.productos
    ]


def filas_traza(traza: tuple[EventoTraza, ...]) -> list[dict[str, Any]]:
    return [{"Paso": e.paso, "Tipo": e.tipo.value, "Evento": e.mensaje} for e in traza]


def filas_verificaciones(r: ResultadoExperimento) -> list[dict[str, Any]]:
    return [
        {"Criterio": v.criterio, "Esperado": str(v.esperado), "Observado": str(v.observado),
         "Cumple": "✅ Sí" if v.cumple else "❌ No"}
        for v in r.verificaciones
    ]


def exportar_bytes(resultados: tuple[ResultadoExperimento, ...], resumen: Any,
                   comparaciones: tuple[Comparacion, ...]) -> tuple[bytes, bytes]:
    """Reutiliza exportar_csv/exportar_json en un directorio temporal que se borra al terminar."""
    with TemporaryDirectory() as tmp:
        csv_ruta = exportar_csv(resultados, Path(tmp) / "resultados_ssrf.csv")
        json_ruta = exportar_json(resultados, resumen, comparaciones, Path(tmp) / "resultados_ssrf.json")
        return csv_ruta.read_bytes(), json_ruta.read_bytes()


def ejecutar_lote() -> dict[str, Any]:
    """Ejecuta los seis experimentos y la comparación una sola vez y prepara las descargas."""
    resultados, comparaciones = ejecutar_todos(), comparar_con_fase_iii()
    resumen = resumir(resultados, comparaciones)
    csv_bytes, json_bytes = exportar_bytes(resultados, resumen, comparaciones)
    return {
        "resultados": resultados,
        "comparaciones": comparaciones,
        "resumen": resumen,
        "csv": csv_bytes,
        "json": json_bytes,
        "momento": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    }


def comparacion_prv_x(comparaciones: tuple[Comparacion, ...]) -> Comparacion:
    return next(c for c in comparaciones if c.entrada == "PRV-X")


_COMANDO_MODULO = "$ .venv/Scripts/python -m pytest 02-ssrf/tests/ -v"


def leer_evidencia_pytest(directorio: Path = DIRECTORIO_EVIDENCIAS) -> dict[str, str] | None:
    """Última evidencia registrada de pytest del módulo (archivo, fecha y línea de resumen)."""
    for archivo in sorted(directorio.glob("fase_*_pytest.txt"), reverse=True):
        lineas = archivo.read_text(encoding="utf-8", errors="replace").splitlines()
        if _COMANDO_MODULO not in lineas:
            continue
        fecha = next((l.split(":", 1)[1].strip() for l in lineas if l.startswith("# Fecha de ejecución")), "?")
        inicio = lineas.index(_COMANDO_MODULO)
        resumen = next((l.strip("= ") for l in lineas[inicio:] if re.search(r"\d+ passed", l) and "==" in l), "?")
        return {"archivo": archivo.name, "fecha": fecha, "resumen": resumen}
    return None


def fragmento_codigo(funcion: Callable[..., Any], desde: str | None = None,
                     lineas: int | None = None) -> tuple[str, str, int]:
    """Código real de `funcion` (o de un tramo desde el texto `desde`) con archivo y línea inicial."""
    fuente, primera = inspect.getsourcelines(funcion)
    inicio = 0
    if desde is not None:
        inicio = next(i for i, l in enumerate(fuente) if desde in l)
    tramo = fuente[inicio: inicio + lineas] if lineas else fuente[inicio:]
    sangria = min(len(l) - len(l.lstrip()) for l in tramo if l.strip())
    codigo = "".join(l[sangria:] if l.strip() else "\n" for l in tramo).rstrip()
    return codigo, Path(inspect.getsourcefile(funcion)).name, primera + inicio
