"""Adaptadores: llevan los resultados reales de JWT, SSRF y DES a un formato común.

No contienen lógica de seguridad: llaman a ejecutar_todos() de cada módulo y copian lo observado.
"""

from __future__ import annotations

import csv
import io
import json
import platform
import re
from dataclasses import asdict, dataclass, field
from datetime import datetime
from typing import Any, Callable

from .integracion import MODULOS, ROOT, cargar_experimentos

CUMPLE, NO_CUMPLE, PENDIENTE, ERROR = "Cumple", "No cumple", "Pendiente", "Error de ejecución"
LEGITIMO, INDEBIDO, FALLO = "Legítimo", "Indebido", "Fallo operativo"
CONSOLIDADO = ROOT / "resultados" / "pruebas.csv"

# Evidencias de pytest por fase; solo se leen, nunca se ejecuta la suite desde la interfaz.
EVIDENCIAS_PYTEST = (
    ("G1", "resultados/fase_g1_integracion.txt"),
    ("G2", "01-jwt/evidencias/fase_g2_pytest.txt"),
    ("G3", "03-deserialization/evidencias/fase_g3_pytest.txt"),
    ("G4", "02-ssrf/evidencias/fase_g4_pytest.txt"),
    ("G5", "resultados/fase_g5_dashboard.txt"),
    ("G6", "resultados/fase_g6_auditoria.txt"),
)


@dataclass(frozen=True)
class FilaGrupal:
    id: str
    modulo: str
    responsable: str
    escenario: str
    tipo: str
    esperado: str
    observado: str
    control: str
    motivo: str
    etapa_decisiva: str
    estado: str
    aceptado: bool | None
    evidencia: str
    momento_ejecucion: str
    origen: str
    detalles: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class EjecucionModulo:
    clave: str
    filas: tuple[FilaGrupal, ...]
    error: str | None
    momento: str


def _estado(cumple: bool) -> str:
    return CUMPLE if cumple else NO_CUMPLE


# --- Adaptadores por módulo (reciben el módulo de experimentos ya cargado) ---

def _filas_jwt(sc, momento: str) -> list[FilaGrupal]:
    m = MODULOS["jwt"]
    filas = []
    for r in sc.ejecutar_todos():
        # La autorización solo se evalúa si la autenticación pasó.
        etapa = ("Ninguna (aceptado)" if r.observado == sc.ACEPTAR
                 else "Autorización" if r.observado == sc.DENEGAR else "Autenticación")
        filas.append(FilaGrupal(
            r.id, m.nombre, m.responsable, r.descripcion, LEGITIMO if r.esperado == sc.ACEPTAR else INDEBIDO,
            r.esperado, r.observado, r.control, r.motivo, etapa, _estado(r.cumple), r.observado == sc.ACEPTAR,
            m.evidencia, momento, "jwt_lab.scenarios.ejecutar_todos()",
            {"firma": r.firma, "autenticado": r.autenticado, "autorizado": r.autorizado, "permiso": r.permiso,
             "codigo": r.codigo}))
    return filas


def _filas_ssrf(ex, momento: str) -> list[FilaGrupal]:
    from ssrf_lab import presentacion as pr  # mismo paquete que acaba de registrar cargar_experimentos

    m = MODULOS["ssrf"]
    tipos = {ex.Categoria.LEGITIMA: LEGITIMO, ex.Categoria.INDEBIDA: INDEBIDO, ex.Categoria.FALLO_OPERATIVO: FALLO}
    filas = []
    for r in ex.ejecutar_todos():
        obs, c = r.resultado, r.resultado.contadores
        # La etapa decisiva es la que el propio módulo marca como rechazo.
        etapa = next((n for n, e in pr.estado_etapas(obs) if e == pr.RECHAZO), "Ninguna (aceptada)")
        filas.append(FilaGrupal(
            r.experimento.id, m.nombre, m.responsable, r.experimento.nombre, tipos[r.experimento.categoria],
            r.experimento.esperado.decision.value, obs.decision.value, obs.control.value, obs.motivo, etapa,
            _estado(r.cumple), obs.aceptada, m.evidencia, momento, "ssrf_lab.experiments.ejecutar_todos()",
            {"intentos_dns": c.intentos_dns, "solicitudes_http": c.solicitudes_http,
             "no_autorizadas": c.solicitudes_no_autorizadas, "codigo_http": obs.codigo_http,
             "criterios": f"{sum(v.cumple for v in r.verificaciones)}/{len(r.verificaciones)}"}))
    return filas


def _filas_des(sc, momento: str) -> list[FilaGrupal]:
    m = MODULOS["des"]
    return [FilaGrupal(
        r.id, m.nombre, m.responsable, r.descripcion, LEGITIMO if r.esperado == sc.ACEPTAR else INDEBIDO,
        r.esperado, r.observado, r.control, r.motivo, r.etapa_decisiva, _estado(r.cumple), r.observado == sc.ACEPTAR,
        m.evidencia, momento, "deserialization_lab.scenarios.ejecutar_todos()",
        {"bytes_entrada": r.bytes_entrada, "categoria_error": r.categoria or "—",
         "etapas_completadas": r.etapas_completadas, "codigo": r.codigo},
    ) for r in sc.ejecutar_todos()]


ADAPTADORES: dict[str, Callable[[Any, str], list[FilaGrupal]]] = {
    "jwt": _filas_jwt, "ssrf": _filas_ssrf, "des": _filas_des,
}


# --- Ejecución ---

def ejecutar_modulo(clave: str) -> EjecucionModulo:
    """Ejecuta los experimentos reales de un módulo; si falla, lo registra sin detener a los demás."""
    momento = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    try:
        filas = ADAPTADORES[clave](cargar_experimentos(clave), momento)
    except Exception as error:  # se muestra como error, nunca como cumplimiento
        detalle = f"{type(error).__name__}: {error}"
        return EjecucionModulo(clave, tuple(_filas_sin_ejecutar(clave, ERROR, detalle, momento)), detalle, momento)
    return EjecucionModulo(clave, tuple(filas), None, momento)


def ejecutar(claves=tuple(MODULOS)) -> dict[str, EjecucionModulo]:
    return {clave: ejecutar_modulo(clave) for clave in claves}


def _filas_sin_ejecutar(clave: str, estado: str, motivo: str, momento: str = "") -> list[FilaGrupal]:
    # Usa los identificadores del consolidado para mostrar qué falta ejecutar.
    m = MODULOS[clave]
    return [FilaGrupal(f["id"], m.nombre, m.responsable, f["escenario"], "—", f["resultado_esperado"], "—", "—",
                       motivo, "—", estado, None, m.evidencia, momento, "sin ejecución en esta sesión")
            for f in leer_consolidado() if f["id"].startswith(m.prefijo + "-")]


def filas_actuales(ejecuciones: dict[str, EjecucionModulo]) -> list[FilaGrupal]:
    """Filas de la sesión: ejecutadas, con error o pendientes, en el orden JWT, SSRF, DES."""
    filas = []
    for clave in MODULOS:
        if clave in ejecuciones:
            filas.extend(ejecuciones[clave].filas)
        else:
            filas.extend(_filas_sin_ejecutar(clave, PENDIENTE, "Aún no se ejecutó en esta sesión"))
    return filas


def resumir(filas: list[FilaGrupal]) -> dict[str, Any]:
    """Indicadores calculados solo a partir de las filas recibidas."""
    ejecutadas = [f for f in filas if f.estado in (CUMPLE, NO_CUMPLE)]
    cumplen = sum(f.estado == CUMPLE for f in ejecutadas)

    def de(tipo):
        return [f for f in ejecutadas if f.tipo == tipo]

    return {
        "modulos_disponibles": len({f.modulo for f in ejecutadas}),
        "modulos_registrados": len(MODULOS),
        "oficiales": len(filas),
        "ejecutados": len(ejecutadas),
        "cumplen": cumplen,
        "no_cumplen": len(ejecutadas) - cumplen,
        "pendientes": sum(f.estado == PENDIENTE for f in filas),
        "errores": sum(f.estado == ERROR for f in filas),
        "tasa_cumplimiento": cumplen / len(ejecutadas) if ejecutadas else None,
        "legitimos_total": len(de(LEGITIMO)),
        "legitimos_aceptados": sum(bool(f.aceptado) for f in de(LEGITIMO)),
        "indebidos_total": len(de(INDEBIDO)),
        "indebidos_rechazados": sum(f.aceptado is False for f in de(INDEBIDO)),
        "fallos_total": len(de(FALLO)),
        "fallos_controlados": sum(f.aceptado is False and f.estado == CUMPLE for f in de(FALLO)),
    }


# --- Evidencias históricas (solo lectura) ---

def normalizar_estado(texto: str) -> str:
    """PASS (JWT), Aprobado (DES/SSRF) y CUMPLE (CSV de SSRF) significan lo mismo; lo demás no se aprueba."""
    valor = (texto or "").strip().upper()
    if valor in ("PASS", "APROBADO", "CUMPLE"):
        return CUMPLE
    if valor in ("FAIL", "FALLIDO", "NO APROBADO", "NO CUMPLE"):
        return NO_CUMPLE
    if valor in ("ERROR", "ERROR DE EJECUCIÓN"):
        return ERROR
    return PENDIENTE


def leer_consolidado() -> list[dict[str, str]]:
    """resultados/pruebas.csv tal como está, con el estado original y el normalizado."""
    with CONSOLIDADO.open(encoding="utf-8", newline="") as archivo:
        return [{**fila, "estado_normalizado": normalizar_estado(fila["estado"])} for fila in csv.DictReader(archivo)]


_RESUMEN_PYTEST = re.compile(r"(?:(\d+) failed, )?(\d+) passed[^\n]* in [\d.]+s")
_FECHA = re.compile(r"\d{4}-\d{2}-\d{2}")


def historial_pytest() -> list[dict[str, Any]]:
    """Total de la suite por fase, tomado de la línea con más pruebas aprobadas de cada evidencia."""
    historial = []
    for fase, relativa in EVIDENCIAS_PYTEST:
        ruta = ROOT / relativa
        if not ruta.exists():
            continue
        texto = ruta.read_text(encoding="utf-8", errors="replace")
        resumenes = [(int(m.group(2)), int(m.group(1) or 0), m.group(0)) for m in _RESUMEN_PYTEST.finditer(texto)]
        if not resumenes:
            continue
        aprobadas, fallidas, linea = max(resumenes)
        fecha = _FECHA.search(texto[:2000])
        historial.append({"fase": fase, "aprobadas": aprobadas, "fallidas": fallidas, "linea": linea.strip(),
                          "fecha": fecha.group(0) if fecha else "sin fecha", "archivo": relativa})
    return historial


# --- Exportación ---

COLUMNAS = [f for f in FilaGrupal.__dataclass_fields__]


def exportar(filas: list[FilaGrupal], resumen: dict[str, Any], momento: str) -> tuple[bytes, bytes]:
    """CSV y JSON de exactamente las filas mostradas, con su origen."""
    salida = io.StringIO()
    escritor = csv.DictWriter(salida, fieldnames=COLUMNAS, lineterminator="\n")
    escritor.writeheader()
    for f in filas:
        escritor.writerow({**asdict(f), "detalles": json.dumps(f.detalles, ensure_ascii=False)})
    datos = {
        "origen": {
            "descripcion": "Ejecución local de ejecutar_todos() de cada módulo; DNS y HTTP simulados, sin red real",
            "generado": momento,
            "python": platform.python_version(),
            "evidencia_historica": "resultados/pruebas.csv (no se modifica desde la interfaz)",
        },
        "resumen": resumen,
        "experimentos": [asdict(f) for f in filas],
    }
    return salida.getvalue().encode("utf-8"), json.dumps(datos, ensure_ascii=False, indent=2).encode("utf-8")
