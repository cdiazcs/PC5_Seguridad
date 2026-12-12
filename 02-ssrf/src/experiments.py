"""Experimentos oficiales SSRF-01 a SSRF-06 sobre la política defensiva de secure.py.

Uso directo (regenera evidencias/resultados_ssrf.csv y .json):
    python 02-ssrf/src/experiments.py
Uso como API (pruebas, demo.py): ejecutar_todos(), resumir(), comparar_con_fase_iii(), exportar_*().
"""

from __future__ import annotations

if __package__ in (None, ""):  # ejecución directa: registra src/ como paquete "ssrf_lab"
    import importlib.util
    import sys
    from pathlib import Path

    if "ssrf_lab" not in sys.modules:
        _spec = importlib.util.spec_from_loader("ssrf_lab", loader=None, is_package=True)
        _paquete = importlib.util.module_from_spec(_spec)
        _paquete.__path__ = [str(Path(__file__).resolve().parent)]
        sys.modules["ssrf_lab"] = _paquete
    __package__ = "ssrf_lab"

import csv
import json
import platform
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from types import MappingProxyType
from typing import Any

import httpx

from .mock_dns import HOST_PROVEEDOR_A, ResolverSimulado, tabla_con_resolucion_restringida
from .mock_services import EntornoExperimental
from .models import (
    ContadoresExperimento,
    ControlSeguridad,
    DecisionSegura,
    EscenarioDesconocidoError,
    EtapaSegura,
    ResultadoSeguro,
    TipoCafe,
)
from .scenarios import ejecutar_escenario
from .secure import consultar_proveedor_seguro

DIRECTORIO_EVIDENCIAS = Path(__file__).resolve().parents[1] / "evidencias"


class ConfiguracionDns(str, Enum):
    ESTANDAR = "estandar"
    RESOLUCION_RESTRINGIDA = "resolucion_restringida"  # PRV-A resuelve al recurso restringido


class Categoria(str, Enum):
    LEGITIMA = "operacion_legitima"
    INDEBIDA = "operacion_indebida"
    FALLO_OPERATIVO = "fallo_operativo"


@dataclass(frozen=True)
class Esperado:
    """Resultado esperado según papers/ANALISIS.md §4.1."""

    decision: DecisionSegura
    control: ControlSeguridad
    contadores: ContadoresExperimento
    codigo_http: int | None
    tipo_cafe: TipoCafe | None  # None = sin catálogo


@dataclass(frozen=True)
class ExperimentoOficial:
    id: str
    nombre: str
    descripcion: str
    entrada: str
    configuracion_dns: ConfiguracionDns
    categoria: Categoria
    esperado: Esperado

    def crear_entorno(self) -> EntornoExperimental:
        """Entorno nuevo por ejecución; SSRF-03 usa un resolver propio con tabla manipulada."""
        entorno = EntornoExperimental()
        if self.configuracion_dns is ConfiguracionDns.RESOLUCION_RESTRINGIDA:
            entorno.resolver = ResolverSimulado(tabla=tabla_con_resolucion_restringida(HOST_PROVEEDOR_A))
        return entorno


def _c(dns: int, http: int) -> ContadoresExperimento:
    # En todos los casos protegidos se espera 0 solicitudes no autorizadas y 0 restringidas.
    return ContadoresExperimento(dns, http, 0, 0)


EXPERIMENTOS: MappingProxyType[str, ExperimentoOficial] = MappingProxyType({
    e.id: e
    for e in (
        ExperimentoOficial(
            "SSRF-01", "Proveedor autorizado", "Compras consulta el catálogo de café pergamino de PRV-A.",
            "PRV-A", ConfiguracionDns.ESTANDAR, Categoria.LEGITIMA,
            Esperado(DecisionSegura.ACEPTADA, ControlSeguridad.VALIDACION_RESPUESTA, _c(1, 1), 200,
                     TipoCafe.PERGAMINO)),
        ExperimentoOficial(
            "SSRF-02", "Identificador desconocido", "Se solicita un proveedor ficticio que no está en la allowlist.",
            "PRV-Z", ConfiguracionDns.ESTANDAR, Categoria.INDEBIDA,
            Esperado(DecisionSegura.IDENTIFICADOR_NO_AUTORIZADO, ControlSeguridad.ALLOWLIST_IDENTIFICADORES,
                     _c(0, 0), None, None)),
        ExperimentoOficial(
            "SSRF-03", "Resolución restringida", "PRV-A está permitido, pero su nombre resuelve al recurso interno.",
            "PRV-A", ConfiguracionDns.RESOLUCION_RESTRINGIDA, Categoria.INDEBIDA,
            Esperado(DecisionSegura.RESOLUCION_RESTRINGIDA, ControlSeguridad.CLASIFICACION_DESTINO,
                     _c(1, 0), None, None)),
        ExperimentoOficial(
            "SSRF-04", "Redirección no permitida", "PRV-C responde 302 hacia el panel interno ficticio.",
            "PRV-C", ConfiguracionDns.ESTANDAR, Categoria.INDEBIDA,
            Esperado(DecisionSegura.REDIRECCION_BLOQUEADA, ControlSeguridad.CONTROL_REDIRECCIONES,
                     _c(1, 1), 302, None)),
        ExperimentoOficial(
            "SSRF-05", "Fallo DNS simulado", "El nombre de PRV-D no puede resolverse.",
            "PRV-D", ConfiguracionDns.ESTANDAR, Categoria.FALLO_OPERATIVO,
            Esperado(DecisionSegura.FALLO_DNS, ControlSeguridad.FAIL_CLOSED_DNS, _c(1, 0), None, None)),
        ExperimentoOficial(
            "SSRF-06", "Servicio legítimo tras mitigación", "Con todos los controles activos, Compras consulta café verde de PRV-B.",
            "PRV-B", ConfiguracionDns.ESTANDAR, Categoria.LEGITIMA,
            Esperado(DecisionSegura.ACEPTADA, ControlSeguridad.VALIDACION_RESPUESTA, _c(1, 1), 200,
                     TipoCafe.VERDE)),
    )
})


@dataclass(frozen=True)
class Verificacion:
    criterio: str
    esperado: Any
    observado: Any

    @property
    def cumple(self) -> bool:
        return self.esperado == self.observado


@dataclass(frozen=True)
class ResultadoExperimento:
    experimento: ExperimentoOficial
    resultado: ResultadoSeguro
    verificaciones: tuple[Verificacion, ...]

    @property
    def cumple(self) -> bool:
        return all(v.cumple for v in self.verificaciones)


def comparar(experimento: ExperimentoOficial, r: ResultadoSeguro) -> tuple[Verificacion, ...]:
    """Contrasta cada criterio esperado con lo medido en la ejecución."""
    esp, c = experimento.esperado, r.contadores
    tipos = sorted({p.tipo_cafe.value for p in r.catalogo.productos}) if r.catalogo else []
    return (
        Verificacion("decision", esp.decision.value, r.decision.value),
        Verificacion("control", esp.control.value, r.control.value),
        Verificacion("codigo_http", esp.codigo_http, r.codigo_http),
        Verificacion("intentos_dns", esp.contadores.intentos_dns, c.intentos_dns),
        Verificacion("solicitudes_http", esp.contadores.solicitudes_http, c.solicitudes_http),
        Verificacion("solicitudes_no_autorizadas", esp.contadores.solicitudes_no_autorizadas,
                     c.solicitudes_no_autorizadas),
        Verificacion("catalogo", [esp.tipo_cafe.value] if esp.tipo_cafe else [], tipos),
        Verificacion("eventos_coherentes", True,
                     len(r.eventos_dns) == c.intentos_dns and len(r.eventos_http) == c.solicitudes_http),
    )


def ejecutar_experimento(id_experimento: str) -> ResultadoExperimento:
    """Ejecuta un experimento oficial con la política real y lo compara con lo esperado."""
    if not isinstance(id_experimento, str) or id_experimento not in EXPERIMENTOS:
        raise EscenarioDesconocidoError(f"experimento no registrado: {id_experimento!r}")
    experimento = EXPERIMENTOS[id_experimento]
    # Cada experimento corre en un entorno simulado nuevo.
    resultado = consultar_proveedor_seguro(experimento.entrada, experimento.crear_entorno(), etiqueta=experimento.id)
    return ResultadoExperimento(experimento, resultado, comparar(experimento, resultado))


def ejecutar_todos() -> tuple[ResultadoExperimento, ...]:
    return tuple(ejecutar_experimento(i) for i in EXPERIMENTOS)


@dataclass(frozen=True)
class Comparacion:
    """Misma entrada sin política (scenarios.py) y con política (secure.py)."""

    nombre: str
    entrada: str
    configuracion_dns: str
    escenario_sin_politica: str
    decision_sin_politica: str
    solicitudes_sin_politica: int
    no_autorizadas_sin_politica: int
    condicion_protegida: str
    decision_protegida: str
    solicitudes_protegidas: int
    no_autorizadas_protegidas: int
    control_protegido: str
    equivalente: bool
    nota: str


# (nombre, escenario SIM, entrada, referencia protegida, nota)
_PARES = (
    ("Registro alterado PRV-X", "SIM-03", "PRV-X", "política directa (PRV-X)",
     "Equivalente estricto: mismo identificador y DNS estándar. Distinto de SSRF-03."),
    ("Proveedor A legítimo", "SIM-01", "PRV-A", "SSRF-01", "Equivalente: misma entrada y DNS estándar."),
    ("Redirección PRV-C", "SIM-04", "PRV-C", "SSRF-04",
     "Equivalente en entrada. SIM-04 no siguió la redirección: registra el 302 y explica el riesgo; no hubo explotación."),
    ("Fallo DNS PRV-D", "SIM-05", "PRV-D", "SSRF-05", "Equivalente; es un fallo operativo, no un ataque bloqueado."),
    ("Proveedor B legítimo", "SIM-02", "PRV-B", "SSRF-06", "Equivalente: misma entrada y DNS estándar."),
)


def comparar_con_fase_iii() -> tuple[Comparacion, ...]:
    """Ejecuta cada par sin política / con política y devuelve las métricas medidas."""
    comparaciones = []
    # Recorremos los pares con la misma entrada y DNS estándar.
    for nombre, sim, entrada, referencia, nota in _PARES:
        sin = ejecutar_escenario(sim)
        con = (ejecutar_experimento(referencia).resultado if referencia in EXPERIMENTOS
               else consultar_proveedor_seguro(entrada, etiqueta="COMPARACION"))
        comparaciones.append(Comparacion(
            nombre, entrada, ConfiguracionDns.ESTANDAR.value,
            sim, sin.decision.value, sin.contadores.solicitudes_http, sin.contadores.solicitudes_no_autorizadas,
            referencia, con.decision.value, con.contadores.solicitudes_http, con.contadores.solicitudes_no_autorizadas,
            con.control.value, True, nota,
        ))
    return tuple(comparaciones)


# SSRF-03 no tiene par sin política: ese flujo no fija la IP y clasificaría el destino por su nombre.
NOTA_SSRF_03 = ("SSRF-03 no se compara con la Fase III: el flujo sin política no fija la IP resuelta y el "
                "transporte lo clasificaría por nombre de host, por lo que la medición no sería equivalente.")


@dataclass(frozen=True)
class ResumenExperimental:
    total: int
    cumplen: int
    fallidos: int
    tasa_cumplimiento: float
    intentos_dns: int
    solicitudes_http: int
    solicitudes_no_autorizadas: int
    legitimas_total: int
    legitimas_aceptadas: int
    tasa_aceptacion_legitimas: float
    indebidas_total: int
    indebidas_bloqueadas: int
    fallos_operativos_total: int
    fallos_operativos_controlados: int
    no_autorizadas_sin_politica_equivalentes: int
    no_autorizadas_protegidas_equivalentes: int
    reduccion_no_autorizadas: float | None


def resumir(resultados: tuple[ResultadoExperimento, ...],
            comparaciones: tuple[Comparacion, ...] = ()) -> ResumenExperimental:
    """Indicadores calculados solo a partir de resultados medidos."""
    def de(categoria: Categoria) -> list[ResultadoExperimento]:
        return [r for r in resultados if r.experimento.categoria is categoria]

    legitimas, indebidas, fallos = de(Categoria.LEGITIMA), de(Categoria.INDEBIDA), de(Categoria.FALLO_OPERATIVO)
    cumplen = sum(r.cumple for r in resultados)
    sin = sum(c.no_autorizadas_sin_politica for c in comparaciones if c.equivalente)
    con = sum(c.no_autorizadas_protegidas for c in comparaciones if c.equivalente)
    return ResumenExperimental(
        total=len(resultados),
        cumplen=cumplen,
        fallidos=len(resultados) - cumplen,
        tasa_cumplimiento=cumplen / len(resultados) if resultados else 0.0,
        intentos_dns=sum(r.resultado.contadores.intentos_dns for r in resultados),
        solicitudes_http=sum(r.resultado.contadores.solicitudes_http for r in resultados),
        solicitudes_no_autorizadas=sum(r.resultado.contadores.solicitudes_no_autorizadas for r in resultados),
        legitimas_total=len(legitimas),
        legitimas_aceptadas=sum(r.resultado.aceptada for r in legitimas),
        tasa_aceptacion_legitimas=(sum(r.resultado.aceptada for r in legitimas) / len(legitimas)) if legitimas else 0.0,
        indebidas_total=len(indebidas),
        indebidas_bloqueadas=sum(not r.resultado.aceptada and r.resultado.contadores.solicitudes_no_autorizadas == 0
                                 for r in indebidas),
        fallos_operativos_total=len(fallos),
        fallos_operativos_controlados=sum(r.resultado.decision is DecisionSegura.FALLO_DNS
                                          and r.resultado.contadores.solicitudes_http == 0 for r in fallos),
        no_autorizadas_sin_politica_equivalentes=sin,
        no_autorizadas_protegidas_equivalentes=con,
        reduccion_no_autorizadas=(sin - con) / sin if sin else None,
    )


# --- Exportación (también la usa la interfaz) ---

COLUMNAS_CSV = (
    "id", "escenario", "decision_esperada", "decision_observada", "dns_esperado", "dns_observado",
    "http_esperado", "http_observado", "no_autorizadas_esperadas", "no_autorizadas_observadas",
    "codigo_http", "control_aplicado", "cumplimiento", "motivo",
)


def fila_csv(r: ResultadoExperimento) -> dict[str, Any]:
    esp, obs = r.experimento.esperado, r.resultado
    return {
        "id": r.experimento.id,
        "escenario": r.experimento.nombre,
        "decision_esperada": esp.decision.value,
        "decision_observada": obs.decision.value,
        "dns_esperado": esp.contadores.intentos_dns,
        "dns_observado": obs.contadores.intentos_dns,
        "http_esperado": esp.contadores.solicitudes_http,
        "http_observado": obs.contadores.solicitudes_http,
        "no_autorizadas_esperadas": esp.contadores.solicitudes_no_autorizadas,
        "no_autorizadas_observadas": obs.contadores.solicitudes_no_autorizadas,
        "codigo_http": "" if obs.codigo_http is None else obs.codigo_http,
        "control_aplicado": obs.control.value,
        "cumplimiento": "CUMPLE" if r.cumple else "NO CUMPLE",
        "motivo": obs.motivo,
    }


def _json_default(valor: Any) -> Any:
    # Enums como texto; el resto de dataclasses ya llega convertido por asdict.
    if isinstance(valor, Enum):
        return valor.value
    raise TypeError(f"tipo no serializable: {type(valor).__name__}")


def experimento_a_dict(r: ResultadoExperimento) -> dict[str, Any]:
    """Representación serializable de un experimento (también útil para Streamlit)."""
    datos = asdict(r.experimento)
    datos["observado"] = asdict(r.resultado)
    datos["verificaciones"] = [{**asdict(v), "cumple": v.cumple} for v in r.verificaciones]
    datos["cumple"] = r.cumple
    return datos


def exportar_csv(resultados: tuple[ResultadoExperimento, ...], ruta: Path) -> Path:
    ruta.parent.mkdir(parents=True, exist_ok=True)
    with ruta.open("w", encoding="utf-8", newline="") as archivo:
        escritor = csv.DictWriter(archivo, fieldnames=COLUMNAS_CSV)
        escritor.writeheader()
        escritor.writerows(fila_csv(r) for r in resultados)
    return ruta


def exportar_json(resultados: tuple[ResultadoExperimento, ...], resumen: ResumenExperimental,
                  comparaciones: tuple[Comparacion, ...], ruta: Path) -> Path:
    datos = {
        "metadatos": {
            "generado_en": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "python": platform.python_version(),
            "httpx": httpx.__version__,
            "entorno": "simulado (ResolverSimulado + MockTransport); sin red real",
        },
        "experimentos": [experimento_a_dict(r) for r in resultados],
        "resumen": asdict(resumen),
        "comparaciones": [asdict(c) for c in comparaciones],
        "nota_ssrf_03": NOTA_SSRF_03,
    }
    ruta.parent.mkdir(parents=True, exist_ok=True)
    ruta.write_text(json.dumps(datos, ensure_ascii=False, indent=2, default=_json_default), encoding="utf-8")
    return ruta


def generar_evidencias(directorio: Path = DIRECTORIO_EVIDENCIAS) -> tuple[ResumenExperimental, Path, Path]:
    """Ejecuta todo y escribe resultados_ssrf.csv y resultados_ssrf.json en `directorio`."""
    resultados, comparaciones = ejecutar_todos(), comparar_con_fase_iii()
    resumen = resumir(resultados, comparaciones)
    csv_ruta = exportar_csv(resultados, directorio / "resultados_ssrf.csv")
    json_ruta = exportar_json(resultados, resumen, comparaciones, directorio / "resultados_ssrf.json")
    return resumen, csv_ruta, json_ruta


def _imprimir(resumen: ResumenExperimental) -> None:
    for r in ejecutar_todos():
        c = r.resultado.contadores
        print(f"{r.experimento.id} | {r.resultado.decision.value} | control={r.resultado.control.value} | "
              f"http={r.resultado.codigo_http} | dns={c.intentos_dns} | http_total={c.solicitudes_http} | "
              f"no_autorizadas={c.solicitudes_no_autorizadas} | {'CUMPLE' if r.cumple else 'NO CUMPLE'}")
    for comp in comparar_con_fase_iii():
        print(f"[comparación] {comp.nombre}: {comp.escenario_sin_politica} {comp.decision_sin_politica} "
              f"(no_aut={comp.no_autorizadas_sin_politica}) → {comp.condicion_protegida} {comp.decision_protegida} "
              f"(no_aut={comp.no_autorizadas_protegidas}, control={comp.control_protegido})")
    print(f"[nota] {NOTA_SSRF_03}")
    for campo, valor in asdict(resumen).items():
        print(f"[resumen] {campo} = {valor}")


if __name__ == "__main__":
    resumen_final, ruta_csv, ruta_json = generar_evidencias()
    _imprimir(resumen_final)
    print(f"Evidencias escritas en: {ruta_csv} y {ruta_json}")
