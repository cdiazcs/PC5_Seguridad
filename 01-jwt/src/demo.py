"""Interfaz Streamlit del módulo JWT (Enoc Rosales). app.py la carga con runpy.run_path y llama a render()."""

import importlib.util
import inspect
import json
import sys
from datetime import datetime
from pathlib import Path

import pandas as pd
import streamlit as st

# Registra src/ como paquete "jwt_lab" sin tocar sys.path (evita choques con otros secure.py).
if "jwt_lab" not in sys.modules:
    _spec = importlib.util.spec_from_loader("jwt_lab", loader=None, is_package=True)
    _paquete = importlib.util.module_from_spec(_spec)
    _paquete.__path__ = [str(Path(__file__).resolve().parent)]
    sys.modules["jwt_lab"] = _paquete

from jwt_lab import secure  # noqa: E402
from jwt_lab import scenarios as sc  # noqa: E402

SECCIONES = ("Dashboard", "Fundamentos JWT", "Validación y contramedidas", "Experimentos oficiales",
             "Roles y permisos", "Resultados y código")
ROL_NO_RECONOCIDO = "auditor (no reconocido)"
PERMISO_NO_RECONOCIDO = "exportar_base_de_datos (no reconocido)"

# Estilos acotados a clases jwt-*: no alteran los módulos de los compañeros.
CSS = """
<style>
.jwt-hdr{background:#251E16;border-left:6px solid #DCAD4B;border-radius:10px;padding:16px 20px;margin-bottom:8px}
.jwt-hdr h2{color:#DCAD4B;margin:0;font-size:1.6rem}
.jwt-hdr p{color:#F3F0E7;margin:4px 0 0 0}
.jwt-aviso{display:inline-block;margin-top:10px;background:#392C20;color:#F3F0E7;border:1px solid #DCAD4B;
  border-radius:6px;padding:4px 10px;font-size:.85rem}
.jwt-card{background:#F3F0E7;border:1px solid #d8d2c2;border-radius:8px;padding:10px 12px;color:#251E16;
  margin-bottom:6px;min-height:72px}
.jwt-ok{border-left:6px solid #2E7D32}.jwt-no{border-left:6px solid #B3261E;background:#fbeaea}
.jwt-na{border-left:6px solid #9e9e9e;opacity:.7}
.jwt-token{font-family:monospace;word-break:break-all;background:#251E16;padding:10px;border-radius:8px}
.jwt-h{color:#DCAD4B}.jwt-p{color:#F3F0E7}.jwt-s{color:#C98B5A}
.jwt-feynman{background:#F3F0E7;border-left:4px solid #DCAD4B;border-radius:6px;padding:8px 12px;color:#251E16}
</style>
"""


def render():
    # Configuramos el estilo y la cabecera del módulo.
    st.markdown(CSS, unsafe_allow_html=True)
    st.markdown(
        '<div class="jwt-hdr"><h2>DON BIGOTE — JWT (JSON Web Tokens) Security Lab</h2>'
        "<p>Enoc Rosales | Grupo 12 | Ciencia de la Computación — UNI</p>"
        '<span class="jwt-aviso">Laboratorio independiente. Tokens y clave ficticios generados localmente. '
        "Sin conexión con sistemas reales.</span></div>",
        unsafe_allow_html=True,
    )
    if "jwt_lote" not in st.session_state:
        _ejecutar_lote()
    seccion = st.radio("Sección", SECCIONES, horizontal=True, key="jwt_seccion", label_visibility="collapsed")
    {
        "Dashboard": _dashboard,
        "Fundamentos JWT": _fundamentos,
        "Validación y contramedidas": _validacion,
        "Experimentos oficiales": _experimentos,
        "Roles y permisos": _roles,
        "Resultados y código": _resultados,
    }[seccion]()


# --- utilidades ---

def _ejecutar_lote():
    resultados = sc.ejecutar_todos()  # ejecución real del validador, nunca valores fijos
    st.session_state["jwt_lote"] = {"resultados": resultados, "resumen": sc.resumir(resultados),
                                    "momento": datetime.now().strftime("%H:%M:%S")}
    st.session_state["jwt_ejecuciones"] = st.session_state.get("jwt_ejecuciones", 0) + 1


def _feynman(texto):
    st.markdown(f'<div class="jwt-feynman">💡 <b>En palabras simples:</b> {texto}</div>', unsafe_allow_html=True)


def _card(columna, titulo, valor, estado):
    clase = {True: "jwt-ok", False: "jwt-no", None: "jwt-na"}[estado]
    columna.markdown(f'<div class="jwt-card {clase}"><b>{titulo}</b><br>{valor}</div>', unsafe_allow_html=True)


def _token_coloreado(token):
    cab, carga, firma = (token.split(".") + ["", "", ""])[:3]
    corto = lambda t: t if len(t) <= 120 else t[:117] + "…"  # noqa: E731
    st.markdown(f'<div class="jwt-token"><span class="jwt-h">{corto(cab)}</span>.<span class="jwt-p">'
                f'{corto(carga)}</span>.<span class="jwt-s">{corto(firma)}</span></div>', unsafe_allow_html=True)


def _estructura(token):
    _token_coloreado(token)
    partes = sc.partes(token)
    c1, c2, c3 = st.columns(3)
    c1.markdown("**Header** (no verificado)")
    c1.json(partes["header"])
    c2.markdown("**Payload** (no verificado)")
    c2.json(partes["payload"])
    c3.markdown("**Signature**")
    c3.code(partes["signature"][:60] or "(vacía)", language="text")
    st.warning("⚠️ Header y payload decodificados son información NO CONFIABLE: cualquiera puede leerlos o "
               "escribirlos. Decodificar no es autenticar; solo la verificación de la firma lo es.")


def _tabla(resultados):
    tabla = pd.DataFrame([sc.fila_csv(r) for r in resultados])
    tabla["autorizado"] = tabla["autorizado"].astype(str)
    tabla["cumple"] = tabla["cumple"].map({True: "✅ Sí", False: "❌ No"})
    return tabla[["id", "descripcion", "esperado", "observado", "firma", "autenticado", "autorizado",
                  "motivo", "control", "cumple"]]


def _tarjetas_resultado(r):
    c1, c2, c3, c4 = st.columns(4)
    _card(c1, "Firma", r.firma, {"Válida": True, "Inválida": False}.get(r.firma))
    _card(c2, "Identidad verificada", "Sí" if r.autenticado else "No", r.autenticado)
    _card(c3, "Autorización", {True: "Concedida", False: "Denegada", None: "No evaluada"}[r.autorizado],
          r.autorizado)
    _card(c4, "Cumplimiento", f"Esperado: {r.esperado}<br>Observado: {r.observado}", r.cumple)
    st.markdown(f"**Motivo:** {r.motivo}  \n**Control aplicado:** {r.control}  \n**Operación solicitada:** "
                f"`{r.permiso}`")


# --- 1. Dashboard ---

def _dashboard():
    lote = st.session_state["jwt_lote"]
    resumen = lote["resumen"]
    st.caption(f"Ejecución #{st.session_state['jwt_ejecuciones']} de los seis experimentos oficiales · {lote['momento']}")
    f1 = st.columns(3)
    f1[0].metric("Experimentos ejecutados", resumen["total"])
    f1[1].metric("Cumplen la especificación", f"{resumen['cumplen']}/{resumen['total']}")
    f1[2].metric("Tasa de cumplimiento", f"{resumen['tasa_cumplimiento']:.0%}")
    f2 = st.columns(3)
    f2[0].metric("Aceptados", resumen["aceptados"])
    f2[1].metric("Rechazados (autenticación)", resumen["rechazados_autenticacion"])
    f2[2].metric("Denegados (autorización)", resumen["denegados_autorizacion"])
    st.dataframe(_tabla(lote["resultados"])[["id", "descripcion", "esperado", "observado", "cumple"]],
                 hide_index=True, width="stretch")
    st.button("🔄 Reejecutar los seis experimentos", key="jwt_btn_dashboard", on_click=_ejecutar_lote)
    _feynman("un JWT es como un carné con sello. Leer el carné es fácil; lo importante es comprobar que el "
             "sello es nuestro, que no venció, que fue emitido para este local y que el cargo permite la acción.")


# --- 2. Fundamentos ---

def _fundamentos():
    st.markdown("#### Estructura de un JWS compacto: `header.payload.signature`")
    st.markdown("- **Header:** metadatos, por ejemplo `alg`. El servidor no debe obedecerlo: compara con su "
                "lista blanca.\n- **Payload:** claims (`sub`, `role`, `iss`, `aud`, `exp`). Está codificado en "
                "Base64URL, **no cifrado**.\n- **Signature:** HMAC-SHA256 sobre `header.payload` con la clave "
                "del servidor. Cambiar un byte del payload invalida la firma.")
    _estructura(sc.token_de("JWT-01"))
    st.markdown("#### Autenticación ≠ autorización")
    st.markdown("1. **Autenticación** (`validate_token`): ¿el token es auténtico, vigente y para nosotros?\n"
                "2. **Autorización** (`autorizar`): ¿esta identidad puede hacer *esta* operación?\n\n"
                "Un token criptográficamente válido no da acceso a todo.")
    _feynman("la firma es como el lacre de una carta: no oculta el contenido, pero delata si alguien lo cambió.")


# --- 3. Validación ---

PASOS = ("Tipo, tamaño y estructura", "Cabecera y algoritmo (lista blanca)", "Firma HMAC-SHA256",
         "iss, aud, exp, nbf y claims obligatorios", "sub y rol reconocidos")
PASO_DE = {"tipo_entrada": 0, "token_vacio": 0, "tamano_excedido": 0, "malformado": 0, "cabecera": 1,
           "algoritmo": 1, "firma_invalida": 2, "expirado": 3, "no_vigente": 3, "emisor": 3, "audiencia": 3,
           "claim_ausente": 3, "claim_invalido": 3, "sub_invalido": 4, "rol_desconocido": 4}


def _validacion():
    st.markdown("#### Contramedidas en orden de ejecución")
    st.caption("Solo se usan tokens generados por este laboratorio con la clave ficticia; no hay campo para "
               "pegar tokens de otras aplicaciones.")
    variante = st.selectbox("Token de laboratorio", list(sc.VARIANTES), key="jwt_variante")
    c1, c2 = st.columns(2)
    if c1.button("Generar Token", key="jwt_btn_generar"):
        st.session_state["jwt_token"] = sc.VARIANTES[variante]()
        st.session_state["jwt_token_origen"] = variante
        st.session_state.pop("jwt_validacion", None)
    if c2.button("Validar Token", key="jwt_btn_validar", type="primary"):
        if "jwt_token" not in st.session_state:
            st.info("Primero genera un token de laboratorio.")
        else:
            try:
                payload = secure.validate_token(st.session_state["jwt_token"])
                st.session_state["jwt_validacion"] = ("ok", payload)
            except secure.TokenInvalidoError as e:
                st.session_state["jwt_validacion"] = (e.codigo, str(e))
    if "jwt_token" not in st.session_state:
        return
    token = st.session_state["jwt_token"]
    st.markdown(f"**Token actual:** {st.session_state['jwt_token_origen']}")
    if token.count(".") == 2 and len(token) <= secure.MAX_TOKEN_BYTES:
        _estructura(token)
    else:
        st.code(token[:80] + ("…" if len(token) > 80 else "") or "(vacío)", language="text")
    if "jwt_validacion" not in st.session_state:
        return
    codigo, detalle = st.session_state["jwt_validacion"]
    fallo = PASO_DE.get(codigo, len(PASOS))
    columnas = st.columns(len(PASOS))
    for i, (col, paso) in enumerate(zip(columnas, PASOS)):
        estado = True if i < fallo else (False if i == fallo else None)
        _card(col, f"{i + 1}. {paso}", {True: "✅ Superado", False: "⛔ Rechazó", None: "○ No ejecutado"}[estado],
              estado)
    if codigo == "ok":
        st.success(f"✅ Token VÁLIDO: identidad verificada '{detalle['sub']}' con rol '{detalle['role']}'. "
                   "La autorización se decide aparte, por operación.")
    else:
        st.error(f"❌ Token rechazado: {detalle}. Control: {sc.CONTROLES[codigo]}")


# --- 4. Experimentos ---

def _experimentos():
    exp_id = st.selectbox("Experimento oficial", list(sc.EXPERIMENTOS), key="jwt_exp_sel",
                          format_func=lambda i: f"{i} — {sc.EXPERIMENTOS[i].descripcion}")
    uno, todos = st.columns(2)
    if uno.button("▶ Ejecutar experimento", key="jwt_btn_uno", type="primary"):
        st.session_state["jwt_individual"] = sc.ejecutar_experimento(exp_id)
    todos.button("▶▶ Ejecutar los seis experimentos", key="jwt_btn_todos", on_click=_ejecutar_lote)
    actual = st.session_state.get("jwt_individual")
    if actual is not None and actual.id == exp_id:
        st.markdown(f"#### {actual.id} — {actual.descripcion}")
        _tarjetas_resultado(actual)
        with st.expander("Estructura del token usado (generado por el laboratorio)"):
            _estructura(sc.token_de(exp_id))
    st.markdown("#### Último lote de los seis experimentos")
    st.dataframe(_tabla(st.session_state["jwt_lote"]["resultados"]), hide_index=True, width="stretch")


# --- 5. Roles y permisos ---

def _roles():
    st.markdown("#### Matriz de permisos del laboratorio")
    st.caption("Matriz hipotética del laboratorio: no representa la configuración real de Café Don Bigote.")
    matriz = pd.DataFrame({rol: ["✅" if p in permisos else "⛔" for p in secure.PERMISOS]
                           for rol, permisos in secure.MATRIZ_PERMISOS.items()}, index=list(secure.PERMISOS))
    st.dataframe(matriz, width="stretch")
    c1, c2 = st.columns(2)
    rol = c1.selectbox("Rol del token", [*secure.ROLES, ROL_NO_RECONOCIDO], key="jwt_rol_sel")
    permiso = c2.selectbox("Operación solicitada", [*secure.PERMISOS, PERMISO_NO_RECONOCIDO], key="jwt_permiso_sel")
    if st.button("Comprobar acceso", key="jwt_btn_acceso", type="primary"):
        token = secure.create_token(sub="empleado-ficticio", role=rol.split(" ")[0])
        st.session_state["jwt_acceso"] = (rol, permiso) + sc.evaluar(token, permiso.split(" ")[0])
    if "jwt_acceso" in st.session_state:
        rol_a, permiso_a, decision, autenticado, autorizado, motivo, codigo = st.session_state["jwt_acceso"]
        c1, c2, c3 = st.columns(3)
        _card(c1, "1. Autenticación", "Identidad verificada" if autenticado else "Token rechazado", autenticado)
        _card(c2, "2. Autorización", {True: "Concedida", False: "Denegada", None: "No evaluada"}[autorizado],
              autorizado)
        _card(c3, "Decisión", decision, decision == sc.ACEPTAR)
        st.markdown(f"**Rol:** `{rol_a}` · **Operación:** `{permiso_a}`  \n**Motivo:** {motivo}  \n"
                    f"**Control:** {sc.CONTROLES[codigo]}")
    _feynman("el carné prueba quién eres; la lista de permisos del local dice qué puedes hacer. Si el cargo "
             "o la acción no están en la lista, la respuesta por defecto es no.")


# --- 6. Resultados y código ---

def _resultados():
    lote = st.session_state["jwt_lote"]
    tabla = _tabla(lote["resultados"])
    st.dataframe(tabla, hide_index=True, width="stretch")
    st.download_button("Descargar resultados (CSV)", tabla.to_csv(index=False).encode("utf-8"),
                       "resultados_jwt.csv", "text/csv", key="jwt_descarga")
    st.markdown("#### Política criptográfica")
    st.json({"algoritmos_permitidos": list(secure.ALGORITMOS_PERMITIDOS), "emisor": secure.EXPECTED_ISSUER,
             "audiencia": secure.EXPECTED_AUDIENCE, "claims_obligatorios": list(secure.CLAIMS_OBLIGATORIOS),
             "max_token_bytes": secure.MAX_TOKEN_BYTES, "clave": secure.ORIGEN_CLAVE})
    st.markdown("#### Código del validador (`secure.py`)")
    for funcion in (secure.validate_token, secure.autorizar):
        with st.expander(f"{funcion.__name__}()"):
            st.code(inspect.getsource(funcion), language="python")
    with st.expander("Resumen en JSON"):
        st.code(json.dumps(lote["resumen"], ensure_ascii=False, indent=2), language="json")
