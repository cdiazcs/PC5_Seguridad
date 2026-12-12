import streamlit as st
import sys
import os

# Agregar el directorio actual al path para importar secure.py
sys.path.append(os.path.dirname(__file__))
import secure

def render():
    st.subheader('JWT (JSON Web Tokens)')
    st.caption('Enoc Rosales — Laboratorio de Autenticación')
    st.info('Validación estricta de firma, algoritmo, claims y roles. Evita el ataque "alg: none" y confusión de algoritmos.')

    tab1, tab2 = st.tabs(["🔍 Validar Token", "⚙️ Generar Token de Prueba"])

    with tab1:
        st.markdown("### Validación de Token")
        token_input = st.text_area("Pega el JWT aquí:", height=100, placeholder="eyJhbGci...")
        
        col1, col2 = st.columns(2)
        with col1:
            validate_btn = st.button("Validar Token")
        with col2:
            role_req = st.selectbox("Rol requerido para la acción:", ["empleado", "admin"])

        if validate_btn and token_input:
            try:
                # Intentamos validar
                payload = secure.validate_token(token_input.strip(), required_role=role_req)
                st.success("✅ Token VÁLIDO. Acceso concedido.")
                st.json(payload)
            except PermissionError as e:
                st.warning(f"⚠️ Token válido, pero permisos denegados: {e}")
                st.json(secure.decode_unverified(token_input.strip()))
            except ValueError as e:
                st.error(f"❌ Token INVÁLIDO: {e}")
                # Mostramos qué contenía el token de forma insegura para la demo
                st.write("Contenido del token (no verificado):")
                st.json(secure.decode_unverified(token_input.strip()))

    with tab2:
        st.markdown("### Generador de Tokens de Prueba")
        st.write("Usa esto para generar tokens válidos o crear tokens manipulados para probar el validador.")
        
        sub = st.text_input("Subject (sub):", "enoc-rosales")
        role = st.selectbox("Rol:", ["empleado", "admin"])
        exp_min = st.slider("Expiración (minutos):", min_value=-10, max_value=60, value=15, help="Usa valores negativos para simular un token expirado")
        
        if st.button("Generar Token"):
            token = secure.create_token(sub=sub, role=role, exp_minutes=exp_min)
            st.code(token, language="text")
            st.caption("Copia este token y pégalo en la pestaña 'Validar Token'.")