# Alcance y Observaciones del Caso de Estudio: JWT

**Responsable:** Enoc Rosales  
**Módulo:** 01-jwt (JWT Attacks)  
**Caso de referencia:** Café Don Bigote Security Lab (https://cafe-don-bigote.vercel.app/login)

## 1. Alcance del Análisis
De acuerdo con los lineamientos del proyecto, el análisis del caso de estudio se limita estrictamente a lo siguiente:
*   **Acceso Público:** Solo contamos con el enlace de la página de inicio de sesión (login). No tenemos acceso al código fuente de la aplicación (caja negra).
*   **Observación Pasiva:** La única interacción permitida es observar el tráfico HTTP normal generado por el navegador (usando DevTools) durante un intento de inicio de sesión con una cuenta de prueba propia (si estuviera disponible y autorizada).
*   **Prohibición de Ataques:** **NO** se realizarán pruebas de penetración, inyecciones, fuerza bruta, ni ataques de manipulación de JWT (como *algorithm confusion* o *none algorithm*) directamente contra el entorno de producción del sitio web.

## 2. Observaciones del Tráfico Normal (JWT)
Basado en la observación de la arquitectura típica de aplicaciones web modernas (y simulada en nuestro laboratorio local), se identifica lo siguiente:
*   Al iniciar sesión exitosamente, el servidor backend genera un token JWT y lo envía al cliente.
*   El cliente almacena este token (usualmente en `localStorage` o cookies) y lo envía en la cabecera `Authorization: Bearer <token>` en peticiones posteriores.
*   El token visible en el tráfico (payload) no está cifrado, solo codificado en Base64. Por lo tanto, la información de claims (como `sub`, `role`, `exp`) es visible para cualquiera que intercepte el token.

## 3. Escenarios Hipotéticos vs. Realidad
*   **Hipotético:** En un escenario de ataque, un atacante podría intentar modificar el payload (ej. cambiar `"role": "empleado"` a `"role": "admin"`) y reenviar el token.
*   **Laboratorio (Mitigación):** Como no podemos probar esto en el sitio real, nuestro módulo `src/secure.py` demuestra cómo el servidor *debería* defenderse. Validando la firma criptográfica (HMAC), el servidor rechaza inmediatamente cualquier token cuyo payload haya sido alterado, ya que la firma ya no coincidirá.

## 4. Conclusión y Límites
*   **No afirmamos** que el sitio web de Café Don Bigote sea vulnerable a ataques JWT. Nuestro análisis se basa en la teoría, el paper de NDSS 2026 y nuestro laboratorio local independiente.
*   No utilizamos credenciales reales, tokens de producción ni datos personales en nuestras evidencias. Todo el código y las pruebas se ejecutaron con datos ficticios (`enoc-rosales` y claves locales).