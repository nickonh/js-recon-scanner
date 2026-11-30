# Política de Privacidad — JS Recon Scanner

**Versión:** 1.1 · **Fecha:** 2026-11-29

---

## Qué hace la extensión

JS Recon Scanner descarga y analiza archivos JavaScript del sitio activo en busca de artefactos de seguridad (API keys, tokens, endpoints, etc.).

- **Análisis local (regex):** 100 % en el navegador del usuario. El escaneo sí hace peticiones de red: descarga los scripts y endpoints que la página referencia, incluidos orígenes de terceros, y consulta los endpoints descubiertos. Ese tráfico va a esos hosts, no al desarrollador.
- **Análisis con IA (opt-in):** fragmentos de código JS (máx. 15 000 chars por llamada) y hallazgos ya detectados en el escaneo se envían al proveedor de IA que el usuario haya seleccionado y configurado. Los flujos del popup (Deep IA, análisis por paquete, batch y limpieza) piden consentimiento explícito antes de enviar. **Excepción:** el análisis manual de URL en modo `IA` o `Regex + IA` no muestra ese aviso; si hay una API key configurada, envía hallazgos (modo `both`, hasta 15) o el contenido completo (modo `ai`) al proveedor. Usa `Solo Regex` para no enviar nada.

## Qué datos se envían a la IA

| Dato enviado | Ejemplo |
|---|---|
| Fragmentos de código JavaScript | El archivo JS en partes de hasta 15 000 chars por llamada |
| URL del script analizado | `https://example.com/app.js` |
| Hallazgos del escaneo como contexto de Deep IA | Los hallazgos del propio archivo (match hasta 120 chars, contexto hasta 160) y hasta 40 hallazgos de otros archivos del escaneo (hasta 100 chars de cada match); bloque de contexto limitado a 6 000 chars por llamada |
| Hallazgos para la limpieza IA de falsos positivos | Hasta 500 hallazgos, en lotes de 25: patrón, severidad, nombre de archivo, match (hasta 100 chars) y contexto (hasta 160 chars) |

**Importante:** los hallazgos enviados son texto extraído del sitio analizado y pueden contener secretos detectados (API keys, tokens), emails, números con formato de tarjeta u otros datos personales de terceros presentes en el código del sitio.

**No se envía nunca:** tus cookies de sesión, tus tokens de autenticación, tu historial de navegación ni contenido de otras pestañas.

---

## Por proveedor de IA

| Proveedor | Empresa | Jurisdicción | Retención de datos | Uso para entrenamiento |
|---|---|---|---|---|
| **Kimi (Moonshot AI)** ⭐ | MOONSHOT AI PTE. LTD. | Singapur | Mientras la cuenta esté activa | **Sí** — los prompts pueden usarse para mejorar modelos. Opt-out: api-service@moonshot.ai |
| NVIDIA NIM | NVIDIA Corp. | EE.UU. | Consultar ToS | No (inference only) |
| OpenAI | OpenAI | EE.UU. | 30 días (API) | No (API) |
| Anthropic (Claude) | Anthropic | EE.UU. | 30 días (API) | No (API) |
| Groq | Groq Inc. | EE.UU. | Consultar ToS | No |
| Servidor Local (FCC) | Tu máquina | Local | No sale del equipo | No |
| Local (Ollama / LM Studio) | Tu máquina | Local | No sale del equipo | No |
| Custom | Configurable | Configurable | Depende del endpoint | Desconocido |

> ⚠️ **Nota sobre Kimi:** Moonshot AI PTE. LTD. tiene sede en Singapur y almacena datos en servidores en Singapur. Según su [Política de Privacidad](https://platform.kimi.ai/docs/agreement/userprivacy) (última actualización: 30 abril 2025), los prompts ("User content") pueden usarse para entrenar y refinar modelos. Si no deseas que tus datos se usen para entrenamiento, contacta a api-service@moonshot.ai o usa un proveedor que no entrene con tus datos (OpenAI API, Anthropic API, Groq, servidor local).

---

## Telegram (sin bot configurado por defecto)

Si configuras un bot de Telegram (token + chat ID), se envía un resumen de hallazgos al chat que indiques:

- **Nunca se configura un bot por defecto.** Tú controlas el token y el chat ID.
- No se envían cookies de sesión ni el historial de navegación, pero el resumen puede incluir secretos o datos personales detectados en el JS del sitio escaneado. Ese contenido pasa por los servidores de Telegram y queda en el chat.
- El interruptor "activar Telegram" de Opciones se guarda, pero el background no lo comprueba: si hay token y chat ID, el envío ocurre cuando el flujo lo solicita. Para dejar de enviar, borra el token o el chat ID.

> ⚠️ Nunca compartas tu Telegram Bot Token — equivale a una contraseña de acceso al bot.

---

## Almacenamiento local

- Configuración y resultados se almacenan en `chrome.storage` / `browser.storage`.
- Los datos no se envían a servidores del desarrollador.
- El historial de escaneos se guarda localmente (máx. 50 escaneos) y puede borrarse desde Opciones.

---

## Permisos del navegador

| Permiso | Navegador | Razón |
|---|---|---|
| `activeTab` | ambos | Acceder a la pestaña activa cuando el usuario inicia el escaneo |
| `storage` | ambos | Configuración (sync) y resultados/estado del escaneo (local) |
| `unlimitedStorage` | Chrome | Estados de escaneo y resultados de IA grandes en storage local |
| `scripting` | Chrome | Inyectar el content script en la pestaña activa (API MV3) |
| `downloads` | ambos | Exportar hallazgos en HTML/CSV/JSON |
| `notifications` | ambos | Notificar cuando un escaneo finaliza |
| `sidePanel` | Chrome | Panel lateral de depuración (`debug.html`) |
| `*://*/*` (host) | ambos | **Obligatorio, concedido al instalar.** Permite descargar scripts y endpoints de cualquier origen que la página referencie y llamar a la API de IA/Telegram configurada. El content script se registra en `<all_urls>`. |

---

## Contacto

Para dudas sobre privacidad: https://github.com/nickonh/js-recon-scanner/issues

Para la política de datos de Kimi/Moonshot AI: api-service@moonshot.ai  
Documentación: https://platform.kimi.ai/docs/agreement/userprivacy
