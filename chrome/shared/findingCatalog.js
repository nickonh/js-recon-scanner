/**
 * findingCatalog.js - Catalogo de fichas de validacion (solo lectura).
 * Cada familia describe como validar manualmente un hallazgo con comandos
 * que NO modifican estado en el objetivo. El valor del hallazgo solo se
 * inserta en un comando si cumple una lista segura; si no, se usa <VALOR>.
 */

var SCOPE_NOTICE = 'Ejecutar solo contra sistemas dentro del alcance autorizado. Los comandos son de solo lectura, pero igualmente generan trafico.';

var SAFE_VALUE_DEFAULT = /^[A-Za-z0-9_\-.+\/=]{8,512}$/;

var FINDING_CATALOG = {
  'aws-keys': {
    id: 'aws-keys',
    categoria: 'Credenciales en la nube',
    cwe: ['CWE-798', 'CWE-200'],
    vrt: 'Sensitive Data Exposure > Hardcoded Credentials',
    prioridad: 'P1',
    impacto: 'Una clave de AWS valida permite acceder a recursos de la cuenta segun los permisos de su rol.',
    pasos: [
      'Confirmar que la clave aparece en un recurso publico y no es un valor de ejemplo.',
      'Localizar el secret access key asociado (suele estar cerca de la clave en el mismo archivo).',
      'Validar la identidad con una llamada de solo lectura y detenerse ahi.',
      'Reportar y recomendar rotacion inmediata de la clave.'
    ],
    comandos: [
      {
        titulo: 'Identidad asociada a la clave',
        plantilla: 'AWS_ACCESS_KEY_ID="{{VALOR}}" AWS_SECRET_ACCESS_KEY="<SECRET>" aws sts get-caller-identity',
        nota: 'Requiere el par de claves; sustituir <SECRET> por el secret access key encontrado.'
      }
    ],
    referencias: [
      { label: 'AWS: rotar claves de acceso', url: 'https://docs.aws.amazon.com/IAM/latest/UserGuide/id-credentials-access-keys-update.html' },
      { label: 'CWE-798', url: 'https://cwe.mitre.org/data/definitions/798.html' }
    ],
    valorSeguro: /^(AKIA|ASIA)[0-9A-Z]{16}$/,
    porPatron: {
      'AWS Secret Access Key': {
        titulo: 'Identidad asociada al secret access key',
        plantilla: 'AWS_ACCESS_KEY_ID="<ACCESS_KEY>" AWS_SECRET_ACCESS_KEY="<SECRET>" aws sts get-caller-identity',
        nota: 'Sustituir <ACCESS_KEY> por el Access Key ID asociado y <SECRET> por el secret access key encontrado.'
      },
      'AWS Session Token': {
        titulo: 'Identidad asociada al token de sesion',
        plantilla: 'AWS_ACCESS_KEY_ID="<ACCESS_KEY>" AWS_SECRET_ACCESS_KEY="<SECRET>" AWS_SESSION_TOKEN="<SESSION_TOKEN>" aws sts get-caller-identity',
        nota: 'Requiere las tres credenciales temporales (ASIA...); los tokens de sesion caducan.'
      }
    }
  },
  'google-api-key': {
    id: 'google-api-key',
    categoria: 'Claves de API de Google',
    cwe: ['CWE-200', 'CWE-798'],
    vrt: 'Sensitive Data Exposure > Disclosure of Secrets > For Internal Asset',
    prioridad: 'P4',
    impacto: 'Una API key de Google (AIza...) expuesta no es reportable por si sola: Google la trata como un identificador de proyecto. Solo tiene impacto demostrable si la key no esta restringida y permite usar un servicio sensible o con costo.',
    pasos: [
      'Nota: una key AIza expuesta no es reportable sin impacto demostrable; demostrar primero que la key funciona y que servicio permite.',
      'Comprobar si la key esta restringida (referrer, IP, API) probando un servicio inocuo como Static Maps.',
      'Si responde 200 desde fuera del origen autorizado, la key no tiene restriccion efectiva; documentar el servicio y el posible abuso (costo, datos).',
      'No generar trafico masivo ni probar servicios que lean o modifiquen datos de terceros.',
      'Reportar con la evidencia del servicio afectado y recomendar restringir la key.'
    ],
    comandos: [
      {
        titulo: 'Probar la key contra Static Maps (solo cabeceras)',
        plantilla: 'curl -sI "https://maps.googleapis.com/maps/api/staticmap?center=Berkeley,CA&zoom=14&size=400x400&key={{VALOR}}"',
        nota: 'Una respuesta 200 indica que la key funciona para Static Maps; 403 sugiere restriccion o API no habilitada. Si el servidor no admite HEAD, abrir la URL en el navegador. Puede generar costo para el dueno.'
      }
    ],
    referencias: [
      { label: 'Google Maps Static API: solicitud y parametros', url: 'https://developers.google.com/maps/documentation/maps-static/start' },
      { label: 'Google Cloud: restringir API keys', url: 'https://docs.cloud.google.com/docs/authentication/api-keys' },
      { label: 'CWE-200', url: 'https://cwe.mitre.org/data/definitions/200.html' }
    ],
    valorSeguro: /^AIza[0-9A-Za-z_-]{35}$/
  },
  'gcp-service-account': {
    id: 'gcp-service-account',
    categoria: 'Credenciales en la nube',
    cwe: ['CWE-798', 'CWE-200'],
    vrt: 'Sensitive Data Exposure > Hardcoded Credentials',
    prioridad: 'P1',
    impacto: 'Un archivo de cuenta de servicio de GCP con clave privada permite autenticarse como esa cuenta con los permisos IAM que tenga.',
    pasos: [
      'Confirmar que el JSON contiene "private_key", "client_email" y "project_id" y que no es un valor de ejemplo.',
      'No usar la clave para autenticarse mas alla de lo minimo necesario para probar la validez, y solo si el alcance lo permite.',
      'Anotar client_email y project_id como evidencia; si se identifica el private_key_id, indicarlo en el reporte.',
      'Recomendar eliminar y rotar la clave de la cuenta de servicio y revisar sus permisos.'
    ],
    comandos: [],
    referencias: [
      { label: 'Google Cloud: buenas practicas para claves de cuentas de servicio', url: 'https://docs.cloud.google.com/iam/docs/best-practices-for-managing-service-account-keys' },
      { label: 'CWE-798', url: 'https://cwe.mitre.org/data/definitions/798.html' }
    ]
  },
  'azure': {
    id: 'azure',
    categoria: 'Credenciales en la nube',
    cwe: ['CWE-798', 'CWE-200'],
    vrt: 'Sensitive Data Exposure > Hardcoded Credentials',
    prioridad: 'P2',
    impacto: 'Una clave de cuenta de almacenamiento o un SAS token da acceso a los datos de la cuenta segun su alcance; los IDs de tenant y suscripcion son identificadores utiles para reconocimiento pero no son secretos por si solos.',
    pasos: [
      'Identificar el tipo: clave de cuenta o connection string (acceso total), SAS token (acceso acotado y con expiracion) o solo identificadores.',
      'Para un SAS token, revisar los parametros: sp (permisos), se (expiracion), sr (recurso) y spr/sip (protocolo, IP).',
      'Si el alcance lo autoriza, validar con una lectura minima (por ejemplo listar un contenedor) usando Azure Storage Explorer o az CLI, sin descargar ni modificar datos.',
      'Los IDs de tenant y suscripcion no son reportables por si solos; documentar solo si se combinan con una credencial.',
      'Recomendar regenerar las claves (invalida los SAS firmados con ellas) y preferir SAS de delegacion de usuario.'
    ],
    comandos: [],
    porPatron: {
      'Azure Tenant ID': {
        titulo: 'Confirmar que el tenant existe (documento OpenID publico)',
        plantilla: 'curl -s https://login.microsoftonline.com/<TENANT_ID>/v2.0/.well-known/openid-configuration',
        nota: 'Endpoint publico y sin autenticacion; sustituir <TENANT_ID> por el GUID encontrado. Solo confirma que el tenant existe.'
      }
    },
    referencias: [
      { label: 'Microsoft Learn: administrar claves de acceso de la cuenta de almacenamiento', url: 'https://learn.microsoft.com/en-us/azure/storage/common/storage-account-keys-manage' },
      { label: 'Microsoft Learn: documento de configuracion OpenID Connect', url: 'https://learn.microsoft.com/en-us/entra/identity-platform/v2-protocols-oidc' },
      { label: 'CWE-798', url: 'https://cwe.mitre.org/data/definitions/798.html' }
    ]
  },
  'firebase': {
    id: 'firebase',
    categoria: 'Configuracion de Firebase',
    cwe: ['CWE-284', 'CWE-200'],
    vrt: 'Server Security Misconfiguration > Misconfigured Cloud Storage',
    prioridad: 'P2',
    impacto: 'Si las reglas de la Realtime Database permiten lectura publica, cualquiera puede leer su contenido; la config de Firebase por si sola (apiKey, projectId) es publica por diseno.',
    pasos: [
      'Extraer el nombre del proyecto o la databaseURL de la configuracion o de la URL encontrada.',
      'Pedir solo las claves de primer nivel (shallow) del nodo raiz; una respuesta con datos indica lectura publica.',
      'Si responde "Permission denied" las reglas estan cerradas y no hay hallazgo.',
      'No leer ni descargar datos de usuarios; documentar la estructura de claves como evidencia.',
      'Recomendar reglas de seguridad que exijan autenticacion.'
    ],
    comandos: [
      {
        titulo: 'Leer claves de primer nivel de la Realtime Database',
        plantilla: 'curl -s "{{VALOR}}/.json?shallow=true"',
        nota: 'GET sin autenticacion; shallow devuelve solo las claves. Si hay datos, la base es publica.'
      }
    ],
    porPatron: {
      'Firebase Config': {
        titulo: 'Leer claves de primer nivel de la Realtime Database',
        plantilla: 'curl -s "https://<PROYECTO>.firebaseio.com/.json?shallow=true"',
        nota: 'Sustituir <PROYECTO> por el databaseURL/projectId de la config. Las bases creadas desde 2020 pueden usar otro dominio (firebasedatabase.app).'
      }
    },
    referencias: [
      { label: 'Firebase: leer datos con la API REST', url: 'https://firebase.google.com/docs/database/rest/retrieve-data' },
      { label: 'Firebase: reglas de seguridad', url: 'https://firebase.google.com/docs/rules/basics' },
      { label: 'CWE-284', url: 'https://cwe.mitre.org/data/definitions/284.html' }
    ],
    valorSeguro: /^https?:\/\/[a-z0-9][a-z0-9-]{2,63}\.firebaseio\.com$/
  },
  'cloudflare': {
    id: 'cloudflare',
    categoria: 'Credenciales en la nube',
    cwe: ['CWE-798', 'CWE-200'],
    vrt: 'Sensitive Data Exposure > Hardcoded Credentials',
    prioridad: 'P2',
    impacto: 'Una Global API Key de Cloudflare da acceso a la cuenta; los IDs de zona y cuenta son identificadores no secretos pero sirven para reconocimiento; un secreto CF-Origin-Auth puede permitir saltarse la proteccion del origen.',
    pasos: [
      'Identificar el tipo: API key/token, ID de zona o cuenta (identificadores) o secreto de autenticacion del origen.',
      'Para una Global API Key hace falta tambien el email de la cuenta; si no esta disponible no se puede validar.',
      'Validar con una llamada de lectura (listar zonas) y detenerse ahi; no cambiar DNS, reglas ni configuracion.',
      'Los IDs de zona o cuenta no son reportables por si solos.',
      'Recomendar rotar la clave y usar API tokens con permisos minimos.'
    ],
    comandos: [],
    porPatron: {
      'Cloudflare API Key': {
        titulo: 'Listar zonas con la Global API Key (solo lectura)',
        plantilla: 'curl -s https://api.cloudflare.com/client/v4/zones -H "X-Auth-Email: <EMAIL>" -H "X-Auth-Key: <KEY>"',
        nota: 'Sustituir <EMAIL> y <KEY>. Si en cambio es un API token usar el encabezado "Authorization: Bearer <KEY>" contra /user/tokens/verify.'
      }
    },
    referencias: [
      { label: 'Cloudflare: verificar un API token', url: 'https://developers.cloudflare.com/api/resources/user/subresources/tokens/methods/verify/' },
      { label: 'Cloudflare: Global API key y API tokens', url: 'https://developers.cloudflare.com/fundamentals/api/get-started/keys/' },
      { label: 'Cloudflare: hacer llamadas a la API', url: 'https://developers.cloudflare.com/fundamentals/api/how-to/make-api-calls/' }
    ]
  },
  'private-key': {
    id: 'private-key',
    categoria: 'Claves criptograficas',
    cwe: ['CWE-321', 'CWE-798'],
    vrt: 'Sensitive Data Exposure > Disclosure of Secrets',
    prioridad: 'P1',
    impacto: 'Una clave privada expuesta permite suplantar al servidor o servicio (TLS, SSH, firma) y descifrar trafico o firmar en su nombre.',
    pasos: [
      'Confirmar que el bloque PEM esta completo (BEGIN y END) y no es un ejemplo o el texto de documentacion.',
      'Guardar la clave en un archivo local con permisos restringidos; no subirla ni usarla contra el sistema.',
      'Localmente, con openssl, comprobar que es valida y obtener su huella o clave publica (por ejemplo openssl pkey -in archivo -pubout) sin conectarse a ningun servidor.',
      'Si hay un certificado asociado, comparar las claves publicas para saber que servicio compromete.',
      'Reportar sin incluir la clave completa y recomendar revocar y rotar.'
    ],
    comandos: [],
    referencias: [
      { label: 'OpenSSL: pkey', url: 'https://docs.openssl.org/master/man1/openssl-pkey/' },
      { label: 'CWE-321', url: 'https://cwe.mitre.org/data/definitions/321.html' }
    ]
  },
  'database-uri': {
    id: 'database-uri',
    categoria: 'Credenciales en la nube',
    cwe: ['CWE-798', 'CWE-312'],
    vrt: 'Sensitive Data Exposure > Hardcoded Credentials',
    prioridad: 'P1',
    impacto: 'Una URI de base de datos con usuario y contrasena puede dar acceso directo a los datos si el servicio es alcanzable.',
    pasos: [
      'Verificar si la URI incluye usuario, contrasena y host reales (no localhost ni valores de ejemplo).',
      'No conectarse a la base de datos sin autorizacion expresa del programa o del cliente.',
      'Comprobar solo de forma pasiva si el host es publico (resolucion DNS, rango de IP) sin abrir conexiones al servicio.',
      'Reportar con la URI censurada (ocultar la contrasena) y recomendar rotar la credencial y restringir el acceso por red.'
    ],
    comandos: [],
    referencias: [
      { label: 'OWASP: Testing for Weak Credentials', url: 'https://owasp.org/www-project-web-security-testing-guide/' },
      { label: 'CWE-798', url: 'https://cwe.mitre.org/data/definitions/798.html' }
    ]
  },
  'url-credentials': {
    id: 'url-credentials',
    categoria: 'Credenciales en URL',
    cwe: ['CWE-522', 'CWE-798'],
    vrt: 'Sensitive Data Exposure > Hardcoded Credentials',
    prioridad: 'P2',
    impacto: 'Una URL con usuario y contrasena embebidos expone credenciales que pueden servir para autenticarse en el servicio al que apunta.',
    pasos: [
      'Identificar el servicio al que apunta la URL y verificar que no es un valor de ejemplo.',
      'No autenticarse contra el servicio sin autorizacion expresa del programa o del cliente.',
      'Evaluar el impacto segun el tipo de servicio (repositorio, base de datos, panel, API).',
      'Reportar con la credencial censurada y recomendar rotarla y no incrustar credenciales en URLs.'
    ],
    comandos: [],
    referencias: [
      { label: 'RFC 3986: seccion 3.2.1 (userinfo)', url: 'https://www.rfc-editor.org/rfc/rfc3986#section-3.2.1' },
      { label: 'CWE-522', url: 'https://cwe.mitre.org/data/definitions/522.html' }
    ]
  },
  'jwt': {
    id: 'jwt',
    categoria: 'Tokens de sesion',
    cwe: ['CWE-522', 'CWE-200'],
    vrt: 'Sensitive Data Exposure > Token Leakage',
    prioridad: 'P3',
    impacto: 'Un JWT expuesto puede revelar claims internos y, si no ha expirado, permitir suplantar al usuario.',
    pasos: [
      'Decodificar el token sin red y revisar claims (exp, iss, sub, roles).',
      'Comprobar si ya expiro (claim exp).',
      'Reportar con la evidencia del contenido decodificado.'
    ],
    comandos: [
      {
        titulo: 'Decodificar payload (offline)',
        plantilla: 'echo {{VALOR}} | cut -d. -f2 | tr "_-" "/+" | base64 -d',
        nota: 'Sin trafico de red. tr pasa de base64url a base64; si base64 avisa por padding, anadir "=" o "==" al final del segmento.'
      }
    ],
    referencias: [
      { label: 'RFC 7519 (JWT)', url: 'https://www.rfc-editor.org/rfc/rfc7519' },
      { label: 'CWE-522', url: 'https://cwe.mitre.org/data/definitions/522.html' }
    ],
    valorSeguro: /^eyJ[A-Za-z0-9_-]{1,2000}\.[A-Za-z0-9_-]{1,2000}\.[A-Za-z0-9_-]{0,2000}$/
  },
  'saas-token': {
    id: 'saas-token',
    categoria: 'Tokens de servicios SaaS',
    cwe: ['CWE-798', 'CWE-200'],
    vrt: 'Sensitive Data Exposure > Disclosure of Secrets > For Publicly Accessible Asset',
    prioridad: 'P2',
    impacto: 'Un token de API de un proveedor SaaS valido da acceso a la cuenta o proyecto del dueno segun sus permisos (datos, costos, envio de mensajes, despliegues). La prioridad es una estimacion: depende del proveedor y de los permisos reales del token.',
    pasos: [
      'Identificar el proveedor por el prefijo del token y confirmar que no es un valor de ejemplo o de documentacion.',
      'Validar con UNA llamada de identidad de solo lectura al endpoint oficial del proveedor y detenerse ahi.',
      'No listar ni descargar datos, no crear ni modificar recursos, no enviar mensajes ni generar costo.',
      'Anotar el tipo de token, los permisos que revela la respuesta y la cuenta afectada; reportar con el token censurado.',
      'Recomendar revocar y rotar el token y usar permisos minimos y restricciones de IP o ambito cuando el proveedor lo permita.'
    ],
    comandos: [],
    valorSeguro: /^[A-Za-z0-9][A-Za-z0-9_.-]{7,511}$/,
    porPatron: {
      'GitHub Token': { titulo: 'Identidad del token en GitHub', plantilla: 'curl -s https://api.github.com/user -H "Authorization: Bearer {{VALOR}}"', nota: 'GET /user devuelve el usuario dueno del token; las cabeceras de la respuesta indican los scopes (curl -sI).', valorSeguro: /^(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,255}$/ },
      'GitHub Token (HTML)': { titulo: 'Identidad del token en GitHub', plantilla: 'curl -s https://api.github.com/user -H "Authorization: Bearer {{VALOR}}"', nota: 'GET /user devuelve el usuario dueno del token.', valorSeguro: /^(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,255}$/ },
      'GitHub OAuth Token': { titulo: 'Identidad del token en GitHub', plantilla: 'curl -s https://api.github.com/user -H "Authorization: Bearer {{VALOR}}"', nota: 'GET /user devuelve el usuario que autorizo la app OAuth.', valorSeguro: /^(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,255}$/ },
      'GitHub App Token': { titulo: 'Identidad del token en GitHub', plantilla: 'curl -s https://api.github.com/user -H "Authorization: Bearer {{VALOR}}"', nota: 'Un token de instalacion de GitHub App (ghs_) puede responder 403 en /user; en ese caso probar GET https://api.github.com/installation/repositories.', valorSeguro: /^(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,255}$/ },
      'GitHub Fine-Grained Token': { titulo: 'Identidad del token en GitHub', plantilla: 'curl -s https://api.github.com/user -H "Authorization: Bearer {{VALOR}}"', nota: 'GET /user devuelve el usuario dueno del token.', valorSeguro: /^github_pat_[A-Za-z0-9_]{22,255}$/ },
      'GitLab Token': { titulo: 'Identidad del token en GitLab', plantilla: 'curl -s "https://gitlab.com/api/v4/user" -H "PRIVATE-TOKEN: {{VALOR}}"', nota: 'Para una instancia self-managed sustituir gitlab.com por el host donde se encontro el token.', valorSeguro: /^glpat-[A-Za-z0-9_-]{20,255}$/ },
      'Stripe Secret Key': { titulo: 'Saldo de la cuenta Stripe (lectura)', plantilla: 'curl -s https://api.stripe.com/v1/balance -u "{{VALOR}}:"', nota: 'GET /v1/balance solo lee el saldo. Una clave test (sk_test_) no es un hallazgo de impacto.', valorSeguro: /^(sk|rk)_(live|test)_[A-Za-z0-9]{16,255}$/ },
      'Stripe Secret Key (HTML)': { titulo: 'Saldo de la cuenta Stripe (lectura)', plantilla: 'curl -s https://api.stripe.com/v1/balance -u "{{VALOR}}:"', nota: 'GET /v1/balance solo lee el saldo.', valorSeguro: /^(sk|rk)_(live|test)_[A-Za-z0-9]{16,255}$/ },
      'Stripe Restricted Key': { titulo: 'Saldo de la cuenta Stripe (lectura)', plantilla: 'curl -s https://api.stripe.com/v1/balance -u "{{VALOR}}:"', nota: 'Una clave restringida (rk_) puede carecer del permiso de saldo y responder 403: eso no la invalida; indica sus permisos.', valorSeguro: /^(sk|rk)_(live|test)_[A-Za-z0-9]{16,255}$/ },
      'Twilio SID': { titulo: 'Cuenta Twilio (lectura)', plantilla: 'curl -s -u "{{VALOR}}:<AUTH_TOKEN>" "https://api.twilio.com/2010-04-01/Accounts/{{VALOR}}.json"', nota: 'El Account SID por si solo no es secreto; hace falta el Auth Token (sustituir <AUTH_TOKEN>).', valorSeguro: /^AC[a-f0-9]{32}$/ },
      'Twilio Auth Token': { titulo: 'Cuenta Twilio (lectura)', plantilla: 'curl -s -u "<ACCOUNT_SID>:<AUTH_TOKEN>" "https://api.twilio.com/2010-04-01/Accounts/<ACCOUNT_SID>.json"', nota: 'Sustituir <ACCOUNT_SID> (AC...) y <AUTH_TOKEN> por los valores encontrados.' },
      'SendGrid API Key': { titulo: 'Permisos (scopes) de la API key de SendGrid', plantilla: 'curl -s https://api.sendgrid.com/v3/scopes -H "Authorization: Bearer {{VALOR}}"', nota: 'Solo lista los scopes de la propia key; no envia correo.', valorSeguro: /^SG\.[A-Za-z0-9]{22}\.[A-Za-z0-9_-]{43}$/ },
      'Mailgun API Key': { titulo: 'Dominios de la cuenta Mailgun (lectura)', plantilla: 'curl -s -u "api:{{VALOR}}" "https://api.mailgun.net/v4/domains"', nota: 'Usuario literal "api". Para cuentas en la region EU usar api.eu.mailgun.net.', valorSeguro: /^key-[0-9a-z]{32,128}$/ },
      'DigitalOcean Token': { titulo: 'Cuenta de DigitalOcean (lectura)', plantilla: 'curl -s https://api.digitalocean.com/v2/account -H "Authorization: Bearer {{VALOR}}"', nota: 'Requiere el scope account:read; un 403 no invalida el token.', valorSeguro: /^do[por]_v1_[A-Za-z0-9_-]{48,255}$/ },
      'Netlify Token': { titulo: 'Usuario actual en Netlify', plantilla: 'curl -s https://api.netlify.com/api/v1/user -H "Authorization: Bearer {{VALOR}}"', nota: 'Devuelve el perfil del dueno del token.', valorSeguro: /^nfp_[A-Za-z0-9]{36,255}$/ },
      'Heroku API Key': { titulo: 'Cuenta de Heroku (lectura)', plantilla: 'curl -s https://api.heroku.com/account -H "Accept: application/vnd.heroku+json; version=3" -H "Authorization: Bearer <TOKEN>"', nota: 'El hallazgo incluye el contexto (nombre de la variable), por eso el token va como marcador <TOKEN>.' },
      'Vercel Token': { titulo: 'Usuario actual en Vercel', plantilla: 'curl -s https://api.vercel.com/v2/user -H "Authorization: Bearer <TOKEN>"', nota: 'El hallazgo incluye el contexto, por eso el token va como marcador <TOKEN>.' },
      'HashiCorp Vault Token': { titulo: 'Informacion del propio token en Vault', plantilla: 'curl -s "https://<VAULT_HOST>/v1/auth/token/lookup-self" -H "X-Vault-Token: {{VALOR}}"', nota: 'Sustituir <VAULT_HOST> por el host de Vault (a menudo con :8200) visto junto al token. lookup-self solo consulta el propio token.', valorSeguro: /^s\.[A-Za-z0-9]{24}$/ },
      'Datadog API Key': { titulo: 'Validar la API key de Datadog', plantilla: 'curl -s "https://api.datadoghq.com/api/v1/validate" -H "DD-API-KEY: <API_KEY>"', nota: 'Responde 200 si la key es valida y 403 si no. Otras regiones usan api.datadoghq.eu, api.us3.datadoghq.com, etc. El token va como marcador <API_KEY>.' },
      'Anthropic API Key': { titulo: 'Listar modelos disponibles (lectura)', plantilla: 'curl -s https://api.anthropic.com/v1/models -H "x-api-key: {{VALOR}}" -H "anthropic-version: 2023-06-01"', nota: 'No genera tokens de inferencia. Una clave admin (sk-ant-admin01) puede no tener acceso a /v1/models.', valorSeguro: /^sk-ant-(api03|admin01)-[A-Za-z0-9_-]{85,255}$/ },
      'OpenAI Project Key': { titulo: 'Listar modelos disponibles (lectura)', plantilla: 'curl -s https://api.openai.com/v1/models -H "Authorization: Bearer {{VALOR}}"', nota: 'No genera tokens de inferencia ni costo.', valorSeguro: /^sk-proj-[A-Za-z0-9_-]{50,255}$/ },
      'Airtable API Key': { titulo: 'Identidad del token en Airtable', plantilla: 'curl -s https://api.airtable.com/v0/meta/whoami -H "Authorization: Bearer {{VALOR}}"', nota: 'No requiere scopes y solo devuelve el id del usuario.', valorSeguro: /^pat[A-Za-z0-9]{14}\.[A-Za-z0-9]{64}$/ }
    },
    referencias: [
      { label: 'GitHub: obtener el usuario autenticado', url: 'https://docs.github.com/en/rest/users/users#get-the-authenticated-user' },
      { label: 'GitLab: autenticacion de la API REST', url: 'https://docs.gitlab.com/api/rest/authentication/' },
      { label: 'Stripe: consultar el saldo', url: 'https://docs.stripe.com/api/balance/balance_retrieve' },
      { label: 'SendGrid: scopes de la key actual', url: 'https://www.twilio.com/docs/sendgrid/api-reference/api-key-permissions/retrieve-a-list-of-scopes-for-which-this-user-has-access' },
      { label: 'Twilio: cuenta (REST API)', url: 'https://www.twilio.com/docs/iam/api/account' },
      { label: 'Mailgun: autenticacion y dominios', url: 'https://documentation.mailgun.com/docs/mailgun/api-reference/authentication' },
      { label: 'DigitalOcean: informacion de la cuenta', url: 'https://docs.digitalocean.com/reference/api/reference/account/' },
      { label: 'Netlify: API (getCurrentUser)', url: 'https://open-api.netlify.com/' },
      { label: 'Heroku: Platform API (GET /account)', url: 'https://devcenter.heroku.com/articles/platform-api-reference' },
      { label: 'Vercel: obtener el usuario', url: 'https://vercel.com/docs/rest-api/reference/endpoints/user/get-the-user' },
      { label: 'Vault: token lookup-self', url: 'https://developer.hashicorp.com/vault/api-docs/auth/token' },
      { label: 'Datadog: validar API key', url: 'https://docs.datadoghq.com/api/latest/authentication/validate-api-key/' },
      { label: 'Anthropic: listar modelos', url: 'https://platform.claude.com/docs/en/api/models-list' },
      { label: 'OpenAI: listar modelos', url: 'https://developers.openai.com/api/reference/resources/models/methods/list' },
      { label: 'Airtable: whoami', url: 'https://airtable.com/developers/web/api/get-user-id-scopes' },
      { label: 'CWE-798', url: 'https://cwe.mitre.org/data/definitions/798.html' }
    ]
  },
  'webhook': {
    id: 'webhook',
    categoria: 'Webhooks expuestos',
    cwe: ['CWE-200', 'CWE-522'],
    vrt: 'Sensitive Data Exposure > Disclosure of Secrets > For Publicly Accessible Asset',
    prioridad: 'P3',
    impacto: 'Quien conozca la URL de un webhook entrante puede publicar mensajes en el canal del dueno (suplantacion, phishing interno). La prioridad es una estimacion.',
    pasos: [
      'Identificar el servicio por el dominio (Slack, Discord, Microsoft Teams u otro) y verificar que no es un valor de ejemplo.',
      'NO enviar mensajes de prueba al webhook: cualquier POST publica contenido en el canal de la victima. Si el programa exige demostrar la escritura, pedir autorizacion expresa y enviar un solo mensaje inocuo y claramente identificado.',
      'Slack y Microsoft Teams: no hay una consulta de solo lectura documentada para validar el webhook; la validacion es solo analisis del formato de la URL y de su contexto.',
      'Discord: un GET de la URL devuelve los metadatos del webhook (nombre, canal, servidor) sin enviar nada.',
      'Reportar con la URL censurada y recomendar revocar y regenerar el webhook.'
    ],
    comandos: [],
    porPatron: {
      'Discord Webhook': {
        titulo: 'Metadatos del webhook de Discord (GET, no publica)',
        plantilla: 'curl -s "https://discord.com/api/webhooks/<ID>/<TOKEN>"',
        nota: 'Sustituir <ID> y <TOKEN> por las dos ultimas partes de la URL. Es un GET: devuelve el objeto webhook y no envia ningun mensaje.'
      }
    },
    referencias: [
      { label: 'Discord: recurso Webhook (Get Webhook with Token)', url: 'https://docs.discord.com/developers/resources/webhook' },
      { label: 'CWE-200', url: 'https://cwe.mitre.org/data/definitions/200.html' }
    ]
  },
  'bearer-token': {
    id: 'bearer-token',
    categoria: 'Tokens de autorizacion',
    cwe: ['CWE-522', 'CWE-798'],
    vrt: 'Sensitive Data Exposure > Token Leakage',
    prioridad: 'P3',
    impacto: 'Un token Bearer, de acceso o una API key en una URL puede permitir actuar contra la API donde aparece mientras siga vigente; las claves en la query string tambien quedan en logs y referers.',
    pasos: [
      'Localizar el endpoint y el host donde aparece el token (la URL del hallazgo) y comprobar que no es un valor de ejemplo.',
      'Decodificar el token si es un JWT (claims y expiracion) antes de enviarlo a ningun sitio.',
      'Probar solo contra ese mismo host y con una peticion de lectura (HEAD/GET) a un endpoint inocuo, comparando la respuesta con y sin el token.',
      'No acceder a datos de otros usuarios ni usar el token contra otros hosts.',
      'Reportar con el token censurado y recomendar rotarlo, acortar su vida y no ponerlo en URLs.'
    ],
    comandos: [
      {
        titulo: 'Cabeceras del endpoint sin token (solo HEAD)',
        plantilla: 'curl -s -I "https://<HOST>/<RUTA>"',
        nota: 'Sustituir <HOST> y <RUTA> por el endpoint donde aparece el hallazgo; no se interpola la URL del hallazgo.'
      },
      {
        titulo: 'Cabeceras del mismo endpoint con el token (solo HEAD)',
        plantilla: 'curl -s -I "https://<HOST>/<RUTA>" -H "Authorization: Bearer <TOKEN>"',
        nota: 'Si la respuesta cambia (por ejemplo 401 a 200) el token es valido. Reemplazar <TOKEN> por el valor encontrado.'
      }
    ],
    referencias: [
      { label: 'RFC 6750 (Bearer Token Usage)', url: 'https://www.rfc-editor.org/rfc/rfc6750' },
      { label: 'CWE-522', url: 'https://cwe.mitre.org/data/definitions/522.html' }
    ]
  },
  'secret-generic': {
    id: 'secret-generic',
    categoria: 'Secretos genericos en codigo',
    cwe: ['CWE-798', 'CWE-259'],
    vrt: 'Sensitive Data Exposure > Disclosure of Secrets > For Internal Asset',
    prioridad: 'P3',
    impacto: 'Un secreto o contrasena en el codigo cliente puede ser una credencial real o un valor de ejemplo; su impacto depende de a que servicio da acceso. La prioridad es una estimacion.',
    pasos: [
      'Abrir el contexto del hallazgo y decidir si es un valor real, un placeholder (changeme, xxx, example) o un nombre de campo sin valor.',
      'Identificar a que servicio pertenece (API, panel, base de datos) por el codigo cercano y las URLs asociadas.',
      'Revision manual: no probar la credencial contra el servicio sin autorizacion expresa del programa.',
      'Si el servicio tiene una ficha especifica (token SaaS, JWT, URL con credenciales), seguir esos pasos.',
      'Reportar con el valor censurado, el archivo y la linea, y recomendar rotarlo y moverlo al servidor.'
    ],
    comandos: [],
    referencias: [
      { label: 'CWE-798', url: 'https://cwe.mitre.org/data/definitions/798.html' },
      { label: 'OWASP: gestion de secretos', url: 'https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html' }
    ]
  },
  'file-exposure': {
    id: 'file-exposure',
    categoria: 'Archivos y paneles expuestos',
    cwe: ['CWE-538', 'CWE-200'],
    vrt: 'Server Security Misconfiguration > Exposed Portal / Sensitive Data Exposure > Disclosure of Secrets',
    prioridad: 'P3',
    impacto: 'Un archivo, repositorio, panel, especificacion o traza expuesta publicamente puede revelar credenciales, codigo fuente, rutas internas o la estructura de la API. La prioridad es una estimacion y depende de lo que contenga el recurso (un .env o .git con secretos reales es P1/P2).',
    pasos: [
      'Abrir la URL del hallazgo en el navegador y confirmar que responde 200 y que el contenido es real (no una pagina 404 personalizada ni un redirect a login).',
      'Comprobar con HEAD (curl -s -I) el codigo de estado y el Content-Type sin descargar el cuerpo completo.',
      'Leer solo lo minimo para probar la exposicion; no descargar el repositorio completo ni volcar datos, y no usar credenciales encontradas contra otros servicios.',
      'Si el recurso contiene secretos, aplicar la ficha del tipo de secreto (sin probarlos sin autorizacion).',
      'Reportar con la URL exacta, el codigo de respuesta y una captura con los valores sensibles censurados; recomendar quitar el recurso del servidor web o restringir el acceso.'
    ],
    comandos: [
      {
        titulo: 'Cabeceras del recurso (solo HEAD)',
        plantilla: 'curl -s -I "https://<HOST>/<RUTA>"',
        nota: 'Sustituir <HOST> y <RUTA> por la URL del hallazgo; no se interpola el contenido del hallazgo porque proviene del sitio analizado.'
      }
    ],
    referencias: [
      { label: 'OWASP WSTG: archivos antiguos, de respaldo y sin referenciar', url: 'https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/04-Review_Old_Backup_and_Unreferenced_Files_for_Sensitive_Information' },
      { label: 'CWE-538', url: 'https://cwe.mitre.org/data/definitions/538.html' },
      { label: 'CWE-200', url: 'https://cwe.mitre.org/data/definitions/200.html' }
    ]
  },
  'client-logic': {
    id: 'client-logic',
    categoria: 'Logica del lado del cliente',
    cwe: ['CWE-79', 'CWE-602'],
    vrt: 'Cross-Site Scripting (XSS) / Broken Authentication and Session Management (segun el caso)',
    prioridad: 'P4',
    impacto: 'Patrones de codigo cliente (eval, innerHTML, postMessage sin origen, contaminacion de prototipos, roles o sesion decididos en el navegador) son indicios: solo son una vulnerabilidad si un dato controlable por el atacante llega al sumidero. La prioridad es una estimacion y sube si se demuestra la explotacion.',
    pasos: [
      'Abrir el archivo y la linea del hallazgo y leer el codigo alrededor: identificar la fuente del dato (URL, postMessage, storage, respuesta de API) y el sumidero.',
      'Determinar si el dato es controlable por un atacante y si pasa por validacion o codificacion antes de llegar al sumidero.',
      'Si hay una cadena fuente-sumidero plausible, describir una prueba de concepto en prosa (que entrada se manipula, que ocurre) y validarla solo en un entorno autorizado y con un payload inocuo (por ejemplo, alert con un identificador propio).',
      'Para decisiones de rol o sesion en el cliente, comprobar si el servidor las vuelve a validar; la logica solo del cliente no es un control de acceso.',
      'Reportar con archivo, linea, flujo del dato y el impacto demostrado; si no se llega a demostrar, indicarlo como hallazgo informativo.'
    ],
    comandos: [],
    referencias: [
      { label: 'OWASP: prevencion de DOM-based XSS', url: 'https://cheatsheetseries.owasp.org/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.html' },
      { label: 'MDN: window.postMessage (seguridad del origen)', url: 'https://developer.mozilla.org/en-US/docs/Web/API/Window/postMessage' },
      { label: 'CWE-79', url: 'https://cwe.mitre.org/data/definitions/79.html' },
      { label: 'CWE-602', url: 'https://cwe.mitre.org/data/definitions/602.html' }
    ]
  },
  'posture': {
    id: 'posture',
    categoria: 'Postura de cabeceras y divulgacion de version',
    cwe: ['CWE-693', 'CWE-200'],
    vrt: 'Server Security Misconfiguration > Missing Secure Headers',
    prioridad: 'P5',
    impacto: 'Cabeceras de seguridad ausentes o versiones reveladas debilitan las defensas en profundidad y facilitan el reconocimiento, pero por si solas rara vez son un hallazgo aceptado por los programas. La prioridad es una estimacion (P5 es habitual como informativo).',
    pasos: [
      'Confirmar la cabecera con una peticion HEAD o con las herramientas de desarrollo del navegador (pestana Network) en la pagina afectada.',
      'Comprobar si la proteccion existe por otra via (por ejemplo, frame-ancestors en CSP sustituye a X-Frame-Options).',
      'Evaluar si la ausencia habilita un ataque concreto (clickjacking sobre una accion sensible, XSS sin mitigacion); sin eso, tratarlo como informativo.',
      'Para divulgacion de version, buscar si esa version tiene CVE conocidos aplicables y alcanzables; no ejecutar exploits.',
      'Reportar solo si el programa acepta este tipo de hallazgo; recomendar la cabecera o el valor concreto.'
    ],
    comandos: [
      {
        titulo: 'Cabeceras de respuesta (solo HEAD)',
        plantilla: 'curl -s -I "https://<HOST>/"',
        nota: 'Sustituir <HOST> por el host analizado y revisar las cabeceras de seguridad y Server/X-Powered-By.'
      }
    ],
    referencias: [
      { label: 'OWASP Secure Headers Project', url: 'https://owasp.org/www-project-secure-headers/' },
      { label: 'MDN: Content-Security-Policy', url: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP' },
      { label: 'CWE-693', url: 'https://cwe.mitre.org/data/definitions/693.html' }
    ]
  },
  'recon': {
    id: 'recon',
    categoria: 'Reconocimiento',
    cwe: ['CWE-200'],
    vrt: 'Sensitive Data Exposure > Disclosure of Secrets > For Internal Asset',
    prioridad: 'P5',
    impacto: 'URLs, endpoints, hosts internos, correos e identificadores publicos amplian la superficie de ataque conocida; por si solos suelen ser informativos. La prioridad y el CWE son estimaciones.',
    pasos: [
      'Anotar el dato (endpoint, host, correo, IP o identificador) y el archivo donde aparece.',
      'Decidir si es realmente interno o sensible: muchos identificadores de cliente, DSN o claves publicables estan pensados para ser publicos.',
      'Usarlo como punto de partida para pruebas dentro del alcance (autenticacion, autorizacion, exposicion de datos) y no probar hosts fuera del alcance del programa.',
      'Reportar solo si se encadena con un impacto concreto; en otro caso, conservarlo como nota de reconocimiento.'
    ],
    comandos: [],
    referencias: [
      { label: 'OWASP WSTG: recopilacion de informacion', url: 'https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/01-Information_Gathering/README' },
      { label: 'CWE-200', url: 'https://cwe.mitre.org/data/definitions/200.html' }
    ]
  },
  'pii': {
    id: 'pii',
    categoria: 'Datos personales expuestos',
    cwe: ['CWE-359', 'CWE-200'],
    vrt: 'Sensitive Data Exposure > Disclosure of Secrets > PII Leakage',
    prioridad: 'P2',
    impacto: 'Un identificador personal real (por ejemplo, un SSN) en el codigo cliente es una fuga de datos personales con implicaciones legales. Muchos hallazgos son datos de prueba con formato valido; la prioridad es una estimacion.',
    pasos: [
      'Revisar el contexto: confirmar si es un dato real o de prueba (rangos invalidos como 000, 666 o 9xx, documentacion, fixtures).',
      'No buscar, verificar ni usar el dato contra ningun servicio; no almacenarlo mas alla de lo necesario para el reporte.',
      'Reportar con el dato censurado (solo los ultimos digitos), el archivo y la linea.',
      'Recomendar eliminarlo del recurso publico y evaluar la notificacion que corresponda.'
    ],
    comandos: [],
    referencias: [
      { label: 'CWE-359', url: 'https://cwe.mitre.org/data/definitions/359.html' }
    ]
  },
  'xss-candidate': {
    id: 'xss-candidate',
    categoria: 'Pista de XSS (generada por IA)',
    cwe: ['CWE-79'],
    vrt: 'Cross-Site Scripting (XSS)',
    prioridad: 'P3',
    impacto: 'Pista de XSS basada en DOM propuesta por la IA: una fuente controlable por el usuario podria llegar a un sumidero que interpreta HTML o JavaScript. Es una hipotesis sin confirmar; la prioridad P3 es una estimacion y depende del contexto real.',
    pasos: [
      'Esto es una pista de la IA, no una vulnerabilidad confirmada: validarla manualmente antes de reportar.',
      'Probar solo en sistemas propios o dentro del alcance autorizado del programa.',
      'Abrir la pagina del hallazgo en el navegador con la consola de desarrollador abierta.',
      'Usar como valor la marca <MARCA> (una cadena unica inofensiva) en el parametro o la fuente indicada y comprobar en el DOM (pestana Elements) si se refleja y en que contexto.',
      'Si la marca llega a un sumidero, probar una unica carga inocua que solo escriba <MARCA> en la consola; no usar cargas que envien datos, hagan peticiones de red o lean cookies.',
      'Registrar la evidencia (captura del DOM o de la consola) y comparar con el comportamiento esperado si estuviera corregido.'
    ],
    porSumidero: {
      'innerHTML': { pasos: [
        'Pista: la fuente llega a innerHTML. Probar solo en sistemas propios o dentro del alcance autorizado.',
        'Enviar como valor la carga inocua: <img src="data:," onerror="console.log(\'<MARCA>\')"> (URL-codificada si va en la URL).',
        'Abrir la consola: si aparece <MARCA>, el HTML se interpreto; si solo se ve como texto en el DOM, el valor se escapa.',
        'Documentar el DOM resultante (Elements) y la salida de la consola.'
      ] },
      'outerHTML': { pasos: [
        'Pista: la fuente llega a outerHTML. Probar solo en sistemas propios o dentro del alcance autorizado.',
        'Enviar como valor la carga inocua: <img src="data:," onerror="console.log(\'<MARCA>\')">.',
        'Comprobar en la consola si aparece <MARCA> y revisar en Elements el nodo reemplazado.',
        'Documentar el DOM resultante y la salida de la consola.'
      ] },
      'document.write': { pasos: [
        'Pista: la fuente llega a document.write. Probar solo en sistemas propios o dentro del alcance autorizado.',
        'Enviar como valor la carga inocua: <script>console.log("<MARCA>")</script>.',
        'Recargar la pagina con el valor y comprobar en la consola si aparece <MARCA>.',
        'Documentar el DOM resultante y la salida de la consola.'
      ] },
      'insertAdjacentHTML': { pasos: [
        'Pista: la fuente llega a insertAdjacentHTML. Probar solo en sistemas propios o dentro del alcance autorizado.',
        'Enviar como valor la carga inocua: <img src="data:," onerror="console.log(\'<MARCA>\')">.',
        'Comprobar en la consola si aparece <MARCA> y revisar en Elements el nodo insertado.',
        'Documentar el DOM resultante y la salida de la consola.'
      ] },
      'jquery-html': { pasos: [
        'Pista: la fuente llega a un metodo html()/append() de jQuery. Probar solo en sistemas propios o dentro del alcance autorizado.',
        'Enviar como valor la carga inocua: <img src="data:," onerror="console.log(\'<MARCA>\')">.',
        'Comprobar en la consola si aparece <MARCA>; jQuery puede ejecutar scripts insertados, pero la carga con onerror basta para validar.',
        'Documentar el DOM resultante y la salida de la consola.'
      ] },
      'eval/Function': { pasos: [
        'Pista: la fuente llega a eval o new Function. Probar solo en sistemas propios o dentro del alcance autorizado.',
        'Enviar como valor la carga inocua: console.log("<MARCA>") (ajustar el cierre de comillas o parentesis al contexto observado en el codigo).',
        'Comprobar en la consola si aparece <MARCA>; si hay error de sintaxis, el valor llega al sumidero pero el contexto exige otro cierre.',
        'Documentar el codigo que recibe el valor y la salida de la consola.'
      ] },
      'setTimeout-string': { pasos: [
        'Pista: la fuente llega a setTimeout/setInterval como cadena. Probar solo en sistemas propios o dentro del alcance autorizado.',
        'Enviar como valor la carga inocua: console.log("<MARCA>") (ajustar al contexto observado en el codigo).',
        'Esperar el tiempo del temporizador y comprobar en la consola si aparece <MARCA>.',
        'Documentar el codigo que recibe el valor y la salida de la consola.'
      ] },
      'dangerouslySetInnerHTML': { pasos: [
        'Pista: la fuente llega a dangerouslySetInnerHTML (React). Probar solo en sistemas propios o dentro del alcance autorizado.',
        'Enviar como valor la carga inocua: <img src="data:," onerror="console.log(\'<MARCA>\')">.',
        'Comprobar en la consola si aparece <MARCA> y revisar en Elements el nodo renderizado.',
        'Documentar el DOM resultante y la salida de la consola.'
      ] },
      'href/src-javascript': { pasos: [
        'Pista: la fuente llega a un atributo href o src. Probar solo en sistemas propios o dentro del alcance autorizado.',
        'Enviar como valor la carga inocua: javascript:console.log("<MARCA>").',
        'Inspeccionar en Elements si el atributo conserva el esquema javascript: y hacer clic en el enlace; comprobar si aparece <MARCA> en la consola.',
        'Documentar el atributo resultante y la salida de la consola.'
      ] },
      'srcdoc': { pasos: [
        'Pista: la fuente llega al atributo srcdoc de un iframe. Probar solo en sistemas propios o dentro del alcance autorizado.',
        'Enviar como valor la carga inocua: <img src="data:," onerror="console.log(\'<MARCA>\')">.',
        'Comprobar en la consola (contexto del iframe) si aparece <MARCA> y revisar el iframe en Elements.',
        'Documentar el DOM resultante y la salida de la consola.'
      ] },
      'otra': { pasos: [
        'Pista: el sumidero no esta catalogado. Probar solo en sistemas propios o dentro del alcance autorizado.',
        'Localizar en el codigo como llega la fuente al sumidero y que contexto tiene (HTML, atributo, JavaScript).',
        'Enviar como valor la marca <MARCA> y comprobar en Elements donde aparece; luego usar una carga inocua adecuada al contexto que solo escriba <MARCA> en la consola.',
        'Documentar el DOM resultante y la salida de la consola.'
      ] }
    },
    comandos: [
      {
        titulo: 'Ver si la marca se refleja en la respuesta del servidor (solo lectura)',
        plantilla: 'curl -s "https://<HOST>/<RUTA>?{{PARAM}}=<MARCA>"',
        nota: 'Sustituir <HOST>, <RUTA> y <MARCA> a mano. Solo detecta reflejo del lado servidor; los sumideros del DOM se validan en el navegador.'
      }
    ],
    evidencia: [
      'URL exacta probada (completa, con parametros o fragmento).',
      'Parametro o fuente y el valor exacto usado.',
      'Navegador y version.',
      'Pasos numerados para reproducir.',
      'Resultado observado: captura del DOM (Elements) o de la consola.',
      'Resultado esperado si estuviera corregido (el valor se muestra como texto y no se interpreta).',
      'Fecha de la prueba y cuenta de prueba usada (si aplica).'
    ],
    referencias: [
      { label: 'OWASP: DOM based XSS Prevention Cheat Sheet', url: 'https://cheatsheetseries.owasp.org/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.html' },
      { label: 'PortSwigger: DOM-based XSS', url: 'https://portswigger.net/web-security/cross-site-scripting/dom-based' },
      { label: 'CWE-79', url: 'https://cwe.mitre.org/data/definitions/79.html' }
    ]
  },
  'idor-candidate': {
    id: 'idor-candidate',
    categoria: 'Pista de IDOR (generada por IA)',
    cwe: ['CWE-639', 'CWE-284'],
    vrt: 'Broken Access Control (BAC) > Insecure Direct Object References (IDOR)',
    prioridad: 'P3',
    impacto: 'Pista de IDOR propuesta por la IA: un endpoint con identificador de objeto podria no verificar que el objeto pertenece al usuario. Es una hipotesis sin confirmar; la prioridad P3 es una estimacion y depende de los datos expuestos.',
    pasos: [
      'Esto es una pista de la IA, no una vulnerabilidad confirmada: validarla manualmente antes de reportar.',
      'Probar solo con dos cuentas propias (A y B) o autorizadas, dentro del alcance del programa; nunca con datos de terceros.',
      'Con la cuenta A, crear o identificar un objeto propio y anotar su identificador.',
      'Con la cuenta B, crear o identificar un objeto propio y anotar su identificador.',
      'Pedir el objeto de B usando el token de A (<TOKEN_A>) con el comando de solo lectura (GET) y comparar con la respuesta que recibe B, el propietario.',
      'Si A recibe los datos de B (mismo contenido, no un 403/404), documentar la diferencia entre ambas respuestas y detenerse: no recorrer identificadores ni descargar datos masivamente.'
    ],
    comandos: [
      {
        titulo: 'Pedir un objeto de la cuenta B con el token de la cuenta A (solo lectura)',
        plantilla: 'curl -s -H "Authorization: Bearer <TOKEN_A>" "https://<HOST>/<RUTA>"',
        nota: 'Sustituir <HOST>, <RUTA> (con el identificador del objeto de B) y <TOKEN_A> a mano. Solo GET; no probar metodos que modifiquen datos.'
      }
    ],
    evidencia: [
      'URL exacta probada (host, ruta e identificador del objeto).',
      'Parametro o identificador y el valor usado (el de B pedido desde A).',
      'Navegador o cliente y version (por ejemplo, version de curl).',
      'Pasos numerados para reproducir con las dos cuentas.',
      'Resultado observado: respuesta de A frente a respuesta de B (codigo HTTP y cuerpo, sin datos personales reales).',
      'Resultado esperado si estuviera corregido (403 o 404 para A sobre el objeto de B).',
      'Fecha de la prueba y cuentas de prueba usadas (A y B).'
    ],
    referencias: [
      { label: 'OWASP: IDOR Prevention Cheat Sheet', url: 'https://cheatsheetseries.owasp.org/cheatsheets/Insecure_Direct_Object_Reference_Prevention_Cheat_Sheet.html' },
      { label: 'CWE-639', url: 'https://cwe.mitre.org/data/definitions/639.html' },
      { label: 'CWE-284', url: 'https://cwe.mitre.org/data/definitions/284.html' }
    ]
  },
  'generico': {
    id: 'generico',
    categoria: 'Hallazgo general',
    cwe: [],
    vrt: 'Other',
    prioridad: 'P4',
    impacto: 'Revisar manualmente el contexto del hallazgo para determinar su impacto.',
    pasos: [
      'Abrir la URL del hallazgo y revisar el contexto.',
      'Determinar si el dato es sensible y alcanzable sin autenticacion.'
    ],
    comandos: [],
    referencias: [
      { label: 'OWASP Web Security Testing Guide', url: 'https://owasp.org/www-project-web-security-testing-guide/' }
    ]
  }
};

var PATTERN_TO_FAMILY = {
  'AWS Access Key ID': 'aws-keys',
  'AWS STS Temporary Key': 'aws-keys',
  'AWS Access Key (HTML)': 'aws-keys',
  'AWS Secret Access Key': 'aws-keys',
  'AWS Session Token': 'aws-keys',
  'Google API Key': 'google-api-key',
  'Google API Key (HTML)': 'google-api-key',
  'GCP Service Account': 'gcp-service-account',
  'GCP Private Key ID': 'gcp-service-account',
  'Azure Storage Account Key': 'azure',
  'Azure Connection String': 'azure',
  'Azure SAS Token': 'azure',
  'Azure Subscription ID': 'azure',
  'Azure Tenant ID': 'azure',
  'Firebase URL': 'firebase',
  'Firebase Config': 'firebase',
  'Cloudflare API Key': 'cloudflare',
  'Cloudflare Zone ID': 'cloudflare',
  'Cloudflare Account ID': 'cloudflare',
  'CF-Origin-Auth': 'cloudflare',
  'Private Key': 'private-key',
  'Private Key (HTML)': 'private-key',
  'Database URI': 'database-uri',
  'Database URI (HTML)': 'database-uri',
  'URL with Credentials': 'url-credentials',
  'URL con Credenciales (HTML)': 'url-credentials',
  'JWT Token': 'jwt',
  'JWT Token (HTML)': 'jwt',
  // Tokens SaaS (los que no tienen entrada en porPatron quedan solo con pasos)
  'GitHub Token': 'saas-token', 'GitHub Token (HTML)': 'saas-token', 'GitHub OAuth Token': 'saas-token',
  'GitHub App Token': 'saas-token', 'GitHub Fine-Grained Token': 'saas-token', 'GitLab Token': 'saas-token',
  'Stripe Secret Key': 'saas-token', 'Stripe Secret Key (HTML)': 'saas-token', 'Stripe Restricted Key': 'saas-token',
  'Twilio SID': 'saas-token', 'Twilio Auth Token': 'saas-token', 'SendGrid API Key': 'saas-token',
  'Mailgun API Key': 'saas-token', 'DigitalOcean Token': 'saas-token', 'Netlify Token': 'saas-token',
  'Heroku API Key': 'saas-token', 'Vercel Token': 'saas-token', 'HashiCorp Vault Token': 'saas-token',
  'Mapbox Token': 'saas-token', 'Mapbox Secret Token': 'saas-token', 'Datadog API Key': 'saas-token',
  'Okta API Token': 'saas-token', 'New Relic License Key': 'saas-token', 'Anthropic API Key': 'saas-token',
  'OpenAI Project Key': 'saas-token', 'HuggingFace Token': 'saas-token', 'Airtable API Key': 'saas-token',
  'Slack Token': 'saas-token',
  'Superficie de API expuesta': 'recon',
  'Slack Webhook': 'webhook', 'Discord Webhook': 'webhook', 'Generic Webhook URL': 'webhook',
  'Bearer Token': 'bearer-token', 'Access Token': 'bearer-token', 'Authorization Header Value': 'bearer-token',
  'API Key in URL Query String': 'bearer-token', 'Bearer Token en Atributo': 'bearer-token',
  'Generic API Key': 'secret-generic', 'Client Secret': 'secret-generic', 'Secret Key': 'secret-generic',
  'Password in JS': 'secret-generic', 'Hardcoded Secret Keyword': 'secret-generic',
  'Hardcoded Users Map': 'secret-generic', 'Test/Dev Credentials': 'secret-generic',
  // secret-generic
  'GitLab Runner Token': 'secret-generic',
  'Discord Bot Token': 'secret-generic',
  'Postmark Server Token': 'secret-generic',
  'NPM Token': 'secret-generic',
  'Square Access Token': 'secret-generic',
  'PayPal Client ID/Secret': 'secret-generic',
  'Terraform Cloud Token': 'secret-generic',
  'PyPI Token': 'secret-generic',
  'Databricks Token': 'secret-generic',
  'Linear API Key': 'secret-generic',
  'Doppler Token': 'secret-generic',
  'PlanetScale Token': 'secret-generic',
  'Supabase Service Key': 'secret-generic',
  'Cloudinary URL': 'secret-generic',
  'Hardcoded TODO with Creds': 'secret-generic',
  'Comentario HTML con Credencial': 'secret-generic',
  'Atributo data- con Token/Key': 'secret-generic',
  'Input Oculto - Token/Key': 'secret-generic',
  'High Entropy String': 'secret-generic',
  // pii
  'US Social Security Number': 'pii',
  // file-exposure
  '.env File URL': 'file-exposure',
  'PHP Info Exposure': 'file-exposure',
  'WP User Enumeration': 'file-exposure',
  'Framework Error Leak': 'file-exposure',
  '.git Exposure': 'file-exposure',
  'Swagger/OpenAPI Path': 'file-exposure',
  'Swagger/OpenAPI Spec': 'file-exposure',
  'GraphQL Schema Exposed': 'file-exposure',
  'Source Map URL': 'file-exposure',
  'Hosting Panel Path': 'file-exposure',
  'Stack Trace Leak': 'file-exposure',
  'WP REST API Endpoint': 'file-exposure',
  'WP Revision History': 'file-exposure',
  'WP Template Path': 'file-exposure',
  'WP Author ID': 'file-exposure',
  'cPanel/WHM Link': 'file-exposure',
  'Plesk/DirectAdmin Link': 'file-exposure',
  'Link Admin/Interno': 'file-exposure',
  'Admin Path': 'file-exposure',
  'WordPress REST API Exposure': 'file-exposure',
  'Debug Mode Exposed': 'file-exposure',
  'S3 Bucket URL': 'file-exposure',
  'CI/CD Config': 'file-exposure',
  // client-logic
  'postMessage Wildcard Origin': 'client-logic',
  'Prototype Pollution': 'client-logic',
  'eval() Obfuscacion': 'client-logic',
  'eval() Codigo Dinamico': 'client-logic',
  'new Function() Codigo Dinamico': 'client-logic',
  'innerHTML Dinamico': 'client-logic',
  'innerHTML Dinamico (minificado)': 'client-logic',
  'setTimeout with String': 'client-logic',
  'document.write() Usage': 'client-logic',
  'SVG with onload': 'client-logic',
  'document.domain Assignment': 'client-logic',
  'window.open': 'client-logic',
  'Location Redirect Path': 'client-logic',
  'Client-side Auth Session': 'client-logic',
  'Hardcoded Role Assignment': 'client-logic',
  'console.log Sensitive Data': 'client-logic',
  'process.env Sensitive Var': 'client-logic',
  'Angular Prod Mode Off': 'client-logic',
  'Debug Mode Enabled': 'client-logic',
  'CORS Wildcard in Code': 'client-logic',
  'Access-Control-Allow-Origin: *': 'client-logic',
  'Next.js Hydration Data': 'client-logic',
  'Nuxt.js State Leak': 'client-logic',
  'Redux State Leak': 'client-logic',
  'Config Global window.__': 'client-logic',
  'Next.js Data Script': 'client-logic',
  'Next.js Public Env Var': 'client-logic',
  'Campo de Contrasena': 'client-logic',
  'Meta CSRF Token': 'client-logic',
  'fetch() call': 'client-logic',
  'XMLHttpRequest': 'client-logic',
  // posture
  'Server Disclosure': 'posture',
  'Technology Version Disclosure': 'posture',
  'CMS Version Disclosure': 'posture',
  'Version Disclosure': 'posture',
  'WordPress Version': 'posture',
  'Missing Content-Security-Policy': 'posture',
  'Missing HSTS': 'posture',
  'Missing X-Content-Type-Options': 'posture',
  'Missing X-Frame-Options': 'posture',
  'Missing Referrer-Policy': 'posture',
  'Missing Permissions-Policy': 'posture',
  // recon
  'Stripe Publishable Key': 'recon',
  'Internal IP Address': 'recon',
  'Internal Hostname': 'recon',
  'Sentry DSN': 'recon',
  'Email Address': 'recon',
  'Internal API Endpoint': 'recon',
  'Backend Script Endpoint': 'recon',
  'GraphQL Endpoint': 'recon',
  'WebSocket Endpoint': 'recon',
  'Base64 Data URI': 'recon',
  'URL de Base de API': 'recon',
  'URL de Servicio Descubierta': 'recon',
  'OAuth Client ID': 'recon',
  'JSON Web Key (JWK)': 'recon',
  'LDAP Server': 'recon',
  'Action de Formulario': 'recon',
  'data-src/url con Endpoint': 'recon',
  'YouTube Video': 'recon',
  'Maps Embed URL': 'recon',
  'Google Form URL': 'recon',
  'WP Content Path': 'recon',
  // pistas de IA (Deep IA): ruteadas por nombre exacto en getFichaFor
  '[DIA] Posible XSS': 'xss-candidate',
  '[DIA] Posible IDOR': 'idor-candidate'
};

// Validador de solo lectura por ALLOWLIST: todo lo no listado explicitamente se rechaza.
var RO_ALLOWED_CHARS = /^[A-Za-z0-9 _.:\/=,+"|-]*$/;
var RO_AWS_ENV = { AWS_ACCESS_KEY_ID: 1, AWS_SECRET_ACCESS_KEY: 1, AWS_SESSION_TOKEN: 1, AWS_DEFAULT_REGION: 1 };
var RO_AWS_COMMANDS = { 'sts get-caller-identity': 1 };
var RO_CURL_CLUSTER = /^-[sSiIkLv]+$/;
var RO_CURL_LONG = { '--silent': 1, '--show-error': 1, '--include': 1, '--head': 1, '--location': 1, '--insecure': 1, '--verbose': 1 };
var RO_CURL_WITH_VALUE = { '-H': 1, '--header': 1, '-u': 1, '--user': 1, '--max-time': 1, '-m': 1 };
var RO_URL = /^https?:\/\/[A-Za-z0-9_.:\/=,+-]+$/;

var RO_QUOTED_URL = /"(?:https?:\/\/|PLACEHOLDER)[A-Za-z0-9_.:\/=,+&?-]+"/g;

function roSegmentOk(tokens) {
  var i = 0;
  var prog;
  while (i < tokens.length && /^[A-Za-z_][A-Za-z0-9_]*=/.test(tokens[i])) {
    if (!Object.prototype.hasOwnProperty.call(RO_AWS_ENV, tokens[i].split('=')[0])) return false;
    i++;
  }
  prog = tokens[i];
  var args = tokens.slice(i + 1);
  var hasEnv = i > 0;
  if (!prog) return false;
  if (prog === 'aws') {
    if (args.length < 2) return false;
    if (!Object.prototype.hasOwnProperty.call(RO_AWS_COMMANDS, args[0] + ' ' + args[1])) return false;
    for (var a = 2; a < args.length; a++) {
      if (args[a] === '--output' && /^(json|text|table)$/.test(args[a + 1] || '')) { a++; continue; }
      if (args[a] === '--region' && /^[a-z0-9-]+$/.test(args[a + 1] || '')) { a++; continue; }
      return false;
    }
    return true;
  }
  if (hasEnv) return false;
  if (prog === 'echo') return true;
  if (prog === 'cut') {
    if (!args.length) return false;
    return args.every(function(t) { return /^-[df][A-Za-z0-9.,]*$/.test(t); });
  }
  if (prog === 'base64') {
    return args.length === 1 && /^(-d|-D|--decode)$/.test(args[0]);
  }
  if (prog === 'curl') {
    var urls = 0;
    for (var j = 0; j < args.length; j++) {
      var t = args[j];
      if (Object.prototype.hasOwnProperty.call(RO_CURL_WITH_VALUE, t)) {
        if (j + 1 >= args.length || args[j + 1].charAt(0) === '-') return false;
        j++;
      } else if (RO_CURL_CLUSTER.test(t) || Object.prototype.hasOwnProperty.call(RO_CURL_LONG, t)) {
        continue;
      } else if (RO_URL.test(t)) {
        urls++;
      } else {
        return false;
      }
    }
    return urls === 1;
  }
  if (prog === 'tr') return args.length === 2 && args[0] === 'QUOTED' && args[1] === 'QUOTED';
  return false;
}

function isReadOnlyCommand(cmd) {
  if (typeof cmd !== 'string' || !cmd.trim()) return false;
  // Los marcadores <VALOR>/<SECRET> son texto inerte
  var s = cmd.replace(/<[A-Z_]+>/g, 'PLACEHOLDER');
  // URL http(s) (o marcador) entre comillas dobles puede llevar ? y &: contenido inerte para el shell
  s = s.replace(RO_QUOTED_URL, 'https://qurl.invalid/x');
  // Cabecera Accept exacta de la API de Heroku (lleva ';'): solo esa cadena literal, entre comillas dobles
  s = s.split('"Accept: application/vnd.heroku+json; version=3"').join('"Accept: heroku"');
  // Cadenas entre comillas dobles: contenido inerte (ya sin @ ni metacaracteres por el filtro de caracteres)
  if (!RO_ALLOWED_CHARS.test(s)) return false;
  s = s.replace(/"[^"]*"/g, 'QUOTED');
  if (s.indexOf('"') !== -1) return false;
  var segments = s.split('|');
  for (var i = 0; i < segments.length; i++) {
    var tokens = segments[i].trim().split(/ +/);
    if (!tokens[0] || !roSegmentOk(tokens)) return false;
  }
  return true;
}

function safeValue(valor, familia) {
  if (typeof valor !== 'string') return null;
  var re = (familia && familia.valorSeguro) || SAFE_VALUE_DEFAULT;
  return re.test(valor) ? valor : null;
}

// Copia propia de LEAD_PARAM_RE (patterns.js); un test comprueba que son identicas.
var LEAD_PARAM_RE_LOCAL = /^[A-Za-z_][A-Za-z0-9_\-]{0,40}$/;

function fillTemplate(tpl, valor, param) {
  return tpl.split('{{VALOR}}').join(valor).split('{{PARAM}}').join(param || '<PARAM>');
}

function leadOf(finding) {
  var l = finding && finding.lead;
  return (l && typeof l === 'object' && !Array.isArray(l)) ? l : null;
}

function buildFicha(finding, familia) {
  if (!finding || !familia) return null;
  var lead = leadOf(finding);
  var param = (lead && typeof lead.parametro === 'string' && LEAD_PARAM_RE_LOCAL.test(lead.parametro)) ? lead.parametro : '<PARAM>';
  var pasos = familia.pasos;
  if (lead && familia.porSumidero && typeof lead.sumidero === 'string' &&
      Object.prototype.hasOwnProperty.call(familia.porSumidero, lead.sumidero)) {
    pasos = familia.porSumidero[lead.sumidero].pasos;
  }
  var plantillas = familia.comandos || [];
  var seguridad = familia;
  var pp = familia.porPatron;
  if (pp && finding.patternName && Object.prototype.hasOwnProperty.call(pp, finding.patternName)) {
    plantillas = [pp[finding.patternName]];
    // un valorSeguro propio del patron (proveedor) tiene prioridad sobre el de la familia
    if (pp[finding.patternName].valorSeguro) seguridad = pp[finding.patternName];
  }
  var safe = safeValue(finding.match, seguridad);
  var valor = safe !== null ? safe : '<VALOR>';
  var usaValor = plantillas.some(function(c) { return c.plantilla.indexOf('{{VALOR}}') !== -1; });
  var comandos = plantillas.map(function(c) {
    var out = { titulo: c.titulo, comando: fillTemplate(c.plantilla, valor, param) };
    if (c.nota) out.nota = c.nota;
    return out;
  });
  return {
    familia: familia.id,
    categoria: familia.categoria,
    cwe: familia.cwe.slice(),
    vrt: familia.vrt,
    prioridad: familia.prioridad,
    impacto: familia.impacto,
    pasos: pasos.slice(),
    evidencia: (familia.evidencia || []).slice(),
    comandos: comandos,
    valorSustituido: safe !== null && usaValor && comandos.length > 0,
    referencias: familia.referencias.map(function(r) { return { label: r.label, url: r.url }; }),
    aviso: comandos.length ? SCOPE_NOTICE : '',
    minima: false
  };
}

// Hosts a los que puede enlazar una referencia propuesta por la IA (el host exacto o un subdominio real).
var TRUSTED_REF_HOSTS = ['cwe.mitre.org', 'capec.mitre.org', 'cve.mitre.org', 'attack.mitre.org', 'nvd.nist.gov', 'csrc.nist.gov',
  'owasp.org', 'developer.mozilla.org', 'portswigger.net', 'rfc-editor.org', 'datatracker.ietf.org'];

function isTrustedRefUrl(url) {
  if (typeof url !== 'string' || /["'<>\s\\]/.test(url)) return false;
  var u;
  try { u = new URL(url); } catch (e) { return false; }
  if (u.protocol !== 'https:' || u.username !== '' || u.password !== '') return false;
  if (u.port !== '' && u.port !== '443') return false;
  var host = u.hostname.toLowerCase();
  if (host.charAt(host.length - 1) === '.') return false;
  for (var i = 0; i < TRUSTED_REF_HOSTS.length; i++) {
    var h = TRUSTED_REF_HOSTS[i];
    if (host === h || (host.length > h.length && host.slice(-(h.length + 1)) === '.' + h)) return true;
  }
  return false;
}

function buildMinimalFicha(finding) {
  var refs = [];
  var cwe = [];
  var list = Array.isArray(finding.references) ? finding.references : [];
  list.forEach(function(r) {
    if (!r || typeof r.url !== 'string' || typeof r.label !== 'string') return;
    if (!/^https:\/\//.test(r.url)) return;
    refs.push({ label: r.label, url: isTrustedRefUrl(r.url) ? r.url : '' });
    var m = /CWE-\d+/.exec(r.label);
    if (m && cwe.indexOf(m[0]) === -1) cwe.push(m[0]);
  });
  if (!refs.length) return null;
  var g = FINDING_CATALOG.generico;
  return {
    familia: g.id,
    categoria: g.categoria,
    cwe: cwe,
    vrt: g.vrt,
    prioridad: g.prioridad,
    impacto: g.impacto,
    pasos: g.pasos.slice(),
    evidencia: [],
    comandos: [],
    valorSustituido: false,
    referencias: refs,
    aviso: '',
    minima: true
  };
}

function getFichaFor(finding) {
  try {
    if (!finding || typeof finding !== 'object') return null;
    var name = finding.patternName;
    if (typeof name !== 'string' || !name) return null;
    if (name === '[DIA] Posible XSS') return buildFicha(finding, FINDING_CATALOG['xss-candidate']);
    if (name === '[DIA] Posible IDOR') return buildFicha(finding, FINDING_CATALOG['idor-candidate']);
    if (/^\s*\[DIA\]/.test(name)) return buildMinimalFicha(finding);
    // prefijo de origen del escaneo de respuestas (background.js: '[RSP] ' + nombre); solo uno, y no [IA]/[DIA]
    if (name.indexOf('[RSP] ') === 0) {
      name = name.slice(6);
      finding = Object.assign({}, finding, { patternName: name });
    }
    if (!Object.prototype.hasOwnProperty.call(PATTERN_TO_FAMILY, name)) return null;
    return buildFicha(finding, FINDING_CATALOG[PATTERN_TO_FAMILY[name]]);
  } catch (e) {
    return null;
  }
}

if (typeof module !== 'undefined' && module.exports) {
  module.exports = {
    FINDING_CATALOG: FINDING_CATALOG,
    PATTERN_TO_FAMILY: PATTERN_TO_FAMILY,
    SCOPE_NOTICE: SCOPE_NOTICE,
    SAFE_VALUE_DEFAULT: SAFE_VALUE_DEFAULT,
    LEAD_PARAM_RE_LOCAL: LEAD_PARAM_RE_LOCAL,
    TRUSTED_REF_HOSTS: TRUSTED_REF_HOSTS,
    isTrustedRefUrl: isTrustedRefUrl,
    isReadOnlyCommand: isReadOnlyCommand,
    safeValue: safeValue,
    getFichaFor: getFichaFor,
    buildFicha: buildFicha
  };
}
