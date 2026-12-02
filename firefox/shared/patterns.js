// patterns.js - Fuente canonica de patrones de deteccion y utilidades de filtrado
// ================================================================
// Fuente unica de verdad. background.js la carga con importScripts('shared/patterns.js').
// Definiciones a nivel de modulo como globals clasicos (var/function, SIN export)
// para que importScripts las exponga en el scope global del service worker.
// Al final, bloque CommonJS para los tests.
// ================================================================

var KNOWN_LIBRARY_PATTERNS = [
  /jquery/, /react/, /react-dom/, /angular/, /vue/, /bootstrap/,
  /lodash/, /underscore/, /moment/, /dayjs/, /date-fns/,
  /axios/, /chart\.?js/, /d3/, /echarts/,
  /jest/, /mocha/, /jasmine/, /cypress/,
  /webpack/, /vite/, /parcel/, /rollup/, /esbuild/, /next\.?js/, /nuxt/,
  /polyfill/, /core-js/, /regenerator/,
  /tailwind/, /material-?ui/, /antd/, /chakra/,
  /google-?analytics/, /gtag/, /mixpanel/, /segment/, /amplitude/,
  /facebook/, /twitter/, /instagram/, /linkedin/, /pinterest/,
  /firebase/, /auth0/, /amplify/,
  /google-?maps/, /leaflet/, /mapbox/,
  /gsap/, /three/, /anime/, /swal/, /sweetalert/, /toastr/, /swiper/, /waypoints/,
  /cdnjs\.cloudflare\.com/, /cdn\.jsdelivr\.net/, /unpkg\.com/, /cdnjs/, /cdn\./,
  /chunk-/, /vendors~/, /node_modules/,
  /apis\.google\.com/, /connect\.facebook\.net/, /platform\.twitter\.com/,
  /platform\.linkedin\.com/, /platform-req/,
  /amazon/, /aws/, /microsoft/, /stripe/, /paypal/, /braintree/,
  /gstatic\.com/, /googleapis\.com/, /google\.com\/recaptcha/, /google\.com\/jsapi/,
  /googletagmanager\.com/, /doubleclick\.net/, /googleadservices\.com/, /googlesyndication\.com/,
  /recaptcha/, /hcaptcha/, /turnstile\.cloudflare\.com/,
  /cookiebot/, /onetrust/, /trustarc/,
  /intercom\.io/, /zendesk\.com/, /hubspot\.com/,
  /hotjar\.com/, /fullstory\.com/, /logrocket\.com/,
  // WordPress / CMS
  /\/wp-includes\/js\//, /\/wp-content\/plugins\/elementor/,
  /\/wp-content\/plugins\/elementor-pro/,
  /\/wp-content\/plugins\/woocommerce\/assets/,
  /elementor.*\.js/, /woocommerce.*\.js/, /wp-embed/,
  // Otros CMS / builders
  /squarespace\.com/, /wix\.com/, /shopify\.com/,
  /typekit\.net/, /use\.fontawesome\.com/,
];

function isKnownLibraryUrl(url) {
  if (!url) return false;
  for (const pat of KNOWN_LIBRARY_PATTERNS) {
    if (pat.test(url)) return true;
  }
  return false;
}

function isKnownLibraryContent(content) {
  if (!content || content.length === 0) return false;
  // Alta confianza — un solo indicador es suficiente para clasificar como librería
  var definiteIndicators = [
    /__webpack_require__/i,
    /webpackJsonp/i,
    /__vite/i,
    /__esbuild/i,
    /\/\*!?\s*jQuery\s+v[\d.]+/i,
    /\/\*!?\s*(?:lodash|underscore)\s+v[\d.]+/i,
    /\bObject\.defineProperty\b.*\bexports\b.*__esModule/,
  ];
  for (var di = 0; di < definiteIndicators.length; di++) {
    if (definiteIndicators[di].test(content)) return true;
  }
  // Baja confianza — requieren 2+ coincidencias para clasificar como librería
  var softIndicators = [
    /MIT License/i,
    /Apache License/i,
    /GNU General Public License/i,
    /module\.exports/i,
    /function\(\s*e,\s*t\s*\)/,
    /!function\(e\)/,
    /\.fn\.extend/,
    /define\s*\(\s*\[?/i,
    /factory\(i?exports?/i,
    /"use strict";\s*\!function\(/,
    /\bexports\.default\b/,
    /\bfunction\s+_typeof\b/,
    /\bfunction\s+_interopRequire/,
    /dojo/i,
  ];
  var softCount = 0;
  for (var si = 0; si < softIndicators.length; si++) {
    if (softIndicators[si].test(content)) {
      softCount++;
      if (softCount >= 2) return true;
    }
  }
  return false;
}

function shouldSkipScript(url, content) {
  if (isKnownLibraryUrl(url)) return true;
  if (isKnownLibraryContent(content)) return true;
  return false;
}

var LIBRARY_NOISE_PATTERNS = ['XMLHttpRequest', 'innerHTML Dinamico', 'innerHTML Dinamico (minificado)'];
function isLibraryNoise(patternName) {
  return LIBRARY_NOISE_PATTERNS.indexOf(patternName) !== -1;
}

var SECURITY_PATTERNS = [
  { name: 'Generic API Key', regex: /['"]?(?:api[-_]?key|api[-_]?secret|api[-_]?token)['"]?\s*[:=]\s*['"]([A-Za-z0-9_\-]{10,})['"]/gi, severity: 'high' },
  { name: 'Bearer Token', regex: /bearer\s+([a-zA-Z0-9_\-\.]{20,})/gi, severity: 'high' },
  { name: 'Access Token', regex: /['"]?(?:access[-_]?token|auth[-_]?token|session[-_]?token)['"]?\s*[:=]\s*['"](?!(?:access[-_]?token|auth[-_]?token|session[-_]?token|accessToken|authToken|sessionToken)['"])([a-zA-Z0-9_\-\.]{10,})['"]/gi, severity: 'high' },
  { name: 'Client Secret', regex: /['"]?client[-_]?secret['"]?\s*[:=]\s*['"]([a-zA-Z0-9_\-]{10,})['"]/gi, severity: 'high' },
  { name: 'Private Key', regex: /-----BEGIN\s*(RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----/g, severity: 'critical' },
  { name: 'Password in JS', regex: /['"]?password['"]?\s*[:=]\s*['"](?![^'"]*\s)(?!\w*[Pp]assword['"])(?![#.])([^'"]{4,})['"]/gi, severity: 'high' },
  { name: 'Secret Key', regex: /['"]?(?:secret[-_]?key|app[-_]?secret|master[-_]?key)['"]?\s*[:=]\s*['"]([A-Za-z0-9_\-\/+=]{8,})['"]/gi, severity: 'high' },
  { name: 'URL with Credentials', regex: /https?:\/\/[^@\s'"\/?,=&]{2,}:[^@\s'"\/?,=&]{2,}@[^\s'"]+/gi, severity: 'critical' },
  { name: 'AWS Access Key ID', regex: /AKIA[0-9A-Z]{16}/g, severity: 'critical' },
  { name: 'AWS Secret Access Key', regex: /['"]?aws[-_]?secret[-_]?access[-_]?key['"]?\s*[:=]\s*['"]([A-Za-z0-9\/+=]{40})['"]/gi, severity: 'critical' },
  { name: 'AWS Session Token', regex: /['"]?aws[-_]?session[-_]?token['"]?\s*[:=]\s*['"]([A-Za-z0-9\/+=]{100,})['"]/gi, severity: 'critical' },
  { name: 'Azure Storage Account Key', regex: /DefaultEndpointsProtocol=https?;AccountName=[^;]+;AccountKey=[A-Za-z0-9+\/=]{86,}/gi, severity: 'critical' },
  { name: 'Azure Connection String', regex: /(?:DefaultEndpointsProtocol|AccountName|AccountKey|EndpointSuffix)=[^;'"]{4,}/gi, severity: 'high' },
  { name: 'Google API Key', regex: /AIza[0-9A-Za-z_\-]{35}/g, severity: 'high' },
  { name: 'Firebase URL', regex: /https?:\/\/[a-z0-9-]+\.firebaseio\.com/g, severity: 'medium' },
  { name: 'GCP Service Account', regex: /"type"\s*:\s*"service_account"/g, severity: 'critical' },
  { name: 'Firebase Config', regex: /['"]?firebaseConfig['"]?\s*=\s*\{[^}]*apiKey\s*:\s*['"]([^'"]+)['"]/gi, severity: 'high' },
  { name: 'Cloudflare API Key', regex: /['"]?cloudflare[-_]?api[-_]?key['"]?\s*[:=]\s*['"]([a-zA-Z0-9]{37})['"]/gi, severity: 'high' },
  { name: 'Cloudflare Zone ID', regex: /['"]?cloudflare[-_]?zone[-_]?id['"]?\s*[:=]\s*['"]([a-z0-9]{32})['"]/gi, severity: 'high' },
  { name: 'CF-Origin-Auth', regex: /CF-Origin-Auth.*?['"]([a-zA-Z0-9]{32,})['"]/gi, severity: 'high' },
  { name: 'Slack Token', regex: /xox[baprs]-[0-9]{10,}-[0-9]{10,}-[a-zA-Z0-9]{24}/g, severity: 'high' },
  { name: 'Slack Webhook', regex: /https:\/\/hooks\.slack\.com\/services\/T[a-zA-Z0-9_]+\/B[a-zA-Z0-9_]+\/[a-zA-Z0-9]+/g, severity: 'high' },
  { name: 'Discord Webhook', regex: /https:\/\/discord(?:app)?\.com\/api\/webhooks\/[0-9]+\/[a-zA-Z0-9_-]+/g, severity: 'high' },
  { name: 'Twilio SID', regex: /\bAC[a-f0-9]{32}\b/g, severity: 'high' },
  { name: 'Stripe Secret Key', regex: /sk_live_[a-zA-Z0-9]{24,}/g, severity: 'critical' },
  { name: 'Stripe Publishable Key', regex: /pk_(live|test)_[a-zA-Z0-9]{24,}/g, severity: 'medium' },
  { name: 'GitHub Token', regex: /ghp_[a-zA-Z0-9]{36}/g, severity: 'high' },
  { name: 'GitHub OAuth Token', regex: /gho_[a-zA-Z0-9]{36}/g, severity: 'high' },
  { name: 'GitHub Fine-Grained Token', regex: /github_pat_[a-zA-Z0-9_]{82}/g, severity: 'high' },
  { name: 'GitLab Token', regex: /glpat-[a-zA-Z0-9_\-]{20}/g, severity: 'high' },
  { name: 'GitLab Runner Token', regex: /glrt-[a-zA-Z0-9_-]{20,}/g, severity: 'high' },
  { name: 'Mailgun API Key', regex: /key-[0-9a-z]{32,}/g, severity: 'high' },
  { name: 'SendGrid API Key', regex: /SG\.[a-zA-Z0-9]{22}\.[a-zA-Z0-9_\-]{43}/g, severity: 'high' },
  { name: 'DigitalOcean Token', regex: /\bdo[opr]_v1_[a-f0-9]{64}\b/g, severity: 'high' },
  { name: 'Netlify Token', regex: /nfp_[a-zA-Z0-9]{36,}/g, severity: 'high' },
  { name: 'GCP Private Key ID', regex: /"private_key_id"\s*:\s*"[a-f0-9]{40}"/g, severity: 'critical' },
  { name: 'Heroku API Key', regex: /['"]?heroku[-_]?(?:api[-_]?)?(?:key|token|secret)['"]?\s*[:=]\s*['"]([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})['"]/gi, severity: 'high' },
  { name: 'Postmark Server Token', regex: /['"]?(?:postmark[-_]?)?server[-_]?token['"]?\s*[:=]\s*['"]([a-zA-Z0-9_-]{36,})['"]/gi, severity: 'high' },
  { name: 'Vercel Token', regex: /['"]?vercel[-_]?token['"]?\s*[:=]\s*['"]([A-Za-z0-9_-]{24,})['"]/gi, severity: 'high' },
  { name: 'HashiCorp Vault Token', regex: /\bs\.(?=[A-Za-z0-9]{24}\b)(?=[A-Za-z0-9]*[0-9])[A-Za-z0-9]{24}\b/g, severity: 'critical' },
  { name: 'Mapbox Token', regex: /pk\.eyJ1[A-Za-z0-9_\-\.]+/g, severity: 'high' },
  { name: 'Mapbox Secret Token', regex: /sk\.eyJ1[A-Za-z0-9_\-\.]+/g, severity: 'critical' },
  { name: 'NPM Token', regex: /npm_[a-zA-Z0-9]{36}/g, severity: 'medium' },
  { name: 'Database URI', regex: /(mongodb\+srv?|mongodb|postgres|postgresql|mysql|mariadb|redis|rediss|elasticsearch|couchdb|cassandra|mssql|sqlserver|clickhouse|cockroachdb):\/\/[^\s'"]+/gi, severity: 'critical' },
  { name: 'Cloudinary URL', regex: /cloudinary:\/\/[0-9]+:[A-Za-z0-9_-]+@[a-z0-9]+/g, severity: 'high' },
  { name: 'JWT Token', regex: /eyJ[A-Za-z0-9_-]*\.eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*/g, severity: 'high' },
  { name: 'Internal IP Address', regex: /(?<![\w.])(?:10\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)|172\.(?:1[6-9]|2\d|3[01])\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)|192\.168\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)|127\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d))(?!\w|\.\w)/g, severity: 'medium' },
  { name: 'Internal Hostname', regex: /https?:\/\/[a-z0-9-]+\.(?:internal|corp|local|intranet|lan)\b/gi, severity: 'medium' },
  { name: 'S3 Bucket URL', regex: /https?:\/\/[a-z0-9.-]+\.s3[.-][a-z0-9-]+\.amazonaws\.com/gi, severity: 'medium' },
  { name: 'Sentry DSN', regex: /https?:\/\/[a-f0-9]+@(?:o\d+\.)?sentry\.[^\/]+\/\d+/g, severity: 'medium' },
  // Proveedores conocidos (Slack, Discord, webhook.site, Teams legado y actual, Zapier), rutas /webhook(s) con sufijo comun
  // y /hooks solo en API de GitHub (/repos/o/r/hooks) o GitLab (/projects/N/hooks): '/hooks/' suelto es ruido de docs (reactrouter.com/hooks/...).
  // La cola no cruza backslash (un \n literal dentro de un string no es parte de la URL).
  { name: 'Generic Webhook URL', regex: /https?:\/\/(?:hooks\.slack\.com|hooks\.zapier\.com|discord(?:app)?\.com\/api\/webhooks|webhook\.site|outlook\.office(?:365)?\.com\/webhook|[\w-]+\.webhook\.office\.com\/webhookb2)[^\s'"\\]*|https?:\/\/[^\s'"\/]+(?:\/[^\s'"\/]*){0,10}?\/(?:webhooks?(?=[\/?#_.-]|$|['"\s\\])|webhook(?:handler|receiver|url|endpoint|callback)(?=[\/?#_.-]|$|['"\s\\]))[^\s'"\\]*|https?:\/\/[^\s'"\/]+\/(?:repos\/[^\s'"\/\\]{1,100}\/[^\s'"\/\\]{1,100}|api\/v4\/projects\/[^\s'"\/\\]{1,100})\/hooks(?=[\/?#]|$|['"\s\\])[^\s'"\\]*/gi, severity: 'medium' },
  // Local-part/dominio acotados a 64/63 chars (limite real de email): sin el acotador, un
  // bloque largo sin '@' (p.ej. un sourcemap base64 embebido) dispara backtracking catastrofico
  // -- reproducido en vivo con un bundle de produccion de 10.8 MB: cuelga la extension entera.
  { name: 'Email Address', regex: /[a-zA-Z0-9_.+-]{1,64}@(?!\d)[a-zA-Z0-9-]{1,63}\.[a-zA-Z0-9-.]{1,63}/g, severity: 'low' },
  { name: 'process.env Sensitive Var', regex: /process\.env\.(?:API[-_]?KEY|SECRET|TOKEN|PASSWORD|PASS|PWD|PRIVATE|CREDENTIAL)[A-Z_]*/gi, severity: 'medium' },
  { name: 'eval() Obfuscacion', regex: /\beval\s*\(\s*(?:atob|unescape|decodeURIComponent|String\.fromCharCode|Buffer\.from)\s*\(/g, severity: 'high' },
  { name: 'eval() Codigo Dinamico', regex: /\beval\s*\(\s*(?:[a-zA-Z_$][\w$]*\s*\+|`[^`]*\$\{)/g, severity: 'medium' },
  { name: 'Hardcoded TODO with Creds', regex: /\b(?:TODO|FIXME|HACK|XXX)\b(?:(?!\\n)[^\n]){0,80}?(?:password|secret|token|apikey|credential|pwd)/g, severity: 'medium' },
  { name: 'Internal API Endpoint', regex: /['"]\/(?:api|graphql|v\d+|rest|service|internal|auth|oauth|actuator|debug)[^'"]{0,80}['"]/gi, severity: 'medium' },
  // BL-12: endpoints relativos a scripts de backend clasicos (.php/.asp/.jsp/.cgi),
  // tipicos de paneles PHP legados y de kits de phishing (p.ej. $.ajax({url:'/sendCard.php'}))
  // que 'Internal API Endpoint' no cubre por no empezar con los prefijos api/graphql/etc.
  // Exige slash inicial (ruta relativa a la raiz) para evitar ruido de nombres de archivo sueltos.
  { name: 'Backend Script Endpoint', regex: /['"](\/[A-Za-z0-9_\-\/]{1,80}\.(?:php\d?|phtml|asp|aspx|jsp|jspx|cgi|pl)(?:\?[^'"\s]{0,120})?)['"]/gi, severity: 'medium' },
  // Navegacion con literal (location.href = 'x', location.replace('x')): ruta interna que la app visita.
  // El nombre contiene 'Path' para que extractSuggestedTargets lo tome como target sugerido.
  { name: 'Location Redirect Path', regex: /(?:\b(?:window|document|self|top|parent)\.|(?<![.\w$]))location(?:\.href)?\s*=\s*['"`](?!javascript:)([^'"`\s]{1,200})['"`]|\blocation\.(?:assign|replace)\(\s*['"`](?!javascript:)([^'"`\s]{1,200})['"`]\s*\)/, severity: 'info' },
  // Usuarios/roles/sesion de auth en el cliente (caso origen: chunk con users:{alice:{role:"admin"}} y localStorage auth_session).
  { name: 'Hardcoded Users Map', regex: /\busers['"]?\s*[:=]\s*\{\s*['"]?[\w.@-]{2,40}['"]?\s*:\s*\{\s*['"]?(?:role|pass|password|pwd|email|name|user|token)['"]?\s*:/, severity: 'high' },
  { name: 'Hardcoded Role Assignment', regex: /['"]?\brole['"]?\s*:\s*['"](?!(?:alert|alertdialog|application|article|banner|button|cell|checkbox|columnheader|combobox|complementary|contentinfo|definition|dialog|directory|document|feed|figure|form|grid|gridcell|group|heading|img|link|list|listbox|listitem|log|main|marquee|math|menu|menubar|menuitem|menuitemcheckbox|menuitemradio|navigation|none|note|option|presentation|progressbar|radio|radiogroup|region|row|rowgroup|rowheader|scrollbar|search|searchbox|separator|slider|spinbutton|status|switch|tab|table|tablist|tabpanel|term|textbox|timer|toolbar|tooltip|tree|treegrid|treeitem|user|assistant|system|tool|function|meter|generic|paragraph|code|caption|model|developer)['"])([a-z][\w-]{2,30})['"]/i, severity: 'medium' },
  { name: 'Client-side Auth Session', regex: /(?:local|session)Storage\.setItem\(\s*['"][^'"]{0,40}(?:auth|session|token|login|credential)[^'"]{0,40}['"]/i, severity: 'medium' },
  { name: 'Admin Path', regex: /['"]\/(?:admin|manage|console|superuser|backoffice)[^'"]*['"]/gi, severity: 'info' },
  { name: 'GraphQL Endpoint', regex: /(?<!\\)\/(graphql|gql)[^'"]*['"]/gi, severity: 'medium' },
  { name: 'WebSocket Endpoint', regex: /wss?:\/\/[^\s'"]+/g, severity: 'medium' },
  // eval/new Function solo cuando hay contenido dinamico u obfuscacion — el patron generico genera demasiado ruido
  { name: 'new Function() Codigo Dinamico', regex: /new\s+Function\s*\(\s*(?:[a-zA-Z_$][\w$]*\s*\+|['"`][^'"`\n]{0,60}\s*\+|atob\s*\(|unescape\s*\(|decodeURIComponent\s*\()/g, severity: 'medium' },
  // innerHTML solo dinamico: += (siempre dinamico) o RHS inicia con variable/template (no literal '<...')
  // innerHTML con valor sustancial (identificador 2+ chars, += o template literal):
  // mas probable un sink dinamico real -> severidad 'low'.
  { name: 'innerHTML Dinamico', regex: /\.innerHTML\s*\+=|\.innerHTML\s*=\s*(?:`|[a-zA-Z_$][\w$])/g, severity: 'low' },
  // innerHTML con valor de UN solo caracter (p.ej. `.innerHTML=e`): tipico alias
  // minificado de framework -> ruido de baja senal, se mantiene 'info'.
  { name: 'innerHTML Dinamico (minificado)', regex: /\.innerHTML\s*=\s*[a-zA-Z_$](?![\w$])/g, severity: 'info' },
  { name: 'Base64 Data URI', regex: /data:(?!image\/|audio\/|video\/|font\/)[^;]{0,60};base64,[A-Za-z0-9+\/=]{20,}/g, severity: 'info' },
  // URL en contexto de variable API/backend — alta confianza de que es un endpoint real
  { name: 'URL de Base de API', regex: /(?:api(?:Url|Endpoint|Base|Host|URL|_url|_endpoint|_base|_host)|base(?:Url|URL|_url|_URL)|(?:server|backend|service|endpoint|host)(?:Url|URL|Uri|URI|Address|_url|_uri)?)\s*[:=]\s*["'`](https?:\/\/[^"'`\s]{10,})["'`]/gi, severity: 'medium' },
  // URL de servicio externo — excluye CDN, redes sociales, analitica y bibliotecas conocidas
  { name: 'URL de Servicio Descubierta', regex: /["'`](https?:\/\/(?!(?:[a-zA-Z0-9-]+\.)*(?:google|googleapis|gstatic|googletagmanager|googleadservices|googlesyndication|doubleclick|googleusercontent|google-analytics|facebook|fbcdn|instagram|twitter|linkedin|pinterest|tiktok|snapchat|youtube|youtu|vimeo|twitch|microsoft|hotmail|msn|bing|outlook|cloudfront|fastly|akamai|cloudflare|cdnjs|jsdelivr|unpkg|bootstrapcdn|stackpath|hotjar|mixpanel|segment|amplitude|newrelic|nr-data|datadog|logrocket|fullstory|heapanalytics|clarity|intercom|zendesk|hubspot|salesforce|marketo|mailchimp|stripe|paypal|braintree|adyen|auth0|okta|cognito|squarespace|wix|shopify|webflow|wordpress|gravatar|jquery|recaptcha|hcaptcha|turnstile|apple|icloud|amazonaws|cloudinary|sentry|bugsnag|rollbar|reddit|discord|slack|telegram|whatsapp|w3|w3schools|vuejs|reactjs|angular|svelte|yahooapis|mozilla|tc39|schema|json-schema|ecma-international)\.)(?:[a-zA-Z0-9][a-zA-Z0-9.-]{3,}\.[a-zA-Z]{2,}(?::\d{2,5})?\/[^"'`\s<>\\]{3,}))["'`]/gi, severity: 'info' },
  { name: '.git Exposure', regex: /['"]\.git\b|\.gitignore/g, severity: 'low' },
  { name: 'Debug Mode Enabled', regex: /['"]?debug['"]?\s*[:=]\s*true/gi, severity: 'info' },
  { name: 'Test/Dev Credentials', regex: /['"]?(?:test|dev|staging)[-_]?(?:key|token|secret|password)['"]?\s*[:=]\s*['"]([^'"]{4,})['"]/gi, severity: 'medium' },

  // ── Sincronizados desde patterns.js (ausentes en motor hasta BL-11) ──────
  { name: 'Authorization Header Value', regex: /['"]?authorization['"]?\s*[:=]\s*['"]([A-Za-z0-9_\-\.+\/=]{20,})['"]/gi, severity: 'high' },
  { name: 'API Key in URL Query String', regex: /https?:\/\/[^\s'"]+[?&](?:api[-_]?token|api[-_]?key|access[-_]?token)=([A-Za-z0-9_\-]{10,})/gi, severity: 'high' },
  { name: 'Azure SAS Token', regex: /\?sv=\d{4}-\d{2}-\d{2}&s[rstpq]=[^&'"]+(&[^'"]+)+/g, severity: 'high' },
  { name: 'Azure Subscription ID', regex: /['"]?subscription[-_]?id['"]?\s*[:=]\s*['"][0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}['"]/gi, severity: 'medium' },
  { name: 'Azure Tenant ID', regex: /['"]?tenant[-_]?id['"]?\s*[:=]\s*['"][0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}['"]/gi, severity: 'medium' },
  { name: 'Cloudflare Account ID', regex: /['"]?cloudflare[-_]?account[-_]?id['"]?\s*[:=]\s*['"]([a-z0-9]{32})['"]/gi, severity: 'medium' },
  { name: 'Discord Bot Token', regex: /[MN][A-Za-z0-9]{23}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27}/g, severity: 'high' },
  { name: 'Twilio Auth Token', regex: /['"]?(?:twilio[-_]?auth[-_]?token|authToken)['"]?\s*[:=]\s*['"]([a-f0-9]{32})['"]/gi, severity: 'high' },
  { name: 'Square Access Token', regex: /sq0[a-z]{0,2}-[a-zA-Z0-9_-]{22,}/g, severity: 'high' },
  { name: 'PayPal Client ID/Secret', regex: /['"]?paypal[-_]?(?:client[-_]?id|secret)['"]?\s*[:=]\s*['"]([A-Za-z0-9_-]{20,})['"]/gi, severity: 'high' },
  { name: 'GitHub App Token', regex: /ghs_[a-zA-Z0-9]{36}/g, severity: 'high' },
  { name: 'Terraform Cloud Token', regex: /\b[A-Za-z0-9]{14}\.atlasv1\.[A-Za-z0-9_=-]{60,70}(?![A-Za-z0-9_=-])/g, severity: 'high' },
  { name: 'New Relic License Key', regex: /NRAL-[a-f0-9]{32}/g, severity: 'high' },
  { name: 'Datadog API Key', regex: /['"]?(?:datadog[-_]?api[-_]?key|dd[-_]?api[-_]?key)['"]?\s*[:=]\s*['"]([a-f0-9]{32})['"]/gi, severity: 'high' },
  { name: 'PyPI Token', regex: /pypi-[A-Za-z0-9_]{100,}/g, severity: 'medium' },
  { name: 'Okta API Token', regex: /['"]?okta[-_]?(?:api[-_]?)?token['"]?\s*[:=]\s*['"]([A-Za-z0-9_-]{40,})['"]/gi, severity: 'high' },
  { name: 'OAuth Client ID', regex: /['"]?client_?id['"]?\s*[:=]\s*['"]([a-zA-Z0-9_-]{10,})['"]/gi, severity: 'medium' },
  { name: 'JSON Web Key (JWK)', regex: /["']kty["']\s*:\s*["'](?:RSA|EC|oct)["']/g, severity: 'medium' },
  { name: 'LDAP Server', regex: /ldap[s]?:\/\/[^\s'"]+/gi, severity: 'medium' },
  { name: 'US Social Security Number', regex: /\b(?!000|666|9\d{2})\d{3}[-\s](?!00)\d{2}[-\s](?!0000)\d{4}\b/g, severity: 'critical' },
  { name: 'console.log Sensitive Data', regex: /console\.(?:log|warn|error)\s*\((?:[^)]{0,200}[,+{]\s*|\s*)(?:[A-Za-z_$][\w$.]*)?(?:password|token|secret|apikey|credential)[\w$]*/gi, severity: 'medium' },
  { name: 'document.domain Assignment', regex: /document\.domain\s*=\s*['"][^'"]+['"]/g, severity: 'medium' },
  { name: 'postMessage Wildcard Origin', regex: /\.postMessage\s*\([^,)]+,\s*['"]\*['"]/g, severity: 'high' },
  { name: 'setTimeout with String', regex: /setTimeout\s*\(\s*['"][^'"]+['"]/g, severity: 'low' },
  { name: 'document.write() Usage', regex: /document\.write\s*\(/g, severity: 'low' },
  { name: 'SVG with onload', regex: /<svg[^>]*onload\s*=/gi, severity: 'low' },
  { name: 'Access-Control-Allow-Origin: *', regex: /access-control-allow-origin\s*:\s*\*/gi, severity: 'info' },
  { name: 'window.open', regex: /window\.open\s*\(\s*['"][^'"]{3,}['"]/g, severity: 'medium' },
  { name: 'fetch() call', regex: /fetch\s*\(\s*['"]([^'"]+)['"]/g, severity: 'medium' },
  { name: 'XMLHttpRequest', regex: /XMLHttpRequest|\.open\s*\(\s*['"](GET|POST|PUT|DELETE|PATCH)/g, severity: 'medium' },
  { name: 'CORS Wildcard in Code', regex: /['"]Access-Control-Allow-Origin['"]\s*[,:]?\s*['"]\*['"]/gi, severity: 'medium' },
  { name: 'Hardcoded Secret Keyword', regex: /['"](?:hardcoded|plaintext|cleartext)['"]?\s*(?:secret|password|key|token)/gi, severity: 'high' },
  { name: 'CI/CD Config', regex: /(?:\.github\/workflows|\.gitlab-ci\.ya?ml|\.circleci\/config|\.travis\.yml|\bjenkinsfile\b)['"]?/gi, severity: 'info' },

  // ── Nuevos tokens cloud/AI (BL-11, inspirado en Gitleaks/Trufflehog) ────
  { name: 'AWS STS Temporary Key', regex: /ASIA[0-9A-Z]{16}/g, severity: 'critical' },
  { name: 'Stripe Restricted Key', regex: /rk_live_[a-zA-Z0-9]{24,}/g, severity: 'critical' },
  { name: 'Anthropic API Key', regex: /sk-ant-(?:api03|admin01)-[A-Za-z0-9_\-]{85,}/g, severity: 'critical' },
  { name: 'OpenAI Project Key', regex: /sk-proj-[A-Za-z0-9_\-]{50,}/g, severity: 'critical' },
  { name: 'HuggingFace Token', regex: /hf_[A-Za-z0-9]{34}/g, severity: 'high' },
  { name: 'Airtable API Key', regex: /pat[A-Za-z0-9]{14}\.[A-Za-z0-9]{64}/g, severity: 'high' },
  { name: 'Databricks Token', regex: /dapi[a-f0-9]{32}/g, severity: 'high' },
  { name: 'Linear API Key', regex: /lin_api_[A-Za-z0-9]{40}/g, severity: 'high' },
  { name: 'Doppler Token', regex: /dp\.(?:pt|sa|st|ct)\.[A-Za-z0-9_\-]{40,}/g, severity: 'high' },
  { name: 'PlanetScale Token', regex: /pscale_tkn_[A-Za-z0-9_\-]{32,}/g, severity: 'high' },
  { name: 'Supabase Service Key', regex: /sbp_[a-f0-9]{40}/g, severity: 'critical' },
  { name: 'Prototype Pollution', regex: /(?:__proto__|constructor\s*\[\s*['"]prototype['"]\s*\]|Object\.prototype)\s*\[[^\]]+\]\s*=/g, severity: 'high' },

  // Frameworks JS / Next.js / Nuxt / Angular
  { name: 'Next.js Hydration Data',  regex: /window\.__NEXT_DATA__\s*=\s*[\{\(]/g, severity: 'medium' },
  { name: 'Nuxt.js State Leak',      regex: /window\.__NUXT__\s*=\s*[\(\{]/g, severity: 'medium' },
  { name: 'Redux State Leak',        regex: /window\.__(?:INITIAL_STATE|REDUX_STATE|PRELOADED_STATE)__\s*=/g, severity: 'medium' },
  { name: 'Next.js Public Env Var',  regex: /NEXT_PUBLIC_(?:API_?KEY|SECRET|TOKEN|URL|ENDPOINT|AUTH)[A-Z0-9_]*/g, severity: 'low' },
  { name: 'Angular Prod Mode Off',   regex: /environment\.production\s*=\s*false|isDevMode\s*\(\s*\)/g, severity: 'low' },
  // Infraestructura / API docs / hosting
  { name: 'Swagger/OpenAPI Path',    regex: /['"](?:\/swagger(?:\.json|-ui(?:\.html)?)?|\/api-docs|\/openapi\.json|\/v\d+\/api-docs)['"]/gi, severity: 'medium' },
  { name: '.env File URL',           regex: /https?:\/\/[^\s'"]*\/\.env(?:\.(?:local|production|development|staging))?/gi, severity: 'critical' },
  { name: 'PHP Info Exposure',       regex: /phpinfo\s*\(\s*\)|['"]\/phpinfo\.php['"]/gi, severity: 'high' },
  { name: 'Source Map URL',          regex: /\/\/[#@]\s*sourceMappingURL\s*=\s*(https?:\/\/[^\s]+\.map)/gi, severity: 'low' },
  { name: 'Hosting Panel Path',      regex: /['"](?:\/cpanel|\/whm|\/plesk|\/directadmin)(?:\/[^'"]*)?['"]/gi, severity: 'low' },
];

function getSecurityPatterns() {
  return SECURITY_PATTERNS.map(function(p) { return Object.assign({}, p); });
}

// Patrones especificos para analisis de HTML (atributos, comentarios, formularios)
var HTML_PATTERNS = [
  // Tokens/claves de alta confianza que aparecen en atributos o comentarios
  { name: 'AWS Access Key (HTML)', regex: /AKIA[0-9A-Z]{16}/g, severity: 'critical' },
  { name: 'Google API Key (HTML)', regex: /AIza[0-9A-Za-z_\-]{35}/g, severity: 'high' },
  { name: 'GitHub Token (HTML)', regex: /ghp_[a-zA-Z0-9]{36}/g, severity: 'high' },
  { name: 'Stripe Secret Key (HTML)', regex: /sk_live_[a-zA-Z0-9]{24,}/g, severity: 'critical' },
  { name: 'JWT Token (HTML)', regex: /eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/g, severity: 'high' },
  { name: 'Database URI (HTML)', regex: /(mongodb|postgres|mysql|redis):\/\/[^\s"'<>]{8,}/gi, severity: 'critical' },
  { name: 'URL con Credenciales (HTML)', regex: /https?:\/\/[^@\s"'<>\/?,=&]{2,}:[^@\s"'<>\/?,=&]{2,}@[^\s"'<>]+/gi, severity: 'critical' },
  // Patrones especificos de estructura HTML
  { name: 'Comentario HTML con Credencial', regex: /<!--[^-]{0,600}(?:password|passwd|secret|api[-_]?key|token|credential|auth\s)[^-]{0,300}-->/gi, severity: 'high' },
  { name: 'Atributo data- con Token/Key', regex: /data-(?:token|api[-_]?key|secret|auth[-_]?key|credential|session[-_]?id)\s*=\s*["']([^"']{8,})["']/gi, severity: 'high' },
  { name: 'Meta CSRF Token', regex: /<meta[^>]*(?:csrf|xsrf)[^>]*>/gi, severity: 'medium' },
  { name: 'Input Oculto - Token/Key', regex: /<input[^>]*type\s*=\s*["']hidden["'][^>]*name\s*=\s*["'][^"']*(?:token|key|secret|auth|csrf)[^"']*["'][^>]*>/gi, severity: 'medium' },
  { name: 'Campo de Contrasena', regex: /<input[^>]*name\s*=\s*["'](?:password|passwd|pwd|secret|api_key|apikey|api-key)["'][^>]*>/gi, severity: 'medium' },
  { name: 'Link Admin/Interno', regex: /href\s*=\s*["'](?:\/admin|\/dashboard|\/manage|\/internal|\/console|\/superuser|\/backoffice|\/staff)[^"']*["']/gi, severity: 'info' },
  { name: 'Action de Formulario', regex: /<form[^>]*action\s*=\s*["']((?:https?:\/\/|\/)[^"'?#]{5,})["']/gi, severity: 'info' },
  { name: 'Config Global window.__', regex: /window\.__[A-Z_]{3,}\s*=\s*[\{\[]/g, severity: 'medium' },
  { name: 'data-src/url con Endpoint', regex: /data-(?:src|url|endpoint|api)\s*=\s*["'](https?:\/\/[^"']{10,})["']/gi, severity: 'low' },
  { name: 'Bearer Token en Atributo', regex: /(?:content|value|data-[a-z-]+)\s*=\s*["']Bearer\s+[a-zA-Z0-9_\-\.]{20,}["']/gi, severity: 'high' },
  { name: 'Private Key (HTML)', regex: /-----BEGIN\s*(?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g, severity: 'critical' },
  // Frameworks en HTML
  { name: 'Next.js Data Script',    regex: /<script[^>]*id\s*=\s*["']__NEXT_DATA__["'][^>]*>/gi, severity: 'medium' },
  { name: 'cPanel/WHM Link',        regex: /href\s*=\s*["'](?:[^"']*\/(?:cpanel|whm)\b[^"']*|(?:https?:)?\/\/[^\/"'\s?#]+:208[2367](?:[\/?#][^"']*)?)["']/gi, severity: 'medium' },
  { name: 'Plesk/DirectAdmin Link', regex: /href\s*=\s*["'](?:[^"']*\/(?:plesk|directadmin)\b[^"']*|(?:https?:)?\/\/[^\/"'\s?#]+:(?:8443|2222)(?:[\/?#][^"']*)?)["']/gi, severity: 'medium' },
];

function getHTMLPatterns() {
  return HTML_PATTERNS.map(function(p) { return Object.assign({}, p); });
}

// ── Reconstrucción de URLs implícitas (Task 7 / US-08) ──────────────
// Une orígenes base (URLs absolutas halladas) × rutas relativas ("/…")
// con new URL(path, origin), excluye literales regex y deduplica.
// Contrato: reconstructUrls(findings, targetUrl?) ->
//   Array<{url, source:'reconstructed', patternName:'[RECON] URL reconstruida', severity:'info'}>
// Si targetUrl se provee, restringe orígenes al dominio registrable del objetivo.
function reconstructUrls(findings, targetUrl) {
  if (!Array.isArray(findings)) return [];
  var origins = new Set();
  var paths = new Set();
  var absRe = /(https?:\/\/[^\s"'`<>]+)/;
  var pathRe = /["'`](\/[^"'`\s]{1,120})["'`]/;

  // Calcula la clave de dominio: últimas 2 etiquetas del host
  function domainKey(host) {
    var parts = (host || '').split('.');
    return parts.length >= 2 ? parts.slice(-2).join('.') : host;
  }

  // Descarta valores de ruta que parezcan literales regex
  function looksLikeRegexLiteral(p) {
    if (!p) return true;
    if (p.indexOf('\\') !== -1) return true;
    if (p.indexOf('^') !== -1) return true;
    if (p.indexOf('$') !== -1) return true;
    if (p.indexOf('(?') !== -1) return true;
    if (p.indexOf('/^') === 0) return true;
    // termina con "/" seguido de flags regex (p.ej. .../[a-z]*$ tras un "/" final)
    if (/\/[a-z]*$/i.test(p) && /[.*+?()[\]{}|]/.test(p)) return true;
    return false;
  }

  // Determina host y clave de dominio del objetivo (si se proporcionó)
  var targetHost = null;
  var targetKey = null;
  if (targetUrl) {
    try {
      targetHost = new URL(targetUrl).hostname;
      targetKey = domainKey(targetHost);
    } catch (e) { /* ignora, comportamiento sin filtro */ }
  }

  var redirects = [];
  var redirectLitRe = /['"`]([^'"`\s]{1,200})['"`]/;

  for (var i = 0; i < findings.length; i++) {
    var f = findings[i] || {};
    var match = f.match || '';
    // 0. Redirecciones por location: el literal resuelve contra la pagina objetivo
    if (f.patternName === 'Location Redirect Path') {
      var rm = match.match(redirectLitRe);
      if (rm && targetUrl) {
        try {
          var ru = new URL(rm[1], targetUrl);
          if ((ru.protocol === 'http:' || ru.protocol === 'https:') &&
              (ru.hostname === targetHost || domainKey(ru.hostname) === targetKey)) {
            redirects.push(ru.href);
          }
        } catch (e) { /* ignora */ }
      }
      continue;
    }
    // 1. Orígenes base
    var am = match.match(absRe);
    if (am) {
      try {
        var candUrl = new URL(am[1]);
        var candHost = candUrl.hostname;
        // Filtra por dominio objetivo si se proporcionó targetUrl
        if (targetHost !== null) {
          var candKey = domainKey(candHost);
          if (candHost !== targetHost && candKey !== targetKey) {
            // Omitir origen de tercero
          } else {
            origins.add(candUrl.origin);
          }
        } else {
          origins.add(candUrl.origin);
        }
      } catch (e) { /* ignora */ }
    }
    // 2. Rutas relativas entre comillas
    var pm = match.match(pathRe);
    if (pm && !looksLikeRegexLiteral(pm[1])) {
      paths.add(pm[1]);
    }
  }

  var seen = new Set();
  var targets = [];
  for (var r = 0; r < redirects.length; r++) {
    if (seen.has(redirects[r])) continue;
    seen.add(redirects[r]);
    targets.push({
      url: redirects[r],
      source: 'reconstructed',
      patternName: '[RECON] URL reconstruida',
      severity: 'info',
    });
  }

  if (origins.size === 0 || paths.size === 0) return targets;

  // 3. Join origen × ruta
  var originsArr = Array.from(origins);
  var pathsArr = Array.from(paths);
  for (var o = 0; o < originsArr.length; o++) {
    for (var p = 0; p < pathsArr.length; p++) {
      if (targets.length >= 200) break;
      var href;
      try { href = new URL(pathsArr[p], originsArr[o]).href; } catch (e) { continue; }
      if (seen.has(href)) continue;
      seen.add(href);
      targets.push({
        url: href,
        source: 'reconstructed',
        patternName: '[RECON] URL reconstruida',
        severity: 'info',
      });
    }
    if (targets.length >= 200) break;
  }
  return targets;
}

function getWebContentPatterns() {
  return [
    { name: 'WP User Enumeration',  regex: /wp-json(?:\/|\\\/|%2F)wp(?:\/|\\\/|%2F)v\d+(?:\/|\\\/|%2F)users(?:\/|\\\/|%2F)(\d+)/gi, severity: 'high' },
    { name: 'WP REST API Endpoint', regex: /"href"\s*:\s*"(https?:[^"]+wp-json[^"]{5,})"/gi, severity: 'medium' },
    { name: 'WP Template Path',     regex: /"template"\s*:\s*"([^"]{5,}\.php)"/gi, severity: 'medium' },
    { name: 'WP Author ID',         regex: /"author"\s*:\s*([1-9]\d*)\b/g, severity: 'low' },
    { name: 'WP Revision History',  regex: /wp-json[^"'<>\s\\]*(?:\/|\\\/|%2F)revisions/g, severity: 'low' },
    { name: 'YouTube Video',        regex: /youtu\.be(?:\/|\\\/|%2F)([A-Za-z0-9_-]{6,20})/g, severity: 'info' },
    { name: 'Maps Embed URL',       regex: /maps\.google\.com(?:\/|\\\/|%2F)maps\?[^\s"'<>]{10,}/g, severity: 'info' },
    { name: 'Google Form URL',      regex: /docs\.google\.com(?:\/|\\\/|%2F)forms(?:\/|\\\/|%2F)[a-zA-Z0-9\/_\-]{20,}/g, severity: 'low' },
    { name: 'WP Content Path',      regex: /\/wp-content\/(?:uploads|plugins|themes)\/[^\s"'<>\\]{5,}/g, severity: 'info' },
    { name: 'WordPress Version',    regex: /\/wp-includes\/[^\s"'<>]+\.js\?ver=([\d\.]+)/g, severity: 'medium' },
    // Deteccion de specs y errores en endpoints JSON/XML
    { name: 'Swagger/OpenAPI Spec',    regex: /"openapi"\s*:\s*"[\d\.]+"|"swagger"\s*:\s*"2\.0"/gi, severity: 'medium' },
    { name: 'GraphQL Schema Exposed',  regex: /"__schema"\s*:\s*\{|"queryType"\s*:\s*\{/g, severity: 'medium' },
    { name: 'Framework Error Leak',    regex: /"(?:exception|message)"\s*:\s*"[^"]{10,}"[^}]{0,200}"(?:file|stack|trace)"\s*:/gi, severity: 'high' },
    { name: 'Stack Trace Leak',        regex: /at\s+[A-Za-z0-9_.$]+\s+\([^)]*\.(?:js|php|py|rb|java):\d+:\d+\)/g, severity: 'medium' },
    { name: 'Version Disclosure',      regex: /"(?:version|server|framework|generator)"\s*:\s*"([^"]{2,30})"/gi, severity: 'info' },
  ];
}

// ── Agregación de superficie de API (Task 8 / US-09) ────────────────
// Colapsa N hallazgos 'Internal API Endpoint' (umbral >= 3) en un único
// hallazgo 'Superficie de API expuesta' (medium) con la lista en endpoints.
// Debe llamarse DESPUÉS de reconstructUrls (que lee los endpoints individuales)
// y ANTES de escribir scanState:'complete'.
function aggregateApiSurface(findings) {
  if (!Array.isArray(findings)) return findings;
  var eps = findings.filter(function(f) { return f.patternName === 'Internal API Endpoint'; });
  if (eps.length < 3) return findings;

  // Construye rutas: quita comillas envolventes y deduplica
  var pathsRaw = eps.map(function(f) {
    return (f.match || '').replace(/^["'`]|["'`]$/g, '');
  });
  var seen = {};
  var paths = [];
  for (var i = 0; i < pathsRaw.length; i++) {
    if (!seen[pathsRaw[i]]) {
      seen[pathsRaw[i]] = true;
      paths.push(pathsRaw[i]);
    }
  }

  var agg = {
    url: eps[0].url,
    type: eps[0].type || 'js',
    patternName: 'Superficie de API expuesta',
    match: paths.length + ' endpoints de API',
    context: paths.slice(0, 40).join('  '),
    severity: 'medium',
    source: 'aggregate',
    endpoints: paths,
    timestamp: new Date().toISOString(),
  };

  // Conserva todos los findings que NO son Internal API Endpoint,
  // e inserta el agregado en la posición del primer endpoint original.
  var firstIdx = -1;
  for (var j = 0; j < findings.length; j++) {
    if (findings[j].patternName === 'Internal API Endpoint') { firstIdx = j; break; }
  }
  var rest = findings.filter(function(f) { return f.patternName !== 'Internal API Endpoint'; });
  if (firstIdx <= 0) {
    return [agg].concat(rest);
  }
  // Inserta en la posición aproximada del primer endpoint
  var before = [];
  var after = [];
  for (var k = 0; k < findings.length; k++) {
    if (findings[k].patternName !== 'Internal API Endpoint') {
      if (k < firstIdx) before.push(findings[k]);
      else after.push(findings[k]);
    }
  }
  return before.concat([agg], after);
}

// ── Pistas (leads) de IDOR y XSS devueltas por la IA ────────────────
// sanitizeLeads convierte la salida cruda de la IA en hallazgos acotados:
// listas cerradas, topes de longitud, sin caracteres de control, severidad
// maxima medium. Nada de lo que devuelve la IA llega al reporte sin pasar por aqui.
var LEAD_TIPOS = ['idor', 'xss'];
// Nombres de hallazgo de las pistas: fuente unica (background.js los usa para el tope).
var LEAD_NAME_XSS = '[DIA] Posible XSS';
var LEAD_NAME_IDOR = '[DIA] Posible IDOR';
var LEAD_NAMES = [LEAD_NAME_XSS, LEAD_NAME_IDOR];
var LEAD_CONFIANZAS = ['alta', 'media', 'baja'];
var LEAD_FUENTES = ['location.search', 'location.hash', 'location.href', 'document.referrer', 'window.name', 'postMessage', 'localStorage', 'api-response', 'otra'];
var LEAD_SUMIDEROS = ['innerHTML', 'outerHTML', 'document.write', 'insertAdjacentHTML', 'jquery-html', 'eval/Function', 'setTimeout-string', 'dangerouslySetInnerHTML', 'href/src-javascript', 'srcdoc', 'otra'];
var LEAD_METODOS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'otro', ''];
var LEAD_PARAM_RE = /^[A-Za-z_][A-Za-z0-9_\-]{0,40}$/;
var LEAD_MAX = 10;
var LEAD_TEXT_MAX = 300;
var LEAD_ENDPOINT_MAX = 200;

function _leadText(v, max) {
  if (typeof v !== 'string') return '';
  return v.replace(LEAD_STRIP_RE, '').slice(0, max);
}

var LEAD_STRIP_RE = /[\u0000-\u001f\u007f-\u009f\u00ad\u180e\u200b-\u200f\u2028\u2029\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]/g;
var LEAD_BAD_CHAR_RE = /[\s\u0000-\u001f\u007f-\u009f\u00ad\u180e\u200b-\u200f\u2028\u2029\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]/;

function sanitizeLeads(rawLeads, scriptUrl) {
  var out = [];
  try {
    if (!Array.isArray(rawLeads)) return [];
    var n = rawLeads.length;
    for (var i = 0; i < n && out.length < LEAD_MAX; i++) {
      try {
        var lead = _sanitizeOneLead(rawLeads[i], scriptUrl);
        if (lead) out.push(lead);
      } catch (e) { /* pista hostil: se descarta */ }
    }
  } catch (e) { /* entrada hostil */ }
  return out;
}

function _leadEndpointOk(ep) {
  if (ep.indexOf('\\') !== -1) return false;
  if (LEAD_BAD_CHAR_RE.test(ep) || /javascript:/i.test(ep)) return false;
  if (!/^(\/(?!\/)|https?:\/\/[A-Za-z0-9.\-]+(:[0-9]{1,5})?([\/?#]|$))/i.test(ep)) return false;
  var p = ep.split(/[?#]/)[0];
  return p.split('/').indexOf('..') === -1;
}

function _sanitizeOneLead(r, scriptUrl) {
  {
    if (!r || typeof r !== 'object') return null;
    var tipo = typeof r.tipo === 'string' ? r.tipo : '';
    if (LEAD_TIPOS.indexOf(tipo) === -1) return null;

    var parametro = (typeof r.parametro === 'string' && LEAD_PARAM_RE.test(r.parametro)) ? r.parametro : '';
    var confianza = LEAD_CONFIANZAS.indexOf(r.confianza) !== -1 ? r.confianza : 'baja';
    var fragmento = _leadText(r.fragmento, LEAD_TEXT_MAX);
    var hipotesis = _leadText(r.hipotesis, LEAD_TEXT_MAX);
    var endpoint = '', fuente = '', sumidero = '', metodo = '';
    var match, name, cwe;

    if (tipo === 'xss') {
      if (LEAD_FUENTES.indexOf(r.fuente) === -1 || LEAD_SUMIDEROS.indexOf(r.sumidero) === -1) return null;
      fuente = r.fuente;
      sumidero = r.sumidero;
      match = fuente + ' -> ' + sumidero + (parametro ? ' ' + parametro : '');
      name = LEAD_NAME_XSS;
      cwe = 79;
    } else {
      var ep = r.endpoint;
      if (typeof ep !== 'string' || ep.length === 0 || ep.length > LEAD_ENDPOINT_MAX) return null;
      if (!_leadEndpointOk(ep)) return null;
      endpoint = ep;
      metodo = LEAD_METODOS.indexOf(r.metodo) !== -1 ? r.metodo : 'otro';
      match = endpoint + (parametro ? ' ' + parametro : '');
      name = LEAD_NAME_IDOR;
      cwe = 639;
    }

    return {
      url: scriptUrl,
      type: 'js',
      source: 'deepia',
      patternName: name,
      match: match,
      context: hipotesis,
      severity: confianza === 'alta' ? 'medium' : 'low',
      timestamp: new Date().toISOString(),
      references: [{ label: 'CWE-' + cwe, url: 'https://cwe.mitre.org/data/definitions/' + cwe + '.html' }],
      lead: {
        tipo: tipo,
        endpoint: endpoint,
        parametro: parametro,
        fuente: fuente,
        sumidero: sumidero,
        metodo: metodo,
        fragmento: fragmento,
        hipotesis: hipotesis,
        confianza: confianza,
      },
    };
  }
}

// ── Donde vive la consulta: la llamada de red que rodea a un hallazgo ──
// extractConsulta es una heuristica pura (sin red, solo regex): mira una
// ventana de +-600 caracteres alrededor del indice y describe la llamada de
// red mas cercana que lo contiene o lo precede. Nunca ejecuta nada, nunca
// arma comandos y no cambia severidades; todo el texto sale verbatim del
// codigo y el reporte lo escapa al dibujar ("estructura inferida del codigo").
var CONSULTA_VENTANA = 600;
var CONSULTA_FRAGMENTO_MAX = 400;
var CONSULTA_URL_MAX = 200;
var CONSULTA_CABECERAS_MAX = 12;
var CONSULTA_CABECERA_RE = /^[A-Za-z0-9-]{1,40}$/;
var CONSULTA_MAX_POR_SCRIPT = 40;
var CONSULTA_METODOS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', ''];
var CONSULTA_CUERPOS = ['ninguno', 'json', 'form', 'desconocido'];
var CONSULTA_AUTENTICACIONES = ['visible', 'cookie', 'ninguna-visible', 'desconocida'];
// Endpoints: se capturan aunque su severidad sea medium/low (son el mapa).
var CONSULTA_PATRONES_ENDPOINT = ['Internal API Endpoint', 'Backend Script Endpoint', 'URL de Base de API', 'GraphQL Endpoint', 'WP REST API Endpoint', 'data-src/url con Endpoint', 'WebSocket Endpoint'];
// Reconocimiento: aunque el patron llegue con severidad alta no se captura.
var CONSULTA_PATRONES_RECON = ['URL de Servicio Descubierta', 'Email Address', 'Internal IP Address', 'Location Redirect Path', 'Source Map URL', 'Sourcemap Reference'];

function _consultaMapa(lista) {
  var m = {};
  for (var i = 0; i < lista.length; i++) m[lista[i]] = true;
  return m;
}
var CONSULTA_ENDPOINT_MAP = _consultaMapa(CONSULTA_PATRONES_ENDPOINT);
var CONSULTA_RECON_MAP = _consultaMapa(CONSULTA_PATRONES_RECON);
var CONSULTA_SEV_MAP = { critical: true, high: true };

function _consultaTexto(v, max) {
  if (typeof v !== 'string') return '';
  return v.replace(LEAD_STRIP_RE, '').slice(0, max);
}

// Inicio de la cadena del cliente (axios.get -> axios).
function _consultaInicioCadena(src, i) {
  var j = i;
  while (j > 0 && /[A-Za-z0-9_$]/.test(src.charAt(j - 1))) j--;
  return j;
}

// Cierre de la llamada: balanceo lineal de parentesis respetando strings,
// con tope de lectura de CONSULTA_FRAGMENTO_MAX caracteres. -1 si no cierra.
function _consultaCierre(src, open) {
  var depth = 0, q = '', limite = open + CONSULTA_FRAGMENTO_MAX;
  if (limite > src.length) limite = src.length;
  if (open < 0 || open >= limite) return -1;
  for (var i = open; i < limite; i++) {
    var c = src.charAt(i);
    if (q) {
      if (c === '\\') { i++; continue; }
      if (c === q) q = '';
      continue;
    }
    if (c === '"' || c === "'" || c === '`') { q = c; continue; }
    if (c === '(') { depth++; continue; }
    if (c === ')') { depth--; if (depth <= 0) return i; }
  }
  return -1;
}

// Inicios de llamada de red dentro de la ventana (regex acotadas, sin
// cuantificadores anidados: lineal sobre <= 1200 caracteres).
function _consultaCandidatos(src) {
  var out = [], re, m, sub, mo;
  re = /\bfetch\s*\(/g;
  while ((m = re.exec(src))) out.push({ start: m.index, paren: m.index + m[0].length - 1, kind: 'fetch' });

  re = /\baxios\s*\.\s*(?:get|post|put|patch|delete|head|request)\s*\(|\baxios\s*\(/g;
  while ((m = re.exec(src))) out.push({ start: m.index, paren: m.index + m[0].length - 1, kind: 'axios' });

  re = /(?:\$|jQuery)\s*\.\s*(?:ajax|get|post|getJSON)\s*\(/g;
  while ((m = re.exec(src))) out.push({ start: m.index, paren: m.index + m[0].length - 1, kind: 'jquery' });

  re = /\bnew\s+XMLHttpRequest\b/g;
  while ((m = re.exec(src))) {
    sub = src.slice(m.index, Math.min(src.length, m.index + 300));
    mo = /\.\s*open\s*\(/.exec(sub);
    if (mo) out.push({ start: m.index, paren: m.index + mo.index + mo[0].length - 1, kind: 'xhr' });
  }

  re = /\bnew\s+Request\s*\(/g;
  while ((m = re.exec(src))) out.push({ start: m.index, paren: m.index + m[0].length - 1, kind: 'request' });

  re = /\.\s*(?:get|post|put|patch|delete)\s*\(/g;
  while ((m = re.exec(src))) out.push({ start: _consultaInicioCadena(src, m.index), paren: m.index + m[0].length - 1, kind: 'client' });

  re = /\.\s*open\s*\(\s*["'](?:GET|POST|PUT|PATCH|DELETE|HEAD)\b/gi;
  while ((m = re.exec(src))) {
    var p = src.indexOf('(', m.index);
    if (p !== -1) out.push({ start: m.index, paren: p, kind: 'xhr' });
  }
  return out;
}

// El que contiene el indice o el inmediatamente anterior mas cercano.
function _consultaCandidato(src, pos) {
  var list = _consultaCandidatos(src);
  var best = null;
  for (var i = 0; i < list.length; i++) {
    var c = list[i];
    if (c.start > pos || c.paren <= c.start || c.paren < 0) continue;
    if (!best || c.start > best.start) best = c;
  }
  return best;
}

function _consultaUrlOk(s) {
  if (!s || s.length > CONSULTA_URL_MAX) return false;
  if (/[\s\\\u0000-\u001f\u007f]/.test(s)) return false;
  if (/^[A-Za-z]+$/.test(s)) return false;                 // GET, POST, json...
  if (/^[a-z]+\/[a-z0-9.+-]+$/i.test(s)) return false;      // application/json
  if (/^(?:https?:\/\/|\/\/|\/|\.{1,2}\/)/i.test(s)) return true;
  return /^[A-Za-z0-9_.-]+\//.test(s);                     // api.x.com/v1
}

function _consultaUrl(frag) {
  var re = /["'`]([^"'`\r\n]{1,200})["'`]/g, m;
  while ((m = re.exec(frag))) {
    if (_consultaUrlOk(m[1])) return m[1];
  }
  return '';
}

function _consultaMetodo(frag, kind) {
  var m = /(?:^|[^\w$])method\s*:\s*["']([A-Za-z]{3,7})["']/i.exec(frag);
  if (m && CONSULTA_METODOS.indexOf(m[1].toUpperCase()) !== -1) return m[1].toUpperCase();
  m = /(?:^|[^\w$])type\s*:\s*["']([A-Za-z]{3,7})["']/i.exec(frag);
  if (m && CONSULTA_METODOS.indexOf(m[1].toUpperCase()) !== -1) return m[1].toUpperCase();
  m = /(?:^|[^\w$])open\s*\(\s*["']([A-Za-z]{3,7})["']/i.exec(frag);
  if (m && CONSULTA_METODOS.indexOf(m[1].toUpperCase()) !== -1) return m[1].toUpperCase();
  if (kind === 'axios' || kind === 'jquery' || kind === 'client') {
    m = /\.\s*(get|post|put|patch|delete)\s*\(/i.exec(frag);
    if (m && CONSULTA_METODOS.indexOf(m[1].toUpperCase()) !== -1) return m[1].toUpperCase();
  }
  if (kind === 'fetch' || kind === 'request') return 'GET';
  return '';
}

function _consultaCabeceras(frag) {
  var out = [], seen = {};
  function push(name) {
    if (out.length >= CONSULTA_CABECERAS_MAX) return;
    if (typeof name !== 'string' || !CONSULTA_CABECERA_RE.test(name)) return;
    if (Object.prototype.hasOwnProperty.call(seen, name)) return;
    seen[name] = true;
    out.push(name);
  }
  var re = /headers\s*:\s*\{([^{}]{0,400})\}/g, m;
  while ((m = re.exec(frag))) {
    var kr = /(?:^|[,{])\s*["']?([A-Za-z0-9-]{1,40})["']?\s*:/g, km;
    while ((km = kr.exec(m[1]))) push(km[1]);
  }
  var sr = /\.\s*setRequestHeader\s*\(\s*["']([^"']{1,40})["']/g, sm;
  while ((sm = sr.exec(frag))) push(sm[1]);
  return out;
}

function _consultaCuerpo(frag) {
  var hasData = /(?:^|[^\w$.])data\s*:/.test(frag);
  var hasBody = /(?:^|[^\w$.])body\s*:/.test(frag);
  if (!hasData && !hasBody) return 'ninguno';
  if (/JSON\.stringify|application\/json/.test(frag)) return 'json';
  if (/FormData|URLSearchParams|x-www-form-urlencoded/.test(frag)) return 'form';
  if (hasBody) return /body\s*:\s*(?:JSON\.stringify|["'`{[])/.test(frag) ? 'json' : 'desconocido';
  return 'form'; // data: de $.ajax/axios se serializa como formulario
}

function _consultaAutenticacion(frag, completa) {
  if (/(?:authorization|bearer|x-api-key|api[-_]?key|apikey|token|key\s*=)/i.test(frag)) return 'visible';
  if (/(?:credentials\s*:\s*["']include["']|withCredentials)/i.test(frag)) return 'cookie';
  return completa ? 'ninguna-visible' : 'desconocida';
}

function extractConsulta(contenido, indice) {
  try {
    if (typeof contenido !== 'string' || contenido.length === 0) return null;
    if (typeof indice !== 'number' || !isFinite(indice) || indice < 0) return null;
    var idx = Math.floor(indice);
    if (idx >= contenido.length) return null;

    var desde = idx - CONSULTA_VENTANA;
    if (desde < 0) desde = 0;
    var hasta = idx + CONSULTA_VENTANA;
    if (hasta > contenido.length) hasta = contenido.length;
    var ventana = contenido.slice(desde, hasta);

    var cand = _consultaCandidato(ventana, idx - desde);
    if (!cand) return null;

    var fin = _consultaCierre(ventana, cand.paren);
    // XHR: la credencial suele ir en setRequestHeader, despues de open().
    if (fin !== -1 && cand.kind === 'xhr') {
      for (var k = 0; k < 3; k++) {
        var cola = ventana.slice(fin + 1, Math.min(ventana.length, fin + 1 + CONSULTA_FRAGMENTO_MAX));
        var ms = /^\s*;?\s*[\w$.]*\.\s*setRequestHeader\s*\(/.exec(cola);
        if (!ms) break;
        var p2 = fin + 1 + ms[0].length - 1;
        var e2 = _consultaCierre(ventana, p2);
        if (e2 === -1) break;
        fin = e2;
      }
    }

    var tope = cand.paren + CONSULTA_FRAGMENTO_MAX;
    var frag = ventana.slice(cand.start, Math.min(fin === -1 ? ventana.length : fin + 1, tope));
    if (frag.length > CONSULTA_FRAGMENTO_MAX) frag = frag.slice(0, CONSULTA_FRAGMENTO_MAX);
    if (frag.length === 0) return null;

    var url = _consultaUrl(frag);
    return {
      fragmento: frag,
      metodo: _consultaMetodo(frag, cand.kind),
      url: url,
      cabeceras: _consultaCabeceras(frag),
      cuerpo: _consultaCuerpo(frag),
      autenticacion: _consultaAutenticacion(frag, fin !== -1 && url !== ''),
    };
  } catch (e) {
    return null;
  }
}

// sanitizeConsulta: la salida de la IA (o cualquier objeto externo) pasa por
// listas cerradas, topes de longitud y sin caracteres de control/invisibles.
// Tipo inesperado, autenticacion fuera de lista o getter que lanza -> null.
function sanitizeConsulta(raw) {
  try {
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;

    var metodo = typeof raw.metodo === 'string' ? raw.metodo.toUpperCase() : '';
    if (CONSULTA_METODOS.indexOf(metodo) === -1) metodo = '';

    var cuerpo = typeof raw.cuerpo === 'string' ? raw.cuerpo : '';
    if (CONSULTA_CUERPOS.indexOf(cuerpo) === -1) cuerpo = 'desconocido';

    var aut = typeof raw.autenticacion === 'string' ? raw.autenticacion : '';
    if (aut === '') aut = 'desconocida';
    if (CONSULTA_AUTENTICACIONES.indexOf(aut) === -1) return null;

    var cabeceras = [], seen = {};
    var rawCab = raw.cabeceras;
    if (Array.isArray(rawCab)) {
      for (var i = 0; i < rawCab.length && cabeceras.length < CONSULTA_CABECERAS_MAX; i++) {
        var name = rawCab[i];
        if (typeof name !== 'string' || !CONSULTA_CABECERA_RE.test(name)) continue;
        if (Object.prototype.hasOwnProperty.call(seen, name)) continue;
        seen[name] = true;
        cabeceras.push(name);
      }
    }

    return {
      fragmento: _consultaTexto(raw.fragmento, CONSULTA_FRAGMENTO_MAX),
      metodo: metodo,
      url: _consultaTexto(raw.url, CONSULTA_URL_MAX),
      cabeceras: cabeceras,
      cuerpo: cuerpo,
      autenticacion: aut,
    };
  } catch (e) {
    return null;
  }
}

// Politica de captura: secretos critical/high (menos recon) y endpoints.
// Lookup con hasOwnProperty para que constructor/__proto__ no rompan nada.
function shouldCaptureConsulta(patternName, severity) {
  try {
    if (typeof patternName !== 'string' || patternName === '') return false;
    if (Object.prototype.hasOwnProperty.call(CONSULTA_ENDPOINT_MAP, patternName)) return true;
    var sev = typeof severity === 'string' ? severity.toLowerCase() : '';
    if (!Object.prototype.hasOwnProperty.call(CONSULTA_SEV_MAP, sev)) return false;
    if (Object.prototype.hasOwnProperty.call(CONSULTA_RECON_MAP, patternName)) return false;
    return true;
  } catch (e) {
    return false;
  }
}

// attachConsulta: asigna finding.consulta si el hallazgo es elegible y hay
// llamada cerca. Nunca lanza. El 4o argumento opcional es un presupuesto
// compartido por script ({ n: 0 }) con tope de 40 capturas.
function attachConsulta(finding, contenido, indice, presupuesto) {
  try {
    if (!finding || typeof finding !== 'object') return;
    if (!shouldCaptureConsulta(finding.patternName, finding.severity)) return;
    var conTope = false, n = 0;
    if (presupuesto && typeof presupuesto === 'object') {
      var pn = presupuesto.n;
      if (typeof pn === 'number' && isFinite(pn)) { conTope = true; n = pn; }
    }
    if (conTope && n >= CONSULTA_MAX_POR_SCRIPT) return;
    var c = extractConsulta(contenido, indice);
    if (!c) return;
    var s = sanitizeConsulta(c);
    if (!s) return;
    finding.consulta = s;
    if (conTope) presupuesto.n = n + 1;
  } catch (e) {
    /* nunca lanza */
  }
}

// ── Descubrimiento de chunks lazy de webpack ────────────────────────
// Lee el runtime (<id>.u=e=>EXPR) y los .e(N) del contenido para construir
// las URLs de chunks que el DOM no muestra. Nunca lanza; forma no reconocida -> [].
// Contrato: discoverWebpackChunks(entries, maxChunks?) -> string[] (URLs absolutas,
// mismo origen que el runtime, sin las ya presentes en entries, deduplicadas).
var WEBPACK_CHUNK_DISCOVERY_MAX = 150;

function discoverWebpackChunks(entries, maxChunks) {
  try {
    if (!Array.isArray(entries)) return [];
    var limit = (typeof maxChunks === 'number' && maxChunks >= 0) ? maxChunks : WEBPACK_CHUNK_DISCOVERY_MAX;
    var list = entries.filter(function(e) { return e && typeof e.url === 'string' && typeof e.content === 'string'; });

    // Corta el texto en el primer delimitador de nivel 0 (, ; } ) ] sin abrir), respetando strings.
    var BS = String.fromCharCode(92);
    function scanExpr(src, start) {
      var depth = 0, q = '';
      for (var i = start; i < src.length; i++) {
        var c = src[i];
        if (q) { if (c === BS) i++; else if (c === q) q = ''; continue; }
        if (c === '"' || c === "'") { q = c; continue; }
        if (c === '(' || c === '{' || c === '[') { depth++; continue; }
        if (c === ')' || c === '}' || c === ']') { if (depth === 0) return src.slice(start, i); depth--; continue; }
        if ((c === ',' || c === ';') && depth === 0) return src.slice(start, i);
      }
      return src.slice(start);
    }
    // Divide por '+' de nivel 0.
    function splitPlus(expr) {
      var out = [], depth = 0, q = '', cur = '';
      for (var i = 0; i < expr.length; i++) {
        var c = expr[i];
        if (q) { cur += c; if (c === BS) { cur += expr[++i] || ''; } else if (c === q) q = ''; continue; }
        if (c === '"' || c === "'") { q = c; cur += c; continue; }
        if (c === '(' || c === '{' || c === '[') depth++;
        if (c === ')' || c === '}' || c === ']') depth--;
        if (c === '+' && depth === 0) { out.push(cur); cur = ''; continue; }
        cur += c;
      }
      out.push(cur);
      return out.map(function(t) { return t.trim(); });
    }
    function parseMap(txt) {
      var m = {}, re = /([\w$]+|"[^"]*"|'[^']*')\s*:\s*(?:"([^"]*)"|'([^']*)')/g, r, n = 0;
      while ((r = re.exec(txt))) {
        m[r[1].replace(/^["']|["']$/g, '')] = r[2] !== undefined ? r[2] : r[3];
        n++;
      }
      return n ? m : null;
    }

    // Terminos de la expresion del runtime; null si algun termino no encaja en la gramatica.
    function parseTerms(body, param) {
      var out = [];
      var parts = splitPlus(body);
      for (var p = 0; p < parts.length; p++) {
        var t = parts[p], mm;
        if ((mm = /^"([^"]*)"$/.exec(t)) || (mm = /^'([^']*)'$/.exec(t))) { out.push({ k: 'lit', v: mm[1] }); continue; }
        if (t === param) { out.push({ k: 'id' }); continue; }
        if ((mm = /^(\{[^{}]*\})\[([\w$]+)\]$/.exec(t)) && mm[2] === param) {
          var mp = parseMap(mm[1]); if (!mp) return null;
          out.push({ k: 'map', m: mp }); continue;
        }
        if ((mm = /^\(\s*(\{[^{}]*\})\[([\w$]+)\]\s*\|\|\s*([\w$]+)\s*\)$/.exec(t)) && mm[2] === param && mm[3] === param) {
          var mp2 = parseMap(mm[1]); if (!mp2) return null;
          out.push({ k: 'mapor', m: mp2 }); continue;
        }
        return null;
      }
      return out;
    }

    // 1-2. Runtime: el primer candidato .u= (de cualquier entrada) cuya expresion
    // encaja en la gramatica Y tiene al menos un literal de string. Asi un .u= ajeno
    // (x.u=e=>e, t.u=function(a){return a.id}) no se toma por el runtime.
    // Lineal: tras evaluar un candidato la busqueda sigue despues de su expresion.
    var rt = null, terms = null, ids = [];
    var uRe = /\.u\s*=\s*(?:\(?\s*([\w$]+)\s*\)?\s*=>\s*|function\s*\(\s*([\w$]+)\s*\)\s*\{\s*return\s*)/g;
    for (var i = 0; i < list.length && !rt; i++) {
      var src = list[i].content, m;
      uRe.lastIndex = 0;
      while (!rt && (m = uRe.exec(src))) {
        var bodyStart = m.index + m[0].length;
        var body = scanExpr(src, bodyStart);
        var cand = body ? parseTerms(body, m[1] || m[2]) : null;
        if (cand && cand.some(function(x) { return x.k === 'lit'; })) { rt = list[i]; terms = cand; }
        if (uRe.lastIndex < bodyStart + body.length) uRe.lastIndex = bodyStart + body.length;
      }
    }
    if (!rt) return [];
    terms.forEach(function(x) { if (x.m) Object.keys(x.m).forEach(function(k) { ids.push(k); }); });

    // 3. Ids de .e(N) en todas las entradas
    var eRe = /\.e\(\s*(\d+|"[^"]*"|'[^']*')\s*\)/g, em;
    list.forEach(function(en) {
      eRe.lastIndex = 0;
      while ((em = eRe.exec(en.content))) ids.push(em[1].replace(/^["']|["']$/g, ''));
    });

    // 4. publicPath
    var rtUrl = new URL(rt.url);
    var pp = /\.p\s*=\s*"([^"]*)"/.exec(rt.content);
    var publicPath = pp ? pp[1] : rt.url.replace(/[?#].*$/, '').replace(/[^\/]*$/, '');

    // 5. URLs
    var have = {};
    list.forEach(function(en) { have[en.url] = true; });
    var seen = {}, result = [];
    for (var j = 0; j < ids.length && result.length < limit; j++) {
      var id = ids[j], ok = true, s = '';
      for (var q = 0; q < terms.length; q++) {
        var tm = terms[q];
        if (tm.k === 'lit') s += tm.v;
        else if (tm.k === 'id') s += id;
        else if (tm.k === 'mapor') s += (Object.prototype.hasOwnProperty.call(tm.m, id) ? tm.m[id] : id);
        else if (Object.prototype.hasOwnProperty.call(tm.m, id)) s += tm.m[id];
        else { ok = false; break; }
      }
      if (!ok) continue;
      var u;
      try { u = new URL(publicPath + s, rt.url); } catch (e) { continue; }
      if (u.origin !== rtUrl.origin) continue;
      if (have[u.href] || seen[u.href]) continue;
      seen[u.href] = true;
      result.push(u.href);
    }
    return result;
  } catch (e) {
    return [];
  }
}

// ── Refinado de hallazgos (precision de regex) ──────────────────────
// Dominio registrable por heuristica: ultimas 2 etiquetas, o 3 bajo sufijos de
// segundo nivel tipo gob.cl / co.uk. Misma regla que popup.js (hay test de paridad).
function registrableDomain(host) {
  var h = String(host || '').toLowerCase();
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(h) || h.indexOf(':') !== -1 || h === 'localhost') return h;
  var parts = h.split('.').filter(Boolean);
  if (parts.length <= 2) return parts.join('.');
  var tld = parts[parts.length - 1];
  var sld = parts[parts.length - 2];
  if (tld.length === 2 && /^(com|gob|gov|co|org|net|edu|ac)$/.test(sld)) return parts.slice(-3).join('.');
  return parts.slice(-2).join('.');
}

var GENERIC_DEDUP_PATTERNS = ['Generic API Key', 'Bearer Token', 'Generic Webhook URL'];
var DEDUP_SEVERITY_RANK = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
var DEDUP_NON_SPECIFIC_PATTERNS = ['High Entropy String'];
var DEDUP_AI_SOURCES = ['ai', 'deepia', 'manual-ai'];

// Un hallazgo "especifico" es de un patron concreto: no es generico, ni entropia, ni salida de IA.
function isSpecificFinding(f) {
  if (!f || typeof f.match !== 'string') return false;
  if (GENERIC_DEDUP_PATTERNS.indexOf(f.patternName) !== -1) return false;
  if (DEDUP_NON_SPECIFIC_PATTERNS.indexOf(f.patternName) !== -1) return false;
  if (/^\[(?:IA|DIA)\]/.test(f.patternName || '')) return false;
  if (DEDUP_AI_SOURCES.indexOf(f.source) !== -1) return false;
  return f.match.length >= 16 && !/["'\x60]/.test(f.match);
}

function dedupSeverityRank(sev) {
  return DEDUP_SEVERITY_RANK[sev] !== undefined ? DEDUP_SEVERITY_RANK[sev] : 0;
}

// Marca thirdParty:true en las URLs de servicio de terceros (el patron ya es 'info'; la bandera
// aun no la consume ninguna UI), baja a info los correos ajenos al objetivo, y descarta el
// hallazgo generico cuando uno especifico de igual o mayor severidad del mismo archivo ya lo cubre.
// No muta la entrada: los reclasificados son copias superficiales.
function refineFindings(findings, tabUrl) {
  if (!Array.isArray(findings)) return findings;
  var targetDomain = null;
  try { targetDomain = registrableDomain(new URL(tabUrl).hostname); } catch (e) { targetDomain = null; }

  var out = findings.map(function(f) {
    if (!targetDomain || !f || typeof f.match !== 'string') return f;
    if (f.patternName === 'URL de Servicio Descubierta') {
      try {
        var host = new URL(f.match.replace(/^["'\x60]+|["'\x60]+$/g, '')).hostname;
        if (registrableDomain(host) !== targetDomain) {
          return Object.assign({}, f, { severity: 'info', thirdParty: true });
        }
      } catch (e) { /* match no parseable: se deja igual */ }
    } else if (f.patternName === 'Email Address') {
      var at = f.match.lastIndexOf('@');
      if (at !== -1) {
        var dom = registrableDomain(f.match.slice(at + 1).replace(/[^A-Za-z0-9.\-]+$/, ''));
        if (dom && dom !== targetDomain) return Object.assign({}, f, { severity: 'info' });
      }
    }
    return f;
  });

  var specific = out.filter(isSpecificFinding);
  return out.filter(function(f) {
    if (!f || GENERIC_DEDUP_PATTERNS.indexOf(f.patternName) === -1 || typeof f.match !== 'string') return true;
    // Solo lo cubre un especifico de severidad igual o mayor: no se baja un secreto ni se pierde su etiqueta.
    return !specific.some(function(s) {
      return s.url === f.url && f.match.indexOf(s.match) !== -1 &&
        dedupSeverityRank(s.severity) >= dedupSeverityRank(f.severity);
    });
  });
}

if (typeof module !== 'undefined' && module.exports) {
  module.exports = {
    getSecurityPatterns,
    getHTMLPatterns,
    getWebContentPatterns,
    isKnownLibraryUrl,
    isKnownLibraryContent,
    shouldSkipScript,
    LIBRARY_NOISE_PATTERNS,
    isLibraryNoise,
    reconstructUrls,
    aggregateApiSurface,
    sanitizeLeads,
    extractConsulta,
    sanitizeConsulta,
    shouldCaptureConsulta,
    attachConsulta,
    CONSULTA_METODOS,
    CONSULTA_CUERPOS,
    CONSULTA_AUTENTICACIONES,
    CONSULTA_PATRONES_ENDPOINT,
    CONSULTA_MAX_POR_SCRIPT,
    CONSULTA_VENTANA,
    CONSULTA_FRAGMENTO_MAX,
    LEAD_TIPOS,
    LEAD_NAME_XSS,
    LEAD_NAME_IDOR,
    LEAD_NAMES,
    LEAD_CONFIANZAS,
    LEAD_FUENTES,
    LEAD_SUMIDEROS,
    LEAD_METODOS,
    LEAD_PARAM_RE,
    registrableDomain,
    refineFindings,
    discoverWebpackChunks,
    WEBPACK_CHUNK_DISCOVERY_MAX,
  };
}
