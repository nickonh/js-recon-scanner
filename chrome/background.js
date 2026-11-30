// background.js - JS Recon Scanner (service worker clasico MV3).
// Los patrones de deteccion y helpers de libreria viven en la fuente canonica
// shared/patterns.js y se cargan aqui via importScripts (scope global del SW):
//   getSecurityPatterns, getHTMLPatterns, getWebContentPatterns,
//   isKnownLibraryUrl, isKnownLibraryContent, shouldSkipScript.
importScripts('shared/patterns.js');
importScripts('shared/aiProviders.js');

// ================================================================
// PATTERNS
// ================================================================


const SEVERITY_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

function filterBySeverity(findings, minSeverity) {
  if (!minSeverity || minSeverity === 'info') return findings;
  var threshold = SEVERITY_ORDER[minSeverity] !== undefined ? SEVERITY_ORDER[minSeverity] : 4;
  return findings.filter(function(f) {
    var sev = f.severity || 'info';
    return (SEVERITY_ORDER[sev] !== undefined ? SEVERITY_ORDER[sev] : 4) <= threshold;
  });
}

function analyzeHttpHeaders(headers, url) {
  var results = [];
  var hmap = {};
  headers.forEach(function(value, name) { hmap[name.toLowerCase()] = value; });
  var ts = new Date().toISOString();
  function addH(name, match, ctx, sev) {
    results.push({ url: url, type: 'header', source: 'header', patternName: name, match: match, context: ctx, severity: sev, timestamp: ts });
  }
  if (hmap['server']) addH('Server Disclosure', 'Server: ' + hmap['server'], 'Response header revela tecnología del servidor', 'low');
  if (hmap['x-powered-by']) {
    var xpb = hmap['x-powered-by'];
    var pbSev = /PHP\/[45]\.|PHP\/7\.[0-3]/i.test(xpb) ? 'high' : 'medium';
    addH('Technology Version Disclosure', 'X-Powered-By: ' + xpb, 'Revela lenguaje/framework y versión del servidor — PHP 5.x y 7.0-7.3 son EOL', pbSev);
  }
  if (hmap['x-generator']) addH('CMS Version Disclosure', 'X-Generator: ' + hmap['x-generator'], 'Response header revela CMS y versión exacta', 'medium');
  if (hmap['x-debug-token'] || hmap['x-debug-token-link']) addH('Debug Mode Exposed', 'X-Debug-Token: presente', 'Symfony Profiler expuesto en producción', 'high');
  if (hmap['link'] && hmap['link'].indexOf('wp-json') !== -1) {
    addH('WordPress REST API Exposure', 'Link: ' + hmap['link'].substring(0, 200), 'Header Link expone endpoints de WordPress REST API y estructura de contenido interno', 'medium');
  }
  var isHttps = url.toLowerCase().indexOf('https://') === 0;
  var hasCsp = !!hmap['content-security-policy'];
  if (!hasCsp) addH('Missing Content-Security-Policy', 'Content-Security-Policy: (ausente)', 'Sin CSP — ataques XSS sin mitigación de política de contenido', 'low');
  if (isHttps && !hmap['strict-transport-security']) addH('Missing HSTS', 'Strict-Transport-Security: (ausente)', 'Sin HSTS — posible downgrade de HTTPS a HTTP', 'low');
  if (!hmap['x-content-type-options']) addH('Missing X-Content-Type-Options', 'X-Content-Type-Options: (ausente)', 'Sin nosniff — MIME-type sniffing posible', 'medium');
  if (!hmap['x-frame-options'] && !hasCsp) addH('Missing X-Frame-Options', 'X-Frame-Options: (ausente)', 'Sin protección anti-clickjacking', 'medium');
  if (!hmap['referrer-policy']) addH('Missing Referrer-Policy', 'Referrer-Policy: (ausente)', 'Sin política de referrer — información puede filtrarse a terceros', 'low');
  if (!hmap['permissions-policy']) addH('Missing Permissions-Policy', 'Permissions-Policy: (ausente)', 'Sin política de permisos para APIs del navegador', 'low');
  return results;
}

// ================================================================
// ENTROPY DETECTION (Shannon)
// ================================================================

var _LOG2 = Math.log(2);

function shannonEntropy(str) {
  if (!str || str.length < 4) return 0;
  var freq = {};
  for (var i = 0; i < str.length; i++) {
    var c = str[i];
    freq[c] = (freq[c] || 0) + 1;
  }
  var len = str.length;
  var entropy = 0;
  var keys = Object.keys(freq);
  for (var k = 0; k < keys.length; k++) {
    var p = freq[keys[k]] / len;
    entropy -= p * Math.log(p) / _LOG2;
  }
  return entropy;
}

function findHighEntropyStrings(content) {
  var tokenPattern = /["'`]([A-Za-z0-9+/=_\-.]{20,100})["'`]/g;
  var candidates = [];
  var m;
  while ((m = tokenPattern.exec(content)) !== null) {
    var token = m[1];
    // Skip pure lowercase hex (SHA/MD5 hashes)
    if (/^[0-9a-f]{32,}$/.test(token)) continue;
    // Skip version strings
    if (/^\d+\.\d+/.test(token)) continue;
    var e = shannonEntropy(token);
    if (e >= 5.5) {
      candidates.push({ match: token, entropy: e, index: m.index + 1 });
    }
  }
  return candidates;
}

// ================================================================
// AI AGENT
// ================================================================

const DEEP_IA_CHUNK_SIZE = 15000;
const DEEP_IA_MAX_CHUNKS = 8;

const AI_SAFE_MAX_CHUNKS = 500; // tope de seguridad (~7.5MB) compartido manual/Deep IA; NO es el límite de 120KB
const DEEP_IA_MAX_DURATION_MS = 7 * 60 * 1000; // tope de tiempo de UNA corrida analyzeJsDeep; corta el bucle de chunks y devuelve parcial. Protege a CUALQUIER llamador (handler y ruta directa sw.evaluate), no solo el gate de arranque del handler. Nota: se comprueba ENTRE chunks (un chunk en curso no se interrumpe), asi que el techo real ~= este valor + 2x270s (chunk y reintento compacto) + rateLimit, no un corte duro a 7 min.
const DEEP_IA_CONTEXT_MAX_CHARS = 6000; // tope del bloque de contexto (hallazgos del escaneo) que va en cada prompt Deep IA

function sliceIntoChunks(content, chunkSize, maxChunks) {
  if (!content || content.length === 0) return [];
  if (content.length <= chunkSize) return [content];
  var chunks = [];
  var limit = Math.min(Math.ceil(content.length / chunkSize), maxChunks);
  for (var i = 0; i < limit; i++) {
    chunks.push(content.slice(i * chunkSize, (i + 1) * chunkSize));
  }
  return chunks;
}

// Keepalive del service worker (MV3 lo termina tras ~30 s sin eventos): mientras haya
// trabajo IA en curso, una llamada periodica a una API de extension reinicia el temporizador.
// Contador de referencias: cada beginAiWork() debe equilibrarse con exactamente un endAiWork().
var AI_KEEPALIVE_MS = 20000;
var _aiWorkCount = 0;
var _aiKeepaliveTimer = null;
function beginAiWork() {
  _aiWorkCount++;
  if (_aiKeepaliveTimer === null) {
    _aiKeepaliveTimer = setInterval(function() {
      try { chrome.runtime.getPlatformInfo(function() { void chrome.runtime.lastError; }); } catch (e) {}
    }, AI_KEEPALIVE_MS);
  }
}
function endAiWork() {
  _aiWorkCount = Math.max(0, _aiWorkCount - 1);
  if (_aiWorkCount === 0 && _aiKeepaliveTimer !== null) {
    clearInterval(_aiKeepaliveTimer);
    _aiKeepaliveTimer = null;
  }
}
// Ejecuta fn() (devuelve promesa) dentro de beginAiWork/endAiWork: un unico punto de salida.
function trackAiWork(fn) {
  beginAiWork();
  var p;
  try { p = Promise.resolve(fn()); } catch (e) { p = Promise.reject(e); }
  return p.then(function(r) { endAiWork(); return r; }, function(e) { endAiWork(); throw e; });
}

var _deepIaGlobalActive = 0;
var _deepIaGlobalStart = null;
var _deepIaGlobalTimeoutMs = 420000;
var MAX_SCAN_FINDINGS = 2000;
var MAX_PATTERN_SUGGESTIONS = 500;

function sleep(ms, signal) {
  return new Promise(function(resolve) {
    if (signal && signal.aborted) { resolve(); return; }
    var done = false;
    function finish() {
      if (done) return;
      done = true;
      clearTimeout(t);
      if (signal) signal.removeEventListener('abort', finish);
      resolve();
    }
    var t = setTimeout(finish, ms);
    if (signal) signal.addEventListener('abort', finish);
  });
}

function parseApiKeys(aiApiKeys) {
  if (Array.isArray(aiApiKeys)) return aiApiKeys.filter(Boolean);
  if (aiApiKeys && typeof aiApiKeys === 'string') return [aiApiKeys];
  return [];
}

function isRotatableError(errorType) {
  return errorType === 'RATE_LIMIT' || errorType === 'CONTEXT_LIMIT';
}

function buildAIRequestBody(config, isAnthropicFmt, systemPrompt, userPrompt, effectiveModel, temperature) {
  if (isAnthropicFmt) {
    return {
      model: effectiveModel,
      max_tokens: 8192,
      system: systemPrompt,
      messages: [{ role: 'user', content: userPrompt }],
    };
  }
  return {
    model: effectiveModel,
    messages: [
      { role: 'system', content: systemPrompt },
      { role: 'user', content: userPrompt },
    ],
    temperature: (typeof temperature === 'number' ? temperature : 0.1),
    max_tokens: 8192,
    stream: false,
  };
}

// Los modelos de razonamiento (p. ej. deepseek-flash) gastan casi todo max_tokens pensando y
// la respuesta llega cortada (finish_reason "length") o vacia. Se reintenta UNA vez con mas
// tokens; subirlo para todos romperia proveedores con tope menor (OpenAI/Groq dan 400).
// Si el reintento falla se conserva la respuesta original: nunca queda peor que antes.
var AI_LENGTH_RETRY_MAX_TOKENS = 32768;

function aiOutputTruncated(isAnthropicFmt, data) {
  if (isAnthropicFmt) return !!(data && data.stop_reason === 'max_tokens');
  return !!(data && data.choices && data.choices[0] && data.choices[0].finish_reason === 'length');
}

async function retryAIWithMoreTokens(endpoint, headers, body, signal, data) {
  var retryBody = Object.assign({}, body, { max_tokens: AI_LENGTH_RETRY_MAX_TOKENS });
  try {
    var r = await fetchWithTimeout(endpoint, { method: 'POST', headers: headers, body: JSON.stringify(retryBody), signal: signal }, 270000);
    if (!r.ok) return data;
    if ((r.headers.get('content-type') || '').indexOf('text/event-stream') !== -1) return data;
    return (await r.json()) || data;
  } catch (e) {
    if (signal && signal.aborted) throw e;
    return data;
  }
}

function buildAIHeaders(isAnthropicFmt, config, apiKey, providerKey) {
  var headers = { 'Content-Type': 'application/json' };
  if (isAnthropicFmt) {
    headers['x-api-key'] = apiKey;
    // Solo Anthropic Cloud requiere este header; el servidor local FCC no lo acepta
    if (providerKey === 'anthropic') {
      headers['anthropic-version'] = '2023-06-01';
    }
  } else if (config.apiKeyPrefix) {
    headers['Authorization'] = config.apiKeyPrefix + ' ' + apiKey;
  } else {
    headers[config.apiKeyHeader] = apiKey;
  }
  return headers;
}

function extractAIContent(isAnthropicFmt, data) {
  if (isAnthropicFmt) {
    return (data.content && data.content[0] && data.content[0].text && data.content[0].text.trim()) || '';
  }
  return (data.choices && data.choices[0] && data.choices[0].message && data.choices[0].message.content && data.choices[0].message.content.trim()) || '';
}

// Parsea una respuesta SSE del FCC server y extrae solo el texto (no thinking)
async function parseSSEContent(response) {
  var text = await response.text();
  var result = '';
  var lines = text.split('\n');
  for (var i = 0; i < lines.length; i++) {
    var line = lines[i];
    if (line.indexOf('data: ') === 0) {
      var jsonStr = line.substring(6).trim();
      if (!jsonStr || jsonStr === '[DONE]') continue;
      try {
        var evt = JSON.parse(jsonStr);
        if (evt.type === 'content_block_delta' && evt.delta && evt.delta.type === 'text_delta') {
          result += evt.delta.text || '';
        }
      } catch (e) { /* ignorar lineas no-JSON */ }
    }
  }
  return result.trim();
}

async function callManualAIWithRotation(keys, settings, url, chunk, abortSignal) {
  if (!keys || !keys.length) {
    return { success: false, error: 'Configura una API Key en Opciones para usar IA.', errorType: 'MISSING_API_KEY', provider: settings.aiProvider };
  }
  var lastError = null;
  for (var ki = 0; ki < keys.length; ki++) {
    var result = await analyzeWithAI(keys[ki], settings.aiProvider, settings.aiEndpoint, settings.aiModel, url, chunk, undefined, abortSignal);
    if (result && result.success) return result;
    if (result && isRotatableError(result.errorType)) { lastError = result; continue; }
    return result;
  }
  if (keys.length > 1 && lastError) {
    return Object.assign({}, lastError, { error: 'Todas las API Keys agotadas. ' + lastError.error });
  }
  return lastError;
}

async function analyzeWithAIChunked(settings, url, content, abortSignal) {
  var config = getProviderConfig(settings.aiProvider);
  var defaultKey = settings.aiProvider === 'localserver' ? 'freecc' : '';
  var rawKeys = (settings.aiApiKeys && settings.aiApiKeys.length) ? settings.aiApiKeys : (settings.aiApiKey ? [settings.aiApiKey] : (defaultKey ? [defaultKey] : []));
  var keys = parseApiKeys(rawKeys);
  var chunks = sliceIntoChunks(content, DEEP_IA_CHUNK_SIZE, AI_SAFE_MAX_CHUNKS); // lo que realmente se procesa (capado por seguridad)
  var chunksTotal = content ? Math.ceil(content.length / DEEP_IA_CHUNK_SIZE) : 0;       // total REAL del JS completo (honesto aunque exceda el tope)
  var batchesTotal = Math.ceil(chunksTotal / DEEP_IA_MAX_CHUNKS);
  var reqId = (typeof _aiReqId === 'function') ? _aiReqId() : '';
  if (typeof emitDebug === 'function') emitDebug('MANUAL IA', 'start', (url || '').split('/').pop() + ' — ' + chunksTotal + ' iteraciones (' + batchesTotal + ' lotes de 120KB)', { reqId: reqId });

  var allFindings = [];
  var seen = {};
  var chunksAnalyzed = 0;
  var _partial = false;

  for (var i = 0; i < chunks.length; i++) {
    if (i > 0) await sleep(config.rateLimit, abortSignal);
    if (abortSignal && abortSignal.aborted) {
      _partial = true;
      if (typeof emitDebug === 'function') emitDebug('MANUAL IA', 'warn', (url || '').split('/').pop() + ' — detenido por el usuario en iteración ' + (i + 1) + '/' + chunksTotal, { reqId: reqId });
      break;
    }
    var result = await callManualAIWithRotation(keys, settings, url, chunks[i], abortSignal);
    if (result && result.success) {
      chunksAnalyzed++;
      var fnd = result.findings || [];
      for (var fi = 0; fi < fnd.length; fi++) {
        var f = fnd[fi];
        var k = (f.patternName || '') + ':' + (f.match || '').replace(/\s+/g, '').substring(0, 60);
        if (seen[k]) continue;
        seen[k] = true;
        allFindings.push(f);
      }
    } else {
      if (chunksAnalyzed > 0 || allFindings.length > 0) {
        _partial = true;
        if (typeof emitDebug === 'function') emitDebug('MANUAL IA', 'warn', (url || '').split('/').pop() + ' — análisis incompleto en iteración ' + (i + 1) + '/' + chunksTotal + ' (' + (result.errorType || 'error') + ')', { reqId: reqId });
        break;
      }
      return result; // primer chunk falla sin hallazgos → error tal cual
    }
  }

  var truncated = chunksAnalyzed < chunksTotal;
  return {
    success: true,
    findings: allFindings,
    summary: 'Análisis IA: ' + chunksAnalyzed + '/' + chunksTotal + ' iteraciones' + (truncated ? ' (análisis incompleto)' : '') + '.',
    partial: _partial,
    truncated: truncated,
    chunksAnalyzed: chunksAnalyzed,
    chunksTotal: chunksTotal,
    batchesTotal: batchesTotal,
    provider: settings.aiProvider,
  };
}

async function analyzeWithAI(apiKey, providerKey, customEndpoint, customModel, scriptUrl, scriptContent, systemPromptOverride, abortSignal) {
  var config = getProviderConfig(providerKey);
  var isAnthropicFmt = config.isAnthropicFormat === true;
  var effectiveEndpoint = customEndpoint || config.endpoint;
  var effectiveModel = customModel || config.model;
  var effectiveApiKey = apiKey || config.defaultApiKey || 'freecc';

  if (!effectiveApiKey) {
    return { success: false, error: 'API Key requerida para ' + config.name, errorType: 'MISSING_API_KEY', provider: providerKey };
  }
  if (providerKey === 'custom' && !effectiveEndpoint) {
    return { success: false, error: 'Endpoint custom requerido.', errorType: 'MISSING_CUSTOM_ENDPOINT', provider: providerKey };
  }

  var snippet = scriptContent;

  var systemPrompt = systemPromptOverride || 'You are a security-focused code analysis assistant. Analyze the provided JavaScript code for: exposed API keys, tokens, secrets, credentials, hardcoded URLs, AWS/cloud identifiers, and environment variables with sensitive data. Respond ONLY with raw JSON: {"findings":[{"patternName":"...","match":"...","context":"...","severity":"critical|high|medium|low|info"}],"summary":"..."}';
  var contentLabel = systemPromptOverride ? 'HTML' : 'JavaScript';
  var userPrompt = 'Analyze this ' + contentLabel + ' from ' + scriptUrl + ':\n```\n' + snippet + '\n```\nRespond with JSON only.';

  var response;
  var _reqHeaders = buildAIHeaders(isAnthropicFmt, config, effectiveApiKey, providerKey);
  var _reqBody = buildAIRequestBody(config, isAnthropicFmt, systemPrompt, userPrompt, effectiveModel);
  try {
    response = await fetchWithTimeout(effectiveEndpoint, {
      method: 'POST',
      headers: _reqHeaders,
      body: JSON.stringify(_reqBody),
      signal: abortSignal,
    }, 270000);
  } catch (err) {
    var isTimeout = err.name === 'AbortError';
    return { success: false, error: (isTimeout ? 'Timeout (270s) en ' : 'Error de red: ') + config.name + ': ' + (err.message || String(err)), errorType: isTimeout ? 'TIMEOUT' : 'NETWORK_ERROR', provider: providerKey };
  }

  if (!response.ok) {
    var errBody = '';
    try { errBody = await response.text(); } catch (e) { /* ignore */ }
    var providerMsg = '';
    try { var ej = JSON.parse(errBody); providerMsg = ej.detail || (ej.error && ej.error.message) || ''; } catch (e) { providerMsg = errBody.substring(0, 200); }
    return { success: false, error: 'HTTP ' + response.status + ' en ' + config.name + (providerMsg ? ': ' + providerMsg : ''), errorType: 'HTTP_' + response.status, provider: providerKey };
  }

  var _aiT0 = Date.now(); var _aiUsage = null;
  var content = '';
  var contentType = response.headers.get('content-type') || '';
  if (contentType.indexOf('text/event-stream') !== -1) {
    // FCC server siempre responde con SSE streaming
    content = await parseSSEContent(response);
  } else {
    var data;
    try { data = await response.json(); } catch (e) {
      return { success: false, error: 'Respuesta no es JSON valido de ' + config.name, errorType: 'INVALID_JSON', provider: providerKey };
    }
    if (aiOutputTruncated(isAnthropicFmt, data)) {
      try { data = await retryAIWithMoreTokens(effectiveEndpoint, _reqHeaders, _reqBody, abortSignal, data); } catch (e) {
        return { success: false, error: 'Timeout (270s) en ' + config.name, errorType: 'TIMEOUT', provider: providerKey };
      }
    }
    _aiUsage = data && data.usage ? data.usage : null;
    content = extractAIContent(isAnthropicFmt, data);
  }

  if (!content) {
    return { success: false, error: config.name + ' devolvio respuesta vacia.', errorType: 'EMPTY_RESPONSE', provider: providerKey };
  }

  var jsonStr = content;
  var jsonMatch = content.match(/\{[\s\S]*\}/);
  if (jsonMatch) jsonStr = jsonMatch[0];

  try {
    var parsed = JSON.parse(jsonStr);
    var _aiTk = extractUsageTokens(isAnthropicFmt, _aiUsage);
    updateDebugTokens('AI', providerKey, _aiTk.prompt, _aiTk.completion, Date.now() - _aiT0);
    return { success: true, findings: parsed.findings || [], summary: parsed.summary || 'Analisis completado.', provider: providerKey };
  } catch (e) {
    var repaired = tryRepairJSON(jsonStr);
    if (repaired && Array.isArray(repaired.findings)) {
      var _aiTk2 = extractUsageTokens(isAnthropicFmt, _aiUsage);
      updateDebugTokens('AI', providerKey, _aiTk2.prompt, _aiTk2.completion, Date.now() - _aiT0);
      return { success: true, findings: repaired.findings, summary: (repaired.summary || 'Analisis completado') + ' [resp. truncada]', provider: providerKey };
    }
    return { success: false, error: 'JSON truncado de ' + config.name + ': ' + content.substring(0, 100), errorType: 'JSON_PARSE_ERROR', provider: providerKey };
  }
}

// Intenta reparar un JSON truncado por limite de tokens
function tryRepairJSON(str) {
  if (!str) return null;
  try { return JSON.parse(str); } catch(e) {}
  var lastBrace = str.lastIndexOf('}');
  if (lastBrace < 0) return null;
  var partial = str.substring(0, lastBrace + 1);
  var closings = [
    partial + '],"summary":"(analisis parcial)"}',
    partial + ',"summary":"(analisis parcial)"}',
    partial,
  ];
  for (var ci = 0; ci < closings.length; ci++) {
    try {
      var p = JSON.parse(closings[ci]);
      if (p && Array.isArray(p.findings)) return p;
    } catch(e) {}
  }
  return null;
}

// Solo analizar con IA scripts del mismo dominio que la pagina objetivo
function isScriptFromTargetDomain(scriptUrl, tabUrl) {
  if (!scriptUrl || scriptUrl.startsWith('data:')) return true;
  if (!scriptUrl.startsWith('http')) return true; // inline/relativo = custom
  if (!tabUrl) return true;
  try {
    var sHost = new URL(scriptUrl).hostname.replace(/^www\./, '');
    var pHost = new URL(tabUrl).hostname.replace(/^www\./, '');
    if (sHost === pHost) return true;
    if (sHost.endsWith('.' + pHost) || pHost.endsWith('.' + sHost)) return true;
    return false;
  } catch(e) {
    return true;
  }
}

// ================================================================
// TELEGRAM
// ================================================================

async function sendToTelegram(token, chatId, findings, scannedUrl) {
  if (!token || !chatId) return { success: false, error: 'Missing token or chatId' };

  var summary = findings.slice(0, 15).map(function(f, i) {
    return (i + 1) + '. [' + (f.severity || 'N/A') + '] ' + (f.patternName || 'Unknown') + ' - ' + (f.url || scannedUrl);
  }).join('\n');

  var message = '*JS Recon Scan*\n\\- URL: `' + scannedUrl + '`\n\\- Findings: ' + findings.length + '\n\n*Top findings:*\n' + summary;
  var url = 'https://api.telegram.org/bot' + token + '/sendMessage';

  try {
    var resp = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ chat_id: chatId, text: message, parse_mode: 'MarkdownV2' }),
    });
    if (resp.ok) return { success: true };
    var txt = await resp.text();
    return { success: false, error: 'HTTP ' + resp.status + ': ' + txt };
  } catch (err) {
    return { success: false, error: err.message || 'Unknown error' };
  }
}

async function sendTelegramText(token, chatId, text) {
  if (!token || !chatId) return;
  var url = 'https://api.telegram.org/bot' + token + '/sendMessage';
  try {
    await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ chat_id: chatId, text: text }),
    });
  } catch (e) { /* ignorar errores de notificacion de inicio */ }
}

// Envia hallazgos en lotes de 10 por mensaje — evita terminacion del service worker
// Root cause del bug: 1 msg/finding × 2s delay = 89s para 44 hallazgos → service worker
// MV3 se termina a los ~30s de idle (setTimeout no cuenta como actividad).
// Fix: lotes reducen el tiempo total a ~6s y los fetches activos mantienen el SW vivo.
async function sendTelegramFindingsQueue(token, chatId, findings, tabUrl) {
  if (!token || !chatId || !findings.length) return;

  var SEV_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
  var sorted = findings.slice().sort(function(a, b) {
    return (SEV_ORDER[a.severity] || 4) - (SEV_ORDER[b.severity] || 4);
  });

  var BATCH = 10;
  var totalBatches = Math.ceil(sorted.length / BATCH);

  await sendTelegramText(token, chatId,
    'JS Recon: Escaneo completado' +
    '\nURL: ' + tabUrl +
    '\nHallazgos: ' + sorted.length +
    (totalBatches > 1 ? ' (' + totalBatches + ' mensajes)' : '')
  );

  for (var b = 0; b < totalBatches; b++) {
    var batch = sorted.slice(b * BATCH, (b + 1) * BATCH);
    var lines = batch.map(function(f) {
      var sev = (f.severity || 'info').toUpperCase();
      var src = f.source === 'html' ? '[HTML]' : f.source === 'response' ? '[RSP]' : '[JS]';
      return src + ' [' + sev + '] ' + (f.patternName || 'Unknown') +
             '\nURL: ' + (f.url || tabUrl).substring(0, 120) +
             '\nMatch: ' + (f.match || '').substring(0, 100);
    }).join('\n\n');

    var page = totalBatches > 1 ? ' (' + (b + 1) + '/' + totalBatches + ')' : '';
    var msg = 'Hallazgos' + page + ':\n\n' + lines;
    if (msg.length > 4000) msg = msg.substring(0, 4000);

    await sendTelegramText(token, chatId, msg);
    if (b < totalBatches - 1) {
      await new Promise(function(r) { setTimeout(r, 1000); }); // 1s entre batches
    }
  }
}

// Fetch con timeout para no colgar indefinidamente en scripts externos
async function fetchWithTimeout(url, options, timeoutMs) {
  var controller = new AbortController();
  var id = setTimeout(function() { controller.abort(); }, timeoutMs || 10000);

  // Fusionar con signal externa si existe (ej. AbortController del scan)
  var externalSignal = options && options.signal;
  var onExternalAbort;
  if (externalSignal) {
    if (externalSignal.aborted) {
      clearTimeout(id);
      var abortErr = new DOMException('Aborted', 'AbortError');
      throw abortErr;
    }
    onExternalAbort = function() { controller.abort(); };
    externalSignal.addEventListener('abort', onExternalAbort);
  }

  var fetchOptions = Object.assign({}, options, { signal: controller.signal });

  try {
    var r = await fetch(url, fetchOptions);
    clearTimeout(id);
    if (externalSignal && onExternalAbort) externalSignal.removeEventListener('abort', onExternalAbort);
    return r;
  } catch (e) {
    clearTimeout(id);
    if (externalSignal && onExternalAbort) externalSignal.removeEventListener('abort', onExternalAbort);
    throw e;
  }
}


// ── Comprobación de consentimiento IA (segundo nivel) ────────────────
function checkAIConsent(sendResponse, callback) {
  chrome.storage.local.get(['aiConsentGiven', 'aiConsentVersion'], function(items) {
    if (items.aiConsentGiven === true && items.aiConsentVersion === '1') {
      callback();
    } else {
      sendResponse({ success: false, error: 'NO_CONSENT', errorType: 'NO_CONSENT' });
    }
  });
}

// ================================================================
// MAIN MESSAGE LISTENER
// ================================================================

// ── Debug Panel ───────────────────────────────────────────────────
var _debugPort = null;
var _debugTokens = { total: 0, prompt: 0, completion: 0, calls: 0, lastCall: null, resetAt: 0 };
var _aiReqSeq = 0;          // US-14: requestId corto por llamada IA
function _aiReqId() { _aiReqSeq = (_aiReqSeq + 1) & 0xffff; return '#' + ('000' + _aiReqSeq.toString(16)).slice(-4); }

chrome.runtime.onConnect.addListener(function(port) {
  if (port.name !== 'debug-panel') return;
  _debugPort = port;
  port.onDisconnect.addListener(function() { _debugPort = null; });
});

// Leer tokens persistidos al arrancar (service worker restart)
chrome.storage.local.get('debugTokens', function(r) {
  if (r.debugTokens && r.debugTokens.total) _debugTokens = r.debugTokens;
});

// Reset si el panel hace Limpiar (escucha cambio de resetAt)
chrome.storage.onChanged.addListener(function(changes, area) {
  if (area === 'local' && changes.debugTokens) {
    var nv = changes.debugTokens.newValue;
    if (nv && nv.resetAt && nv.resetAt !== _debugTokens.resetAt) {
      _debugTokens = { total: 0, prompt: 0, completion: 0, calls: 0, lastCall: null, resetAt: nv.resetAt };
    }
  }
  if (area === 'local' && (changes.aiApiKey || changes.aiApiKeys || changes.aiProvider)) {
    chrome.storage.local.get(['aiProvider', 'aiApiKey'], function(r) {
      var key = r.aiApiKey || '';
      var last4 = key.length >= 4 ? '...' + key.slice(-4) : '(sin key)';
      emitDebug('CONFIG', 'start', 'API key/provider cambiado — ' + (r.aiProvider || 'unknown') + '  ' + last4);
    });
  }
});

function emitDebug(category, status, message, extras) {
  if (!_debugPort) return;
  try {
    _debugPort.postMessage({
      category: category,
      status:   status,
      message:  message,
      extras:   extras || {},
      ts:       Date.now(),
    });
  } catch(e) { _debugPort = null; }
}

function updateDebugTokens(category, provider, promptTk, completionTk, durationMs) {
  _debugTokens.total      += (promptTk + completionTk);
  _debugTokens.prompt     += promptTk;
  _debugTokens.completion += completionTk;
  _debugTokens.calls      += 1;
  _debugTokens.lastCall    = { category: category, provider: provider, tokens: promptTk + completionTk, durationMs: durationMs };
  chrome.storage.local.set({ debugTokens: _debugTokens });
}
function extractUsageTokens(isAnthropicFmt, usageObj) {
  if (!usageObj) return { prompt: 0, completion: 0 };
  if (isAnthropicFmt) return { prompt: usageObj.input_tokens || 0, completion: usageObj.output_tokens || 0 };
  return { prompt: usageObj.prompt_tokens || 0, completion: usageObj.completion_tokens || 0 };
}
// ─────────────────────────────────────────────────────────────────

var _scanController = null;
var _manualControllers = {}; // sessionId -> AbortController, para que Stop detenga el loop IA
var _deepIaControllers = {}; // scriptUrl -> AbortController (cancelar Deep IA)

// ── Maquina de estados del escaneo (US-16) ────────────────────────
var SCAN_TRANSITIONS = {
  idle: ['scanning'],
  scanning: ['scanning', 'done', 'error'],
  done: ['scanning'],
  error: ['scanning'],
};
var _scanStatus = 'idle';

function isLegalScanTransition(from, to) {
  if (from === to) return true;
  return (SCAN_TRANSITIONS[from] || []).indexOf(to) !== -1;
}

function setScanState(nextStatus, stateFields) {
  if (!isLegalScanTransition(_scanStatus, nextStatus)) {
    emitDebug('SCAN', 'error', 'Transicion ilegal: ' + _scanStatus + ' -> ' + nextStatus);
    return false;
  }
  _scanStatus = nextStatus;
  var st = Object.assign({}, stateFields || {}, { status: nextStatus });
  chrome.storage.local.set({ scanState: st }, function() {
    var le = chrome.runtime && chrome.runtime.lastError;
    if (le && typeof emitDebug === 'function') emitDebug('STORAGE', 'error', 'No se pudo guardar scanState: ' + (le.message || String(le)));
  });
  return true;
}

// Estado inicial idle al instalar/actualizar (el modulo acaba de cargarse: _scanStatus === 'idle').
chrome.runtime.onInstalled.addListener(function() {
  setScanState('idle', {});
});

async function validateCapabilities() {
  var results = [];

  // Storage
  try {
    await new Promise(function(resolve, reject) {
      chrome.storage.local.set({ _vt: 1 }, function() {
        if (chrome.runtime.lastError) { reject(chrome.runtime.lastError); return; }
        chrome.storage.local.remove('_vt', resolve);
      });
    });
    results.push({ name: 'Almacenamiento', status: 'ok', message: 'Lectura/escritura OK' });
  } catch(e) {
    results.push({ name: 'Almacenamiento', status: 'error', message: String(e.message || e) });
  }

  // Configuracion
  var settings = {};
  try {
    settings = await getSettings(['aiEnabled', 'aiProvider', 'aiApiKey', 'aiEndpoint',
                                   'telegramToken', 'telegramChatId']);
    results.push({ name: 'Configuracion', status: 'ok', message: 'Cargada' });
  } catch(e) {
    results.push({ name: 'Configuracion', status: 'error', message: String(e.message || e) });
  }

  // Telegram
  var tgToken = settings.telegramToken || '';
  var tgChatId = settings.telegramChatId || '';
  if (tgToken && tgChatId) {
    try {
      var tgR = await fetchWithTimeout('https://api.telegram.org/bot' + tgToken + '/getMe', {}, 8000);
      if (tgR.ok) {
        var tgData = await tgR.json();
        var botName = (tgData.result && tgData.result.username) ? '@' + tgData.result.username : 'OK';
        results.push({ name: 'Telegram', status: 'ok', message: botName });
      } else {
        results.push({ name: 'Telegram', status: 'error', message: 'HTTP ' + tgR.status + ' (token invalido?)' });
      }
    } catch(e) {
      results.push({ name: 'Telegram', status: 'error', message: e.name === 'AbortError' ? 'Sin respuesta' : (e.message || 'Error') });
    }
  } else {
    results.push({ name: 'Telegram', status: 'disabled', message: 'No configurado' });
  }

  // IA
  var aiEnabled = settings.aiEnabled !== false;
  var aiProvider = settings.aiProvider || 'kimi';
  var config = getProviderConfig(aiProvider);
  if (!aiEnabled) {
    results.push({ name: 'IA', status: 'disabled', message: 'Desactivada' });
  } else if (aiProvider === 'localserver') {
    try {
      var pingR = await fetchWithTimeout('http://localhost:8082', {}, 5000);
      results.push({ name: 'IA (' + config.name + ')', status: 'ok', message: 'Servidor local activo' });
    } catch(e) {
      results.push({ name: 'IA (' + config.name + ')', status: 'error', message: 'Servidor local sin respuesta' });
    }
  } else {
    var hasKey = !!(settings.aiApiKey || '');
    results.push({ name: 'IA (' + config.name + ')', status: hasKey ? 'ok' : 'warning', message: hasKey ? 'API Key presente' : 'Sin API Key' });
  }

  return results;
}


// Obtiene veredictos breves de IA para una lista de hallazgos (1 sola llamada IA)
async function getAIVerdicts(findings, url, apiKey, aiProvider, aiEndpoint, aiModel) {
  if (!findings.length || !apiKey) return {};
  var config = getProviderConfig(aiProvider);
  var isAnthropicFmt = config.isAnthropicFormat === true;
  var effectiveKey = (aiProvider === 'localserver') ? (config.defaultApiKey || 'freecc') : apiKey;
  var effectiveEndpoint = aiEndpoint || config.endpoint;
  var effectiveModel = aiModel || config.model;

  // Formato compacto: una línea por finding, sin labels verbosos
  var list = findings.slice(0, 15).map(function(f, i) {
    return (i + 1) + '.[' + (f.severity || 'info').toUpperCase() + '] ' + f.patternName +
           ': `' + (f.match || '').substring(0, 70) + '`';
  }).join('\n');

  var prompt = 'URL: ' + url + '\n\n' + list +
    '\n\nPara cada hallazgo, responde con un objeto en el array verdicts:\n' +
    '- n: el número del hallazgo al que corresponde este veredicto (el número exacto que precede a cada hallazgo en la lista de arriba). Obligatorio.\n' +
    '- description: 1-2 oraciones. Si identificas SQLi, XSS, IDOR, SSRF, RCE, path traversal, open redirect u otra clase conocida, nómbrala al inicio.\n' +
    '- attackVector: 1-2 oraciones sobre cómo la explotaría un atacante.\n' +
    '- isFalsePositive: true SOLO si el hallazgo es claramente un falso positivo (comentario TODO/FIXME, constante de enum, texto de UI, ejemplo de documentacion, o match sobre identificador minificado sin valor real). Por defecto false.\n' +
    '- falsePositiveReason: si isFalsePositive es true, una frase breve explicando por que; vacio en caso contrario.\n' +
    '- references: máximo 2 objetos {"label":"...","url":"..."} (CWE/OWASP/NVD exactos). Omitir si no conoces la URL exacta.\n\n' +
    'JSON: {"verdicts":[{"n":1,"description":"...","attackVector":"...","isFalsePositive":false,"falsePositiveReason":"","references":[{"label":"CWE-79","url":"https://cwe.mitre.org/data/definitions/79.html"}]},...]}';

  var body = isAnthropicFmt
    ? { model: effectiveModel, max_tokens: 8192, system: 'Analista de seguridad. Analiza vulnerabilidades, nombra clases conocidas, responde SOLO con JSON crudo.', messages: [{ role: 'user', content: prompt }] }
    : { model: effectiveModel, messages: [{ role: 'system', content: 'Analista de seguridad. Analiza vulnerabilidades, nombra clases conocidas, responde SOLO con JSON crudo.' }, { role: 'user', content: prompt }], temperature: 0.1, max_tokens: 8192, stream: false };

  try {
    var response = await fetchWithTimeout(effectiveEndpoint, {
      method: 'POST',
      headers: buildAIHeaders(isAnthropicFmt, config, effectiveKey, aiProvider),
      body: JSON.stringify(body),
    }, 240000);
    if (!response.ok) return {};
    var content = '';
    var ct = response.headers.get('content-type') || '';
    if (ct.indexOf('text/event-stream') !== -1) {
      content = await parseSSEContent(response);
    } else {
      var data = await response.json();
      content = extractAIContent(isAnthropicFmt, data);
    }
    var jm = content.match(/\{[\s\S]*\}/);
    if (jm) {
      var parsed = JSON.parse(jm[0]);
      if (parsed.verdicts && Array.isArray(parsed.verdicts)) {
        var result = {};
        var shown = Math.min(findings.length, 15);
        for (var i = 0; i < Math.min(parsed.verdicts.length, 15); i++) {
          var v = parsed.verdicts[i];
          // Reanclaje por índice: el modelo puede reordenar su array (p.ej. por
          // severidad), así que el veredicto se mapea al hallazgo por el número
          // echado (n, 1-based) cuando es válido; si falta, cae a la posición del
          // array (comportamiento previo). Sin esto, un reorden mis-atribuiría
          // isFalsePositive al hallazgo equivocado.
          var idx = i;
          if (v && typeof v === 'object') {
            var n = parseInt(v.n, 10);
            if (!isNaN(n) && n >= 1 && n <= shown) idx = n - 1;
          }
          if (typeof v === 'string') {
            result[idx] = { description: v, attackVector: '', isFalsePositive: false, falsePositiveReason: '', references: [] };
          } else if (v && typeof v === 'object') {
            result[idx] = {
              description: v.description || '',
              attackVector: v.attackVector || '',
              isFalsePositive: v.isFalsePositive === true,
              falsePositiveReason: v.falsePositiveReason || '',
              references: Array.isArray(v.references) ? v.references : [],
            };
          }
        }
        return result;
      }
    }
  } catch(e) {}
  return {};
}

// Parchea una sesión manual en storage por sessionId. Va por la cola serializada: Stop escribe
// 'interrupted' casi a la vez que el análisis abortado escribe 'complete', y sin serializar
// ganaba la última lectura-escritura (la sesión detenida quedaba 'complete').
async function updateManualSession(sessionId, patch) {
  return queueStorageUpdate('manualSessions', function(sessions) {
    sessions = Array.isArray(sessions) ? sessions : [];
    var idx = -1;
    for (var i = 0; i < sessions.length; i++) {
      if (sessions[i].id === sessionId) { idx = i; break; }
    }
    if (idx === -1) return undefined;
    // No revivir una sesión detenida: un 'complete' tardío no debe pisar un 'interrupted' del usuario.
    var effectivePatch = patch;
    if (sessions[idx].status === 'interrupted' && patch && patch.status === 'complete') {
      effectivePatch = Object.assign({}, patch);
      delete effectivePatch.status;
    }
    var updated = [];
    for (var j = 0; j < sessions.length; j++) {
      updated.push(j === idx ? Object.assign({}, sessions[j], effectivePatch) : sessions[j]);
    }
    return updated;
  });
}

// Cola unica en serie de read-modify-write sobre chrome.storage.local. Hasta 3
// Deep IA concurrentes leen y reescriben las mismas claves (scanState,
// deepIaJobs); sin serializar, un get/set intercalado pierde escrituras.
// mutator(valorActual) -> valorNuevo, o undefined para no escribir.
var _storageUpdateQueue = Promise.resolve();
function queueStorageUpdate(key, mutator) {
  var run = function() {
    return new Promise(function(resolve) {
      chrome.storage.local.get(key, function(data) {
        var next;
        try { next = mutator(data ? data[key] : undefined); } catch (e) { next = undefined; }
        if (next === undefined) { resolve(); return; }
        var obj = {};
        obj[key] = next;
        chrome.storage.local.set(obj, function() {
          var le = chrome.runtime && chrome.runtime.lastError;
          if (le && typeof emitDebug === 'function') emitDebug('STORAGE', 'error', 'No se pudo guardar ' + key + ': ' + (le.message || String(le)));
          resolve();
        });
      });
    });
  };
  var p = _storageUpdateQueue.then(run, run);
  _storageUpdateQueue = p;
  return p;
}

// Ciclo de vida persistido de un Deep IA (deepIaJobs[scriptUrl]): sobrevive al
// cierre del popup, que lo reconstruye desde storage al reabrir.
// Solo el patch inicial (status 'running') crea la entrada: un patch tardio de
// progreso/terminal para una URL ausente (deepIaJobs limpiado por un escaneo
// nuevo) es no-op, asi no resucita un job del sitio anterior.
function setDeepIaJob(url, patch) {
  return queueStorageUpdate('deepIaJobs', function(jobs) {
    var all = Object.assign({}, jobs || {});
    if (!all[url] && !(patch && patch.status === 'running')) return undefined;
    var now = Date.now();
    var prev = all[url] || {};
    var job = Object.assign({
      status: 'running', startedAt: now, updatedAt: now, chunksAnalyzed: 0, chunksTotal: 0,
      newCount: 0, suggestionCount: 0, partial: false, error: '', errorType: '', provider: '',
    }, prev, patch || {});
    job.updatedAt = Math.max(now, job.startedAt || 0);
    all[url] = job;
    return all;
  });
}

// Al cargar el background: un job 'running' de una instancia anterior ya no
// tiene quien lo termine (el navegador suspendio la extension). Los hallazgos
// persistidos por chunk se conservan en scanState.
function recoverDeepIaJobs() {
  return queueStorageUpdate('deepIaJobs', function(jobs) {
    if (!jobs) return undefined;
    var changed = false;
    var all = Object.assign({}, jobs);
    Object.keys(all).forEach(function(url) {
      if (all[url] && all[url].status === 'running') {
        all[url] = Object.assign({}, all[url], {
          status: 'interrupted',
          error: 'Analisis interrumpido (el navegador suspendio la extension). Reintenta.',
          updatedAt: Date.now(),
        });
        changed = true;
      }
    });
    return changed ? all : undefined;
  });
}
// Nivel de modulo: cada carga del service worker reconcilia jobs huerfanos.
// (Debe ir despues de inicializar _storageUpdateQueue.)
recoverDeepIaJobs();

// Un Deep IA sobre un script (boton individual o cola masiva). El gate de arranque
// de 7 min frena acumulaciones manuales; la cola masiva lo salta (skipGlobalGate)
// porque arranca scripts durante mas tiempo a proposito. El controller se registra
// antes de cualquier await: la cola cuenta concurrencia con _deepIaControllers.
function runDeepIaJob(url, existingFindings, opts) {
  var ajdNow = Date.now();
  // Los jobs de la cola no cuentan para el gate: si contaran, una cola de mas de 7 min
  // rechazaria cualquier Deep IA individual lanzado mientras corre.
  var skipGate = !!(opts && opts.skipGlobalGate);
  if (!skipGate) {
    if (_deepIaGlobalActive === 0) {
      _deepIaGlobalStart = ajdNow;
    } else if (_deepIaGlobalStart && (ajdNow - _deepIaGlobalStart) > _deepIaGlobalTimeoutMs) {
      var ajdTimeout = { success: false, error: 'Análisis Deep IA cancelado: límite de 7 minutos alcanzado. Scripts restantes omitidos.', errorType: 'DEEP_IA_GLOBAL_TIMEOUT' };
      // Crear (running) y cerrar (error): un patch terminal solo no crea la entrada.
      setDeepIaJob(url, { status: 'running', startedAt: ajdNow });
      setDeepIaJob(url, deepIaTerminalPatch(ajdTimeout));
      return Promise.resolve(ajdTimeout);
    }
    _deepIaGlobalActive++;
  }
  beginAiWork(); // se equilibra en settle (una sola vez)
  var dc = new AbortController();
  _deepIaControllers[url] = dc;
  var settled = false;
  function settle() {
    if (settled) return;
    settled = true;
    endAiWork();
    if (_deepIaControllers[url] === dc) delete _deepIaControllers[url];
    if (!skipGate) {
      _deepIaGlobalActive = Math.max(0, _deepIaGlobalActive - 1);
      if (_deepIaGlobalActive === 0) _deepIaGlobalStart = null;
    }
  }
  // Ciclo de vida persistido (deepIaJobs): running al arrancar, progreso y
  // hallazgos por chunk, estado terminal al final. Un job cancelado (stopDeepIa
  // ya escribio 'cancelled') no se pisa: tras el abort no se escribe el job.
  setDeepIaJob(url, { status: 'running', startedAt: ajdNow, chunksAnalyzed: 0, chunksTotal: 0, newCount: 0, suggestionCount: 0, partial: false, error: '', errorType: '', provider: '' });
  var newCount = 0;
  function onChunk(p) {
    // Abortado (cancelado o escaneo nuevo de otro sitio): no tocar scanState ni el job.
    if (dc.signal.aborted) return;
    persistDeepIAFindings(p.newFindings);
    persistAiComplements(p.complements, p.contextIndex);
    persistAiConsultas(p.consultas, p.contextIndex);
    newCount += (p.newFindings || []).length;
    setDeepIaJob(url, { chunksAnalyzed: p.chunksAnalyzed, chunksTotal: p.chunksTotal, newCount: newCount });
  }
  // Las filas de scripts inline se llaman "<url de la pagina> (inline)" (content.js): su codigo
  // vive en la pagina, asi que se descarga la pagina, no la "URL" con el sufijo.
  var fetchUrl = String(url).replace(/ \(inline\)$/, '');
  return getSettings(['aiProvider', 'aiApiKey', 'aiEndpoint', 'aiModel']).then(function(s) {
    var fetchP;
    try {
      fetchP = fetchWithTimeout(fetchUrl, {}, 15000).then(function(r) { return r.text(); });
    } catch(e) {
      return Promise.resolve({ success: false, error: 'No se pudo cargar el script.', errorType: 'NETWORK_ERROR' });
    }
    return fetchP.then(function(content) {
      if (!content) return { success: false, error: 'Script vacío o inaccesible.', errorType: 'EMPTY_RESPONSE' };
      return loadDeepIaContextFindings(existingFindings || []).then(function(ctxFindings) {
        return analyzeJsDeep(url, content, ctxFindings, s, dc.signal, onChunk);
      });
    }).catch(function(e) {
      return { success: false, error: 'No se pudo cargar el script: ' + (e.message || 'Error'), errorType: 'NETWORK_ERROR' };
    });
  }).then(function(result) {
    settle();
    // Los hallazgos ya se persistieron por chunk (onChunk); tras abort no se persiste nada.
    persistDeepIaResult(url, result, dc.signal);
    return result;
  }).catch(function(e) {
    settle();
    var ajdErr = { success: false, error: 'Error inesperado: ' + (e.message || 'Error'), errorType: 'UNEXPECTED_ERROR' };
    if (!dc.signal.aborted) setDeepIaJob(url, deepIaTerminalPatch(ajdErr));
    return ajdErr;
  });
}

// Cola masiva "Analizar todo con IA". Estado persistido en storage.local.deepIaBulk
// ({status, total, finished, queued, startedAt}; {} = sin cola) para que el popup
// lo pinte aunque se cierre y reabra. La concurrencia cuenta tambien los Deep IA
// individuales (_deepIaControllers). _deepIaBulkGen invalida los callbacks de una
// cola detenida o reseteada para que no lancen el siguiente script.
var DEEP_IA_BULK_CONCURRENCY = 3;
var _deepIaBulkQueue = [];
var _deepIaBulkActive = {};
var _deepIaBulkGen = 0;
var _deepIaBulkState = null;

function _persistDeepIaBulk() {
  var snap = _deepIaBulkState ? Object.assign({}, _deepIaBulkState, { queued: _deepIaBulkQueue.slice() }) : {};
  return queueStorageUpdate('deepIaBulk', function() { return snap; });
}

function pumpDeepIaBulk() {
  if (!_deepIaBulkState || _deepIaBulkState.status !== 'running') return;
  var gen = _deepIaBulkGen;
  while (_deepIaBulkQueue.length && Object.keys(_deepIaControllers).length < DEEP_IA_BULK_CONCURRENCY) {
    var next = _deepIaBulkQueue.shift();
    // Ya en curso por su boton individual: no se relanza y cuenta como terminado aunque
    // siga corriendo (el X/M puede adelantarse; su estado real va en deepIaJobs).
    if (_deepIaControllers[next]) { _deepIaBulkState.finished++; continue; }
    _deepIaBulkActive[next] = true;
    (function(u) {
      function done() {
        if (gen !== _deepIaBulkGen) return;
        delete _deepIaBulkActive[u];
        _deepIaBulkState.finished++;
        pumpDeepIaBulk();
        _persistDeepIaBulk();
      }
      runDeepIaJob(u, [], { skipGlobalGate: true }).then(done, done);
    })(next);
  }
  if (!_deepIaBulkQueue.length && !Object.keys(_deepIaBulkActive).length) _deepIaBulkState.status = 'done';
}

function startDeepIaBulk(scriptUrls) {
  if (_deepIaBulkState && _deepIaBulkState.status === 'running') return Promise.resolve({ success: false, error: 'bulk_running' });
  var seen = {};
  var urls = (Array.isArray(scriptUrls) ? scriptUrls : []).filter(function(u) {
    if (typeof u !== 'string' || !u || seen[u]) return false;
    seen[u] = true;
    return true;
  });
  _deepIaBulkGen++;
  _deepIaBulkQueue = urls.slice();
  _deepIaBulkActive = {};
  _deepIaBulkState = { status: 'running', total: urls.length, finished: 0, startedAt: Date.now() };
  pumpDeepIaBulk();
  return _persistDeepIaBulk().then(function() { return { success: true, total: urls.length }; });
}

function stopDeepIaBulk() {
  _deepIaBulkGen++;
  _deepIaBulkQueue = [];
  var active = Object.keys(_deepIaBulkActive);
  _deepIaBulkActive = {};
  active.forEach(function(u) {
    if (!_deepIaControllers[u]) return;
    _deepIaControllers[u].abort();
    delete _deepIaControllers[u];
    setDeepIaJob(u, { status: 'cancelled' });
  });
  if (_deepIaBulkState) _deepIaBulkState.status = 'cancelled';
  return _persistDeepIaBulk().then(function() { return { success: true }; });
}

// Un Deep IA individual que termina libera un slot: sin esto, una cola iniciada con
// los 3 slots ocupados por individuales no arrancaria nunca.
function kickDeepIaBulk() {
  if (!_deepIaBulkState || _deepIaBulkState.status !== 'running') return;
  pumpDeepIaBulk();
  _persistDeepIaBulk();
}

// Escaneo nuevo: la cola es del sitio anterior. Los Deep IA en curso los aborta
// runBackgroundScan; aqui solo se invalida y limpia la cola (sin marcar cancelled).
function resetDeepIaBulk() {
  _deepIaBulkGen++;
  _deepIaBulkQueue = [];
  _deepIaBulkActive = {};
  _deepIaBulkState = null;
  return queueStorageUpdate('deepIaBulk', function() { return {}; });
}

// Al cargar el background, una cola 'running' de una instancia anterior no tiene quien la siga.
function recoverDeepIaBulk() {
  return queueStorageUpdate('deepIaBulk', function(b) {
    if (!b || b.status !== 'running') return undefined;
    return Object.assign({}, b, { status: 'interrupted', queued: [] });
  });
}
recoverDeepIaBulk();

// Sesiones manuales: una 'running' de una instancia anterior del background ya no tiene quien
// la termine. Se decide aqui (al arrancar) y no en el popup: el popup se cierra al cambiar de
// pestana y, al reabrirlo, no puede saber si el background sigue analizando.
function markOrphanSessionsInterrupted(sessions) {
  var now = new Date().toISOString();
  return (sessions || []).map(function(s) {
    if (s && s.status === 'running') return Object.assign({}, s, { status: 'interrupted', finishedAt: now });
    return s;
  });
}

function recoverManualSessions() {
  return queueStorageUpdate('manualSessions', function(ss) {
    if (!Array.isArray(ss) || !ss.some(function(s) { return s && s.status === 'running'; })) return undefined;
    return markOrphanSessionsInterrupted(ss);
  });
}
recoverManualSessions();

// Patch terminal de un job a partir del resultado de analyzeJsDeep.
function deepIaTerminalPatch(result) {
  if (result && result.success) {
    return {
      status: 'done', chunksAnalyzed: result.chunksAnalyzed || 0, chunksTotal: result.chunksTotal || 0,
      newCount: (result.newFindings || []).length, suggestionCount: (result.patternSuggestions || []).length,
      partial: !!result.partial, error: '', errorType: '', provider: result.provider || '',
    };
  }
  return {
    status: 'error', error: (result && result.error) || 'Error desconocido.',
    errorType: (result && result.errorType) || '', provider: (result && result.provider) || '',
  };
}

// Persiste los newFindings de Deep IA en scanState para que sobrevivan al cierre del popup.
// Escribe scanState directo (no via setScanState): anexa a un estado terminal sin transicion.
function persistDeepIAFindings(newFindings) {
  if (!newFindings || !newFindings.length) return Promise.resolve();
  return queueStorageUpdate('scanState', function(st) {
    if (!st || !Array.isArray(st.findings)) return undefined;
    var _LEAD_CAP = 40;
    var _leadNames = {};
    LEAD_NAMES.forEach(function(n) { _leadNames[n] = 1; });
    var _isLead = function(f) { return !!(f && f.lead && typeof f.lead === 'object' && Object.prototype.hasOwnProperty.call(_leadNames, f.patternName)); };
    var _leadCount = 0;
    for (var _i = 0; _i < st.findings.length; _i++) { if (_isLead(st.findings[_i])) _leadCount++; }
    newFindings = newFindings.filter(function(nf) {
      if (!_isLead(nf)) return true;
      if (_leadCount >= _LEAD_CAP) return false;
      _leadCount++;
      return true;
    });
    // Nunca se recortan los hallazgos ya guardados: lo que no cabe se descarta y se cuenta.
    var room = Math.max(0, MAX_SCAN_FINDINGS - st.findings.length);
    if (newFindings.length > room) {
      st.findingsDropped = (Number(st.findingsDropped) || 0) + (newFindings.length - room);
      newFindings = newFindings.slice(0, room);
    }
    st.findings = st.findings.concat(newFindings);
    return st;
  });
}

function persistAiEnriched(confirmedMatches, scriptUrl) {
  if (!confirmedMatches || !confirmedMatches.length) return Promise.resolve();
  var matchSet = {};
  for (var i = 0; i < confirmedMatches.length; i++) {
    matchSet[confirmedMatches[i]] = true;
  }
  return queueStorageUpdate('scanState', function(st) {
    if (!st || !Array.isArray(st.findings)) return undefined;
    var changed = false;
    for (var j = 0; j < st.findings.length; j++) {
      if (st.findings[j].url === scriptUrl && matchSet[st.findings[j].match]) {
        st.findings[j].aiEnriched = true;
        changed = true;
      }
    }
    return changed ? st : undefined;
  });
}

// Hallazgos que alimentan el contexto Deep IA: scanState.findings (fuente de verdad);
// el fallback (request.existingFindings) solo si scanState no tiene hallazgos.
function loadDeepIaContextFindings(fallback) {
  return new Promise(function(resolve) {
    chrome.storage.local.get('scanState', function(data) {
      var st = data && data.scanState;
      var sf = (st && Array.isArray(st.findings)) ? st.findings : [];
      resolve(sf.length ? sf : (Array.isArray(fallback) ? fallback : []));
    });
  });
}

// Complementos de Deep IA sobre hallazgos existentes: aiNote (<= 400) + aiEnriched.
// complements: [{n, note[, url, patternName, match]}]; el hallazgo se resuelve con
// index[n-1] si se pasa index, si no con la identidad que trae el propio complemento.
// Se localiza en scanState por url + patternName + match.
function persistAiComplements(complements, index) {
  if (!complements || !complements.length) return Promise.resolve();
  var targets = [];
  for (var i = 0; i < complements.length; i++) {
    var c = complements[i];
    if (!c || typeof c.note !== 'string' || !c.note.trim()) continue;
    var ref = (Array.isArray(index) && index[c.n - 1]) ? index[c.n - 1] : c;
    if (!ref || !ref.url) continue;
    targets.push({ url: ref.url, patternName: ref.patternName, match: ref.match, note: c.note.trim().substring(0, 400) });
  }
  if (!targets.length) return Promise.resolve();
  return queueStorageUpdate('scanState', function(st) {
    if (!st || !Array.isArray(st.findings)) return undefined;
    var changed = false;
    for (var j = 0; j < st.findings.length; j++) {
      var f = st.findings[j];
      for (var t = 0; t < targets.length; t++) {
        if (f.url === targets[t].url && f.patternName === targets[t].patternName && f.match === targets[t].match) {
          f.aiNote = targets[t].note;
          f.aiEnriched = true;
          changed = true;
        }
      }
    }
    return changed ? st : undefined;
  });
}

// Consultas afinadas por Deep IA sobre hallazgos critical/high: reemplazan finding.consulta
// (ya saneada en _callDeepChunkWithKey) y marcan consultaFuente = 'ia'.
// consultas: [{n, consulta, url, patternName, match}]; el hallazgo se resuelve con
// index[n-1] si se pasa index, si no con la identidad y severidad del propio elemento.
// Se localiza en scanState por url + patternName + match. Nunca lanza.
function persistAiConsultas(consultas, index) {
  var targets = [];
  try {
    if (!consultas || !consultas.length) return Promise.resolve();
    for (var i = 0; i < consultas.length && targets.length < 10; i++) {
      var c = consultas[i];
      if (!c || typeof c !== 'object' || !c.consulta || typeof c.consulta !== 'object') continue;
      var porIndice = Array.isArray(index) && typeof c.n === 'number' && Math.floor(c.n) === c.n && c.n >= 1;
      var ref = porIndice ? index[c.n - 1] : c;
      if (!ref || !ref.url) continue;
      if (ref.severity !== 'critical' && ref.severity !== 'high') continue;
      var saneada = (typeof sanitizeConsulta === 'function') ? sanitizeConsulta(c.consulta) : null;
      if (!saneada || !saneada.metodo) continue;
      targets.push({ url: ref.url, patternName: ref.patternName, match: ref.match, consulta: saneada });
    }
    if (!targets.length) return Promise.resolve();
  } catch (e) {
    return Promise.resolve();
  }
  return queueStorageUpdate('scanState', function(st) {
    if (!st || !Array.isArray(st.findings)) return undefined;
    var changed = false;
    for (var j = 0; j < st.findings.length; j++) {
      var f = st.findings[j];
      for (var t = 0; t < targets.length; t++) {
        if (f.url !== targets[t].url || f.patternName !== targets[t].patternName || f.match !== targets[t].match) continue;
        if (f.severity !== 'critical' && f.severity !== 'high') continue;
        f.consulta = targets[t].consulta;
        f.consultaFuente = 'ia';
        changed = true;
      }
    }
    return changed ? st : undefined;
  });
}

function _accumulatePatternSuggestions(newSuggestions, sourceUrl) {
  if (!newSuggestions || !newSuggestions.length) return;
  chrome.storage.local.get(['patternSuggestions'], function(data) {
    var existing = (data.patternSuggestions && data.patternSuggestions.items) ? data.patternSuggestions.items : [];
    var ts = Date.now();
    var stamped = newSuggestions.map(function(s) {
      return Object.assign({}, s, { source: sourceUrl, detectedAt: ts });
    });
    var merged = existing.concat(stamped);
    if (merged.length > MAX_PATTERN_SUGGESTIONS) merged = merged.slice(-MAX_PATTERN_SUGGESTIONS);
    chrome.storage.local.set({ patternSuggestions: { items: merged, count: merged.length, updatedAt: ts } });
  });
}

// Persistencia post-resultado de un Deep IA (handler analyzeJsDeep): job terminal,
// suggestedTargets (via la cola), aiEnriched y sugerencias de patrones.
// Abortado (cancelado o escaneo nuevo de otro sitio): no persiste NADA, porque
// analyzeJsDeep devuelve success+partial al abortar y suggestedTargets/scanState
// ya pertenecen al sitio nuevo.
function persistDeepIaResult(scriptUrl, result, signal) {
  if (signal && signal.aborted) return Promise.resolve();
  var writes = [setDeepIaJob(scriptUrl, deepIaTerminalPatch(result))];
  if (result && result.success) {
    var newTargets = (result.newFindings && result.newFindings.length) ? extractSuggestedTargets(result.newFindings, 'deepia') : [];
    if (newTargets.length > 0) {
      writes.push(queueStorageUpdate('suggestedTargets', function(existing) {
        var list = Array.isArray(existing) ? existing : [];
        var existingUrls = new Set(list.map(function(t) { return t.url; }));
        var fresh = newTargets.filter(function(t) { return !existingUrls.has(t.url); });
        return fresh.length ? list.concat(fresh) : undefined;
      }));
    }
    if (result.confirmedMatches && result.confirmedMatches.length) {
      writes.push(persistAiEnriched(result.confirmedMatches, scriptUrl));
    }
    if (result.patternSuggestions && result.patternSuggestions.length) {
      _accumulatePatternSuggestions(result.patternSuggestions, scriptUrl);
    }
  }
  return Promise.all(writes);
}

// Hallazgo descartado por la IA como falso positivo (aiVerdict objeto con isFalsePositive).
function isAutoRejectedFinding(f) {
  return !!(f && f.aiVerdict && typeof f.aiVerdict === 'object' && f.aiVerdict.isFalsePositive === true);
}

// ── Limpieza IA: clasificacion FP/VP por lotes (cleanFindingsWithAI) ──
var AI_CLEAN_BATCH_SIZE = 25;
var AI_CLEAN_MAX_FINDINGS = 500;
var AI_CLEAN_SEV_RANK = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };

function _cleanOneLine(s, max) {
  return String(s == null ? '' : s).replace(/\s+/g, ' ').trim().substring(0, max);
}

// Una llamada IA para un lote con UNA key. batch = hallazgos del lote (n = posicion + 1).
// Exito: { success: true, items: [{ n, fp, reason }] } con n validado dentro del lote.
async function _callCleanBatchWithKey(batch, settings, config, apiKey, abortSignal) {
  var isAnthropicFmt = config.isAnthropicFormat === true;
  var effectiveEndpoint = settings.aiEndpoint || config.endpoint;
  var effectiveModel = settings.aiModel || config.model;
  var lines = batch.map(function(f, i) {
    var file = String(f.url || '').split('/').pop().split('?')[0];
    return (i + 1) + '.[' + String(f.severity || 'info').toUpperCase() + '] ' + _cleanOneLine(f.patternName, 80) +
      ' | ' + _cleanOneLine(file, 60) + ' | ' + _cleanOneLine(f.match, 100) + ' | ' + _cleanOneLine(f.context, 160);
  }).join('\n');
  var userPrompt = 'Hallazgos (formato: n.[SEV] patron | archivo | match | contexto):\n' + lines + '\n\n' +
    'Para cada hallazgo decide si es un falso positivo. fp: true SOLO si es claramente un falso positivo (comentario TODO/FIXME, constante de enum, texto de UI, ejemplo de documentacion, o match sobre identificador minificado sin valor real). Por defecto false.\n' +
    'n es el numero exacto que precede a cada hallazgo en la lista de arriba. reason: frase breve si fp es true; vacio en caso contrario.\n' +
    'JSON: {"verdicts":[{"n":1,"fp":true,"reason":"..."}]}';
  var systemPrompt = 'Analista de seguridad. Clasificas hallazgos como falso positivo o verdadero positivo. Responde SOLO con JSON crudo sin markdown.';
  var provider = settings.aiProvider;
  try {
    var reqId = (typeof _aiReqId === 'function') ? _aiReqId() : '';
    if (typeof emitDebug === 'function') emitDebug('BATCH', 'start', 'Limpieza IA: lote de ' + batch.length, { reqId: reqId });
    var t0 = Date.now();
    var response = await fetchWithTimeout(effectiveEndpoint, {
      method: 'POST',
      headers: buildAIHeaders(isAnthropicFmt, config, apiKey, provider),
      body: JSON.stringify(buildAIRequestBody(config, isAnthropicFmt, systemPrompt, userPrompt, effectiveModel, 0)),
      signal: abortSignal,
    }, 180000);
    if (!response.ok) {
      var errBody = '';
      try { errBody = await response.text(); } catch (e) {}
      var providerMsg = '';
      try { var ej = JSON.parse(errBody); providerMsg = ej.detail || (ej.error && ej.error.message) || ''; } catch (e) { providerMsg = errBody.substring(0, 200); }
      if (response.status === 429) return { success: false, error: 'Rate limit en ' + config.name + '. Espera unos segundos.', errorType: 'RATE_LIMIT', provider: provider };
      if (response.status === 400) {
        var lower = (providerMsg || errBody).toLowerCase();
        if (lower.indexOf('context') !== -1 && (lower.indexOf('length') !== -1 || lower.indexOf('exceed') !== -1 || lower.indexOf('token') !== -1)) {
          return { success: false, error: 'Contexto excedido en ' + config.name + '.', errorType: 'CONTEXT_LIMIT', provider: provider };
        }
      }
      return { success: false, error: 'HTTP ' + response.status + ' en ' + config.name + (providerMsg ? ': ' + providerMsg : ''), errorType: 'HTTP_' + response.status, provider: provider };
    }
    var content = '';
    var usage = null;
    var ct = response.headers.get('content-type') || '';
    if (ct.indexOf('text/event-stream') !== -1) {
      content = await parseSSEContent(response);
    } else {
      var data;
      try { data = await response.json(); } catch (e) {
        return { success: false, error: 'Respuesta no es JSON valido de ' + config.name, errorType: 'INVALID_JSON', provider: provider };
      }
      usage = data && data.usage ? data.usage : null;
      content = extractAIContent(isAnthropicFmt, data);
    }
    if (!content) return { success: false, error: config.name + ' devolvio respuesta vacia.', errorType: 'EMPTY_RESPONSE', provider: provider };
    var dur = Date.now() - t0;
    var tk = extractUsageTokens(isAnthropicFmt, usage);
    updateDebugTokens('CLEAN_FP', provider, tk.prompt, tk.completion, dur);
    if (typeof emitDebug === 'function') emitDebug('BATCH', 'ok', 'Limpieza IA: respuesta en ' + Math.round(dur / 1000) + 's', { reqId: reqId });
    var parsed = null;
    var jm = content.match(/\{[\s\S]*\}/);
    if (jm) { try { parsed = JSON.parse(jm[0]); } catch (e) { parsed = null; } }
    if (!parsed || !Array.isArray(parsed.verdicts)) {
      return { success: false, error: 'No se encontro JSON valido en la respuesta.', errorType: 'JSON_PARSE_ERROR', provider: provider };
    }
    var items = [];
    parsed.verdicts.forEach(function(v) {
      // n estricto: numero o string de digitos (Number(true) / Number([1]) darian 1).
      var n = (v && (typeof v.n === 'number' || (typeof v.n === 'string' && /^\d+$/.test(v.n)))) ? Number(v.n) : NaN;
      if (Math.floor(n) !== n || n < 1 || n > batch.length) return; // sin fallback posicional
      items.push({ n: n, fp: v.fp === true, reason: typeof v.reason === 'string' ? v.reason.trim().substring(0, 300) : '' });
    });
    return { success: true, items: items, provider: provider };
  } catch (err) {
    var isTimeout = err && err.name === 'AbortError';
    return { success: false, error: (isTimeout ? 'Timeout o cancelado en ' : 'Error de red: ') + config.name, errorType: isTimeout ? 'TIMEOUT' : 'NETWORK_ERROR', provider: provider };
  }
}

// Clasifica por lotes los hallazgos SIN aiVerdict. verdicts se indexa por la posicion en `findings`.
// Un hallazgo sin veredicto valido se conserva (no aparece en verdicts). onProgress(classified, total) opcional.
async function classifyFindingsFP(findings, settings, abortSignal, onProgress) {
  var list = Array.isArray(findings) ? findings : [];
  var provider = settings.aiProvider;
  var pending = [];
  for (var i = 0; i < list.length; i++) {
    if (list[i] && !list[i].aiVerdict) pending.push(i);
  }
  var capped = false;
  if (pending.length > AI_CLEAN_MAX_FINDINGS) {
    capped = true;
    pending = pending.map(function(idx, pos) { return { idx: idx, pos: pos, rank: AI_CLEAN_SEV_RANK[list[idx].severity] || 0 }; })
      .sort(function(a, b) { return (b.rank - a.rank) || (a.pos - b.pos); })
      .slice(0, AI_CLEAN_MAX_FINDINGS)
      .map(function(p) { return p.idx; });
  }
  var total = pending.length;
  var out = { success: true, verdicts: {}, classified: 0, total: total, partial: capped, provider: provider };
  if (!total) return out;

  var defaultKey = provider === 'localserver' ? 'freecc' : '';
  var rawKeys = (settings.aiApiKeys && settings.aiApiKeys.length) ? settings.aiApiKeys : (settings.aiApiKey ? [settings.aiApiKey] : (defaultKey ? [defaultKey] : []));
  var keys = parseApiKeys(rawKeys);
  if (!keys.length) {
    return { success: false, verdicts: {}, classified: 0, total: total, partial: capped, error: 'Configura una API Key en Opciones para usar la limpieza IA.', errorType: 'MISSING_API_KEY', provider: provider };
  }
  var config = getProviderConfig(provider);
  var failure = null;
  for (var b = 0; b < total; b += AI_CLEAN_BATCH_SIZE) {
    if (b > 0) await sleep(config.rateLimit, abortSignal);
    if (abortSignal && abortSignal.aborted) {
      out.partial = true;
      failure = { error: 'Limpieza cancelada.', errorType: 'ABORTED' };
      break;
    }
    var idxs = pending.slice(b, b + AI_CLEAN_BATCH_SIZE);
    var batch = idxs.map(function(ix) { return list[ix]; });
    var call = null;
    var lastErr = null;
    for (var ki = 0; ki < keys.length; ki++) {
      var r = await _callCleanBatchWithKey(batch, settings, config, keys[ki], abortSignal);
      if (r.success) { call = r; break; }
      lastErr = r;
      if (!isRotatableError(r.errorType)) break;
    }
    if (!call) {
      failure = lastErr;
      if (keys.length > 1 && lastErr && isRotatableError(lastErr.errorType)) failure = Object.assign({}, lastErr, { error: 'Todas las API Keys agotadas. ' + lastErr.error });
      break;
    }
    call.items.forEach(function(it) {
      out.verdicts[idxs[it.n - 1]] = { isFalsePositive: it.fp, falsePositiveReason: it.fp ? it.reason : '' };
    });
    out.classified += batch.length;
    if (typeof onProgress === 'function') { try { onProgress(out.classified, total); } catch (e) {} }
  }
  if (failure) {
    out.partial = true;
    out.error = failure.error || 'Error desconocido.';
    out.errorType = failure.errorType || '';
    if (!out.classified) out.success = false;
  }
  return out;
}

// Accion cleanFindingsWithAI: reune scanState + sesiones manuales completas, clasifica y persiste
// aiVerdict { source: 'clean' } en cada hallazgo clasificado. Estado en storage.local.cleanState.
// Single-flight: una corrida puede durar minutos; una llamada mientras corre (otro clic, otro
// boton de exportar, popup reabierto) recibe la MISMA promesa en vez de lanzar otra corrida de pago.
var _cleanInFlight = null;
function cleanFindingsWithAI(settings) {
  if (_cleanInFlight) return _cleanInFlight;
  var p = _cleanFindingsWithAIRun(settings);
  _cleanInFlight = p;
  var clear = function() { if (_cleanInFlight === p) _cleanInFlight = null; };
  p.then(clear, clear);
  return p;
}

async function _cleanFindingsWithAIRun(settings) {
  var reqId = (typeof _aiReqId === 'function') ? _aiReqId() : '';
  var state = { status: 'running', startedAt: Date.now(), classified: 0, total: 0, error: '' };
  function pushState(patch) {
    Object.assign(state, patch);
    var snap = Object.assign({}, state);
    return queueStorageUpdate('cleanState', function() { return snap; });
  }
  function keyOf(f) { return (f.url || '') + '\u0000' + (f.patternName || '') + '\u0000' + (f.match || '') + '\u0000' +(f.context || ''); }
  try {
    var scanFindings = [];
    var sessionFindings = [];
    await queueStorageUpdate('scanState', function(st) {
      if (st && Array.isArray(st.findings)) scanFindings = st.findings.slice();
      return undefined;
    });
    await queueStorageUpdate('manualSessions', function(ss) {
      (Array.isArray(ss) ? ss : []).forEach(function(s) {
        if (s && s.status === 'complete' && Array.isArray(s.findings)) sessionFindings = sessionFindings.concat(s.findings);
      });
      return undefined;
    });
    var seen = {};
    var uniq = [];
    scanFindings.concat(sessionFindings).forEach(function(f) {
      if (!f || f.aiVerdict) return;
      var k = keyOf(f);
      if (seen[k]) return;
      seen[k] = true;
      uniq.push(f);
    });
    await pushState({ total: Math.min(uniq.length, AI_CLEAN_MAX_FINDINGS) });
    if (typeof emitDebug === 'function') emitDebug('BATCH', 'start', 'Limpieza IA: ' + uniq.length + ' hallazgos sin veredicto', { reqId: reqId });
    var res = await classifyFindingsFP(uniq, settings, null, function(classified) { pushState({ classified: classified }); });

    var byKey = {};
    var rejected = 0;
    Object.keys(res.verdicts).forEach(function(ix) {
      var v = res.verdicts[ix];
      if (v.isFalsePositive) rejected++;
      byKey[keyOf(uniq[ix])] = { description: '', attackVector: '', isFalsePositive: v.isFalsePositive, falsePositiveReason: v.falsePositiveReason, references: [], source: 'clean' };
    });
    function apply(arr) {
      var changed = false;
      arr.forEach(function(f) {
        if (!f || f.aiVerdict) return;
        var v = byKey[keyOf(f)];
        if (v) { f.aiVerdict = Object.assign({}, v); changed = true; }
      });
      return changed;
    }
    if (Object.keys(byKey).length) {
      await queueStorageUpdate('scanState', function(st) {
        if (!st || !Array.isArray(st.findings)) return undefined;
        return apply(st.findings) ? st : undefined;
      });
      await queueStorageUpdate('manualSessions', function(ss) {
        if (!Array.isArray(ss)) return undefined;
        var changed = false;
        ss.forEach(function(s) {
          if (s && s.status === 'complete' && Array.isArray(s.findings) && apply(s.findings)) changed = true;
        });
        return changed ? ss : undefined;
      });
    }
    await pushState({ status: res.success ? 'done' : 'error', classified: res.classified, error: res.success ? '' : (res.error || '') });
    if (typeof emitDebug === 'function') emitDebug('BATCH', res.success ? 'ok' : 'error', 'Limpieza IA: ' + res.classified + '/' + res.total + ' clasificados, ' + rejected + ' descartados', { reqId: reqId });
    return { success: res.success, rejected: rejected, classified: res.classified, total: res.total, partial: !!res.partial, error: res.error || '', errorType: res.errorType || '', provider: res.provider || settings.aiProvider };
  } catch (e) {
    await pushState({ status: 'error', error: (e && e.message) || 'Error desconocido' });
    if (typeof emitDebug === 'function') emitDebug('BATCH', 'error', 'Limpieza IA: excepcion ' + ((e && e.message) || ''), { reqId: reqId });
    return { success: false, rejected: 0, classified: 0, total: 0, partial: false, error: (e && e.message) || 'Error desconocido', errorType: 'UNEXPECTED_ERROR', provider: settings.aiProvider };
  }
}

// Contexto del escaneo para el prompt Deep IA.
// text: bloque para el prompt; index[n-1] = hallazgo de este archivo numerado n.
// Seccion propia: todos los hallazgos de scriptUrl no auto-rechazados (todas las severidades).
// Seccion ajena: otras URLs, solo critical/high o patrones de URL/endpoint (max 40, dedup por match).
// Si text supera DEEP_IA_CONTEXT_MAX_CHARS se descartan primero las lineas ajenas y luego
// las propias por severidad ascendente (info primero); index se renumera con las que quedan.
function buildDeepIaContext(allFindings, scriptUrl) {
  var OWN_HEAD = 'Hallazgos de este archivo (usa su numero n en complements):';
  var OTHER_HEAD = 'Contexto del resto del escaneo (otros archivos):';
  var OTHER_RE = /URL|Endpoint|Path|API Base|Service|RECON/i;
  var SEV_RANK = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };
  var list = Array.isArray(allFindings) ? allFindings : [];
  var own = [];
  var others = [];
  var seenOther = {};
  for (var i = 0; i < list.length; i++) {
    var f = list[i];
    if (!f || isAutoRejectedFinding(f)) continue;
    if (f.url === scriptUrl) { own.push(f); continue; }
    if (others.length >= 40) continue;
    if (f.severity !== 'critical' && f.severity !== 'high' && !OTHER_RE.test(f.patternName || '')) continue;
    var om = String(f.match || '');
    if (seenOther[om]) continue;
    seenOther[om] = true;
    others.push(f);
  }
  function ownLine(g, n) {
    return JSON.stringify({
      n: n, patternName: g.patternName || '', severity: g.severity || 'info',
      match: String(g.match || '').substring(0, 120), context: String(g.context || '').substring(0, 160),
      discoverySource: g.source === 'deepia' ? 'deepia' : (g.aiEnriched ? 'regex+deepia' : 'regex'),
    });
  }
  function otherLine(g) {
    var u = String(g.url || '');
    return JSON.stringify({ patternName: g.patternName || '', match: String(g.match || '').substring(0, 100), file: u.split('/').pop().split('?')[0] || u });
  }
  var otherLines = others.map(otherLine);
  var kept = own.slice();
  // Orden de descarte de las propias: severidad ascendente; a igual severidad, las ultimas primero.
  var dropOrder = own.map(function(g, k) { return k; }).sort(function(a, b) {
    var ra = SEV_RANK[own[a].severity] !== undefined ? SEV_RANK[own[a].severity] : 0;
    var rb = SEV_RANK[own[b].severity] !== undefined ? SEV_RANK[own[b].severity] : 0;
    return ra !== rb ? ra - rb : b - a;
  });
  var dropped = {};
  var dropPos = 0;
  function render() {
    kept = own.filter(function(g, k) { return !dropped[k]; });
    var ownLines = kept.map(function(g, k) { return ownLine(g, k + 1); });
    var t = OWN_HEAD + '\n' + (ownLines.length ? ownLines.join('\n') : '(ninguno)');
    if (otherLines.length) t += '\n\n' + OTHER_HEAD + '\n' + otherLines.join('\n');
    return t;
  }
  var text = render();
  while (text.length > DEEP_IA_CONTEXT_MAX_CHARS) {
    // Descarte por lotes segun el exceso (cada linea pesa al menos ~40 chars) y re-render.
    var excess = text.length - DEEP_IA_CONTEXT_MAX_CHARS;
    var removed = 0;
    while (removed < excess) {
      if (otherLines.length) {
        removed += otherLines.pop().length + 1;
      } else if (dropPos < dropOrder.length) {
        var k = dropOrder[dropPos++];
        dropped[k] = true;
        removed += ownLine(own[k], k + 1).length + 1;
      } else {
        break;
      }
    }
    if (!removed) break;
    text = render();
  }
  return { text: text, index: kept };
}

// El modelo a veces ya antepone "[DIA]" al nombre; se deja un unico prefijo.
function deepIaPatternName(name) {
  var base = (typeof name === 'string' ? name : '').replace(/^(\s*\[DIA\]\s*)+/i, '').trim();
  return '[DIA] ' + (base || 'AI Finding');
}

// Solo sanitizeLeads puede emitir los nombres de pista; si el modelo los imita en newFindings se neutralizan.
function deepIaReservedName(name) {
  return /^\[DIA\]\s+Posible\s+(XSS|IDOR)$/i.test(name) ? '[DIA] AI Finding' : name;
}

// RegExp de JS no admite flags inline "(?i)" (estilo PCRE): se traducen a flags y se descarta lo que no compila.
function sanitizePatternSuggestions(list) {
  if (!Array.isArray(list)) return [];
  var out = [];
  list.forEach(function(s) {
    if (!s || typeof s.regex !== 'string') return;
    var src = s.regex;
    var flags = '';
    var inl = src.match(/^\(\?([a-z]+)\)/);
    if (inl) {
      if (/[^ims]/.test(inl[1])) return;
      flags = inl[1].split('').filter(function(c, i, a) { return a.indexOf(c) === i; }).join('');
      src = src.slice(inl[0].length);
    }
    if (!src) return;
    try { new RegExp(src, flags); } catch (e) { return; }
    out.push(Object.assign({}, s, { regex: src, flags: flags }));
  });
  return out;
}

async function _callDeepChunkWithKey(scriptUrl, snippet, contextFindings, settings, config, apiKey, abortSignal, opts) {
  var isAnthropicFmt = config.isAnthropicFormat === true;
  var effectiveEndpoint = settings.aiEndpoint || config.endpoint;
  var effectiveModel = settings.aiModel || config.model;

  var deepCtx = buildDeepIaContext(contextFindings, scriptUrl);

  // Pistas de IDOR/XSS: listas cerradas tomadas de shared/patterns.js.
  var _leadFu = (typeof LEAD_FUENTES !== 'undefined' ? LEAD_FUENTES : []).join('|');
  var _leadSu = (typeof LEAD_SUMIDEROS !== 'undefined' ? LEAD_SUMIDEROS : []).join('|');
  var userPrompt = 'JS: ' + scriptUrl + '\n\n' +
    'Contexto del escaneo (hallazgos ya detectados: NO los repitas en newFindings; confirma en confirmedMatches, con su match exacto, los de este archivo que sean validos):\n' +
    deepCtx.text + '\n\n';
  userPrompt += 'Código:\n```js\n' + snippet + '\n```\n\n' +
    'complements: para hallazgos de este archivo ya listados (por su numero n), explica que significa en este codigo, como se relaciona con otros hallazgos o con el contexto del escaneo (p. ej. host base + ruta) y su impacto. Solo cuando aporte algo; [] si no.\n' +
    'consultas: solo para hallazgos de este archivo con severidad critical o high (por su numero n) devuelve la estructura de la llamada de red que usa ese valor: {n, metodo, url, cabeceras, cuerpo, autenticacion}. Maximo 10 por fragmento. metodo solo uno de: GET, POST, PUT, PATCH, DELETE. cabeceras: solo nombres de cabecera, sin valores ni tokens. cuerpo solo uno de: ninguno, json, form, desconocido. autenticacion solo una de: visible, cookie, ninguna-visible, desconocida. Son datos para leer, no una prueba: no escribas comandos ni payloads. [] si no aplica.\n' +
    'Busca hallazgos de seguridad NUEVOS no listados, incluyendo explicitamente: usuarios, roles o credenciales hardcodeados y mapas de usuarios; logica de autenticacion o autorizacion resuelta en el cliente (validacion de password en el navegador, sesion en localStorage, flags de rol).\n' +
    'Por cada hallazgo nuevo, sugiere un patrón regex para detectarlo en futuros escaneos.\n' +
    'Los patrones regex sugeridos NO deben depender de identificadores minificados (nombres de una o dos letras como a, t, xe que cambian en cada build); básalos en literales estables: strings, rutas, claves de objeto, prefijos de token o estructura sintáctica.\n' +
    'Si el código contiene una URL/host base (variable, constante, baseURL, API_BASE, etc.) junto a rutas relativas o fragmentos de path, reconstruye las URLs absolutas completas y devuélvelas en reconstructedUrls (array de strings). Devuelve [] si no puedes reconstruir ninguna con certeza.\n' +
    'Si identificas una clase conocida (SQLi, XSS, IDOR, SSRF, RCE, path traversal, open redirect, etc.), nómbrala al inicio de context.\n' +
    'En references incluye máximo 2 URLs exactas (CWE, OWASP, NVD). Omite el campo si no conoces la URL exacta.\n' +
    'leads: SOLO si el fragmento contiene rutas/parametros de API (tipo idor: endpoint, parametro, metodo) o una fuente controlable por el usuario que llega a un sumidero DOM/eval (tipo xss: fuente, sumidero). Maximo 10. fuente solo una de: ' + _leadFu + '. sumidero solo uno de: ' + _leadSu + '. fragmento = codigo relevante textual (max 300 caracteres); hipotesis = 1-2 frases. NO escribas payloads, codigo de explotacion ni comandos. [] si no hay.' + '\n\n' +
    'JSON: {"newFindings":[{"patternName":"...","match":"...","context":"...","severity":"critical|high|medium|low|info","references":[{"label":"CWE-79","url":"https://cwe.mitre.org/data/definitions/79.html"}]}],"patternSuggestions":[{"name":"...","regex":"...","severity":"...","rationale":"..."}],"confirmedMatches":["<match exacto del hallazgo existente que confirmaste como válido>"],"reconstructedUrls":["https://host/base/ruta"],"complements":[{"n":1,"note":"..."}],"consultas":[{"n":1,"metodo":"GET|POST|PUT|PATCH|DELETE","url":"https://api.host/ruta","cabeceras":["Authorization"],"cuerpo":"ninguno|json|form|desconocido","autenticacion":"visible|cookie|ninguna-visible|desconocida"}],"leads":[{"tipo":"idor|xss","endpoint":"...","parametro":"...","fuente":"...","sumidero":"...","metodo":"...","fragmento":"...","hipotesis":"...","confianza":"alta|media|baja"}]}';
  // Reintento compacto (solo tras JSON invalido): unica linea extra, no cambia lo que se envia.
  if (opts && opts.compactRetry) userPrompt += '\n\nIMPORTANTE: tu respuesta anterior no era JSON valido. Responde SOLO con el objeto JSON, en una sola linea, sin markdown ni texto alrededor, y omite los arreglos vacios.';

  var systemPrompt = 'Eres un experto en seguridad de aplicaciones. Responde SOLO con JSON crudo sin markdown.';

  try {
    var reqId = (typeof _aiReqId === 'function') ? _aiReqId() : '';
    if (typeof emitDebug === 'function') emitDebug('API', 'start', 'Request → ' + (settings ? (settings.aiProvider || 'IA') : 'IA'), { reqId: reqId });
    var _apiT0 = Date.now();
    var _reqHeaders = buildAIHeaders(isAnthropicFmt, config, apiKey, settings.aiProvider);
    var _reqBody = buildAIRequestBody(config, isAnthropicFmt, systemPrompt, userPrompt, effectiveModel, 0);
    var response = await fetchWithTimeout(effectiveEndpoint, {
      method: 'POST',
      headers: _reqHeaders,
      body: JSON.stringify(_reqBody),
      signal: abortSignal,
    }, 270000);

    if (!response.ok) {
      var errBody = '';
      try { errBody = await response.text(); } catch(e) {}
      var providerMsg = '';
      try { var ej = JSON.parse(errBody); providerMsg = ej.detail || (ej.error && ej.error.message) || ''; } catch(e) { providerMsg = errBody.substring(0, 200); }
      if (response.status === 429) return { success: false, error: 'Rate limit en ' + config.name + '. Espera unos segundos.', errorType: 'RATE_LIMIT', provider: settings.aiProvider };
      if (response.status === 400) {
        var lower = (providerMsg || errBody).toLowerCase();
        if (lower.indexOf('context') !== -1 && (lower.indexOf('length') !== -1 || lower.indexOf('exceed') !== -1 || lower.indexOf('token') !== -1)) {
          return { success: false, error: 'Contexto 128k excedido en ' + config.name + '.', errorType: 'CONTEXT_LIMIT', provider: settings.aiProvider };
        }
      }
      return { success: false, error: 'HTTP ' + response.status + ' en ' + config.name + (providerMsg ? ': ' + providerMsg : ''), errorType: 'HTTP_' + response.status, provider: settings.aiProvider };
    }

    var content = '';
    var _deepUsage = null;
    var ct = response.headers.get('content-type') || '';
    if (ct.indexOf('text/event-stream') !== -1) {
      content = await parseSSEContent(response);
    } else {
      var data;
      try { data = await response.json(); } catch(e) {
        return { success: false, error: 'Respuesta no es JSON válido de ' + config.name, errorType: 'INVALID_JSON', provider: settings.aiProvider };
      }
      if (aiOutputTruncated(isAnthropicFmt, data)) {
        if (typeof emitDebug === 'function') emitDebug('API', 'warn', 'Salida cortada por max_tokens: reintento con ' + AI_LENGTH_RETRY_MAX_TOKENS, { reqId: reqId });
        data = await retryAIWithMoreTokens(effectiveEndpoint, _reqHeaders, _reqBody, abortSignal, data);
      }
      _deepUsage = data && data.usage ? data.usage : null;
      content = extractAIContent(isAnthropicFmt, data);
    }

    if (!content) return { success: false, error: config.name + ' devolvió respuesta vacía.', errorType: 'EMPTY_RESPONSE', provider: settings.aiProvider };

    var _apiDur = Date.now() - _apiT0;
    if (typeof emitDebug === 'function') emitDebug('API', 'ok', 'Respuesta recibida — ' + Math.round(_apiDur/1000) + 's', { reqId: reqId });
    var _deepTk = extractUsageTokens(isAnthropicFmt, _deepUsage);
    updateDebugTokens('DEEP_IA', settings.aiProvider, _deepTk.prompt, _deepTk.completion, _apiDur);
    var jm = content.match(/\{[\s\S]*\}/);
    if (jm) {
      // JSON malformado (p. ej. salida cortada) es un fallo de formato, no de red.
      var parsed;
      try { parsed = JSON.parse(jm[0]); } catch (pe) {
        return { success: false, error: 'La respuesta de la IA no es JSON valido.', errorType: 'JSON_PARSE_ERROR', provider: settings.aiProvider };
      }
      var _newFindings = (parsed.newFindings || []).map(function(f) {
        var _sv = typeof f.severity === 'string' ? f.severity.toLowerCase() : '';
        return {
          url: scriptUrl, type: 'js', source: 'deepia',
          patternName: deepIaReservedName(deepIaPatternName(f.patternName)),
          match: f.match || '', context: f.context || '',
          severity: /^(critical|high|medium|low|info)$/.test(_sv) ? _sv : 'info',
          timestamp: new Date().toISOString(),
          references: Array.isArray(f.references) ? f.references : [],
        };
      });
      // Pistas de IDOR/XSS: sanitizeLeads nunca lanza; un fallo aqui no debe romper el chunk.
      try {
        if (typeof sanitizeLeads === 'function') {
          var _leads = sanitizeLeads(parsed.leads, scriptUrl);
          for (var _li = 0; _li < _leads.length; _li++) _newFindings.push(_leads[_li]);
        }
      } catch (le) { /* sin pistas */ }
      var _seenRecon = {};
      var _reconstructed = (Array.isArray(parsed.reconstructedUrls) ? parsed.reconstructedUrls : [])
        .filter(function(u) { return typeof u === 'string' && /^https?:\/\//.test(u.trim()); })
        .map(function(u) { return u.trim(); })
        .filter(function(u) { if (_seenRecon[u]) return false; _seenRecon[u] = true; return true; });
      _reconstructed.forEach(function(ru) {
        _newFindings.push({
          url: scriptUrl, type: 'js', source: 'deepia',
          patternName: '[DIA] URL reconstruida',
          match: ru, context: 'URL reconstruida (base + ruta)',
          severity: 'info',
          timestamp: new Date().toISOString(),
          references: [],
        });
      });
      // complements se resuelven por n contra deepCtx.index; fuera de rango se ignoran.
      var _complements = [];
      (Array.isArray(parsed.complements) ? parsed.complements : []).forEach(function(c) {
        // n estricto: numero o string de digitos (Number(true) / Number([1]) darian 1).
        var cn = (c && (typeof c.n === 'number' || (typeof c.n === 'string' && /^\d+$/.test(c.n)))) ? Number(c.n) : NaN;
        var note = (c && typeof c.note === 'string') ? c.note.trim() : '';
        if (!note || Math.floor(cn) !== cn || cn < 1 || cn > deepCtx.index.length) return;
        var tf = deepCtx.index[cn - 1];
        _complements.push({ n: cn, note: note, url: tf.url, patternName: tf.patternName, match: tf.match });
      });
      // consultas (Deep IA): solo hallazgos critical/high de este archivo, resueltos por n
      // estricto contra deepCtx.index, saneados con sanitizeConsulta y maximo 10.
      var _consultas = [];
      (Array.isArray(parsed.consultas) ? parsed.consultas : []).forEach(function(c) {
        if (_consultas.length >= 10) return;
        // n estricto: numero o string de digitos (Number(true) / Number([1]) darian 1).
        var qn = (c && (typeof c.n === 'number' || (typeof c.n === 'string' && /^\d+$/.test(c.n)))) ? Number(c.n) : NaN;
        if (Math.floor(qn) !== qn || qn < 1 || qn > deepCtx.index.length) return;
        var qf = deepCtx.index[qn - 1];
        if (!qf || qf.url !== scriptUrl) return;
        if (qf.severity !== 'critical' && qf.severity !== 'high') return;
        var qc = (typeof sanitizeConsulta === 'function') ? sanitizeConsulta(c) : null;
        if (!qc || !qc.metodo) return;
        _consultas.push({ n: qn, consulta: qc, url: qf.url, patternName: qf.patternName, match: qf.match });
      });
      return {
        success: true,
        newFindings: _newFindings,
        patternSuggestions: sanitizePatternSuggestions(parsed.patternSuggestions),
        confirmedMatches: Array.isArray(parsed.confirmedMatches) ? parsed.confirmedMatches : [],
        reconstructedUrls: _reconstructed,
        complements: _complements,
        consultas: _consultas,
        contextIndex: deepCtx.index,
        provider: settings.aiProvider,
      };
    }
    return { success: false, error: 'No se encontró JSON válido en la respuesta.', errorType: 'JSON_PARSE_ERROR', provider: settings.aiProvider };
  } catch(err) {
    var isTimeout = err.name === 'AbortError';
    return { success: false, error: (isTimeout ? 'Timeout (270s) en ' : 'Error de red: ') + config.name, errorType: isTimeout ? 'TIMEOUT' : 'NETWORK_ERROR', provider: settings.aiProvider };
  }
}

async function analyzeJsDeepChunk(scriptUrl, snippet, exclusionFindings, settings, config, abortSignal, opts) {
  var defaultKey = settings.aiProvider === 'localserver' ? 'freecc' : '';
  var rawKeys = (settings.aiApiKeys && settings.aiApiKeys.length) ? settings.aiApiKeys : (settings.aiApiKey ? [settings.aiApiKey] : (defaultKey ? [defaultKey] : []));
  var keys = parseApiKeys(rawKeys);
  if (!keys.length) {
    return { success: false, error: 'Configura una API Key en Opciones para usar Deep IA.', errorType: 'MISSING_API_KEY', provider: settings.aiProvider };
  }

  var lastError = null;
  for (var ki = 0; ki < keys.length; ki++) {
    var result = await _callDeepChunkWithKey(scriptUrl, snippet, exclusionFindings, settings, config, keys[ki], abortSignal, opts);
    if (result.success) return result;
    if (isRotatableError(result.errorType)) {
      lastError = result;
      continue;
    }
    return result;
  }

  if (keys.length > 1 && lastError) {
    return Object.assign({}, lastError, { error: 'Todas las API Keys agotadas. ' + lastError.error });
  }
  return lastError;
}

// onChunk({chunksAnalyzed, chunksTotal, newFindings, complements, consultas, contextIndex}) opcional:
// se invoca tras cada chunk exitoso con solo los hallazgos nuevos (ya deduplicados) y los
// complementos de ese chunk, para que el llamador los persista sin esperar al final.
// existingFindings = todos los hallazgos del escaneo (contexto del prompt, buildDeepIaContext).
async function analyzeJsDeep(scriptUrl, scriptContent, existingFindings, settings, abortSignal, onChunk) {
  function _emitChunk(analyzed, total, newFindings, complements, contextIndex, consultas) {
    if (typeof onChunk !== 'function') return;
    try { onChunk({ chunksAnalyzed: analyzed, chunksTotal: total, newFindings: newFindings, complements: complements || [], contextIndex: contextIndex || [], consultas: consultas || [] }); } catch (e) {}
  }
  // Un fragmento con JSON invalido se reintenta UNA vez con instruccion compacta (max 2 llamadas).
  // Otros errores (RATE_LIMIT, red, contexto) y una senal abortada no se reintentan.
  async function _chunkWithRetry(snip, ctx) {
    var first = await analyzeJsDeepChunk(scriptUrl, snip, ctx, settings, config, abortSignal);
    if (first && !first.success && first.errorType === 'JSON_PARSE_ERROR' && !(abortSignal && abortSignal.aborted)) {
      if (typeof emitDebug === 'function') emitDebug('DEEP IA', 'warn', (scriptUrl || '').split('/').pop() + ' - JSON invalido, reintento compacto', { reqId: reqId });
      await sleep(config.rateLimit, abortSignal);
      if (abortSignal && abortSignal.aborted) return first;
      var second = await analyzeJsDeepChunk(scriptUrl, snip, ctx, settings, config, abortSignal, { compactRetry: true });
      // Un reintento fallido (JSON, TIMEOUT, red, RATE_LIMIT...) no vuelve fatal un fragmento saltable:
      // se devuelve el primer resultado (JSON_PARSE_ERROR) y el bucle lo salta como antes.
      if (second && !second.success && second.errorType !== 'ABORTED') return first;
      return second;
    }
    return first;
  }
  var reqId = (typeof _aiReqId === 'function') ? _aiReqId() : '';
  if (typeof emitDebug === 'function') emitDebug('DEEP IA', 'start', 'analyzeJsDeep: ' + (scriptUrl || '').split('/').pop(), { reqId: reqId });
  var hasKey = (settings.aiApiKeys && settings.aiApiKeys.length > 0) || !!(settings.aiApiKey) || settings.aiProvider === 'localserver';
  if (!hasKey) {
    return { success: false, error: 'Configura una API Key en Opciones para usar Deep IA.', errorType: 'MISSING_API_KEY', provider: settings.aiProvider };
  }
  if (settings.aiProvider === 'custom' && !settings.aiEndpoint) {
    return { success: false, error: 'Endpoint custom requerido.', errorType: 'MISSING_CUSTOM_ENDPOINT', provider: settings.aiProvider };
  }

  var config = getProviderConfig(settings.aiProvider);

  if (scriptContent.length <= DEEP_IA_CHUNK_SIZE) {
    var only = await _chunkWithRetry(scriptContent, existingFindings);
    if (only && only.success) {
      only.truncated = false; only.chunksAnalyzed = 1; only.chunksTotal = 1;
      _emitChunk(1, 1, only.newFindings || [], only.complements, only.contextIndex, only.consultas);
    }
    return only;
  }

  var accumulatedFindings = existingFindings ? existingFindings.slice() : [];
  var allNewFindings = [];
  var allPatternSuggestions = [];
  var allConfirmedMatches = [];
  var allComplements = [];
  var allConsultas = [];
  var _partialBreak = false;
  var _skippedChunk = null;
  var chunksAnalyzed = 0;
  var seenDeep = {};
  // Solo hallazgos de ESTE archivo: existingFindings trae todo el escaneo (contexto),
  // y un hallazgo identico de otro archivo no debe suprimir el de este.
  for (var s = 0; s < accumulatedFindings.length; s++) {
    var ex = accumulatedFindings[s];
    if (!ex || ex.url !== scriptUrl) continue;
    seenDeep[(ex.patternName || '') + ':' + (ex.lead ? String(ex.match || '') : (ex.match || '').replace(/\s+/g, '').substring(0, 60))] = true;
  }
  var chunks = sliceIntoChunks(scriptContent, DEEP_IA_CHUNK_SIZE, AI_SAFE_MAX_CHUNKS);
  var chunksTotal = Math.ceil(scriptContent.length / DEEP_IA_CHUNK_SIZE);
  var _deepT0 = Date.now();

  for (var i = 0; i < chunks.length; i++) {
    if (i > 0) await sleep(config.rateLimit, abortSignal);
    if (abortSignal && abortSignal.aborted) {
      _partialBreak = true;
      if (typeof emitDebug === 'function') emitDebug('DEEP IA', 'warn', (scriptUrl || '').split('/').pop() + ' — detenido por el usuario en iteración ' + (i + 1) + '/' + chunksTotal, { reqId: reqId });
      break;
    }
    // Tope de tiempo global de la corrida: corta y devuelve parcial (el primer
    // chunk siempre corre para garantizar progreso). Protege cualquier llamador.
    if (i > 0 && (Date.now() - _deepT0) > DEEP_IA_MAX_DURATION_MS) {
      _partialBreak = true;
      if (typeof emitDebug === 'function') emitDebug('DEEP IA', 'warn', (scriptUrl || '').split('/').pop() + ' — tope de tiempo (' + Math.round(DEEP_IA_MAX_DURATION_MS / 60000) + ' min) alcanzado en iteración ' + (i + 1) + '/' + chunksTotal, { reqId: reqId });
      break;
    }
    var result = await _chunkWithRetry(chunks[i], accumulatedFindings);
    if (result && result.success) {
      chunksAnalyzed++;
      var nf = result.newFindings || [];
      var chunkNew = [];
      for (var n = 0; n < nf.length; n++) {
        var f = nf[n];
        var k = (f.patternName || '') + ':' + (f.lead ? String(f.match || '') : (f.match || '').replace(/\s+/g, '').substring(0, 60));
        if (seenDeep[k]) continue;
        seenDeep[k] = true;
        allNewFindings.push(f);
        accumulatedFindings.push(f);
        chunkNew.push(f);
      }
      allPatternSuggestions = allPatternSuggestions.concat(result.patternSuggestions || []);
      allConfirmedMatches = allConfirmedMatches.concat(result.confirmedMatches || []);
      allComplements = allComplements.concat(result.complements || []);
      allConsultas = allConsultas.concat(result.consultas || []);
      _emitChunk(chunksAnalyzed, chunksTotal, chunkNew, result.complements, result.contextIndex, result.consultas);
    } else if (result && !result.success) {
      // Una respuesta sin JSON en un fragmento no invalida los demas: se salta y el
      // resultado queda parcial. Los otros errores (cuota, red, contexto) siguen cortando.
      if (result.errorType === 'JSON_PARSE_ERROR') {
        _skippedChunk = result;
        if (typeof emitDebug === 'function') emitDebug('DEEP IA', 'warn', (scriptUrl || '').split('/').pop() + ' — iteración ' + (i + 1) + '/' + chunksTotal + ' sin JSON, se omite', { reqId: reqId });
        continue;
      }
      if (allNewFindings.length > 0) { _partialBreak = true; break; }
      return result;
    }
  }
  if (chunksAnalyzed === 0 && _skippedChunk) return _skippedChunk;
  if (_skippedChunk) _partialBreak = true;

  if (typeof emitDebug === 'function') emitDebug('DEEP IA', 'ok', (scriptUrl || '').split('/').pop() + ' — análisis completado', { reqId: reqId });
  return {
    success: true,
    partial: _partialBreak,
    truncated: chunksAnalyzed < chunksTotal,
    chunksAnalyzed: chunksAnalyzed,
    chunksTotal: chunksTotal,
    newFindings: allNewFindings,
    patternSuggestions: allPatternSuggestions,
    confirmedMatches: allConfirmedMatches,
    complements: allComplements,
    consultas: allConsultas,
    provider: settings.aiProvider,
  };
}

async function getPackageVerdicts(findings, url, settings) {
  if (!findings || !findings.length) return { success: false, error: 'Sin hallazgos para analizar.' };
  var effectiveApiKey = settings.aiApiKey || (settings.aiProvider === 'localserver' ? 'freecc' : '');
  if (!effectiveApiKey) return { success: false, error: 'Configura una API Key en Opciones.', errorType: 'MISSING_API_KEY', provider: settings.aiProvider };

  var config = getProviderConfig(settings.aiProvider);
  var isAnthropicFmt = config.isAnthropicFormat === true;
  var effectiveEndpoint = settings.aiEndpoint || config.endpoint;
  var effectiveModel = settings.aiModel || config.model;

  var filename = url.split('/').pop().split('?')[0] || url;
  var list = findings.slice(0, 15).map(function(f, i) {
    return (i + 1) + '.[' + (f.severity || 'info').toUpperCase() + '] ' + f.patternName + '\n' +
           '  Match: `' + (f.match || '').substring(0, 80) + '`\n' +
           '  Ctx: `' + (f.context || '').substring(0, 120) + '`';
  }).join('\n\n');

  var userPrompt = '## ' + filename + ' — ' + findings.length + ' hallazgo(s)\n\n' + list + '\n\n' +
    'Analiza los hallazgos como conjunto y responde con un JSON que contenga:\n' +
    '- "correlationResult": párrafo explicando qué relación hay entre los hallazgos (o "Sin correlación identificada." si no hay). Obligatorio.\n' +
    '- "correlationReferences": array de hasta 3 objetos {"label":"CWE-749","url":"https://..."} con referencias CWE/OWASP. Solo incluye referencias si conoces la URL exacta.\n' +
    '- "riskAndAttackVector": párrafo describiendo qué puede explotar un atacante y cómo. Obligatorio.\n' +
    '- "riskReferences": array de hasta 3 objetos {"label":"OWASP A03:2021","url":"https://..."}. Solo si conoces la URL exacta.\n\n' +
    'JSON: {"correlationResult":"...","correlationReferences":[{"label":"...","url":"..."}],"riskAndAttackVector":"...","riskReferences":[{"label":"...","url":"..."}]}';

  var systemPrompt = 'Analista de seguridad. Responde SOLO con JSON crudo en español.';

  try {
    var _pkgT0 = Date.now();
    var response = await fetchWithTimeout(effectiveEndpoint, {
      method: 'POST',
      headers: buildAIHeaders(isAnthropicFmt, config, effectiveApiKey, settings.aiProvider),
      body: JSON.stringify(buildAIRequestBody(config, isAnthropicFmt, systemPrompt, userPrompt, effectiveModel)),
    }, 270000);

    if (!response.ok) {
      var errBody = '';
      try { errBody = await response.text(); } catch(e) {}
      var providerMsg = '';
      try { var ej = JSON.parse(errBody); providerMsg = ej.detail || (ej.error && ej.error.message) || ''; } catch(e) { providerMsg = errBody.substring(0, 200); }
      if (response.status === 429) return { success: false, error: 'Rate limit en ' + config.name + '. Espera unos segundos.', errorType: 'RATE_LIMIT', provider: settings.aiProvider };
      return { success: false, error: 'HTTP ' + response.status + ' en ' + config.name + (providerMsg ? ': ' + providerMsg : ''), errorType: 'HTTP_' + response.status, provider: settings.aiProvider };
    }

    var content = '';
    var _pkgUsage = null;
    var ct = response.headers.get('content-type') || '';
    if (ct.indexOf('text/event-stream') !== -1) {
      content = await parseSSEContent(response);
    } else {
      var data;
      try { data = await response.json(); } catch(e) {
        return { success: false, error: 'Respuesta no es JSON válido de ' + config.name, errorType: 'INVALID_JSON', provider: settings.aiProvider };
      }
      _pkgUsage = data && data.usage ? data.usage : null;
      content = extractAIContent(isAnthropicFmt, data);
    }

    if (!content) return { success: false, error: config.name + ' devolvió respuesta vacía.', errorType: 'EMPTY_RESPONSE', provider: settings.aiProvider };

    var jm = content.match(/\{[\s\S]*\}/);
    if (jm) {
      var parsed = JSON.parse(jm[0]);
      var _pkgTk = extractUsageTokens(isAnthropicFmt, _pkgUsage);
      updateDebugTokens('PKG', settings.aiProvider, _pkgTk.prompt, _pkgTk.completion, Date.now() - _pkgT0);
      return {
        success: true,
        correlationResult: parsed.correlationResult || '',
        correlationReferences: Array.isArray(parsed.correlationReferences) ? parsed.correlationReferences : [],
        riskAndAttackVector: parsed.riskAndAttackVector || '',
        riskReferences: Array.isArray(parsed.riskReferences) ? parsed.riskReferences : [],
        provider: settings.aiProvider,
      };
    }
    return { success: false, error: 'No se encontró JSON válido en la respuesta.', errorType: 'JSON_PARSE_ERROR', provider: settings.aiProvider };
  } catch(err) {
    var isTimeout = err.name === 'AbortError';
    return { success: false, error: (isTimeout ? 'Timeout (270s) en ' : 'Error de red: ') + config.name, errorType: isTimeout ? 'TIMEOUT' : 'NETWORK_ERROR', provider: settings.aiProvider };
  }
}

// BL-10: un paquete a la vez (no 1 sola llamada con todos) para poder persistir
// cada verdict apenas llega (chrome.storage.local.iaVerdicts[url]) y sobrevivir
// de verdad al cierre del popup a mitad de un batch, igual que ya hace Deep IA
// con deepIaJobs. getBatchCrossCorrelation (mas abajo) recupera la correlacion
// cruzada que se perdia al dejar de ver todos los paquetes juntos en 1 llamada.
async function getSinglePackageVerdict(pkg, settings) {
  var reqId = (typeof _aiReqId === 'function') ? _aiReqId() : '';
  if (typeof emitDebug === 'function') emitDebug('BATCH', 'start', 'paquete: ' + pkg.url, { reqId: reqId });
  var effectiveApiKey = settings.aiApiKey || (settings.aiProvider === 'localserver' ? 'freecc' : '');
  if (!effectiveApiKey) return { success: false, error: 'Configura una API Key en Opciones.', errorType: 'MISSING_API_KEY', provider: settings.aiProvider };

  var config = getProviderConfig(settings.aiProvider);
  var isAnthropicFmt = config.isAnthropicFormat === true;
  var effectiveEndpoint = settings.aiEndpoint || config.endpoint;
  var effectiveModel = settings.aiModel || config.model;

  var filename = pkg.url.split('/').pop().split('?')[0] || pkg.url;
  var list = (pkg.findings || []).slice(0, 10).map(function(f, i) {
    return (i + 1) + '.[' + (f.severity || 'info').toUpperCase() + '] ' + f.patternName + ': `' + (f.match || '').substring(0, 60) + '`';
  }).join('\n');
  var userPrompt = '## ' + filename + ' (' + (pkg.findings || []).length + ' hallazgo(s))\n' + list + '\n\n' +
    'Analiza los hallazgos de este archivo como conjunto y devuelve:\n' +
    '- "correlationResult": párrafo sobre relación entre hallazgos del archivo. Obligatorio.\n' +
    '- "correlationReferences": array de hasta 3 {"label":"...","url":"..."} CWE/OWASP. Solo si conoces la URL exacta.\n' +
    '- "riskAndAttackVector": párrafo sobre vectores de ataque explotables. Obligatorio.\n' +
    '- "riskReferences": array de hasta 3 {"label":"...","url":"..."}. Solo si conoces la URL exacta.\n\n' +
    'JSON: {"correlationResult":"...","correlationReferences":[{"label":"...","url":"..."}],"riskAndAttackVector":"...","riskReferences":[{"label":"...","url":"..."}]}';
  var systemPrompt = 'Analista de seguridad. Responde SOLO con JSON crudo en español.';

  try {
    var _t0 = Date.now();
    var response = await fetchWithTimeout(effectiveEndpoint, {
      method: 'POST',
      headers: buildAIHeaders(isAnthropicFmt, config, effectiveApiKey, settings.aiProvider),
      body: JSON.stringify(buildAIRequestBody(config, isAnthropicFmt, systemPrompt, userPrompt, effectiveModel)),
    }, 90000);

    if (!response.ok) {
      var errBody = '';
      try { errBody = await response.text(); } catch(e) {}
      var providerMsg = '';
      try { var ej = JSON.parse(errBody); providerMsg = ej.detail || (ej.error && ej.error.message) || ''; } catch(e) { providerMsg = errBody.substring(0, 200); }
      if (response.status === 429) {
        emitDebug('BATCH', 'error', 'Rate limit: ' + config.name, { reqId: reqId });
        return { success: false, error: 'Rate limit en ' + config.name + '.', errorType: 'RATE_LIMIT', provider: settings.aiProvider };
      }
      emitDebug('BATCH', 'error', 'HTTP ' + response.status + ' en ' + config.name + (providerMsg ? ': ' + providerMsg.substring(0, 120) : ''), { reqId: reqId });
      return { success: false, error: 'HTTP ' + response.status + ' en ' + config.name + (providerMsg ? ': ' + providerMsg : ''), errorType: 'HTTP_' + response.status, provider: settings.aiProvider };
    }

    var content = '';
    var _usage = null;
    var ct = response.headers.get('content-type') || '';
    if (ct.indexOf('text/event-stream') !== -1) {
      content = await parseSSEContent(response);
    } else {
      var data;
      try { data = await response.json(); } catch(e) {
        emitDebug('BATCH', 'error', 'Respuesta no es JSON válido de ' + config.name, { reqId: reqId });
        return { success: false, error: 'Respuesta no es JSON válido de ' + config.name, errorType: 'INVALID_JSON', provider: settings.aiProvider };
      }
      _usage = data && data.usage ? data.usage : null;
      content = extractAIContent(isAnthropicFmt, data);
    }

    if (!content) {
      emitDebug('BATCH', 'error', config.name + ' devolvió respuesta vacía', { reqId: reqId });
      return { success: false, error: config.name + ' devolvió respuesta vacía.', errorType: 'EMPTY_RESPONSE', provider: settings.aiProvider };
    }

    var jm = content.match(/\{[\s\S]*\}/);
    if (!jm) {
      emitDebug('BATCH', 'error', 'No se encontró JSON válido en la respuesta', { reqId: reqId });
      return { success: false, error: 'No se encontró JSON válido en la respuesta.', errorType: 'JSON_PARSE_ERROR', provider: settings.aiProvider };
    }
    var parsed = JSON.parse(jm[0]);
    var tk = extractUsageTokens(isAnthropicFmt, _usage);
    updateDebugTokens('BATCH', settings.aiProvider, tk.prompt, tk.completion, Date.now() - _t0);
    emitDebug('BATCH', 'ok', 'paquete completado: ' + pkg.url, { reqId: reqId });
    return {
      success: true,
      correlationResult: parsed.correlationResult || '',
      correlationReferences: Array.isArray(parsed.correlationReferences) ? parsed.correlationReferences : [],
      riskAndAttackVector: parsed.riskAndAttackVector || '',
      riskReferences: Array.isArray(parsed.riskReferences) ? parsed.riskReferences : [],
      provider: settings.aiProvider,
    };
  } catch(err) {
    var isTimeout = err.name === 'AbortError';
    emitDebug('BATCH', 'error', (isTimeout ? 'Timeout (90s) en ' : 'Error de red: ') + config.name, { reqId: reqId });
    return { success: false, error: (isTimeout ? 'Timeout (90s) en ' : 'Error de red: ') + config.name, errorType: isTimeout ? 'TIMEOUT' : 'NETWORK_ERROR', provider: settings.aiProvider };
  }
}

// Llamada final (barata: solo recibe los verdicts ya calculados, no los
// findings crudos) para recuperar crossCorrelations/globalRiskSummary que la
// llamada unica de antes obtenia gratis al ver todos los paquetes juntos.
async function getBatchCrossCorrelation(verdictsList, settings) {
  if (!verdictsList || verdictsList.length < 2) return { success: true, crossCorrelations: [], globalRiskSummary: '' };
  var effectiveApiKey = settings.aiApiKey || (settings.aiProvider === 'localserver' ? 'freecc' : '');
  if (!effectiveApiKey) return { success: false, error: 'Configura una API Key en Opciones.', errorType: 'MISSING_API_KEY', provider: settings.aiProvider };

  var config = getProviderConfig(settings.aiProvider);
  var isAnthropicFmt = config.isAnthropicFormat === true;
  var effectiveEndpoint = settings.aiEndpoint || config.endpoint;
  var effectiveModel = settings.aiModel || config.model;

  var summary = verdictsList.map(function(v) {
    var filename = v.url.split('/').pop().split('?')[0] || v.url;
    return '## ' + filename + '\nCorrelación: ' + (v.correlationResult || '') + '\nRiesgo: ' + (v.riskAndAttackVector || '');
  }).join('\n\n');
  var userPrompt = summary + '\n\n' +
    'Con base SOLO en los análisis anteriores (ya hechos por archivo), devuelve:\n' +
    '- "crossCorrelations": array de strings, correlaciones entre archivos distintos.\n' +
    '- "globalRiskSummary": string con el riesgo global del sitio considerando todos los archivos juntos.\n\n' +
    'JSON: {"crossCorrelations":["..."],"globalRiskSummary":"..."}';
  var systemPrompt = 'Analista de seguridad. Responde SOLO con JSON crudo en español.';

  try {
    var _t0 = Date.now();
    var response = await fetchWithTimeout(effectiveEndpoint, {
      method: 'POST',
      headers: buildAIHeaders(isAnthropicFmt, config, effectiveApiKey, settings.aiProvider),
      body: JSON.stringify(buildAIRequestBody(config, isAnthropicFmt, systemPrompt, userPrompt, effectiveModel)),
    }, 60000);
    if (!response.ok) {
      return { success: false, error: 'HTTP ' + response.status + ' en ' + config.name, errorType: 'HTTP_' + response.status, provider: settings.aiProvider };
    }
    var content = '';
    var _usage = null;
    var ct = response.headers.get('content-type') || '';
    if (ct.indexOf('text/event-stream') !== -1) {
      content = await parseSSEContent(response);
    } else {
      var data;
      try { data = await response.json(); } catch(e) { return { success: false, error: 'Respuesta no es JSON válido de ' + config.name, errorType: 'INVALID_JSON', provider: settings.aiProvider }; }
      _usage = data && data.usage ? data.usage : null;
      content = extractAIContent(isAnthropicFmt, data);
    }
    if (!content) return { success: false, error: config.name + ' devolvió respuesta vacía.', errorType: 'EMPTY_RESPONSE', provider: settings.aiProvider };
    var jm = content.match(/\{[\s\S]*\}/);
    if (!jm) return { success: false, error: 'No se encontró JSON válido en la respuesta.', errorType: 'JSON_PARSE_ERROR', provider: settings.aiProvider };
    var parsed = JSON.parse(jm[0]);
    var tk = extractUsageTokens(isAnthropicFmt, _usage);
    updateDebugTokens('BATCH', settings.aiProvider, tk.prompt, tk.completion, Date.now() - _t0);
    return {
      success: true,
      crossCorrelations: Array.isArray(parsed.crossCorrelations) ? parsed.crossCorrelations : [],
      globalRiskSummary: parsed.globalRiskSummary || '',
    };
  } catch(err) {
    var isTimeout = err.name === 'AbortError';
    return { success: false, error: (isTimeout ? 'Timeout (60s) en ' : 'Error de red: ') + config.name, errorType: isTimeout ? 'TIMEOUT' : 'NETWORK_ERROR', provider: settings.aiProvider };
  }
}

// batchProgress: ciclo de vida persistido del batch (sobrevive al cierre del
// popup igual que deepIaJobs). running/done/total permiten "Analizando (N/M)...".
function setBatchProgress(patch) {
  return queueStorageUpdate('batchProgress', function(bp) {
    return Object.assign({ running: false, done: 0, total: 0, startedAt: 0, finishedAt: 0, error: '' }, bp || {}, patch || {}, { updatedAt: Date.now() });
  });
}

// Orquestador BL-10: itera paquetes uno a uno, persiste cada verdict al
// recibirlo (no al final) y actualiza batchProgress tras cada paquete. Se
// lanza "fire-and-forget" desde el handler del mensaje: corre en background.js
// y por eso sobrevive al cierre del popup igual que runDeepIaJob.
async function runBatchAnalysisPersistent(packagesMap, settings) {
  var total = packagesMap.length;
  await setBatchProgress({ running: true, done: 0, total: total, startedAt: Date.now(), finishedAt: 0, error: '' });
  chrome.storage.local.set({ batchState: { status: 'running', startedAt: Date.now(), total: total } });

  try {
    var allBatchFindings = packagesMap.reduce(function(acc, p) { return acc.concat(p.findings || []); }, []);
    var batchTargets = extractSuggestedTargets(allBatchFindings, 'batch-correlation');
    if (batchTargets.length > 0) {
      await queueStorageUpdate('suggestedTargets', function(existing) {
        var cur = existing || [];
        var existingUrls = new Set(cur.map(function(t) { return t.url; }));
        var toAdd = batchTargets.filter(function(t) { return !existingUrls.has(t.url); });
        return toAdd.length ? cur.concat(toAdd) : undefined;
      });
    }

    var computedVerdicts = [];
    var anySuccess = false;
    var lastError = '';
    for (var i = 0; i < packagesMap.length; i++) {
      var pkg = packagesMap[i];
      var result = await trackAiWork(function() { return getSinglePackageVerdict(pkg, settings); });
      if (result.success) {
        anySuccess = true;
        await queueStorageUpdate('iaVerdicts', function(saved) {
          var next = Object.assign({}, saved || {});
          next[pkg.url] = {
            correlationResult: result.correlationResult,
            correlationReferences: result.correlationReferences,
            riskAndAttackVector: result.riskAndAttackVector,
            riskReferences: result.riskReferences,
          };
          return next;
        });
        computedVerdicts.push({ url: pkg.url, correlationResult: result.correlationResult, riskAndAttackVector: result.riskAndAttackVector });
      } else {
        lastError = result.error || '';
        // Igual que el analisis individual (_runPkgAnalysis): un paquete que
        // falla NO se persiste en iaVerdicts, para que quede reintentable con
        // el boton "Analizar" en vez de quedar marcado como si hubiera verdict.
      }
      await setBatchProgress({ done: i + 1 });
    }

    if (anySuccess && computedVerdicts.length > 1) {
      var crossResult = await trackAiWork(function() { return getBatchCrossCorrelation(computedVerdicts, settings); });
      if (crossResult.success && ((crossResult.crossCorrelations || []).length || crossResult.globalRiskSummary)) {
        await queueStorageUpdate('iaVerdicts', function(saved) {
          var next = Object.assign({}, saved || {});
          next.__batch_summary__ = { crossCorrelations: crossResult.crossCorrelations, globalRiskSummary: crossResult.globalRiskSummary };
          return next;
        });
      }
    }

    var finalStatus = anySuccess ? 'done' : 'error';
    await setBatchProgress({ running: false, finishedAt: Date.now() });
    chrome.storage.local.set({ batchState: { status: finalStatus, error: anySuccess ? '' : lastError } });
    if (typeof emitDebug === 'function') emitDebug('STORAGE', anySuccess ? 'ok' : 'error', 'batch: ' + finalStatus);
  } catch (err) {
    // Defensa: un error inesperado (no HTTP/red, esas ya resuelven {success:false}
    // dentro de getSinglePackageVerdict/getBatchCrossCorrelation) no debe dejar
    // el batch colgado en 'running' para siempre.
    await setBatchProgress({ running: false, finishedAt: Date.now(), error: (err && err.message) || 'Error desconocido' });
    chrome.storage.local.set({ batchState: { status: 'error', error: (err && err.message) || 'Error desconocido' } });
    if (typeof emitDebug === 'function') emitDebug('ERROR', 'error', 'BATCH exception: ' + ((err && err.message) || err || 'Error desconocido'));
  }
}

async function handleManualUrlAnalysis(request, abortSignal) {
  var url = request.url;
  var mode = request.mode || 'both'; // 'regex' | 'ai' | 'both'
  emitDebug('MANUAL', 'start', 'Sesión lanzada: ' + (url || ''));
  if (!url) return { success: false, error: 'URL requerida' };

  // Fetch contenido
  var content = '';
  var isHtml = false;
  var isJson = false;
  var isXml  = false;
  var contentTypeLabel = 'js';
  var discoveredLinks = { js: [], json: [], xml: [], other: [] };
  try {
    var resp = await fetchWithTimeout(url, { method: 'GET', signal: abortSignal }, 15000);
    content = await resp.text();
    var ct = resp.headers.get('content-type') || '';
    isHtml = ct.indexOf('text/html') !== -1;
    isJson = ct.indexOf('json') !== -1 || /\.json(\?|$)/i.test(url);
    isXml  = ct.indexOf('xml')  !== -1 || /\.xml(\?|$)/i.test(url);
    if (isJson) contentTypeLabel = 'json';
    else if (isXml) contentTypeLabel = 'xml';
    else if (isHtml) contentTypeLabel = 'html';
    else contentTypeLabel = 'js';
  } catch(e) {
    emitDebug('ERROR', 'error', 'MANUAL: ' + (url || '') + ' — ' + (e.message || 'Error'));
    return { success: false, error: e.name === 'AbortError' ? 'Timeout (15s) al cargar URL' : (e.message || 'Error de red') };
  }
  if (!content) return { success: false, error: 'Respuesta vacia' };

  // Extraer links de interes (HTML: directorio o pagina con recursos)
  if (isHtml) {
    var allHrefs = /href\s*=\s*["']([^"']+)["']/gi;
    var lm;
    while ((lm = allHrefs.exec(content)) !== null) {
      var href = lm[1];
      if (!href || href.charAt(0) === '#' || href.indexOf('mailto:') === 0 || href.indexOf('javascript:') === 0) continue;
      if (/\.(css|png|jpg|jpeg|gif|ico|woff2?|ttf|svg|eot)(\?|$)/i.test(href)) continue;
      var resolved;
      try { resolved = href.indexOf('http') === 0 ? href : new URL(href, url).href; } catch(e) { continue; }
      if (/\.js(\?|$)/i.test(href)) {
        if (discoveredLinks.js.indexOf(resolved) === -1) discoveredLinks.js.push(resolved);
      } else if (/\.json(\?|$)/i.test(href)) {
        if (discoveredLinks.json.indexOf(resolved) === -1) discoveredLinks.json.push(resolved);
      } else if (/\.xml(\?|$)/i.test(href)) {
        if (discoveredLinks.xml.indexOf(resolved) === -1) discoveredLinks.xml.push(resolved);
      } else if (!/\.(html?|php|asp|aspx)(\?|$)/i.test(href)) {
        if (discoveredLinks.other.indexOf(resolved) === -1) discoveredLinks.other.push(resolved);
      }
    }
  }

  // Cargar settings
  var settings = {};
  try { settings = await getSettings(['aiProvider', 'aiApiKey', 'aiApiKeys', 'aiEndpoint', 'aiModel', 'aiShowErrors']); } catch(e) {}
  var aiProvider = settings.aiProvider || 'localserver';
  var aiApiKey = settings.aiApiKey || (aiProvider === 'localserver' ? 'freecc' : '');
  var aiModel = settings.aiModel || '';
  var aiEndpoint = settings.aiEndpoint || '';
  var aiApiKeys = parseApiKeys((settings.aiApiKeys && settings.aiApiKeys.length) ? settings.aiApiKeys : (aiApiKey ? [aiApiKey] : []));
  var _aiPartial = false, _aiTruncated = false, _aiChunksAnalyzed = 0, _aiChunksTotal = 0;

  var findings = [];
  try { var _hf = analyzeHttpHeaders(resp.headers, url); for (var _hfi = 0; _hfi < _hf.length; _hfi++) findings.push(_hf[_hfi]); } catch(e) {}

  // FASE REGEX
  if (mode === 'regex' || mode === 'both') {
    // Tarea 2: presupuesto de consultas por contenido escaneado (tope 40).
    var presupuestoConsulta = { n: 0 };
    var allPatterns = getSecurityPatterns().concat(isHtml ? getHTMLPatterns() : []).concat(getWebContentPatterns());
    for (var pi = 0; pi < allPatterns.length; pi++) {
      var pat = allPatterns[pi];
      var regex = new RegExp(pat.regex.source, pat.regex.flags.indexOf('i') !== -1 ? 'gi' : 'g');
      var match;
      while ((match = regex.exec(content)) !== null) {
        _pushFinding(findings, {
          url: url,
          type: contentTypeLabel,
          source: 'manual',
          patternName: pat.name,
          match: match[0].substring(0, 200),
          context: extractContext(content, match.index, 80),
          severity: pat.severity,
          timestamp: new Date().toISOString(),
          contentTypeLabel: contentTypeLabel,
        }, content, match.index, presupuestoConsulta);
      }
    }
    // Deduplicar: mismo patron + mismo match normalizado
    var seen = {};
    findings = findings.filter(function(f) {
      var k = f.patternName + ':' + f.match.replace(/\s+/g, '').substring(0, 60);
      if (seen[k]) return false;
      seen[k] = true;
      return true;
    });
  }

  // FASE IA (modo ai: IA lee el contenido completo por chunks)
  if (mode === 'ai') {
    var aiResult = await analyzeWithAIChunked(
      { aiProvider: aiProvider, aiApiKeys: aiApiKeys, aiApiKey: aiApiKey, aiEndpoint: aiEndpoint, aiModel: aiModel },
      url, content, abortSignal
    );
    if (aiResult.success && aiResult.findings) {
      for (var ak = 0; ak < aiResult.findings.length; ak++) {
        var af = aiResult.findings[ak];
        var _sv = typeof af.severity === 'string' ? af.severity.toLowerCase() : '';
        findings.push({
          url: url,
          type: 'external',
          source: 'manual-ai',
          patternName: '[IA] ' + (af.patternName || 'AI Analysis'),
          match: af.match || '',
          context: af.context || '',
          severity: /^(critical|high|medium|low|info)$/.test(_sv) ? _sv : 'info',
          timestamp: new Date().toISOString(),
        });
      }
    }
    _aiPartial = !!aiResult.partial;
    _aiTruncated = !!aiResult.truncated;
    _aiChunksAnalyzed = aiResult.chunksAnalyzed || 0;
    _aiChunksTotal = aiResult.chunksTotal || 0;
  }

  // FASE IA VEREDICTOS (modo both: IA verifica cada hallazgo del regex)
  if (mode === 'both' && findings.length > 0 && aiApiKey) {
    var severityOrder = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
    var sortedForAI = findings.slice().sort(function(a, b) {
      return (severityOrder[a.severity] || 4) - (severityOrder[b.severity] || 4);
    });
    var top = sortedForAI.slice(0, 15);
    var verdicts = await getAIVerdicts(top, url, aiApiKey, aiProvider, aiEndpoint, aiModel);
    for (var vi = 0; vi < top.length; vi++) {
      if (verdicts[vi]) top[vi].aiVerdict = verdicts[vi];
    }
  }

  // Enviar hallazgos a Telegram si está configurado
  if (findings.length > 0) {
    try {
      var _tgs = await getSettings(['telegramToken', 'telegramChatId']);
      var _tgToken = _tgs.telegramToken || '';
      var _tgChatId = _tgs.telegramChatId || '';
      if (_tgToken && _tgChatId) {
        await sendTelegramFindingsQueue(_tgToken, _tgChatId, findings, url);
      }
    } catch(e) { /* ignorar errores de Telegram */ }
  }

  emitDebug('MANUAL', 'ok', (url || '').split('/').pop() + ' — análisis completado');
  return {
    success: true,
    findings: findings,
    isHtml: isHtml,
    isJson: isJson,
    isXml: isXml,
    contentTypeLabel: contentTypeLabel,
    discoveredLinks: {
      js:    discoveredLinks.js.slice(0, 20),
      json:  discoveredLinks.json.slice(0, 20),
      xml:   discoveredLinks.xml.slice(0, 20),
      other: discoveredLinks.other.slice(0, 15),
    },
    totalChars: content.length,
    aiPartial: _aiPartial,
    aiTruncated: _aiTruncated,
    aiChunksAnalyzed: _aiChunksAnalyzed,
    aiChunksTotal: _aiChunksTotal,
  };
}

chrome.runtime.onMessage.addListener(function(request, sender, sendResponse) {
  if (request.action === 'debugLog') {
    emitDebug(request.category, request.status, request.message, request.extras);
    sendResponse({ ok: true });
    return true;
  }
  if (request.action === 'ping') {
    // El popup lo envia al abrir para despertar el worker (recoverDeepIaJobs al cargar).
    sendResponse({ ok: true });
    return false;
  }
  if (request.action === 'validateCapabilities') {
    validateCapabilities().then(function(results) { sendResponse({ results: results }); });
    return true;
  }
  if (request.action === 'analyzeUrlManual') {
    handleManualUrlAnalysis(request).then(function(result) { sendResponse(result); });
    return true;
  }
  if (request.action === 'analyzeJsDeep') {
    runDeepIaJob(request.scriptUrl, request.existingFindings || [], {}).then(function(r) {
      kickDeepIaBulk();
      sendResponse(r);
    });
    return true;
  }
  if (request.action === 'deepIaBulkStart') {
    startDeepIaBulk(request.scriptUrls).then(sendResponse);
    return true;
  }
  if (request.action === 'deepIaBulkStop') {
    stopDeepIaBulk().then(sendResponse);
    return true;
  }
  if (request.action === 'getPackageVerdicts') {
    checkAIConsent(sendResponse, function() {
    getSettings(['aiProvider', 'aiApiKey', 'aiEndpoint', 'aiModel']).then(function(s) {
      return trackAiWork(function() { return getPackageVerdicts(request.findings, request.url, s); });
    }).then(function(result) { sendResponse(result); });
    }); // checkAIConsent
    return true;
  }
  if (request.action === 'cleanFindingsWithAI') {
    checkAIConsent(sendResponse, function() {
      loadScanSettings().then(function(s) {
        return trackAiWork(function() { return cleanFindingsWithAI(s); });
      }).then(function(result) { sendResponse(result); })
        .catch(function(e) { sendResponse({ success: false, error: (e && e.message) || 'Error', errorType: 'UNEXPECTED_ERROR' }); });
    });
    return true;
  }
  if (request.action === 'getBatchVerdicts') {
    var _pm = request.packagesMap || [];
    if (!_pm.length) { sendResponse({ success: false, error: 'Sin paquetes para analizar.' }); return true; }
    getSettings(['aiProvider', 'aiApiKey', 'aiEndpoint', 'aiModel']).then(function(s) {
      var effectiveApiKey = s.aiApiKey || (s.aiProvider === 'localserver' ? 'freecc' : '');
      if (!effectiveApiKey) {
        sendResponse({ success: false, error: 'Configura una API Key en Opciones.', errorType: 'MISSING_API_KEY', provider: s.aiProvider });
        return;
      }
      // fire-and-forget: corre en background.js, sobrevive al cierre del popup
      // (ver runBatchAnalysisPersistent). El progreso llega por storage.onChanged
      // (batchProgress / iaVerdicts / batchState), no por esta respuesta.
      runBatchAnalysisPersistent(_pm, s);
      sendResponse({ success: true, started: true, total: _pm.length });
    }).catch(function(err) {
      sendResponse({ success: false, error: err.message || 'Error desconocido' });
    });
    return true;
  }
  if (request.action === 'analyzeScripts') {
    handleAnalyze(request).then(sendResponse);
    return true;
  }
  if (request.action === 'startScan') {
    sendResponse({ started: true }); // Responde inmediatamente
    // Permiso de host *://*/* es requerido en el manifest (US-15): escanear directo.
    runBackgroundScan(request);
    return false;
  }
  if (request.action === 'stopScan') {
    if (_scanController) {
      _scanController.abort();
      _scanController = null;
    }
    sendResponse({ stopping: true });
    return false;
  }
  if (request.action === 'networkRequest') {
    var _nkey = 'net_' + request.tabId;
    chrome.storage.session.get([_nkey], function(r) {
      var nd = r[_nkey] || { urls: [], reqs: [] };
      if (nd.urls.indexOf(request.req.url) === -1 && nd.reqs.length < 300) {
        nd.urls.push(request.req.url);
        nd.reqs.push(request.req);
        var upd = {}; upd[_nkey] = nd;
        chrome.storage.session.set(upd);
      }
    });
    return false;
  }
  if (request.action === 'analyzeResponseBody') {
    var _rbReq = request.req;
    if (_rbReq && _rbReq.responseBody && _rbReq.url) {
      var _rbFindings = extractFindingsFromContent(_rbReq.responseBody, _rbReq.url, _rbReq.type || 'js');
      if (_rbFindings.length > 0) {
        var _fkey = 'net_f_' + request.tabId;
        chrome.storage.session.get([_fkey], function(r) {
          var existing = r[_fkey] || [];
          var updated = existing.concat(_rbFindings);
          if (updated.length > 500) updated = updated.slice(updated.length - 500);
          var upd = {}; upd[_fkey] = updated;
          chrome.storage.session.set(upd);
        });
      }
    }
    return false;
  }
  if (request.action === 'networkNavigated') {
    chrome.storage.session.remove(['net_' + request.tabId, 'net_f_' + request.tabId]);
    return false;
  }
  if (request.action === 'getResponseFindings') {
    var _gfkey = 'net_f_' + request.tabId;
    chrome.storage.session.get([_gfkey], function(r) {
      sendResponse({ findings: r[_gfkey] || [] });
    });
    return true;
  }
  if (request.action === 'getNetworkData') {
    var _gkey = 'net_' + request.tabId;
    chrome.storage.session.get([_gkey], function(r) {
      sendResponse({ reqs: (r[_gkey] && r[_gkey].reqs) || [] });
    });
    return true;
  }
  if (request.action === 'launchManualSession') {
    (async function() {
      var sessionId = request.sessionId;
      var url       = request.url;
      var mode      = request.mode || 'both';
      var controller = new AbortController();
      _manualControllers[sessionId] = controller;
      beginAiWork(); // se equilibra en el finally (exito, error o Stop)
      try {
        var result = await handleManualUrlAnalysis({ url: url, mode: mode }, controller.signal);
        if (result.success) {
          await updateManualSession(sessionId, {
            status: 'complete',
            findings: result.findings || [],
            finishedAt: new Date().toISOString(),
            scriptsScanned: 1,
            aiPartial: !!result.aiPartial,
            aiTruncated: !!result.aiTruncated,
            aiChunksAnalyzed: result.aiChunksAnalyzed || 0,
            aiChunksTotal: result.aiChunksTotal || 0,
          });
        } else {
          await updateManualSession(sessionId, {
            status: 'error',
            error: result.error || 'Error desconocido',
            finishedAt: new Date().toISOString(),
          });
        }
      } catch (e) {
        await updateManualSession(sessionId, {
          status: 'error',
          error: e.message || 'Error inesperado',
          finishedAt: new Date().toISOString(),
        });
      } finally {
        endAiWork();
      }
      if (_manualControllers[sessionId] === controller) delete _manualControllers[sessionId];
      sendResponse({ success: true });
    })();
    return true;
  }
  if (request.action === 'stopManualSession') {
    if (_manualControllers[request.sessionId]) {
      _manualControllers[request.sessionId].abort();
      delete _manualControllers[request.sessionId];
    }
    updateManualSession(request.sessionId, {
      status: 'interrupted',
      finishedAt: new Date().toISOString(),
    }).then(function() {
      sendResponse({ success: true });
    });
    return true;
  }
  if (request.action === 'stopDeepIa') {
    // Solo hay algo que cancelar si existia un controller vivo: si el job ya
    // termino, escribir 'cancelled' pisaria su 'done'.
    if (!_deepIaControllers[request.scriptUrl]) {
      sendResponse({ success: true });
      return true;
    }
    _deepIaControllers[request.scriptUrl].abort();
    delete _deepIaControllers[request.scriptUrl];
    setDeepIaJob(request.scriptUrl, { status: 'cancelled' }).then(function() {
      sendResponse({ success: true });
    });
    return true;
  }
});

async function runBackgroundScan(request) {
  var tabUrl = request.tabUrl || '';
  emitDebug('SCAN', 'start', 'Iniciando escaneo en ' + tabUrl);
  _scanController = new AbortController();
  var scanSignal = _scanController.signal;
  var runningBase = {
    status: 'scanning',
    tabUrl: tabUrl,
    startedAt: new Date().toISOString(),
    percent: 0,
    currentScript: 'Iniciando escaneo...',
  };
  setScanState('scanning', runningBase);

  // Aislamiento entre sitios (TEST 82): limpia los targets reconstruidos del
  // escaneo anterior para que no se acumulen entre dominios. Cada escaneo
  // reconstruye suggestedTargets desde sus propios findings mas abajo.
  // deepIaJobs tambien es por sitio (via la cola: no lo resucita un RMW en vuelo).
  // Los Deep IA en curso del sitio anterior se abortan: dejan de llamar a la IA y
  // de anexar hallazgos al scanState del escaneo nuevo.
  chrome.storage.local.set({ suggestedTargets: [] });
  resetDeepIaBulk();
  Object.keys(_deepIaControllers).forEach(function(u) { _deepIaControllers[u].abort(); });
  _deepIaControllers = {};
  queueStorageUpdate('deepIaJobs', function() { return {}; });

  function onProgress(percent, message, stage, stageDetail) {
    setScanState('scanning', Object.assign({}, runningBase, {
      percent: percent,
      currentScript: message,
      stage: stage || null,
      stageDetail: stageDetail || null,
    }));
  }

  var telegramToken = '';
  var telegramChatId = '';
  var minSeverity = 'info';
  try {
    var ts = await getSettings(['telegramToken', 'telegramChatId', 'minSeverity']);
    telegramToken = ts.telegramToken || '';
    telegramChatId = ts.telegramChatId || '';
    minSeverity = ts.minSeverity || 'info';
  } catch (e) {}

  try {
    var result = await handleAnalyze(request, onProgress, scanSignal);
    _scanController = null;

    // Fase adicional: hallazgos pre-computados de response bodies capturados por DevTools
    if (request.tabId) {
      try {
        var _rspFindings = await new Promise(function(resolve) {
          var fkey = 'net_f_' + request.tabId;
          chrome.storage.session.get([fkey], function(r) { resolve(r[fkey] || []); });
        });
        if (_rspFindings.length > 0) {
          if (onProgress) onProgress(98, _rspFindings.length + ' hallazgo(s) de response bodies DevTools.');
          result.findings = result.findings.concat(_rspFindings);
        }
      } catch(e) { /* ignorar */ }
    }

    // Reconstrucción de URLs implícitas (Task 7 / US-08): base × rutas
    // DEBE ejecutarse ANTES de aggregateApiSurface para que lea los endpoints individuales.
    try {
      var recon = reconstructUrls(result.findings, tabUrl);
      if (recon.length) {
        chrome.storage.local.get('suggestedTargets', function(r) {
          var existing = r.suggestedTargets || [];
          var seen = new Set(existing.map(function(t){ return t.url; }));
          var merged = existing.concat(recon.filter(function(t){ return !seen.has(t.url); }));
          chrome.storage.local.set({ suggestedTargets: merged });
        });
      }
    } catch(e) {}

    // Agregación de superficie de API (Task 8 / US-09): colapsa Internal API Endpoint >= 3
    // en un único hallazgo 'Superficie de API expuesta' (medium).
    // minSeverity se reaplica tras refinar: refineFindings puede bajar un hallazgo (p. ej. correo ajeno low -> info)
    // que handleAnalyze ya habia dejado pasar con la severidad original.
    result.findings = aggregateApiSurface(filterBySeverity(refineFindings(result.findings, tabUrl), minSeverity));

    var critical = result.findings.filter(function(f) { return f.severity === 'critical'; }).length;
    var high = result.findings.filter(function(f) { return f.severity === 'high'; }).length;

    emitDebug('SCAN', 'ok', 'Completo — ' + (result.findings ? result.findings.length : 0) + ' hallazgo(s)');
    setScanState('done', {
      tabUrl: tabUrl,
      finishedAt: new Date().toISOString(),
      percent: 100,
      currentScript: result.aborted ? 'Escaneo detenido (parcial).' : 'Escaneo completo.',
      findings: result.findings,
      aiErrors: result.aiErrors,
      scriptsScanned: result.scriptsScanned,
      scriptUrls: result.scriptUrls || [],
      aborted: result.aborted || false,
    });

    // Telegram: fire-and-forget DESPUÉS de actualizar la UI a 'done'
    if (result.shouldSendTelegram && telegramToken && telegramChatId && result.findings.length > 0) {
      sendTelegramFindingsQueue(telegramToken, telegramChatId, result.findings, tabUrl)
        .catch(function() {});
    }

    var msg = result.findings.length + ' hallazgos' + (result.aborted ? ' (parcial)' : '');
    if (critical > 0 || high > 0) msg += ' (' + critical + ' criticos, ' + high + ' altos)';

    chrome.notifications.create('js-recon-scan-' + Date.now(), {
      type: 'basic',
      iconUrl: chrome.runtime.getURL('icons/icon48.png'),
      title: 'JS Recon Scanner — Escaneo completo',
      message: msg,
      requireInteraction: false,
    }, function() { if (chrome.runtime.lastError) { /* silencioso */ } });

  } catch (err) {
    _scanController = null;
    emitDebug('SCAN', 'error', 'Detenido por usuario');
    var errMsg = err.message || 'Error desconocido';
    setScanState('error', {
      tabUrl: tabUrl,
      finishedAt: new Date().toISOString(),
      error: errMsg,
      findings: [],
      aiErrors: [],
      scriptsScanned: 0,
      scriptUrls: [],
    });
    if (request.sendTelegram && telegramToken && telegramChatId) {
      sendTelegramText(telegramToken, telegramChatId, 'JS Recon ERROR en ' + tabUrl + ':\n' + errMsg);
    }
  }
}

// ── Endpoint Discovery ───────────────────────────────────────────────
function extractEndpointUrlsFromFindings(findings, tabUrl) {
  var tabHost = '';
  try { tabHost = new URL(tabUrl).hostname; } catch(e) {}
  var seen = {};
  var sameDomain = [];
  var crossDomain = [];
  var urlRe = /https?:\/\/[^\s"'`<>\\]{8,}/gi;
  findings.forEach(function(f) {
    var text = (f.match || '') + ' ' + (f.context || '');
    urlRe.lastIndex = 0;
    var m;
    while ((m = urlRe.exec(text)) !== null) {
      var u = m[0].replace(/[.,;:)}\]'"\\]+$/, '');
      if (seen[u]) continue;
      if (!/\.json(\?|$)|\/api\/|\/wp-json\/|\/v\d+\/|\/rest\/|\/rpc\/|\/graphql/i.test(u)) continue;
      if (/\.(css|png|jpg|gif|ico|svg|woff|ttf|pdf|zip|mp4|mp3)(\?|$)/i.test(u)) continue;
      seen[u] = true;
      try { if (new URL(u).hostname === tabHost) sameDomain.push(u); else crossDomain.push(u); } catch(e) {}
    }
  });
  return sameDomain.slice(0, 10).concat(crossDomain.slice(0, 3));
}



function extractFindingsFromContent(content, url, reqType) {
  var isJson = reqType === 'json' || /\.json(\?|$)/i.test(url);
  var isXml  = reqType === 'xml'  || /\.xml(\?|$)/i.test(url);
  var ctLabel = isJson ? 'json' : isXml ? 'xml' : 'js';
  var patterns = getSecurityPatterns().concat(isJson || isXml ? getWebContentPatterns() : []);
  var findings = [];
  var seen = {};
  var body = content.length > 51200 ? content.substring(0, 51200) : content;
  for (var pi = 0; pi < patterns.length; pi++) {
    var pat = patterns[pi];
    var re = new RegExp(pat.regex.source, pat.regex.flags.indexOf('i') !== -1 ? 'gi' : 'g');
    var match;
    while ((match = re.exec(body)) !== null) {
      var k = pat.name + ':' + match[0].substring(0, 60);
      if (seen[k]) continue;
      seen[k] = true;
      findings.push({
        url: url,
        type: ctLabel,
        source: 'response',
        patternName: '[RSP] ' + pat.name,
        match: match[0].substring(0, 200),
        context: extractContext(body, match.index, 80),
        severity: pat.severity,
        timestamp: new Date().toISOString(),
        contentTypeLabel: ctLabel,
      });
    }
  }
  return findings;
}

async function analyzeDiscoveredEndpoints(endpointUrls, alreadyScannedUrls, progressCallback, abortSignal) {
  var skipped = {};
  (alreadyScannedUrls || []).forEach(function(u) { skipped[u] = true; });
  var toFetch = endpointUrls.filter(function(u) { return !skipped[u]; });
  if (!toFetch.length) return [];
  if (progressCallback) progressCallback(86, 'Endpoints descubiertos: ' + toFetch.length + '. Analizando...', 'endpoints', toFetch.length + ' endpoints');
  var results = [];
  for (var i = 0; i < toFetch.length; i++) {
    if (abortSignal && abortSignal.aborted) break;
    var url = toFetch[i];
    try {
      var resp = await fetchWithTimeout(url, { method: 'GET', signal: abortSignal }, 8000);
      var ct = (resp.headers.get('content-type') || '').toLowerCase();
      var isJson = ct.indexOf('json') !== -1 || /\.json(\?|$)/i.test(url);
      var isXml  = ct.indexOf('xml') !== -1  || /\.xml(\?|$)/i.test(url);
      if (!isJson && !isXml && /\/api\/|\/wp-json\/|\/v\d+\//i.test(url)) isJson = true;
      if (!isJson && !isXml) continue;
      var content = await resp.text();
      if (content.length > 150000) content = content.substring(0, 150000);
      var ctLabel = isXml ? 'xml' : 'json';
      var patterns = getSecurityPatterns().concat(getWebContentPatterns());
      var seen2 = {};
      for (var pi = 0; pi < patterns.length; pi++) {
        var pat = patterns[pi];
        var re = new RegExp(pat.regex.source, pat.regex.flags.indexOf('i') !== -1 ? 'gi' : 'g');
        var match;
        while ((match = re.exec(content)) !== null) {
          var k = pat.name + ':' + match[0].substring(0, 60);
          if (seen2[k]) continue;
          seen2[k] = true;
          results.push({
            url: url, type: ctLabel, source: ctLabel,
            patternName: pat.name,
            match: match[0].substring(0, 200),
            context: extractContext(content, match.index, 80),
            severity: pat.severity,
            timestamp: new Date().toISOString(),
            contentTypeLabel: ctLabel,
          });
        }
      }
    } catch(e) { /* ignorar errores de red */ }
    if (i < toFetch.length - 1) await new Promise(function(r) { setTimeout(r, 400); });
  }
  if (progressCallback && results.length > 0) progressCallback(93, results.length + ' hallazgos en endpoints JSON/XML.', 'endpoints', null);
  return results;
}

// ── Carga de configuración del scan ──────────────────────────────
async function loadScanSettings() {
  var defaults = { aiEnabled: true, aiProvider: 'kimi', aiModel: '', aiApiKeys: [], aiApiKey: '', aiEndpoint: '', aiShowErrors: true, telegramEnabled: false, telegramToken: '', telegramChatId: '', minSeverity: 'info' };
  try {
    var s = await getSettings(Object.keys(defaults));
    var aiApiKeys = (s.aiApiKeys && s.aiApiKeys.length) ? s.aiApiKeys : (s.aiApiKey ? [s.aiApiKey] : []);
    return {
      aiEnabled:      s.aiEnabled !== false,
      aiProvider:     s.aiProvider     || 'kimi',
      aiModel:        s.aiModel        || '',
      aiApiKeys:      aiApiKeys,
      aiApiKey:       aiApiKeys[0]     || '',
      aiEndpoint:     s.aiEndpoint     || '',
      aiShowErrors:   s.aiShowErrors   !== false,
      telegramToken:  s.telegramToken  || '',
      telegramChatId: s.telegramChatId || '',
      minSeverity:    s.minSeverity    || 'info',
    };
  } catch(e) { return defaults; }
}

// ── Fase 1: Headers HTTP ──────────────────────────────────────────
async function scanHttpHeaders(tabUrl, progressCallback) {
  emitDebug('SCAN', 'start', 'Fase HTTP headers → ' + tabUrl);
  if (!tabUrl) return [];
  try {
    var resp = await fetchWithTimeout(tabUrl, { method: 'HEAD' }, 8000);
    var results = analyzeHttpHeaders(resp.headers, tabUrl);
    if (progressCallback && results.length > 0) progressCallback(4, 'Headers HTTP: ' + results.length + ' hallazgo(s).', 'headers', null);
    emitDebug('SCAN', 'ok', 'Fase HTTP headers — ' + (results ? results.length : 0) + ' hallazgo(s)');
    return results;
  } catch(e) { return []; }
}

// ── Fase 2: Scripts JS ────────────────────────────────────────────
async function scanScripts(scripts, tabUrl, settings, progressCallback, abortSignal) {
  emitDebug('SCAN', 'start', 'Fase JS — ' + (scripts ? scripts.length : 0) + ' scripts');
  var findings = [];
  var scriptsScanned = 0;
  var scriptFindingsMap = [];
  var wasAborted = false;
  var total = scripts.length;

  for (var i = 0; i < total; i++) {
    if (abortSignal && abortSignal.aborted) {
      wasAborted = true;
      if (progressCallback) progressCallback(84, 'Detenido en script ' + (i + 1) + '/' + total + '.');
      break;
    }

    var script = scripts[i];
    var pct = Math.min(83, Math.round((i / total) * 78) + 5);
    var scriptName = (script.url ? script.url.split('/').pop().split('?')[0] : 'inline') || 'script';
    if (progressCallback) progressCallback(pct, 'Cargando (' + (i + 1) + '/' + total + '): ' + scriptName, 'scripts', (i + 1) + ' / ' + total);

    var content = '';
    var isFromTarget = script.discovered === 'webpack-chunk' || isScriptFromTargetDomain(script.url, tabUrl);

    // URL filter applies regardless of domain — jquery.min.js is jQuery even when
    // served from the target domain (e.g. WordPress wp-includes/js/)
    if (script.url && isKnownLibraryUrl(script.url)) {
      emitDebug('SCAN', 'start', 'Filtrado: ' + (script.url || 'inline') + ' (biblioteca conocida)');
      continue;
    }

    if (script.type === 'external' && script.url) {
      try {
        var resp = await fetchWithTimeout(script.url, { method: 'GET', signal: abortSignal }, 10000);
        if (resp.ok) content = await resp.text();
      } catch(e) {
        if (e.name === 'AbortError') { wasAborted = true; break; }
        emitDebug('ERROR', 'error', 'Fetch fallido: ' + (script.url || '') + ' (' + (e.message || 'Error') + ')');
      }
    } else if (script.inline && script.content) {
      content = script.content;
    }

    var contentIsLibrary = isKnownLibraryContent(content);
    if (!isFromTarget && contentIsLibrary) continue;

    scriptsScanned++;
    if (progressCallback) progressCallback(pct, 'Patrones (' + (i + 1) + '/' + total + '): ' + scriptName, 'scripts', (i + 1) + ' / ' + total);

    var startIdx = findings.length;
    // Tarea 2: presupuesto de consultas por script (tope 40).
    var presupuestoConsulta = { n: 0 };
    var patterns = getSecurityPatterns();
    for (var j = 0; j < patterns.length; j++) {
      var pat = patterns[j];
      if (contentIsLibrary && isLibraryNoise(pat.name)) continue;
      var re = new RegExp(pat.regex.source, pat.regex.flags.indexOf('i') !== -1 ? 'gi' : 'g');
      var m;
      while ((m = re.exec(content)) !== null) {
        _pushFinding(findings, { url: script.url, type: script.type, patternName: pat.name, match: m[0], context: extractContext(content, m.index, 80), severity: pat.severity, timestamp: new Date().toISOString() }, content, m.index, presupuestoConsulta);
      }
    }
    // Entropy scan — only for strings not already matched by patterns
    if (settings.entropyEnabled === true) {
      var patternMatches = new Set(findings.slice(startIdx).map(function(f) { return f.match; }));
      var entropyCandidates = findHighEntropyStrings(content);
      for (var ei = 0; ei < entropyCandidates.length; ei++) {
        var ec = entropyCandidates[ei];
        if (patternMatches.has(ec.match)) continue;
        _pushFinding(findings, {
          url: script.url,
          type: script.type,
          patternName: 'High Entropy String',
          match: ec.match,
          context: extractContext(content, ec.index, 80),
          severity: 'medium',
          timestamp: new Date().toISOString(),
          metadata: { entropy: ec.entropy.toFixed(2) }
        }, content, ec.index, presupuestoConsulta);
      }
    }
    scriptFindingsMap.push({ script: script, content: content, localFindings: findings.slice(startIdx) });
  }

  emitDebug('SCAN', 'ok', 'Fase JS — ' + (findings ? findings.length : 0) + ' hallazgo(s)');
  return { findings: findings, scriptsScanned: scriptsScanned, scriptFindingsMap: scriptFindingsMap, wasAborted: wasAborted };
}

// ── Fase 2b: chunks lazy de webpack descubiertos desde el runtime ──
var LAZY_CHUNK_ROUNDS = 2;
async function scanLazyChunks(scriptFindingsMap, tabUrl, settings, progressCallback, abortSignal) {
  var result = { findings: [], scriptsScanned: 0, scriptFindingsMap: [], wasAborted: false };
  var accumulated = (scriptFindingsMap || []).slice();
  // scanScripts calcula su pct sobre su propio total; sin clamp la barra retrocede a ~5%
  var lazyProgress = progressCallback ? function(p) {
    var args = Array.prototype.slice.call(arguments);
    args[0] = Math.max(83, p);
    progressCallback.apply(null, args);
  } : null;
  for (var round = 0; round < LAZY_CHUNK_ROUNDS; round++) {
    if (abortSignal && abortSignal.aborted) { result.wasAborted = true; break; }
    var entries = accumulated.map(function(sf) { return { url: sf.script && sf.script.url, content: sf.content }; });
    var urls = discoverWebpackChunks(entries);
    if (!urls || urls.length === 0) break;
    emitDebug('SCAN', 'ok', 'Chunks lazy descubiertos: ' + urls.length);
    var chunkScripts = urls.map(function(u) { return { url: u, type: 'external', inline: false, discovered: 'webpack-chunk' }; });
    var r = await scanScripts(chunkScripts, tabUrl, settings, lazyProgress, abortSignal);
    result.findings = result.findings.concat(r.findings);
    result.scriptsScanned += r.scriptsScanned;
    result.scriptFindingsMap = result.scriptFindingsMap.concat(r.scriptFindingsMap);
    accumulated = accumulated.concat(r.scriptFindingsMap);
    if (r.wasAborted) { result.wasAborted = true; break; }
  }
  return result;
}


// ── Fase 4: HTML ──────────────────────────────────────────────────
async function scanHtml(htmlData, settings, progressCallback) {
  var findings = [];
  var aiErrors = [];
  if (!htmlData || !htmlData.content) return { findings: findings, aiErrors: aiErrors };

  var htmlContent = htmlData.content;
  var htmlUrl = htmlData.url;
  if (progressCallback) progressCallback(84, 'Analizando HTML...', 'html', null);

  var htmlPatterns = getHTMLPatterns();
  for (var hi = 0; hi < htmlPatterns.length; hi++) {
    var hpat = htmlPatterns[hi];
    var hre = new RegExp(hpat.regex.source, hpat.regex.flags.indexOf('i') !== -1 ? 'gi' : 'g');
    var hm;
    while ((hm = hre.exec(htmlContent)) !== null) {
      findings.push({ url: htmlUrl, type: 'html', source: 'html', patternName: hpat.name, match: hm[0].length > 200 ? hm[0].substring(0, 200) + '...' : hm[0], context: extractContext(htmlContent, hm.index, 80), severity: hpat.severity, timestamp: new Date().toISOString() });
    }
  }

  return { findings: findings, aiErrors: aiErrors };
}

// ── Coordinador principal ─────────────────────────────────────────
async function handleAnalyze(request, progressCallback, abortSignal) {
  if (!request.scripts || !Array.isArray(request.scripts)) {
    return { findings: [], scriptsScanned: 0, aiErrors: [] };
  }

  var settings = await loadScanSettings();
  var tabUrl = request.tabUrl;
  var allFindings = [];
  var allAiErrors = [];
  var wasAborted = false;

  if (request.sendTelegram && settings.telegramToken && settings.telegramChatId) {
    sendTelegramText(settings.telegramToken, settings.telegramChatId, 'JS Recon: Iniciando escaneo en ' + tabUrl).catch(function() {});
  }

  if (progressCallback) progressCallback(3, 'Listo para escanear ' + request.scripts.length + ' script(s)...', 'headers', null);

  // Fase 1: Headers HTTP
  var hdrFindings = await scanHttpHeaders(tabUrl, progressCallback);
  allFindings = allFindings.concat(hdrFindings);

  // Fase 2: Scripts JS
  var jsResult = await scanScripts(request.scripts, tabUrl, settings, progressCallback, abortSignal);
  allFindings = allFindings.concat(jsResult.findings);
  wasAborted = jsResult.wasAborted;

  // Fase 2b: chunks lazy de webpack descubiertos desde el runtime
  if (!wasAborted) {
    var lazyResult = await scanLazyChunks(jsResult.scriptFindingsMap, tabUrl, settings, progressCallback, abortSignal);
    allFindings = allFindings.concat(lazyResult.findings);
    jsResult.scriptsScanned += lazyResult.scriptsScanned;
    jsResult.scriptFindingsMap = jsResult.scriptFindingsMap.concat(lazyResult.scriptFindingsMap);
    wasAborted = lazyResult.wasAborted;
  }

  // Fase 3: HTML
  var htmlResult = await scanHtml(request.htmlData, settings, progressCallback);
  allFindings = allFindings.concat(htmlResult.findings);
  allAiErrors = allAiErrors.concat(htmlResult.aiErrors);

  // Fase 5: Endpoints JSON/XML descubiertos
  var scriptUrls = request.scripts.map(function(s) { return s.url || ''; }).filter(Boolean);
  if (!wasAborted) {
    var endpoints = extractEndpointUrlsFromFindings(allFindings, tabUrl);
    if (endpoints.length > 0) {
      var epFindings = await analyzeDiscoveredEndpoints(endpoints, scriptUrls, progressCallback, abortSignal);
      allFindings = allFindings.concat(epFindings);
    }
  }

  var filtered = filterBySeverity(allFindings, settings.minSeverity);
  filtered = deduplicateFindings(filtered);
  if (progressCallback) progressCallback(99, 'Finalizando...');
  return { findings: filtered, scriptsScanned: jsResult.scriptsScanned, scriptUrls: jsResult.scriptFindingsMap.map(function(sf) { return sf.script && sf.script.url ? sf.script.url : ''; }).filter(Boolean), aiErrors: allAiErrors, aborted: wasAborted, shouldSendTelegram: request.sendTelegram };
}

function extractSuggestedTargets(findings, sourceLabel) {
  var TARGET_PATTERNS = /URL|Endpoint|Path|Directory|API Base|Service/i;
  var seen = new Set();
  var targets = [];
  // Descarta valores que empiecen con "/" y parezcan literales regex
  function isRegexLiteral(v) {
    if (v[0] !== '/') return false;
    if (v.indexOf('/^') === 0) return true;
    return v.indexOf('\\') !== -1 || v.indexOf('^') !== -1 || v.indexOf('$') !== -1 || v.indexOf('(?') !== -1;
  }
  findings.forEach(function(f) {
    var raw = (f.match || '').trim();
    if (!raw || raw.length < 4 || raw.length > 300) return;
    if (!TARGET_PATTERNS.test(f.patternName || '') && !(f.source === 'deepia' && (raw[0] === '/' || /^https?:\/\//.test(raw)))) return;
    // Extraer la URL/ruta real del match (no guardar el match crudo)
    var val = null;
    var httpM = raw.match(/https?:\/\/[^\s"'`<>]+/);
    if (httpM) {
      val = httpM[0];
    } else {
      var pathM = raw.match(/["'`](\/[^"'`\s]{1,120})["'`]/);
      if (pathM) {
        val = pathM[1];
      } else if (raw[0] === '/') {
        val = raw;
      }
    }
    if (!val) return;
    if (isRegexLiteral(val)) return;
    if (seen.has(val)) return;
    seen.add(val);
    targets.push({ url: val, source: sourceLabel, patternName: f.patternName || '', severity: f.severity || 'info', addedAt: new Date().toISOString() });
  });
  return targets;
}

function deduplicateFindings(findings) {
  var map = {};
  var order = [];
  for (var i = 0; i < findings.length; i++) {
    var f = findings[i];
    var key = (f.patternName || '') + '\x00' + (f.match || '').replace(/\s+/g, '').substring(0, 100);
    if (map[key]) {
      var src = { url: f.url || '', type: f.type || 'js' };
      var dup = map[key].sources.some(function(s) { return s.url === src.url && s.type === src.type; });
      if (!dup) map[key].sources.push(src);
    } else {
      var merged = Object.assign({}, f);
      merged.sources = [{ url: f.url || '', type: f.type || 'js' }];
      map[key] = merged;
      order.push(key);
    }
  }
  return order.map(function(k) { return map[k]; });
}

// _pushFinding: concentra findings.push y attachConsulta (shared/patterns.js)
// para que cada hallazgo elegible guarde la llamada de red que lo rodea. El
// presupuesto ({ n: 0 }) es por script/contenido escaneado (tope 40). Nunca
// lanza: si la captura falla, el hallazgo queda igual.
function _pushFinding(findings, finding, contenido, indice, presupuesto) {
  findings.push(finding);
  try { attachConsulta(finding, contenido, indice, presupuesto); } catch (e) {}
  return finding;
}

function extractContext(text, idx, radius) {
  // Minificado: pocas newlines en la zona local → radio expandido, colapsar espacios
  var localSlice = text.substring(Math.max(0, idx - 500), Math.min(text.length, idx + 500));
  if ((localSlice.match(/\n/g) || []).length < 5) {
    var ms = Math.max(0, idx - 150);
    var me = Math.min(text.length, idx + 250);
    return text.substring(ms, me).replace(/\s+/g, ' ').trim();
  }

  // Código legible: ventana amplia ajustada a límites de línea completa
  var rawStart = Math.max(0, idx - 300);
  var rawEnd   = Math.min(text.length, idx + 400);

  // Retroceder hasta el inicio de la línea más cercana al rawStart
  var nlBefore = text.lastIndexOf('\n', rawStart);
  var start = (nlBefore >= 0) ? nlBefore + 1 : rawStart;

  // Avanzar hasta el fin de la línea más cercana al rawEnd
  var nlAfter = text.indexOf('\n', rawEnd);
  var end = (nlAfter >= 0) ? nlAfter : rawEnd;

  var result = text.substring(start, end).trim();

  // Si es demasiado largo, centrar en el match
  if (result.length > 600) {
    var relIdx = idx - start;
    var trimS = Math.max(0, relIdx - 250);
    result = (trimS > 0 ? '... ' : '') + result.substring(trimS, trimS + 600).trim();
  }

  return result;
}

function getSettings(keys) {
  return new Promise(function(resolve) {
    chrome.storage.sync.get(keys, function(items) { resolve(items); });
  });
}
