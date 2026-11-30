// devtools.js — Captura requests de red via chrome.devtools.network
// Se ejecuta en el contexto de la DevTools page (solo cuando DevTools está abierto).

var tabId = chrome.devtools.inspectedWindow.tabId;
var sentUrls = [];  // dedup local para no duplicar getHAR + onRequestFinished

function classifyType(url, mimeType) {
  var ml = (mimeType || '').toLowerCase();
  if (ml.indexOf('javascript') !== -1 || /\.m?js(\?|$)/i.test(url)) return 'js';
  if (ml.indexOf('json') !== -1    || /\.json(\?|$)/i.test(url))       return 'json';
  if (ml.indexOf('xml') !== -1     || /\.xml(\?|$)/i.test(url))        return 'xml';
  if (ml.indexOf('text/html') !== -1)                                   return 'html';
  // Heurísticas de API
  if (/\/api\/|\/v\d+\/|\/graphql|\/rest\/|\/rpc\/|\/ws\//i.test(url)) return 'api';
  // Descartar recursos estáticos no interesantes
  if (/\.(css|png|jpg|jpeg|gif|ico|woff2?|ttf|svg|eot|webp|mp4|mp3|pdf)(\?|$)/i.test(url)) return 'skip';
  return 'other';
}

function processEntry(entry) {
  var url = entry.request && entry.request.url;
  if (!url) return;
  if (url.startsWith('data:') || url.startsWith('blob:') || url.startsWith('chrome-extension:')) return;
  if (sentUrls.indexOf(url) !== -1) return;

  var status   = (entry.response && entry.response.status) || 0;
  var mimeType = (entry.response && entry.response.content && entry.response.content.mimeType) || '';
  var type     = classifyType(url, mimeType);
  if (type === 'skip') return;

  sentUrls.push(url);

  // Extraer info del initiator
  var initiator    = entry._initiator || {};
  var initiatorType = initiator.type || 'other';
  var initiatorUrl  = '';
  if (initiator.stack && initiator.stack.callFrames && initiator.stack.callFrames.length > 0) {
    initiatorUrl = initiator.stack.callFrames[0].url || '';
  } else if (initiator.url) {
    initiatorUrl = initiator.url;
  }

  var req = {
    url:           url,
    status:        status,
    type:          type,
    initiatorType: initiatorType,
    initiatorUrl:  initiatorUrl,
  };

  // Para tipos analizables, capturar el body y enviarlo al background para análisis
  if ((type === 'js' || type === 'json' || type === 'xml' || type === 'api') && typeof entry.getContent === 'function') {
    entry.getContent(function(content, encoding) {
      // Solo texto plano, máx 50KB — ignorar binario/base64
      if (content && !encoding && content.length > 10 && content.length <= 51200) {
        chrome.runtime.sendMessage({
          action: 'analyzeResponseBody',
          tabId:  tabId,
          req:    { url: url, type: type, responseBody: content },
        }, function() { if (chrome.runtime.lastError) {} });
      }
    });
  }

  chrome.runtime.sendMessage({
    action: 'networkRequest',
    tabId:  tabId,
    req:    req,
  }, function() { if (chrome.runtime.lastError) { /* service worker dormido — ignorar */ } });
}

// 1. Cargar historial existente de la página actual
chrome.devtools.network.getHAR(function(result) {
  var entries = (result && result.entries) || [];
  for (var i = 0; i < entries.length; i++) processEntry(entries[i]);
});

// 2. Escuchar nuevas requests en tiempo real
chrome.devtools.network.onRequestFinished.addListener(function(entry) {
  processEntry(entry);
});

// 3. Limpiar datos al navegar a otra página
chrome.devtools.network.onNavigated.addListener(function() {
  sentUrls = [];
  chrome.runtime.sendMessage({ action: 'networkNavigated', tabId: tabId },
    function() { if (chrome.runtime.lastError) { /* ignorar */ } });
});
