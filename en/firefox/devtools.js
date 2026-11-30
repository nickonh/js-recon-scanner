// devtools.js — Captura requests de red via chrome.devtools.network (compatible Firefox)
// Se ejecuta en el contexto de la DevTools page (solo cuando DevTools está abierto).

var tabId = chrome.devtools.inspectedWindow.tabId;
var sentUrls = [];

function classifyType(url, mimeType) {
  var ml = (mimeType || '').toLowerCase();
  if (ml.indexOf('javascript') !== -1 || /\.m?js(\?|$)/i.test(url)) return 'js';
  if (ml.indexOf('json') !== -1    || /\.json(\?|$)/i.test(url))       return 'json';
  if (ml.indexOf('xml') !== -1     || /\.xml(\?|$)/i.test(url))        return 'xml';
  if (ml.indexOf('text/html') !== -1)                                   return 'html';
  if (/\/api\/|\/v\d+\/|\/graphql|\/rest\/|\/rpc\/|\/ws\//i.test(url)) return 'api';
  if (/\.(css|png|jpg|jpeg|gif|ico|woff2?|ttf|svg|eot|webp|mp4|mp3|pdf)(\?|$)/i.test(url)) return 'skip';
  return 'other';
}

function processEntry(entry) {
  var url = entry.request && entry.request.url;
  if (!url) return;
  if (url.startsWith('data:') || url.startsWith('blob:') || url.startsWith('moz-extension:')) return;
  if (sentUrls.indexOf(url) !== -1) return;

  var status   = (entry.response && entry.response.status) || 0;
  var mimeType = (entry.response && entry.response.content && entry.response.content.mimeType) || '';
  var type     = classifyType(url, mimeType);
  if (type === 'skip') return;

  sentUrls.push(url);

  var initiator     = entry._initiator || {};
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

  if ((type === 'js' || type === 'json' || type === 'xml' || type === 'api') && typeof entry.getContent === 'function') {
    entry.getContent(function(content, encoding) {
      if (content && !encoding && content.length > 10 && content.length <= 51200) {
        browser.runtime.sendMessage({
          action: 'analyzeResponseBody',
          tabId:  tabId,
          req:    { url: url, type: type, responseBody: content },
        }).catch(function() {});
      }
    });
  }

  browser.runtime.sendMessage({
    action: 'networkRequest',
    tabId:  tabId,
    req:    req,
  }).catch(function() {});
}

chrome.devtools.network.getHAR(function(result) {
  var entries = (result && result.entries) || [];
  for (var i = 0; i < entries.length; i++) processEntry(entries[i]);
});

chrome.devtools.network.onRequestFinished.addListener(function(entry) {
  processEntry(entry);
});

chrome.devtools.network.onNavigated.addListener(function() {
  sentUrls = [];
  browser.runtime.sendMessage({ action: 'networkNavigated', tabId: tabId }).catch(function() {});
});
