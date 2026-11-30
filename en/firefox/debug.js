var _buffer = [];
var _port = null;
var _lastTokens = {};   // US-14: último objeto de tokens recibido (para exportar)
var _searchText = '';   // US-14: filtro de búsqueda de texto (en minúsculas)
var _activeFilters = new Set([
  'SCAN','DEEP IA','MANUAL','PKG','BATCH','API','REPORT','EXPORT','CONFIG','STORAGE','ERROR'
]);

var CAT_COLORS = {
  'SCAN':    '#3bb300',
  'DEEP IA': '#f0a500',
  'MANUAL':  '#9966ff',
  'PKG':     '#5599ee',
  'BATCH':   '#00cccc',
  'API':     '#8899bb',
  'REPORT':  '#e6edf3',
  'EXPORT':  '#aabbcc',
  'CONFIG':  '#7d8590',
  'STORAGE': '#4a5060',
  'ERROR':   '#ff6b6b',
};

function escHtml(str) {
  return String(str || '')
    .replace(/&/g,'&amp;').replace(/</g,'&lt;')
    .replace(/>/g,'&gt;').replace(/"/g,'&quot;');
}

function fmtTs(ts) {
  var d = new Date(ts);
  return ('0'+d.getHours()).slice(-2)+':'+('0'+d.getMinutes()).slice(-2)+':'+('0'+d.getSeconds()).slice(-2);
}

function padCat(cat) {
  var s = cat;
  while (s.length < 8) s += ' ';
  return s;
}

function renderEntry(event) {
  var consoleEl = document.getElementById('debug-console');
  if (!consoleEl) return;
  var color = CAT_COLORS[event.category] || '#e6edf3';
  var icon  = event.status === 'ok' ? '✓' : event.status === 'error' ? '✗' : '→';
  var el = document.createElement('div');
  el.className = 'debug-entry';
  el.dataset.cat = event.category;
  el.innerHTML =
    '<span class="debug-ts">[' + fmtTs(event.ts) + ']</span> ' +
    '<span class="debug-cat" style="color:' + color + '">' + escHtml(padCat(event.category)) + '</span>' +
    '<span class="debug-icon">' + icon + '</span> ' +
    (event.extras && event.extras.reqId ? '<span class="debug-reqid">' + escHtml(event.extras.reqId) + '</span> ' : '') +
    '<span class="debug-msg">' + escHtml(event.message) + '</span>';
  consoleEl.appendChild(el);
  consoleEl.scrollTop = consoleEl.scrollHeight;
}

function addEntry(event) {
  _buffer.push(event);
  if (_buffer.length > 200) _buffer.shift();
  renderEntry(event);
  var last = document.querySelector('.debug-entry:last-child');
  if (last) last.style.display = entryMatches(event.category, event.message) ? '' : 'none';
}

function entryMatches(cat, msg) {
  if (!_activeFilters.has(cat)) return false;
  if (_searchText && String(msg || '').toLowerCase().indexOf(_searchText) === -1) return false;
  return true;
}

function applyFilters() {
  var entries = document.querySelectorAll('.debug-entry');
  entries.forEach(function(el) {
    var msg = (el.querySelector('.debug-msg') || {}).textContent || '';
    el.style.display = entryMatches(el.dataset.cat, msg) ? '' : 'none';
  });
}

function updateTokenBar(tokens) {
  _lastTokens = tokens || {};
  var fill    = document.getElementById('debug-token-fill');
  var statN   = document.getElementById('debug-stat-tokens');
  var statC   = document.getElementById('debug-stat-calls');
  var statL   = document.getElementById('debug-stat-last');
  var sent    = document.getElementById('debug-token-sent');
  var recv    = document.getElementById('debug-token-recv');
  if (!statN) return;

  // US-14/BL-11: esto es un REGISTRO sin limite, no un presupuesto que se
  // pueda "agotar". La barra es solo decorativa: escala logaritmica suave
  // que nunca llega a un estado de alarma, solo da una sensacion relativa
  // de actividad (100 tokens ya se ve "algo", 1M se ve "lleno").
  var total = tokens.total || 0;
  var pct = total > 0 ? Math.min(100, Math.round(Math.log10(total + 1) / Math.log10(1000000) * 100)) : 0;
  if (fill) fill.style.width = pct + '%';

  statN.textContent = total >= 1000 ? (total/1000).toFixed(1) + 'k' : String(total);
  statC.textContent = String(tokens.calls || 0);
  sent.textContent  = '↑ ' + (tokens.prompt || 0).toLocaleString();
  recv.textContent  = '↓ ' + (tokens.completion || 0).toLocaleString();

  if (tokens.lastCall && tokens.lastCall.durationMs) {
    statL.textContent = Math.round(tokens.lastCall.durationMs / 1000) + 's';
  }
}

function connectPort() {
  try {
    _port = chrome.runtime.connect({ name: 'debug-panel' });
    _port.onMessage.addListener(function(event) { addEntry(event); });
    _port.onDisconnect.addListener(function() {
      _port = null;
      setTimeout(connectPort, 3000);
    });
  } catch(e) {
    setTimeout(connectPort, 5000);
  }
}

document.addEventListener('DOMContentLoaded', function() {
  // Cargar tokens desde storage
  chrome.storage.local.get(['debugTokens'], function(r) {
    if (r.debugTokens) updateTokenBar(r.debugTokens);
  });

  // Escuchar cambios en storage (tokens)
  chrome.storage.onChanged.addListener(function(changes, area) {
    if (area !== 'local') return;
    if (changes.debugTokens) updateTokenBar(changes.debugTokens.newValue || {});
  });

  // Conectar puerto al background
  connectPort();

  // Chips de filtro
  document.querySelectorAll('.debug-chip').forEach(function(chip) {
    chip.addEventListener('click', function() {
      var cat = chip.dataset.cat;
      if (_activeFilters.has(cat)) {
        _activeFilters.delete(cat);
        chip.classList.remove('active');
      } else {
        _activeFilters.add(cat);
        chip.classList.add('active');
      }
      applyFilters();
    });
  });

  // Botón Limpiar
  document.getElementById('debug-clear').addEventListener('click', function() {
    _buffer = [];
    var consoleEl = document.getElementById('debug-console');
    if (consoleEl) consoleEl.innerHTML = '';
    var reset = { total: 0, prompt: 0, completion: 0, calls: 0, lastCall: null, resetAt: Date.now() };
    chrome.storage.local.set({ debugTokens: reset });
    updateTokenBar(reset);
  });

  // US-14: búsqueda de texto (combina con los chips de categoría)
  var searchEl = document.getElementById('debug-search');
  if (searchEl) searchEl.addEventListener('input', function() {
    _searchText = this.value.toLowerCase();
    applyFilters();
  });

  // US-14: exportar el log a JSON
  var exportEl = document.getElementById('debug-export');
  if (exportEl) exportEl.addEventListener('click', function() {
    var blob = new Blob([JSON.stringify({ generatedAt: new Date().toISOString(), tokens: _lastTokens, events: _buffer }, null, 2)], { type: 'application/json' });
    var url = URL.createObjectURL(blob);
    var a = document.createElement('a');
    a.href = url;
    a.download = 'jsrecon-debug-' + new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19) + '.json';
    a.click();
    setTimeout(function() { URL.revokeObjectURL(url); }, 5000);
  });
});
