document.addEventListener('DOMContentLoaded', () => {
  var _secretVerifyEnabled = false;
  const btnScan = document.getElementById('btn-scan');
  const btnDownload = document.getElementById('btn-download');
  const btnExportJson = document.getElementById('btn-export-json');
  const btnReportQuick = document.getElementById('btn-report-quick');
  const chkTelegram = document.getElementById('chk-telegram');
  const statusEl = document.getElementById('status');
  const progressBar   = document.getElementById('progress-bar');
  const progressFill  = document.getElementById('progress-fill');
  const progressStages = document.getElementById('progress-stages');
  const progressDetail = document.getElementById('progress-detail');
  const emptyNoScan   = document.getElementById('empty-no-scan');
  const emptyClean    = document.getElementById('empty-clean');
  const emptyFiltered = document.getElementById('empty-filtered');
  const emptyError    = document.getElementById('empty-error');
  const resultsSection = document.getElementById('results-section');
  const findingsList = document.getElementById('findings-list');
  const aiErrorsList = document.getElementById('ai-errors-list');
  const statScripts = document.getElementById('stat-scripts');
  const statFindings = document.getElementById('stat-findings');
  const statCritical = document.getElementById('stat-critical');
  const severityFilters = document.querySelectorAll('.severity-filters .filter-btn');
  const scanSourceUrl = document.getElementById('scan-source-url');
  const btnStop = document.getElementById('btn-stop');
  const validationPanel = document.getElementById('validation-panel');
  const validationItems = document.getElementById('validation-items');
  const typeTabs = document.getElementById('type-tabs');

  // Multi-session DOM refs
  const msUrlInput    = document.getElementById('ms-url-input');
  const msLaunchBtn   = document.getElementById('ms-launch-btn');
  const msLaunchError = document.getElementById('ms-launch-error');
  const msSessionList = document.getElementById('ms-session-list');
  const msClearBtn    = document.getElementById('ms-clear-btn');

  let currentFindings    = [];
  let currentScriptUrls  = [];
  let manualSessions     = [];
  const MAX_MANUAL_SESSIONS_RUNNING = 3;
  let msCurrentMode = 'both';
  let activeSeverities = new Set(['critical', 'high', 'medium', 'low']);
  let activeTypeTab    = 'all';
  // Toggle "Ocultar terceros": preferencia de VISTA (storage.sync.hideThirdParty, ON por defecto).
  // Nunca borra ni filtra currentFindings/scanState en origen: solo la lista, los tiles y el estado.
  var hideThirdParty = true;
  // Ultimo escaneo pintado por showCompleteUI (para repintar la linea de estado al alternar el toggle).
  var lastCompleteState = null;
  // Identidad (tabUrl|finishedAt) del ultimo escaneo pintado por showCompleteUI:
  // los re-render del mismo escaneo (Deep IA persistiendo por chunk) no resetean la vista.
  let lastCompleteScanKey = null;
  let lastPaintedDropped = 0;

  var patternSuggestions = [];
  var activeMainTab = 'scan';
  var scriptListEl = document.getElementById('script-list');
  var iaTabContent = document.getElementById('ia-tab-content');

  var MAX_DEEP_IA = 3;
  // Estado Deep IA DERIVADO de storage.local.deepIaJobs (applyDeepIaJobs): el
  // background persiste el ciclo de vida de cada job, asi sobrevive al cierre del popup.
  var deepIARunning   = new Set(); // URLs con job 'running'
  var deepIADone      = new Set(); // URLs con job 'done'
  var deepIAResults   = {};        // url -> { text, error } : resultado inline (sobrevive re-renders, TEST 83)
  // Cola masiva "Analizar todo con IA": su estado vive en storage.local.deepIaBulk (background).
  var deepIaBulk      = {};        // {status, total, finished, queued, startedAt} o {}
  var deepIaJobsMap   = {};        // deepIaJobs derivado (running huerfano -> interrupted)
  var deepIaJsUrls    = [];        // URLs del grupo JS de la lista de scripts
  var deepIaTabUrl    = '';        // URL del objetivo del escaneo mostrado

  var MAX_PKG_IA = 3;
  var pkgRunning = 0;
  var pkgQueue = []; // {url, findings, resultEl, btnEl}

  // Pinta el boton completo desde el estado derivado (idempotente: tambien
  // restablece el estado por defecto, p.ej. tras cancelled/error/interrupted).
  function applyDeepIAButtonState(btn, url) {
    btn.classList.remove('btn-deep-ia-running');
    btn.classList.remove('btn-deep-ia-used');
    if (deepIADone.has(url)) {
      btn.dataset.deepIaState = 'used';
      btn.disabled = true;
      btn.classList.add('btn-deep-ia-used');
      btn.textContent = 'Usado ✓';
      btn.title = '';
    } else if (deepIARunning.has(url)) {
      btn.dataset.deepIaState = 'running';
      btn.disabled = false;
      btn.classList.add('btn-deep-ia-running');
      btn.textContent = 'Analizando... (cancelar)';
      btn.title = 'Click para cancelar el análisis';
    } else if (deepIaBulk && deepIaBulk.status === 'running' && (deepIaBulk.queued || []).indexOf(url) !== -1) {
      btn.dataset.deepIaState = 'queued';
      btn.disabled = true;
      btn.textContent = 'En cola...';
      btn.title = '';
    } else {
      var queueFull = deepIARunning.size >= MAX_DEEP_IA;
      btn.dataset.deepIaState = '';
      btn.textContent = 'Deep IA ▸';
      btn.disabled = queueFull;
      btn.title = queueFull ? 'Cola llena — máx. ' + MAX_DEEP_IA + ' en curso' : '';
    }
  }

  // Repinta en el sitio (sin re-render de la lista) todos los botones Deep IA y
  // sus resultados inline desde el estado derivado.
  function updateDeepIAButtons() {
    document.querySelectorAll('.btn-deep-ia[data-url]').forEach(function(btn) {
      var url = btn.dataset.url;
      applyDeepIAButtonState(btn, url);
      var rEl = resolveDeepIAResultEl(url, null);
      if (!rEl) return;
      var res = deepIAResults[url];
      if (res) {
        rEl.style.display = 'block';
        rEl.className = 'deep-ia-result' + (res.error ? ' error' : '');
        rEl.textContent = res.text;
      } else {
        rEl.style.display = 'none';
        rEl.className = 'deep-ia-result';
        rEl.textContent = '';
      }
    });
  }

  // Un job 'running' sin progreso en este tiempo quedo huerfano (service worker
  // muerto; recoverDeepIaJobs solo corre cuando el background vuelve a arrancar).
  // Supera lo que puede tardar un chunk sin progreso: 270s + rateLimit (<=3.5s) + 270s del
  // reintento compacto (~544s), asi un chunk lento o reintentado no se marca como muerto.
  var DEEP_IA_STALE_MS = 10 * 60 * 1000;

  // Texto inline de un job Deep IA persistido (funcion pura).
  function deepIaJobText(job) {
    var j = job || {};
    if (j.status === 'running') {
      var total = j.chunksTotal || 0;
      return { text: 'Consultando IA...' + (total ? ' (' + (j.chunksAnalyzed || 0) + '/' + total + ' partes)' : ''), error: false };
    }
    if (j.status === 'done') {
      var n = j.newCount || 0;
      var sug = j.suggestionCount || 0;
      var summary =
        n + ' hallazgo(s) nuevo(s) encontrado(s)' +
        (sug > 0 ? ' - ' + sug + ' sugerencia(s) de patrones acumuladas' : '') +
        (n === 0 ? '\nNo se encontraron hallazgos adicionales.' : '') +
        (j.partial ? ' (parcial)' : '');
      return { text: summary, error: false };
    }
    if (j.status === 'cancelled') return { text: 'Analisis cancelado.', error: false };
    // error / interrupted
    return { text: aiErrorMessage(j.errorType, j.error, j.provider), error: true };
  }

  // Deriva deepIARunning/deepIADone/deepIAResults de storage.local.deepIaJobs y
  // repinta. Unica fuente del estado Deep IA (loadStateFromStorage + onChanged).
  function applyDeepIaJobs(jobs) {
    deepIARunning.clear();
    deepIADone.clear();
    deepIAResults = {};
    deepIaJobsMap = {};
    var now = Date.now();
    Object.keys(jobs || {}).forEach(function(url) {
      var job = jobs[url];
      if (!job) return;
      if (job.status === 'running' && typeof job.updatedAt === 'number' && now - job.updatedAt > DEEP_IA_STALE_MS) {
        job = Object.assign({}, job, {
          status: 'interrupted', errorType: '',
          error: 'Analisis interrumpido (el navegador suspendio la extension). Reintenta.',
        });
      }
      if (job.status === 'running') deepIARunning.add(url);
      else if (job.status === 'done') deepIADone.add(url);
      deepIaJobsMap[url] = job;
      deepIAResults[url] = deepIaJobText(job);
    });
    updateDeepIAButtons();
    paintDeepIaBulkButton();
  }

  // Dominio registrable por heuristica: ultimas 2 etiquetas, o 3 bajo sufijos de
  // segundo nivel tipo gob.cl / co.uk (sin esto, todo *.gob.cl seria "del dominio").
  function registrableDomain(host) {
    var h = String(host || '').toLowerCase();
    // IPs y localhost no tienen dominio registrable: se compara el host completo.
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(h) || h.indexOf(':') !== -1 || h === 'localhost') return h;
    var parts = h.split('.').filter(Boolean);
    if (parts.length <= 2) return parts.join('.');
    var tld = parts[parts.length - 1];
    var sld = parts[parts.length - 2];
    if (tld.length === 2 && /^(com|gob|gov|co|org|net|edu|ac)$/.test(sld)) return parts.slice(-3).join('.');
    return parts.slice(-2).join('.');
  }

  function isFirstPartyUrl(url, tabUrl) {
    try {
      return registrableDomain(new URL(url).hostname) === registrableDomain(new URL(tabUrl).hostname);
    } catch (e) {
      return false;
    }
  }

  // Scripts que "Analizar todo con IA" lanzaria: del dominio del objetivo, sin
  // job done/running y fuera de la cola. Los fallidos/cancelados vuelven a entrar.
  function deepIaBulkPending(scriptUrls, tabUrl, jobs, queued) {
    var inQueue = {};
    (queued || []).forEach(function(u) { inQueue[u] = true; });
    return (scriptUrls || []).filter(function(u) {
      var j = jobs && jobs[u];
      if (j && (j.status === 'done' || j.status === 'running')) return false;
      if (inQueue[u]) return false;
      return isFirstPartyUrl(u, tabUrl);
    });
  }

  function deepIaBulkButtonState(bulk, pendingCount) {
    if (bulk && bulk.status === 'running') {
      return { text: 'Analizando ' + (bulk.finished || 0) + '/' + (bulk.total || 0) + '... (cancelar todo)', disabled: false, running: true };
    }
    return { text: 'Analizar todo con IA (' + pendingCount + ')', disabled: pendingCount === 0, running: false };
  }

  function paintDeepIaBulkButton() {
    var b = document.getElementById('btn-deep-ia-all');
    if (!b) return;
    var pending = deepIaBulkPending(deepIaJsUrls, deepIaTabUrl, deepIaJobsMap, deepIaBulk.queued || []);
    var st = deepIaBulkButtonState(deepIaBulk, pending.length);
    b.textContent = st.text;
    b.disabled = st.disabled;
    b.dataset.bulkRunning = st.running ? '1' : '';
  }

  function applyDeepIaBulk(bulk) {
    deepIaBulk = bulk || {};
    updateDeepIAButtons();
    paintDeepIaBulkButton();
  }

  // Si el background no confirma (sin respuesta, o start con bulk_running), el boton
  // quedo deshabilitado de forma optimista: se repinta desde el estado real.
  function resyncDeepIaBulk() {
    chrome.storage.local.get('deepIaBulk', function(r) { applyDeepIaBulk((r && r.deepIaBulk) || {}); });
  }

  function onDeepIaBulkClick(btn) {
    var onReply = function(resp) {
      if (chrome.runtime.lastError || !resp || resp.success === false) resyncDeepIaBulk();
    };
    if (deepIaBulk && deepIaBulk.status === 'running') {
      btn.disabled = true;
      chrome.runtime.sendMessage({ action: 'deepIaBulkStop' }, onReply);
      return;
    }
    var pending = deepIaBulkPending(deepIaJsUrls, deepIaTabUrl, deepIaJobsMap, deepIaBulk.queued || []);
    if (!pending.length) return;
    withAIConsent(function() {
      btn.disabled = true;
      chrome.runtime.sendMessage({ action: 'deepIaBulkStart', scriptUrls: pending }, onReply);
    });
  }

  // Re-localiza el .deep-ia-result VIVO de un script por data-url. El callback de
  // Deep IA captura un resultEl que puede quedar detached si la lista se
  // re-renderiza (cambio de pestana/escaneo); esto devuelve el nodo actual en el
  // DOM (o el fallback capturado si no hay boton vivo). Ver TEST 83.
  function resolveDeepIAResultEl(scriptUrl, fallbackEl) {
    var b = document.querySelector('.btn-deep-ia[data-url="' + scriptUrl.replace(/"/g, '\\"') + '"]');
    if (b) {
      var row = b.closest ? b.closest('.script-list-row') : (b.parentElement || null);
      var live = row ? row.querySelector('.deep-ia-result') : null;
      if (live) return live;
    }
    return fallbackEl || null;
  }

  function switchMainTab(tab) {
    activeMainTab = tab;
    var scanPanel   = document.getElementById('tab-scan');
    var manualPanel = document.getElementById('tab-manual');
    var iaPanel     = document.getElementById('tab-ia');
    document.querySelectorAll('.popup-tab-btn').forEach(function(btn) {
      const isActive = btn.dataset.tab === tab;
      btn.classList.toggle('active', isActive);
      btn.setAttribute('aria-selected', isActive ? 'true' : 'false');
      btn.setAttribute('tabindex', isActive ? '0' : '-1');
    });
    scanPanel.style.display   = (tab === 'scan')   ? '' : 'none';
    manualPanel.style.display = (tab === 'manual') ? '' : 'none';
    iaPanel.style.display     = (tab === 'ia')     ? '' : 'none';
    if (tab === 'ia') renderIaTab();
  }

  document.querySelectorAll('.popup-tab-btn').forEach(function(btn) {
    btn.addEventListener('click', function() {
      if (btn.dataset.tab === 'debug') {
        if (typeof chrome.sidePanel !== 'undefined' && chrome.sidePanel.open) {
          chrome.tabs.query({ active: true, currentWindow: true }, function(tabs) {
            var winId = tabs[0] && tabs[0].windowId;
            if (winId) chrome.sidePanel.open({ windowId: winId });
          });
        } else if (typeof browser !== 'undefined' && browser.windows) {
          browser.windows.create({
            url: chrome.runtime.getURL('debug.html'),
            type: 'popup',
            width: 420,
            height: 600,
          });
        }
        return;
      }
      switchMainTab(btn.dataset.tab);
    });
  });

  // Keyboard navigation for tab bar (arrow keys, Home, End)
  (function () {
    var tabBtnsAll = Array.from(document.querySelectorAll('.popup-tab-btn'));
    tabBtnsAll.forEach(function (btn) {
      btn.setAttribute('tabindex', btn.classList.contains('active') ? '0' : '-1');
      btn.addEventListener('keydown', function (e) {
        var idx = tabBtnsAll.indexOf(e.currentTarget);
        var next = -1;
        if (e.key === 'ArrowRight') next = (idx + 1) % tabBtnsAll.length;
        else if (e.key === 'ArrowLeft') next = (idx - 1 + tabBtnsAll.length) % tabBtnsAll.length;
        else if (e.key === 'Home') next = 0;
        else if (e.key === 'End') next = tabBtnsAll.length - 1;
        if (next >= 0) {
          e.preventDefault();
          tabBtnsAll[next].focus();
          tabBtnsAll[next].click();
        }
      });
    });
  })();

  function aiErrorMessage(errorType, error, provider) {
    switch (errorType) {
      case 'MISSING_API_KEY':         return 'Configura una API Key en Opciones para usar esta función.';
      case 'MISSING_CUSTOM_ENDPOINT': return 'Configura el endpoint custom en Opciones.';
      case 'RATE_LIMIT':              return 'Límite de peticiones en ' + (provider || 'el proveedor') + '. Espera unos segundos.';
      case 'HTTP_429':                return 'Rate limit en ' + (provider || 'el proveedor') + '. Espera unos segundos.';
      case 'HTTP_402':                return 'Tokens agotados en ' + (provider || 'el proveedor') + '. Revisa tu plan en Opciones.';
      case 'TIMEOUT':                 return 'Timeout: el proveedor tardó demasiado. Intenta de nuevo.';
      case 'NETWORK_ERROR':           return 'No se pudo conectar con el proveedor. Verifica tu conexión.';
      case 'EMPTY_RESPONSE':          return 'El proveedor devolvió una respuesta vacía. Intenta de nuevo.';
      default:                        return error || 'Error desconocido.';
    }
  }

  function setStatus(text) { statusEl.textContent = text; }
  function setProgress(percent) { progressFill.style.width = percent + '%'; }

  function clearResults() {
    findingsList.innerHTML = '';
    aiErrorsList.innerHTML = '';
    aiErrorsList.classList.add('hidden');
    statScripts.textContent = '0';
    statFindings.textContent = '0';
    statCritical.textContent = '0';
  }

  function renderFindings() {
    findingsList.innerHTML = '';
    var allFindings = currentFindings.concat(getManualFindings());
    paintThirdPartyCount(allFindings);
    var allVisible = visibleFindings(allFindings);
    var bySeverity = allVisible.filter(function(f) { return activeSeverities.has(f.severity || 'info'); });
    // Rebuild type tabs
    if (typeTabs) {
      if (bySeverity.length > 0) {
        var tabsHtml = buildTypeTabs(bySeverity, activeTypeTab);
        if (tabsHtml) {
          typeTabs.innerHTML = tabsHtml;
          typeTabs.style.display = 'flex';
          typeTabs.querySelectorAll('.type-tab').forEach(function(btn) {
            btn.addEventListener('click', function() {
              activeTypeTab = btn.dataset.type;
              renderFindings();
            });
          });
        } else {
          typeTabs.style.display = 'none';
        }
      } else {
        typeTabs.style.display = 'none';
      }
    }
    // Filter by type tab
    var filtered = activeTypeTab === 'all'
      ? bySeverity
      : bySeverity.filter(function(f) { return getTypeTab(f) === activeTypeTab; });
    if (filtered.length > 0) {
      filtered.forEach(function(f) { addFindingItem(f); });
    } else {
      findingsList.innerHTML = '<div style="padding:12px; text-align:center; opacity:0.6;">' + (allVisible.length ? 'Ningun hallazgo coincide con los filtros activos.' : (allFindings.length ? 'Todos los hallazgos son URLs de terceros ocultas.' : 'No se encontraron hallazgos.')) + '</div>';
    }
  }

  function escapeHtml(text) {
    return String(text == null ? '' : text)
      .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  }

  function safeSeverity(s) {
    var v = typeof s === 'string' ? s.toLowerCase() : '';
    return (v === 'critical' || v === 'high' || v === 'medium' || v === 'low' || v === 'info') ? v : 'info';
  }

  function maxSeverityFromFindings(findings) {
    var SORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
    var best = 'info';
    for (var i = 0; i < findings.length; i++) {
      var sev = findings[i].severity || 'info';
      var sevV  = sev  in SORDER ? SORDER[sev]  : 4;
      var bestV = best in SORDER ? SORDER[best] : 4;
      if (sevV < bestV) best = sev;
    }
    return best;
  }

  function isSafeUrl(url) {
    return typeof isTrustedRefUrl === 'function' && isTrustedRefUrl(String(url || '').trim());
  }

  function adaptIaVerdict(v) {
    if (!v) return null;
    if (v.correlationResult || v.riskAndAttackVector) return v;
    return {
      correlationResult: (v.correlations || []).join(' '),
      correlationReferences: [],
      riskAndAttackVector: v.riskSummary || '',
      riskReferences: [],
    };
  }

  // Limpieza IA opt-in antes de exportar (ajuste aiCleanBeforeReport).
  // next(cleaned, info): cleaned=false/info=null si la opcion esta apagada o la limpieza fallo
  // (en ese caso se exporta SIN limpiar, nunca se bloquea la exportacion).
  var cleanFailedNotice = '';
  var aiCleanInProgress = false;
  function maybeCleanBeforeReport(next) {
    // Re-entrada: un segundo clic de exportar mientras limpia se ignora (no lanza otra corrida).
    if (aiCleanInProgress) { setStatus('Limpieza IA en curso...'); return; }
    aiCleanInProgress = true;
    var finished = false;
    function finish(cleaned, info) {
      if (finished) return;
      finished = true;
      aiCleanInProgress = false;
      next(cleaned, info);
    }
    cleanFailedNotice = '';
    chrome.storage.sync.get(['aiCleanBeforeReport'], function(s) {
      if (!s || s.aiCleanBeforeReport !== true) { finish(false, null); return; }
      function fail(reason) {
        cleanFailedNotice = 'Limpieza IA fallo: ' + reason + '. Exportado SIN limpiar.';
        setStatus(cleanFailedNotice);
        finish(false, null);
      }
      withAIConsent(function() {
        setStatus('Limpiando hallazgos con IA...');
        chrome.runtime.sendMessage({ action: 'cleanFindingsWithAI' }, function(resp) {
          if (chrome.runtime.lastError) { fail(chrome.runtime.lastError.message || 'sin respuesta'); return; }
          if (!resp || resp.success !== true) { fail((resp && (resp.error || resp.errorType)) || 'sin respuesta'); return; }
          var info = { rejected: resp.rejected || 0, partial: resp.partial === true };
          // next SIEMPRE una sola vez: tras la recarga, o ya si la recarga lanza.
          try {
            loadStateFromStorage(function() { finish(true, info); });
          } catch (e) {
            finish(true, info);
          }
        });
      }, function() { fail('consentimiento IA denegado'); });
    });
  }

  function gatherReportData(reportType, callback, opts) {
    var excludeRejected = !!(opts && opts.excludeRejected);
    var removedByClean = 0;
    var hiddenThirdParty = 0;
    function keepForExport(list) {
      return list.filter(function(f) {
        // Primero el toggle: un tercero oculto cuenta en hiddenThirdParty aunque la IA lo rechazara.
        if (isHiddenThirdParty(f)) { hiddenThirdParty++; return false; }
        if (excludeRejected && isAutoRejected(f)) { removedByClean++; return false; }
        return true;
      });
    }
    function pushTarget(targets, target, rawFindings) {
      // Un grupo que queda vacio solo por el toggle no aporta nada, salvo su correlacion IA (reporte full).
      if (target.findings.length === 0 && !target.iaVerdict && rawFindings.some(isHiddenThirdParty)) return;
      targets.push(target);
    }
    chrome.storage.local.get(['scanState', 'iaVerdicts', 'manualSessions', 'suggestedTargets'], function(result) {
      var iaVerdicts = result.iaVerdicts || {};
      var scanState  = result.scanState  || {};
      var sessions   = result.manualSessions || [];
      var SORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
      var targets = [];

      // 1. Escaneo activo
      if (currentFindings.length > 0) {
        var scanByUrl = groupFindingsByUrl(currentFindings);
        Object.keys(scanByUrl).forEach(function(url) {
          var findings = scanByUrl[url];
          var iv = reportType === 'full' || reportType === 'redteam' ? adaptIaVerdict(iaVerdicts[url] || null) : null;
          pushTarget(targets, { url: url, origin: 'scan', findings: keepForExport(findings), iaVerdict: iv }, findings);
        });
        var inlineFindings = keepForExport(currentFindings.filter(function(f) { return !f.url; }));
        if (inlineFindings.length > 0) {
          targets.push({ url: scanState.tabUrl || 'inline script', origin: 'scan', findings: inlineFindings, iaVerdict: null });
        }
      }

      // 2. Sesiones manuales completas
      sessions.forEach(function(session) {
        if (session.status === 'complete' && session.findings && session.findings.length > 0) {
          var manualByUrl = groupFindingsByUrl(session.findings);
          Object.keys(manualByUrl).forEach(function(url) {
            var findings = manualByUrl[url];
            var iv = reportType === 'full' || reportType === 'redteam' ? adaptIaVerdict(iaVerdicts[url] || null) : null;
            pushTarget(targets, { url: url, origin: 'manual', findings: keepForExport(findings), iaVerdict: iv }, findings);
          });
        }
      });

      // Stats globales
      var allF = targets.reduce(function(acc, t) { return acc.concat(t.findings); }, []);
      var stats = { total: 0, critical: 0, high: 0, medium: 0, low: 0, info: 0, scriptsScanned: scanState.scriptsScanned || 0 };
      allF.forEach(function(f) {
        if (isAutoRejected(f)) return;
        stats.total++;
        var sev = f.severity || 'info';
        if (stats.hasOwnProperty(sev)) stats[sev]++;
      });

      // Risk global
      var globalRisk = 'info';
      allF.forEach(function(f) {
        if (isAutoRejected(f)) return;
        var sev = f.severity || 'info';
        var sevV  = sev        in SORDER ? SORDER[sev]        : 4;
        var bestV = globalRisk in SORDER ? SORDER[globalRisk] : 4;
        if (sevV < bestV) globalRisk = sev;
      });

      var reportData = {
        reportType: reportType,
        generatedAt: new Date().toISOString(),
        targets: targets,
        globalStats: stats,
        globalRisk: globalRisk,
        suggestedTargets: result.suggestedTargets || [],
        hiddenThirdParty: hiddenThirdParty,
        tabUrl: scanState.tabUrl || (typeof deepIaTabUrl !== 'undefined' ? deepIaTabUrl : '') || '',
      };
      // Cobertura de la IA: scripts propios del escaneo con job de Deep IA terminado.
      var covUrls = (typeof deepIaJsUrls !== 'undefined' && deepIaJsUrls) ? deepIaJsUrls : [];
      if (covUrls.length > 0) {
        var ownUrls = covUrls.filter(function(u) { return isFirstPartyUrl(u, deepIaTabUrl); });
        reportData.iaCoverage = {
          total: ownUrls.length,
          analyzed: ownUrls.filter(function(u) { var j = deepIaJobsMap[u]; return !!(j && j.status === 'done'); }).length,
        };
      }
      if (excludeRejected) reportData.cleanedByAI = { removed: removedByClean, partial: !!(opts && opts.partial) };
      callback(reportData);
    });
  }

  function exportReport(reportType) {
    maybeCleanBeforeReport(function(cleaned, info) {
      doExportReport(reportType, cleaned ? { excludeRejected: true, partial: !!(info && info.partial) } : undefined);
    });
  }

  // ── BL-13: utilidades de descarga reusadas por el reporte general y por
  // el reporte/JSON scopeado a una sola sesion de escaner manual ──────────
  function downloadBlob(blob, filename) {
    var url = URL.createObjectURL(blob);
    var a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(function() { URL.revokeObjectURL(url); }, 15000);
  }

  // JSON del reporte GENERAL: a diferencia de btnExportJson (solo currentFindings),
  // este incluye tambien los hallazgos de las sesiones de escaner manual completas.
  function exportAllFindingsAsJSON() {
    var combined = currentFindings.concat(getManualFindings());
    if (!combined.length) { setStatus('Nada que exportar.'); return; }
    maybeCleanBeforeReport(function(cleaned) {
      var exp = buildExportList(combined, cleaned);
      if (exp.list.length === 0 && exp.hiddenThirdParty > 0) {
        setStatus('Nada que exportar: todo son URLs de terceros ocultas');
        return;
      }
      var gen = generateJSON(exp.list, { hiddenThirdParty: exp.hiddenThirdParty });
      downloadBlob(gen.blob, 'js-recon-' + Date.now() + '.json');
      setStatus('JSON general exportado (incluye escaneo manual).');
    });
  }

  // reportData minimo para generateReport(), con un unico target: la sesion de escaner manual.
  function buildSessionReportData(session, findings) {
    var SORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
    var stats = { total: 0, critical: 0, high: 0, medium: 0, low: 0, info: 0, scriptsScanned: 1 };
    var globalRisk = 'info';
    findings.forEach(function(f) {
      stats.total++;
      var sev = f.severity || 'info';
      if (stats.hasOwnProperty(sev)) stats[sev]++;
      var sevV  = sev        in SORDER ? SORDER[sev]        : 4;
      var bestV = globalRisk in SORDER ? SORDER[globalRisk] : 4;
      if (sevV < bestV) globalRisk = sev;
    });
    return {
      reportType: 'quick',
      generatedAt: new Date().toISOString(),
      targets: [{ url: session.url, origin: 'manual', findings: findings, iaVerdict: null }],
      globalStats: stats,
      globalRisk: globalRisk,
    };
  }

  // Reporte/JSON de UNA sola sesion de escaner manual (no se mezcla con el resto del escaneo).
  function exportSessionReport(session, findings, format) {
    var ts = new Date().toISOString().replace(/[:.]/g, '-').substring(0, 16);
    var fname = (session.url.split('/').pop().split('?')[0] || 'escaneo').replace(/[^\w.-]/g, '_').substring(0, 40) || 'escaneo';
    if (format === 'json') {
      var gen = generateJSON(findings, {});
      downloadBlob(gen.blob, 'js-recon-' + fname + '-' + ts + '.json');
      setStatus('JSON del escaneo exportado.');
      return;
    }
    var data = buildSessionReportData(session, findings);
    var html = generateReport(data);
    var blob = new Blob([html], { type: 'text/html;charset=utf-8' });
    downloadBlob(blob, 'js-recon-' + fname + '-' + ts + '.html');
    try {
      var blobUrl = URL.createObjectURL(blob);
      chrome.tabs.create({ url: blobUrl }, function() { if (chrome.runtime.lastError) { /* Firefox: solo descarga */ } });
      setTimeout(function() { URL.revokeObjectURL(blobUrl); }, 15000);
    } catch (e) { /* fallback silencioso */ }
    setStatus('Reporte HTML del escaneo generado.');
  }

  function doExportReport(reportType, opts) {
    sendDebug('REPORT', 'start', 'Generando reporte...');
    gatherReportData(reportType, function(data) {
      var exportable = data.targets.reduce(function(n, t) { return n + t.findings.length; }, 0);
      var hasIa = data.targets.some(function(t) { return !!t.iaVerdict; });
      if (exportable === 0 && !hasIa && data.hiddenThirdParty > 0) {
        setStatus('Nada que exportar: todo son URLs de terceros ocultas');
        return;
      }
      var html    = generateReport(data);
      var blob    = new Blob([html], { type: 'text/html;charset=utf-8' });
      var blobUrl = URL.createObjectURL(blob);
      var ts      = new Date().toISOString().replace(/[:.]/g, '-').substring(0, 16);

      // 1. Descarga
      var a = document.createElement('a');
      a.href = blobUrl;
      a.download = 'js-recon-report-' + ts + '.html';
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      sendDebug('REPORT', 'ok', 'Reporte generado y descargado');
      if (data.hiddenThirdParty > 0) setStatus((cleanFailedNotice || 'Reporte generado.') + hiddenThirdPartyNote(data.hiddenThirdParty));

      // 2. Abrir en nueva pestaña (con fallback silencioso para Firefox)
      try {
        chrome.tabs.create({ url: blobUrl }, function() {
          if (chrome.runtime.lastError) { /* Firefox blob URL fallback — solo descarga */ }
        });
      } catch(e) { /* fallback silencioso */ }

      setTimeout(function() { URL.revokeObjectURL(blobUrl); }, 15000);
    }, opts);
  }

  function groupFindingsByUrl(findings) {
    var byUrl = {};
    findings.forEach(function(f) {
      if (!f.url) return;
      if (!byUrl[f.url]) byUrl[f.url] = [];
      byUrl[f.url].push(f);
    });
    return byUrl;
  }

  function getManualFindings() {
    var out = [];
    manualSessions.forEach(function(s) {
      if (s.status === 'complete' && s.findings && s.findings.length) {
        s.findings.forEach(function(f) {
          out.push(Object.assign({}, f, { _manualOrigin: true }));
        });
      }
    });
    return out;
  }

  function getSessionBorderClass(session) {
    if (session.status === 'running') return 'running';
    if (session.status === 'error') return 'error';
    if (session.status === 'interrupted') return 'interrupted';
    if (session.status === 'complete') return 'complete-' + maxSeverityFromFindings((session.findings || []).filter(function(f) { return !isAutoRejected(f); }));
    return '';
  }

  function buildSessionStatusBadge(session) {
    if (session.status === 'running')
      return '<span class="ms-status-badge running">&#x27F3; Analizando...</span>';
    if (session.status === 'error')
      return '<span class="ms-status-badge error">&#x2717; Error</span>';
    if (session.status === 'interrupted')
      return '<span class="ms-status-badge interrupted">&#x26A0; Interrupted</span>';
    if (session.status === 'complete') {
      var realFindings = (session.findings || []).filter(function(f) { return !isAutoRejected(f); });
      var maxSev = maxSeverityFromFindings(realFindings);
      var count  = realFindings.length;
      return '<span class="ms-status-badge complete-' + maxSev + '">&#x2713; ' + maxSev.toUpperCase() + ' &middot; ' + count + ' findings</span>';
    }
    return '';
  }

  function renderManualTab() {
    chrome.storage.local.get('suggestedTargets', function(r) {
      var targets = r.suggestedTargets || [];
      var sugSection = document.getElementById('suggested-targets-section');
      if (!sugSection) return;
      if (targets.length === 0) { sugSection.style.display = 'none'; return; }
      sugSection.style.display = 'block';
      var list = sugSection.querySelector('.suggested-targets-list');
      if (!list) return;
      list.innerHTML = '';
      targets.forEach(function(t) {
        var item = document.createElement('div');
        item.className = 'suggested-target-item';
        item.innerHTML =
          '<span class="sug-url" title="' + escapeHtml(t.url) + '">' + escapeHtml(t.url.substring(0, 60)) + '</span>' +
          '<span class="sug-badge sug-src-' + escapeHtml(t.source) + '">' + escapeHtml(t.source) + '</span>' +
          '<button class="sug-scan-btn" data-url="' + escapeHtml(t.url) + '">Escanear &#x25B8;</button>';
        item.querySelector('.sug-scan-btn').addEventListener('click', function() {
          var urlInput = document.getElementById('ms-url-input');
          if (urlInput) { urlInput.value = t.url; urlInput.dispatchEvent(new Event('input')); }
          var tab = document.querySelector('[data-tab="manual"]');
          if (tab) tab.click();
          var scanBtn = document.getElementById('ms-launch-btn');
          if (scanBtn && !scanBtn.disabled) scanBtn.click();
        });
        list.appendChild(item);
      });
      var clearBtn = sugSection.querySelector('.sug-clear-btn');
      if (clearBtn) {
        clearBtn.onclick = function() {
          chrome.storage.local.remove('suggestedTargets', function() {
            sugSection.style.display = 'none';
            list.innerHTML = '';
          });
        };
      }
    });
    if (!msSessionList) return;
    var hasDone = manualSessions.some(function(s) {
      return s.status === 'complete' || s.status === 'error' || s.status === 'interrupted';
    });
    if (msClearBtn) msClearBtn.style.display = hasDone ? 'block' : 'none';
    msSessionList.innerHTML = '';
    if (manualSessions.length === 0) {
      msSessionList.innerHTML = '<div class="ms-empty">Sin sesiones. Ingresa una URL y pulsa + Lanzar.</div>';
      return;
    }
    manualSessions.slice().reverse().forEach(function(session) {
      var card = document.createElement('div');
      card.className = 'ms-session-card ' + getSessionBorderClass(session);
      card.dataset.sessionId = session.id;
      var fname = (session.url.split('/').pop().split('?')[0] || '').substring(0, 35) || session.url.substring(0, 35);
      var host  = session.url.replace(/^https?:\/\//, '').substring(0, 50);
      var modeTxt = session.mode === 'both' ? 'Regex+IA' : session.mode === 'regex' ? 'Regex' : 'IA';
      var realFindings = (session.findings || []).filter(function(f) { return !isAutoRejected(f); });
      var canExpand = session.status === 'complete' && realFindings.length > 0;
      var actionsHtml = session.status === 'running'
        ? '<button class="btn-ms-action danger" data-action="stop">Detener</button>'
        : (canExpand ? '<button class="btn-ms-action" data-action="toggle" title="Ver hallazgos">&#x25BE;</button>' : '') +
          (canExpand ? '<button class="btn-ms-action" data-action="export-menu" title="Agregar al reporte o exportar este escaneo">&#x1F4C4;</button>' : '') +
          '<button class="btn-ms-action" data-action="rerun" title="Relanzar">&#x21BA;</button>' +
          '<button class="btn-ms-action danger" data-action="delete" title="Eliminar">&#x2715;</button>';
      card.innerHTML =
        '<div class="ms-card-header">' +
          '<div class="ms-card-meta">' +
            '<span class="ms-mode-badge">' + escapeHtml(modeTxt) + '</span>' +
            buildSessionStatusBadge(session) +
          '</div>' +
          '<div class="ms-card-actions">' + actionsHtml + '</div>' +
        '</div>' +
        '<div class="ms-card-url" title="' + escapeHtml(session.url) + '">' + escapeHtml(fname) + '</div>' +
        '<div class="ms-card-sub">' + escapeHtml(host) + '</div>' +
        (session.status === 'running'
          ? '<div class="ms-progress-bar"><div class="ms-progress-fill progress-fill indeterminate"></div></div>'
          : '') +
        (session.error ? '<div class="ms-card-error">' + escapeHtml(session.error) + '</div>' : '') +
        (session.aiTruncated
          ? '<div class="ms-card-error">Análisis IA incompleto: ' + (session.aiChunksAnalyzed || 0) + '/' + (session.aiChunksTotal || 0) + ' iteraciones</div>'
          : (session.aiChunksTotal > 1
              ? '<div class="ms-card-sub">IA: ' + session.aiChunksTotal + ' iteraciones para el JS completo</div>'
              : '')) +
        (canExpand
          ? '<div class="ms-card-export-menu hidden">' +
              '<div class="ms-card-export-group">' +
                '<div class="ms-card-export-label">Reporte general (incluye todo el escaneo)</div>' +
                '<button class="btn-ms-export" data-export="general-html">HTML</button>' +
                '<button class="btn-ms-export" data-export="general-json">JSON</button>' +
              '</div>' +
              '<div class="ms-card-export-group">' +
                '<div class="ms-card-export-label">Solo este escaneo</div>' +
                '<button class="btn-ms-export" data-export="session-html">HTML</button>' +
                '<button class="btn-ms-export" data-export="session-json">JSON</button>' +
              '</div>' +
            '</div>'
          : '') +
        (canExpand ? '<div class="ms-card-nested hidden"></div>' : '');
      card.querySelectorAll('[data-action]').forEach(function(btn) {
        btn.addEventListener('click', function() {
          var act = btn.dataset.action;
          if (act === 'stop')   handleStopSession(session.id);
          if (act === 'rerun')  handleRerunSession(session);
          if (act === 'delete') handleDeleteSession(session.id);
          if (act === 'toggle') {
            var nested = card.querySelector('.ms-card-nested');
            if (!nested) return;
            var open = !nested.classList.contains('hidden');
            if (open) {
              nested.classList.add('hidden');
              nested.innerHTML = '';
              btn.innerHTML = '&#x25BE;';
            } else {
              nested.classList.remove('hidden');
              btn.innerHTML = '&#x25B4;';
              realFindings.slice().sort(function(a, b) {
                var SORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
                var aV = a.severity in SORDER ? SORDER[a.severity] : 4;
                var bV = b.severity in SORDER ? SORDER[b.severity] : 4;
                return aV - bV;
              }).forEach(function(f) { addFindingItem(f, nested); });
            }
          }
          if (act === 'export-menu') {
            var menu = card.querySelector('.ms-card-export-menu');
            if (!menu) return;
            menu.classList.toggle('hidden');
          }
        });
      });
      card.querySelectorAll('[data-export]').forEach(function(btn) {
        btn.addEventListener('click', function() {
          var kind = btn.dataset.export;
          if (kind === 'general-html') { exportReport('quick'); }
          else if (kind === 'general-json') { exportAllFindingsAsJSON(); }
          else if (kind === 'session-html') { exportSessionReport(session, realFindings, 'html'); }
          else if (kind === 'session-json') { exportSessionReport(session, realFindings, 'json'); }
          var menu = card.querySelector('.ms-card-export-menu');
          if (menu) menu.classList.add('hidden');
        });
      });
      msSessionList.appendChild(card);
    });
  }

  function handleStopSession(sessionId) {
    chrome.runtime.sendMessage({ action: 'stopManualSession', sessionId: sessionId });
  }

  function handleDeleteSession(sessionId) {
    chrome.storage.local.get('manualSessions', function(r) {
      var sessions = (r.manualSessions || []).filter(function(s) { return s.id !== sessionId; });
      chrome.storage.local.set({ manualSessions: sessions });
    });
  }

  function handleRerunSession(session) {
    handleDeleteSession(session.id);
    setTimeout(function() {
      var sessionId = 'ms_' + Date.now();
      var newSession = {
        id: sessionId, url: session.url, status: 'running', mode: session.mode || 'both',
        startedAt: new Date().toISOString(), finishedAt: null,
        findings: [], error: null, scriptsScanned: 0, scriptUrls: [],
      };
      chrome.storage.local.get('manualSessions', function(r) {
        var sessions = (r.manualSessions || []).concat([newSession]);
        chrome.storage.local.set({ manualSessions: sessions }, function() {
          chrome.runtime.sendMessage({
            action: 'launchManualSession',
            sessionId: sessionId, url: session.url, mode: session.mode || 'both',
          });
        });
      });
    }, 100);
  }

  function getTypeTab(f) {
    if (f.source === 'header' || f.type === 'header') return 'http';
    // Deduplicated findings: use first source type
    var t = (f.sources && f.sources[0] ? f.sources[0].type : null) || f.contentTypeLabel || f.type || '';
    if (t === 'html' || f.source === 'html') return 'html';
    if (t === 'json') return 'json';
    if (t === 'xml') return 'xml';
    return 'js';
  }

  function buildTypeTabs(findings, active, onClickFn) {
    var order = [
      { key: 'all',  label: 'Todos' },
      { key: 'js',   label: 'JS'    },
      { key: 'html', label: 'HTML'  },
      { key: 'json', label: 'JSON'  },
      { key: 'xml',  label: 'XML'   },
      { key: 'http', label: 'HTTP'  },
    ];
    var counts = { all: findings.length };
    findings.forEach(function(f) {
      var t = getTypeTab(f);
      counts[t] = (counts[t] || 0) + 1;
    });
    var visible = order.filter(function(t) { return t.key === 'all' || counts[t.key]; });
    if (visible.length <= 1) return ''; // only "Todos" means all same type — no tabs needed
    return visible.map(function(t) {
      return '<button class="type-tab' + (active === t.key ? ' active' : '') + '" data-type="' + t.key + '">' +
        t.label + '<span class="type-tab-count"> ' + (counts[t.key] || 0) + '</span></button>';
    }).join('');
  }

  function addFindingItem(finding, container) {
    container = container || findingsList;
    const el = document.createElement('div');
    var _sev = safeSeverity(finding.severity);
    el.className = 'findings-item ' + _sev;
    var _sl = {js:'JS',html:'HTML',header:'HTTP',json:'JSON',xml:'XML',response:'RSP'};
    var sources = finding.sources && finding.sources.length ? finding.sources : [{ url: finding.url || '', type: finding.type || 'js' }];
    var _st = sources[0].type || 'js';
    var headerBadge = sources.length > 1
      ? `<span class="findings-item-source source-multi">${sources.length} fuentes</span>`
      : `<span class="findings-item-source source-${_st}">${_sl[_st]||_st.toUpperCase()}</span>`;
    var sourcesHtml = sources.map(function(s) {
      var t = s.type || 'js';
      return `<span class="findings-item-source source-${t}">${_sl[t]||t.toUpperCase()}</span> <span class="finding-src-url">${escapeHtml(s.url || '')}</span>`;
    }).join('<br>');
    var manualBadge = finding._manualOrigin
      ? '<span class="ia-pkg-origin ia-badge-manual">MANUAL</span>'
      : '';
    var discoveryBadge;
    if (finding.source === 'deepia') {
      discoveryBadge = '<span class="badge-discovery badge-discovery-ia">IA</span>';
    } else if (finding.aiEnriched) {
      discoveryBadge = '<span class="badge-discovery badge-discovery-ia-enriched">IA ✦</span>';
    } else if (finding.patternName === 'High Entropy String') {
      var ebits = (finding.metadata && finding.metadata.entropy) ? ' ' + finding.metadata.entropy + 'b' : '';
      discoveryBadge = '<span class="badge-discovery badge-discovery-entropy">ShannonΣ' + escapeHtml(ebits) + '</span>';
    } else {
      discoveryBadge = '<span class="badge-discovery badge-discovery-regex">REGEX</span>';
    }
    var _fp = isAutoRejected(finding);
    var fpBadge = _fp ? '<span class="badge-fp-ia" title="Descartado por IA como falso positivo">FP &middot; IA</span>' : '';
    // Texto fijo (no se interpola nada de finding.consulta): el tooltip es una constante.
    var openBadge = isPosibleEndpointAbierto(finding)
      ? '<span class="badge-open-endpoint" title="Sugerencia: no se ve credencial en esta llamada. Hay que validarlo manualmente: puede estar protegido por cookie, red o servidor.">posible endpoint abierto</span>'
      : '';
    if (_fp) el.classList.add('findings-item--fp');
    el.innerHTML = `
      <div class="findings-item-header">
        <span>${escapeHtml(finding.patternName || 'Unknown')}</span>
        <div class="findings-item-badges">
          ${manualBadge}
          ${fpBadge}
          ${openBadge}
          ${discoveryBadge}
          ${headerBadge}
          ${finding.severity ? `<span class="findings-item-severity severity-${_sev}">${_sev.toUpperCase()}</span>` : ''}
        </div>
      </div>
      <div class="findings-item-url">${sourcesHtml}</div>
      <div class="findings-item-context">${escapeHtml(finding.context || '')}</div>
      ${finding.aiNote ? '<div class="findings-item-ainote">IA: ' + escapeHtml(finding.aiNote) + '</div>' : ''}
    `;
    // Render aiVerdict (veredicto del modo 'both')
    if (finding.aiVerdict) {
      var verdictEl = document.createElement('div');
      verdictEl.className = 'findings-item-verdict';
      if (typeof finding.aiVerdict === 'string') {
        verdictEl.textContent = finding.aiVerdict;
      } else {
        var vHtml = '';
        if (finding.aiVerdict.isFalsePositive) {
          vHtml += '<span class="verdict-label">Descartado por IA: </span>' + escapeHtml(finding.aiVerdict.falsePositiveReason || 'Falso positivo') + '<br>';
        }
        if (finding.aiVerdict.description) {
          vHtml += '<span class="verdict-label">Qué es: </span>' + escapeHtml(finding.aiVerdict.description);
          if (finding.aiVerdict.attackVector) {
            vHtml += '<br><span class="verdict-label">Vector: </span>' + escapeHtml(finding.aiVerdict.attackVector);
          }
          var vRefs = (Array.isArray(finding.aiVerdict.references) ? finding.aiVerdict.references : []).filter(function(r) { return r && isSafeUrl(r.url); });
          if (vRefs.length) {
            vHtml += '<div class="ia-refs">' + vRefs.map(function(r) {
              return '<a class="ia-ref" href="' + escapeHtml(r.url) + '" target="_blank" rel="noopener noreferrer">' + escapeHtml(r.label || r.url) + ' ↗</a>';
            }).join('') + '</div>';
          }
        }
        if (vHtml) verdictEl.innerHTML = vHtml;
      }
      el.appendChild(verdictEl);
    }

    // Render referencias de findings Deep IA (source:'deepia')
    if (finding.source === 'deepia' && Array.isArray(finding.references) && finding.references.length) {
      var diaRefs = finding.references.filter(function(r) { return r && isSafeUrl(r.url); });
      if (diaRefs.length) {
        var refsEl = document.createElement('div');
        refsEl.className = 'ia-refs';
        refsEl.innerHTML = diaRefs.map(function(r) {
          return '<a class="ia-ref" href="' + escapeHtml(r.url) + '" target="_blank" rel="noopener noreferrer">' + escapeHtml(r.label || r.url) + ' ↗</a>';
        }).join('');
        el.appendChild(refsEl);
      }
    }

    // Secret verification button (opt-in)
    if (_secretVerifyEnabled && typeof hasValidator === 'function' && hasValidator(finding)) {
      var verifyBtn = document.createElement('button');
      verifyBtn.className = 'btn-verify-secret';
      verifyBtn.textContent = '\uD83D\uDD0D Verificar';
      verifyBtn.title = 'Verificar si este secreto está activo contra el servicio real';
      verifyBtn.addEventListener('click', async function() {
        verifyBtn.disabled = true;
        verifyBtn.textContent = 'Verificando...';
        try {
          var result = await verifySecret(finding);
          if (!result) { verifyBtn.textContent = 'Sin validator'; return; }
          if (result.verified) {
            el.setAttribute('data-verified', 'true');
            verifyBtn.textContent = '\u26A0\uFE0F ACTIVO' + (result.info ? ': ' + result.info : '');
            verifyBtn.className = 'btn-verify-secret verified-active';
          } else {
            el.setAttribute('data-verified', 'false');
            verifyBtn.textContent = '\u2713 Inactivo' + (result.reason ? ': ' + result.reason : '');
            verifyBtn.className = 'btn-verify-secret verified-inactive';
          }
        } catch (e) {
          verifyBtn.textContent = 'Error: ' + e.message;
          verifyBtn.disabled = false;
        }
      });
      el.appendChild(verifyBtn);
    }

    container.appendChild(el);
    if (container === findingsList) findingsList.scrollTop = findingsList.scrollHeight;
  }

  // ── Task 5.3: renderAIError — structured error card ───────────────
  function renderAIError(errorType, providerName, container) {
    var messages = {
      MISSING_API_KEY: 'No hay API Key configurada para ' + (providerName || 'el proveedor'),
      NETWORK_ERROR:   'No se pudo conectar con ' + (providerName || 'el proveedor') + '. Verifica tu conexión.',
      RATE_LIMIT:      'Límite de peticiones alcanzado en ' + (providerName || 'el proveedor') + '. Espera unos segundos.',
      CONTEXT_LIMIT:   'El contenido excede el límite de contexto del modelo.',
      INVALID_KEY:     'La API Key de ' + (providerName || 'el proveedor') + ' no es válida.',
      TIMEOUT:         'El proveedor tardó demasiado en responder. Intenta de nuevo.',
    };
    var msg = messages[errorType] || 'Error de IA: ' + errorType;

    var card = document.createElement('div');
    card.className = 'ai-error-card';
    card.setAttribute('role', 'alert');
    card.setAttribute('data-error-type', errorType);

    var iconEl = document.createElement('div');
    iconEl.className = 'ai-error-icon';
    iconEl.textContent = '⚠️';

    var bodyEl = document.createElement('div');
    bodyEl.className = 'ai-error-body';

    var msgEl = document.createElement('div');
    msgEl.className = 'ai-error-msg';
    msgEl.textContent = msg;
    bodyEl.appendChild(msgEl);

    // Action button (not shown for CONTEXT_LIMIT)
    var actionLabel = null;
    var actionHandler = null;
    switch (errorType) {
      case 'MISSING_API_KEY':
      case 'RATE_LIMIT':
      case 'INVALID_KEY':
        actionLabel = 'Configurar API Key';
        actionHandler = function() {
          chrome.runtime.openOptionsPage ? chrome.runtime.openOptionsPage() : window.open('options.html');
        };
        break;
      case 'NETWORK_ERROR':
      case 'TIMEOUT':
        actionLabel = 'Reintentar';
        actionHandler = function() {
          chrome.tabs.query({ active: true, currentWindow: true }, function(tabs) {
            var url = tabs[0] && tabs[0].url;
            if (url) chrome.runtime.sendMessage({ action: 'analyzeUrl', url: url }, function() {});
          });
        };
        break;
      // CONTEXT_LIMIT: no action button (informational only)
    }

    if (actionLabel) {
      var actionBtn = document.createElement('button');
      actionBtn.className = 'ai-error-action-btn';
      actionBtn.textContent = actionLabel;
      actionBtn.addEventListener('click', actionHandler);
      bodyEl.appendChild(actionBtn);
    }

    var dismissBtn = document.createElement('button');
    dismissBtn.className = 'ai-error-dismiss';
    dismissBtn.setAttribute('aria-label', 'Cerrar error');
    dismissBtn.textContent = '✕';
    dismissBtn.addEventListener('click', function() {
      card.remove();
      if (container && container.children.length === 0) {
        container.classList.add('hidden');
      }
    });

    card.appendChild(iconEl);
    card.appendChild(bodyEl);
    card.appendChild(dismissBtn);

    if (container) {
      container.classList.remove('hidden');
      container.appendChild(card);
    }
    return card;
  }

  function addAIError(error) {
    // Use renderAIError for structured card rendering
    var knownCardTypes = ['MISSING_API_KEY', 'NETWORK_ERROR', 'RATE_LIMIT', 'CONTEXT_LIMIT', 'INVALID_KEY', 'TIMEOUT'];
    if (knownCardTypes.indexOf(error.errorType) !== -1) {
      renderAIError(error.errorType, error.provider, aiErrorsList);
      return;
    }

    aiErrorsList.classList.remove('hidden');
    const el = document.createElement('div');
    el.className = 'ai-error-item';

    let errorTypeLabel = '';
    let errorTypeClass = '';
    switch (error.errorType) {
      case 'RATE_LIMIT':
        errorTypeLabel = 'RATE LIMIT';
        errorTypeClass = 'error-rate-limit';
        break;
      case 'MISSING_API_KEY':
        errorTypeLabel = 'FALTA API KEY';
        errorTypeClass = 'error-missing-key';
        break;
      case 'AUTH_ERROR':
      case 'HTTP_401':
      case 'HTTP_403':
        errorTypeLabel = 'AUTENTICACION';
        errorTypeClass = 'error-auth';
        break;
      case 'NETWORK_ERROR':
      case 'HTTP_502':
      case 'HTTP_503':
      case 'HTTP_504':
        errorTypeLabel = 'RED';
        errorTypeClass = 'error-network';
        break;
      case 'TIMEOUT':
        errorTypeLabel = 'TIMEOUT';
        errorTypeClass = 'error-timeout';
        break;
      default:
        errorTypeLabel = 'ERROR IA';
        errorTypeClass = 'error-generic';
    }

    // Build action buttons based on error type
    var actions = [];
    switch (error.errorType) {
      case 'MISSING_API_KEY':
      case 'MISSING_CUSTOM_ENDPOINT':
        actions.push({ label: '&#9881; Configurar API Key', cls: 'ai-error-btn--primary', action: 'options' });
        break;
      case 'AUTH_ERROR':
      case 'HTTP_401':
      case 'HTTP_403':
        actions.push({ label: '&#9881; Verificar API Key', cls: 'ai-error-btn--primary', action: 'options' });
        break;
      case 'HTTP_402':
        actions.push({ label: '&#x1F4B3; Ver plan', cls: 'ai-error-btn--primary', action: 'options' });
        break;
      case 'RATE_LIMIT':
      case 'HTTP_429':
      case 'TIMEOUT':
      case 'NETWORK_ERROR':
      case 'HTTP_502':
      case 'HTTP_503':
      case 'HTTP_504':
      case 'EMPTY_RESPONSE':
        actions.push({ label: '&#x21BB; Reintentar', cls: 'ai-error-btn--primary', action: 'retry', url: error.url });
        break;
      default:
        actions.push({ label: '&#x21BB; Reintentar', cls: '', action: 'retry', url: error.url });
    }

    var actionsHtml = '';
    if (actions.length > 0) {
      actionsHtml = '<div class="ai-error-actions">';
      actions.forEach(function(a) {
        actionsHtml += '<button class="ai-error-btn ' + a.cls + '" data-action="' + a.action + '" data-url="' + escapeHtml(a.url || '') + '">' + a.label + '</button>';
      });
      actionsHtml += '</div>';
    }

    el.innerHTML = `
      <div class="ai-error-header">
        <span class="ai-error-type ${errorTypeClass}">${errorTypeLabel}</span>
        <span class="ai-error-provider">${escapeHtml(error.provider || 'IA')}</span>
      </div>
      <div class="ai-error-message">${escapeHtml(error.error || 'Error desconocido')}</div>
      <div class="ai-error-url">${escapeHtml(error.url || '')}</div>
      ${actionsHtml}
    `;

    // Wire up action buttons
    el.querySelectorAll('.ai-error-btn').forEach(function(btn) {
      btn.addEventListener('click', function() {
        var act = btn.getAttribute('data-action');
        if (act === 'options') {
          chrome.runtime.openOptionsPage ? chrome.runtime.openOptionsPage() : window.open('options.html');
        } else if (act === 'retry') {
          // Re-trigger IA analysis for this URL
          var url = btn.getAttribute('data-url');
          if (url) {
            chrome.runtime.sendMessage({ action: 'analyzeUrl', url: url }, function() {});
          }
        }
      });
    });

    aiErrorsList.appendChild(el);
    aiErrorsList.scrollTop = aiErrorsList.scrollHeight;
  }

  function isAutoRejected(f) {
    return !!(f && f.aiVerdict && typeof f.aiVerdict === 'object' && f.aiVerdict.isFalsePositive === true);
  }

  // Predicado unico del toggle "Ocultar terceros" (patron de isAutoRejected): solo === true.
  function isHiddenThirdParty(f) {
    return hideThirdParty === true && !!f && f.thirdParty === true;
  }

  function visibleFindings(findings) {
    return (findings || []).filter(function(f) { return !isHiddenThirdParty(f); });
  }

  // Sugerencia de "posible endpoint abierto": solo cuando la consulta capturada es un
  // objeto con autenticacion 'ninguna-visible'. No es veredicto: se valida a mano.
  function isPosibleEndpointAbierto(finding) {
    var c = finding && finding.consulta;
    return !!c && typeof c === 'object' && !Array.isArray(c) && c.autenticacion === 'ninguna-visible';
  }

  // Cuenta sobre lo visible (respeta "Ocultar terceros") y sin los rechazados por IA.
  function countPosiblesAbiertos(findings) {
    var n = 0;
    visibleFindings(findings).forEach(function(f) {
      if (isPosibleEndpointAbierto(f) && !isAutoRejected(f)) n++;
    });
    return n;
  }

  // Lista a exportar (CSV/JSON): quita los terceros ocultos por el toggle (se comprueba primero,
  // asi coincide con lo que mostraba la casilla) y, con limpieza IA, los auto-rechazados.
  // currentFindings no se muta: devuelve una lista nueva.
  function buildExportList(findings, cleaned) {
    var list = [];
    var hiddenThirdParty = 0;
    (Array.isArray(findings) ? findings : []).forEach(function(f) {
      if (isHiddenThirdParty(f)) { hiddenThirdParty++; return; }
      if (cleaned && isAutoRejected(f)) return;
      list.push(f);
    });
    return { list: list, hiddenThirdParty: hiddenThirdParty };
  }

  function hiddenThirdPartyNote(n) {
    return n > 0 ? ' (' + n + ' URL(s) de terceros ocultas)' : '';
  }

  // Cuantos hallazgos de terceros hay en el escaneo (independiente del toggle: el contador
  // sigue mostrando cuantos existen aunque la casilla este apagada).
  function countHiddenThirdParty(findings) {
    return (findings || []).filter(function(f) { return !!f && f.thirdParty === true; }).length;
  }

  // Dominios de terceros mas frecuentes (para el tooltip): el hunter detecta un dominio
  // hermano de su objetivo escondido entre los terceros.
  function topThirdPartyHosts(findings, limit) {
    var counts = {};
    (findings || []).forEach(function(f) {
      if (!f || f.thirdParty !== true) return;
      var raw = String(f.match || '').replace(/^["'\x60]+|["'\x60]+$/g, '');
      var host;
      try { host = new URL(raw).hostname; } catch (e) { return; }
      if (!host) return;
      counts[host] = (counts[host] || 0) + 1;
    });
    return Object.keys(counts)
      .map(function(h) { return { host: h, count: counts[h] }; })
      .sort(function(a, b) { return b.count - a.count || (a.host < b.host ? -1 : 1); })
      .slice(0, limit || 5);
  }

  // Contador y tooltip de la casilla; se repinta en cada renderFindings.
  function paintThirdPartyCount(findings) {
    var n = countHiddenThirdParty(findings);
    var countEl = document.getElementById('third-party-count');
    if (countEl) countEl.textContent = '(' + n + ')';
    var lbl = document.getElementById('lbl-hide-third-party');
    if (lbl) {
      var top = topThirdPartyHosts(findings, 5);
      lbl.title = top.length
        ? 'URLs de terceros (analytics, ads, CDN). Dominios mas frecuentes: ' + top.map(function(t) { return t.host + ' (' + t.count + ')'; }).join(', ')
        : 'Oculta las URLs de servicios de terceros (analytics, ads, CDN)';
    }
  }

  // Texto de la linea de estado de un escaneo terminado; cuenta solo lo visible.
  function completeStatusText(state) {
    var all = (state && state.findings) || [];
    var shown = visibleFindings(all).length;
    var dropped = Number(state && state.findingsDropped) || 0;
    var capNote = dropped > 0 ? ' Tope de hallazgos alcanzado: ' + dropped + ' de Deep IA sin guardar.' : '';
    var abiertos = countPosiblesAbiertos(all);
    var openNote = abiertos > 0 ? ' ' + abiertos + ' posible(s) endpoint(s) abierto(s) para validar.' : '';
    if (state && state.aborted) return 'Detenido. ' + shown + ' hallazgo(s) (parcial).' + capNote + openNote;
    if (all.length === 0) return 'Escaneo completo \u2014 sin hallazgos.' + capNote;
    return 'Completo. ' + shown + ' hallazgo(s).' + capNote + openNote;
  }

  // Repinta la linea de estado de un escaneo terminado: siempre si es nuevo; si no, solo
  // cuando cambio findingsDropped (Deep IA) y el texto actual sigue siendo de completo/detenido.
  function completeRepaintNeeded(isNewScan, dropped, lastDropped, statusText) {
    if (isNewScan) return true;
    return dropped !== lastDropped && /^(Completo\.|Detenido\.|Escaneo completo)/.test(statusText || '');
  }

  // Rango de severidad para ordenar (critical primero); desconocida -> info. 0 es valido.
  function sevRank(sev) {
    var order = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
    var key = sev || 'info';
    return Object.prototype.hasOwnProperty.call(order, key) ? order[key] : 4;
  }

  // Carga la preferencia (ON salvo que se haya guardado false explicitamente).
  function loadHideThirdPartyPref(cb) {
    chrome.storage.sync.get(['hideThirdParty'], function(items) {
      hideThirdParty = !(items && items.hideThirdParty === false);
      if (cb) cb();
    });
  }

  // Repinta lista, tiles, estado y contador tras alternar el toggle (no toca los datos).
  function applyThirdPartyToggle() {
    var combined = currentFindings.concat(getManualFindings());
    updateStats(parseInt(statScripts.textContent) || 0, combined);
    renderFindings();
    renderScriptList(currentScriptUrls);
    if (lastCompleteState && /^(Completo\.|Detenido\.|Escaneo completo)/.test(statusEl.textContent)) {
      setStatus(completeStatusText(lastCompleteState));
    }
  }

  function updateStats(scriptsCount, findings) {
    var real = (findings || []).filter(function(f) { return !isAutoRejected(f) && !isHiddenThirdParty(f); });
    statScripts.textContent = String(scriptsCount);
    statFindings.textContent = String(real.length);
    statCritical.textContent = String(real.filter(function(f) { return f.severity === 'critical'; }).length);
  }


  // ── Consentimiento IA ────────────────────────────────────────────
  var _consentCallback = null;

  var _consentDenyCallback = null;

  function withAIConsent(callback, onDeny) {
    hasAIConsent(function(given) {
      if (given) { callback(); return; }
      // Poblar nombre del proveedor en el modal
      chrome.storage.sync.get(['aiProvider', 'secretVerifyEnabled'], function(s) {
        _secretVerifyEnabled = s.secretVerifyEnabled === true;
        var providerNames = {
          kimi: 'Kimi (Moonshot AI) — servidores en Singapur',
          nvidia: 'NVIDIA NIM — servidores en EE.UU.',
          openai: 'OpenAI — servidores en EE.UU.',
          anthropic: 'Anthropic (Claude) — servidores en EE.UU.',
          groq: 'Groq — servidores en EE.UU.',
          localserver: 'Servidor Local (FCC) — tu propia máquina',
          local: 'Local (Ollama/LM Studio) — tu propia máquina',
          custom: 'Proveedor personalizado',
        };
        var prov = s.aiProvider || 'kimi';
        var provInfo = document.getElementById('consent-provider-info');
        if (provInfo) provInfo.textContent = providerNames[prov] || prov;
        var modal = document.getElementById('ai-consent-modal');
        if (modal) { modal.style.display = 'flex'; }
        _consentCallback = callback;
        _consentDenyCallback = onDeny || null;
      });
    });
  }

  var _consentModal = document.getElementById('ai-consent-modal');
  var _btnAccept = document.getElementById('consent-accept');
  var _btnReject = document.getElementById('consent-reject');
  var _privacyLink = document.getElementById('consent-privacy-link');

  if (_btnAccept) {
    _btnAccept.addEventListener('click', function() {
      recordAIConsent(function() {
        if (_consentModal) _consentModal.style.display = 'none';
        if (_consentCallback) { var cb = _consentCallback; _consentCallback = null; cb(); }
      });
    });
  }
  if (_btnReject) {
    _btnReject.addEventListener('click', function() {
      if (_consentModal) _consentModal.style.display = 'none';
      _consentCallback = null;
      if (_consentDenyCallback) { var denyCb = _consentDenyCallback; _consentDenyCallback = null; denyCb(); }
    });
  }
  if (_privacyLink) {
    _privacyLink.addEventListener('click', function(e) {
      e.preventDefault();
      chrome.tabs.create({ url: chrome.runtime.getURL('') + '../PRIVACY.md' });
    });
  }

  // ── Network data (DevTools) ──────────────────────────────────────
  // Llamar al inicio de DOMContentLoaded, antes de los event listeners
  // Fase 5: show no-scan empty state initially (overridden by applyStorageState if scan exists)
  showEmptyState('empty-no-scan');

  // ── Popup width from settings ───────────────────────────────────
  chrome.storage.sync.get(['popupWidth'], (items) => {
    const w = parseInt(items.popupWidth) || 480;
    document.body.style.minWidth = w + 'px';
  });
  // Preferencia "Ocultar terceros": casilla + repintado si ya hay resultados en pantalla.
  var chkHideThirdParty = document.getElementById('chk-hide-third-party');
  var lblHideThirdParty = document.getElementById('lbl-hide-third-party');
  function syncThirdPartyCheckbox() {
    if (chkHideThirdParty) chkHideThirdParty.checked = hideThirdParty;
    if (lblHideThirdParty) lblHideThirdParty.classList.toggle('active', hideThirdParty);
  }
  syncThirdPartyCheckbox();
  loadHideThirdPartyPref(function() {
    syncThirdPartyCheckbox();
    if (!resultsSection.classList.contains('hidden')) applyThirdPartyToggle();
  });
  if (chkHideThirdParty) {
    chkHideThirdParty.addEventListener('change', function() {
      hideThirdParty = chkHideThirdParty.checked;
      syncThirdPartyCheckbox();
      chrome.storage.sync.set({ hideThirdParty: hideThirdParty });
      applyThirdPartyToggle();
    });
  }
  loadStateFromStorage();
  // Despierta un service worker dormido: al cargar ejecuta recoverDeepIaJobs() y
  // recoverManualSessions() y cierra lo huerfano en storage (onChanged repinta).
  chrome.runtime.sendMessage({ action: 'ping' }, function() { void chrome.runtime.lastError; });

  var btnRefreshPopup = document.getElementById('btn-refresh-popup');
  if (btnRefreshPopup) {
    btnRefreshPopup.addEventListener('click', function() {
      // Limpiar todo el estado visual
      clearResults();
      currentFindings = [];
      activeTypeTab = 'all';
      lastCompleteScanKey = null; // la recarga repinta el escaneo como nuevo (status incluido)
      if (typeTabs) { typeTabs.innerHTML = ''; typeTabs.style.display = 'none'; }
      resultsSection.classList.add('hidden');
      progressBar.classList.add('hidden');
      progressFill.classList.remove('indeterminate');
      if (scanSourceUrl) scanSourceUrl.style.display = 'none';
      if (validationPanel) validationPanel.style.display = 'none';
      if (btnStop) btnStop.style.display = 'none';
      btnScan.disabled = false;
      btnScan.textContent = 'Iniciar Escaneo';
      btnDownload.disabled = true;
      btnExportJson.disabled = true;
      if (btnReportQuick) btnReportQuick.disabled = true;
      setStatus('Detectando scripts y analizando...');
      // Recargar estado desde storage
      loadStateFromStorage();
    });
  }

  function refreshEscaneoWithManual() {
    var manualF = getManualFindings();
    if (manualF.length === 0 && currentFindings.length === 0) return;
    // Mostrar resultados si estaban ocultos y hay findings manuales
    if (resultsSection.classList.contains('hidden') && manualF.length > 0) {
      resultsSection.classList.remove('hidden');
      btnScan.textContent = 'Nuevo Escaneo';
      btnScan.disabled = false;
    }
    var combined = currentFindings.concat(manualF);
    updateStats(parseInt(statScripts.textContent) || 0, combined);
    renderFindings();
    renderScriptList(currentScriptUrls);
  }

  // Escuchar cambios en storage mientras el popup está abierto
  chrome.storage.onChanged.addListener(function(changes, area) {
    if (area !== 'local') return;
    if (changes.scanState) {
      var newState = changes.scanState.newValue;
      if (newState) applyStorageState(newState);
    }
    if (changes.manualSessions) {
      manualSessions = changes.manualSessions.newValue || [];
      renderManualTab();
      refreshEscaneoWithManual();
      if (activeMainTab === 'ia') renderIaTab();
    }
    if (changes.batchState) {
      var newBs = changes.batchState.newValue || {};
      if (newBs.status === 'done' || newBs.status === 'error') {
        var aab = document.getElementById('btn-analyze-all');
        if (aab) { aab.disabled = false; aab.textContent = 'Analizar todos los paquetes'; }
        if (newBs.status === 'done' && activeMainTab === 'ia') renderIaTab();
        if (newBs.status === 'error') showBatchError(newBs.error || 'Error desconocido');
      }
    }
    // BL-10: progreso incremental del batch ("Analizando (N/M)...") persistido
    // en background.js (runBatchAnalysisPersistent) -- vive aunque el popup
    // que lo lanzo haya sido cerrado y reabierto.
    if (changes.batchProgress) {
      var bp = changes.batchProgress.newValue || {};
      var aabP = document.getElementById('btn-analyze-all');
      if (aabP) {
        if (bp.running) { aabP.disabled = true; aabP.textContent = 'Analizando (' + (bp.done || 0) + '/' + (bp.total || 0) + ')...'; }
        else { aabP.disabled = false; aabP.textContent = 'Analizar todos los paquetes'; }
      }
    }
    if (changes.iaVerdicts) {
      refreshReportFullBtn();
      // Repinta cada paquete a medida que llega su verdict (no solo al reabrir).
      if (activeMainTab === 'ia') renderIaTab();
    }
    if (changes.suggestedTargets) renderManualTab();
    if (changes.deepIaJobs) applyDeepIaJobs(changes.deepIaJobs.newValue || {});
    if (changes.deepIaBulk) applyDeepIaBulk(changes.deepIaBulk.newValue || {});
    if (changes.debugTokens) {
      refreshDebugBadge();
    }
    if (changes.patternSuggestions) {
      refreshPatternSuggestionsUI();
    }
  });

  function refreshReportFullBtn() {
    chrome.storage.local.get('iaVerdicts', function(r) {
      var iv = r.iaVerdicts || {};
      var hasVerdicts = Object.keys(iv).filter(function(k) { return k !== '__batch_summary__'; }).length > 0;
      var btn = document.getElementById('btn-report-full');
      if (btn) btn.disabled = !hasVerdicts;
      var btnRt = document.getElementById('btn-report-redteam');
      if (btnRt) btnRt.disabled = !hasVerdicts;
    });
  }

  function refreshPatternSuggestionsUI() {
    chrome.storage.local.get(['patternSuggestions'], function(data) {
      var ps = data.patternSuggestions;
      var section = document.getElementById('pattern-suggestions-section');
      if (!section) return;
      var count = (ps && ps.items) ? ps.items.length : 0;
      if (count > 0) {
        section.style.display = 'flex';
        var countEl = document.getElementById('suggestions-count');
        if (countEl) countEl.textContent = count + ' regex sugerida' + (count !== 1 ? 's' : '') + ' acumulada' + (count !== 1 ? 's' : '');
      } else {
        section.style.display = 'none';
      }
    });
  }

  function loadStateFromStorage(done) {
    chrome.storage.local.get(['scanState', 'manualSessions', 'deepIaJobs', 'deepIaBulk'], function(result) {
      try {
        // Antes del scanState: renderScriptList pinta las filas con el estado Deep IA ya derivado.
        deepIaBulk = result.deepIaBulk || {};
        applyDeepIaJobs(result.deepIaJobs || {});
        if (result.scanState) applyStorageState(result.scanState);
        // No se marcan sesiones 'running' como interrumpidas aqui: el background puede seguir
        // analizandolas. Las huerfanas las cierra recoverManualSessions al arrancar el background
        // (el 'ping' de abajo lo despierta si estaba dormido).
        if (result.manualSessions) {
          manualSessions = result.manualSessions;
          renderManualTab();
        }
        refreshDebugBadge();
        refreshPatternSuggestionsUI();
      } finally {
        // done se llama aunque el repintado lance (p.ej. la exportacion tras limpiar con IA).
        if (typeof done === 'function') done();
      }
    });
  }

  function validateScanState(state) {
    if (!state || typeof state !== 'object') return null;
    if (!['idle', 'scanning', 'done', 'error'].includes(state.status)) return null;
    if (state.status === 'done') {
      if (!Array.isArray(state.findings)) state.findings = [];
      if (!Array.isArray(state.aiErrors)) state.aiErrors = [];
      if (typeof state.scriptsScanned !== 'number') state.scriptsScanned = 0;
    }
    return state;
  }

  function applyStorageState(state) {
    var validated = validateScanState(state);
    if (!validated) return;
    if (validated.status === 'scanning') {
      showRunningUI(validated.tabUrl, validated.percent || 0, validated.currentScript || '', validated.stage || null, validated.stageDetail || null);
    } else if (validated.status === 'done') {
      showCompleteUI(validated);
    } else if (validated.status === 'error') {
      setStatus('Error en el escaneo: ' + (validated.error || 'desconocido'));
      btnScan.disabled = false;
      btnScan.textContent = 'Iniciar Escaneo';
      if (btnStop) { btnStop.style.display = 'none'; }
    } else if (validated.status === 'idle') {
      setStatus('Listo para escanear.');
      btnScan.disabled = false;
      btnScan.textContent = 'Iniciar Escaneo';
      if (btnStop) { btnStop.style.display = 'none'; }
    }
  }

  function showRunningUI(tabUrl, percent, message, stage, stageDetail) {
    btnScan.disabled = true;
    btnScan.textContent = 'Escaneando...';
    progressBar.classList.remove('hidden');
    resultsSection.classList.add('hidden');
    hideAllEmptyStates();
    showStages(true);
    if (percent > 0) {
      progressFill.classList.remove('indeterminate');
      setProgress(percent);
    } else {
      progressFill.classList.add('indeterminate');
      progressFill.style.width = '';
    }
    if (stage) activateStage(stage);
    if (stageDetail) setProgressDetail(stageDetail);
    setStatus(message || 'Escaneo en progreso... puedes cerrar este popup.');
    if (btnStop) { btnStop.style.display = 'block'; btnStop.disabled = false; btnStop.textContent = 'Detener Escaneo'; }
  }

  function renderScriptList(scriptUrls) {
    if (!scriptListEl) return;

    var SORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
    var allF = visibleFindings(currentFindings.concat(getManualFindings()));
    var byUrl = {};
    allF.forEach(function(f) {
      if (!f.url) return;
      if (!byUrl[f.url]) byUrl[f.url] = { count: 0, maxSev: 'info' };
      byUrl[f.url].count++;
      var fV = f.severity in SORDER ? SORDER[f.severity] : 4;
      var mV = byUrl[f.url].maxSev in SORDER ? SORDER[byUrl[f.url].maxSev] : 4;
      if (fV < mV) byUrl[f.url].maxSev = f.severity;
    });

    // Añadir URLs JS de sesiones manuales que no estén ya en scriptUrls
    var seenJs = {};
    (scriptUrls || []).forEach(function(u) { seenJs[u] = true; });
    manualSessions.forEach(function(s) {
      if (s.status !== 'complete' || !s.url) return;
      if (!seenJs[s.url]) { seenJs[s.url] = true; (scriptUrls = (scriptUrls || []).concat([s.url])); }
    });

    var seenJson = {}, seenHttp = {}, jsonUrls = [], httpUrls = [];
    allF.forEach(function(f) {
      if (!f.url) return;
      if ((f.source === 'json' || f.source === 'xml') && !seenJson[f.url]) { seenJson[f.url] = true; jsonUrls.push(f.url); }
      if (f.source === 'header' && !seenHttp[f.url]) { seenHttp[f.url] = true; httpUrls.push(f.url); }
    });

    function sortBySev(urls) {
      var withF = urls.filter(function(u) { return byUrl[u]; })
        .sort(function(a, b) { return sevRank(byUrl[a].maxSev) - sevRank(byUrl[b].maxSev); });
      return withF.concat(urls.filter(function(u) { return !byUrl[u]; }));
    }

    var jsUrls   = sortBySev(scriptUrls || []);
    var jUrls    = sortBySev(jsonUrls);
    var hUrls    = sortBySev(httpUrls);

    if (!jsUrls.length && !jUrls.length && !hUrls.length) { scriptListEl.style.display = 'none'; return; }

    scriptListEl.style.display = 'block';
    scriptListEl.innerHTML = '<div class="script-list-title"><span>Scripts encontrados — Deep IA</span>' +
      '<button id="btn-deep-ia-all" class="btn-deep-ia btn-deep-ia-all"></button></div>';
    deepIaJsUrls = jsUrls.slice();
    var bulkBtn = document.getElementById('btn-deep-ia-all');
    if (bulkBtn) {
      bulkBtn.addEventListener('click', function() { onDeepIaBulkClick(bulkBtn); });
      paintDeepIaBulkButton();
    }

    function buildRows(urls, container) {
      urls.forEach(function(url) {
        var info = byUrl[url] || { count: 0, maxSev: '' };
        var fname = (url.split('/').pop().split('?')[0] || url.split('/').slice(-2).join('/')).substring(0, 35) || url.substring(0, 35);
        var sevHtml = info.count > 0
          ? '<span class="findings-item-severity severity-' + safeSeverity(info.maxSev) + '">' + safeSeverity(info.maxSev).toUpperCase() + '</span>'
          : '';
        var row = document.createElement('div');
        row.className = 'script-list-row';
        row.innerHTML =
          '<span class="script-list-name" title="' + escapeHtml(url) + '">' + escapeHtml(fname) + '</span>' +
          '<span class="script-list-count">' + (info.count > 0 ? info.count + ' finding(s)' : '0 findings') + '</span>' +
          sevHtml +
          '<button class="btn-deep-ia" data-url="' + escapeHtml(url) + '">Deep IA ▸</button>' +
          '<div class="deep-ia-result" style="display:none;"></div>';
        var btn = row.querySelector('.btn-deep-ia');
        applyDeepIAButtonState(btn, url);
        // Restaura el resultado Deep IA persistido para que sobreviva a este
        // re-render (mismo patron que applyDeepIAButtonState con el boton). TEST 83.
        var savedRes = deepIAResults[url];
        if (savedRes) {
          var resEl = row.querySelector('.deep-ia-result');
          if (resEl) {
            resEl.style.display = 'block';
            resEl.className = 'deep-ia-result' + (savedRes.error ? ' error' : '');
            resEl.textContent = savedRes.text;
          }
        }
        btn.addEventListener('click', function() {
          if (btn.dataset.deepIaState === 'running') {
            cancelDeepIA(url);
            return;
          }
          handleDeepIA(url);
        });
        container.appendChild(row);
      });
    }

    function renderGroup(label, urls, expanded) {
      if (!urls.length) return;
      var grp = document.createElement('div');
      grp.className = 'script-group';
      var hdr = document.createElement('div');
      hdr.className = 'script-group-header';
      hdr.innerHTML =
        '<span class="script-group-toggle">' + (expanded ? '▼' : '▶') + '</span>' +
        '<span class="script-group-label">' + label + '</span>' +
        '<span class="script-group-count">' + urls.length + ' archivo(s)</span>';
      var body = document.createElement('div');
      body.className = 'script-group-body';
      if (!expanded) body.style.display = 'none';
      hdr.addEventListener('click', function() {
        var open = body.style.display !== 'none';
        body.style.display = open ? 'none' : '';
        hdr.querySelector('.script-group-toggle').textContent = open ? '▶' : '▼';
      });
      buildRows(urls, body);
      grp.appendChild(hdr);
      grp.appendChild(body);
      scriptListEl.appendChild(grp);
    }

    renderGroup('JS', jsUrls, true);
    renderGroup('JSON', jUrls, false);
    renderGroup('HTTP', hUrls, false);
  }

  function handleDeepIA(scriptUrl) {
    withAIConsent(function() { _handleDeepIA(scriptUrl); });
  }
  function _handleDeepIA(scriptUrl) {
    if (deepIARunning.size >= MAX_DEEP_IA) return;
    if (deepIADone.has(scriptUrl) || deepIARunning.has(scriptUrl)) return;

    // Marca optimista hasta que el background escriba el job 'running' en
    // deepIaJobs; desde ahi el estado lo deriva applyDeepIaJobs.
    deepIARunning.add(scriptUrl);
    deepIAResults[scriptUrl] = { text: 'Consultando IA...', error: false };
    updateDeepIAButtons();

    var existingFindings = currentFindings.filter(function(f) { return f.url === scriptUrl; });

    chrome.runtime.sendMessage({
      action: 'analyzeJsDeep',
      scriptUrl: scriptUrl,
      existingFindings: existingFindings,
    }, function() {
      // El callback no muta estado: progreso, resultado y hallazgos llegan por
      // storage.onChanged (deepIaJobs / scanState), tambien si el popup se cerro.
      // Si el background no respondio, re-sincroniza desde storage para no
      // dejar colgada la marca optimista.
      if (chrome.runtime.lastError) {
        chrome.storage.local.get('deepIaJobs', function(r) { applyDeepIaJobs((r && r.deepIaJobs) || {}); });
      }
    });
  }

  function cancelDeepIA(scriptUrl) {
    // El background escribe 'cancelled' en deepIaJobs y applyDeepIaJobs restablece
    // el boton (re-ejecutable); mientras tanto se deshabilita para evitar doble click.
    chrome.runtime.sendMessage({ action: 'stopDeepIa', scriptUrl: scriptUrl }, function() {
      if (chrome.runtime.lastError) {
        chrome.storage.local.get('deepIaJobs', function(r) { applyDeepIaJobs((r && r.deepIaJobs) || {}); });
      }
    });
    document.querySelectorAll('.btn-deep-ia[data-url="' + scriptUrl.replace(/"/g, '\\"') + '"]').forEach(function(b) {
      b.disabled = true;
    });
  }

  function updateSuggestionsBtn() {
    var existing = document.getElementById('btn-download-suggestions');
    if (!existing && patternSuggestions.length > 0 && scriptListEl) {
      var btn = document.createElement('button');
      btn.id = 'btn-download-suggestions';
      btn.className = 'btn-download-suggestions';
      btn.textContent = 'Descargar sugerencias de patrones (' + patternSuggestions.length + ')';
      btn.addEventListener('click', downloadPatternSuggestions);
      scriptListEl.appendChild(btn);
    } else if (existing) {
      existing.textContent = 'Descargar sugerencias de patrones (' + patternSuggestions.length + ')';
    }
  }

  function downloadPatternSuggestions() {
    if (!patternSuggestions.length) return;
    var domain = '';
    try {
      var stored = document.querySelector('#scan-source-url');
      if (stored && stored.textContent) domain = new URL(stored.textContent.trim()).hostname;
    } catch(e) {}
    var date = new Date().toISOString().split('T')[0];
    var filename = 'pattern-suggestions' + (domain ? '-' + domain : '') + '-' + date + '.json';
    var json = JSON.stringify(patternSuggestions, null, 2);
    var blob = new Blob([json], { type: 'application/json' });
    var url  = URL.createObjectURL(blob);
    var a    = document.createElement('a');
    a.href = url; a.download = filename; a.click();
    URL.revokeObjectURL(url);
  }

  function sendDebug(category, status, message, extras) {
    chrome.runtime.sendMessage({
      action:   'debugLog',
      category: category,
      status:   status,
      message:  message,
      extras:   extras || {},
    }, function() { if (chrome.runtime.lastError) {} });
  }

  function refreshDebugBadge() {
    // US-14/BL-11: ya no hay presupuesto ni alerta de "limite alcanzado" —
    // los tokens son solo un registro. Funcion mantenida como no-op para no
    // romper los call sites existentes; se puede eliminar junto con ellos
    // en una limpieza futura.
  }

  function renderIaTab() {
    if (!iaTabContent) return;
    pkgQueue = [];

    var SORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

    var hasAnyFindings = currentFindings.length > 0 || manualSessions.some(function(s) {
      return s.findings && s.findings.length > 0;
    });
    var hasRunning = manualSessions.some(function(s) { return s.status === 'running'; });

    if (!hasAnyFindings && !hasRunning) {
      iaTabContent.innerHTML =
        '<div class="ia-no-scan-banner">' +
          '<p>&#x26A0; No hay hallazgos. Realiza un Escaneo o lanza un análisis Manual primero.</p>' +
          '<button class="btn-go-scan">Ir a Escaneo</button>' +
        '</div>';
      iaTabContent.querySelector('.btn-go-scan').addEventListener('click', function() { switchMainTab('scan'); });
      return;
    }

    var packages = [];

    // 1. Paquetes del Escaneo activo
    if (currentFindings.length > 0) {
      var scanByUrl = groupFindingsByUrl(currentFindings);
      Object.keys(scanByUrl).forEach(function(url) {
        var findings = scanByUrl[url];
        packages.push({ url: url, findings: findings, origin: 'scan', maxSev: maxSeverityFromFindings(findings.filter(function(f) { return !isAutoRejected(f); })), status: 'complete' });
      });
    }

    // 2. Paquetes de sesiones manuales
    manualSessions.forEach(function(session) {
      if (session.status === 'running') {
        packages.push({ url: session.url, findings: [], origin: 'manual', maxSev: 'info', status: 'running' });
      } else if (session.findings && session.findings.length > 0) {
        var manualByUrl = groupFindingsByUrl(session.findings);
        Object.keys(manualByUrl).forEach(function(url) {
          var findings = manualByUrl[url];
          packages.push({ url: url, findings: findings, origin: 'manual', maxSev: maxSeverityFromFindings(findings.filter(function(f) { return !isAutoRejected(f); })), status: 'complete' });
        });
      }
    });

    // 3. Ordenar: complete por severidad, running al final
    packages.sort(function(a, b) {
      if (a.status === 'running' && b.status !== 'running') return 1;
      if (b.status === 'running' && a.status !== 'running') return -1;
      var aV = a.maxSev in SORDER ? SORDER[a.maxSev] : 4;
      var bV = b.maxSev in SORDER ? SORDER[b.maxSev] : 4;
      return aV - bV;
    });

    var totalFindings = packages.reduce(function(acc, p) { return acc + p.findings.filter(function(f) { return !isAutoRejected(f); }).length; }, 0);
    var scanCount     = packages.filter(function(p) { return p.origin === 'scan'; }).length;
    var manualCount   = packages.filter(function(p) { return p.origin === 'manual'; }).length;
    var sourceDesc    = [];
    if (scanCount > 0)   sourceDesc.push('Escaneo activo');
    if (manualCount > 0) sourceDesc.push(manualCount + ' sesión(es) manual(es)');

    iaTabContent.innerHTML =
      '<div class="ia-batch-header">' +
        '<span class="ia-batch-title">Análisis de correlaciones cruzadas</span>' +
        '<span class="ia-batch-desc">' + packages.length + ' paquetes &middot; ' + totalFindings + ' findings' +
          (sourceDesc.length ? ' &middot; ' + sourceDesc.join(' + ') : '') + '</span>' +
      '</div>' +
      '<button id="btn-report-full" class="btn-report-full" disabled>Reporte Completo</button>' +
      '<button id="btn-report-redteam" class="btn-report-full" disabled>Reporte Red Team</button>' +
      '<button id="btn-analyze-all" class="btn-analyze-all">Analizar todos los paquetes</button>' +
      '<div id="ia-batch-error" style="display:none;color:#ff6b6b;margin:6px 0;font-size:12px;"></div>' +
      '<div id="ia-packages"></div>';

    var pkgsEl = document.getElementById('ia-packages');

    packages.forEach(function(pkg, idx) {
      var fname = (pkg.url.split('/').pop().split('?')[0] || pkg.url.split('/').slice(-2).join('/')).substring(0, 30) || pkg.url.substring(0, 30);
      var isTop = idx === 0 && pkg.status !== 'running';

      var originBadge =
        '<span class="ia-pkg-origin ' + (pkg.origin === 'scan' ? 'ia-badge-scan' : 'ia-badge-manual') + '">' +
          (pkg.origin === 'scan' ? 'ESCANEO' : 'MANUAL') +
        '</span>';

      var pkgEl = document.createElement('div');
      pkgEl.className = 'ia-package';
      var pkgSev = safeSeverity(pkg.maxSev);
      pkgEl.dataset.sev = pkgSev;
      if (pkg.status === 'running') pkgEl.style.opacity = '0.5';

      var sevDot = '<span class="ia-pkg-sev-dot sev-' + pkgSev + '"></span>';
      pkgEl.innerHTML =
        '<div class="ia-pkg-header">' +
          '<span class="ia-pkg-toggle">' + (isTop ? '&#9660;' : '&#9654;') + '</span>' +
          sevDot +
          originBadge +
          '<span class="ia-pkg-name" title="' + escapeHtml(pkg.url) + '">' + escapeHtml(fname) + '</span>' +
          (pkg.status === 'running'
            ? '<span style="font-size:10px;color:#5599ee;">&#x27F3; running...</span>'
            : '<span class="ia-pkg-count">' + pkg.findings.length + ' finding(s)</span>' +
              '<span class="findings-item-severity severity-' + pkgSev + '">' + pkgSev.toUpperCase() + '</span>' +
              '<button class="btn-analyze-pkg">Analizar</button>'
          ) +
        '</div>' +
        '<div class="ia-pkg-body" style="' + (isTop ? '' : 'display:none;') + '">' +
          '<div class="ia-pkg-result"></div>' +
        '</div>';

      if (pkg.status !== 'running') {
        var header = pkgEl.querySelector('.ia-pkg-header');
        var body   = pkgEl.querySelector('.ia-pkg-body');
        var toggle = pkgEl.querySelector('.ia-pkg-toggle');
        header.addEventListener('click', function(e) {
          if (e.target.classList.contains('btn-analyze-pkg')) return;
          var open = body.style.display !== 'none';
          body.style.display = open ? 'none' : 'block';
          toggle.innerHTML = open ? '&#9654;' : '&#9660;';
        });
        pkgEl.querySelector('.btn-analyze-pkg').addEventListener('click', function() {
          handlePackageAnalysis(pkg.url, pkg.findings, pkgEl.querySelector('.ia-pkg-result'), pkgEl.querySelector('.btn-analyze-pkg'));
        });
      }

      pkgsEl.appendChild(pkgEl);
    });

    var btnRepFull = document.getElementById('btn-report-full');
    if (btnRepFull) {
      var capturedRepFull = btnRepFull;
      chrome.storage.local.get('iaVerdicts', function(r) {
        var iv = r.iaVerdicts || {};
        capturedRepFull.disabled = Object.keys(iv).filter(function(k) { return k !== '__batch_summary__'; }).length === 0;
      });
      btnRepFull.addEventListener('click', function() { exportReport('full'); });
    }
    var btnRepRedTeam = document.getElementById('btn-report-redteam');
    if (btnRepRedTeam) {
      chrome.storage.local.get('iaVerdicts', function(r) {
        var iv = r.iaVerdicts || {};
        btnRepRedTeam.disabled = Object.keys(iv).filter(function(k) { return k !== '__batch_summary__'; }).length === 0;
      });
      btnRepRedTeam.addEventListener('click', function() { exportReport('redteam'); });
    }

    document.getElementById('btn-analyze-all').addEventListener('click', function() {
      var analyzable = packages.filter(function(p) { return p.status === 'complete' && p.findings.length > 0; });
      handleBatchAnalysis(analyzable, pkgsEl, this);
    });

    chrome.storage.local.get(['iaVerdicts', 'batchState', 'batchProgress'], function(r) {
      var saved = r.iaVerdicts || {};
      var bs = r.batchState || {};
      var bp = r.batchProgress || {};
      var STALE_MS = 7 * 60 * 1000;
      var isRunning = bp.running === true && (Date.now() - (bp.startedAt || bs.startedAt || 0)) < STALE_MS;
      if (isRunning) {
        var aab = document.getElementById('btn-analyze-all');
        if (aab) { aab.disabled = true; aab.textContent = 'Analizando (' + (bp.done || 0) + '/' + (bp.total || 0) + ')...'; }
      }
      var pkgDivs = pkgsEl.querySelectorAll('.ia-package');
      packages.forEach(function(pkg, idx) {
        if (!saved[pkg.url] || pkg.status === 'running') return;
        var pkgEl = pkgDivs[idx];
        if (!pkgEl) return;
        var adapted = adaptIaVerdict(saved[pkg.url]);
        renderPackageResult(pkgEl.querySelector('.ia-pkg-result'), Object.assign({ success: true }, adapted), pkg.findings || []);
        pkgEl.querySelector('.ia-pkg-body').style.display = 'block';
        var tgl = pkgEl.querySelector('.ia-pkg-toggle');
        if (tgl) tgl.innerHTML = '&#9660;';
        var btnPkg = pkgEl.querySelector('.btn-analyze-pkg');
        if (btnPkg) {
          btnPkg.disabled = true;
          btnPkg.textContent = '✓ Analizado';
          btnPkg.classList.add('btn-analyze-pkg--done');
        }
      });
      if (saved['__batch_summary__']) {
        var bs = saved['__batch_summary__'];
        var cc = bs.crossCorrelations || [];
        var gs = bs.globalRiskSummary || '';
        if (cc.length > 0 || gs) {
          var summaryEl = document.createElement('div');
          summaryEl.innerHTML =
            (cc.length ? '<div class="ia-cross-correlations"><strong>Correlaciones cruzadas:</strong><br>' + cc.map(escapeHtml).join('<br>') + '</div>' : '') +
            (gs ? '<div class="ia-global-summary">Riesgo global del sitio: ' + escapeHtml(gs) + '</div>' : '');
          pkgsEl.appendChild(summaryEl);
        }
      }
    });
  }

  function renderPackageResult(resultEl, result, findings) {
    resultEl.innerHTML = '';
    if (!result.success) {
      resultEl.innerHTML = '<div style="color:#ff6b6b;">' + escapeHtml(aiErrorMessage(result.errorType, result.error, result.provider)) + '</div>';
      return;
    }

    var SEV_COL = {
      critical: { fg: '#ff6b6b', bg: '#3d0000' },
      high:     { fg: '#ffaa44', bg: '#3d1a00' },
      medium:   { fg: '#dddd44', bg: '#3d3300' },
      low:      { fg: '#7d8590', bg: '#1a1a1a' },
      info:     { fg: '#7d8590', bg: '#1a1a1a' },
    };
    var fList = (findings || []).slice().sort(function(a, b) {
      return sevRank(a.severity) - sevRank(b.severity);
    });

    // ── Tab bar ──────────────────────────────────────────
    var tabBar = document.createElement('div');
    tabBar.className = 'ia-pkg-tabs';
    var tabCorr = document.createElement('button');
    tabCorr.className = 'ia-pkg-tab-btn active';
    tabCorr.textContent = 'Correlación';
    var tabFnds = document.createElement('button');
    tabFnds.className = 'ia-pkg-tab-btn';
    tabFnds.textContent = 'Findings (' + fList.length + ')';
    tabBar.appendChild(tabCorr);
    tabBar.appendChild(tabFnds);
    resultEl.appendChild(tabBar);

    // ── Panel Correlación ─────────────────────────────────
    var panelCorr = document.createElement('div');
    panelCorr.className = 'ia-pkg-tab-panel active';
    var corrHtml = '';
    if (result.correlationResult) {
      var corrRefs = (Array.isArray(result.correlationReferences) ? result.correlationReferences : []).filter(function(r) { return r && isSafeUrl(r.url); });
      corrHtml += '<div class="ia-corr-block"><div class="ia-block-title">🟢 Correlación</div><div class="ia-block-text">' + escapeHtml(result.correlationResult) + '</div>';
      if (corrRefs.length) corrHtml += '<div class="ia-refs">' + corrRefs.map(function(r) { return '<a class="ia-ref" href="' + escapeHtml(r.url) + '" target="_blank" rel="noopener noreferrer">' + escapeHtml(r.label || r.url) + ' ↗</a>'; }).join('') + '</div>';
      corrHtml += '</div>';
    }
    if (result.riskAndAttackVector) {
      var riskRefs = (Array.isArray(result.riskReferences) ? result.riskReferences : []).filter(function(r) { return r && isSafeUrl(r.url); });
      corrHtml += '<div class="ia-risk-block"><div class="ia-block-title">🔴 Riesgo / Vector de ataque</div><div class="ia-block-text">' + escapeHtml(result.riskAndAttackVector) + '</div>';
      if (riskRefs.length) corrHtml += '<div class="ia-refs">' + riskRefs.map(function(r) { return '<a class="ia-ref" href="' + escapeHtml(r.url) + '" target="_blank" rel="noopener noreferrer">' + escapeHtml(r.label || r.url) + ' ↗</a>'; }).join('') + '</div>';
      corrHtml += '</div>';
    }
    if (!corrHtml) corrHtml = '<div style="color:#888;font-size:11px;padding:4px 0;">Sin datos de correlación.</div>';
    panelCorr.innerHTML = corrHtml;
    resultEl.appendChild(panelCorr);

    // ── Panel Findings ────────────────────────────────────
    var panelFnds = document.createElement('div');
    panelFnds.className = 'ia-pkg-tab-panel';

    if (fList.length) {
      var SEVS = ['critical', 'high', 'medium', 'low', 'info'];
      var sevCount = {};
      fList.forEach(function(f) { var s = safeSeverity(f.severity); sevCount[s] = (sevCount[s] || 0) + 1; });
      var presentSevs = SEVS.filter(function(s) { return sevCount[s]; });

      var filterBar = document.createElement('div');
      filterBar.className = 'ia-sev-filter';
      var chips = [];

      var allChip = document.createElement('button');
      allChip.className = 'ia-sev-chip active';
      allChip.dataset.sev = 'all';
      allChip.textContent = 'Todos (' + fList.length + ')';
      filterBar.appendChild(allChip);
      chips.push(allChip);

      presentSevs.forEach(function(s) {
        var chip = document.createElement('button');
        chip.className = 'ia-sev-chip';
        chip.dataset.sev = s;
        chip.textContent = s.charAt(0).toUpperCase() + s.slice(1) + ' (' + sevCount[s] + ')';
        filterBar.appendChild(chip);
        chips.push(chip);
      });

      var findingsList = document.createElement('div');
      var rows = [];
      fList.forEach(function(f) {
        var sevKey = safeSeverity(f.severity);
        var col = SEV_COL[sevKey];
        var match = (f.match || '').substring(0, 45);
        var row = document.createElement('div');
        row.dataset.sev = sevKey;
        row.style.cssText = 'display:flex;align-items:baseline;gap:5px;padding:3px 0;border-bottom:1px solid #1e1e1e;min-width:0;';
        row.innerHTML =
          '<span style="flex-shrink:0;background:' + col.bg + ';color:' + col.fg + ';font-size:8px;padding:1px 4px;border-radius:2px;font-weight:700;">' + escapeHtml(sevKey.toUpperCase()) + '</span>' +
          '<span style="color:#e6edf3;font-size:10px;flex-shrink:0;white-space:nowrap;">' + escapeHtml(f.patternName || f.name || '') + '</span>' +
          (match ? '<span style="color:#555;font-size:9px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;" title="' + escapeHtml(f.match || '') + '">' + escapeHtml(match) + ((f.match || '').length > 45 ? '…' : '') + '</span>' : '');
        findingsList.appendChild(row);
        rows.push(row);
      });

      chips.forEach(function(chip) {
        chip.addEventListener('click', function() {
          chips.forEach(function(c) { c.classList.remove('active'); });
          chip.classList.add('active');
          var sel = chip.dataset.sev;
          rows.forEach(function(row) {
            row.style.display = (sel === 'all' || row.dataset.sev === sel) ? 'flex' : 'none';
          });
        });
      });

      panelFnds.appendChild(filterBar);
      panelFnds.appendChild(findingsList);
    } else {
      panelFnds.innerHTML = '<div style="color:#888;font-size:11px;padding:4px 0;">Sin findings.</div>';
    }
    resultEl.appendChild(panelFnds);

    // ── Tab switching ─────────────────────────────────────
    var tabBtns = [tabCorr, tabFnds];
    var panels  = [panelCorr, panelFnds];
    tabBtns.forEach(function(btn, i) {
      btn.addEventListener('click', function() {
        tabBtns.forEach(function(b) { b.classList.remove('active'); });
        panels.forEach(function(p) { p.classList.remove('active'); });
        btn.classList.add('active');
        panels[i].classList.add('active');
      });
    });
  }

  function handlePackageAnalysis(url, findings, resultEl, btnEl) {
    withAIConsent(function() { _handlePackageAnalysis(url, findings, resultEl, btnEl); });
  }
  function _handlePackageAnalysis(url, findings, resultEl, btnEl) {
    if (pkgRunning >= MAX_PKG_IA) {
      pkgQueue.push({ url: url, findings: findings, resultEl: resultEl, btnEl: btnEl });
      var pos = pkgQueue.length;
      if (btnEl) { btnEl.disabled = true; btnEl.textContent = 'En cola (' + pos + ')...'; }
      return;
    }
    _runPkgAnalysis(url, findings, resultEl, btnEl);
  }

  function _runPkgAnalysis(url, findings, resultEl, btnEl) {
    pkgRunning++;
    if (btnEl) { btnEl.disabled = true; btnEl.textContent = 'Analizando...'; }
    resultEl.innerHTML = '<span style="color:#888;">Consultando IA...</span>';

    chrome.runtime.sendMessage({
      action: 'getPackageVerdicts',
      findings: findings,
      url: url,
    }, function(result) {
      pkgRunning--;
      if (btnEl) { btnEl.disabled = false; btnEl.textContent = 'Analizar'; }
      if (chrome.runtime.lastError || !result) {
        resultEl.innerHTML = '<div style="color:#ff6b6b;">Error de comunicación.</div>';
      } else {
        renderPackageResult(resultEl, result, findings);
        if (result.success) {
          chrome.storage.local.get('iaVerdicts', function(r) {
            var saved = r.iaVerdicts || {};
            saved[url] = {
              correlationResult: result.correlationResult || '',
              correlationReferences: result.correlationReferences || [],
              riskAndAttackVector: result.riskAndAttackVector || '',
              riskReferences: result.riskReferences || [],
            };
            chrome.storage.local.set({ iaVerdicts: saved }, function() {
              refreshReportFullBtn();
            });
          });
        }
      }
      if (pkgQueue.length > 0) {
        var next = pkgQueue.shift();
        pkgQueue.forEach(function(item, i) {
          if (item.btnEl) item.btnEl.textContent = 'En cola (' + (i + 1) + ')...';
        });
        _runPkgAnalysis(next.url, next.findings, next.resultEl, next.btnEl);
      }
    });
  }

  function showBatchError(msg) {
    var el = document.getElementById('ia-batch-error');
    if (el) { el.textContent = 'Error en análisis batch: ' + msg; el.style.display = 'block'; }
  }

  function handleBatchAnalysis(packages, containerEl, btnEl) {
    withAIConsent(function() { _handleBatchAnalysis(packages, containerEl, btnEl); });
  }
  function _handleBatchAnalysis(packages, containerEl, btnEl) {
    if (btnEl) { btnEl.disabled = true; btnEl.textContent = 'Analizando (0/' + packages.length + ')...'; }
    var errEl = document.getElementById('ia-batch-error');
    if (errEl) errEl.style.display = 'none';
    containerEl.querySelectorAll('.btn-analyze-pkg').forEach(function(b) {
      b.disabled = true;
      b.textContent = 'En análisis...';
    });

    var packagesMap = packages.map(function(pkg) {
      return { url: pkg.url, findings: pkg.findings };
    });

    // BL-10: esto solo ARRANCA el batch -- la orquestacion real vive en
    // background.js (runBatchAnalysisPersistent) y persiste cada verdict al
    // storage apenas llega. El progreso incremental ("Analizando (N/M)...")
    // y el render final llegan por storage.onChanged (batchProgress /
    // iaVerdicts / batchState), no por el callback de este sendMessage --
    // por eso sobrevive a cerrar el popup a mitad de camino.
    chrome.runtime.sendMessage({
      action: 'getBatchVerdicts',
      packagesMap: packagesMap,
    }, function(result) {
      if (chrome.runtime.lastError || !result) {
        if (btnEl) { btnEl.disabled = false; btnEl.textContent = 'Analizar todos los paquetes'; }
        showBatchError('Error de comunicación.');
        containerEl.querySelectorAll('.btn-analyze-pkg').forEach(function(b) {
          if (!b.classList.contains('btn-analyze-pkg--done')) {
            b.disabled = false;
            b.textContent = 'Analizar';
          }
        });
        return;
      }
      if (!result.success) {
        if (btnEl) { btnEl.disabled = false; btnEl.textContent = 'Analizar todos los paquetes'; }
        showBatchError(aiErrorMessage(result.errorType, result.error, result.provider));
        containerEl.querySelectorAll('.btn-analyze-pkg').forEach(function(b) {
          if (!b.classList.contains('btn-analyze-pkg--done')) {
            b.disabled = false;
            b.textContent = 'Analizar';
          }
        });
        return;
      }
      // result.started === true: el batch quedo corriendo en background.
    });
  }

  // ── Fase 5: empty-state helpers ──────────────────────────────────
  function hideAllEmptyStates() {
    [emptyNoScan, emptyClean, emptyFiltered, emptyError].forEach(function(el) {
      if (el) el.classList.add('hidden');
    });
  }
  function showEmptyState(id, desc) {
    hideAllEmptyStates();
    var el = document.getElementById(id);
    if (!el) return;
    el.classList.remove('hidden');
    if (desc) {
      var descEl = el.querySelector('.empty-desc');
      if (descEl) descEl.textContent = desc;
    }
  }

  // ── Fase 5: progress stage helpers ──────────────────────────────────
  var _currentStage = null;
  var _completedStages = [];
  var STAGE_ORDER = ['headers', 'scripts', 'html', 'endpoints', 'ai'];

  function activateStage(stageName) {
    if (!progressStages) return;
    if (_currentStage && _currentStage !== stageName) {
      var prev = progressStages.querySelector('[data-stage="' + _currentStage + '"]');
      if (prev) { prev.classList.remove('active'); prev.classList.add('done'); }
      if (_completedStages.indexOf(_currentStage) === -1) _completedStages.push(_currentStage);
    }
    _currentStage = stageName;
    var el = progressStages.querySelector('[data-stage="' + stageName + '"]');
    if (el) { el.classList.remove('done'); el.classList.add('active'); }
    // Task 5.6: announce stage change to screen readers
    var announcer = document.getElementById('sr-announcer');
    if (announcer) announcer.textContent = 'Etapa: ' + stageName;
  }

  function resetStages() {
    _currentStage = null;
    _completedStages = [];
    if (!progressStages) return;
    progressStages.querySelectorAll('.stage').forEach(function(el) {
      el.classList.remove('active', 'done');
    });
  }

  function setProgressDetail(text) {
    if (progressDetail) {
      progressDetail.textContent = text || '';
      progressDetail.classList.toggle('hidden', !text);
    }
  }

  function showStages(show) {
    if (progressStages) progressStages.classList.toggle('hidden', !show);
    if (!show) setProgressDetail('');
  }

    function showCompleteUI(state) {
    if (btnStop) { btnStop.style.display = 'none'; }
    currentFindings = state.findings || [];
    deepIaTabUrl = state.tabUrl || '';
    var scanKey = (state.tabUrl || '') + '|' + (state.finishedAt || '');
    var isNewScan = scanKey !== lastCompleteScanKey;
    lastCompleteScanKey = scanKey;
    if (isNewScan) activeTypeTab = 'all';
    var aiErrors = state.aiErrors || [];

    var combinedForStats = currentFindings.concat(getManualFindings());
    updateStats(state.scriptsScanned || 0, combinedForStats);
    // determine status message (solo al pintar un escaneo nuevo: no pisar otro status)
    lastCompleteState = state;
    var droppedNow = Number(state.findingsDropped) || 0;
    if (completeRepaintNeeded(isNewScan, droppedNow, lastPaintedDropped, statusEl.textContent)) setStatus(completeStatusText(state));
    lastPaintedDropped = droppedNow;

    progressBar.classList.add('hidden');
    progressFill.classList.remove('indeterminate');
    showStages(false);
    resetStages();
    if (activeMainTab === 'ia') renderIaTab();
    resultsSection.classList.remove('hidden');
    btnDownload.disabled = currentFindings.length === 0;
    btnExportJson.disabled = currentFindings.length === 0;
    if (btnReportQuick) btnReportQuick.disabled = currentFindings.length === 0;
    btnScan.disabled = false;
    btnScan.textContent = 'Nuevo Escaneo';

    currentScriptUrls = [...new Set(state.scriptUrls || [])];
    if (currentScriptUrls.length > 0 || getManualFindings().length > 0) {
      renderScriptList(currentScriptUrls);
    }

    if (state.tabUrl && scanSourceUrl) {
      scanSourceUrl.textContent = 'Resultados de: ' + state.tabUrl;
      scanSourceUrl.style.display = 'block';
    }

    renderFindings();

    // Fase 5: show appropriate empty state
    hideAllEmptyStates();
    if (currentFindings.length === 0 && !state.aborted) {
      showEmptyState('empty-clean');
    }

    if (aiErrors.length > 0) {
      aiErrorsList.innerHTML = '';
      aiErrorsList.classList.remove('hidden');
      aiErrors.forEach(addAIError);
    }
  }

  btnScan.addEventListener('click', async function() {
    chrome.storage.local.remove('iaVerdicts');
    btnScan.disabled = true;
    btnDownload.disabled = true;
    btnExportJson.disabled = true;
    if (btnReportQuick) btnReportQuick.disabled = true;
    progressBar.classList.remove('hidden');
    progressFill.classList.remove('indeterminate');
    progressFill.style.width = '5%';
    resultsSection.classList.add('hidden');
    hideAllEmptyStates();
    showStages(true);
    resetStages();
    clearResults();
    if (scriptListEl) { scriptListEl.style.display = 'none'; scriptListEl.innerHTML = ''; }
    patternSuggestions = [];
    if (scanSourceUrl) scanSourceUrl.style.display = 'none';
    if (validationPanel) validationPanel.style.display = 'none';

    try {
      // 1. Obtener pestaña activa
      var tabs = await new Promise(function(resolve) {
        chrome.tabs.query({ active: true, currentWindow: true }, resolve);
      });
      var tab = tabs && tabs[0];
      if (!tab || !tab.id) {
        setStatus('Error: no hay pestana activa.');
        btnScan.disabled = false;
        btnScan.textContent = 'Iniciar Escaneo';
        progressBar.classList.add('hidden');
        return;
      }

      // 2. Validar capacidades
      setStatus('Validando capacidades...');
      if (validationPanel) validationPanel.style.display = 'block';
      if (validationItems) validationItems.innerHTML = '<div class="validation-item"><span class="val-checking">Verificando conexiones...</span></div>';

      var valResult = await new Promise(function(resolve) {
        chrome.runtime.sendMessage({ action: 'validateCapabilities' }, function(resp) {
          if (chrome.runtime.lastError) resolve({ results: [] });
          else resolve(resp || { results: [] });
        });
      });

      var vResults = (valResult && valResult.results) || [];
      if (validationItems && vResults.length > 0) {
        validationItems.innerHTML = vResults.map(function(r) {
          var icon = r.status === 'ok' ? '✓' : r.status === 'error' ? '✗' : r.status === 'warning' ? '⚠' : '—';
          var cls = 'val-' + r.status;
          return '<div class="validation-item">' +
            '<span class="' + cls + '">' + icon + ' ' + escapeHtml(r.name) + '</span>' +
            '<span class="val-msg">' + escapeHtml(r.message) + '</span>' +
            '</div>';
        }).join('');
      }

      var hasCritical = vResults.some(function(r) { return r.status === 'error' && r.name === 'Almacenamiento'; });
      if (hasCritical) {
        setStatus('Error critico en almacenamiento. No se puede escanear.');
        progressBar.classList.add('hidden');
        btnScan.disabled = false;
        btnScan.textContent = 'Iniciar Escaneo';
        return;
      }

      var hasIssues = vResults.some(function(r) { return r.status === 'error' || r.status === 'warning'; });
      setStatus(hasIssues ? 'Advertencias detectadas. Continuando en 2s...' : 'Todo OK. Iniciando escaneo...');
      progressFill.style.width = '15%';

      await new Promise(function(r) { setTimeout(r, hasIssues ? 2000 : 1000); });
      if (validationPanel) validationPanel.style.display = 'none';

      // 3. Obtener scripts de la pagina
      setStatus('Detectando scripts...');
      progressFill.style.width = '25%';

      var scriptResponse = await new Promise(function(resolve) {
        chrome.tabs.sendMessage(tab.id, { action: 'getScripts' }, function(response) {
          if (chrome.runtime.lastError) {
            chrome.scripting.executeScript(
              { target: { tabId: tab.id }, files: ['content.js'] },
              function() {
                setTimeout(function() {
                  chrome.tabs.sendMessage(tab.id, { action: 'getScripts' }, function(r2) {
                    resolve(r2);
                  });
                }, 200);
              }
            );
          } else {
            resolve(response);
          }
        });
      });

      if (!scriptResponse || !Array.isArray(scriptResponse.scripts)) {
        setStatus('No se encontraron scripts en esta pagina.');
        progressBar.classList.add('hidden');
        btnScan.disabled = false;
        btnScan.textContent = 'Iniciar Escaneo';
        return;
      }

      progressFill.style.width = '30%';
      setStatus('Lanzando escaneo en background...');

      // 4. Iniciar escaneo (fire-and-forget)
      chrome.runtime.sendMessage({
        action: 'startScan',
        scripts: scriptResponse.scripts,
        htmlData: scriptResponse.htmlData || null,
        tabUrl: tab.url,
        tabId: tab.id,
        sendTelegram: chkTelegram.checked,
      }, function() {
        if (chrome.runtime.lastError) { /* ignorar */ }
        showRunningUI(tab.url, 30, 'Escaneo en progreso... puedes cerrar este popup.');
      });

    } catch (err) {
      if (validationPanel) validationPanel.style.display = 'none';
      setStatus('Error inesperado: ' + err.message);
      progressBar.classList.add('hidden');
      btnScan.disabled = false;
      btnScan.textContent = 'Iniciar Escaneo';
    }
  });

  if (btnStop) {
    btnStop.addEventListener('click', function() {
      btnStop.disabled = true;
      btnStop.textContent = 'Deteniendo...';
      setStatus('Deteniendo escaneo...');
      chrome.runtime.sendMessage({ action: 'stopScan' }, function() {
        if (chrome.runtime.lastError) { /* ignorar */ }
      });
    });
  }

  if (btnReportQuick) {
    btnReportQuick.addEventListener('click', function() { exportReport('quick'); });
  }

  var btnDlSugg = document.getElementById('btn-download-suggestions');
  if (btnDlSugg) {
    btnDlSugg.addEventListener('click', function() {
      chrome.storage.local.get(['patternSuggestions'], function(data) {
        var ps = data.patternSuggestions;
        if (!ps || !ps.items || !ps.items.length) return;
        var json = JSON.stringify({ generatedAt: new Date().toISOString(), suggestions: ps.items }, null, 2);
        var blob = new Blob([json], { type: 'application/json' });
        var url = URL.createObjectURL(blob);
        var a = document.createElement('a');
        a.href = url;
        a.download = 'pattern-suggestions-' + Date.now() + '.json';
        a.click();
        URL.revokeObjectURL(url);
      });
    });
  }

  var btnClrSugg = document.getElementById('btn-clear-suggestions');
  if (btnClrSugg) {
    btnClrSugg.addEventListener('click', function() {
      chrome.storage.local.remove('patternSuggestions', function() {
        refreshPatternSuggestionsUI();
      });
    });
  }

  btnDownload.addEventListener('click', () => {
    if (!currentFindings.length) return;
    // Pre-guard: si todo esta oculto, no gastar IA en limpiar para luego no exportar nada.
    const pre = buildExportList(currentFindings, false);
    if (pre.list.length === 0 && pre.hiddenThirdParty > 0) {
      setStatus('Nada que exportar: todo son URLs de terceros ocultas');
      return;
    }
    maybeCleanBeforeReport((cleaned) => {
      const exp = buildExportList(currentFindings, cleaned);
      if (exp.list.length === 0 && exp.hiddenThirdParty > 0) {
        setStatus('Nada que exportar: todo son URLs de terceros ocultas');
        return;
      }
      sendDebug('EXPORT', 'start', 'Exportando CSV...');
      const removedFp = currentFindings.length - exp.hiddenThirdParty - exp.list.length;
      const hiddenNote = hiddenThirdPartyNote(exp.hiddenThirdParty);
      const { blob } = generateCSV(exp.list);
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `js-recon-${Date.now()}.csv`;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
      setStatus((cleanFailedNotice || ('CSV descargado.' + (cleaned ? ' (' + removedFp + ' falso(s) positivo(s) eliminado(s))' : ''))) + hiddenNote);
    });
  });

  btnExportJson.addEventListener('click', () => {
    if (!currentFindings.length) return;
    const pre = buildExportList(currentFindings, false);
    if (pre.list.length === 0 && pre.hiddenThirdParty > 0) {
      setStatus('Nada que exportar: todo son URLs de terceros ocultas');
      return;
    }
    maybeCleanBeforeReport((cleaned) => {
      const exp = buildExportList(currentFindings, cleaned);
      if (exp.list.length === 0 && exp.hiddenThirdParty > 0) {
        setStatus('Nada que exportar: todo son URLs de terceros ocultas');
        return;
      }
      const removedFp = currentFindings.length - exp.hiddenThirdParty - exp.list.length;
      const hiddenNote = hiddenThirdPartyNote(exp.hiddenThirdParty);
      const { blob } = generateJSON(exp.list, { hiddenThirdParty: exp.hiddenThirdParty });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `js-recon-${Date.now()}.json`;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
      setStatus((cleanFailedNotice || ('JSON exportado.' + (cleaned ? ' (' + removedFp + ' falso(s) positivo(s) eliminado(s))' : ''))) + hiddenNote);
    });
  });

  // Severity filter handling
  severityFilters.forEach(btn => {
    btn.addEventListener('click', (e) => {
      const checkbox = btn.querySelector('input[type="checkbox"]');
      const severity = btn.dataset.severity;
      if (e.target === checkbox || e.target.tagName === 'INPUT') return; // let native checkbox handle it
      checkbox.checked = !checkbox.checked;
      if (checkbox.checked) {
        activeSeverities.add(severity === 'all' ? 'all' : severity);
        btn.classList.add('active');
      } else {
        activeSeverities.delete(severity === 'all' ? 'all' : severity);
        btn.classList.remove('active');
      }
      renderFindings();
    });
    btn.querySelector('input[type="checkbox"]')?.addEventListener('change', (e) => {
      const severity = btn.dataset.severity;
      if (e.target.checked) {
        activeSeverities.add(severity === 'all' ? 'all' : severity);
        btn.classList.add('active');
      } else {
        activeSeverities.delete(severity === 'all' ? 'all' : severity);
        btn.classList.remove('active');
      }
      renderFindings();
    });
  });

  // Tabs de modo del launcher multi-session
  document.querySelectorAll('#tab-manual .mode-btn').forEach(function(btn) {
    btn.addEventListener('click', function() {
      document.querySelectorAll('#tab-manual .mode-btn').forEach(function(b) { b.classList.remove('active'); });
      btn.classList.add('active');
      msCurrentMode = btn.dataset.mode;
    });
  });

  // Launcher: botón + Lanzar
  if (msLaunchBtn) {
    msLaunchBtn.addEventListener('click', function() {
      var url = msUrlInput ? msUrlInput.value.trim() : '';
      if (!url || !url.startsWith('http')) {
        if (msLaunchError) { msLaunchError.textContent = 'Ingresa una URL válida (http o https).'; msLaunchError.style.display = 'block'; }
        return;
      }
      if (msLaunchError) msLaunchError.style.display = 'none';
      var runningCount = manualSessions.filter(function(s) { return s.status === 'running'; }).length;
      if (runningCount >= MAX_MANUAL_SESSIONS_RUNNING) {
        if (msLaunchError) {
          msLaunchError.textContent = 'Máximo ' + MAX_MANUAL_SESSIONS_RUNNING + ' sesiones simultáneas. Detén alguna primero.';
          msLaunchError.style.display = 'block';
        }
        return;
      }
      var sessionId = 'ms_' + Date.now();
      var newSession = {
        id: sessionId, url: url, status: 'running', mode: msCurrentMode,
        startedAt: new Date().toISOString(), finishedAt: null,
        findings: [], error: null, scriptsScanned: 0, scriptUrls: [],
      };
      var updatedSessions = manualSessions.concat([newSession]);
      chrome.storage.local.set({ manualSessions: updatedSessions }, function() {
        chrome.runtime.sendMessage({ action: 'launchManualSession', sessionId: sessionId, url: url, mode: msCurrentMode });
        if (msUrlInput) msUrlInput.value = '';
      });
    });
  }

  // Limpiar completadas
  if (msClearBtn) {
    msClearBtn.addEventListener('click', function() {
      chrome.storage.local.get('manualSessions', function(r) {
        var sessions = (r.manualSessions || []).filter(function(s) { return s.status === 'running'; });
        chrome.storage.local.set({ manualSessions: sessions });
      });
    });
  }

});
