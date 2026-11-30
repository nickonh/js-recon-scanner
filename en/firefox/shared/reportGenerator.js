// reportGenerator.js — Generador de reporte HTML autocontenido
// Sin dependencias de Chrome/Firefox APIs. Recibe ReportData, devuelve string HTML.

function generateReport(data) {
  var SORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

  function esc(str) {
    return String(str || '')
      .replace(/&/g, '&amp;').replace(/</g, '&lt;')
      .replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  }

  // El CSS de pista/evidencia solo se emite si el reporte dibuja alguno de esos bloques.
  var usesLeadCss = false;

  // Bloque de pista (finding.lead) de la IA: solo si lead es un objeto plano. Todo con esc().
  function leadHtml(f) {
    var prevCss = usesLeadCss;
    try { return leadHtmlRaw(f); } catch (e) { usesLeadCss = prevCss; return ''; }
  }

  function leadHtmlRaw(f) {
    var l = f && f.lead;
    if (!l || typeof l !== 'object' || Array.isArray(l)) return '';
    usesLeadCss = true;
    var h = '<div class="r-lead">';
    var linea = l.tipo === 'idor'
      ? [l.metodo, l.endpoint].filter(Boolean).map(esc).join(' ')
      : (l.fuente || l.sumidero ? esc(l.fuente || '?') + ' &#x2192; ' + esc(l.sumidero || '?') : esc(l.endpoint || ''));
    if (linea) h += '<div class="r-lead-flow">' + linea + '</div>';
    if (l.tipo !== 'idor' && l.endpoint && (l.fuente || l.sumidero)) {
      h += '<div class="r-lead-meta">' + esc([l.metodo, l.endpoint].filter(Boolean).join(' ')) + '</div>';
    }
    if (l.parametro) h += '<div class="r-lead-meta">Par&#xE1;metro: ' + esc(l.parametro) + '</div>';
    if (l.hipotesis) h += '<div class="r-lead-text">' + esc(l.hipotesis) + '</div>';
    if (l.confianza) h += '<div class="r-lead-meta">Confianza: ' + esc(l.confianza) + '</div>';
    if (l.fragmento) h += '<pre class="r-lead-code">' + esc(l.fragmento) + '</pre>';
    return h + '</div>';
  }

  // Ficha de validacion (catalogo findingCatalog.js). Todo valor se escapa con esc();
  // solo las referencias https se enlazan, el resto se muestra como texto.
  function renderFicha(ficha) {
    if (!ficha || typeof ficha !== 'object') return '';
    var h = '<details class="r-ficha"><summary>Ficha de validaci&#xF3;n</summary><div class="r-ficha-body">';
    var cwes = Array.isArray(ficha.cwe) ? ficha.cwe : [];
    h += '<div class="r-ficha-meta">' + esc(ficha.categoria || '') +
      (cwes.length ? ' &middot; ' + cwes.map(esc).join(', ') : '') + '</div>';
    if (ficha.prioridad) {
      h += '<div class="r-ficha-meta">Prioridad VRT estimada: ' + esc(ficha.prioridad) +
        ' (verificar en bugcrowd.com/vrt)</div>';
    }
    if (ficha.impacto) h += '<div class="r-ficha-title">Impacto</div><div class="r-ficha-text">' + esc(ficha.impacto) + '</div>';
    var pasos = Array.isArray(ficha.pasos) ? ficha.pasos : [];
    if (pasos.length) {
      h += '<div class="r-ficha-title">Pasos de validaci&#xF3;n</div><ol class="r-ficha-steps">' +
        pasos.map(function(p) { return '<li>' + esc(p) + '</li>'; }).join('') + '</ol>';
    }
    var cmds = Array.isArray(ficha.comandos) ? ficha.comandos : [];
    if (cmds.length) {
      h += '<div class="r-ficha-title">Comandos</div>';
      if (ficha.aviso) h += '<div class="r-ficha-aviso">' + esc(ficha.aviso) + '</div>';
      if (!ficha.valorSustituido && cmds.some(function(c) { return String(c.comando || '').indexOf('<VALOR>') !== -1; })) {
        h += '<div class="r-ficha-text">Sustituye &lt;VALOR&gt; por el valor del hallazgo (arriba).</div>';
      }
      cmds.forEach(function(c) {
        h += '<div class="r-ficha-cmdtitle">' + esc(c.titulo || '') + '</div>' +
          '<pre class="r-cmd">' + esc(c.comando || '') + '</pre>' +
          (c.nota ? '<div class="r-ficha-note">' + esc(c.nota) + '</div>' : '');
      });
    }
    var evid = Array.isArray(ficha.evidencia) ? ficha.evidencia : [];
    if (evid.length) {
      usesLeadCss = true;
      h += '<div class="r-evidencia"><div class="r-evidencia-title">Evidencia a adjuntar</div><ul>' +
        evid.map(function(e) { return '<li>&#x2610; ' + esc(e) + '</li>'; }).join('') + '</ul></div>';
    }
    var refs = Array.isArray(ficha.referencias) ? ficha.referencias : [];
    if (refs.length) {
      h += '<div class="r-ficha-title">Referencias</div><ul class="r-ficha-refs">' +
        refs.map(function(r) {
          var u = String((r && r.url) || '');
          var label = esc((r && r.label) || u);
          return '<li>' + (u.indexOf('https://') === 0
            ? '<a href="' + esc(u) + '" target="_blank" rel="noopener noreferrer">' + label + '</a>'
            : label) + '</li>';
        }).join('') + '</ul>';
    }
    return h + '</div></details>';
  }

  function fichaHtml(f) {
    if (typeof getFichaFor !== 'function') return '';
    try { return renderFicha(getFichaFor(f)); } catch (e) { return ''; }
  }

  var riskColors = {
    critical: { bg: '#3d0000', color: '#ff6b6b', border: '#ff3b3b' },
    high:     { bg: '#3d1a00', color: '#ffaa44', border: '#ff9100' },
    medium:   { bg: '#3d3300', color: '#dddd66', border: '#ffd700' },
    low:      { bg: '#003300', color: '#66dd66', border: '#3bb300' },
    info:     { bg: '#001133', color: '#6688dd', border: '#5599ee' },
  };

  var stats    = data.globalStats || { critical: 0, high: 0, medium: 0, low: 0, info: 0, scriptsScanned: 0 };
  var risk     = data.globalRisk || 'info';
  var rc       = riskColors[risk] || riskColors.info;
  var dateStr  = (data.generatedAt || '').replace('T', ' ').substring(0, 16) + ' UTC';
  var typeLabel = data.reportType === 'full' ? 'Completo (IA)' : data.reportType === 'redteam' ? 'Red Team' : 'Rápido';

  var targetUrls = (data.targets || []).map(function(t) { return t.url; }).filter(Boolean);
  var targetDisplay = targetUrls.length === 1 ? targetUrls[0]
    : targetUrls.length > 1 ? targetUrls.length + ' targets'
    : 'N/A';

  // Sort all findings by severity
  var allFindings = [];
  (data.targets || []).forEach(function(t) {
    (t.findings || []).forEach(function(f) {
      allFindings.push(Object.assign({}, f));
    });
  });
  allFindings.sort(function(a, b) {
    var aV = a.severity in SORDER ? SORDER[a.severity] : 4;
    var bV = b.severity in SORDER ? SORDER[b.severity] : 4;
    if (aV !== bV) return aV - bV;
    var aC = CONFIDENCE_ORDER[computeConfidence(a)];
    var bC = CONFIDENCE_ORDER[computeConfidence(b)];
    return aC - bC;
  });

  var isRedTeam = data.reportType === 'redteam';
  var ACTIONABLE_SEV = { critical: true, high: true, medium: true };
  if (isRedTeam) {
    // Build set of URLs that have an iaVerdict
    var urlsWithVerdict = new Set((data.targets || []).filter(function(t) { return t.iaVerdict; }).map(function(t) { return t.url; }));
    allFindings = allFindings.filter(function(f) {
      if (!ACTIONABLE_SEV[f.severity]) return false;
      return f.source === 'deepia' || f.aiEnriched || f.attackVector || urlsWithVerdict.has(f.url);
    });
    // Recompute stats from filtered findings so stats row reflects redteam scope
    var filteredStats = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    allFindings.forEach(function(f) {
      if (f.aiVerdict && typeof f.aiVerdict === 'object' && f.aiVerdict.isFalsePositive === true) return;
      if (f.severity in filteredStats) filteredStats[f.severity]++;
    });
    stats = Object.assign({}, stats, filteredStats);
  }

  // Particion FP (pulido reporte): los hallazgos que la IA marco isFalsePositive salen de la
  // lista principal y van a la seccion "Descartados por IA". En redteam se descartan
  // por completo (vista curada de explotacion, los FP son ruido).
  function isRejectedByAI(f) {
    return !!(f && f.aiVerdict && typeof f.aiVerdict === 'object' && f.aiVerdict.isFalsePositive === true);
  }
  var mainFindings = allFindings.filter(function(f) { return !isRejectedByAI(f); });
  // Con limpieza IA previa (data.cleanedByAI) los FP ya se eliminaron: no hay seccion de descartados.
  var cleaned = data.cleanedByAI && typeof data.cleanedByAI === 'object' ? data.cleanedByAI : null;
  var rejectedFindings = (isRedTeam || cleaned) ? [] : allFindings.filter(isRejectedByAI);
  var cleanedHtml = cleaned
    ? '<div class="r-meta-item"><span class="r-meta-value">Limpieza IA: ' + (Number(cleaned.removed) || 0) +
      ' falso(s) positivo(s) eliminado(s)' + (cleaned.partial ? ' (parcial)' : '') + '</span></div>'
    : '';
  // Terceros ocultos por el toggle del popup: nunca se omiten en silencio.
  var hiddenTP = Number(data.hiddenThirdParty) || 0;
  var hiddenTPHtml = hiddenTP > 0
    ? '<div class="r-meta-item"><span class="r-meta-value">' + hiddenTP + ' URL(s) de terceros ocultas</span></div>'
    : '';

  // --- Triage: pepitas y particion (shared/triage.js) ---
  // Sin triage.js cargado (typeof guard) el reporte sale exactamente como antes.
  var triageOn = (typeof pickPepitas === 'function' && typeof classifyFinding === 'function');
  var pepitas = [];
  if (triageOn) { try { pepitas = pickPepitas(mainFindings, 5) || []; } catch (e) { pepitas = []; } }

  function grupoDe(f) {
    if (!triageOn) return 'reportable';
    try { var c = classifyFinding(f); return (c && c.grupo === 'postura') ? 'postura' : 'reportable'; } catch (e) { return 'reportable'; }
  }
  var gruposFindings = mainFindings.map(grupoDe);
  var nReportables = gruposFindings.filter(function(g) { return g === 'reportable'; }).length;
  var nPostura = gruposFindings.length - nReportables;
  // Anclas por indice solo cuando hay pepitas posibles (un reporte de pura postura no cambia).
  var triageAnchors = triageOn && nReportables > 0;
  // Particion en dos listas solo con al menos un reportable y algo de postura que plegar.
  var particionActiva = triageOn && nReportables > 0 && nPostura > 0;

  var usesTriageCss = false;

  // Motivos del orden: codigos fijos de triage.js traducidos a frases; nunca texto del sitio.
  function razonTexto(codigo) {
    var c = String(codigo == null ? '' : codigo);
    if (/^P[1-5]$/.test(c)) return c;
    if (c === 'sev') return 'por severidad';
    if (c === 'ia') return 'confirmado por IA';
    if (c === 'consulta') return 'consulta capturada';
    if (c === 'ejemplo') return 'valor de ejemplo';
    if (c === 'tercero') return 'tercero';
    return '';
  }

  function razonesHtml(razones) {
    var arr = Array.isArray(razones) ? razones : [];
    var txt = arr.map(function(r) { return razonTexto(r); }).filter(Boolean);
    if (!txt.length) return '';
    return '<div class="r-pepita-razones">' + txt.map(esc).join(' &middot; ') + '</div>';
  }

  // Bloque "Donde vive la consulta": estructura inferida del codigo, todo escapado.
  function consultaHtml(c) {
    var h = '<div class="r-consulta"><div class="r-consulta-title">Donde vive la consulta</div>';
    var body = '';
    var valida = false;
    try { valida = !!(c && typeof c === 'object' && !Array.isArray(c)); } catch (e) { valida = false; }
    if (valida) {
      var frag = typeof c.fragmento === 'string' ? c.fragmento : '';
      if (frag) body += '<pre class="r-consulta-code">' + esc(frag) + '</pre>';
      var metodo = typeof c.metodo === 'string' ? c.metodo : '';
      var url = typeof c.url === 'string' ? c.url : '';
      if (metodo || url) {
        body += '<div class="r-consulta-meta">M&#xE9;todo: ' + esc(metodo || '?') +
          ' &middot; URL: ' + esc(url || '?') + '</div>';
      }
      var cabs = Array.isArray(c.cabeceras) ? c.cabeceras : [];
      var nombres = cabs.filter(function(x) { return typeof x === 'string' && x; }).map(esc);
      if (nombres.length) body += '<div class="r-consulta-meta">Cabeceras: ' + nombres.join(', ') + '</div>';
      var cuerpo = typeof c.cuerpo === 'string' ? c.cuerpo : '';
      var auth = typeof c.autenticacion === 'string' ? c.autenticacion : '';
      if (cuerpo || auth) {
        body += '<div class="r-consulta-meta">Cuerpo: ' + esc(cuerpo || '?') +
          ' &middot; Autenticaci&#xF3;n: ' + esc(auth || '?') + '</div>';
      }
    }
    if (!body) body = '<div class="r-consulta-empty">no se encontro una llamada de red cerca del valor</div>';
    return h + body + '</div>';
  }

  function pepitaHtml(p, idxCard) {
    var f = (p && p.finding) || {};
    var c = riskColors[f.severity] || riskColors.info;
    var h = '<div class="r-pepita">' +
      '<div class="r-finding-header">' +
        '<div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">' +
          '<span class="r-finding-name">' + esc(f.patternName || 'Unknown') + '</span>' +
          '<span class="r-pepita-score">Puntaje orientativo: ' + (Number(p.puntaje) || 0) + '</span>' +
        '</div>' +
        '<span class="r-badge" style="background:' + c.bg + ';color:' + c.color + '">' +
          esc(String(f.severity || 'info').toUpperCase()) +
        '</span>' +
      '</div>' +
      // Valor completo, sin recortar ni enmascarar (la tarjeta de abajo si recorta a 300).
      '<div class="r-finding-match">' + esc(f.match || '') + '</div>' +
      razonesHtml(p.razones) +
      consultaHtml(f.consulta);
    var scripts = Array.isArray(p.scripts) ? p.scripts : [];
    if (scripts.length) {
      // Un hallazgo colapsado trae varios scripts (sources) con el mismo contexto:
      // se pinta una sola vez para no repetir 300 caracteres en cada url.
      var ctxVistos = {};
      h += '<ul class="r-pepita-scripts">' + scripts.map(function(s) {
        var su = (s && typeof s.url === 'string') ? s.url : '';
        var sc = (s && typeof s.context === 'string') ? s.context : '';
        var ctxRepetido = !!sc && ctxVistos[sc] === true;
        if (sc) ctxVistos[sc] = true;
        return '<li><span class="r-pepita-script">' + esc(su || '(sin url)') + '</span>' +
          (sc && !ctxRepetido ? ' <span class="r-pepita-ctx">' + esc(sc) + '</span>' : '') + '</li>';
      }).join('') + '</ul>';
    }
    if (idxCard >= 0) {
      h += '<a class="r-pepita-link" href="#r-f-' + idxCard + '">Ver la tarjeta completa</a>';
    }
    h += '<div class="r-pepita-note">estructura inferida del c&#xF3;digo; validar a mano &middot; ' +
      'puntaje orientativo, no una garant&#xED;a de bounty</div>';
    return h + '</div>';
  }

  var pepitasHtml = '';
  if (pepitas.length > 0) {
    usesTriageCss = true;
    pepitasHtml = '<section class="r-section r-pepitas">' +
      '<div class="r-section-title">Pepitas</div>';
    pepitas.forEach(function(p) {
      var idxCard = (p && p.finding) ? mainFindings.indexOf(p.finding) : -1;
      pepitasHtml += pepitaHtml(p, idxCard);
    });
    pepitasHtml += '</section>';
  }

  // --- Stats row ---
  var statsHtml = '<div class="r-stats">';
  [['critical','CRITICAL'],['high','HIGH'],['medium','MEDIUM'],['low','LOW'],['info','INFO']].forEach(function(p) {
    var c = riskColors[p[0]];
    statsHtml += '<div class="r-stat" style="border-color:' + c.border + '">' +
      '<span class="r-stat-n" style="color:' + c.color + '">' + (stats[p[0]] || 0) + '</span>' +
      '<span class="r-stat-label">' + p[1] + '</span>' +
      '</div>';
  });
  statsHtml += '</div>';

  // --- IA section (full report only) ---
  var iaHtml = '';
  if (data.reportType === 'full') {
    var targetsWithIa = (data.targets || []).filter(function(t) { return t.iaVerdict; });
    if (targetsWithIa.length > 0) {
      iaHtml = '<section class="r-section">' +
        '<div class="r-section-title">An&#xE1;lisis IA &#x2014; Correlaci&#xF3;n global</div>';
      targetsWithIa.forEach(function(t) {
        var iv = t.iaVerdict;
        var fname = (t.url.split('/').pop().split('?')[0] || t.url).substring(0, 60);
        var fcount = (t.findings || []).length;
        var corrText = iv.correlationResult || '';
        var riskText = iv.riskAndAttackVector || '';
        var corrRefs = iv.correlationReferences || [];
        var riskRefs  = iv.riskReferences || [];

        function refsHtml(refs) {
          if (!refs || !refs.length) return '';
          return '<div style="margin-top:5px">' + refs.map(function(r) {
            if (!r || !(typeof isTrustedRefUrl === 'function' && isTrustedRefUrl(String(r.url || '')))) return '';
            return '<a class="r-ref" href="' + esc(r.url) + '" target="_blank">' + esc(r.label) + ' &#x2197;</a>';
          }).join('') + '</div>';
        }

        iaHtml += '<div class="r-ia-summary">' +
          '<div class="r-ia-summary-header">&#x1F4E6; ' + esc(fname) + ' &mdash; ' + fcount + ' findings</div>' +
          (corrText ?
            '<div class="r-green-block">' +
              '<div class="r-block-title">&#x1F7E2; Correlaci&#xF3;n</div>' +
              '<div class="r-block-text">' + esc(corrText) + '</div>' +
              refsHtml(corrRefs) +
            '</div>' : '') +
          (riskText ?
            '<div class="r-red-block" style="margin-top:8px">' +
              '<div class="r-block-title">&#x1F534; Riesgo &amp; Vector de ataque</div>' +
              '<div class="r-block-text">' + esc(riskText) + '</div>' +
              refsHtml(riskRefs) +
            '</div>' : '') +
        '</div>';
      });
      iaHtml += '</section>';
    }
  }

  // --- Suggested targets section ---
  var sugHtml = '';
  if ((data.suggestedTargets || []).length > 0 && data.reportType !== 'redteam') {
    sugHtml = '<section class="r-section"><div class="r-section-title">Endpoints / Directorios detectados por IA</div>';
    data.suggestedTargets.forEach(function(t) {
      sugHtml +=
        '<div class="r-finding" style="border-left-color:#3bb300">' +
          '<div class="r-finding-header">' +
            '<span class="r-finding-name">' + esc(t.url) + '</span>' +
            '<span class="r-badge" style="background:#1a2a1a;color:#3bb300;border:1px solid #3bb300">' + esc(t.source.toUpperCase()) + '</span>' +
          '</div>' +
          '<div class="r-finding-meta">' + esc(t.patternName) + (t.addedAt ? ' &middot; ' + esc(t.addedAt.substring(0,19).replace('T',' ')) : '') + '</div>' +
        '</div>';
    });
    sugHtml += '</section>';
  }

  // --- Findings section ---
  // Tarjeta completa de un hallazgo. El id por indice permite el ancla desde la pepita.
  function findingCardHtml(f, idx) {
    var c = riskColors[f.severity] || riskColors.info;
    var conf = computeConfidence(f);
    var badgeHtml =
      conf === 'alta' ? '<span class="r-badge badge-conf-alta">Confirmado IA &middot; Alta</span>' :
      conf === 'media' ? '<span class="r-badge badge-conf-media">Patr&#xF3;n &middot; Media</span>' :
      '<span class="r-badge badge-conf-baja">Patr&#xF3;n &middot; Baja</span>';
    var fUrl = f.url || '';
    var fTs  = f.timestamp ? f.timestamp.replace('T', ' ').substring(0, 19) : '';

    return '<div class="r-finding"' + (triageAnchors ? ' id="r-f-' + idx + '"' : '') +
      ' style="border-left-color:' + c.color + '">' +
        '<div class="r-finding-header">' +
          '<div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">' +
            '<span class="r-finding-name">' + esc(f.patternName || 'Unknown') + '</span>' +
            badgeHtml +
          '</div>' +
          '<span class="r-badge" style="background:' + c.bg + ';color:' + c.color + '">' +
            esc((f.severity || 'info').toUpperCase()) +
          '</span>' +
        '</div>' +
        '<div class="r-finding-meta">' + esc(fUrl) + (fTs ? ' &middot; ' + fTs : '') + '</div>' +
        '<div class="r-finding-match">' + esc((f.match || '').substring(0, 300)) + '</div>' +
        (f.aiNote ? '<div class="r-finding-ainote">IA: ' + esc(f.aiNote) + '</div>' : '') +
        leadHtml(f) +
        fichaHtml(f) +
        (f.aiVerdict ?
          '<div class="r-risk-block">' +
            '<div class="r-block-title">Riesgo &amp; Vector</div>' +
            '<div class="r-block-text">' +
              ((typeof f.aiVerdict === 'object' && f.aiVerdict.isFalsePositive === true)
                ? '&#x2298; Falso positivo (IA): ' + esc(f.aiVerdict.falsePositiveReason || '') + '<br>'
                : '') +
              (typeof f.aiVerdict === 'string'
                ? esc(f.aiVerdict)
                : (f.aiVerdict.description ? 'Qu&#xE9; es: ' + esc(f.aiVerdict.description) + '<br>' : '') +
                  (f.aiVerdict.attackVector ? 'Vector: ' + esc(f.aiVerdict.attackVector) : '')
              ) +
            '</div>' +
          '</div>' : '') +
        (isRedTeam && f.attackVector ?
          '<div class="r-risk-block" style="border-left-color:#f0a500">' +
            '<div class="r-block-title" style="color:#f0a500">&#x1F3F9; Attack Vector</div>' +
            '<div class="r-block-text">' + esc(f.attackVector) + '</div>' +
          '</div>' : '') +
        (isRedTeam ?
          '<div class="r-redteam-hint">Red Team scope: exploit ' +
            esc((f.severity || 'medium').toUpperCase()) +
            ' &mdash; verify in authorized environment' +
          '</div>' : '') +
      '</div>';
  }

  // Particion reportable vs postura: la postura queda en un <details> cerrado con su conteo.
  var findingsHtml = '';
  var reportablesHtml = '';
  var posturaHtml = '';
  mainFindings.forEach(function(f, idx) {
    var card = findingCardHtml(f, idx);
    if (particionActiva && gruposFindings[idx] === 'postura') posturaHtml += card;
    else reportablesHtml += card;
  });
  if (particionActiva) {
    usesTriageCss = true;
    findingsHtml =
      '<div class="r-section-sub">Reportables (' + nReportables + ')</div>' + reportablesHtml +
      '<details class="r-postura"><summary>Postura y reconocimiento &mdash; ' + nPostura +
        ' hallazgo(s)</summary><div class="r-postura-body">' + posturaHtml + '</div></details>';
  } else {
    findingsHtml = reportablesHtml;
  }

  // --- Seccion "Descartados por IA" (pulido reporte) ---
  var rejectedHtml = '';
  if (rejectedFindings.length > 0) {
    rejectedHtml =
      '<section class="r-section"><details class="r-rejected">' +
        '<summary>Descartados por IA &mdash; ' + rejectedFindings.length + ' hallazgo(s) marcados como falso positivo</summary>' +
        '<p class="r-rejected-note">La IA identific&#xF3; estos hallazgos como falsos positivos. Excluidos de los conteos y del riesgo global. Se listan para auditor&#xED;a.</p>';
    rejectedFindings.forEach(function(f) {
      var rUrl = f.url || '';
      var rTs  = f.timestamp ? f.timestamp.replace('T', ' ').substring(0, 19) : '';
      var reason = (f.aiVerdict && f.aiVerdict.falsePositiveReason) || '(sin motivo indicado)';
      rejectedHtml +=
        '<div class="r-finding r-finding--rejected">' +
          '<div class="r-finding-header">' +
            '<div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">' +
              '<span class="r-finding-name">' + esc(f.patternName || 'Unknown') + '</span>' +
            '</div>' +
            '<span class="r-badge r-badge--muted">' + esc((f.severity || 'info').toUpperCase()) + ' &middot; descartado</span>' +
          '</div>' +
          '<div class="r-finding-meta">' + esc(rUrl) + (rTs ? ' &middot; ' + rTs : '') + '</div>' +
          '<div class="r-finding-match">' + esc((f.match || '').substring(0, 300)) + '</div>' +
          '<div class="r-rejected-reason"><strong>Motivo IA:</strong> ' + esc(reason) + '</div>' +
        '</div>';
    });
    rejectedHtml += '</details></section>';
  }

  // --- Mapa de la superficie (IA) ---
  // Compuerta: >=1 hallazgo con lead objeto plano o >=1 "[DIA] URL reconstruida". La
  // "Superficie de API expuesta" (agregador regex) por si sola no la abre. Sin compuerta
  // o con <3 endpoints distintos devuelve '' (HTML identico al de antes).
  // En Red Team la compuerta solo abre por leads: "[DIA] URL reconstruida" es info y se filtra.
  function renderSurfaceMap(findings, tabUrl, iaCoverage) {
    function isLead(f) { return !!(f && f.lead && typeof f.lead === 'object' && !Array.isArray(f.lead)); }
    var gate = findings.some(function(f) { return isLead(f) || (f && f.patternName === '[DIA] URL reconstruida'); });
    if (!gate) return '';
    var eps = Object.create(null); // href normalizado -> { u: URL, scripts: [], lead: '', abierto: bool }
    function addEndpoint(raw, script, leadType, abierto) {
      var s = String(raw || '').trim();
      if (!s || /^[\/\\]{2}/.test(s)) return;
      var u;
      try {
        if (/^[a-z][a-z0-9+.-]*:/i.test(s)) u = new URL(s);
        else if (tabUrl) u = new URL(s, tabUrl);
        else return;
      } catch (e) { return; }
      if (u.protocol !== 'http:' && u.protocol !== 'https:') return;
      u.hash = '';
      if (u.pathname.length > 1 && u.pathname.charAt(u.pathname.length - 1) === '/') u.pathname = u.pathname.replace(/\/+$/, '') || '/';
      var key = u.href;
      var e = eps[key] || (eps[key] = { u: u, scripts: [], lead: '', abierto: false });
      if (script && e.scripts.indexOf(script) === -1) e.scripts.push(script);
      if (leadType && !e.lead) e.lead = leadType;
      // Senalamiento: la llamada capturada no muestra credencial visible. Se valida a mano.
      if (abierto) e.abierto = true;
    }
    // Solo consulta.autenticacion === 'ninguna-visible'; nunca visible, cookie ni desconocida.
    function esAbierto(f) {
      try {
        var c = f && f.consulta;
        return !!(c && typeof c === 'object' && !Array.isArray(c) && c.autenticacion === 'ninguna-visible');
      } catch (e) { return false; }
    }
    var leadsByEp = [];
    findings.forEach(function(f) {
      if (!f) return;
      var ab = esAbierto(f);
      if (f.patternName === 'Superficie de API expuesta') {
        (Array.isArray(f.endpoints) ? f.endpoints : []).forEach(function(ep) {
          if (typeof ep === 'string') addEndpoint(ep, f.url, '', ab);
        });
      } else if (f.patternName === '[DIA] URL reconstruida') {
        addEndpoint(f.match, f.url, '', ab);
      }
      // Solo las pistas IDOR traen endpoint (sanitizeLeads deja endpoint '' en las de XSS).
      if (isLead(f) && f.lead.tipo === 'idor' && typeof f.lead.endpoint === 'string' && f.lead.endpoint) {
        leadsByEp.push({ ep: f.lead.endpoint, url: f.url, abierto: ab });
      }
    });
    leadsByEp.forEach(function(l) { addEndpoint(l.ep, l.url, 'IDOR', l.abierto); });
    var keys = Object.keys(eps);
    if (keys.length < 3) return '';

    // Scripts con hallazgo critico/alto no-IA que tiene complemento de la IA (aiNote).
    var secretScripts = Object.create(null);
    findings.forEach(function(f) {
      if (f && f.url && (f.severity === 'critical' || f.severity === 'high') &&
          String(f.patternName || '').indexOf('[DIA]') !== 0 && f.aiNote) secretScripts[f.url] = true;
    });

    var groups = Object.create(null); // host -> prefijo -> [endpoint]
    keys.forEach(function(k) {
      var e = eps[k];
      var segs = e.u.pathname.split('/').filter(Boolean);
      var prefix = '/';
      if (segs.length) {
        var two = /^(api|v1|rest)$/i.test(segs[0]) && segs.length > 1;
        prefix = '/' + segs.slice(0, two ? 2 : 1).join('/');
      }
      var g = groups[e.u.host] || (groups[e.u.host] = Object.create(null));
      (g[prefix] || (g[prefix] = [])).push(e);
    });

    usesMapCss = true;
    var partial = '';
    if (iaCoverage && typeof iaCoverage === 'object' && isFinite(iaCoverage.analyzed) && isFinite(iaCoverage.total) &&
        typeof iaCoverage.analyzed === 'number' && typeof iaCoverage.total === 'number' && iaCoverage.analyzed < iaCoverage.total) {
      partial = ' <span class="r-map-partial">parcial: ' + iaCoverage.analyzed + ' de ' + iaCoverage.total + ' scripts analizados con IA</span>';
    }
    var h = '<section class="r-section"><div class="r-section-title">Mapa de la superficie (IA)' + partial + '</div>';
    Object.keys(groups).sort().forEach(function(host) {
      var total = 0;
      Object.keys(groups[host]).forEach(function(p) { total += groups[host][p].length; });
      h += '<details class="r-map" open><summary>' + esc(host) + ' <span class="r-map-count">(' + total + ')</span></summary>';
      Object.keys(groups[host]).sort().forEach(function(p) {
        var list = groups[host][p];
        h += '<details class="r-map r-map-prefix" open><summary>' + esc(p) + ' <span class="r-map-count">(' + list.length + ')</span></summary><ul class="r-map-list">';
        list.sort(function(a, b) { return a.u.href < b.u.href ? -1 : a.u.href > b.u.href ? 1 : 0; });
        var extra = list.length > 200 ? list.length - 200 : 0;
        list.slice(0, 200).forEach(function(e) {
          var secret = e.scripts.some(function(s) { return secretScripts[s]; });
          var secretScript = secret ? e.scripts.filter(function(s) { return secretScripts[s]; })[0] : '';
          h += '<li><span class="r-map-path">' + esc((e.u.pathname + e.u.search).replace(/%7B/gi, '{').replace(/%7D/gi, '}')) + '</span>' +
            (e.lead ? ' <span class="r-badge r-map-lead">pista ' + e.lead + '</span>' : '') +
            (secret ? ' <span class="r-badge r-map-secret" title="' + esc(secretScript) + '">&#x1F511; secreto</span>' : '') +
            (e.abierto ? ' <span class="r-badge r-map-open" title="Sugerencia: no se ve credencial en esta llamada; validar a mano">posible endpoint abierto (validar)</span>' : '') +
            (e.scripts.length ? ' <span class="r-map-src">' + esc(e.scripts[0]) + (e.scripts.length > 1 ? ' (+' + (e.scripts.length - 1) + ')' : '') + '</span>' : '') +
            '</li>';
        });
        if (extra) h += '<li class="r-map-more">+' + extra + ' m&#xE1;s</li>';
        h += '</ul></details>';
      });
      h += '</details>';
    });
    return h + '</section>';
  }

  var usesMapCss = false;
  // Pagina escaneada (data.tabUrl). Nunca se usa la URL de un script: sin tabUrl se omiten los relativos.
  var tabUrlForMap = typeof data.tabUrl === 'string' ? data.tabUrl : '';
  var mapHtml = '';
  try { mapHtml = renderSurfaceMap(mainFindings, tabUrlForMap, data.iaCoverage); } catch (e) { mapHtml = ''; usesMapCss = false; }

  // --- CSS ---
  var CSS =
    '*{box-sizing:border-box;margin:0;padding:0}\n' +
    'body{font-family:"Segoe UI",system-ui,sans-serif;font-size:13px;line-height:1.5;transition:background .2s,color .2s}\n' +
    '[data-theme="dark"]{--bg:#0d1117;--bg-card:#161b22;--border:#21262d;--text-primary:#e6edf3;--text-secondary:#7d8590;--text-code:#f85149;--accent:#3bb300}\n' +
    '[data-theme="light"]{--bg:#f6f8fa;--bg-card:#ffffff;--border:#d0d7de;--text-primary:#1f2328;--text-secondary:#636c76;--text-code:#cf222e;--accent:#1a7f37}\n' +
    'body{background:var(--bg);color:var(--text-primary)}\n' +
    '.theme-toggle{position:fixed;top:12px;right:16px;background:var(--bg-card);border:1px solid var(--border);border-radius:20px;padding:4px 12px;cursor:pointer;font-size:12px;color:var(--text-secondary);z-index:100;transition:all .2s}\n' +
    '.theme-toggle:hover{color:var(--text-primary)}\n' +
    '.report{max-width:900px;margin:0 auto;padding:24px}\n' +
    '.r-header{background:var(--bg-card);border:1px solid var(--border);border-radius:8px;padding:24px 28px;margin-bottom:16px;display:flex;justify-content:space-between;align-items:flex-start;gap:16px}\n' +
    '.r-logo{display:flex;align-items:center;gap:12px;flex:1;min-width:0}\n' +
    '.r-logo-icon{width:36px;height:36px;background:var(--accent);border-radius:6px;display:flex;align-items:center;justify-content:center;color:#000;font-weight:900;font-size:14px;flex-shrink:0}\n' +
    '.r-title{font-size:18px;font-weight:700;color:var(--text-primary)}\n' +
    '.r-subtitle{font-size:11px;color:var(--text-secondary);margin-top:2px}\n' +
    '.r-meta-row{display:flex;gap:20px;flex-wrap:wrap;margin-top:10px;border-top:1px solid var(--border);padding-top:10px}\n' +
    '.r-meta-item{display:flex;flex-direction:column;min-width:0}\n' +
    '.r-meta-label{font-size:9px;text-transform:uppercase;letter-spacing:.8px;color:var(--text-secondary)}\n' +
    '.r-meta-value{font-size:12px;color:var(--text-primary);word-break:break-all}\n' +
    '.r-risk-badge{padding:6px 14px;border-radius:6px;font-size:12px;font-weight:700;text-align:center;border:1px solid;flex-shrink:0}\n' +
    '.r-risk-label{font-size:9px;opacity:.7;display:block;text-transform:uppercase;letter-spacing:1px}\n' +
    '.r-risk-val{font-size:15px}\n' +
    '.r-stats{display:flex;gap:10px;margin-bottom:16px}\n' +
    '.r-stat{flex:1;background:var(--bg-card);border:1px solid var(--border);border-radius:6px;padding:10px;text-align:center}\n' +
    '.r-stat-n{display:block;font-size:22px;font-weight:700}\n' +
    '.r-stat-label{font-size:9px;text-transform:uppercase;letter-spacing:.8px;color:var(--text-secondary);margin-top:2px}\n' +
    '.r-section{margin-bottom:20px}\n' +
    '.r-section-title{font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:1.2px;color:var(--text-secondary);margin-bottom:12px;display:flex;align-items:center;gap:8px}\n' +
    '.r-section-title::after{content:"";flex:1;height:1px;background:var(--border)}\n' +
    '.r-finding{background:var(--bg-card);border:1px solid var(--border);border-left:3px solid;border-radius:6px;padding:12px 14px;margin-bottom:10px}\n' +
    '.r-finding-header{display:flex;justify-content:space-between;align-items:center;margin-bottom:6px;gap:8px;flex-wrap:wrap}\n' +
    '.r-finding-name{font-size:13px;font-weight:600;color:var(--text-primary)}\n' +
    '.r-badge{padding:2px 7px;border-radius:4px;font-size:9px;font-weight:700;text-transform:uppercase;letter-spacing:.5px}\n' +
    '.badge-regex{background:#1a1a2a;color:#7d8590;border:1px solid #30363d}\n' +
    '[data-theme="light"] .badge-regex{background:#f0f0f0;color:#636c76;border-color:#d0d7de}\n' +
    '.badge-ia{background:#2a1e00;color:#f0a500;border:1px solid #f0a500}\n' +
    '[data-theme="light"] .badge-ia{background:#fff8e0;color:#9a6700;border-color:#f0a500}\n' +
    '.badge-entropy{background:#0d1e2e;color:#38bdf8;border:1px solid #38bdf8}\n' +
    '[data-theme="light"] .badge-entropy{background:#e0f5ff;color:#0369a1;border-color:#38bdf8}\n' +
    '.badge-conf-alta{background:#003300;color:#66dd66;border:1px solid #3bb300}\n' +
    '[data-theme="light"] .badge-conf-alta{background:#e6ffe6;color:#1a7f37;border-color:#1a7f37}\n' +
    '.badge-conf-media{background:#2a1e00;color:#f0a500;border:1px solid #f0a500}\n' +
    '[data-theme="light"] .badge-conf-media{background:#fff8e0;color:#9a6700;border-color:#f0a500}\n' +
    '.badge-conf-baja{background:#1a1a2a;color:#7d8590;border:1px solid #30363d}\n' +
    '[data-theme="light"] .badge-conf-baja{background:#f0f0f0;color:#636c76;border-color:#d0d7de}\n' +
    '.r-legend{font-size:10px;color:var(--text-secondary);margin-bottom:12px;display:flex;gap:6px;flex-wrap:wrap;align-items:center}\n' +
    '.r-redteam-hint{font-size:9px;color:#f0a500;opacity:.7;margin-top:4px;font-style:italic}\n' +
    '.r-finding-meta{font-size:10px;color:var(--text-secondary);margin-bottom:8px;word-break:break-all}\n' +
    '.r-finding-match{background:var(--bg);border:1px solid var(--border);border-radius:4px;padding:6px 10px;font-family:"Cascadia Code","Consolas",monospace;font-size:10px;color:var(--text-code);word-break:break-all;margin-bottom:8px}\n' +
    '.r-finding-ainote{font-size:11px;color:var(--text-secondary);margin:-4px 0 8px;word-break:break-word}\n' +
    '.r-risk-block{border-left:2px solid #ff3b3b;padding:7px 10px;border-radius:0 4px 4px 0;margin-bottom:6px}\n' +
    '[data-theme="dark"] .r-risk-block{background:rgba(255,59,59,.06)}\n' +
    '[data-theme="light"] .r-risk-block{background:#fff5f5}\n' +
    '.r-ficha{border:1px solid var(--border);border-radius:4px;margin:0 0 8px;background:var(--bg)}\n' +
    '.r-ficha>summary{cursor:pointer;padding:6px 10px;font-size:11px;font-weight:600;color:var(--accent)}\n' +
    '.r-ficha-body{padding:4px 12px 10px;font-size:11px;color:var(--text-primary)}\n' +
    '.r-ficha-meta{font-size:10px;color:var(--text-secondary);margin-bottom:3px}\n' +
    '.r-ficha-title{font-size:9px;font-weight:700;text-transform:uppercase;letter-spacing:1px;color:var(--text-secondary);margin:8px 0 3px}\n' +
    '.r-ficha-text,.r-ficha-note{font-size:11px;color:var(--text-primary);word-break:break-word}\n' +
    '.r-ficha-note{color:var(--text-secondary);font-style:italic;margin-bottom:4px}\n' +
    '.r-ficha-steps,.r-ficha-refs{margin:0;padding-left:18px;font-size:11px;word-break:break-word}\n' +
    '.r-ficha-refs a{color:var(--accent)}\n' +
    '.r-ficha-cmdtitle{font-size:10px;font-weight:600;margin:6px 0 2px}\n' +
    '.r-ficha-aviso{border-left:3px solid #f0a500;background:rgba(240,165,0,.12);padding:6px 10px;border-radius:0 4px 4px 0;font-size:11px;font-weight:600;margin:4px 0 6px;word-break:break-word}\n' +
    '.r-cmd{margin:0 0 4px;padding:6px 10px;background:var(--bg-card);border:1px solid var(--border);border-radius:4px;font-family:"Cascadia Code","Consolas",monospace;font-size:10px;color:var(--text-primary);user-select:all;white-space:pre-wrap;word-break:break-all;overflow-x:auto}\n' +
    '.r-finding--rejected{opacity:.6;border-left-color:var(--text-secondary)}\n' +
    '.r-badge--muted{background:transparent;color:var(--text-secondary);border:1px solid var(--border)}\n' +
    '.r-rejected>summary{cursor:pointer;font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:1px;color:var(--text-secondary);padding:4px 0}\n' +
    '.r-rejected-note{font-size:10px;color:var(--text-secondary);margin:8px 0 10px}\n' +
    '.r-rejected-reason{font-size:11px;color:var(--text-primary);margin-top:6px}\n' +
    (usesTriageCss ? '.r-pepitas .r-section-title{color:var(--accent)}\n' +
    '.r-pepita{background:var(--bg-card);border:1px solid var(--border);border-left:3px solid var(--accent);border-radius:6px;padding:12px 14px;margin-bottom:10px}\n' +
    '.r-pepita-score{font-size:9px;font-weight:700;text-transform:uppercase;letter-spacing:.5px;color:var(--text-secondary);border:1px solid var(--border);border-radius:4px;padding:1px 6px}\n' +
    '.r-pepita-razones{font-size:10px;color:var(--accent);margin-bottom:8px;word-break:break-word}\n' +
    '.r-consulta{border:1px solid var(--border);border-left:3px solid #f0a500;border-radius:0 4px 4px 0;background:var(--bg);padding:7px 10px;margin:0 0 8px}\n' +
    '.r-consulta-title{font-size:9px;font-weight:700;text-transform:uppercase;letter-spacing:1px;color:#f0a500;margin-bottom:4px}\n' +
    '.r-consulta-code{margin:0 0 5px;padding:6px 10px;background:var(--bg-card);border:1px solid var(--border);border-radius:4px;font-family:"Cascadia Code","Consolas",monospace;font-size:10px;color:var(--text-primary);user-select:all;white-space:pre-wrap;word-break:break-all;overflow-x:auto}\n' +
    '.r-consulta-meta{font-size:10px;color:var(--text-secondary);word-break:break-word}\n' +
    '.r-consulta-empty{font-size:10px;color:var(--text-secondary);font-style:italic}\n' +
    '.r-pepita-scripts{list-style:none;margin:0 0 6px;padding:0;font-size:10px}\n' +
    '.r-pepita-scripts li{padding:2px 0;word-break:break-all}\n' +
    '.r-pepita-script{font-family:"Cascadia Code","Consolas",monospace;color:var(--text-primary)}\n' +
    '.r-pepita-ctx{color:var(--text-secondary)}\n' +
    '.r-pepita-link{font-size:10px;color:var(--accent);text-decoration:none}\n' +
    '.r-pepita-link:hover{text-decoration:underline}\n' +
    '.r-pepita-note{font-size:9px;color:var(--text-secondary);opacity:.8;margin-top:6px;font-style:italic}\n' +
    '.r-section-sub{font-size:10px;font-weight:700;text-transform:uppercase;letter-spacing:1px;color:var(--text-secondary);margin:0 0 8px}\n' +
    '.r-postura{border:1px solid var(--border);border-radius:6px;background:var(--bg-card);margin:0 0 10px}\n' +
    '.r-postura>summary{cursor:pointer;padding:8px 12px;font-size:11px;font-weight:600;color:var(--text-secondary)}\n' +
    '.r-postura-body{padding:0 12px 12px}\n' : '') +
    (usesLeadCss ? '.r-lead{border:1px solid var(--border);border-left:3px solid var(--accent);border-radius:4px;background:var(--bg);padding:7px 10px;margin:0 0 8px;font-size:11px;color:var(--text-primary);word-break:break-word}\n' +
    '.r-lead-flow{font-family:"Cascadia Code","Consolas",monospace;font-size:11px;font-weight:600;color:var(--accent);margin-bottom:3px}\n' +
    '.r-lead-meta{font-size:10px;color:var(--text-secondary);margin-bottom:3px}\n' +
    '.r-lead-text{font-size:11px;color:var(--text-primary);margin-bottom:3px}\n' +
    '.r-lead-code{margin:4px 0 0;padding:6px 10px;background:var(--bg-card);border:1px solid var(--border);border-radius:4px;font-family:"Cascadia Code","Consolas",monospace;font-size:10px;color:var(--text-primary);white-space:pre-wrap;word-break:break-all;overflow-x:auto}\n' +
    '.r-evidencia{border-left:3px solid #f0a500;background:rgba(240,165,0,.08);padding:6px 10px;border-radius:0 4px 4px 0;margin:6px 0 4px;font-size:11px}\n' +
    '.r-evidencia-title{font-size:9px;font-weight:700;text-transform:uppercase;letter-spacing:1px;color:var(--text-secondary);margin-bottom:3px}\n' +
    '.r-evidencia ul{list-style:none;margin:0;padding:0;word-break:break-word}\n' : '') +
    (usesMapCss ? '.r-map{border:1px solid var(--border);border-radius:6px;background:var(--bg-card);margin:0 0 8px;padding:0}\n' +
    '.r-map>summary{cursor:pointer;padding:6px 10px;font-size:12px;font-weight:600;color:var(--text-primary);word-break:break-all}\n' +
    '.r-map-prefix{margin:4px 10px 8px;background:var(--bg)}\n' +
    '.r-map-prefix>summary{font-size:11px;color:var(--accent);font-family:"Cascadia Code","Consolas",monospace}\n' +
    '.r-map-count{font-size:10px;font-weight:400;color:var(--text-secondary)}\n' +
    '.r-map-list{list-style:none;margin:0;padding:2px 12px 8px;font-size:11px}\n' +
    '.r-map-list li{padding:2px 0;word-break:break-all}\n' +
    '.r-map-path{font-family:"Cascadia Code","Consolas",monospace;color:var(--text-primary)}\n' +
    '.r-map-lead{background:rgba(240,165,0,.15);color:#f0a500;border:1px solid #f0a500}\n' +
    '.r-map-secret{background:rgba(255,59,59,.12);color:#ff6b6b;border:1px solid #ff3b3b}\n' +
    '.r-map-open{background:rgba(240,165,0,.15);color:#f0a500;border:1px solid #f0a500}\n' +
    '.r-map-src{font-size:9px;color:var(--text-secondary)}\n' +
    '.r-map-partial{font-weight:400;text-transform:none;letter-spacing:0;color:#f0a500}\n' : '') +
    (iaHtml ? '.r-ia-summary{background:var(--bg-card);border:1px solid var(--border);border-radius:6px;padding:14px 16px;margin-bottom:10px}\n' +
    '.r-ia-summary-header{font-size:12px;font-weight:700;color:var(--accent);margin-bottom:10px}\n' +
    '.r-green-block{border-left:2px solid #3bb300;padding:7px 10px;border-radius:0 4px 4px 0}\n' +
    '[data-theme="dark"] .r-green-block{background:rgba(59,179,0,.08)}\n' +
    '[data-theme="light"] .r-green-block{background:#dafbe1}\n' +
    '.r-red-block{border-left:2px solid #ff3b3b;padding:7px 10px;border-radius:0 4px 4px 0}\n' +
    '[data-theme="dark"] .r-red-block{background:rgba(255,59,59,.06)}\n' +
    '[data-theme="light"] .r-red-block{background:#fff5f5}\n' +
    '.r-block-title{font-size:9px;font-weight:700;text-transform:uppercase;letter-spacing:.8px;margin-bottom:4px}\n' +
    '[data-theme="dark"] .r-green-block .r-block-title{color:#3bb300}\n' +
    '[data-theme="light"] .r-green-block .r-block-title{color:#1a7f37}\n' +
    '[data-theme="dark"] .r-red-block .r-block-title,[data-theme="dark"] .r-risk-block .r-block-title{color:#ff6b6b}\n' +
    '[data-theme="light"] .r-red-block .r-block-title,[data-theme="light"] .r-risk-block .r-block-title{color:#cf222e}\n' +
    '.r-block-text{font-size:11px;color:var(--text-primary);line-height:1.5}\n' +
    '.r-ref{font-size:10px;color:#5599ee;text-decoration:none;margin-right:10px}\n' +
    '[data-theme="light"] .r-ref{color:#0969da}\n' +
    '.r-ref:hover{text-decoration:underline}\n' : '') +
    '.r-footer{text-align:center;font-size:10px;color:var(--text-secondary);padding-top:16px;border-top:1px solid var(--border);margin-top:20px}\n';

  // --- Toggle script ---
  var SCRIPT =
    '(function(){' +
    'var btn=document.querySelector(".theme-toggle");' +
    'var saved=localStorage.getItem("jr-theme");' +
    'if(saved)document.body.dataset.theme=saved;' +
    'function updateLabel(){btn.textContent=document.body.dataset.theme==="dark"?"☀ Claro":"🌙 Oscuro";}' +
    'btn.addEventListener("click",function(){' +
    'var t=document.body.dataset.theme==="dark"?"light":"dark";' +
    'document.body.dataset.theme=t;' +
    'localStorage.setItem("jr-theme",t);' +
    'updateLabel();' +
    '});' +
    'updateLabel();' +
    '})();';

  return '<!DOCTYPE html>\n<html lang="es">\n<head>\n' +
    '<meta charset="UTF-8">\n' +
    '<meta name="viewport" content="width=device-width,initial-scale=1">\n' +
    '<title>JS Recon Report ' + esc(dateStr) + '</title>\n' +
    '<style>\n' + CSS + '\n</style>\n' +
    '</head>\n' +
    '<body data-theme="dark">\n' +
    '<button class="theme-toggle">&#x2600; Claro</button>\n' +
    '<div class="report">\n' +

    '<div class="r-header">\n' +
    '<div class="r-logo">' +
    '<div class="r-logo-icon">JS</div>' +
    '<div>' +
    '<div class="r-title">JS Recon Scanner</div>' +
    '<div class="r-subtitle">Security Reconnaissance Report</div>' +
    '<div class="r-meta-row">' +
    '<div class="r-meta-item"><span class="r-meta-label">Target</span><span class="r-meta-value">' + esc(targetDisplay) + '</span></div>' +
    '<div class="r-meta-item"><span class="r-meta-label">Generated</span><span class="r-meta-value">' + esc(dateStr) + '</span></div>' +
    '<div class="r-meta-item"><span class="r-meta-label">Scripts</span><span class="r-meta-value">' + (stats.scriptsScanned || 0) + '</span></div>' +
    '<div class="r-meta-item"><span class="r-meta-label">Tipo</span><span class="r-meta-value">' + esc(typeLabel) + '</span></div>' +
    cleanedHtml +
    hiddenTPHtml +
    '</div>' +
    '</div></div>\n' +
    '<div class="r-risk-badge" style="background:' + rc.bg + ';color:' + rc.color + ';border-color:' + rc.border + '">' +
    '<span class="r-risk-label">Overall Risk</span>' +
    '<span class="r-risk-val">' + esc(risk.toUpperCase()) + '</span>' +
    '</div>\n' +
    '</div>\n' +

    (pepitasHtml ? pepitasHtml + '\n' : '') +
    statsHtml + '\n' +
    iaHtml +
    sugHtml +
    mapHtml +

    '<section class="r-section">\n' +
    '<div class="r-section-title">Hallazgos por severidad</div>\n' +
    '<div class="r-legend">' +
      '<span class="r-badge badge-conf-alta">Confirmado IA &middot; Alta</span> confirmado por IA &nbsp; ' +
      '<span class="r-badge badge-conf-media">Patr&#xF3;n &middot; Media</span> patr&#xF3;n de alta precisi&#xF3;n o valor de alta entrop&#xED;a &nbsp; ' +
      '<span class="r-badge badge-conf-baja">Patr&#xF3;n &middot; Baja</span> solo patr&#xF3;n, sin confirmar por IA' +
    '</div>\n' +
    (findingsHtml || '<p style="color:var(--text-secondary);font-size:12px;padding:8px 0">Sin hallazgos.</p>') +
    '\n</section>\n' +
    rejectedHtml +

    '<footer class="r-footer">Generated by JS Recon Scanner &middot; ' + esc(dateStr) + '</footer>\n' +
    '</div>\n' +
    '<script>\n' + SCRIPT + '\n</script>\n' +
    '</body>\n</html>';
}
