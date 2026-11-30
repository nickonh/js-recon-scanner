// jsonExporter.js - Generador de JSON para hallazgos
// =================================================

// Triage para SIEM: cada hallazgo del JSON gana triage {grupo, puntaje, razones}
// y los que son pepitas ademas pepita:true. Depende de shared/triage.js; el
// guard typeof mantiene el JSON exactamente igual que antes si no esta cargado.
// Es solo lectura: no cambia severidades, no filtra hallazgos y nunca lanza.

function _jsonTriageDisponible() {
  return typeof classifyFinding === 'function'
    && typeof scoreFinding === 'function'
    && typeof pickPepitas === 'function';
}

function _jsonStr(v) {
  return typeof v === 'string' ? v : '';
}

// Misma clave que usa pickPepitas (patternName + NUL + match): un valor repetido
// en varios scripts es una sola pepita. Sin prototipo heredable ('__proto__').
function _jsonPepitaKeys(findings) {
  var keys = Object.create(null);
  try {
    var top = pickPepitas(findings);
    if (!Array.isArray(top)) return keys;
    for (var i = 0; i < top.length; i++) {
      var pf = top[i] && top[i].finding;
      if (!pf || typeof pf !== 'object') continue;
      var pn = '';
      var mt = '';
      try { pn = _jsonStr(pf.patternName); mt = _jsonStr(pf.match); } catch (e2) { continue; }
      keys['k' + pn + '\u0000' + mt] = true;
    }
  } catch (e) {
    return Object.create(null);
  }
  return keys;
}

function _jsonTriageDe(f, pepitaKeys) {
  var cls = classifyFinding(f);
  var sc = scoreFinding(f);
  var triage = {
    grupo: (cls && cls.grupo === 'reportable') ? 'reportable' : 'postura',
    puntaje: (sc && typeof sc.puntaje === 'number' && isFinite(sc.puntaje)) ? sc.puntaje : 0,
    razones: (sc && Array.isArray(sc.razones)) ? sc.razones.slice() : [],
  };
  var pepita = false;
  try {
    var key = 'k' + _jsonStr(f && f.patternName) + '\u0000' + _jsonStr(f && f.match);
    pepita = pepitaKeys[key] === true;
  } catch (e) {
    pepita = false;
  }
  return { triage: triage, pepita: pepita };
}

function generateJSON(findings, meta) {
  if (!findings || !Array.isArray(findings)) {
    return { json: '[]', blob: new Blob(['[]'], { type: 'application/json' }) };
  }

  // US-13: el resumen excluye hallazgos auto-rechazados por la IA (isFalsePositive===true)
  // para no contradecir los conteos que ya muestran el popup y el reporte HTML.
  // Los objetos por hallazgo NO se filtran (se listan todos, con su aiVerdict intacto).
  function isAutoRejectedForSummary(f) {
    return !!(f && f.aiVerdict && typeof f.aiVerdict === 'object' && f.aiVerdict.isFalsePositive === true);
  }
  const realFindings = findings.filter(function(f) { return !isAutoRejectedForSummary(f); });

  // El top de pepitas se calcula una sola vez por llamada (no por hallazgo).
  const conTriage = _jsonTriageDisponible();
  const pepitaKeys = conTriage ? _jsonPepitaKeys(findings) : null;

  const data = {
    generatedAt: new Date().toISOString(),
    version: '1.0.0',
    summary: {
      total: realFindings.length,
      critical: realFindings.filter(f => f.severity === 'critical').length,
      high: realFindings.filter(f => f.severity === 'high').length,
      medium: realFindings.filter(f => f.severity === 'medium').length,
      low: realFindings.filter(f => f.severity === 'low').length,
      info: realFindings.filter(f => f.severity === 'info').length,
    },
    findings: findings.map(function(f) {
      var discoverySource = f.source === 'deepia' ? 'deepia' : (f.aiEnriched ? 'regex+deepia' : 'regex');
      var out = Object.assign({}, f, { discoverySource: discoverySource });
      // Sin triage.js cargado el objeto del hallazgo queda como siempre.
      if (!conTriage) return out;
      try {
        var t = _jsonTriageDe(f, pepitaKeys);
        out.triage = t.triage;
        if (t.pepita) out.pepita = true;
      } catch (e) {
        // Nunca romper la exportacion: el hallazgo sale como antes.
      }
      return out;
    }),
  };

  // Metadato opcional: cuantas URLs de terceros se ocultaron (solo si hubo, para no cambiar el formato).
  const hiddenTP = meta && Number(meta.hiddenThirdParty) > 0 ? Number(meta.hiddenThirdParty) : 0;
  if (hiddenTP > 0) data.meta = { hiddenThirdParty: hiddenTP };

  const jsonString = JSON.stringify(data, null, 2);
  const blob = new Blob([jsonString], { type: 'application/json' });

  return { json: jsonString, blob };
}

if (typeof module !== 'undefined' && module.exports) {
  module.exports = { generateJSON };
}
