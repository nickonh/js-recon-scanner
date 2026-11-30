// triage.js - Clasificacion, puntaje orientativo y "pepitas" de un reporte.
// Modulo puro: sin DOM, sin storage, sin red y sin ejecutar nada del sitio.
// Global clasico + module.exports (Chrome MV3 / Firefox MV2 / vitest).
//
// - classifyFinding: separa lo reportable de la postura/reconocimiento.
// - scoreFinding: puntaje explicable; razones son codigos fijos, nunca texto del sitio.
// - pickPepitas: top N por valor (no por hallazgo), estable y sin repetir scripts.
//
// El puntaje es orientativo: no cambia severidades ni decide un bounty.

var TRIAGE_UMBRAL = 60;

// Tabla de pesos editable: base por prioridad VRT de la ficha del catalogo,
// base por severidad cuando no hay ficha, y ajustes acotados.
var TRIAGE_PESOS = {
  P1: 100,
  P2: 80,
  P3: 60,
  P4: 40,
  P5: 20,
  sev: { critical: 100, high: 80, medium: 60, low: 40, info: 20 },
  ia: 15,
  consulta: 10,
  ejemplo: -30,
  tercero: -25
};

var TRIAGE_PEPITAS_DEFAULT = 5;

// Familias del catalogo que son postura o reconocimiento (no reportables solas).
var TRIAGE_FAMILIAS_POSTURA = { posture: true, recon: true };

// Marcas de valor de ejemplo/relleno (comparadas en minusculas).
var TRIAGE_EJEMPLO_TOKENS = ['redacted', 'example', 'xxxx', 'your_', 'changeme', '<token>'];

// Racha del mismo caracter (>= 8): relleno tipo 'aaaaaaaa' o '00000000'.
var TRIAGE_RACHA_RE = /(.)\1{7,}/;

var _triOwn = Object.prototype.hasOwnProperty;

// Dependencias: globals cargados antes en el popup; require como respaldo en Node.
var _triGetFicha = (typeof getFichaFor === 'function')
  ? getFichaFor
  : (typeof require === 'function'
    ? (function () { try { return require('./findingCatalog.js').getFichaFor; } catch (e) { return null; } })()
    : null);

var _triConfidence = (typeof computeConfidence === 'function')
  ? computeConfidence
  : (typeof require === 'function'
    ? (function () { try { return require('./confidence.js').computeConfidence; } catch (e) { return null; } })()
    : null);

function _triStr(v) {
  return typeof v === 'string' ? v : '';
}

function _triSeverity(finding) {
  var s = '';
  try { s = (finding && typeof finding === 'object') ? finding.severity : ''; } catch (e) { s = ''; }
  return typeof s === 'string' ? s.toLowerCase() : '';
}

function _triGrupoPorSeveridad(finding) {
  var s = _triSeverity(finding);
  if (s === 'critical' || s === 'high' || s === 'medium') return 'reportable';
  return 'postura';
}

function _triFicha(finding) {
  if (typeof _triGetFicha !== 'function') return null;
  try {
    var ficha = _triGetFicha(finding);
    return (ficha && typeof ficha === 'object') ? ficha : null;
  } catch (e) {
    return null;
  }
}

function classifyFinding(finding) {
  try {
    if (!finding || typeof finding !== 'object') return { grupo: 'postura', familia: 'generico' };
    var ficha = _triFicha(finding);
    var fam = ficha ? _triStr(ficha.familia) : '';
    if (fam && _triOwn.call(TRIAGE_FAMILIAS_POSTURA, fam)) return { grupo: 'postura', familia: fam };
    if (fam && fam !== 'generico') return { grupo: 'reportable', familia: fam };
    return { grupo: _triGrupoPorSeveridad(finding), familia: 'generico' };
  } catch (e) {
    return { grupo: 'postura', familia: 'generico' };
  }
}

function _triEsEjemplo(match) {
  var m = _triStr(match).toLowerCase();
  if (!m) return false;
  for (var i = 0; i < TRIAGE_EJEMPLO_TOKENS.length; i++) {
    if (m.indexOf(TRIAGE_EJEMPLO_TOKENS[i]) !== -1) return true;
  }
  return TRIAGE_RACHA_RE.test(m.slice(0, 512));
}

function _triRechazado(finding) {
  try {
    var v = finding.aiVerdict;
    return !!(v && typeof v === 'object' && v.isFalsePositive === true);
  } catch (e) {
    return false;
  }
}

function _triTieneConsulta(finding) {
  try {
    var c = finding.consulta;
    return !!(c && typeof c === 'object' && !Array.isArray(c));
  } catch (e) {
    return false;
  }
}

function _triConfirmadoIA(finding) {
  try {
    if (finding.aiEnriched === true) return true;
    if (typeof _triConfidence !== 'function') return false;
    return _triConfidence(finding) === 'alta';
  } catch (e) {
    return false;
  }
}

function scoreFinding(finding) {
  try {
    if (!finding || typeof finding !== 'object') return { puntaje: 0, razones: [] };
    if (_triRechazado(finding)) return { puntaje: 0, razones: ['rechazado'] };

    var razones = [];
    var puntaje = 0;
    var ficha = _triFicha(finding);
    var prio = ficha ? _triStr(ficha.prioridad) : '';

    if (prio && _triOwn.call(TRIAGE_PESOS, prio)) {
      puntaje += TRIAGE_PESOS[prio];
      razones.push(prio);
    } else {
      var sev = _triSeverity(finding);
      puntaje += _triOwn.call(TRIAGE_PESOS.sev, sev) ? TRIAGE_PESOS.sev[sev] : TRIAGE_PESOS.sev.info;
      razones.push('sev');
    }

    if (_triConfirmadoIA(finding)) { puntaje += TRIAGE_PESOS.ia; razones.push('ia'); }
    if (_triTieneConsulta(finding)) { puntaje += TRIAGE_PESOS.consulta; razones.push('consulta'); }

    var match = '';
    try { match = finding.match; } catch (e3) { match = ''; }
    if (_triEsEjemplo(match)) { puntaje += TRIAGE_PESOS.ejemplo; razones.push('ejemplo'); }

    var tercero = false;
    try { tercero = finding.thirdParty === true; } catch (e4) { tercero = false; }
    if (tercero) { puntaje += TRIAGE_PESOS.tercero; razones.push('tercero'); }

    if (typeof puntaje !== 'number' || !isFinite(puntaje) || puntaje < 0) puntaje = 0;
    return { puntaje: Math.round(puntaje), razones: razones };
  } catch (e) {
    return { puntaje: 0, razones: [] };
  }
}

// Scripts donde vive el valor de un hallazgo. `deduplicateFindings` (background.js)
// colapsa el mismo patternName+match de varios scripts en UN hallazgo con
// `sources: [{url, type}]`: en ese caso la pepita lista TODAS esas urls, con el
// contexto del hallazgo (el unico que se capturo). Sin `sources` util, la url
// del propio hallazgo. Nunca lanza.
function _triScriptsDe(finding) {
  var out = [];
  var ctx = '';
  var url = '';
  try {
    ctx = _triStr(finding.context);
    url = _triStr(finding.url);
  } catch (e) {
    ctx = '';
    url = '';
  }
  var srcs = null;
  try { srcs = Array.isArray(finding.sources) ? finding.sources : null; } catch (e2) { srcs = null; }
  if (srcs) {
    for (var i = 0; i < srcs.length; i++) {
      var s = srcs[i];
      if (!s || typeof s !== 'object') continue;
      var u = '';
      try { u = _triStr(s.url); } catch (e3) { u = ''; }
      if (!u) continue;
      out.push({ url: u, context: ctx });
    }
  }
  if (!out.length) out.push({ url: url, context: ctx });
  return out;
}

// Agrega un script al grupo sin repetir la url (un mismo valor en un script es
// un solo item aunque llegue por dos caminos: `sources` y finding suelto).
function _triAddScript(lista, script) {
  for (var i = 0; i < lista.length; i++) {
    if (lista[i].url === script.url) {
      if (!lista[i].context && script.context) lista[i].context = script.context;
      return;
    }
  }
  lista.push(script);
}

function pickPepitas(findings, n) {
  try {
    if (!Array.isArray(findings)) return [];
    var tope = (typeof n === 'number' && isFinite(n)) ? Math.floor(n) : TRIAGE_PEPITAS_DEFAULT;
    if (tope <= 0) return [];

    var grupos = [];
    var indice = {};

    for (var i = 0; i < findings.length; i++) {
      var f = findings[i];
      if (!f || typeof f !== 'object') continue;
      var cls = classifyFinding(f);
      if (!cls || cls.grupo !== 'reportable') continue;
      var sc = scoreFinding(f);
      if (!sc || sc.razones.indexOf('rechazado') !== -1) continue;
      if (!(sc.puntaje >= TRIAGE_UMBRAL)) continue;

      var pn = _triStr(f.patternName);
      var mt = _triStr(f.match);
      var key = 'k' + pn + '\u0000' + mt;
      var scriptsDe = _triScriptsDe(f);

      if (_triOwn.call(indice, key)) {
        var g = grupos[indice[key]];
        if (sc.puntaje > g.puntaje) { g.puntaje = sc.puntaje; g.razones = sc.razones; }
        for (var j = 0; j < scriptsDe.length; j++) _triAddScript(g.scripts, scriptsDe[j]);
        continue;
      }

      indice[key] = grupos.length;
      grupos.push({ finding: f, scripts: scriptsDe, puntaje: sc.puntaje, razones: sc.razones, orden: i });
    }

    grupos.sort(function (a, b) {
      if (b.puntaje !== a.puntaje) return b.puntaje - a.puntaje;
      return a.orden - b.orden;
    });

    var out = [];
    for (var k = 0; k < grupos.length && out.length < tope; k++) {
      out.push({
        finding: grupos[k].finding,
        scripts: grupos[k].scripts,
        puntaje: grupos[k].puntaje,
        razones: grupos[k].razones
      });
    }
    return out;
  } catch (e) {
    return [];
  }
}

if (typeof module !== 'undefined' && module.exports) {
  module.exports = {
    TRIAGE_PESOS: TRIAGE_PESOS,
    TRIAGE_UMBRAL: TRIAGE_UMBRAL,
    classifyFinding: classifyFinding,
    scoreFinding: scoreFinding,
    pickPepitas: pickPepitas
  };
}
