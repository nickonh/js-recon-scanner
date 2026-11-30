// confidence.js — Nivel de confianza de un hallazgo (US-10).
// alta  = confirmado por IA
// media = patron de estructura definitiva (set curado) o valor de alta entropia
// baja  = solo-patron sin confirmar
// Puro y sin estado. Depende unicamente de shannonEntropy.

var _shannonConf = (typeof shannonEntropy !== 'undefined')
  ? shannonEntropy
  : (typeof require === 'function' ? require('./entropy.js').shannonEntropy : function () { return 0; });

var CONF_ENTROPY_THRESHOLD = 4.0;
var CONF_MIN_LEN = 12;

// Patrones de estructura definitiva: su match es inequivoco aunque su entropia
// sea baja/media (cabeceras, connection strings, markers JSON, tokens con prefijo fijo).
var STRUCTURAL_HIGH_PRECISION = {
  'Private Key': true,
  'GCP Service Account': true,
  'GCP Private Key ID': true,
  'Database URI': true,
  'Azure Connection String': true,
  'Azure Storage Account Key': true,
  'Firebase Config': true,
  'Firebase URL': true,
  'Slack Webhook': true,
  'Discord Webhook': true,
  'AWS Access Key ID': true,
  'JWT Token': true,
};

var CONFIDENCE_ORDER = { alta: 0, media: 1, baja: 2 };

function _confIsAIConfirmed(f) {
  // US-13: un aiVerdict objeto con isFalsePositive===true es un RECHAZO de la IA,
  // no una confirmacion — no debe otorgar 'alta' via la rama del aiVerdict.
  // (source/aiEnriched siguen contando como confirmacion aparte del veredicto.)
  var verdictIsRejection = f.aiVerdict != null && typeof f.aiVerdict === 'object' && f.aiVerdict.isFalsePositive === true;
  var hasVerdictConfirmation = f.aiVerdict != null && !verdictIsRejection;
  return f.source === 'deepia' || f.source === 'manual-ai' || f.aiEnriched === true || hasVerdictConfirmation;
}

function _confUnquote(s) {
  s = String(s == null ? '' : s).trim();
  if (s.length >= 2) {
    var a = s.charAt(0), b = s.charAt(s.length - 1);
    if ((a === '"' || a === "'" || a === '`') && a === b) return s.slice(1, -1);
  }
  return s;
}

function computeConfidence(finding) {
  if (!finding) return 'baja';
  if (_confIsAIConfirmed(finding)) return 'alta';
  if (STRUCTURAL_HIGH_PRECISION[finding.patternName]) return 'media';
  var val = _confUnquote(finding.match);
  if (val.length >= CONF_MIN_LEN && _shannonConf(val) >= CONF_ENTROPY_THRESHOLD) return 'media';
  return 'baja';
}

if (typeof module !== 'undefined' && module.exports) {
  module.exports = {
    computeConfidence: computeConfidence,
    STRUCTURAL_HIGH_PRECISION: STRUCTURAL_HIGH_PRECISION,
    CONFIDENCE_ORDER: CONFIDENCE_ORDER,
  };
}
