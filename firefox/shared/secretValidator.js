/**
 * secretValidator.js — Live secret verification (opt-in only)
 *
 * Makes real HTTP requests to external services to verify whether a
 * discovered credential is actually active.
 *
 * IMPORTANT: Only runs when the user explicitly enables it in Options.
 * Never called automatically during a scan.
 */

const SECRET_VALIDATORS = {

  'GitHub Token': async function(finding) {
    try {
      var resp = await fetch('https://api.github.com/user', {
        headers: { Authorization: 'token ' + finding.match }
      });
      if (resp.status === 200) return { verified: true, info: 'Token activo' };
      if (resp.status === 401) return { verified: false, reason: 'Token inválido o expirado' };
      return { verified: false, reason: 'HTTP ' + resp.status };
    } catch (e) {
      return { verified: false, reason: 'Network error' };
    }
  },

  'Stripe Secret Key': async function(finding) {
    var isLive = finding.match.startsWith('sk_live_');
    if (!isLive) return { verified: false, reason: 'Solo se verifica sk_live_' };
    try {
      var resp = await fetch('https://api.stripe.com/v1/balance', {
        headers: { Authorization: 'Bearer ' + finding.match }
      });
      if (resp.status === 200) return { verified: true, info: '⚠️ Clave LIVE activa' };
      if (resp.status === 401) return { verified: false, reason: 'Key inválida' };
      return { verified: false, reason: 'HTTP ' + resp.status };
    } catch (e) {
      return { verified: false, reason: 'Network error' };
    }
  },

  'Slack Token': async function(finding) {
    try {
      var resp = await fetch('https://slack.com/api/auth.test', {
        headers: { Authorization: 'Bearer ' + finding.match }
      });
      var data = await resp.json().catch(function() { return {}; });
      if (data.ok) return { verified: true, info: 'Workspace: ' + (data.team || '?') };
      return { verified: false, reason: data.error || 'Invalid' };
    } catch (e) {
      return { verified: false, reason: 'Network error' };
    }
  },

  'Anthropic API Key': async function(finding) {
    try {
      var resp = await fetch('https://api.anthropic.com/v1/models', {
        headers: { 'x-api-key': finding.match, 'anthropic-version': '2023-06-01' }
      });
      if (resp.status === 200) return { verified: true, info: 'Key activa' };
      return { verified: false, reason: 'HTTP ' + resp.status };
    } catch (e) {
      return { verified: false, reason: 'Network error' };
    }
  },

  'HuggingFace Token': async function(finding) {
    try {
      var resp = await fetch('https://huggingface.co/api/whoami-v2', {
        headers: { Authorization: 'Bearer ' + finding.match }
      });
      if (resp.status === 200) return { verified: true, info: 'Token activo' };
      return { verified: false, reason: 'HTTP ' + resp.status };
    } catch (e) {
      return { verified: false, reason: 'Network error' };
    }
  },
};

// Rate limiting: max 1 verification per second per service
var _lastCallTime = {};

/**
 * Check whether a validator exists for this finding's pattern.
 * @param {object} finding
 * @returns {boolean}
 */
function hasValidator(finding) {
  return !!(finding && SECRET_VALIDATORS[finding.patternName]);
}

/**
 * Verify a single finding against its real service.
 * Returns null if no validator exists for the pattern.
 * @param {object} finding
 * @returns {Promise<{verified: boolean, info?: string, reason?: string}|null>}
 */
async function verifySecret(finding) {
  var validator = SECRET_VALIDATORS[finding.patternName];
  if (!validator) return null;

  // Rate limiting: wait if last call to this service was < 1 second ago
  var now = Date.now();
  var key = finding.patternName;
  if (_lastCallTime[key] && now - _lastCallTime[key] < 1000) {
    await new Promise(function(r) { setTimeout(r, 1000 - (now - _lastCallTime[key])); });
  }
  _lastCallTime[key] = Date.now();

  return validator(finding);
}
