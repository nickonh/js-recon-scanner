/**
 * entropy.js — Shannon entropy detection for high-randomness strings
 * Used to surface API keys / tokens that don't match known patterns.
 *
 * Opt-in: only runs when settings.entropyEnabled === true.
 */

const LOG2 = Math.log(2);

/**
 * Calculate Shannon entropy of a string (bits per character).
 * @param {string} str
 * @returns {number}
 */
function shannonEntropy(str) {
  if (!str || str.length < 4) return 0;
  const freq = {};
  for (const c of str) freq[c] = (freq[c] || 0) + 1;
  const len = str.length;
  let entropy = 0;
  for (const count of Object.values(freq)) {
    const p = count / len;
    entropy -= p * Math.log(p) / LOG2;
  }
  return entropy;
}

const ENTROPY_THRESHOLDS = {
  VERY_HIGH: 5.5, // probable API key / secret token
  HIGH: 4.0,      // UUID, short hash
  MEDIUM: 2.5,
};

/**
 * Classify entropy level of a string.
 * @param {string} str
 * @returns {{ level: string, entropy: number }}
 */
function classifyEntropy(str) {
  const e = shannonEntropy(str);
  if (e >= ENTROPY_THRESHOLDS.VERY_HIGH) return { level: 'very_high', entropy: e };
  if (e >= ENTROPY_THRESHOLDS.HIGH)      return { level: 'high',      entropy: e };
  if (e >= ENTROPY_THRESHOLDS.MEDIUM)    return { level: 'medium',    entropy: e };
  return { level: 'low', entropy: e };
}

/**
 * Find high-entropy string literals in a code fragment.
 * Only returns strings with 'very_high' entropy (>= 5.5 bits/char).
 *
 * Filters out:
 *   - Base64 data URIs (data:...)
 *   - Long repetitive sequences (e.g. minified variable names)
 *   - Pure hex hashes >= 40 chars without mixed case/symbols (SHA-like)
 *
 * @param {string} content  — raw JS/HTML content
 * @param {number} [minLength=20]
 * @param {number} [maxLength=100]
 * @returns {Array<{ match: string, entropy: number, index: number }>}
 */
function findHighEntropyStrings(content, minLength, maxLength) {
  minLength = minLength || 20;
  maxLength = maxLength || 100;

  // Matches quoted string literals that look like tokens:
  // letters, digits, +, /, =, _, -, between 20 and 100 chars
  const tokenPattern = /["'`]([A-Za-z0-9+/=_\-.]{20,100})["'`]/g;
  const candidates = [];
  let m;

  while ((m = tokenPattern.exec(content)) !== null) {
    const token = m[1];
    if (token.length < minLength || token.length > maxLength) continue;

    // Skip pure lowercase hex (MD5/SHA hashes — high entropy but not secrets)
    if (/^[0-9a-f]{32,}$/.test(token)) continue;

    // Skip base64 data URI content (already long; caught by data: pattern)
    if (token.startsWith('data:')) continue;

    // Skip version strings, semver-like tokens
    if (/^\d+\.\d+/.test(token)) continue;

    // Skip known library URL fragments (long paths but not secrets)
    if (token.includes('/node_modules/') || token.includes('webpack:')) continue;

    const classification = classifyEntropy(token);
    if (classification.level === 'very_high') {
      candidates.push({
        match: token,
        entropy: classification.entropy,
        index: m.index + 1, // index of the token itself, not the quote
      });
    }
  }

  return candidates;
}

if (typeof module !== 'undefined' && module.exports) {
  module.exports = {
    shannonEntropy: shannonEntropy,
    classifyEntropy: classifyEntropy,
    findHighEntropyStrings: findHighEntropyStrings,
    ENTROPY_THRESHOLDS: ENTROPY_THRESHOLDS,
  };
}
