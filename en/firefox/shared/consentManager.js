// consentManager.js — gestión del consentimiento de envío a IA

var CONSENT_VERSION = '1';

function hasAIConsent(callback) {
  browser.storage.local.get(['aiConsentGiven', 'aiConsentVersion'], function(items) {
    callback(items.aiConsentGiven === true && items.aiConsentVersion === CONSENT_VERSION);
  });
}

function recordAIConsent(callback) {
  browser.storage.local.set({
    aiConsentGiven: true,
    aiConsentTimestamp: new Date().toISOString(),
    aiConsentVersion: CONSENT_VERSION,
  }, callback);
}

function revokeAIConsent(callback) {
  browser.storage.local.set({ aiConsentGiven: false }, callback || function() {});
}
