const AI_PROVIDERS_DEFAULTS = {
  localserver: { model: 'claude-sonnet-latest', placeholder: 'freecc (por defecto)', defaultApiKey: 'freecc' },
  kimi: { model: 'kimi-k2.6', placeholder: 'sk-...' },
  nvidia: { model: 'meta/llama-3.1-405b-instruct', placeholder: 'nvapi-...' },
  openai: { model: 'gpt-4o', placeholder: 'sk-...' },
  anthropic: { model: 'claude-sonnet-4-20250514', placeholder: 'sk-ant-...' },
  groq: { model: 'llama-3.3-70b-versatile', placeholder: 'gsk-...' },
  local: { model: 'llama3.1', placeholder: 'No se requiere API Key' },
  custom: { model: '', placeholder: 'tu-api-key' },
};

document.addEventListener('DOMContentLoaded', () => {
  const form = document.getElementById('options-form');
  const saveStatus = document.getElementById('save-status');
  const aiProviderSelect = document.getElementById('ai-provider');
  const aiEndpointField = document.getElementById('ai-endpoint-field');
  const aiModelInput = document.getElementById('ai-model');
  const apiKeysContainer = document.getElementById('ai-apikeys-container');
  const btnAddApiKey = document.getElementById('btn-add-apikey');
  const rotationHint = document.getElementById('rotation-hint');
  const scanHistoryEl = document.getElementById('scan-history');
  const btnClearHistory = document.getElementById('btn-clear-history');
  const btnTestTelegram = document.getElementById('btn-test-telegram');
  const telegramTestStatus = document.getElementById('telegram-test-status');

  // ── API Keys dinámicas ──────────────────────────────────────────

  function getKeyPlaceholder(provider) {
    return (AI_PROVIDERS_DEFAULTS[provider] || {}).placeholder || 'api-key';
  }

  function addKeyRow(value, provider) {
    const row = document.createElement('div');
    row.className = 'apikey-row';

    const input = document.createElement('input');
    input.type = 'password';
    input.className = 'apikey-input';
    input.placeholder = getKeyPlaceholder(provider || aiProviderSelect.value);
    input.value = value || '';
    input.addEventListener('input', updateRotationHint);

    const removeBtn = document.createElement('button');
    removeBtn.type = 'button';
    removeBtn.className = 'btn-remove-key';
    removeBtn.textContent = '✕ Eliminar';
    removeBtn.addEventListener('click', () => {
      if (apiKeysContainer.children.length > 1) {
        row.remove();
        updateRotationHint();
      }
    });

    row.appendChild(input);
    row.appendChild(removeBtn);
    apiKeysContainer.appendChild(row);
    updateRotationHint();
  }

  function getApiKeys() {
    return Array.from(apiKeysContainer.querySelectorAll('.apikey-input'))
      .map(i => i.value.trim())
      .filter(Boolean);
  }

  function loadApiKeys(keysArray, provider) {
    apiKeysContainer.innerHTML = '';
    const keys = (keysArray && keysArray.length > 0) ? keysArray : [''];
    keys.forEach(k => addKeyRow(k, provider));
  }

  function updateRotationHint() {
    const count = getApiKeys().length;
    if (rotationHint) {
      rotationHint.style.display = count > 1 ? 'block' : 'none';
    }
    // Ocultar botón Eliminar si solo hay 1 fila
    const rows = apiKeysContainer.querySelectorAll('.apikey-row');
    rows.forEach(row => {
      const btn = row.querySelector('.btn-remove-key');
      if (btn) btn.style.display = rows.length > 1 ? '' : 'none';
    });
  }

  btnAddApiKey.addEventListener('click', () => {
    addKeyRow('', aiProviderSelect.value);
  });

  // ── Carga ───────────────────────────────────────────────────────

  const fields = [
    'aiEnabled', 'htmlAiEnabled', 'aiProvider', 'aiModel', 'aiApiKeys', 'aiApiKey',
    'aiEndpoint', 'aiShowErrors', 'telegramEnabled', 'telegramToken', 'telegramChatId', 'minSeverity',
    'entropyEnabled', 'secretVerifyEnabled', 'aiCleanBeforeReport',
    'kimiOnboardingDismissed', 'popupWidth',
  ];

  chrome.storage.sync.get(fields, (items) => {
    const provider = items.aiProvider || 'kimi';

    document.getElementById('ai-enabled').checked = items.aiEnabled !== false;
    document.getElementById('html-ai-enabled').checked = items.htmlAiEnabled === true;
    aiProviderSelect.value = provider;
    aiModelInput.value = items.aiModel || AI_PROVIDERS_DEFAULTS[provider]?.model || '';
    if (items.aiEndpoint) document.getElementById('ai-endpoint').value = items.aiEndpoint;
    document.getElementById('ai-show-errors').checked = items.aiShowErrors !== false;

    document.getElementById('telegram-enabled').checked = items.telegramEnabled === true;
    document.getElementById('telegram-token').value = items.telegramToken || '';
    document.getElementById('telegram-chatid').value = items.telegramChatId || '';

    const minSevEl = document.getElementById('min-severity');
    if (minSevEl) minSevEl.value = items.minSeverity || 'info';

    const entropyEl = document.getElementById('entropy-enabled');
    if (entropyEl) entropyEl.checked = items.entropyEnabled === true;
    const cleanEl = document.getElementById('ai-clean-before-report');
    if (cleanEl) cleanEl.checked = items.aiCleanBeforeReport === true;
    const svEl = document.getElementById('secret-verify-enabled');
    if (svEl) svEl.checked = items.secretVerifyEnabled === true;

    // Migración: si ya existía aiApiKey string, convertir a array
    let savedKeys = items.aiApiKeys;
    if (!savedKeys || !savedKeys.length) {
      savedKeys = items.aiApiKey ? [items.aiApiKey] : [];
    }
    loadApiKeys(savedKeys, provider);

    // Pre-rellenar key por defecto para localserver
    if (provider === 'localserver' && getApiKeys().length === 0) {
      loadApiKeys(['freecc'], provider);
    }

    updateUIForProvider(provider);
    loadHistory();

    // Kimi onboarding visibility: show only when provider=kimi, no keys, and not dismissed
    const kimiOnboarding = document.getElementById('kimi-onboarding');
    if (kimiOnboarding) {
      const shouldShow = provider === 'kimi' && savedKeys.length === 0 && !items.kimiOnboardingDismissed;
      kimiOnboarding.classList.toggle('hidden', !shouldShow);
    }

    // Popup width
    const popupWidthEl = document.getElementById('popup-width');
    if (popupWidthEl && items.popupWidth) popupWidthEl.value = String(items.popupWidth);
  });

  // ── UI por proveedor ────────────────────────────────────────────

  function updateUIForProvider(provider) {
    if (provider === 'custom' || provider === 'localserver') {
      aiEndpointField.classList.remove('hidden');
      const endpointInput = document.getElementById('ai-endpoint');
      if (provider === 'localserver' && !endpointInput.value) {
        endpointInput.value = 'http://localhost:8082/v1/messages';
      }
    } else {
      aiEndpointField.classList.add('hidden');
    }

    if (!aiModelInput.value) {
      aiModelInput.value = (AI_PROVIDERS_DEFAULTS[provider] || {}).model || '';
    }

    // Actualizar placeholder de todos los inputs existentes
    const placeholder = getKeyPlaceholder(provider);
    apiKeysContainer.querySelectorAll('.apikey-input').forEach(i => { i.placeholder = placeholder; });

    const hint = document.getElementById('localserver-hint');
    if (hint) hint.style.display = provider === 'localserver' ? 'block' : 'none';

    updateRotationHint();
  }

  aiProviderSelect.addEventListener('change', (e) => {
    const provider = e.target.value;
    aiModelInput.value = '';
    document.getElementById('ai-endpoint').value = '';
    loadApiKeys([], provider);
    if (provider === 'localserver') {
      loadApiKeys([(AI_PROVIDERS_DEFAULTS.localserver.defaultApiKey)], provider);
    }
    updateUIForProvider(provider);
  });

  // ── Guardar ─────────────────────────────────────────────────────

  form.addEventListener('submit', (e) => {
    e.preventDefault();
    const data = {
      aiEnabled: document.getElementById('ai-enabled').checked,
      htmlAiEnabled: document.getElementById('html-ai-enabled').checked,
      aiProvider: aiProviderSelect.value,
      aiModel: aiModelInput.value.trim(),
      aiApiKeys: getApiKeys(),
      aiApiKey: getApiKeys()[0] || '',  // compat con código antiguo
      aiEndpoint: document.getElementById('ai-endpoint').value.trim(),
      aiShowErrors: document.getElementById('ai-show-errors').checked,
      telegramEnabled: document.getElementById('telegram-enabled').checked,
      telegramToken: document.getElementById('telegram-token').value.trim(),
      telegramChatId: document.getElementById('telegram-chatid').value.trim(),
      minSeverity: (document.getElementById('min-severity') || {}).value || 'info',
      entropyEnabled: document.getElementById('entropy-enabled') ? document.getElementById('entropy-enabled').checked : false,
      aiCleanBeforeReport: document.getElementById('ai-clean-before-report') ? document.getElementById('ai-clean-before-report').checked : false,
      secretVerifyEnabled: document.getElementById('secret-verify-enabled') ? document.getElementById('secret-verify-enabled').checked : false,
      popupWidth: parseInt((document.getElementById('popup-width') || {}).value) || 480,
    };

    chrome.storage.sync.set(data, () => {
      if (chrome.runtime.lastError) {
        saveStatus.textContent = 'Error al guardar: ' + chrome.runtime.lastError.message;
        saveStatus.style.color = '#e55';
        return;
      }
      saveStatus.textContent = 'Configuracion guardada exitosamente!';
      saveStatus.style.color = 'var(--color-accent)';
      setTimeout(() => { saveStatus.textContent = ''; }, 3000);
    });
  });

  // ── Historial ───────────────────────────────────────────────────

  function loadHistory() {
    chrome.storage.local.get(['scanHistory'], (result) => {
      const history = result.scanHistory || [];
      if (history.length === 0) {
        scanHistoryEl.innerHTML = '<p class="no-history">No hay escaneos previos.</p>';
        return;
      }
      scanHistoryEl.innerHTML = history.map((entry) => `
        <div class="history-item">
          <div class="history-url">${escapeHtml(entry.url)}</div>
          <div class="history-meta">
            ${new Date(entry.timestamp).toLocaleString()} - ${entry.count} hallazgos (${entry.critical} critical, ${entry.high} high)
          </div>
        </div>
      `).join('');
    });
  }

  function escapeHtml(text) {
    const div = document.createElement('div');
    div.textContent = text || '';
    return div.innerHTML;
  }

  btnClearHistory.addEventListener('click', () => {
    chrome.storage.local.set({ scanHistory: [] }, () => {
      scanHistoryEl.innerHTML = '<p class="no-history">No hay escaneos previos.</p>';
    });
  });

  // ── Kimi onboarding dismiss ────────────────────────────────────

  const btnDismissOnboarding = document.getElementById('btn-dismiss-onboarding');
  if (btnDismissOnboarding) {
    btnDismissOnboarding.addEventListener('click', () => {
      chrome.storage.sync.set({ kimiOnboardingDismissed: true }, () => {
        const kimiOnboarding = document.getElementById('kimi-onboarding');
        if (kimiOnboarding) kimiOnboarding.classList.add('hidden');
      });
    });
  }

  // ── Telegram test ───────────────────────────────────────────────

  btnTestTelegram.addEventListener('click', async () => {
    const token = document.getElementById('telegram-token').value.trim();
    const chatId = document.getElementById('telegram-chatid').value.trim();

    if (!token || !chatId) {
      telegramTestStatus.textContent = 'Completa el Token y Chat ID primero.';
      telegramTestStatus.style.color = '#e55';
      return;
    }

    btnTestTelegram.disabled = true;
    telegramTestStatus.textContent = 'Enviando...';
    telegramTestStatus.style.color = '#aaa';

    try {
      const resp = await fetch('https://api.telegram.org/bot' + token + '/sendMessage', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ chat_id: chatId, text: 'JS Recon Scanner: prueba de conexion exitosa.' }),
      });
      const data = await resp.json();
      if (data.ok) {
        telegramTestStatus.textContent = 'Mensaje enviado correctamente.';
        telegramTestStatus.style.color = '#3bb300';
      } else {
        telegramTestStatus.textContent = 'Error: ' + (data.description || 'respuesta invalida');
        telegramTestStatus.style.color = '#e55';
      }
    } catch (err) {
      telegramTestStatus.textContent = 'Error de red: ' + err.message;
      telegramTestStatus.style.color = '#e55';
    } finally {
      btnTestTelegram.disabled = false;
    }
  });
});

