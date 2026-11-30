// shared/aiProviders.js — fuente unica de AI_PROVIDERS + getProviderConfig (US-17).
// Cargado por background.js via importScripts (chrome) / background.scripts del manifest (firefox).
// Mantener byte-identico en chrome/ y firefox/ (este repo no incluye script de build).

const AI_PROVIDERS = {
  localserver: {
    name: 'Servidor Local (FCC)',
    endpoint: 'http://localhost:8082/v1/messages',
    model: 'claude-sonnet-latest',
    apiKeyHeader: 'x-api-key',
    apiKeyPrefix: '',
    isAnthropicFormat: true,
    defaultApiKey: 'freecc',
    rateLimit: 3500,
  },
  kimi: {
    name: 'Kimi (Moonshot AI)',
    endpoint: 'https://api.moonshot.ai/v1/chat/completions',
    model: 'kimi-k2.6',
    apiKeyHeader: 'Authorization',
    apiKeyPrefix: 'Bearer ',
    rateLimit: 1000,
  },
  nvidia: {
    name: 'NVIDIA NIM',
    endpoint: 'https://integrate.api.nvidia.com/v1/chat/completions',
    model: 'meta/llama-3.1-405b-instruct',
    apiKeyHeader: 'Authorization',
    apiKeyPrefix: 'Bearer',
    rateLimit: 1000,
  },
  openai: {
    name: 'OpenAI',
    endpoint: 'https://api.openai.com/v1/chat/completions',
    model: 'gpt-4o',
    apiKeyHeader: 'Authorization',
    apiKeyPrefix: 'Bearer',
    rateLimit: 500,
  },
  anthropic: {
    name: 'Anthropic (Claude)',
    endpoint: 'https://api.anthropic.com/v1/messages',
    model: 'claude-sonnet-4-20250514',
    apiKeyHeader: 'x-api-key',
    apiKeyPrefix: '',
    isAnthropicFormat: true,
    rateLimit: 500,
  },
  groq: {
    name: 'Groq',
    endpoint: 'https://api.groq.com/openai/v1/chat/completions',
    model: 'llama-3.3-70b-versatile',
    apiKeyHeader: 'Authorization',
    apiKeyPrefix: 'Bearer',
    rateLimit: 1000,
  },
  local: {
    name: 'Local (Ollama/LM Studio)',
    endpoint: 'http://localhost:11434/v1/chat/completions',
    model: 'llama3.1',
    apiKeyHeader: 'Authorization',
    apiKeyPrefix: 'Bearer',
    rateLimit: 0,
  },
  custom: {
    name: 'Custom / Otro',
    endpoint: '',
    model: '',
    apiKeyHeader: 'Authorization',
    apiKeyPrefix: 'Bearer',
    rateLimit: 1000,
  },
};

function getProviderConfig(providerKey) {
  return AI_PROVIDERS[providerKey] || AI_PROVIDERS.kimi;
}

if (typeof module !== 'undefined' && module.exports) {
  module.exports = { AI_PROVIDERS, getProviderConfig };
}
