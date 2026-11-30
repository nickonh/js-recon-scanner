// content.js - Script inyectado en la pagina para extraer todos los scripts JS

(function() {
  'use strict';

  function getAllScripts() {
    const scripts = [];
    const baseUrl = window.location.href;

    // 1. Scripts externos via <script src="...">
    document.querySelectorAll('script[src]').forEach(s => {
      const src = s.getAttribute('src');
      if (src) {
        const fullUrl = new URL(src, baseUrl).href;
        scripts.push({
          url: fullUrl,
          type: 'external',
          inline: false,
        });
      }
    });

    // 1b. Scripts cargados (p.ej. chunks lazy de webpack) cuyo <script> ya no esta en el DOM
    try {
      const seen = new Set(scripts.map(x => x.url));
      const entries = performance.getEntriesByType('resource') || [];
      entries.forEach(e => {
        let u;
        try { u = new URL(e.name, baseUrl); } catch (err) { return; }
        if (u.protocol !== 'http:' && u.protocol !== 'https:') return;
        if (e.initiatorType !== 'script' && !/\.m?js$/i.test(u.pathname)) return;
        if (seen.has(u.href)) return;
        seen.add(u.href);
        scripts.push({ url: u.href, type: 'external', inline: false, discovered: 'resource-timing' });
      });
    } catch (err) { /* sin Resource Timing */ }

    // 2. Scripts inline
    document.querySelectorAll('script:not([src])').forEach(s => {
      const text = s.textContent || '';
      if (text.trim().length > 0) {
        scripts.push({
          url: baseUrl + ' (inline)',
          type: 'inline',
          inline: true,
          content: text,
        });
      }
    });

    // 3. Event handlers inline (onclick, onerror, etc.)
    const eventAttrs = ['onclick', 'onerror', 'onload', 'onchange', 'onsubmit', 'oninput'];
    document.querySelectorAll('*').forEach(el => {
      eventAttrs.forEach(attr => {
        if (el.hasAttribute(attr)) {
          const val = el.getAttribute(attr);
          if (val && val.length > 0) {
            scripts.push({
              url: baseUrl + ` (${attr})`,
              type: 'inline-event',
              inline: true,
              content: val,
            });
          }
        }
      });
    });

    return scripts;
  }

  function getHTMLData() {
    var html = document.documentElement.outerHTML || '';
    // Remover contenido de <script> (ya se analiza separado como JS)
    html = html.replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, '<script>[removed]</script>');
    // Remover contenido de <style> (no relevante para seguridad)
    html = html.replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, '');
    // Limitar a 200KB para no saturar el service worker
    if (html.length > 200000) {
      html = html.substring(0, 200000);
    }
    return {
      url: window.location.href,
      content: html,
    };
  }

  // Listener de mensajes del popup/background
  if (typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.onMessage) {
    chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
      if (request && request.action === 'getScripts') {
        const scripts = getAllScripts();
        const htmlData = getHTMLData();
        sendResponse({ scripts: scripts, htmlData: htmlData });
        return true;
      }
    });
  }
})();
