(function() {
  'use strict';

  function getAllScripts() {
    const scripts = [];
    const baseUrl = window.location.href;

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
    let html = document.documentElement.outerHTML || '';
    html = html.replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, '<script>[removed]</script>');
    html = html.replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, '');
    if (html.length > 200000) html = html.substring(0, 200000);
    return { url: window.location.href, content: html };
  }

  if (typeof browser !== 'undefined' && browser.runtime && browser.runtime.onMessage) {
    browser.runtime.onMessage.addListener((request, sender, sendResponse) => {
      if (request && request.action === 'getScripts') {
        const scripts = getAllScripts();
        const htmlData = getHTMLData();
        sendResponse({ scripts, htmlData });
        return true;
      }
    });
  }
})();
