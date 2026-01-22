/**
 * VulnScope Content Script
 */
(function() {
  'use strict';

  // ═══════════════════════════════════════════════════════════════════
  // DOM ANALYZER
  // ═══════════════════════════════════════════════════════════════════

  function getURLParams() {
    const params = [];
    const searchParams = new URLSearchParams(window.location.search);
    
    for (const [name, value] of searchParams) {
      params.push({ name, value, source: 'query' });
    }

    // Check hash params
    if (window.location.hash.includes('=')) {
      try {
        const hashParams = new URLSearchParams(window.location.hash.slice(1));
        for (const [name, value] of hashParams) {
          params.push({ name, value, source: 'hash' });
        }
      } catch (e) {}
    }

    return params;
  }

  function getForms() {
    const forms = [];
    document.querySelectorAll('form').forEach((form, i) => {
      const inputs = [];
      form.querySelectorAll('input, textarea, select').forEach(input => {
        if (input.name) {
          inputs.push({
            name: input.name,
            type: input.type || 'text',
            value: input.value || ''
          });
        }
      });
      forms.push({
        index: i,
        action: form.action || location.href,
        method: (form.method || 'get').toUpperCase(),
        inputs
      });
    });
    return forms;
  }

  function detectSinks() {
    const sinks = [];
    const patterns = [
      { re: /\.innerHTML\s*=/, name: 'innerHTML' },
      { re: /\.outerHTML\s*=/, name: 'outerHTML' },
      { re: /document\.write\s*\(/, name: 'document.write' },
      { re: /eval\s*\(/, name: 'eval' },
      { re: /setTimeout\s*\(\s*['"`]/, name: 'setTimeout' },
      { re: /setInterval\s*\(\s*['"`]/, name: 'setInterval' },
      { re: /new\s+Function\s*\(/, name: 'Function' },
    ];

    document.querySelectorAll('script').forEach(script => {
      const code = script.textContent || '';
      patterns.forEach(({ re, name }) => {
        if (re.test(code)) {
          sinks.push({ sink: name, external: !!script.src });
        }
      });
    });

    return sinks;
  }

  function checkExistingReflections() {
    const html = document.documentElement.innerHTML;
    const params = getURLParams();
    const reflections = [];

    params.forEach(param => {
      if (param.value && param.value.length >= 2 && html.includes(param.value)) {
        reflections.push({
          param: param.name,
          value: param.value,
          reflected: true
        });
      }
    });

    return reflections;
  }

  function getAttackSurface() {
    return {
      url: window.location.href,
      params: getURLParams(),
      forms: getForms(),
      sinks: detectSinks(),
      reflections: checkExistingReflections(),
      timestamp: Date.now()
    };
  }

  // ═══════════════════════════════════════════════════════════════════
  // REFLECTION CHECKER
  // ═══════════════════════════════════════════════════════════════════

  function checkReflection(marker) {
    const html = document.documentElement.innerHTML;
    
    if (!html.includes(marker)) {
      return { found: false };
    }

    const context = detectContext(marker, html);
    const encoded = isEncoded(marker, html);

    return {
      found: true,
      context: context,
      encoded: encoded,
      exploitable: isExploitable(context, encoded)
    };
  }

  function detectContext(marker, html) {
    const index = html.indexOf(marker);
    if (index === -1) return 'unknown';

    const before = html.substring(Math.max(0, index - 200), index);
    const after = html.substring(index + marker.length, Math.min(html.length, index + marker.length + 50));

    // AngularJS
    if (/\{\{[^}]*$/.test(before)) return 'angular';

    // Inside script tag
    if (/<script[^>]*>[^]*$/i.test(before) && !/^[^]*<\/script>/i.test(after)) {
      // Check string type
      const scriptPart = before.match(/<script[^>]*>([^]*)$/i)?.[1] || '';
      const singleQuotes = (scriptPart.match(/'/g) || []).length;
      const doubleQuotes = (scriptPart.match(/"/g) || []).length;
      
      if (singleQuotes % 2 === 1) return 'script_single_quote';
      if (doubleQuotes % 2 === 1) return 'script_double_quote';
      return 'script';
    }

    // Event handler
    if (/\s+on\w+\s*=\s*["'][^"']*$/i.test(before)) {
      return 'event_handler';
    }

    // URL attributes
    if (/\s+(?:href|src|action|data)\s*=\s*["'][^"']*$/i.test(before)) {
      return 'url_attribute';
    }

    // General attribute
    if (/\s+\w+\s*=\s*["'][^"']*$/i.test(before)) {
      if (before.match(/=\s*"[^"]*$/)) return 'attribute_double';
      if (before.match(/=\s*'[^']*$/)) return 'attribute_single';
      return 'attribute';
    }

    // Inside tag
    if (/<\w+[^>]*$/i.test(before)) return 'tag';

    // Comment
    if (/<!--[^>]*$/i.test(before)) return 'comment';

    return 'html_body';
  }

  function isEncoded(marker, html) {
    const encoded = marker
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
    
    return html.includes(encoded) && !html.includes(marker);
  }

  function isExploitable(context, encoded) {
    if (encoded) return false;

    const exploitable = [
      'html_body', 'script', 'script_single_quote', 'script_double_quote',
      'event_handler', 'attribute', 'attribute_double', 'attribute_single',
      'tag', 'angular', 'url_attribute'
    ];

    return exploitable.includes(context);
  }

  // ═══════════════════════════════════════════════════════════════════
  // MESSAGE HANDLER
  // ═══════════════════════════════════════════════════════════════════

  chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
    try {
      switch (msg.type) {
        case 'GET_ATTACK_SURFACE':
          sendResponse({ success: true, data: getAttackSurface() });
          break;

        case 'CHECK_REFLECTION':
          sendResponse({ success: true, data: checkReflection(msg.marker) });
          break;

        case 'CHECK_XSS_EXECUTION':
          const collector = window.__vulnScopeCollector;
          const executions = collector?.getExecutions() || [];
          sendResponse({
            success: true,
            data: {
              executed: executions.length > 0,
              method: executions[0]?.method || null,
              count: executions.length
            }
          });
          break;

        case 'REGISTER_XSS_MARKER':
          if (window.__vulnScopeCollector) {
            window.__vulnScopeCollector.registerMarker(msg.marker);
          }
          sendResponse({ success: true });
          break;

        case 'CLEAR_SIGNALS':
          if (window.__vulnScopeCollector) {
            window.__vulnScopeCollector.clear();
          }
          sendResponse({ success: true });
          break;

        default:
          sendResponse({ success: false, error: 'Unknown message type' });
      }
    } catch (err) {
      sendResponse({ success: false, error: err.message });
    }
    return true;
  });

  console.log('[VulnScope] Content script ready');
})();