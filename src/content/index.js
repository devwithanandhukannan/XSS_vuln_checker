/**
 * Content Script - DOM Analysis and Message Handling
 */
(function() {
  'use strict';

  const DOMAnalyzer = {

    getURLParams() {
      const params = [];
      const urlParams = new URLSearchParams(window.location.search);

      for (const [name, value] of urlParams) {
        params.push({ name, value, source: 'url' });
      }

      return params;
    },

    getForms() {
      const forms = [];

      document.querySelectorAll('form').forEach((form, index) => {
        const formData = {
          index,
          action: form.action || window.location.href,
          method: (form.method || 'GET').toUpperCase(),
          inputs: []
        };

        form.querySelectorAll('input, textarea, select').forEach(input => {
          if (input.name) {
            formData.inputs.push({
              name: input.name,
              type: input.type || 'text',
              value: input.value || ''
            });
          }
        });

        forms.push(formData);
      });

      return forms;
    },

    detectDangerousSinks() {
      const sinks = [];
      const scripts = document.querySelectorAll('script');

      scripts.forEach((script) => {
        const content = script.textContent || '';

        const patterns = [
          { pattern: /\.innerHTML\s*=/, sink: 'innerHTML' },
          { pattern: /document\.write\s*\(/, sink: 'document.write' },
          { pattern: /eval\s*\(/, sink: 'eval' },
          { pattern: /\.insertAdjacentHTML\s*\(/, sink: 'insertAdjacentHTML' }
        ];

        patterns.forEach(({ pattern, sink }) => {
          if (pattern.test(content)) {
            sinks.push({ sink, external: !!script.src });
          }
        });
      });

      return sinks;
    },

    checkReflections() {
      const reflections = [];
      const html = document.documentElement.innerHTML;
      const params = this.getURLParams();

      params.forEach(param => {
        if (param.value && param.value.length >= 3) {
          if (html.includes(param.value)) {
            reflections.push({
              param: param.name,
              value: param.value,
              reflected: true
            });
          }
        }
      });

      return reflections;
    },

    getAttackSurface() {
      return {
        url: window.location.href,
        params: this.getURLParams(),
        forms: this.getForms(),
        sinks: this.detectDangerousSinks(),
        reflections: this.checkReflections(),
        timestamp: Date.now()
      };
    }
  };

  const XSSTester = {

    checkReflection(marker) {
      const html = document.documentElement.innerHTML;

      if (!html.includes(marker)) {
        return { found: false };
      }

      const context = this._getContext(marker, html);
      const encoded = this._checkEncoding(marker, html);

      return {
        found: true,
        context: context,
        encoded: encoded,
        exploitable: this._isExploitable(context, encoded)
      };
    },

    checkExecution(marker) {
      const collector = window.__vulnScopeSignalCollector;
      if (!collector) return { executed: false };

      const signals = collector.getSignals();
      const triggered = signals.xssTriggered.find(x => x.marker === marker);

      return {
        executed: !!triggered,
        method: triggered?.method || null
      };
    },

    registerMarker(marker) {
      const collector = window.__vulnScopeSignalCollector;
      if (collector) {
        collector.registerMarker(marker);
      }
    },

    _getContext(marker, html) {
      const index = html.indexOf(marker);
      const before = html.substring(Math.max(0, index - 150), index);

      if (/<script[^>]*>[^]*$/i.test(before)) return 'script';
      if (/\bon\w+\s*=\s*["'][^"']*$/i.test(before)) return 'event_handler';
      if (/href\s*=\s*["'][^"']*$/i.test(before)) return 'url_attribute';
      if (/src\s*=\s*["'][^"']*$/i.test(before)) return 'url_attribute';
      if (/=\s*["'][^"']*$/i.test(before)) return 'attribute';
      if (/<!--[^>]*$/.test(before)) return 'comment';
      if (/<\w+[^>]*$/.test(before)) return 'tag';

      return 'html_body';
    },

    _checkEncoding(marker, html) {
      const encoded = marker.replace(/</g, '&lt;').replace(/>/g, '&gt;');
      if (html.includes(encoded)) return 'html';
      return 'none';
    },

    _isExploitable(context, encoding) {
      if (encoding === 'none') {
        return ['html_body', 'script', 'event_handler', 'tag'].includes(context);
      }
      return false;
    }
  };

  // Message Handlers
  chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {

    if (message.type === 'GET_ATTACK_SURFACE') {
      sendResponse({
        success: true,
        data: DOMAnalyzer.getAttackSurface()
      });
      return true;
    }

    if (message.type === 'CHECK_REFLECTION') {
      sendResponse({
        success: true,
        data: XSSTester.checkReflection(message.marker)
      });
      return true;
    }

    if (message.type === 'CHECK_XSS_EXECUTION') {
      sendResponse({
        success: true,
        data: XSSTester.checkExecution(message.marker)
      });
      return true;
    }

    if (message.type === 'REGISTER_XSS_MARKER') {
      XSSTester.registerMarker(message.marker);
      sendResponse({ success: true });
      return true;
    }

    if (message.type === 'GET_SIGNALS') {
      const collector = window.__vulnScopeSignalCollector;
      if (collector) {
        sendResponse({
          success: true,
          data: collector.getSignals(),
          summary: collector.getSummary()
        });
      } else {
        sendResponse({ success: false, error: 'No collector' });
      }
      return true;
    }

    if (message.type === 'CLEAR_SIGNALS') {
      const collector = window.__vulnScopeSignalCollector;
      if (collector) collector.clear();
      sendResponse({ success: true });
      return true;
    }

  });

  console.log('[VulnScope] Content script ready');

})();