/**
 * SignalCollector - Captures page errors and XSS execution
 */
(function() {
  'use strict';

  if (window.__vulnScopeSignalCollector) return;

  class SignalCollector {
    constructor() {
      this.signals = {
        jsErrors: [],
        xssTriggered: [],
        consoleErrors: [],
        cspViolations: [],
        reflections: []
      };

      this.maxSignals = 100;
      this.isActive = false;
      this.xssMarkers = new Set();
    }

    start() {
      if (this.isActive) return;
      this.isActive = true;

      this._installErrorHandler();
      this._installCSPHandler();
      this._installXSSDetector();

      console.log('[VulnScope] SignalCollector active');
    }

    stop() {
      this.isActive = false;
    }

    registerMarker(marker) {
      this.xssMarkers.add(marker);
    }

    recordXSSExecution(marker, method) {
      if (!this.isActive) return;

      this._addSignal('xssTriggered', {
        marker: marker,
        method: method,
        url: window.location.href,
        timestamp: Date.now()
      });
    }

    checkReflection(marker) {
      const html = document.documentElement.innerHTML;
      const found = html.includes(marker);

      if (found) {
        const context = this._detectContext(marker, html);

        this._addSignal('reflections', {
          marker: marker,
          found: true,
          context: context,
          encoded: this._isEncoded(marker, html),
          url: window.location.href,
          timestamp: Date.now()
        });
      }

      return found;
    }

    getSignals() {
      return { ...this.signals };
    }

    getSummary() {
      return {
        jsErrors: this.signals.jsErrors.length,
        xssTriggered: this.signals.xssTriggered.length,
        reflections: this.signals.reflections.length,
        cspViolations: this.signals.cspViolations.length
      };
    }

    clear() {
      for (const key of Object.keys(this.signals)) {
        this.signals[key] = [];
      }
      this.xssMarkers.clear();
    }

    _installErrorHandler() {
      window.addEventListener('error', (event) => {
        if (!this.isActive) return;
        if (event.target && event.target !== window) return;

        this._addSignal('jsErrors', {
          message: event.message,
          source: event.filename,
          line: event.lineno,
          timestamp: Date.now()
        });
      });
    }

    _installCSPHandler() {
      document.addEventListener('securitypolicyviolation', (event) => {
        if (!this.isActive) return;

        this._addSignal('cspViolations', {
          blockedURI: event.blockedURI,
          violatedDirective: event.violatedDirective,
          timestamp: Date.now()
        });
      });
    }

    _installXSSDetector() {
      const self = this;

      const originalAlert = window.alert;
      window.alert = function(msg) {
        for (const marker of self.xssMarkers) {
          if (String(msg).includes(marker) || String(msg) === '1') {
            self.recordXSSExecution(marker, 'alert');
          }
        }
        return originalAlert.apply(window, arguments);
      };

      const originalConfirm = window.confirm;
      window.confirm = function(msg) {
        for (const marker of self.xssMarkers) {
          if (String(msg).includes(marker) || String(msg) === '1') {
            self.recordXSSExecution(marker, 'confirm');
          }
        }
        return originalConfirm.apply(window, arguments);
      };
    }

    _detectContext(marker, html) {
      const index = html.indexOf(marker);
      if (index === -1) return 'not_found';

      const before = html.substring(Math.max(0, index - 100), index);

      if (/<script[^>]*>[^<]*$/i.test(before)) return 'script';
      if (/on\w+\s*=\s*["'][^"']*$/i.test(before)) return 'event_handler';
      if (/href\s*=\s*["'][^"']*$/i.test(before)) return 'url_attribute';
      if (/src\s*=\s*["'][^"']*$/i.test(before)) return 'url_attribute';
      if (/<[^>]+[^>]*$/i.test(before)) return 'attribute';
      if (/<!--[^>]*$/i.test(before)) return 'comment';

      return 'html_body';
    }

    _isEncoded(marker, html) {
      const encoded = marker.replace(/</g, '&lt;').replace(/>/g, '&gt;');
      return html.includes(encoded) && !html.includes(marker);
    }

    _addSignal(type, signal) {
      if (this.signals[type].length >= this.maxSignals) {
        this.signals[type].shift();
      }
      this.signals[type].push(signal);
    }
  }

  window.__vulnScopeSignalCollector = new SignalCollector();
  window.__vulnScopeSignalCollector.start();

})();