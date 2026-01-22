/**
 * SignalCollector - Detects XSS execution
 */
(function() {
  'use strict';

  if (window.__vulnScopeCollector) return;

  const collector = {
    xssTriggered: [],
    markers: new Set(),

    // Register a marker to watch for
    registerMarker(marker) {
      if (marker) this.markers.add(String(marker));
    },

    // Record XSS execution
    recordExecution(value, method) {
      this.xssTriggered.push({
        value: String(value).substring(0, 100),
        method: method,
        timestamp: Date.now()
      });
      console.warn('[VulnScope] XSS EXECUTED:', method, value);
    },

    // Check if value matches any marker
    checkMarker(value) {
      const str = String(value);
      for (const marker of this.markers) {
        if (str.includes(marker)) {
          return marker;
        }
      }
      // Also check for common XSS indicators
      if (str === '1' || str === 'XSS' || str === 'xss') {
        return str;
      }
      return null;
    },

    // Get execution results
    getExecutions() {
      return this.xssTriggered;
    },

    // Clear data
    clear() {
      this.xssTriggered = [];
      this.markers.clear();
    }
  };

  // Hook alert
  const _alert = window.alert;
  window.alert = function(msg) {
    const marker = collector.checkMarker(msg);
    if (marker) {
      collector.recordExecution(msg, 'alert');
    }
    // Don't actually show alert during scanning
    console.log('[VulnScope] alert() called:', msg);
  };

  // Hook confirm
  const _confirm = window.confirm;
  window.confirm = function(msg) {
    const marker = collector.checkMarker(msg);
    if (marker) {
      collector.recordExecution(msg, 'confirm');
    }
    console.log('[VulnScope] confirm() called:', msg);
    return false;
  };

  // Hook prompt
  const _prompt = window.prompt;
  window.prompt = function(msg) {
    const marker = collector.checkMarker(msg);
    if (marker) {
      collector.recordExecution(msg, 'prompt');
    }
    console.log('[VulnScope] prompt() called:', msg);
    return null;
  };

  // Hook eval
  const _eval = window.eval;
  window.eval = function(code) {
    const marker = collector.checkMarker(code);
    if (marker) {
      collector.recordExecution(code, 'eval');
    }
    return _eval.apply(window, arguments);
  };

  // Hook Function constructor
  const _Function = window.Function;
  window.Function = function() {
    const code = Array.from(arguments).join(' ');
    const marker = collector.checkMarker(code);
    if (marker) {
      collector.recordExecution(code, 'Function');
    }
    return _Function.apply(window, arguments);
  };
  window.Function.prototype = _Function.prototype;

  // Hook document.write
  const _write = document.write.bind(document);
  document.write = function(html) {
    const marker = collector.checkMarker(html);
    if (marker) {
      collector.recordExecution(html, 'document.write');
    }
    return _write(html);
  };

  // Expose collector
  window.__vulnScopeCollector = collector;

  console.log('[VulnScope] SignalCollector ready');
})();