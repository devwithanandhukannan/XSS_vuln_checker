// VulnScope - Core Scanner Engine
// Aggressive XSS vulnerability detection

(function() {
  'use strict';

  // Prevent double initialization
  if (window.__vulnscope_scanner) {
    return;
  }

  class VulnScopeScanner {
    constructor() {
      this.running = false;
      this.payloads = [];
      this.options = {};
      this.results = [];
      this.testedCount = 0;
      this.totalPayloads = 0;
    }

    // Initialize scanner
    init(payloads, options) {
      this.payloads = payloads || [];
      this.options = options || {};
      this.results = [];
      this.testedCount = 0;
      this.running = true;
    }

    // Stop scanning
    stop() {
      this.running = false;
    }

    // Analyze page for injection points
    analyzePage() {
      const analysis = {
        inputs: 0,
        forms: 0,
        urlParams: 0,
        eventHandlers: 0,
        inlineScripts: 0,
        angular: false,
        csp: false,
        domSinks: 0
      };

      try {
        analysis.inputs = document.querySelectorAll('input, textarea, select, [contenteditable="true"]').length;
        analysis.forms = document.forms.length;
        analysis.urlParams = new URLSearchParams(window.location.search).size;
        
        // Count event handlers
        const allElements = document.querySelectorAll('*');
        allElements.forEach(el => {
          if (el.attributes) {
            for (let i = 0; i < el.attributes.length; i++) {
              if (el.attributes[i].name.startsWith('on')) {
                analysis.eventHandlers++;
              }
            }
          }
        });
        
        analysis.inlineScripts = document.querySelectorAll('script:not([src])').length;
        analysis.angular = !!(window.angular || document.querySelector('[ng-app], [data-ng-app]'));
        
        const meta = document.querySelector('meta[http-equiv="Content-Security-Policy"]');
        analysis.csp = !!meta;
        
        // Check for DOM sinks
        const scriptContent = Array.from(document.querySelectorAll('script:not([src])'))
          .map(s => s.textContent).join(' ');
        
        const sinks = ['innerHTML', 'outerHTML', 'document.write', 'eval('];
        sinks.forEach(sink => {
          if (scriptContent.includes(sink)) {
            analysis.domSinks++;
          }
        });
        
      } catch (e) {}

      return analysis;
    }

    // Take DOM snapshot
    takeSnapshot(type) {
      try {
        return document.documentElement.outerHTML;
      } catch (e) {
        return '';
      }
    }

    // Test single payload on an element
    async testSinglePayload(payload, elementSelector) {
      try {
        let element = null;
        
        if (elementSelector) {
          element = document.querySelector(elementSelector);
        }
        
        if (!element) {
          element = document.querySelector('input[type="text"], input:not([type]), textarea');
        }
        
        if (!element) {
          return { success: false, error: 'No input element found' };
        }

        // Reset signal collector
        if (window.__vulnscope_signals) {
          window.__vulnscope_signals.resetExecution();
        }

        const originalValue = element.value || '';
        
        // Inject payload
        element.value = payload;
        
        // Use native setter for frameworks
        try {
          const nativeSetter = Object.getOwnPropertyDescriptor(
            window.HTMLInputElement.prototype, 'value'
          )?.set;
          if (nativeSetter) {
            nativeSetter.call(element, payload);
          }
        } catch (e) {}
        
        // Trigger events
        ['input', 'change', 'blur', 'keyup', 'focus'].forEach(type => {
          try {
            element.dispatchEvent(new Event(type, { bubbles: true }));
          } catch (e) {}
        });

        // Wait for execution
        await this.delay(150);

        const executed = window.__vulnscope_signals?.wasExecuted() || false;
        
        // Restore
        element.value = originalValue;

        return { success: executed, element: element.tagName };
        
      } catch (e) {
        return { success: false, error: e.message };
      }
    }

    // Test payload reflection
    checkPayloadReflection(payload) {
      try {
        const html = document.documentElement.innerHTML;
        
        if (html.includes(payload)) {
          return true;
        }
        
        const dangerous = ['<script', '<img', '<svg', 'onerror=', 'onload=', 'onclick=', 'javascript:'];
        const lower = payload.toLowerCase();
        
        for (const marker of dangerous) {
          if (lower.includes(marker) && html.toLowerCase().includes(marker)) {
            return true;
          }
        }
      } catch (e) {}
      
      return false;
    }

    // Utility delay
    delay(ms) {
      return new Promise(resolve => setTimeout(resolve, ms));
    }

    // Record vulnerability
    recordVulnerability(vuln) {
      const key = `${vuln.type}-${vuln.element}-${vuln.payload?.substring(0, 30)}`;
      if (this.results.find(r => `${r.type}-${r.element}-${r.payload?.substring(0, 30)}` === key)) {
        return false;
      }
      
      this.results.push(vuln);
      return true;
    }
  }

  // Initialize global scanner
  window.__vulnscope_scanner = new VulnScopeScanner();

})();
