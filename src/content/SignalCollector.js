// VulnScope - Signal Collector
// Hooks browser APIs to detect REAL XSS execution only

(function() {
  'use strict';

  if (window.__vulnscope_signals) return;

  class SignalCollector {
    constructor() {
      this.executionDetected = false;
      this.executions = [];
      this.originalFunctions = {};
      this.initialized = false;
    }

    init() {
      if (this.initialized) return;
      
      try {
        this.hookAlertFunctions();
        this.hookEvalFunction();
        this.initialized = true;
        console.log('[VulnScope] Signal collector initialized');
      } catch (e) {
        console.error('[VulnScope] Signal collector error:', e);
      }
    }

    // Hook alert, confirm, prompt - these are definitive XSS proof
    hookAlertFunctions() {
      const self = this;
      
      ['alert', 'confirm', 'prompt'].forEach(fn => {
        try {
          this.originalFunctions[fn] = window[fn];
          
          window[fn] = function(...args) {
            self.executionDetected = true;
            self.executions.push({
              type: 'alert',
              function: fn,
              args: args,
              timestamp: Date.now()
            });
            
            console.log(`[VulnScope] XSS CONFIRMED: ${fn}() called with:`, args);
            
            // Notify extension
            self.notifyExecution({
              type: 'xss_confirmed',
              function: fn,
              args: args
            });
            
            // Suppress dialog during scanning
            if (fn === 'confirm') return true;
            if (fn === 'prompt') return '';
            return undefined;
          };
        } catch (e) {}
      });
    }

    // Hook eval - dangerous function execution
    hookEvalFunction() {
      const self = this;
      
      try {
        this.originalFunctions.eval = window.eval;
        
        window.eval = function(code) {
          self.executionDetected = true;
          self.executions.push({
            type: 'eval',
            code: String(code).substring(0, 200),
            timestamp: Date.now()
          });
          
          console.log('[VulnScope] XSS CONFIRMED: eval() called');
          
          self.notifyExecution({
            type: 'xss_confirmed',
            function: 'eval',
            code: String(code).substring(0, 200)
          });
          
          return self.originalFunctions.eval.call(window, code);
        };
      } catch (e) {}
    }

    // Notify extension of confirmed XSS
    notifyExecution(data) {
      try {
        chrome.runtime.sendMessage({
          action: 'XSS_CONFIRMED',
          data: {
            ...data,
            url: window.location.href,
            timestamp: Date.now()
          }
        }).catch(() => {});
      } catch (e) {}
    }

    // Check if XSS was executed
    wasExecuted() {
      return this.executionDetected;
    }

    // Reset for next test
    resetExecution() {
      this.executionDetected = false;
    }

    // Get all executions
    getExecutions() {
      return this.executions;
    }

    // Clear all
    clear() {
      this.executionDetected = false;
      this.executions = [];
    }

    // Restore original functions
    destroy() {
      try {
        Object.keys(this.originalFunctions).forEach(fn => {
          if (this.originalFunctions[fn]) {
            window[fn] = this.originalFunctions[fn];
          }
        });
      } catch (e) {}
    }
  }

  // Initialize
  window.__vulnscope_signals = new SignalCollector();
  window.__vulnscope_signals.init();

})();
