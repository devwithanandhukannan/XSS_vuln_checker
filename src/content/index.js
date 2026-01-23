// VulnScope - Content Script
// Handles snapshot capture, form filling, and payload injection

(function() {
  'use strict';

  if (window.__vulnscope_content_initialized) return;
  window.__vulnscope_content_initialized = true;

  console.log('[VulnScope] Content script loaded');

  // Message listener
  chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
    handleMessage(message).then(sendResponse).catch(e => {
      console.error('[VulnScope] Error:', e);
      sendResponse({ error: e.message });
    });
    return true;
  });

  // Handle messages
  async function handleMessage(message) {
    switch (message.action) {
      case 'CAPTURE_SNAPSHOT':
        return captureSnapshot();

      case 'AUTO_FILL':
        return autoFillForms(message.marker);

      case 'INJECT_PAYLOAD':
        return injectPayload(message.payload);

      case 'GET_PAGE_INFO':
        return getPageInfo();

      case 'ANALYZE_PAGE':
        return analyzePage();

      default:
        return { error: 'Unknown action' };
    }
  }

  // Capture full page snapshot
  function captureSnapshot() {
    try {
      const html = document.documentElement.outerHTML;
      return {
        html: html,
        url: window.location.href,
        title: document.title,
        timestamp: Date.now()
      };
    } catch (e) {
      return { error: e.message };
    }
  }

  // Get page info
  function getPageInfo() {
    return {
      url: window.location.href,
      title: document.title,
      inputs: document.querySelectorAll('input:not([type="hidden"]):not([type="submit"]):not([type="button"]), textarea').length,
      forms: document.forms.length,
      urlParams: new URLSearchParams(window.location.search).size
    };
  }

  // Analyze page for injection points
  function analyzePage() {
    const analysis = {
      url: window.location.href,
      inputs: 0,
      forms: 0,
      urlParams: 0,
      eventHandlers: 0,
      inlineScripts: 0,
      angular: false,
      domSinks: 0,
      injectionPoints: []
    };

    // Find all input fields
    const inputs = document.querySelectorAll('input, textarea, select');
    inputs.forEach((input, idx) => {
      if (input.type !== 'hidden' && input.type !== 'submit' && input.type !== 'button') {
        analysis.inputs++;
        analysis.injectionPoints.push({
          type: 'input',
          tagName: input.tagName,
          inputType: input.type || 'text',
          name: input.name || '',
          id: input.id || '',
          placeholder: input.placeholder || '',
          selector: getSelector(input)
        });
      }
    });

    // Count forms
    analysis.forms = document.forms.length;

    // URL parameters
    const urlParams = new URLSearchParams(window.location.search);
    urlParams.forEach((value, key) => {
      analysis.urlParams++;
      analysis.injectionPoints.push({
        type: 'urlParam',
        name: key,
        value: value
      });
    });

    // Check for AngularJS
    analysis.angular = !!(window.angular || document.querySelector('[ng-app], [data-ng-app]'));

    // Count inline event handlers
    document.querySelectorAll('*').forEach(el => {
      Array.from(el.attributes || []).forEach(attr => {
        if (attr.name.startsWith('on')) {
          analysis.eventHandlers++;
        }
      });
    });

    // Count inline scripts and check for DOM sinks
    const scripts = document.querySelectorAll('script:not([src])');
    analysis.inlineScripts = scripts.length;
    
    const dangerousSinks = ['innerHTML', 'outerHTML', 'document.write', 'eval(', 'location.href', 'location.search'];
    scripts.forEach(script => {
      const content = script.textContent || '';
      dangerousSinks.forEach(sink => {
        if (content.includes(sink)) {
          analysis.domSinks++;
        }
      });
    });

    return analysis;
  }

  // Auto-fill all form fields with marker
  function autoFillForms(marker) {
    const filled = [];
    
    // Fill text inputs
    document.querySelectorAll('input[type="text"], input:not([type]), textarea').forEach(input => {
      if (input.type !== 'hidden' && input.type !== 'submit' && input.type !== 'button') {
        setInputValue(input, marker);
        filled.push(input.name || input.id || 'unnamed');
      }
    });

    // Fill email fields with valid email containing marker
    document.querySelectorAll('input[type="email"]').forEach(input => {
      setInputValue(input, `${marker}@test.com`);
      filled.push(input.name || input.id || 'email');
    });

    // Fill URL fields with valid URL containing marker
    document.querySelectorAll('input[type="url"], input[pattern*="http"]').forEach(input => {
      setInputValue(input, `http://${marker}.com`);
      filled.push(input.name || input.id || 'url');
    });

    // Fill number fields
    document.querySelectorAll('input[type="number"]').forEach(input => {
      setInputValue(input, '123');
      filled.push(input.name || input.id || 'number');
    });

    console.log('[VulnScope] Auto-filled fields:', filled);
    
    return { 
      success: true, 
      filled: filled.length,
      fields: filled 
    };
  }

  // Inject payload into form fields
  function injectPayload(payload) {
    const injected = [];
    
    // Inject into text inputs and textareas
    document.querySelectorAll('input[type="text"], input:not([type]), textarea').forEach(input => {
      if (input.type !== 'hidden' && input.type !== 'submit' && input.type !== 'button') {
        setInputValue(input, payload);
        injected.push(input.name || input.id || 'unnamed');
      }
    });

    // For URL fields, try to inject as part of URL
    document.querySelectorAll('input[type="url"], input[pattern*="http"]').forEach(input => {
      // Try different injection methods for URL fields
      if (payload.startsWith('javascript:') || payload.startsWith('http')) {
        setInputValue(input, payload);
      } else {
        setInputValue(input, `http://test.com?x=${encodeURIComponent(payload)}`);
      }
      injected.push(input.name || input.id || 'url');
    });

    console.log('[VulnScope] Payload injected into:', injected);
    
    return { 
      success: true, 
      injected: injected.length,
      fields: injected 
    };
  }

  // Set input value using multiple methods for framework compatibility
  function setInputValue(element, value) {
    // Native setter
    const descriptor = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value') ||
                       Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value');
    
    if (descriptor && descriptor.set) {
      descriptor.set.call(element, value);
    }
    
    element.value = value;
    element.setAttribute('value', value);

    // Trigger events for frameworks
    ['input', 'change', 'blur', 'keyup'].forEach(eventType => {
      try {
        element.dispatchEvent(new Event(eventType, { bubbles: true }));
      } catch (e) {}
    });
  }

  // Get unique selector for element
  function getSelector(el) {
    if (el.id) return `#${el.id}`;
    if (el.name) return `${el.tagName.toLowerCase()}[name="${el.name}"]`;
    
    let path = [];
    while (el && el.nodeType === Node.ELEMENT_NODE) {
      let selector = el.tagName.toLowerCase();
      if (el.id) {
        path.unshift(`#${el.id}`);
        break;
      }
      let sibling = el;
      let nth = 1;
      while (sibling = sibling.previousElementSibling) {
        if (sibling.tagName === el.tagName) nth++;
      }
      if (nth > 1) selector += `:nth-of-type(${nth})`;
      path.unshift(selector);
      el = el.parentNode;
    }
    return path.join(' > ');
  }

  console.log('[VulnScope] Content script ready');

})();