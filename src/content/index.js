// VulnScope v4.0 - Content Script
// Handles snapshot capture, form analysis, and payload injection

(function() {
  'use strict';

  if (window.__vulnscope_v4_loaded) return;
  window.__vulnscope_v4_loaded = true;

  console.log('[VulnScope v4] Content script loaded');

  // Message handler
  chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
    handleMessage(message)
      .then(sendResponse)
      .catch(e => {
        console.error('[VulnScope] Error:', e);
        sendResponse({ error: e.message });
      });
    return true; // Async response
  });

  // Handle incoming messages
  async function handleMessage(message) {
    console.log('[VulnScope] Received:', message.action);
    
    switch (message.action) {
      case 'CAPTURE_SNAPSHOT':
        return captureSnapshot();
        
      case 'ANALYZE_PAGE':
        return analyzePage();
        
      case 'AUTO_FILL':
        return autoFillForms(message.marker);
        
      case 'INJECT_PAYLOAD':
        return injectPayload(message.payload);
        
      case 'GET_PAGE_INFO':
        return getPageInfo();
        
      case 'HIGHLIGHT_INPUTS':
        return highlightInputs();
        
      default:
        return { error: 'Unknown action: ' + message.action };
    }
  }

  // Capture complete page snapshot
  function captureSnapshot() {
    try {
      const html = document.documentElement.outerHTML;
      
      return {
        html: html,
        url: window.location.href,
        title: document.title,
        timestamp: Date.now(),
        size: html.length
      };
    } catch (e) {
      return { error: 'Failed to capture snapshot: ' + e.message };
    }
  }

  // Analyze page for XSS-relevant elements
  function analyzePage() {
    const analysis = {
      url: window.location.href,
      title: document.title,
      inputs: [],
      forms: [],
      urlParams: [],
      hashFragment: window.location.hash,
      injectionPoints: [],
      dangerousSinks: [],
      frameworks: {
        angular: false,
        angularVersion: null,
        react: false,
        vue: false,
        jquery: false
      }
    };

    // Find all input fields (excluding hidden, submit, button)
    const inputElements = document.querySelectorAll(
      'input:not([type="hidden"]):not([type="submit"]):not([type="button"]):not([type="image"]), ' +
      'textarea, ' +
      'select, ' +
      '[contenteditable="true"]'
    );

    inputElements.forEach((el, idx) => {
      const inputInfo = {
        index: idx,
        type: el.type || el.tagName.toLowerCase(),
        name: el.name || '',
        id: el.id || '',
        placeholder: el.placeholder || '',
        value: el.value || '',
        selector: getUniqueSelector(el),
        form: el.form ? el.form.action : null,
        maxLength: el.maxLength > 0 ? el.maxLength : null,
        pattern: el.pattern || null
      };
      analysis.inputs.push(inputInfo);
      analysis.injectionPoints.push({
        type: 'input',
        ...inputInfo
      });
    });

    // Find all forms
    Array.from(document.forms).forEach((form, idx) => {
      analysis.forms.push({
        index: idx,
        action: form.action || window.location.href,
        method: form.method || 'GET',
        enctype: form.enctype,
        inputs: form.elements.length,
        id: form.id || '',
        name: form.name || ''
      });
    });

    // Parse URL parameters
    const urlParams = new URLSearchParams(window.location.search);
    urlParams.forEach((value, key) => {
      analysis.urlParams.push({ key, value });
      analysis.injectionPoints.push({
        type: 'urlParam',
        name: key,
        value: value
      });
    });

    // Hash fragment
    if (window.location.hash) {
      analysis.injectionPoints.push({
        type: 'hash',
        value: window.location.hash
      });
    }

    // Detect frameworks
    analysis.frameworks.angular = !!(window.angular || document.querySelector('[ng-app], [data-ng-app], [ng-controller]'));
    if (window.angular && window.angular.version) {
      analysis.frameworks.angularVersion = window.angular.version.full;
    }
    analysis.frameworks.react = !!(window.React || document.querySelector('[data-reactroot], [data-reactid]'));
    analysis.frameworks.vue = !!(window.Vue || document.querySelector('[data-v-]'));
    analysis.frameworks.jquery = !!window.jQuery;

    // Find dangerous sinks in inline scripts
    const inlineScripts = document.querySelectorAll('script:not([src])');
    const sinkPatterns = [
      'innerHTML', 'outerHTML', 'document.write', 'document.writeln',
      'eval(', 'setTimeout(', 'setInterval(', 'Function(',
      'location.href', 'location.search', 'location.hash',
      '.src=', '.href=', '.action='
    ];

    inlineScripts.forEach(script => {
      const content = script.textContent;
      sinkPatterns.forEach(sink => {
        if (content.includes(sink)) {
          analysis.dangerousSinks.push({
            sink: sink,
            context: 'inline script'
          });
        }
      });
    });

    // Check for event handlers in HTML
    const allElements = document.querySelectorAll('*');
    let eventHandlerCount = 0;
    allElements.forEach(el => {
      Array.from(el.attributes || []).forEach(attr => {
        if (attr.name.startsWith('on')) {
          eventHandlerCount++;
        }
      });
    });
    analysis.eventHandlerCount = eventHandlerCount;

    return analysis;
  }

  // Get basic page info
  function getPageInfo() {
    return {
      url: window.location.href,
      title: document.title,
      inputs: document.querySelectorAll('input:not([type="hidden"]):not([type="submit"]):not([type="button"]), textarea').length,
      forms: document.forms.length,
      urlParams: new URLSearchParams(window.location.search).size
    };
  }

  // Auto-fill all form fields with the marker
  function autoFillForms(marker) {
    const filled = [];
    
    // Text inputs - check for URL pattern requirement
    document.querySelectorAll('input[type="text"], input:not([type])').forEach(el => {
      if (el.type === 'hidden' || el.type === 'submit' || el.type === 'button') return;
      
      const name = (el.name || el.id || '').toLowerCase();
      const pattern = el.pattern || '';
      
      // Check if this is a website/URL field
      if (name.includes('website') || name.includes('url') || name.includes('link') || 
          name.includes('homepage') || pattern.includes('http')) {
        setInputValue(el, `http://${marker}.com`);
        filled.push({ type: 'website', name: el.name || el.id || 'website', value: `http://${marker}.com` });
      } else {
        setInputValue(el, marker);
        filled.push({ type: 'text', name: el.name || el.id || 'unnamed', value: marker });
      }
    });

    // Textareas
    document.querySelectorAll('textarea').forEach(el => {
      setInputValue(el, marker);
      filled.push({ type: 'textarea', name: el.name || el.id || 'textarea', value: marker });
    });

    // Search inputs
    document.querySelectorAll('input[type="search"]').forEach(el => {
      setInputValue(el, marker);
      filled.push({ type: 'search', name: el.name || el.id || 'search', value: marker });
    });

    // URL inputs - format as URL
    document.querySelectorAll('input[type="url"]').forEach(el => {
      setInputValue(el, `http://${marker}.com`);
      filled.push({ type: 'url', name: el.name || el.id || 'url', value: `http://${marker}.com` });
    });

    // Email inputs - format as email
    document.querySelectorAll('input[type="email"]').forEach(el => {
      setInputValue(el, `${marker}@test.com`);
      filled.push({ type: 'email', name: el.name || el.id || 'email', value: `${marker}@test.com` });
    });

    // Number inputs
    document.querySelectorAll('input[type="number"]').forEach(el => {
      setInputValue(el, '123');
      filled.push({ type: 'number', name: el.name || el.id || 'number', value: '123' });
    });

    // Tel inputs
    document.querySelectorAll('input[type="tel"]').forEach(el => {
      setInputValue(el, '1234567890');
      filled.push({ type: 'tel', name: el.name || el.id || 'tel', value: '1234567890' });
    });
    
    // Also fill name fields with marker
    document.querySelectorAll('input[name="name"], input[id="name"]').forEach(el => {
      if (!filled.some(f => f.name === (el.name || el.id))) {
        setInputValue(el, marker);
        filled.push({ type: 'name', name: el.name || el.id || 'name', value: marker });
      }
    });

    console.log('[VulnScope] Auto-filled fields:', filled);
    
    return { 
      success: true, 
      filled: filled.length,
      fields: filled
    };
  }

  // Inject a specific payload into form fields
  function injectPayload(payload) {
    const injected = [];
    
    // Inject into text inputs and textareas
    document.querySelectorAll('input[type="text"], input:not([type]), textarea, input[type="search"]').forEach(el => {
      if (el.type !== 'hidden' && el.type !== 'submit' && el.type !== 'button') {
        setInputValue(el, payload);
        injected.push({ 
          type: el.type || 'text', 
          name: el.name || el.id || 'unnamed',
          selector: getUniqueSelector(el)
        });
      }
    });

    // For URL inputs, try to inject in URL format if payload looks like URL scheme
    document.querySelectorAll('input[type="url"]').forEach(el => {
      if (payload.startsWith('javascript:') || payload.startsWith('http')) {
        setInputValue(el, payload);
      } else {
        setInputValue(el, `https://test.com?x=${encodeURIComponent(payload)}`);
      }
      injected.push({ type: 'url', name: el.name || el.id || 'url' });
    });

    console.log('[VulnScope] Payload injected into:', injected);
    
    return { 
      success: true, 
      injected: injected.length,
      fields: injected
    };
  }

  // Set input value with proper event triggering for frameworks
  function setInputValue(element, value) {
    // Try native setter first (for React and other frameworks)
    const nativeInputValueSetter = Object.getOwnPropertyDescriptor(
      window.HTMLInputElement.prototype, 'value'
    )?.set;
    const nativeTextareaValueSetter = Object.getOwnPropertyDescriptor(
      window.HTMLTextAreaElement.prototype, 'value'
    )?.set;

    if (element.tagName === 'TEXTAREA' && nativeTextareaValueSetter) {
      nativeTextareaValueSetter.call(element, value);
    } else if (nativeInputValueSetter) {
      nativeInputValueSetter.call(element, value);
    }

    // Set value directly as well
    element.value = value;
    
    // Set attribute for persistence
    element.setAttribute('value', value);

    // Trigger all relevant events for framework compatibility
    const events = ['input', 'change', 'blur', 'keydown', 'keyup', 'keypress'];
    events.forEach(eventType => {
      try {
        const event = new Event(eventType, { bubbles: true, cancelable: true });
        element.dispatchEvent(event);
      } catch (e) {}
    });

    // Also trigger InputEvent for modern frameworks
    try {
      const inputEvent = new InputEvent('input', {
        bubbles: true,
        cancelable: true,
        inputType: 'insertText',
        data: value
      });
      element.dispatchEvent(inputEvent);
    } catch (e) {}
  }

  // Highlight all input fields on the page
  function highlightInputs() {
    const style = document.createElement('style');
    style.id = 'vulnscope-highlight-style';
    style.textContent = `
      .vulnscope-highlighted {
        outline: 3px solid #ef4444 !important;
        outline-offset: 2px !important;
        animation: vulnscope-pulse 1s infinite !important;
      }
      @keyframes vulnscope-pulse {
        0%, 100% { outline-color: #ef4444; }
        50% { outline-color: #f97316; }
      }
    `;
    document.head.appendChild(style);

    document.querySelectorAll('input, textarea, select').forEach(el => {
      el.classList.add('vulnscope-highlighted');
    });

    // Remove after 3 seconds
    setTimeout(() => {
      document.querySelectorAll('.vulnscope-highlighted').forEach(el => {
        el.classList.remove('vulnscope-highlighted');
      });
      document.getElementById('vulnscope-highlight-style')?.remove();
    }, 3000);

    return { success: true };
  }

  // Get a unique CSS selector for an element
  function getUniqueSelector(el) {
    if (el.id) {
      return `#${CSS.escape(el.id)}`;
    }
    
    if (el.name) {
      const byName = document.querySelectorAll(`[name="${CSS.escape(el.name)}"]`);
      if (byName.length === 1) {
        return `[name="${CSS.escape(el.name)}"]`;
      }
    }

    // Build path
    const path = [];
    while (el && el.nodeType === Node.ELEMENT_NODE) {
      let selector = el.tagName.toLowerCase();
      
      if (el.id) {
        path.unshift(`#${CSS.escape(el.id)}`);
        break;
      }
      
      let sibling = el;
      let nth = 1;
      while (sibling = sibling.previousElementSibling) {
        if (sibling.tagName === el.tagName) nth++;
      }
      
      const siblings = el.parentNode ? el.parentNode.querySelectorAll(`:scope > ${selector}`) : [];
      if (siblings.length > 1) {
        selector += `:nth-of-type(${nth})`;
      }
      
      path.unshift(selector);
      el = el.parentNode;
    }
    
    return path.join(' > ');
  }

  console.log('[VulnScope v4] Content script ready');

})();
