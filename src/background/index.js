/**
 * Background Service Worker
 * Handles scan commands and orchestration
 */

console.log('[VulnScope] Background service worker started');

// ═══════════════════════════════════════════════════════════
// SCANNER OBJECT (inline to avoid import issues)
// ═══════════════════════════════════════════════════════════

const Scanner = {
  isScanning: false,
  currentTabId: null,
  report: null,

  async startScan(tabId) {
    if (this.isScanning) {
      return { success: false, error: 'Scan already in progress' };
    }

    this.isScanning = true;
    this.currentTabId = tabId;
    this.report = {
      scanId: Date.now(),
      url: null,
      startTime: new Date().toISOString(),
      endTime: null,
      findings: [],
      errors: [],
      testsSummary: {
        totalParams: 0,
        totalPayloads: 0,
        reflectionsFound: 0,
        xssConfirmed: 0
      }
    };

    console.log('[Scanner] Starting XSS scan on tab:', tabId);

    try {
      // Get current tab URL
      const tab = await chrome.tabs.get(tabId);
      this.report.url = tab.url;
      
      // Send progress update
      this._sendProgress(10, 'Analyzing page...');

      // Step 1: Get attack surface
      const surface = await this._getAttackSurface(tabId);
      
      if (!surface.success) {
        throw new Error('Failed to analyze page: ' + (surface.error || 'Unknown error'));
      }

      console.log('[Scanner] Attack surface:', surface.data);
      this._sendProgress(20, 'Found ' + surface.data.params.length + ' parameters');

      // Step 2: Test URL parameters
      if (surface.data.params.length > 0) {
        await this._testURLParams(tabId, surface.data);
      } else {
        this._sendProgress(50, 'No URL parameters found');
      }

      // Step 3: Analyze existing reflections
      if (surface.data.reflections && surface.data.reflections.length > 0) {
        this._analyzeExistingReflections(surface.data.reflections);
      }

      // Step 4: Check for dangerous sinks
      if (surface.data.sinks && surface.data.sinks.length > 0) {
        this._analyzeDangerousSinks(surface.data.sinks);
      }

      this._sendProgress(100, 'Scan complete');

    } catch (error) {
      console.error('[Scanner] Error:', error);
      this.report.errors.push({
        type: 'scan_error',
        message: error.message,
        timestamp: Date.now()
      });
    }

    // Finalize
    this.report.endTime = new Date().toISOString();
    this.isScanning = false;

    // Save report
    await chrome.storage.local.set({ lastReport: this.report });

    console.log('[Scanner] Scan complete. Report:', this.report);
    return { success: true, report: this.report };
  },

  async _getAttackSurface(tabId) {
    return new Promise((resolve) => {
      chrome.tabs.sendMessage(tabId, { type: 'GET_ATTACK_SURFACE' }, (response) => {
        if (chrome.runtime.lastError) {
          console.error('[Scanner] Content script error:', chrome.runtime.lastError);
          resolve({ success: false, error: chrome.runtime.lastError.message });
        } else if (!response) {
          resolve({ success: false, error: 'No response from content script' });
        } else {
          resolve(response);
        }
      });
    });
  },

  async _testURLParams(tabId, surface) {
    const params = surface.params;
    console.log('[Scanner] Testing', params.length, 'URL parameters');

    for (let i = 0; i < params.length; i++) {
      const param = params[i];
      this.report.testsSummary.totalParams++;

      const progress = 20 + Math.floor((i / params.length) * 60);
      this._sendProgress(progress, `Testing parameter: ${param.name}`);

      // Generate unique marker
      const marker = `VS${Date.now()}${Math.random().toString(36).substr(2, 5)}`;

      // Build test URL
      const testURL = this._buildURL(surface.url, param.name, marker);
      console.log(`[Scanner] Testing param "${param.name}" with marker:`, marker);

      // Test reflection
      const result = await this._testPayload(tabId, testURL, marker);

      if (result.reflected) {
        this.report.testsSummary.reflectionsFound++;
        console.log(`[Scanner] Reflection found in context: ${result.context}`);

        // Test XSS payloads based on context
        const payloads = this._getPayloadsForContext(result.context);

        for (let j = 0; j < Math.min(payloads.length, 3); j++) {
          const payload = payloads[j];
          this.report.testsSummary.totalPayloads++;

          const xssURL = this._buildURL(surface.url, param.name, payload);
          const xssResult = await this._testPayload(tabId, xssURL, payload);

          if (xssResult.executed || xssResult.exploitable) {
            this.report.testsSummary.xssConfirmed++;

            this.report.findings.push({
              type: 'XSS',
              severity: xssResult.executed ? 'HIGH' : 'MEDIUM',
              confidence: xssResult.executed ? 'CONFIRMED' : 'LIKELY',
              parameter: param.name,
              payload: payload,
              context: result.context,
              url: xssURL,
              evidence: {
                reflected: true,
                executed: xssResult.executed,
                context: result.context,
                encoding: result.encoding
              },
              timestamp: Date.now()
            });

            // Found XSS, skip remaining payloads
            break;
          }
        }
      }

      // Small delay
      await this._delay(200);
    }

    // Navigate back to original URL
    await chrome.tabs.update(tabId, { url: surface.url });
  },

  async _testPayload(tabId, url, marker) {
    return new Promise(async (resolve) => {
      try {
        // Register marker
        await this._sendToContent(tabId, {
          type: 'REGISTER_XSS_MARKER',
          marker: marker
        });

        // Navigate
        await chrome.tabs.update(tabId, { url: url });

        // Wait for load
        await this._waitForLoad(tabId);
        await this._delay(300);

        // Check reflection
        const reflection = await this._sendToContent(tabId, {
          type: 'CHECK_REFLECTION',
          marker: marker
        });

        // Check execution
        const execution = await this._sendToContent(tabId, {
          type: 'CHECK_XSS_EXECUTION',
          marker: marker
        });

        resolve({
          reflected: reflection?.data?.found || false,
          context: reflection?.data?.context || 'unknown',
          encoding: reflection?.data?.encoded || 'none',
          exploitable: reflection?.data?.exploitable || false,
          executed: execution?.data?.executed || false
        });

      } catch (error) {
        console.error('[Scanner] Test error:', error);
        resolve({ reflected: false, executed: false, error: error.message });
      }
    });
  },

  _analyzeExistingReflections(reflections) {
    for (const ref of reflections) {
      this.report.findings.push({
        type: 'REFLECTION',
        severity: 'INFO',
        confidence: 'CONFIRMED',
        parameter: ref.param,
        value: ref.value,
        description: `Parameter "${ref.param}" is reflected in page`,
        timestamp: Date.now()
      });
    }
  },

  _analyzeDangerousSinks(sinks) {
    for (const sink of sinks) {
      this.report.findings.push({
        type: 'DOM_XSS_SINK',
        severity: 'LOW',
        confidence: 'POTENTIAL',
        sink: sink.sink,
        description: `Dangerous sink "${sink.sink}" found - may be vulnerable to DOM XSS`,
        timestamp: Date.now()
      });
    }
  },

  _buildURL(baseURL, param, value) {
    try {
      const url = new URL(baseURL);
      url.searchParams.set(param, value);
      return url.toString();
    } catch (e) {
      return `${baseURL}?${param}=${encodeURIComponent(value)}`;
    }
  },

  _getPayloadsForContext(context) {
    const payloads = {
      'html_body': [
        '<img src=x onerror=alert(1)>',
        '<svg/onload=alert(1)>',
        '<body onload=alert(1)>'
      ],
      'attribute': [
        '" onmouseover="alert(1)',
        "' onfocus='alert(1)' autofocus='",
        '" onclick="alert(1)'
      ],
      'script': [
        "';alert(1);//",
        '";alert(1);//',
        '</script><script>alert(1)</script>'
      ],
      'url_attribute': [
        'javascript:alert(1)',
        'data:text/html,<script>alert(1)</script>'
      ],
      'event_handler': [
        'alert(1)',
        '(alert)(1)'
      ]
    };

    return payloads[context] || payloads['html_body'];
  },

  async _sendToContent(tabId, message) {
    return new Promise((resolve) => {
      chrome.tabs.sendMessage(tabId, message, (response) => {
        if (chrome.runtime.lastError) {
          resolve({ success: false, error: chrome.runtime.lastError.message });
        } else {
          resolve(response);
        }
      });
    });
  },

  _waitForLoad(tabId) {
    return new Promise((resolve) => {
      const listener = (id, info) => {
        if (id === tabId && info.status === 'complete') {
          chrome.tabs.onUpdated.removeListener(listener);
          resolve();
        }
      };
      chrome.tabs.onUpdated.addListener(listener);

      // Timeout
      setTimeout(() => {
        chrome.tabs.onUpdated.removeListener(listener);
        resolve();
      }, 10000);
    });
  },

  _delay(ms) {
    return new Promise(resolve => setTimeout(resolve, ms));
  },

  _sendProgress(percent, status) {
    chrome.runtime.sendMessage({
      type: 'SCAN_PROGRESS',
      percent: percent,
      status: status
    }).catch(() => {}); // Ignore if popup closed
  }
};

// ═══════════════════════════════════════════════════════════
// MESSAGE HANDLERS
// ═══════════════════════════════════════════════════════════

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  console.log('[Background] Message received:', message.type);

  if (message.type === 'START_SCAN') {
    Scanner.startScan(message.tabId).then(sendResponse);
    return true;
  }

  if (message.type === 'GET_SCAN_STATUS') {
    sendResponse({
      isScanning: Scanner.isScanning,
      report: Scanner.report
    });
    return true;
  }

  if (message.type === 'GET_REPORT') {
    sendResponse({
      success: true,
      report: Scanner.report
    });
    return true;
  }
});

console.log('[VulnScope] Background ready');