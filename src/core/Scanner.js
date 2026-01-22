/**
 * ╔═══════════════════════════════════════════════════════════════════╗
 * ║                     CORE SCANNER v2.0                             ║
 * ║              Main Scanning Orchestration Engine                   ║
 * ╚═══════════════════════════════════════════════════════════════════╝
 */

import { PayloadEngine } from './PayloadEngine.js';
import { XSSModule } from '../modules/XSSModule.js';

export const Scanner = {
  
  state: {
    isScanning: false,
    progress: 0,
    status: '',
    phase: '',
    scanTabId: null,
    report: null,
  },

  /**
   * Start comprehensive scan
   */
  async start(originalTabId, settings = {}) {
    if (this.state.isScanning) {
      return { success: false, error: 'Scan in progress' };
    }

    console.log('[Scanner] ☠️ Starting aggressive scan');

    // Get target URL
    const originalTab = await chrome.tabs.get(originalTabId);
    const targetUrl = originalTab.url;

    // Initialize scan state
    this.state.isScanning = true;
    this.state.progress = 0;
    this.state.status = 'Initializing...';

    // Initialize report
    this.state.report = {
      scanId: Date.now(),
      url: targetUrl,
      startTime: new Date().toISOString(),
      endTime: null,
      scanLevel: settings.level || 'basic',
      technology: null,
      findings: [],
      errors: [],
      customPayloads: settings.customPayloads || [],
      summary: {
        totalParams: 0,
        totalPayloads: 0,
        totalPayloadsAvailable: PayloadEngine.getStats().total,
        reflectionsFound: 0,
        xssConfirmed: 0,
        xssLikely: 0,
        contextsDetected: [],
        workingPayloads: [], // Store which payloads actually worked
      }
    };

    try {
      // Create background scan tab
      this._updateProgress(2, 'Creating scan environment...');
      const scanTab = await chrome.tabs.create({ url: targetUrl, active: false });
      this.state.scanTabId = scanTab.id;

      await this._waitForTabLoad(scanTab.id);

      // Phase 1: Technology Detection
      this.state.phase = 'TECH_DETECTION';
      this._updateProgress(5, 'Detecting technologies...');
      const technology = await this._detectTechnology(scanTab.id);
      this.state.report.technology = technology;
      console.log('[Scanner] Tech:', technology);

      // Phase 2: Get Attack Surface
      this.state.phase = 'RECON';
      this._updateProgress(10, 'Mapping attack surface...');
      const surface = await this._getAttackSurface(scanTab.id);

      if (!surface.success) {
        throw new Error('Failed to analyze page');
      }

      console.log('[Scanner] Found', surface.data.params.length, 'parameters');

      // Phase 3: Test Parameters
      this.state.phase = 'PARAM_TESTING';
      if (surface.data.params.length > 0) {
        await this._testParameters(scanTab.id, surface.data, settings);
      }

      // Phase 4: Analyze DOM Sinks
      this.state.phase = 'DOM_ANALYSIS';
      if (surface.data.sinks?.length > 0) {
        this._analyzeSinks(surface.data.sinks);
      }

      // Phase 5: CSP Analysis
      if (technology?.csp) {
        this._analyzeCSP(technology.csp);
      }

      this._updateProgress(100, 'Scan complete');

    } catch (error) {
      console.error('[Scanner] Error:', error);
      this.state.report.errors.push({
        type: 'scan_error',
        message: error.message,
        timestamp: Date.now()
      });
    }

    // Cleanup
    try {
      if (this.state.scanTabId) {
        await chrome.tabs.remove(this.state.scanTabId);
      }
    } catch (e) {}

    // Finalize
    this.state.report.endTime = new Date().toISOString();
    this.state.isScanning = false;
    this.state.scanTabId = null;

    // Save report
    await chrome.storage.local.set({
      lastReport: this.state.report,
      lastScanTime: Date.now()
    });

    console.log('[Scanner] Complete. Findings:', this.state.report.findings.length);

    return { success: true, report: this.state.report };
  },

  /**
   * Stop scan
   */
  async stop() {
    this.state.isScanning = false;
    if (this.state.scanTabId) {
      try {
        await chrome.tabs.remove(this.state.scanTabId);
      } catch (e) {}
      this.state.scanTabId = null;
    }
  },

  /**
   * Get current status
   */
  getStatus() {
    return {
      isScanning: this.state.isScanning,
      progress: this.state.progress,
      status: this.state.status,
      phase: this.state.phase,
      report: this.state.report
    };
  },

  // ═══════════════════════════════════════════════════════════════════
  // PRIVATE METHODS
  // ═══════════════════════════════════════════════════════════════════

  async _testParameters(tabId, surface, settings) {
    const params = surface.params;
    const maxPayloads = settings.maxPayloadsPerParam || 10;
    const level = settings.level || 'basic';
    const customPayloads = settings.customPayloads || [];

    for (let i = 0; i < params.length; i++) {
      const param = params[i];
      this.state.report.summary.totalParams++;

      const progress = 10 + Math.floor((i / params.length) * 80);
      this._updateProgress(progress, `Testing: ${param.name}`);

      // Use XSSModule to test parameter
      const result = await XSSModule.testParameter(tabId, surface.url, param, {
        maxPayloads,
        level,
        technology: this.state.report.technology,
        customPayloads
      });

      // Update summary
      this.state.report.summary.totalPayloads += result.testedPayloads;

      if (result.reflected) {
        this.state.report.summary.reflectionsFound++;
        
        if (!this.state.report.summary.contextsDetected.includes(result.context)) {
          this.state.report.summary.contextsDetected.push(result.context);
        }
      }

      if (result.vulnerable) {
        // Add to findings
        const finding = XSSModule.createFinding(result, surface.url);
        if (finding) {
          this.state.report.findings.push(finding);

          if (finding.confidence === 'CONFIRMED') {
            this.state.report.summary.xssConfirmed++;
            
            // Store working payload
            this.state.report.summary.workingPayloads.push({
              parameter: param.name,
              payload: finding.payload,
              context: finding.context,
              url: finding.url
            });
          } else {
            this.state.report.summary.xssLikely++;
          }
        }
      }

      await this._delay(200);
    }
  },

  async _detectTechnology(tabId) {
    const result = await this._sendToTab(tabId, { type: 'DETECT_TECHNOLOGY' });
    return result?.data || {
      frameworks: [],
      libraries: [],
      server: null,
      csp: null,
      angular: false,
      react: false,
      vue: false,
      jquery: false,
    };
  },

  async _getAttackSurface(tabId) {
    return this._sendToTab(tabId, { type: 'GET_ATTACK_SURFACE' });
  },

  _analyzeSinks(sinks) {
    const dangerousSinks = {
      'eval': 'CRITICAL',
      'Function': 'CRITICAL',
      'setTimeout': 'HIGH',
      'setInterval': 'HIGH',
      'document.write': 'HIGH',
      'innerHTML': 'MEDIUM',
      'outerHTML': 'MEDIUM',
    };

    for (const sink of sinks) {
      const severity = dangerousSinks[sink.sink] || 'LOW';

      this.state.report.findings.push({
        type: 'DOM_SINK',
        severity,
        confidence: 'POTENTIAL',
        sink: sink.sink,
        description: `Dangerous sink "${sink.sink}" detected`,
        timestamp: Date.now()
      });
    }
  },

  _analyzeCSP(csp) {
    const issues = [];

    if (csp.includes("'unsafe-inline'")) {
      issues.push("CSP allows 'unsafe-inline'");
    }
    if (csp.includes("'unsafe-eval'")) {
      issues.push("CSP allows 'unsafe-eval'");
    }
    if (csp.includes('*')) {
      issues.push("CSP has wildcard (*)");
    }

    for (const issue of issues) {
      this.state.report.findings.push({
        type: 'CSP_WEAKNESS',
        severity: 'MEDIUM',
        confidence: 'CONFIRMED',
        description: issue,
        timestamp: Date.now()
      });
    }
  },

  async _sendToTab(tabId, message) {
    return new Promise(resolve => {
      chrome.tabs.sendMessage(tabId, message, response => {
        if (chrome.runtime.lastError) {
          resolve({ success: false });
        } else {
          resolve(response || { success: false });
        }
      });
    });
  },

  _waitForTabLoad(tabId) {
    return new Promise(resolve => {
      const timeout = setTimeout(() => {
        chrome.tabs.onUpdated.removeListener(listener);
        resolve();
      }, 15000);

      const listener = (id, info) => {
        if (id === tabId && info.status === 'complete') {
          clearTimeout(timeout);
          chrome.tabs.onUpdated.removeListener(listener);
          setTimeout(resolve, 100);
        }
      };

      chrome.tabs.onUpdated.addListener(listener);
    });
  },

  _delay(ms) {
    return new Promise(resolve => setTimeout(resolve, ms));
  },

  _updateProgress(percent, status) {
    this.state.progress = percent;
    this.state.status = status;
    
    // Send to popup
    chrome.runtime.sendMessage({
      type: 'SCAN_PROGRESS',
      percent,
      status,
      phase: this.state.phase
    }).catch(() => {});
  }
};