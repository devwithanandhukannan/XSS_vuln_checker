/**
 * VulnScope Popup UI
 */

// DOM Elements
const elements = {
  currentUrl: document.getElementById('currentUrl'),
  scanBtn: document.getElementById('scanBtn'),
  status: document.getElementById('status'),
  statusText: document.querySelector('.status-text'),
  progress: document.getElementById('progress'),
  progressFill: document.getElementById('progressFill'),
  progressText: document.getElementById('progressText'),
  results: document.getElementById('results'),
  findingsList: document.getElementById('findingsList'),
  scanStats: document.getElementById('scanStats'),
  noVulns: document.getElementById('noVulns'),
  error: document.getElementById('error'),
  errorText: document.getElementById('errorText'),
  exportBtn: document.getElementById('exportBtn'),
  highCount: document.getElementById('highCount'),
  mediumCount: document.getElementById('mediumCount'),
  lowCount: document.getElementById('lowCount'),
  infoCount: document.getElementById('infoCount')
};

// State
let currentTabId = null;
let isScanning = false;
let lastReport = null;

// ═══════════════════════════════════════════════════════════
// INITIALIZATION
// ═══════════════════════════════════════════════════════════

document.addEventListener('DOMContentLoaded', async () => {
  // Get current tab
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  currentTabId = tab.id;
  
  // Display current URL
  elements.currentUrl.textContent = tab.url;
  
  // Check if URL is scannable
  if (!isScannableURL(tab.url)) {
    elements.scanBtn.disabled = true;
    elements.scanBtn.textContent = '⚠️ Cannot scan this page';
    showError('Cannot scan chrome:// or extension pages');
    return;
  }
  
  // Load any previous report
  const stored = await chrome.storage.local.get('lastReport');
  if (stored.lastReport && stored.lastReport.url === tab.url) {
    lastReport = stored.lastReport;
    displayResults(lastReport);
  }
  
  // Set up event listeners
  elements.scanBtn.addEventListener('click', startScan);
  elements.exportBtn.addEventListener('click', exportReport);
});

// ═══════════════════════════════════════════════════════════
// SCAN CONTROL
// ═══════════════════════════════════════════════════════════

async function startScan() {
  if (isScanning) return;
  
  isScanning = true;
  
  // Update UI
  elements.scanBtn.disabled = true;
  elements.scanBtn.textContent = '🔄 Scanning...';
  elements.scanBtn.classList.add('scanning');
  
  hideAllResults();
  showStatus('Initializing scan...');
  showProgress(0);
  
  try {
    // Send scan request to background
    const response = await chrome.runtime.sendMessage({
      type: 'START_SCAN',
      tabId: currentTabId
    });
    
    if (response.success) {
      lastReport = response.report;
      displayResults(response.report);
    } else {
      showError(response.error || 'Scan failed');
    }
    
  } catch (error) {
    console.error('Scan error:', error);
    showError(error.message || 'Unknown error occurred');
  }
  
  // Reset button
  isScanning = false;
  elements.scanBtn.disabled = false;
  elements.scanBtn.textContent = '🔍 Start Scan';
  elements.scanBtn.classList.remove('scanning');
  
  hideStatus();
  hideProgress();
}

// ═══════════════════════════════════════════════════════════
// RESULTS DISPLAY
// ═══════════════════════════════════════════════════════════

function displayResults(report) {
  hideAllResults();
  
  if (!report || !report.findings) {
    showError('Invalid report data');
    return;
  }
  
  const findings = report.findings;
  
  // Count by severity
  const counts = {
    high: 0,
    medium: 0,
    low: 0,
    info: 0
  };
  
  findings.forEach(f => {
    const severity = (f.severity || 'INFO').toLowerCase();
    if (counts.hasOwnProperty(severity)) {
      counts[severity]++;
    } else {
      counts.info++;
    }
  });
  
  // Update summary cards
  elements.highCount.textContent = counts.high;
  elements.mediumCount.textContent = counts.medium;
  elements.lowCount.textContent = counts.low;
  elements.infoCount.textContent = counts.info;
  
  // Check if any findings
  if (findings.length === 0) {
    elements.noVulns.classList.remove('hidden');
    showScanStats(report);
    return;
  }
  
  // Display findings
  elements.findingsList.innerHTML = '';
  
  findings.forEach((finding, index) => {
    const item = createFindingItem(finding, index);
    elements.findingsList.appendChild(item);
  });
  
  // Show stats
  showScanStats(report);
  
  // Show results section
  elements.results.classList.remove('hidden');
}

function createFindingItem(finding, index) {
  const severity = (finding.severity || 'INFO').toLowerCase();
  
  const item = document.createElement('div');
  item.className = `finding-item ${severity}`;
  
  let detailsHTML = '';
  
  if (finding.parameter) {
    detailsHTML += `<p><strong>Parameter:</strong> <code>${escapeHtml(finding.parameter)}</code></p>`;
  }
  
  if (finding.payload) {
    detailsHTML += `<p><strong>Payload:</strong> <code>${escapeHtml(finding.payload)}</code></p>`;
  }
  
  if (finding.context) {
    detailsHTML += `<p><strong>Context:</strong> ${escapeHtml(finding.context)}</p>`;
  }
  
  if (finding.description) {
    detailsHTML += `<p>${escapeHtml(finding.description)}</p>`;
  }
  
  if (finding.evidence) {
    if (finding.evidence.executed) {
      detailsHTML += `<p><strong>✓ XSS Executed:</strong> Payload triggered successfully</p>`;
    }
  }
  
  item.innerHTML = `
    <div class="finding-header">
      <span class="finding-type">${escapeHtml(finding.type || 'Unknown')}</span>
      <span class="finding-severity">${escapeHtml(finding.severity || 'INFO')}</span>
    </div>
    <div class="finding-details">
      ${detailsHTML}
    </div>
  `;
  
  return item;
}

function showScanStats(report) {
  const stats = report.testsSummary || {};
  const startTime = report.startTime ? new Date(report.startTime) : null;
  const endTime = report.endTime ? new Date(report.endTime) : null;
  
  let duration = 'N/A';
  if (startTime && endTime) {
    const ms = endTime - startTime;
    duration = `${(ms / 1000).toFixed(1)}s`;
  }
  
  elements.scanStats.innerHTML = `
    <p><strong>Scan Statistics:</strong></p>
    <p>Parameters tested: <span>${stats.totalParams || 0}</span></p>
    <p>Payloads tried: <span>${stats.totalPayloads || 0}</span></p>
    <p>Reflections found: <span>${stats.reflectionsFound || 0}</span></p>
    <p>XSS confirmed: <span>${stats.xssConfirmed || 0}</span></p>
    <p>Duration: <span>${duration}</span></p>
  `;
  
  elements.scanStats.classList.remove('hidden');
}

// ═══════════════════════════════════════════════════════════
// UI HELPERS
// ═══════════════════════════════════════════════════════════

function showStatus(text) {
  elements.statusText.textContent = text;
  elements.status.classList.remove('hidden');
}

function hideStatus() {
  elements.status.classList.add('hidden');
}

function showProgress(percent) {
  elements.progressFill.style.width = `${percent}%`;
  elements.progressText.textContent = `${percent}%`;
  elements.progress.classList.remove('hidden');
}

function hideProgress() {
  elements.progress.classList.add('hidden');
}

function showError(message) {
  elements.errorText.textContent = message;
  elements.error.classList.remove('hidden');
}

function hideAllResults() {
  elements.results.classList.add('hidden');
  elements.noVulns.classList.add('hidden');
  elements.error.classList.add('hidden');
  elements.scanStats.classList.add('hidden');
}

function isScannableURL(url) {
  if (!url) return false;
  return url.startsWith('http://') || 
         url.startsWith('https://') || 
         url.startsWith('file://');
}

function escapeHtml(text) {
  if (!text) return '';
  const div = document.createElement('div');
  div.textContent = String(text);
  return div.innerHTML;
}

// ═══════════════════════════════════════════════════════════
// EXPORT
// ═══════════════════════════════════════════════════════════

function exportReport() {
  if (!lastReport) {
    alert('No report to export');
    return;
  }
  
  const reportText = JSON.stringify(lastReport, null, 2);
  const blob = new Blob([reportText], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  
  const a = document.createElement('a');
  a.href = url;
  a.download = `vulnscope-report-${Date.now()}.json`;
  a.click();
  
  URL.revokeObjectURL(url);
}

// ═══════════════════════════════════════════════════════════
// LISTEN FOR SCAN UPDATES (for progress)
// ═══════════════════════════════════════════════════════════

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message.type === 'SCAN_PROGRESS') {
    showProgress(message.percent);
    if (message.status) {
      showStatus(message.status);
    }
  }
  
  if (message.type === 'SCAN_COMPLETE') {
    if (message.report) {
      lastReport = message.report;
      displayResults(message.report);
    }
  }
});