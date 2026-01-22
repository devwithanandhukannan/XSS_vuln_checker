/**
 * VulnScope Popup
 */

const $ = id => document.getElementById(id);

let state = {
  tabId: null,
  tabUrl: '',
  scanning: false,
  report: null
};

// ═══════════════════════════════════════════════════════════════════
// INIT
// ═══════════════════════════════════════════════════════════════════

document.addEventListener('DOMContentLoaded', init);

async function init() {
  // Get current tab
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  state.tabId = tab.id;
  state.tabUrl = tab.url;

  // Show URL
  $('targetUrl').textContent = truncate(tab.url, 50);
  $('targetUrl').title = tab.url;

  // Check if scannable
  if (!tab.url.startsWith('http://') && !tab.url.startsWith('https://') && !tab.url.startsWith('file://')) {
    $('scanBtn').disabled = true;
    $('scanBtn').textContent = '⚠️ Cannot scan this page';
    showError('Only HTTP/HTTPS/File pages can be scanned');
    return;
  }

  // Check if already scanning
  const status = await chrome.runtime.sendMessage({ type: 'GET_SCAN_STATUS' });
  if (status.isScanning) {
    state.scanning = true;
    $('scanBtn').disabled = true;
    $('scanBtn').textContent = '🔄 Scanning...';
    $('scanBtn').classList.add('scanning');
    showStatus(status.status);
    showProgress(status.progress);
    startPolling();
  }

  // Load previous report
  const data = await chrome.storage.local.get(['lastReport', 'lastScanUrl']);
  if (data.lastReport && data.lastScanUrl === tab.url) {
    state.report = data.lastReport;
    showResults(data.lastReport);
  }

  // Event listeners
  $('scanBtn').onclick = startScan;
  $('exportBtn').onclick = exportReport;

  // Listen for messages
  chrome.runtime.onMessage.addListener(msg => {
    if (msg.type === 'SCAN_PROGRESS') {
      showStatus(msg.status);
      showProgress(msg.percent);
    }
    if (msg.type === 'SCAN_COMPLETE') {
      state.scanning = false;
      state.report = msg.report;
      resetButton();
      hideStatus();
      hideProgress();
      showResults(msg.report);
    }
  });
}

// ═══════════════════════════════════════════════════════════════════
// SCAN
// ═══════════════════════════════════════════════════════════════════

async function startScan() {
  if (state.scanning) return;

  state.scanning = true;
  $('scanBtn').disabled = true;
  $('scanBtn').textContent = '🔄 Scanning...';
  $('scanBtn').classList.add('scanning');

  hideAll();
  showStatus('Starting scan...');
  showProgress(0);

  const settings = {
    scanLevel: $('scanLevel').value,
    maxPayloadsPerParam: parseInt($('maxPayloads').value)
  };

  // Start scan in background
  chrome.runtime.sendMessage({
    type: 'START_SCAN',
    tabId: state.tabId,
    settings
  });

  // Start polling
  startPolling();
}

let pollTimer = null;

function startPolling() {
  if (pollTimer) return;
  
  pollTimer = setInterval(async () => {
    const status = await chrome.runtime.sendMessage({ type: 'GET_SCAN_STATUS' });
    
    if (!status.isScanning) {
      stopPolling();
      state.scanning = false;
      resetButton();
      hideStatus();
      hideProgress();
      
      if (status.report) {
        state.report = status.report;
        showResults(status.report);
      }
    } else {
      showStatus(status.status);
      showProgress(status.progress);
    }
  }, 500);
}

function stopPolling() {
  if (pollTimer) {
    clearInterval(pollTimer);
    pollTimer = null;
  }
}

// ═══════════════════════════════════════════════════════════════════
// UI
// ═══════════════════════════════════════════════════════════════════

function showStatus(text) {
  $('statusText').textContent = text || 'Scanning...';
  $('statusBox').classList.remove('hidden');
}

function hideStatus() {
  $('statusBox').classList.add('hidden');
}

function showProgress(percent) {
  $('progressFill').style.width = percent + '%';
  $('progressText').textContent = percent + '%';
  $('progressBox').classList.remove('hidden');
}

function hideProgress() {
  $('progressBox').classList.add('hidden');
}

function showError(msg) {
  $('errorText').textContent = msg;
  $('errorBox').classList.remove('hidden');
}

function hideAll() {
  $('resultsBox').classList.add('hidden');
  $('noVulns').classList.add('hidden');
  $('errorBox').classList.add('hidden');
}

function resetButton() {
  $('scanBtn').disabled = false;
  $('scanBtn').textContent = '🔍 Start Scan';
  $('scanBtn').classList.remove('scanning');
}

function showResults(report) {
  hideAll();

  const findings = report.findings || [];

  // Count
  let high = 0, medium = 0, low = 0, info = 0;
  findings.forEach(f => {
    const s = (f.severity || 'info').toLowerCase();
    if (s === 'high') high++;
    else if (s === 'medium') medium++;
    else if (s === 'low') low++;
    else info++;
  });

  $('highCount').textContent = high;
  $('mediumCount').textContent = medium;
  $('lowCount').textContent = low;
  $('infoCount').textContent = info;

  if (findings.length === 0) {
    $('noVulns').classList.remove('hidden');
    showStats(report);
    return;
  }

  // Render findings
  const list = $('findingsList');
  list.innerHTML = '';

  // Sort by severity
  const order = { high: 0, medium: 1, low: 2, info: 3 };
  findings.sort((a, b) => {
    return (order[(a.severity || 'info').toLowerCase()] || 3) -
           (order[(b.severity || 'info').toLowerCase()] || 3);
  });

  findings.forEach(f => {
    list.appendChild(createFinding(f));
  });

  showStats(report);
  $('resultsBox').classList.remove('hidden');
}

function createFinding(f) {
  const sev = (f.severity || 'info').toLowerCase();
  const div = document.createElement('div');
  div.className = `finding ${sev}`;

  let details = '';

  if (f.type === 'XSS') {
    if (f.subtype) details += `<div><b>Type:</b> ${esc(f.subtype)}</div>`;
    if (f.parameter) details += `<div><b>Param:</b> <code>${esc(f.parameter)}</code></div>`;
    if (f.payload) details += `<div><b>Payload:</b> <code>${esc(truncate(f.payload, 40))}</code></div>`;
    if (f.context) details += `<div><b>Context:</b> ${esc(f.context)}</div>`;
    if (f.evidence?.executed) details += `<div class="confirmed">✓ XSS Executed!</div>`;
    if (f.remediation) details += `<div><b>Fix:</b> ${esc(f.remediation)}</div>`;
  } else if (f.type === 'DOM_SINK') {
    details += `<div><b>Sink:</b> <code>${esc(f.sink)}</code></div>`;
    if (f.description) details += `<div>${esc(f.description)}</div>`;
  } else if (f.type === 'REFLECTION') {
    details += `<div><b>Param:</b> <code>${esc(f.parameter)}</code></div>`;
    if (f.description) details += `<div>${esc(f.description)}</div>`;
  }

  div.innerHTML = `
    <div class="finding-header">
      <span class="finding-type">${esc(f.type)}</span>
      <span class="finding-severity">${esc(f.severity || 'INFO')}</span>
    </div>
    <div class="finding-details">${details}</div>
  `;

  // Copy payload on click
  div.onclick = () => {
    if (f.payload) {
      navigator.clipboard.writeText(f.payload);
      div.style.opacity = '0.5';
      setTimeout(() => div.style.opacity = '1', 200);
    }
  };

  return div;
}

function showStats(report) {
  const s = report.testsSummary || {};
  const duration = report.startTime && report.endTime
    ? ((new Date(report.endTime) - new Date(report.startTime)) / 1000).toFixed(1) + 's'
    : 'N/A';

  $('statsBox').innerHTML = `
    Params: <span>${s.totalParams || 0}</span> | 
    Payloads: <span>${s.totalPayloads || 0}</span> | 
    Reflections: <span>${s.reflectionsFound || 0}</span> | 
    XSS: <span>${s.xssConfirmed || 0}</span> | 
    Time: <span>${duration}</span>
  `;
}

function exportReport() {
  if (!state.report) return alert('No report');

  const blob = new Blob([JSON.stringify(state.report, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `vulnscope-${Date.now()}.json`;
  a.click();
  URL.revokeObjectURL(url);
}

function truncate(s, n) {
  return s && s.length > n ? s.slice(0, n) + '...' : s;
}

function esc(s) {
  const d = document.createElement('div');
  d.textContent = s || '';
  return d.innerHTML;
}