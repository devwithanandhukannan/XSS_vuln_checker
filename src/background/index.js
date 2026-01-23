// VulnScope - Background Service Worker
// Message routing and state management

console.log('[VulnScope] Background worker starting');

// State
let scanState = {
  active: false,
  results: []
};

// Installation
chrome.runtime.onInstalled.addListener((details) => {
  console.log('[VulnScope] Installed:', details.reason);
  
  chrome.storage.local.set({
    vulnscope_version: chrome.runtime.getManifest().version,
    vulnscope_vulns: []
  });
});

// Message handling
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  handleMessage(message, sender).then(sendResponse).catch(e => {
    sendResponse({ error: e.message });
  });
  return true;
});

async function handleMessage(message, sender) {
  switch (message.action) {
    case 'VULN_FOUND':
      return handleVulnFound(message.data, sender);

    case 'XSS_CONFIRMED':
      return handleXSSConfirmed(message.data, sender);

    case 'SCAN_STARTED':
      scanState.active = true;
      return { success: true };

    case 'SCAN_COMPLETE':
      scanState.active = false;
      updateBadge();
      return { success: true };

    case 'GET_SCAN_STATE':
      return scanState;

    case 'CLEAR_RESULTS':
      scanState.results = [];
      await chrome.storage.local.set({ vulnscope_vulns: [] });
      updateBadge();
      return { success: true };

    default:
      // Forward to results page
      forwardToResultsPage(message);
      return { forwarded: true };
  }
}

// Handle vulnerability found
function handleVulnFound(data, sender) {
  console.log('[VulnScope] Vulnerability:', data.type, data.element);
  
  const vuln = {
    ...data,
    tabId: sender.tab?.id,
    tabUrl: sender.tab?.url,
    timestamp: Date.now()
  };
  
  scanState.results.push(vuln);
  
  // Store persistently
  chrome.storage.local.get(['vulnscope_vulns'], (result) => {
    const vulns = result.vulnscope_vulns || [];
    vulns.push(vuln);
    chrome.storage.local.set({ vulnscope_vulns: vulns });
  });
  
  updateBadge();
  forwardToResultsPage({ action: 'VULN_FOUND', data: vuln });
  
  return { received: true };
}

// Handle confirmed XSS execution
function handleXSSConfirmed(data, sender) {
  console.log('[VulnScope] XSS Confirmed:', data);
  
  // This is a confirmed XSS - alert/eval was called
  const vuln = {
    type: 'Confirmed XSS',
    severity: 'critical',
    element: data.function || 'script',
    payload: data.args?.join(' ') || data.code || 'Execution detected',
    context: data.function,
    evidence: `${data.function}() executed`,
    tabId: sender.tab?.id,
    tabUrl: sender.tab?.url,
    timestamp: Date.now()
  };
  
  scanState.results.push(vuln);
  updateBadge();
  forwardToResultsPage({ action: 'VULN_FOUND', data: vuln });
  
  return { received: true };
}

// Forward message to results page
function forwardToResultsPage(message) {
  chrome.tabs.query({}, (tabs) => {
    tabs.forEach(tab => {
      if (tab.url?.includes('results.html')) {
        chrome.tabs.sendMessage(tab.id, message).catch(() => {});
      }
    });
  });
}

// Update badge
function updateBadge() {
  const count = scanState.results.length;
  
  if (count > 0) {
    chrome.action.setBadgeText({ text: String(count) });
    chrome.action.setBadgeBackgroundColor({ color: '#ef4444' });
  } else {
    chrome.action.setBadgeText({ text: '' });
  }
}

// Tab cleanup
chrome.tabs.onRemoved.addListener((tabId) => {
  // Clean up if needed
});

console.log('[VulnScope] Background worker ready');