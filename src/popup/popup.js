// VulnScope v4.0 - Popup Controller

let currentTab = null;

document.addEventListener('DOMContentLoaded', async () => {
  try {
    // Get current tab
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    currentTab = tab;
    
    // Display URL
    const url = tab?.url || 'No page loaded';
    const urlEl = document.getElementById('targetUrl');
    urlEl.textContent = truncateUrl(url, 50);
    urlEl.title = url;
    
    // Check if valid page
    if (tab?.id && isValidPage(url)) {
      try {
        const response = await chrome.tabs.sendMessage(tab.id, { action: 'ANALYZE_PAGE' });
        
        if (response && !response.error) {
          // Update stats
          document.getElementById('inputCount').textContent = response.inputs?.length || 0;
          document.getElementById('formCount').textContent = response.forms?.length || 0;
          document.getElementById('paramCount').textContent = response.urlParams?.length || 0;
          
          // Update status
          let status = 'Ready to analyze';
          let statusType = '';
          
          if (response.frameworks?.angular) {
            status = 'AngularJS detected!';
            statusType = 'warning';
          } else if (response.dangerousSinks?.length > 0) {
            status = `${response.dangerousSinks.length} potential DOM sinks`;
            statusType = 'warning';
          } else if (response.inputs?.length > 0) {
            status = `${response.inputs.length} injection points found`;
          }
          
          updateStatus(status, statusType);
          
          // Show detected frameworks
          displayFrameworks(response.frameworks);
        }
      } catch (e) {
        updateStatus('Reload page to enable', 'warning');
      }
    } else {
      updateStatus('Navigate to target page', 'error');
    }
  } catch (e) {
    console.error('Popup error:', e);
    updateStatus('Error initializing', 'error');
  }
  
  // Button handlers
  document.getElementById('openDashboardBtn').addEventListener('click', openDashboard);
  document.getElementById('quickAnalyzeBtn').addEventListener('click', quickAnalyze);
});

function isValidPage(url) {
  return url && 
         !url.startsWith('chrome://') && 
         !url.startsWith('chrome-extension://') &&
         !url.startsWith('about:') &&
         !url.startsWith('edge://');
}

function truncateUrl(url, maxLength) {
  if (url.length <= maxLength) return url;
  return url.substring(0, maxLength) + '...';
}

function updateStatus(text, type = '') {
  document.getElementById('statusText').textContent = text;
  const dot = document.getElementById('statusDot');
  dot.className = 'status-dot' + (type ? ' ' + type : '');
}

function displayFrameworks(frameworks) {
  if (!frameworks) return;
  
  const container = document.getElementById('detectedFrameworks');
  const tags = [];
  
  if (frameworks.angular) {
    tags.push(`<span class="framework-tag active">Angular${frameworks.angularVersion ? ' ' + frameworks.angularVersion : 'JS'}</span>`);
  }
  if (frameworks.react) {
    tags.push('<span class="framework-tag active">React</span>');
  }
  if (frameworks.vue) {
    tags.push('<span class="framework-tag active">Vue</span>');
  }
  if (frameworks.jquery) {
    tags.push('<span class="framework-tag">jQuery</span>');
  }
  
  if (tags.length > 0) {
    container.innerHTML = tags.join('');
  }
}

// Open analyzer dashboard in new tab
async function openDashboard() {
  if (!currentTab) {
    alert('No target tab found');
    return;
  }
  
  if (!isValidPage(currentTab.url)) {
    alert('Cannot analyze this page. Navigate to a website first.');
    return;
  }
  
  const resultsUrl = chrome.runtime.getURL('src/results/results.html');
  const fullUrl = `${resultsUrl}?tabId=${currentTab.id}&url=${encodeURIComponent(currentTab.url)}`;
  
  await chrome.tabs.create({ url: fullUrl });
  window.close();
}

// Quick page analysis
async function quickAnalyze() {
  if (!currentTab?.id || !isValidPage(currentTab.url)) {
    updateStatus('Cannot analyze this page', 'error');
    return;
  }
  
  updateStatus('Analyzing...', '');
  
  try {
    const response = await chrome.tabs.sendMessage(currentTab.id, { action: 'ANALYZE_PAGE' });
    
    if (response && !response.error) {
      document.getElementById('inputCount').textContent = response.inputs?.length || 0;
      document.getElementById('formCount').textContent = response.forms?.length || 0;
      document.getElementById('paramCount').textContent = response.urlParams?.length || 0;
      
      const findings = [];
      if (response.frameworks?.angular) findings.push('AngularJS');
      if (response.dangerousSinks?.length > 0) findings.push(`${response.dangerousSinks.length} sinks`);
      if (response.eventHandlerCount > 0) findings.push(`${response.eventHandlerCount} handlers`);
      
      const status = findings.length > 0 ? findings.join(' | ') : 'Analysis complete';
      updateStatus(status, findings.length > 0 ? 'warning' : '');
      
      displayFrameworks(response.frameworks);
      
      // Highlight inputs on page
      chrome.tabs.sendMessage(currentTab.id, { action: 'HIGHLIGHT_INPUTS' });
    } else {
      updateStatus(response?.error || 'Analysis failed', 'error');
    }
  } catch (e) {
    updateStatus('Reload page and try again', 'error');
  }
}
