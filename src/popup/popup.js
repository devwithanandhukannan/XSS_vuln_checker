// VulnScope - Popup Controller v3.0

let currentTab = null;

document.addEventListener('DOMContentLoaded', async () => {
  try {
    // Get current tab
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    currentTab = tab;
    
    // Display URL
    const url = tab?.url || 'No page loaded';
    const urlEl = document.getElementById('targetUrl');
    urlEl.textContent = url.length > 60 ? url.substring(0, 60) + '...' : url;
    urlEl.title = url;
    
    // Get page analysis
    if (tab?.id && !url.startsWith('chrome://') && !url.startsWith('chrome-extension://')) {
      try {
        const response = await chrome.tabs.sendMessage(tab.id, { action: 'ANALYZE_PAGE' });
        if (response && !response.error) {
          document.getElementById('inputCount').textContent = response.inputs || 0;
          document.getElementById('formCount').textContent = response.forms || 0;
          document.getElementById('paramCount').textContent = response.urlParams || 0;
          
          let status = 'Ready';
          if (response.angular) status = 'AngularJS detected!';
          else if (response.domSinks > 0) status = `${response.domSinks} DOM sinks found`;
          else if (response.inputs > 0) status = `${response.inputs} input fields found`;
          
          document.getElementById('statusText').textContent = status;
        }
      } catch (e) {
        document.getElementById('statusText').textContent = 'Reload page to enable';
      }
    } else {
      document.getElementById('statusText').textContent = 'Navigate to target page first';
    }
  } catch (e) {
    console.error('Popup init error:', e);
  }
  
  // Button handlers
  document.getElementById('openAnalyzerBtn').addEventListener('click', openAnalyzer);
  document.getElementById('analyzePageBtn').addEventListener('click', quickAnalyze);
});

// Open analyzer dashboard in new tab
async function openAnalyzer() {
  if (!currentTab) {
    alert('No target tab found');
    return;
  }
  
  if (currentTab.url.startsWith('chrome://') || currentTab.url.startsWith('chrome-extension://')) {
    alert('Cannot analyze browser internal pages. Navigate to a website first.');
    return;
  }
  
  const resultsUrl = chrome.runtime.getURL('src/results/results.html');
  const fullUrl = `${resultsUrl}?tabId=${currentTab.id}&url=${encodeURIComponent(currentTab.url)}`;
  
  await chrome.tabs.create({ url: fullUrl });
  window.close();
}

// Quick page analysis
async function quickAnalyze() {
  if (!currentTab?.id) {
    document.getElementById('statusText').textContent = 'No page to analyze';
    return;
  }
  
  if (currentTab.url.startsWith('chrome://') || currentTab.url.startsWith('chrome-extension://')) {
    document.getElementById('statusText').textContent = 'Cannot analyze this page';
    return;
  }
  
  document.getElementById('statusText').textContent = 'Analyzing...';
  
  try {
    const response = await chrome.tabs.sendMessage(currentTab.id, { action: 'ANALYZE_PAGE' });
    
    if (response && !response.error) {
      document.getElementById('inputCount').textContent = response.inputs || 0;
      document.getElementById('formCount').textContent = response.forms || 0;
      document.getElementById('paramCount').textContent = response.urlParams || 0;
      
      let status = [];
      if (response.angular) status.push('AngularJS!');
      if (response.domSinks > 0) status.push(`${response.domSinks} sinks`);
      if (response.eventHandlers > 0) status.push(`${response.eventHandlers} handlers`);
      
      document.getElementById('statusText').textContent = status.length > 0 ? status.join(' | ') : 'Analysis complete';
    } else {
      document.getElementById('statusText').textContent = response?.error || 'Analysis failed';
    }
  } catch (e) {
    document.getElementById('statusText').textContent = 'Reload page first';
  }
}