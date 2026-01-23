// VulnScope v4.0 - Background Service Worker
// Simple message routing and state management

console.log('[VulnScope v4] Background worker starting');

// Initialize on install
chrome.runtime.onInstalled.addListener((details) => {
  console.log('[VulnScope] Installed:', details.reason);
  
  // Initialize storage
  chrome.storage.local.set({
    vulnscope_version: '4.0.0',
    vulnscope_findings: [],
    vulnscope_custom_payloads: []
  });
});

// Handle messages from popup and content scripts
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  // Just acknowledge - most logic is in content scripts and results page
  if (message.action) {
    console.log('[VulnScope] Background received:', message.action);
  }
  
  sendResponse({ received: true });
  return true;
});

// Handle extension icon click when popup is not set
chrome.action.onClicked.addListener((tab) => {
  // This shouldn't fire since we have a popup, but just in case
  console.log('[VulnScope] Icon clicked for tab:', tab.id);
});

console.log('[VulnScope v4] Background worker ready');
