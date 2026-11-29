// Chrome MV3 Service Worker for TrustLens AI Side Panel

chrome.runtime.onInstalled.addListener(() => {
  // Automatically open the side panel when the extension toolbar icon is clicked
  if (chrome.sidePanel && typeof chrome.sidePanel.setPanelBehavior === 'function') {
    chrome.sidePanel.setPanelBehavior({ openPanelOnActionClick: true }).catch((err) => {
      console.warn('sidePanel.setPanelBehavior not supported or failed:', err);
    });
  }

  // Create context menu for highlighted/selected text
  if (chrome.contextMenus) {
    chrome.contextMenus.create({
      id: 'trustlens-check-text',
      title: 'Check with TrustLens AI',
      contexts: ['selection']
    });
  }
});

// Handle context menu clicks
chrome.contextMenus.onClicked.addListener((info, tab) => {
  if (info.menuItemId === 'trustlens-check-text' && tab && tab.id) {
    if (chrome.sidePanel && typeof chrome.sidePanel.open === 'function') {
      chrome.sidePanel.open({ tabId: tab.id }).catch((err) => {
        console.warn('Failed to open sidePanel:', err);
      });
    }
  }
});
