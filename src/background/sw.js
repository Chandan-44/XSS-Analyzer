// XSS Context Analyzer — sw.js

chrome.tabs.onUpdated.addListener((tabId, info) => {
  if (info.status === 'loading') {
    chrome.action.setBadgeText({ text: '…', tabId });
    chrome.action.setBadgeBackgroundColor({ color: '#333', tabId });
  }
});

chrome.runtime.onMessage.addListener((msg, sender) => {
  const tabId = sender.tab?.id;
  if (!tabId || msg.type !== 'ANALYSIS_DONE') return;
  const count = msg.data?.reflections?.length || 0;
  if (count === 0) {
    chrome.action.setBadgeText({ text: '0', tabId });
    chrome.action.setBadgeBackgroundColor({ color: '#2E7D32', tabId });
  } else {
    chrome.action.setBadgeText({ text: String(count), tabId });
    chrome.action.setBadgeBackgroundColor({ color: '#C62828', tabId });
  }
  try {
    const host = new URL(sender.tab.url).hostname || 'local';
    chrome.storage.local.set({ ['xss_' + host]: msg.data });
  } catch (_) {}
});
