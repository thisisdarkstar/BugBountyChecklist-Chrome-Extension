// Background Service Worker (Chrome) / Event Page (Firefox)
const browserApi = (typeof browser !== 'undefined' && browser.runtime) ? browser : null;

chrome.runtime.onInstalled.addListener(() => {
  chrome.storage.local.get(['theme', 'favorites', 'fontSize'], (data) => {
    const defaults = {};
    if (!data.theme) defaults.theme = 'dark';
    if (!data.favorites) defaults.favorites = [];
    if (!data.fontSize) defaults.fontSize = 'medium';
    if (Object.keys(defaults).length > 0) {
      chrome.storage.local.set(defaults);
    }
  });
});

function openFallbackWindow(resolve) {
  if (chrome.windows && typeof chrome.windows.create === 'function') {
    chrome.windows.create({
      url: chrome.runtime.getURL('sidebar/sidebar.html'),
      type: 'popup',
      width: 480,
      height: 760
    }, () => resolve({ success: true, mode: 'window' }));
    return;
  }
  resolve({ success: false, error: 'Sidebar API is not available in this browser' });
}

function openSidebar() {
  return new Promise((resolve) => {
    // Chrome / Edge: Side Panel API (only available in builds that declare the sidePanel permission)
    if (chrome.sidePanel && typeof chrome.sidePanel.open === 'function') {
      chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
        if (!tabs || !tabs[0]) {
          resolve({ success: false, error: 'No active tab' });
          return;
        }
        let settled = false;
        const finish = (result) => {
          if (!settled) {
            settled = true;
            resolve(result);
          }
        };
        const fallback = (err) => {
          if (settled) return;
          if (err) console.warn('Side panel open failed, using window fallback:', err);
          settled = true;
          openFallbackWindow(resolve);
        };
        try {
          const maybePromise = chrome.sidePanel.open({ tabId: tabs[0].id }, () => {
            finish({ success: true });
          });
          if (maybePromise && typeof maybePromise.then === 'function') {
            maybePromise.then(() => finish({ success: true }), fallback);
          }
        } catch (err) {
          fallback(err);
        }
      });
      return;
    }

    // Firefox: Sidebar Action API
    const sidebar = (browserApi && browserApi.sidebarAction) || chrome.sidebarAction;
    if (sidebar && typeof sidebar.open === 'function') {
      try {
        const result = sidebar.open();
        if (result && typeof result.then === 'function') {
          result.then(() => resolve({ success: true }), (err) => resolve({ success: false, error: String(err) }));
        } else {
          resolve({ success: true });
        }
      } catch (err) {
        resolve({ success: false, error: String(err) });
      }
      return;
    }

    // Last resort (e.g. Chromium build without the sidePanel permission)
    openFallbackWindow(resolve);
  });
}

chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
  switch (request.type) {
    case 'OPEN_SIDEPANEL': {
      if (request.categoryId) {
        chrome.storage.local.set({ pendingCategory: request.categoryId });
      }
      openSidebar().then((result) => sendResponse(result));
      return true;
    }

    case 'GET_THEME':
      chrome.storage.local.get(['theme'], (data) => {
        sendResponse({ theme: data.theme || 'dark' });
      });
      return true;

    case 'SET_THEME':
      chrome.storage.local.set({ theme: request.theme }, () => {
        sendResponse({ success: true });
      });
      return true;

    case 'GET_FAVORITES':
      chrome.storage.local.get(['favorites'], (data) => {
        sendResponse({ favorites: data.favorites || [] });
      });
      return true;

    case 'SET_FAVORITES':
      chrome.storage.local.set({ favorites: request.favorites }, () => {
        sendResponse({ success: true });
      });
      return true;

    case 'GET_SETTINGS':
      chrome.storage.local.get(['fontSize'], (data) => {
        sendResponse({ fontSize: data.fontSize || 'medium' });
      });
      return true;

    case 'SET_SETTINGS':
      chrome.storage.local.set({ fontSize: request.fontSize }, () => {
        sendResponse({ success: true });
      });
      return true;
  }
});
