// BountyChecklist Popup
(function() {
  var categories = [];

  document.addEventListener('DOMContentLoaded', init);

  function init() {
    loadTheme();
    loadCategories();
    setupEvents();
  }

  function loadTheme() {
    chrome.runtime.sendMessage({ type: 'GET_THEME' }, function(res) {
      var theme = (res && res.theme) || 'dark';
      document.documentElement.setAttribute('data-theme', theme);
      updateThemeIcon(theme);
    });
  }

  function toggleTheme() {
    var current = document.documentElement.getAttribute('data-theme');
    var next = current === 'dark' ? 'light' : 'dark';
    document.documentElement.setAttribute('data-theme', next);
    chrome.runtime.sendMessage({ type: 'SET_THEME', theme: next });
    updateThemeIcon(next);
  }

  function updateThemeIcon(theme) {
    var icon = document.getElementById('themeIcon');
    if (icon) {
      if (theme === 'dark') {
        icon.innerHTML = '<path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/>';
      } else {
        icon.innerHTML = '<circle cx="12" cy="12" r="5"/><path d="M12 1v2M12 21v2M4.22 4.22l1.42 1.42M18.36 18.36l1.42 1.42M1 12h2M21 12h2M4.22 19.78l1.42-1.42M18.36 5.64l1.42-1.42"/>';
      }
    }
  }

  function loadCategories() {
    Promise.all([
      fetch(chrome.runtime.getURL('assets/data/vulnerabilities.json'))
        .then(function(r) { return r.json(); })
        .catch(function() { return null; }),
      fetch(chrome.runtime.getURL('assets/data/payloads-manifest.json'))
        .then(function(r) { return r.json(); })
        .catch(function() { return null; })
    ]).then(function(res) {
      var data = res[0];
      var manifest = res[1];
      var usedPayload = {};

      if (data && Array.isArray(data.categories)) {
        data.categories.forEach(function(cat) {
          if (cat.payloadCategory) usedPayload[cat.payloadCategory] = true;
          categories.push({
            id: cat.id,
            name: cat.name,
            icon: cat.icon || '📌'
          });
        });
      }

      if (manifest && Array.isArray(manifest.files)) {
        manifest.files.forEach(function(file) {
          if (!usedPayload[file.category]) {
            categories.push({
              id: file.category,
              name: file.name || file.category,
              icon: '⚡'
            });
          }
        });
      }

      categories.push({ id: 'external-sources', name: 'External Sources', icon: '🌐' });
      renderCategories();
    });
  }

  function renderCategories() {
    var grid = document.getElementById('categories');
    if (!grid) return;
    var cats = categories.map(function(c) {
      return '<div class="cat-item" data-id="' + escapeHtml(c.id) + '"><span class="cat-icon">' + escapeHtml(c.icon) + '</span><span>' + escapeHtml(c.name) + '</span></div>';
    }).join('');
    grid.innerHTML = cats;

    grid.querySelectorAll('.cat-item').forEach(function(item) {
      item.addEventListener('click', function() {
        openSidepanel(item.dataset.id);
      });
    });
  }

  function escapeHtml(str) {
    if (str === null || str === undefined) return '';
    return String(str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function openSidepanel(categoryId) {
    if (categoryId) {
      chrome.storage.local.set({ pendingCategory: categoryId });
    }

    // Firefox: sidebar_action API. Call directly from the click handler so it counts as a user action.
    if (typeof browser !== 'undefined' && browser.sidebarAction && typeof browser.sidebarAction.open === 'function') {
      try {
        var ffPromise = browser.sidebarAction.open();
        if (ffPromise && typeof ffPromise.then === 'function') {
          ffPromise.then(function() {
            window.close();
          }).catch(function() {
            sendOpenMessage(categoryId);
          });
        } else {
          window.close();
        }
        return;
      } catch (e) {
        // Fall through to background message
      }
    }

    // Chrome: open side panel directly from the click handler when available.
    if (chrome.sidePanel && typeof chrome.sidePanel.open === 'function') {
      chrome.tabs.query({ active: true, currentWindow: true }, function(tabs) {
        if (!tabs || !tabs[0]) {
          sendOpenMessage(categoryId);
          return;
        }
        try {
          var panelPromise = chrome.sidePanel.open({ tabId: tabs[0].id });
          if (panelPromise && typeof panelPromise.then === 'function') {
            panelPromise.then(function() {
              window.close();
            }).catch(function() {
              sendOpenMessage(categoryId);
            });
          } else {
            sendOpenMessage(categoryId);
          }
        } catch (e) {
          sendOpenMessage(categoryId);
        }
      });
      return;
    }

    sendOpenMessage(categoryId);
  }

  function sendOpenMessage(categoryId) {
    chrome.runtime.sendMessage({ type: 'OPEN_SIDEPANEL', categoryId: categoryId }, function() {
      window.close();
    });
  }

  function setupEvents() {
    var openBtn = document.getElementById('openSidebar');
    if (openBtn) {
      openBtn.addEventListener('click', function() { openSidepanel(null); });
    }

    var themeBtn = document.getElementById('themeBtn');
    if (themeBtn) {
      themeBtn.addEventListener('click', toggleTheme);
    }

    var randomBtn = document.getElementById('randomBtn');
    if (randomBtn) {
      randomBtn.addEventListener('click', function() { openSidepanel(null); });
    }

    var headersBtn = document.getElementById('headersBtn');
    if (headersBtn) {
      headersBtn.addEventListener('click', function() { openSidepanel(null); });
    }

    var favsBtn = document.getElementById('favsBtn');
    if (favsBtn) {
      favsBtn.addEventListener('click', function() { openSidepanel(null); });
    }
  }
})();
