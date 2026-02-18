// background.js v2.0
// Enhanced service worker with endpoint verification

const scanResults = new Map();
const scanProgress = new Map();
const verificationResults = new Map();

// ── Settings ──────────────────────────────────────────────────────────────────
let settings = {
  verifyEndpoints: true,
  verifyRateLimit: 100, // ms between requests
  verifyMethods: ['GET', 'HEAD'],
  customPatterns: [],
  whitelist: [],
  theme: 'dark',
};

// Load settings
chrome.storage.local.get('settings', (data) => {
  if (data.settings) settings = { ...settings, ...data.settings };
});

// ── Inject and scan ───────────────────────────────────────────────────────────
async function injectAndScan(tabId, options) {
  const isAlive = await new Promise(resolve => {
    chrome.tabs.sendMessage(tabId, { type: 'PING' }, resp => {
      resolve(!chrome.runtime.lastError && resp?.ok);
    });
  });

  if (!isAlive) {
    try {
      await chrome.scripting.executeScript({
        target: { tabId },
        files: ['content-scanner.js'],
      });
      await new Promise(r => setTimeout(r, 300));
    } catch (e) {
      throw new Error('restricted');
    }
  }

  return new Promise((resolve, reject) => {
    chrome.tabs.sendMessage(tabId, {
      type: 'START_SCAN',
      options: { ...options, tabId },
    }, resp => {
      if (chrome.runtime.lastError) reject(new Error(chrome.runtime.lastError.message));
      else resolve(resp);
    });
  });
}

// ── Endpoint verification ─────────────────────────────────────────────────────
async function verifyEndpoint(url, baseUrl, methods, rateLimit) {
  const results = {};
  
  for (const method of methods) {
    await new Promise(r => setTimeout(r, rateLimit));
    
    try {
      // Construct full URL if relative
      let fullUrl = url;
      if (url.startsWith('/')) {
        fullUrl = new URL(url, baseUrl).href;
      } else if (!url.startsWith('http')) {
        continue; // Skip non-URL patterns
      }
      
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 5000);
      
      const response = await fetch(fullUrl, {
        method,
        mode: 'no-cors', // Avoid CORS blocking
        signal: controller.signal,
      });
      
      clearTimeout(timeout);
      
      results[method] = {
        status: response.status || 'opaque',
        ok: response.ok || response.type === 'opaque',
        type: response.type,
      };
    } catch (err) {
      results[method] = {
        status: 0,
        ok: false,
        error: err.message,
      };
    }
  }
  
  return results;
}

async function verifyFindings(findings, baseUrl, tabId) {
  const results = {};
  const apiFindings = findings.filter(f =>
    f.category === 'api' ||
    f.category === 'graphql' ||
    (f.category === 'url' && f.value.includes('api'))
  );
  
  let done = 0;
  for (const finding of apiFindings) {
    results[finding.value] = await verifyEndpoint(
      finding.value,
      baseUrl,
      settings.verifyMethods,
      settings.verifyRateLimit
    );
    
    done++;
    chrome.runtime.sendMessage({
      type: 'VERIFY_PROGRESS',
      done,
      total: apiFindings.length,
      tabId,
    }).catch(() => {});
  }
  
  return results;
}

// ── Message handlers ──────────────────────────────────────────────────────────
chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {

  if (msg.type === 'SCAN_PROGRESS') {
    scanProgress.set(msg.tabId, { done: msg.done, total: msg.total });
    chrome.runtime.sendMessage({
      type: 'PROGRESS_UPDATE',
      tabId: msg.tabId,
      done: msg.done,
      total: msg.total,
    }).catch(() => {});
  }

  if (msg.type === 'SCAN_COMPLETE') {
    const { findings, scannedFiles, skippedFiles, pageUrl, stats, tabId } = msg;
    
    const categorized = {
      api:     findings.filter(f => f.category === 'api'),
      graphql: findings.filter(f => f.category === 'graphql'),
      secret:  findings.filter(f => f.category === 'secret' && !f.isTest),
      cloud:   findings.filter(f => f.category === 'cloud'),
      config:  findings.filter(f => f.category === 'config'),
      url:     findings.filter(f => f.category === 'url'),
      test:    findings.filter(f => f.isTest),
      other:   findings.filter(f => !['api','graphql','secret','cloud','config','url'].includes(f.category)),
    };
    
    const result = {
      findings,
      categorized,
      scannedFiles,
      skippedFiles,
      pageUrl,
      stats,
      timestamp: Date.now(),
      status: 'complete',
    };
    
    scanResults.set(tabId, result);
    chrome.storage.local.set({ [`scan_${tabId}`]: result });
    
    const criticalCount = findings.filter(f => f.severity === 'critical' && !f.isTest).length;
    chrome.action.setBadgeText({
      text: String(criticalCount > 0 ? criticalCount : findings.length),
      tabId
    });
    chrome.action.setBadgeBackgroundColor({
      color: criticalCount > 0 ? '#e63946' : '#22c55e',
      tabId
    });
    
    chrome.runtime.sendMessage({
      type: 'SCAN_DONE',
      tabId,
      total: findings.length,
      stats,
    }).catch(() => {});
  }

  if (msg.type === 'GET_RESULTS') {
    sendResponse({
      result: scanResults.get(msg.tabId),
      progress: scanProgress.get(msg.tabId),
      verification: verificationResults.get(msg.tabId),
    });
    return true;
  }

  if (msg.type === 'TRIGGER_SCAN') {
    const tabId = msg.tabId;
    scanResults.delete(tabId);
    scanProgress.delete(tabId);
    verificationResults.delete(tabId);
    chrome.action.setBadgeText({ text: '...', tabId });
    chrome.action.setBadgeBackgroundColor({ color: '#6b7280', tabId });

    injectAndScan(tabId, msg.options)
      .catch(err => {
        const isRestricted = err.message === 'restricted' ||
          err.message.includes('Cannot access');
        
        chrome.runtime.sendMessage({
          type: 'SCAN_ERROR',
          tabId,
          error: isRestricted
            ? 'This page cannot be scanned (restricted URL).'
            : 'Scan failed: ' + err.message,
        }).catch(() => {});
      });

    sendResponse({ ok: true });
    return true;
  }

  if (msg.type === 'TRIGGER_VERIFICATION') {
    const tabId = msg.tabId;
    const result = scanResults.get(tabId);
    
    if (!result) {
      sendResponse({ ok: false, error: 'No scan results found' });
      return true;
    }
    
    verifyFindings(result.findings, result.pageUrl, tabId)
      .then(verifyResults => {
        verificationResults.set(tabId, verifyResults);
        chrome.runtime.sendMessage({
          type: 'VERIFY_DONE',
          tabId,
          results: verifyResults,
        }).catch(() => {});
      });
    
    sendResponse({ ok: true });
    return true;
  }

  if (msg.type === 'OPEN_RESULTS') {
    chrome.tabs.create({
      url: chrome.runtime.getURL(`results.html?tabId=${msg.tabId}`)
    });
  }

  if (msg.type === 'OPEN_SETTINGS') {
    chrome.tabs.create({
      url: chrome.runtime.getURL('settings.html')
    });
  }

  if (msg.type === 'SAVE_SETTINGS') {
    settings = { ...settings, ...msg.settings };
    chrome.storage.local.set({ settings });
    sendResponse({ ok: true });
    return true;
  }

  if (msg.type === 'GET_SETTINGS') {
    sendResponse({ settings });
    return true;
  }
});

chrome.tabs.onUpdated.addListener((tabId, changeInfo) => {
  if (changeInfo.status === 'loading') {
    chrome.action.setBadgeText({ text: '', tabId }).catch(() => {});
    scanResults.delete(tabId);
    scanProgress.delete(tabId);
    verificationResults.delete(tabId);
  }
});

chrome.tabs.onRemoved.addListener(tabId => {
  scanResults.delete(tabId);
  scanProgress.delete(tabId);
  verificationResults.delete(tabId);
  chrome.storage.local.remove(`scan_${tabId}`);
});
