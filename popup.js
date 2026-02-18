let currentTabId = null;
let isScanning = false;

document.addEventListener('DOMContentLoaded', async () => {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  currentTabId = tab?.id;

  document.querySelectorAll('.opt').forEach(label => {
    label.addEventListener('click', () => {
      const cb = label.querySelector('input');
      cb.checked = !cb.checked;
      label.classList.toggle('checked', cb.checked);
    });
  });

  const { result } = await chrome.runtime.sendMessage({ type: 'GET_RESULTS', tabId: currentTabId });
  if (result?.status === 'complete') {
    renderResults(result);
    document.getElementById('resultsBtn').disabled = false;
  }

  document.getElementById('scanBtn').addEventListener('click', startScan);
  document.getElementById('resultsBtn').addEventListener('click', () => {
    chrome.runtime.sendMessage({ type: 'OPEN_RESULTS', tabId: currentTabId });
  });
  document.getElementById('settingsBtn').addEventListener('click', () => {
    chrome.runtime.sendMessage({ type: 'OPEN_SETTINGS' });
  });
});

function startScan() {
  if (!currentTabId || isScanning) return;
  const options = {};
  document.querySelectorAll('.opt input').forEach(cb => { options[cb.dataset.key] = cb.checked; });
  if (!Object.values(options).some(Boolean)) {
    setStatus('error', 'Select at least one source');
    return;
  }

  isScanning = true;
  setStatus('scanning', 'Starting scan...');
  document.getElementById('scanBtn').disabled = true;
  document.getElementById('resultsBtn').disabled = true;
  document.getElementById('stats').style.display = 'none';
  document.getElementById('progress').style.width = '5%';

  chrome.runtime.sendMessage({ type: 'TRIGGER_SCAN', tabId: currentTabId, options });
}

chrome.runtime.onMessage.addListener((msg) => {
  if (msg.tabId !== currentTabId) return;

  if (msg.type === 'PROGRESS_UPDATE') {
    const pct = msg.total > 0 ? Math.max(10, Math.round((msg.done / msg.total) * 95)) : 20;
    document.getElementById('progress').style.width = pct + '%';
    setStatus('scanning', `Scanning ${msg.done}/${msg.total} files...`);
  }

  if (msg.type === 'SCAN_DONE') {
    document.getElementById('progress').style.width = '100%';
    isScanning = false;
    chrome.runtime.sendMessage({ type: 'GET_RESULTS', tabId: currentTabId }).then(({ result }) => {
      if (result) {
        renderResults(result);
        document.getElementById('scanBtn').disabled = false;
        document.getElementById('resultsBtn').disabled = false;
      }
    });
  }

  if (msg.type === 'SCAN_ERROR') {
    isScanning = false;
    document.getElementById('scanBtn').disabled = false;
    document.getElementById('progress').style.width = '0%';
    setStatus('error', msg.error || 'Scan failed');
  }
});

function renderResults(result) {
  const { findings, categorized, stats } = result;
  const secretCount = (categorized.secret?.length || 0) + (categorized.cloud?.length || 0);

  document.getElementById('sTotal').textContent = findings.length;
  document.getElementById('sSecrets').textContent = secretCount;
  document.getElementById('sApi').textContent = categorized.api?.length || 0;
  document.getElementById('sCloud').textContent = categorized.cloud?.length || 0;
  document.getElementById('stats').style.display = 'grid';

  setStatus('done', secretCount > 0
    ? `⚠ Found ${findings.length} total · ${secretCount} secrets!`
    : `✓ Found ${findings.length} endpoints`);
}

function setStatus(state, text) {
  document.getElementById('dot').className = `status-dot ${state}`;
  document.getElementById('statusText').textContent = text;
}
