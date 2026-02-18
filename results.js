// results.js

let allFindings = [];
let filteredFindings = [];
let activeCategory = 'all';
let searchQuery = '';
let selectedRow = null;
let pageData = null;

// ── Load Results ─────────────────────────────────────────────────────────────

async function loadResults() {
  const params = new URLSearchParams(location.search);
  const tabId = parseInt(params.get('tabId'), 10);
  if (!tabId) return showEmpty('No scan data found. Run a scan from the popup first.');

  // Try live cache first, then chrome.storage
  let result = null;
  try {
    const resp = await chrome.runtime.sendMessage({ type: 'GET_RESULTS', tabId });
    result = resp?.result;
  } catch {}

  if (!result) {
    const stored = await chrome.storage.local.get(`scan_${tabId}`);
    result = stored[`scan_${tabId}`];
  }

  if (!result) return showEmpty('No results found for this tab. Run a scan first.');

  pageData = result;
  allFindings = result.findings || [];
  document.getElementById('pageUrl').textContent = result.pageUrl || '';

  updateStats(result);
  enableExports();
  applyFilters();
}

// ── Stats ────────────────────────────────────────────────────────────────────

function updateStats(result) {
  const { findings, categorized } = result;
  document.getElementById('sTotal').textContent = findings.length;
  document.getElementById('sSecrets').textContent = (categorized.secret?.length || 0) + (categorized.cloud?.length || 0);
  document.getElementById('sCloud').textContent = categorized.cloud?.length || 0;
  document.getElementById('sApi').textContent = categorized.api?.length || 0;
  document.getElementById('sGraphql').textContent = categorized.graphql?.length || 0;
  document.getElementById('sConfig').textContent = categorized.config?.length || 0;
  document.getElementById('sOther').textContent = (categorized.url?.length || 0) + (categorized.other?.length || 0);
}

// ── Filters ──────────────────────────────────────────────────────────────────

function applyFilters() {
  filteredFindings = allFindings.filter(f => {
    const matchCat = activeCategory === 'all' || f.category === activeCategory;
    const matchSearch = !searchQuery ||
      f.value.toLowerCase().includes(searchQuery) ||
      f.type.toLowerCase().includes(searchQuery) ||
      (f.source || '').toLowerCase().includes(searchQuery);
    return matchCat && matchSearch;
  });

  // Sort: critical first
  const sevOrder = { critical: 0, high: 1, medium: 2, low: 3 };
  filteredFindings.sort((a, b) => (sevOrder[a.severity] || 3) - (sevOrder[b.severity] || 3));

  renderTable();
}

// ── Render Table ─────────────────────────────────────────────────────────────

function renderTable() {
  const pane = document.getElementById('findingsPane');

  if (!filteredFindings.length) {
    pane.innerHTML = `
      <div class="empty">
        <div class="icon">🔎</div>
        <h2>No findings match</h2>
        <p style="color:var(--muted);margin-top:6px">Try a different filter or search term</p>
      </div>`;
    return;
  }

  const count = document.createElement('div');
  count.className = 'results-count';
  count.textContent = `Showing ${filteredFindings.length} of ${allFindings.length} findings`;

  const table = document.createElement('table');
  table.innerHTML = `
    <thead>
      <tr>
        <th>Severity</th>
        <th>Category</th>
        <th>Value</th>
        <th>Type</th>
        <th>Source</th>
        <th></th>
      </tr>
    </thead>
    <tbody id="tbody"></tbody>`;

  pane.innerHTML = '';
  pane.appendChild(count);
  pane.appendChild(table);

  const tbody = table.querySelector('#tbody');

  filteredFindings.forEach((f, i) => {
    const tr = document.createElement('tr');
    tr.dataset.idx = i;

    const srcName = f.source
      ? f.source.replace(/^inline-script-\d+$/, 'inline')
          .split('/').pop().split('?')[0].substring(0, 30)
      : '—';

    tr.innerHTML = `
      <td><span class="sev-badge sev-${f.severity}">${f.severity}</span></td>
      <td><span class="cat-chip cat-${f.category}">${f.category}</span></td>
      <td class="val-cell" title="${escHtml(f.value)}">${escHtml(f.value)}</td>
      <td style="font-size:11px;color:var(--muted)">${formatType(f.type)}</td>
      <td class="src-cell" title="${escHtml(f.source || '')}">${escHtml(srcName)}</td>
      <td><button class="copy-btn" data-val="${escHtml(f.value)}">Copy</button></td>`;

    tr.addEventListener('click', (e) => {
      if (e.target.classList.contains('copy-btn')) return;
      selectRow(tr, f);
    });

    tr.querySelector('.copy-btn').addEventListener('click', (e) => {
      e.stopPropagation();
      copyToClipboard(f.value, e.target);
    });

    tbody.appendChild(tr);
  });
}

// ── Row Selection / Detail Pane ───────────────────────────────────────────────

function selectRow(tr, finding) {
  if (selectedRow) selectedRow.classList.remove('selected');
  tr.classList.add('selected');
  selectedRow = tr;

  const detail = document.getElementById('detailPane');
  const body = document.getElementById('detailBody');
  const actions = document.getElementById('detailActions');

  detail.classList.add('open');

  body.innerHTML = `
    <div class="detail-field">
      <label>Value</label>
      <div class="val">${escHtml(finding.value)}</div>
    </div>
    <div class="detail-field">
      <label>Type</label>
      <div class="val">${formatType(finding.type)}</div>
    </div>
    <div class="detail-field">
      <label>Severity</label>
      <div class="val"><span class="sev-badge sev-${finding.severity}">${finding.severity}</span></div>
    </div>
    <div class="detail-field">
      <label>Category</label>
      <div class="val"><span class="cat-chip cat-${finding.category}">${finding.category}</span></div>
    </div>
    <div class="detail-field">
      <label>Source File</label>
      <div class="val" style="word-break:break-all">${escHtml(finding.source || '—')}</div>
    </div>`;

  actions.innerHTML = '';

  const copyBtn = document.createElement('button');
  copyBtn.className = 'detail-btn detail-btn-copy';
  copyBtn.textContent = '📋 Copy Value';
  copyBtn.addEventListener('click', () => copyToClipboard(finding.value, copyBtn));
  actions.appendChild(copyBtn);

  if (finding.value.startsWith('http')) {
    const openBtn = document.createElement('button');
    openBtn.className = 'detail-btn detail-btn-open';
    openBtn.textContent = '↗ Open in New Tab';
    openBtn.addEventListener('click', () => chrome.tabs.create({ url: finding.value }));
    actions.appendChild(openBtn);
  }
}

// ── Exports ──────────────────────────────────────────────────────────────────

function enableExports() {
  ['exportJson', 'exportCsv', 'exportTxt'].forEach(id => {
    document.getElementById(id).disabled = false;
  });
}

document.getElementById('exportJson').addEventListener('click', () => {
  const data = {
    metadata: { pageUrl: pageData.pageUrl, timestamp: pageData.timestamp, total: allFindings.length },
    categorized: pageData.categorized,
    findings: allFindings,
  };
  download('endpoints.json', JSON.stringify(data, null, 2), 'application/json');
});

document.getElementById('exportCsv').addEventListener('click', () => {
  const rows = ['severity,category,type,value,source'];
  allFindings.forEach(f => {
    rows.push([f.severity, f.category, f.type, `"${f.value.replace(/"/g, '""')}"`, f.source || ''].join(','));
  });
  download('endpoints.csv', rows.join('\n'), 'text/csv');
});

document.getElementById('exportTxt').addEventListener('click', () => {
  const lines = allFindings.map(f => f.value);
  download('endpoints.txt', lines.join('\n'), 'text/plain');
});

function download(filename, content, mime) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url; a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

// ── Helpers ──────────────────────────────────────────────────────────────────

function formatType(type) {
  return type.replace(/([A-Z])/g, ' $1').trim();
}

function escHtml(str) {
  return String(str)
    .replace(/&/g,'&amp;').replace(/</g,'&lt;')
    .replace(/>/g,'&gt;').replace(/"/g,'&quot;');
}

function copyToClipboard(text, btn) {
  navigator.clipboard.writeText(text).then(() => {
    if (!btn) return;
    const orig = btn.textContent;
    btn.textContent = '✓ Copied';
    btn.classList.add('copied');
    setTimeout(() => { btn.textContent = orig; btn.classList.remove('copied'); }, 1500);
  });
}

function showEmpty(msg) {
  document.getElementById('findingsPane').innerHTML = `
    <div class="empty">
      <div class="icon">⚠️</div>
      <h2>${msg}</h2>
    </div>`;
}

// ── Event Wiring ─────────────────────────────────────────────────────────────

document.getElementById('searchInput').addEventListener('input', (e) => {
  searchQuery = e.target.value.toLowerCase();
  applyFilters();
});

document.querySelectorAll('.filter-btn').forEach(btn => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
    btn.classList.add('active');
    activeCategory = btn.dataset.cat;
    applyFilters();
  });
});

document.getElementById('closeDetail').addEventListener('click', () => {
  document.getElementById('detailPane').classList.remove('open');
  if (selectedRow) { selectedRow.classList.remove('selected'); selectedRow = null; }
});

// ── Boot ─────────────────────────────────────────────────────────────────────

loadResults();
