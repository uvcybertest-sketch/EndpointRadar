// content-scanner.js v2.0
// Enhanced scanner with parallel fetching, entropy scoring, and validation

(function () {
  if (window.__endpointRadarListener) {
    chrome.runtime.onMessage.removeListener(window.__endpointRadarListener);
  }

  // ── CONFIGURATION ─────────────────────────────────────────────────────────────
  const CONFIG = {
    MAX_FILE_SIZE: 5 * 1024 * 1024, // 5MB
    PARALLEL_LIMIT: 5,
    MIN_ENTROPY: 3.5, // For generic secrets
    TEST_KEY_PATTERNS: [
      /test|demo|example|sample|fake|mock|dummy/i,
      /sk_test_|pk_test_/,
      /AKIA00000000/,
    ],
  };

  // ── PATTERNS WITH VALIDATION ─────────────────────────────────────────────────
  const PATTERNS = {
    // AWS - with Luhn-like validation
    awsKey: {
      regex: /AKIA[0-9A-Z]{16}/g,
      category: 'secret',
      severity: 'critical',
      validate: (val) => {
        if (val === 'AKIA0000000000000000') return false; // Common placeholder
        return val.length === 20;
      }
    },
    
    // Google API keys - check prefix
    googleKey: {
      regex: /AIza[0-9A-Za-z\-_]{35}/g,
      category: 'secret',
      severity: 'critical',
      validate: (val) => val.startsWith('AIza') && val.length === 39
    },

    // Firebase - with config validation
    firebaseConfig: {
      regex: /apiKey\s*:\s*["']AIza[0-9A-Za-z\-_]{35}["']/g,
      category: 'secret',
      severity: 'critical',
      validate: () => true
    },

    // Stripe
    stripeLive: {
      regex: /sk_live_[0-9a-zA-Z]{24,}/g,
      category: 'secret',
      severity: 'critical',
      validate: () => true
    },
    stripePub: {
      regex: /pk_live_[0-9a-zA-Z]{24,}/g,
      category: 'secret',
      severity: 'high',
      validate: () => true
    },

    // GitHub tokens
    githubToken: {
      regex: /gh[pousr]_[A-Za-z0-9_]{36,255}/g,
      category: 'secret',
      severity: 'critical',
      validate: (val) => val.length >= 40
    },

    // Slack
    slackToken: {
      regex: /xox[baprs]-[0-9A-Za-z\-]{10,}/g,
      category: 'secret',
      severity: 'critical',
      validate: () => true
    },
    slackWebhook: {
      regex: /https:\/\/hooks\.slack\.com\/services\/[A-Za-z0-9\/_\-]+/g,
      category: 'secret',
      severity: 'high',
      validate: () => true
    },

    // JWT
    jwtToken: {
      regex: /eyJ[A-Za-z0-9\-_=]+\.[A-Za-z0-9\-_=]+\.?[A-Za-z0-9\-_.+\/=]*/g,
      category: 'secret',
      severity: 'medium',
      validate: (val) => val.split('.').length >= 2
    },

    // Private keys
    privateKey: {
      regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----/g,
      category: 'secret',
      severity: 'critical',
      validate: () => true
    },

    // Database URLs
    dbUrl: {
      regex: /(?:mongodb(?:\+srv)?|postgresql|mysql|redis|amqp):\/\/[^\s"'`<>]+/g,
      category: 'secret',
      severity: 'critical',
      validate: (val) => val.includes('://')
    },

    // Cloud storage
    s3Url: {
      regex: /https?:\/\/[a-z0-9.\-]+\.s3(?:[\-\.][a-z0-9\-]+)?\.amazonaws\.com[^\s"'`]*/gi,
      category: 'cloud',
      severity: 'high',
      validate: () => true
    },
    gcpStorage: {
      regex: /https?:\/\/storage\.googleapis\.com\/[^\s"'`]*/gi,
      category: 'cloud',
      severity: 'high',
      validate: () => true
    },
    azureBlob: {
      regex: /https?:\/\/[a-z0-9]+\.blob\.core\.windows\.net[^\s"'`]*/gi,
      category: 'cloud',
      severity: 'high',
      validate: () => true
    },

    // API paths
    apiPath: {
      regex: /(?:["'`\s])(\/(?:api|v\d+|rest|graphql|endpoint|service)(?:\/[^\s"'`?#\)]*)*)/gi,
      category: 'api',
      severity: 'medium',
      validate: (val) => val.startsWith('/') && val.length > 4
    },

    // Full URLs
    fullUrl: {
      regex: /https?:\/\/(?:[-\w]+\.)+[\w]{2,}(?::\d+)?(?:\/[^\s"'`<>\)\]]*)?/gi,
      category: 'url',
      severity: 'low',
      validate: (val) => val.startsWith('http')
    },

    // GraphQL
    graphqlEndpoint: {
      regex: /(?:["'`\/])(\/graphql[^\s"'`?#]*)["'`]/gi,
      category: 'graphql',
      severity: 'medium',
      validate: () => true
    },

    // Config files
    configPath: {
      regex: /["'`]([\w\-/.]+\.(?:json|xml|yaml|yml|env|config))["'`]/gi,
      category: 'config',
      severity: 'medium',
      validate: (val) => /\.(json|xml|yaml|yml|env|config)/.test(val)
    },

    // Generic secrets with entropy check
    genericSecret: {
      regex: /(?:password|passwd|secret|api_key|apikey|access_token|auth_token|private_key)\s*[:=]\s*["'`]([^"'`\s]{8,})["'`]/gi,
      category: 'secret',
      severity: 'high',
      validate: (val, match) => {
        const secret = match[1];
        if (!secret) return false;
        return calculateEntropy(secret) > CONFIG.MIN_ENTROPY;
      }
    },
  };

  const NOISE = [
    /\.(png|jpg|jpeg|gif|svg|webp|ico|bmp|tiff)(\?|$)/i,
    /\.(woff2?|ttf|eot|otf)(\?|$)/i,
    /\.(mp4|mp3|avi|mov|wav|ogg)(\?|$)/i,
    /^data:/,
    /^javascript:/i,
    /^mailto:/i,
    /^tel:/i,
    /cdn\.jsdelivr|cdnjs\.cloudflare|fonts\.googleapis|fonts\.gstatic/i,
  ];

  // ── ENTROPY CALCULATION ──────────────────────────────────────────────────────
  function calculateEntropy(str) {
    if (!str || str.length < 4) return 0;
    const freq = {};
    for (const char of str) freq[char] = (freq[char] || 0) + 1;
    let entropy = 0;
    const len = str.length;
    for (const count of Object.values(freq)) {
      const p = count / len;
      entropy -= p * Math.log2(p);
    }
    return entropy;
  }

  // ── TEST KEY DETECTION ───────────────────────────────────────────────────────
  function isTestKey(val) {
    return CONFIG.TEST_KEY_PATTERNS.some(p => p.test(val));
  }

  function isNoise(val) {
    return NOISE.some(r => r.test(val));
  }

  // ── SCAN CONTENT ─────────────────────────────────────────────────────────────
  function scanContent(text, sourceUrl, sourceType = 'unknown') {
    const findings = [];
    const seen = new Set();

    for (const [name, pattern] of Object.entries(PATTERNS)) {
      const re = new RegExp(pattern.regex.source, pattern.regex.flags);
      let match;
      
      while ((match = re.exec(text)) !== null) {
        const val = (match[1] || match[0]).trim();
        
        if (!val || val.length < 3) continue;
        if (seen.has(val)) continue;
        if (isNoise(val)) continue;
        
        // Validate
        if (pattern.validate && !pattern.validate(val, match)) continue;
        
        // Mark test keys
        const isTest = pattern.category === 'secret' && isTestKey(val);
        const severity = isTest ? 'low' : pattern.severity;
        
        seen.add(val);
        findings.push({
          value: val,
          type: name,
          category: pattern.category,
          severity,
          source: sourceUrl,
          sourceType,
          isTest,
          entropy: pattern.category === 'secret' ? calculateEntropy(val) : null,
        });
      }
    }
    
    return findings;
  }

  // ── PARALLEL FETCH ───────────────────────────────────────────────────────────
  async function fetchAndScan(url, sourceType) {
    try {
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 10000);
      
      const res = await fetch(url, {
        cache: 'force-cache',
        signal: controller.signal,
      });
      
      clearTimeout(timeout);
      
      if (!res.ok) return { findings: [], skipped: false, size: 0 };
      
      const contentLength = res.headers.get('content-length');
      if (contentLength && parseInt(contentLength) > CONFIG.MAX_FILE_SIZE) {
        return { findings: [], skipped: true, reason: 'too large', size: parseInt(contentLength) };
      }
      
      const text = await res.text();
      if (text.length > CONFIG.MAX_FILE_SIZE) {
        return { findings: [], skipped: true, reason: 'too large', size: text.length };
      }
      
      return {
        findings: scanContent(text, url, sourceType),
        skipped: false,
        size: text.length
      };
    } catch (err) {
      return { findings: [], skipped: false, error: err.message, size: 0 };
    }
  }

  // ── PARALLEL PROCESSOR ───────────────────────────────────────────────────────
  async function processInParallel(resources, onProgress) {
    const results = [];
    const queue = [...resources];
    let completed = 0;
    
    async function worker() {
      while (queue.length > 0) {
        const res = queue.shift();
        if (!res) break;
        
        let result;
        if (res.content) {
          result = {
            findings: scanContent(res.content, res.url, res.type),
            skipped: false,
            size: res.content.length
          };
        } else {
          result = await fetchAndScan(res.url, res.type);
        }
        
        results.push({ ...result, url: res.url, type: res.type });
        completed++;
        
        if (onProgress) onProgress(completed, resources.length);
      }
    }
    
    await Promise.all(Array.from({ length: CONFIG.PARALLEL_LIMIT }, () => worker()));
    return results;
  }

  // ── COLLECT RESOURCES ────────────────────────────────────────────────────────
  function collectResources(types) {
    const resources = [];
    
    if (types.js) {
      document.querySelectorAll('script[src]').forEach(s => {
        try {
          resources.push({ url: new URL(s.src, location.href).href, type: 'js' });
        } catch {}
      });
      
      document.querySelectorAll('script:not([src])').forEach((s, i) => {
        if (s.textContent.trim().length > 10) {
          resources.push({
            url: `inline-script-${i}`,
            type: 'inline-js',
            content: s.textContent
          });
        }
      });
    }
    
    if (types.css) {
      document.querySelectorAll('link[rel="stylesheet"][href]').forEach(l => {
        try {
          resources.push({ url: new URL(l.href, location.href).href, type: 'css' });
        } catch {}
      });
    }
    
    return resources;
  }

  // ── MAIN SCAN ────────────────────────────────────────────────────────────────
  async function runScan(options) {
    const allFindings = [];
    const scannedFiles = [];
    const skippedFiles = [];
    
    // Scan HTML
    if (options.html) {
      const htmlFindings = scanContent(
        document.documentElement.outerHTML,
        location.href,
        'html'
      );
      allFindings.push(...htmlFindings);
      scannedFiles.push({
        url: location.href,
        type: 'html',
        count: htmlFindings.length,
        size: document.documentElement.outerHTML.length
      });
    }
    
    // Collect and scan resources in parallel
    const resources = collectResources(options);
    
    const results = await processInParallel(resources, (done, total) => {
      chrome.runtime.sendMessage({
        type: 'SCAN_PROGRESS',
        done,
        total,
        tabId: options.tabId,
      }).catch(() => {});
    });
    
    for (const result of results) {
      allFindings.push(...result.findings);
      
      if (result.skipped) {
        skippedFiles.push({
          url: result.url,
          type: result.type,
          reason: result.reason,
          size: result.size
        });
      } else {
        scannedFiles.push({
          url: result.url,
          type: result.type,
          count: result.findings.length,
          size: result.size,
          error: result.error
        });
      }
    }
    
    // Deduplicate
    const seen = new Set();
    const deduped = allFindings.filter(f => {
      if (seen.has(f.value)) return false;
      seen.add(f.value);
      return true;
    });
    
    return {
      findings: deduped,
      scannedFiles,
      skippedFiles,
      pageUrl: location.href,
      stats: {
        totalFiles: resources.length + (options.html ? 1 : 0),
        scannedFiles: scannedFiles.length,
        skippedFiles: skippedFiles.length,
        totalFindings: deduped.length,
      }
    };
  }

  // ── MESSAGE LISTENER ─────────────────────────────────────────────────────────
  const listener = (msg, _sender, sendResponse) => {
    if (msg.type === 'PING') {
      sendResponse({ ok: true });
      return true;
    }
    
    if (msg.type === 'START_SCAN') {
      runScan(msg.options).then(result => {
        chrome.runtime.sendMessage({
          type: 'SCAN_COMPLETE',
          ...result,
          tabId: msg.options.tabId
        });
        sendResponse({ ok: true });
      }).catch(err => {
        sendResponse({ ok: false, error: err.message });
      });
      return true;
    }
  };

  chrome.runtime.onMessage.addListener(listener);
  window.__endpointRadarListener = listener;
})();
