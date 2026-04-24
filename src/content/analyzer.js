// XSS Context Analyzer v1.0 — analyzer.js
// Crafted by Chandan Kumar
// PURPOSE: Read-only DOM analysis — finds where URL/form input values
// are reflected in the page, shows surrounding HTML context, and explains
// which tags are risky and why. No injection, no modification.

(function xssAnalyzer() {
  if (window.__xssAnalyzerRan) return;
  window.__xssAnalyzerRan = true;

  // ── TAG RISK DATABASE ──────────────────────────────────────────────────────
  // For each HTML tag: risk level, why it is risky, which attributes matter,
  // and what kind of payload context applies.
  const TAG_RISK = {
    SCRIPT: {
      risk: 'CRITICAL',
      reason: 'Direct script execution context. Any JS inside runs immediately.',
      attributes: ['src'],
      context: 'JS execution',
      canExploit: true,
      note: 'If value lands inside <script> tags, JS code executes directly.',
      defense: 'Never reflect user input inside <script> blocks. Use JSON encoding if needed.'
    },
    IFRAME: {
      risk: 'CRITICAL',
      reason: 'Can load arbitrary URLs including javascript: protocol.',
      attributes: ['src', 'srcdoc'],
      context: 'Frame injection',
      canExploit: true,
      note: 'src="javascript:alert(1)" or srcdoc with HTML payload works here.',
      defense: 'Add Content-Security-Policy: frame-ancestors. Sanitize src attribute.'
    },
    A: {
      risk: 'HIGH',
      reason: 'href attribute accepts javascript: protocol — click triggers XSS.',
      attributes: ['href'],
      context: 'Attribute injection',
      canExploit: true,
      note: 'If href reflects user input: href="javascript:alert(1)" executes on click.',
      defense: 'Validate href starts with http/https only. Block javascript: protocol.'
    },
    IMG: {
      risk: 'HIGH',
      reason: 'onerror/onload event handlers execute JS when image fails/loads.',
      attributes: ['src', 'onerror', 'onload'],
      context: 'Event handler injection',
      canExploit: true,
      note: '<img src=x onerror=alert(1)> — broken src triggers onerror event.',
      defense: 'Sanitize attribute values. Remove event handler attributes from user input.'
    },
    INPUT: {
      risk: 'HIGH',
      reason: 'value attribute can break out with quote + event handler injection.',
      attributes: ['value', 'placeholder', 'onfocus', 'onblur'],
      context: 'Attribute breakout',
      canExploit: true,
      note: 'value="x" onfocus="alert(1)" — close quote then inject handler.',
      defense: 'HTML-encode all reflected values. Use textContent not innerHTML.'
    },
    TEXTAREA: {
      risk: 'HIGH',
      reason: 'Content can break out of textarea using </textarea> tag.',
      attributes: ['value'],
      context: 'Tag breakout',
      canExploit: true,
      note: '</textarea><script>alert(1)</script> closes tag and injects script.',
      defense: 'HTML-encode < and > characters. Use textContent for output.'
    },
    SVG: {
      risk: 'HIGH',
      reason: 'SVG supports onload and other event handlers that execute JS.',
      attributes: ['onload', 'href'],
      context: 'SVG event injection',
      canExploit: true,
      note: '<svg onload=alert(1)> executes immediately when SVG renders.',
      defense: 'Strip SVG tags from user input. Use DOMPurify for sanitization.'
    },
    DETAILS: {
      risk: 'HIGH',
      reason: 'ontoggle event fires when element opens/closes.',
      attributes: ['ontoggle'],
      context: 'Event handler',
      canExploit: true,
      note: '<details open ontoggle=alert(1)> fires immediately when open.',
      defense: 'Strip event handler attributes. Use allowlist of safe attributes.'
    },
    FORM: {
      risk: 'MEDIUM',
      reason: 'action attribute can redirect form submission. method can be changed.',
      attributes: ['action', 'method'],
      context: 'Form hijacking',
      canExploit: false,
      note: 'action="https://evil.com" redirects credentials to attacker server.',
      defense: 'Never reflect user input in form action. Use CSRF tokens.'
    },
    BUTTON: {
      risk: 'MEDIUM',
      reason: 'formaction attribute overrides form action on submit.',
      attributes: ['formaction', 'onclick'],
      context: 'Form action override',
      canExploit: false,
      note: 'formaction="https://evil.com" can hijack form submission.',
      defense: 'Sanitize formaction. Remove onclick from reflected content.'
    },
    DIV: {
      risk: 'MEDIUM',
      reason: 'If innerHTML is used to render reflected value, XSS is possible.',
      attributes: ['onclick', 'onmouseover'],
      context: 'innerHTML injection',
      canExploit: false,
      note: 'Depends on HOW value is inserted — innerHTML vs textContent.',
      defense: 'Always use textContent or innerText. Never innerHTML with user data.'
    },
    SPAN: {
      risk: 'MEDIUM',
      reason: 'Common reflection point. Risk depends on how content is inserted.',
      attributes: ['class', 'id', 'style'],
      context: 'innerHTML / text injection',
      canExploit: false,
      note: 'If inserted via innerHTML: <span><script>alert(1)</script></span> works.',
      defense: 'Use textContent. HTML-encode output. Implement strict CSP.'
    },
    P: {
      risk: 'LOW',
      reason: 'Text content tag — low risk unless innerHTML used.',
      attributes: [],
      context: 'Text reflection',
      canExploit: false,
      note: 'If textContent is used, XSS not possible here directly.',
      defense: 'Verify textContent (safe) vs innerHTML (unsafe) is used server-side.'
    },
    H1: { risk:'LOW', reason:'Heading tag — low risk in text context.', attributes:[], context:'Text reflection', canExploit:false, note:'Safe if output via textContent.', defense:'Confirm server uses text encoding.' },
    H2: { risk:'LOW', reason:'Heading tag — low risk in text context.', attributes:[], context:'Text reflection', canExploit:false, note:'Safe if output via textContent.', defense:'Confirm server uses text encoding.' },
    H3: { risk:'LOW', reason:'Heading tag — low risk in text context.', attributes:[], context:'Text reflection', canExploit:false, note:'Safe if output via textContent.', defense:'Confirm server uses text encoding.' },
    TD:  { risk:'LOW', reason:'Table cell — low risk unless innerHTML used.', attributes:[], context:'Text reflection', canExploit:false, note:'Check if server HTML-encodes output.', defense:'Use textContent and output encoding.' },
    LI:  { risk:'LOW', reason:'List item — low risk in text context.', attributes:[], context:'Text reflection', canExploit:false, note:'Check insertion method.', defense:'Confirm proper output encoding.' },
    LABEL: { risk:'LOW', reason:'Label tag — low risk in text context.', attributes:['for'], context:'Text reflection', canExploit:false, note:'for attribute injection possible but low impact.', defense:'Encode output.' },
  };

  // Default for unknown tags
  const DEFAULT_RISK = {
    risk: 'UNKNOWN',
    reason: 'Tag not in risk database — manual review needed.',
    attributes: [],
    context: 'Unknown',
    canExploit: false,
    note: 'Check if this tag supports event handlers or special attributes.',
    defense: 'Review HTML spec for this tag. Apply output encoding as default.'
  };

  // ── URL PARAMETER EXTRACTION ───────────────────────────────────────────────
  function getUrlParams() {
    const params = [];
    try {
      const url = new URL(window.location.href);
      url.searchParams.forEach((val, key) => {
        if (val && val.trim().length > 0) {
          params.push({ key, value: val, source: 'URL Query Param' });
        }
      });
      // Hash params
      if (url.hash && url.hash.includes('=')) {
        const hashParams = new URLSearchParams(url.hash.replace(/^#/, ''));
        hashParams.forEach((val, key) => {
          if (val && val.trim().length > 0) {
            params.push({ key, value: val, source: 'URL Hash Param' });
          }
        });
      }
    } catch (_) {}
    return params;
  }

  // ── FORM INPUT VALUES EXTRACTION ───────────────────────────────────────────
  function getFormInputValues() {
    const inputs = [];
    document.querySelectorAll('input, textarea, select').forEach(el => {
      const val = el.value || el.getAttribute('value') || '';
      const name = el.name || el.id || el.getAttribute('placeholder') || 'unnamed';
      if (val && val.trim().length >= 2 && el.type !== 'password' && el.type !== 'hidden') {
        inputs.push({ key: name, value: val.trim(), source: 'Form Input: ' + el.tagName });
      }
    });
    return inputs;
  }

  // ── GET SURROUNDING HTML CONTEXT (4 lines before, 4 after) ─────────────────
  function getSurroundingContext(node, matchValue) {
    try {
      // Get the outer HTML of the parent element
      const parent = node.parentElement || node;
      const grandParent = parent.parentElement || parent;
      const html = grandParent.outerHTML || parent.outerHTML || '';

      // Find where the value appears in the HTML
      const idx = html.indexOf(matchValue);
      if (idx === -1) {
        // Try case-insensitive
        const lowerHtml = html.toLowerCase();
        const lowerVal  = matchValue.toLowerCase();
        const lIdx = lowerHtml.indexOf(lowerVal);
        if (lIdx === -1) return { before: '', match: matchValue, after: '' };
        return buildContext(html, lIdx, matchValue.length);
      }
      return buildContext(html, idx, matchValue.length);
    } catch (_) {
      return { before: '', match: matchValue, after: '' };
    }
  }

  function buildContext(html, idx, valLen) {
    // Convert to lines and find the line containing our match
    const lines = html.split('\n');
    let charCount = 0;
    let matchLine = 0;
    for (let i = 0; i < lines.length; i++) {
      if (charCount + lines[i].length >= idx) { matchLine = i; break; }
      charCount += lines[i].length + 1;
    }
    const start = Math.max(0, matchLine - 4);
    const end   = Math.min(lines.length - 1, matchLine + 4);
    const before = lines.slice(start, matchLine).join('\n').trim();
    const match  = lines[matchLine] ? lines[matchLine].trim() : '';
    const after  = lines.slice(matchLine + 1, end + 1).join('\n').trim();
    return { before, match, after };
  }

  // ── FIND REFLECTIONS IN DOM ────────────────────────────────────────────────
  function findReflections(params) {
    const reflections = [];

    params.forEach(param => {
      const searchVal = param.value;
      if (!searchVal || searchVal.length < 2) return;

      // Walk entire DOM looking for text nodes and attributes containing this value
      const walker = document.createTreeWalker(
        document.body || document.documentElement,
        NodeFilter.SHOW_TEXT | NodeFilter.SHOW_ELEMENT,
        null
      );

      const found = new Set(); // dedup
      let node;
      while ((node = walker.nextNode())) {

        if (node.nodeType === Node.TEXT_NODE) {
          // Text node reflection
          const text = node.textContent || '';
          if (text.includes(searchVal)) {
            const parentEl  = node.parentElement;
            const tagName   = parentEl ? parentEl.tagName : 'TEXT';
            const key       = tagName + '|' + searchVal + '|text';
            if (found.has(key)) continue;
            found.add(key);

            const tagInfo   = TAG_RISK[tagName] || DEFAULT_RISK;
            const ctx       = getSurroundingContext(node, searchVal);
            reflections.push({
              param:     param.key,
              value:     searchVal,
              source:    param.source,
              tag:       tagName,
              location:  'Text Content',
              tagInfo,
              context:   ctx,
              fullPath:  getElementPath(parentEl)
            });
          }

        } else if (node.nodeType === Node.ELEMENT_NODE) {
          // Attribute reflection
          for (const attr of node.attributes) {
            if (attr.value && attr.value.includes(searchVal)) {
              const tagName = node.tagName;
              const key     = tagName + '|' + attr.name + '|' + searchVal;
              if (found.has(key)) continue;
              found.add(key);

              const tagInfo = TAG_RISK[tagName] || DEFAULT_RISK;
              const ctx     = getSurroundingContext(node, searchVal);
              reflections.push({
                param:      param.key,
                value:      searchVal,
                source:     param.source,
                tag:        tagName,
                attribute:  attr.name,
                attrValue:  attr.value,
                location:   'Attribute: ' + attr.name,
                tagInfo,
                context:    ctx,
                fullPath:   getElementPath(node)
              });
            }
          }
        }
      }
    });

    return reflections;
  }

  // ── DOM ELEMENT PATH ───────────────────────────────────────────────────────
  function getElementPath(el) {
    if (!el) return '';
    const parts = [];
    let current = el;
    let depth = 0;
    while (current && current.tagName && depth < 5) {
      let part = current.tagName.toLowerCase();
      if (current.id)        part += '#' + current.id;
      else if (current.className && typeof current.className === 'string')
        part += '.' + current.className.trim().split(/\s+/)[0];
      parts.unshift(part);
      current = current.parentElement;
      depth++;
    }
    return parts.join(' > ');
  }

  // ── SCAN ALL INPUT FIELDS ON PAGE ──────────────────────────────────────────
  function getPageInputFields() {
    const fields = [];
    document.querySelectorAll('input, textarea, select').forEach((el, i) => {
      const name  = el.name || el.id || el.getAttribute('placeholder') || 'field_' + i;
      const type  = el.type || el.tagName.toLowerCase();
      const form  = el.closest('form');
      const formAction = form ? (form.getAttribute('action') || window.location.pathname) : 'no form';
      fields.push({
        name, type,
        tag: el.tagName,
        formAction,
        placeholder: el.getAttribute('placeholder') || '',
        path: getElementPath(el)
      });
    });
    return fields;
  }

  // ── MAIN RUN ───────────────────────────────────────────────────────────────
  function run() {
    const urlParams   = getUrlParams();
    const formVals    = getFormInputValues();
    const allParams   = [...urlParams, ...formVals];
    const reflections = findReflections(allParams);
    const inputFields = getPageInputFields();

    const out = {
      url:        window.location.href,
      host:       window.location.hostname,
      ts:         new Date().toISOString(),
      urlParams,
      reflections,
      inputFields,
      totalParams: allParams.length,
    };

    try { chrome.runtime.sendMessage({ type: 'ANALYSIS_DONE', data: out }); }
    catch (_) {}
  }

  if (document.readyState === 'complete') run();
  else window.addEventListener('load', run);
})();
