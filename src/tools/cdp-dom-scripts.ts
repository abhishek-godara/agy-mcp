import type { GuiRegion } from './cdp-client.js';

const SHADOW_DOM_COLLECTOR_JS = `
    function collectDomNodes(root, out, maxCount) {
      if (!root) return;
      const walker = document.createTreeWalker(root, NodeFilter.SHOW_ELEMENT);
      let node = root;
      while (node && out.length < maxCount) {
        out.push(node);
        if (node.shadowRoot) collectDomNodes(node.shadowRoot, out, maxCount);
        node = walker.nextNode();
      }
    }
`;

const IN_REGION_JS = `
    function inRegion(cx, cy, region, isSubframe, vw, vh) {
      if (region === 'all') return true;
      if (region === 'header' || region === 'ribbon' || region === 'toolbar') {
        return cy <= Math.max(140, vh * 0.20);
      }
      if (region === 'bottom') return cy >= vh * 0.65;
      if (region === 'sidebar' || region === 'left') {
        return cx <= Math.max(320, vw * 0.36) && (isSubframe || cy >= 20);
      }
      if (region === 'chat' || region === 'right') {
        if (isSubframe || vw < 760) return true;
        return cx >= vw * 0.20 && cy >= Math.min(110, vh * 0.10);
      }
      if (region === 'editor' || region === 'center') {
        if (isSubframe || vw < 760) return true;
        return cx >= vw * 0.16 && cx <= vw * 0.78 && cy >= 24;
      }
      return true;
    }
`;

export function buildInspectDomScript(opts: {
  search: string;
  region: GuiRegion;
  compact: boolean;
  interactiveOnly: boolean;
  maxElements: number;
  isSubframe: boolean;
}): string {
  const payload = JSON.stringify(opts);
  return `(() => {
    const cfg = ${payload};
    const vw = Math.max(window.innerWidth || 0, 1);
    const vh = Math.max(window.innerHeight || 0, 1);
    const searchLower = (cfg.search || '').trim().toLowerCase();
    ${IN_REGION_JS}
    ${SHADOW_DOM_COLLECTOR_JS}

    const selector = cfg.interactiveOnly && !searchLower
      ? 'button,[role="button"],a[href],input,textarea,select,[contenteditable="true"],[role="textbox"],[role="listitem"],[role="treeitem"],[role="tab"],[role="menuitem"],.monaco-list-row'
      : 'button,[role="button"],a,input,textarea,select,[contenteditable="true"],[role="textbox"],[role="listitem"],[role="treeitem"],[role="tab"],[role="menuitem"],h1,h2,h3,[aria-label]';

    const candidates = [];
    const seen = new Set();
    const allNodes = [];
    if (document.body) collectDomNodes(document.body, allNodes, 2500);
    for (const el of allNodes) {
      try {
        if (el.matches && el.matches(selector)) {
          if (!seen.has(el)) { seen.add(el); candidates.push(el); }
        }
      } catch {}
    }

    const elements = [];
    let truncated = false;
    for (const el of candidates) {
      const rect = el.getBoundingClientRect ? el.getBoundingClientRect() : null;
      if (!rect || rect.width < 2 || rect.height < 2) continue;
      if (rect.bottom < 0 || rect.top > vh || rect.right < 0 || rect.left > vw) continue;
      const style = window.getComputedStyle ? window.getComputedStyle(el) : null;
      if (style && (style.display === 'none' || style.visibility === 'hidden' || style.opacity === '0')) continue;

      const cx = Math.round(rect.left + rect.width / 2);
      const cy = Math.round(rect.top + rect.height / 2);
      if (!inRegion(cx, cy, cfg.region, cfg.isSubframe, vw, vh)) continue;

      const tag = (el.tagName || '').toLowerCase();
      const role = el.getAttribute ? (el.getAttribute('role') || '') : '';
      const aria = el.getAttribute ? (el.getAttribute('aria-label') || '') : '';
      const title = el.getAttribute ? (el.getAttribute('title') || '') : '';
      const placeholder = el.getAttribute ? (el.getAttribute('placeholder') || '') : '';
      const rawText = (el.innerText || el.textContent || '').replace(/\\s+/g, ' ').trim();
      const name = (aria || title || rawText || placeholder || '').slice(0, 140);
      const val = ('value' in el && typeof el.value === 'string') ? el.value.slice(0, 120) : '';
      const disabled = Boolean(el.disabled || el.getAttribute?.('aria-disabled') === 'true');

      if (!name && !val && tag !== 'input' && tag !== 'textarea' && !el.isContentEditable) continue;

      if (searchLower) {
        const hay = (name + ' ' + role + ' ' + tag + ' ' + val).toLowerCase();
        if (!hay.includes(searchLower)) continue;
      }

      if (elements.length >= cfg.maxElements) {
        truncated = true;
        break;
      }

      const item = {
        tag,
        ...(role ? { role } : {}),
        ...(name ? { name } : {}),
        ...(val ? { value: val } : {}),
        ...(disabled ? { disabled: true } : {}),
        x: cx,
        y: cy,
        w: Math.round(rect.width),
        h: Math.round(rect.height),
      };
      if (!cfg.compact) {
        if (typeof el.className === 'string' && el.className) item.className = el.className.slice(0, 200);
        if (el.id) item.selector = '#' + el.id;
      }
      elements.push(item);
    }

    return {
      scannedCount: allNodes.length,
      matchedCount: elements.length,
      truncated,
      elements,
    };
  })()`;
}

export function buildReadChatScript(maxMessages: number): string {
  return `(() => {
    const maxMsgs = ${JSON.stringify(maxMessages)};
    const vw = Math.max(window.innerWidth || 0, 1);
    const vh = Math.max(window.innerHeight || 0, 1);
    ${SHADOW_DOM_COLLECTOR_JS}

    const nodes = [];
    collectDomNodes(document.body, nodes, 3000);

    const actionButtons = [];
    const seenBtn = new Set();
    let isBusy = Boolean(document.querySelector('[aria-busy="true"]'));

    for (const el of nodes) {
      const tag = (el.tagName || '').toLowerCase();
      const role = el.getAttribute ? (el.getAttribute('role') || '') : '';
      if (tag === 'button' || role === 'button') {
        const label = (el.getAttribute?.('aria-label') || el.innerText || el.textContent || '').replace(/\\s+/g, ' ').trim();
        if (!label) continue;
        const rect = el.getBoundingClientRect();
        if (rect.width < 2 || rect.height < 2) continue;
        const low = label.toLowerCase();
        if (low === 'stop' || low.includes('stop generating') || low.includes('cancel response')) {
          isBusy = true;
        }
        if (/^(accept|approve|run|allow|reject|retry|keep|undo|apply|proceed|continue)/i.test(low)) {
          const key = low + '@' + Math.round(rect.left);
          if (!seenBtn.has(key) && actionButtons.length < 15) {
            seenBtn.add(key);
            actionButtons.push({
              name: label.slice(0, 80),
              x: Math.round(rect.left + rect.width / 2),
              y: Math.round(rect.top + rect.height / 2),
            });
          }
        }
      }
    }

    const rawMessages = [];
    const seenText = new Set();
    const msgSelectors = '[data-message-id],[data-testid*="message"],[class*="message"],[class*="markdown"],[role="article"],article,blockquote';
    for (const el of nodes) {
      try {
        if (!el.matches || !el.matches(msgSelectors)) continue;
        const rect = el.getBoundingClientRect();
        if (rect.width < 40 || rect.height < 12) continue;
        if (rect.bottom < 0 || rect.top > vh || rect.right < 0 || rect.left > vw) continue;
        const text = (el.innerText || '').replace(/\\n{3,}/g, '\\n\\n').trim();
        if (text.length < 2) continue;
        const clipped = text.slice(0, 1200);
        if (!seenText.has(clipped)) {
          seenText.add(clipped);
          rawMessages.push(clipped);
        }
      } catch {}
    }

    const messages = rawMessages.slice(-maxMsgs);
    return { isBusy, actionButtons, messagesCount: messages.length, messages };
  })()`;
}

export function buildLocateAndClickDomScript(opts: {
  selector?: string;
  name?: string;
  role?: string;
  exactMatch: boolean;
  matchIndex: number;
  region: GuiRegion;
  isSubframe: boolean;
  prepareOnly?: boolean;
}): string {
  return `(() => {
    const cfg = ${JSON.stringify(opts)};
    const vw = Math.max(window.innerWidth || 0, 1);
    const vh = Math.max(window.innerHeight || 0, 1);
    ${SHADOW_DOM_COLLECTOR_JS}
    ${IN_REGION_JS}

    const all = [];
    collectDomNodes(document.body, all, 3000);
    const matches = [];
    const nameNeedle = (cfg.name || '').trim().toLowerCase();
    const roleNeedle = (cfg.role || '').trim().toLowerCase();

    for (const el of all) {
      try {
        if (cfg.selector) {
          if (!el.matches || !el.matches(cfg.selector)) continue;
        } else {
          const tag = (el.tagName || '').toLowerCase();
          const role = (el.getAttribute?.('role') || '').toLowerCase();
          if (roleNeedle && role !== roleNeedle && tag !== roleNeedle) continue;
          const isInteractive = el.matches?.('button,[role="button"],a,input,textarea,select,[contenteditable="true"],[role="textbox"],[role="listitem"],[role="treeitem"],[role="tab"],[role="menuitem"],.monaco-list-row,[tabindex]');
          if (!isInteractive && !roleNeedle) continue;
        }

        const aria = (el.getAttribute?.('aria-label') || '').trim();
        const title = (el.getAttribute?.('title') || '').trim();
        const txt = (el.innerText || el.textContent || '').replace(/\\s+/g, ' ').trim();
        const label = aria || title || txt;

        if (nameNeedle) {
          const hay = [aria, title, txt].filter(Boolean).map(s => s.toLowerCase());
          const ok = cfg.exactMatch
            ? hay.some(s => s === nameNeedle)
            : hay.some(s => s.includes(nameNeedle));
          if (!ok) continue;
        }

        const rect = el.getBoundingClientRect();
        if (rect.width < 2 || rect.height < 2) continue;
        if (!inRegion(rect.left + rect.width / 2, rect.top + rect.height / 2, cfg.region, cfg.isSubframe, vw, vh)) continue;
        matches.push({ el, label });
      } catch {}
    }

    if (matches.length <= cfg.matchIndex) {
      return { found: false, totalMatches: matches.length };
    }

    const chosen = matches[cfg.matchIndex];
    const el = chosen.el;
    if (el.scrollIntoView) {
      el.scrollIntoView({ block: 'center', inline: 'center', behavior: 'instant' });
    }
    if (el.focus) el.focus();
    const rect = el.getBoundingClientRect();
    const cx = Math.round(rect.left + rect.width / 2);
    const cy = Math.round(rect.top + rect.height / 2);
    if (!cfg.prepareOnly && el.click) {
      el.click();
    }
    return {
      found: true,
      totalMatches: matches.length,
      element: {
        tag: (el.tagName || '').toLowerCase(),
        role: el.getAttribute?.('role') || undefined,
        name: chosen.label.slice(0, 140),
        x: cx,
        y: cy,
        w: Math.round(rect.width),
        h: Math.round(rect.height),
      },
    };
  })()`;
}

export function buildFocusChatInputScript(): string {
  return `(() => {
    ${SHADOW_DOM_COLLECTOR_JS}

    const nodes = [];
    collectDomNodes(document.body, nodes, 3000);
    let best = null;
    let bestScore = -1;

    for (const el of nodes) {
      const tag = (el.tagName || '').toLowerCase();
      const role = (el.getAttribute?.('role') || '').toLowerCase();
      const editable = el.isContentEditable || el.getAttribute?.('contenteditable') === 'true';
      if (tag !== 'textarea' && role !== 'textbox' && !editable && !(tag === 'input' && (el.type === 'text' || el.type === 'search'))) {
        continue;
      }
      if (el.disabled || el.readOnly) continue;
      const rect = el.getBoundingClientRect();
      if (rect.width < 60 || rect.height < 16) continue;
      const style = window.getComputedStyle(el);
      if (style.display === 'none' || style.visibility === 'hidden') continue;

      const label = [
        el.getAttribute?.('aria-label') || '',
        el.getAttribute?.('placeholder') || '',
        el.getAttribute?.('data-placeholder') || '',
        el.id || '',
      ].join(' ').toLowerCase();

      let score = rect.top / 100;
      if (label.includes('ask') || label.includes('prompt') || label.includes('anything') || label.includes('chat') || label.includes('message')) {
        score += 100;
      }
      if (tag === 'textarea' || editable) score += 20;
      if (score > bestScore) {
        bestScore = score;
        best = { el, label: label.trim(), rect };
      }
    }

    if (!best) return { found: false };
    best.el.scrollIntoView?.({ block: 'center', behavior: 'instant' });
    best.el.focus?.();
    const rect = best.el.getBoundingClientRect();
    return {
      found: true,
      locatedVia: 'cdp_dom:' + (best.el.tagName || '').toLowerCase() + (best.label ? ':' + best.label.slice(0, 50) : ''),
      x: Math.round(rect.left + rect.width / 2),
      y: Math.round(rect.top + rect.height / 2),
      hasExistingValue: Boolean(('value' in best.el && best.el.value) || best.el.textContent),
    };
  })()`;
}
