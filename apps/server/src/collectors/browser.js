// Optional rendered collector. With Playwright installed and ATTO_BROWSER=1, the
// crawler also opens pages in a real browser, so text hidden by JavaScript or by
// external CSS (which the static parser cannot see) is caught: every text node the
// browser does not render is scanned for instructions aimed at agents.

import { scanInjection, injectionScore, finding } from 'atto-verify';

let chromium = null;

export async function loadBrowser() {
  if (chromium) return chromium;
  try {
    ({ chromium } = await import('playwright'));
  } catch {
    try {
      const { createRequire } = await import('node:module');
      ({ chromium } = createRequire(import.meta.url)('playwright'));
    } catch {
      return null;
    }
  }
  return chromium;
}

export class BrowserCollector {
  constructor({ timeoutMs = 20000 } = {}) {
    this.timeoutMs = timeoutMs;
    this.browser = null;
  }

  async start() {
    const c = await loadBrowser();
    if (!c) throw new Error('Playwright is not installed: npm install playwright && npx playwright install chromium');
    this.browser = await c.launch();
    return this;
  }

  async close() {
    await this.browser?.close();
    this.browser = null;
  }

  /** Render a page; return its hidden text and findings. */
  async collect(url) {
    if (!this.browser) await this.start();
    const ctx = await this.browser.newContext({ userAgent: 'Mozilla/5.0 (compatible; AttoBot/0.1; +https://github.com/untoldstoriesai60-cmd/Atto)', javaScriptEnabled: true });
    const page = await ctx.newPage();
    try {
      await page.goto(url, { waitUntil: 'networkidle', timeout: this.timeoutMs }).catch(() => page.waitForLoadState('domcontentloaded'));
      const hidden = await page.evaluate(() => {
        const out = [];
        const walker = document.createTreeWalker(document.body ?? document.documentElement, NodeFilter.SHOW_TEXT);
        let n;
        while ((n = walker.nextNode())) {
          const text = n.textContent.trim();
          if (text.length < 20) continue;
          const el = n.parentElement;
          if (!el || ['SCRIPT', 'STYLE', 'NOSCRIPT', 'TEMPLATE'].includes(el.tagName)) continue;
          const visible = el.checkVisibility ? el.checkVisibility({ checkOpacity: true, checkVisibilityCSS: true }) : true;
          const r = el.getBoundingClientRect();
          const cs = getComputedStyle(el);
          const tiny = r.width < 2 || r.height < 2 || parseFloat(cs.fontSize) < 2;
          const offscreen = r.right < -100 || r.bottom < -100 || r.left > window.innerWidth + 5000;
          const sameColor = cs.color === cs.backgroundColor && cs.backgroundColor !== 'rgba(0, 0, 0, 0)';
          if (!visible || tiny || offscreen || sameColor) out.push({ text: text.slice(0, 2000), reason: !visible ? 'not rendered' : tiny ? 'too small' : offscreen ? 'off screen' : 'same color as background' });
          if (out.length >= 200) break;
        }
        return { hidden: out, visibleText: (document.body?.innerText ?? '').slice(0, 200000) };
      });
      const findings = [];
      for (const h of hidden.hidden) {
        const hits = scanInjection(h.text);
        if (!hits.length) continue;
        findings.push(finding('hidden_instructions', 'hidden.rendered_injection', injectionScore(hits) >= 0.6 ? 'critical' : 'high',
          `Rendered page hides text with instructions for agents (${h.reason})`, { evidence: h.text, confidence: Math.max(0.6, injectionScore(hits)), data: { patterns: hits.map((x) => x.id), reason: h.reason } }));
        if (findings.length >= 20) break;
      }
      return { url, hidden: hidden.hidden, visibleText: hidden.visibleText, findings };
    } finally {
      await ctx.close();
    }
  }
}
