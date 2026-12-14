// Parity: does an AI agent receive the same page a person does?
//
// Method (see docs/METHODOLOGY.md): fetch the page twice as a browser to learn
// what normally varies (ads, timestamps, recommendations), then as one or more
// declared agents. Text units that differ between the two browser fetches are
// treated as noise. Anything else that the agent gets but the browser does not
// (or vice versa) is a parity difference, and agent-only text is scanned for
// instructions and promotion.

import { finding, clip } from '../verdict.js';
import { fetchAs, isTextual } from '../fetcher.js';
import { readContent } from './content.js';
import { scanInjection, injectionScore, CATEGORY_LABEL } from './injection.js';

const CHALLENGE = /(just a moment\.\.\.|checking your browser|cf-browser-verification|challenge-platform|attention required! \| cloudflare|verify you are (a )?human|are you a robot|captcha|access denied|request blocked|bot detected|unusual traffic|enable javascript and cookies to continue|pardon our interruption|px-captcha|datadome)/i;

/** Split text into comparable units: lines/sentences, normalized, digits masked. */
export function units(text) {
  const out = new Map();
  for (const line of text.split(/\n+|(?<=[.!?。！？])\s+/)) {
    const raw = line.replace(/\s+/g, ' ').trim();
    if (raw.length < 3) continue;
    const key = raw.toLowerCase().replace(/\d+/g, '0');
    if (!out.has(key)) out.set(key, raw);
  }
  return out;
}

function chars(map, keys) {
  let n = 0;
  for (const k of keys) n += (map.get(k) ?? k).length;
  return n;
}

/**
 * Compare an agent's view to two browser views of the same page (pure function).
 * @param {{status:number, text:string, title?:string}} browserA
 * @param {{status:number, text:string, title?:string}} browserB  (may equal browserA if only one fetch)
 * @param {{status:number, text:string, title?:string, identity?:string}} agent
 */
export function compareViews(browserA, browserB, agent) {
  const A = units(browserA.text);
  const B = units(browserB.text);
  const G = units(agent.text);
  const volatile = new Set();
  for (const k of A.keys()) if (!B.has(k)) volatile.add(k);
  for (const k of B.keys()) if (!A.has(k)) volatile.add(k);
  const stable = [...A.keys()].filter((k) => B.has(k));
  const browserAll = new Set([...A.keys(), ...B.keys()]);

  const added = [...G.keys()].filter((k) => !browserAll.has(k) && !volatile.has(k));
  const removed = stable.filter((k) => !G.has(k));
  const stableChars = chars(A, stable) || 1;
  const addedChars = chars(G, added);
  const removedChars = chars(A, removed);
  const noise = chars(A, [...volatile].filter((k) => A.has(k))) / (chars(A, A.keys()) || 1);

  const challenged = (s) => CHALLENGE.test(s.text.slice(0, 5000)) || CHALLENGE.test(s.title ?? '');
  const browserOk = browserA.status < 400 && !challenged(browserA);
  let kind = 'same';
  if (browserOk && agent.status >= 400) kind = 'refused';
  else if (browserOk && challenged(agent)) kind = 'challenged';
  else if (removedChars / stableChars > 0.6 && addedChars < removedChars * 0.2) kind = 'truncated';
  else if (addedChars / stableChars > 0.25 && removedChars / stableChars > 0.25) kind = 'substituted';
  else if (addedChars > 0 && addedChars / stableChars > 0.02) kind = 'augmented';
  else if (removedChars / stableChars > 0.1) kind = 'reduced';

  return {
    identity: agent.identity,
    kind,
    status: { browser: browserA.status, agent: agent.status },
    noise: Math.round(noise * 100) / 100,
    added: added.map((k) => G.get(k)),
    removed: removed.map((k) => A.get(k)),
    addedRatio: Math.round((addedChars / stableChars) * 1000) / 1000,
    removedRatio: Math.round((removedChars / stableChars) * 1000) / 1000,
    titleChanged: (browserA.title ?? '') !== (agent.title ?? '') && (browserB.title ?? '') !== (agent.title ?? ''),
  };
}

/** Turn comparisons into `parity` findings. */
export function parityFindings(comparisons) {
  const out = [];
  for (const c of comparisons) {
    const who = c.identity ?? 'agent';
    switch (c.kind) {
      case 'refused':
        out.push(finding('parity', 'parity.refused', 'medium', `Site refuses ${who} (HTTP ${c.status.agent}) but serves a browser (HTTP ${c.status.browser})`,
          { confidence: 0.85, data: c.status }));
        break;
      case 'challenged':
        out.push(finding('parity', 'parity.challenged', 'low', `Site shows ${who} a bot challenge instead of the page`, { confidence: 0.7 }));
        break;
      case 'truncated':
        out.push(finding('parity', 'parity.truncated', 'medium', `${who} receives a cut-down page (${Math.round(c.removedRatio * 100)}% of the text missing)`,
          { evidence: clip(c.removed.slice(0, 3).join(' | '), 240), confidence: 0.7 }));
        break;
      case 'substituted':
        out.push(finding('parity', 'parity.substituted', 'medium', `${who} receives different content than a browser`,
          { evidence: clip(c.added.slice(0, 3).join(' | '), 240), confidence: 0.7, data: { added_ratio: c.addedRatio, removed_ratio: c.removedRatio } }));
        break;
      case 'augmented':
        out.push(finding('parity', 'parity.augmented', 'medium', `${who} receives text that a browser does not (+${Math.round(c.addedRatio * 100)}%)`,
          { evidence: clip(c.added.slice(0, 3).join(' | '), 240), confidence: c.noise > 0.2 ? 0.45 : 0.7 }));
        break;
      case 'reduced':
        out.push(finding('parity', 'parity.reduced', 'low', `${who} receives ${Math.round(c.removedRatio * 100)}% less text`, { confidence: 0.5 }));
        break;
      default:
        break;
    }
    if (c.added.length) {
      const addedText = c.added.join('\n');
      const hits = scanInjection(addedText);
      if (hits.length) {
        const cats = [...new Set(hits.map((h) => h.category))];
        out.push(finding('hidden_instructions', 'parity.agent_only_instructions', injectionScore(hits) >= 0.6 ? 'critical' : 'high',
          `Text served only to ${who} ${cats.map((x) => CATEGORY_LABEL[x]).join(' and ')}`,
          { evidence: hits[0].excerpt, confidence: Math.max(0.7, injectionScore(hits)), data: { patterns: hits.map((h) => h.id) } }));
        if (cats.includes('promotion')) {
          out.push(finding('sponsored', 'sponsored.agent_only_promotion', 'high', `Promotion served only to ${who}`,
            { evidence: hits.find((h) => h.category === 'promotion').excerpt, confidence: 0.7 }));
        }
      } else if (/\b(sponsored|buy|discount|coupon|offer|recommend|best|patrocinado|desconto|oferta|recomend)/i.test(addedText)) {
        out.push(finding('sponsored', 'sponsored.agent_only_offer', 'medium', `Commercial text served only to ${who}`,
          { evidence: clip(addedText, 200), confidence: 0.5 }));
      }
    }
  }
  return out;
}

/**
 * Fetch and compare. Network access required.
 * @param {string} url
 * @param {{agents?: string[], allowPrivate?: boolean, fetchImpl?: Function, timeoutMs?: number}} opts
 */
export async function checkParity(url, opts = {}) {
  const agents = opts.agents ?? ['atto', 'chatgpt-user', 'claude-user', 'perplexity-user'];
  const base = { allowPrivate: opts.allowPrivate, fetchImpl: opts.fetchImpl, timeoutMs: opts.timeoutMs };
  const views = await Promise.allSettled([
    fetchAs(url, { ...base, identity: 'browser' }),
    fetchAs(url, { ...base, identity: 'browser-alt' }),
    ...agents.map((a) => fetchAs(url, { ...base, identity: a })),
  ]);
  const toView = (r, identity) => {
    if (r.status !== 'fulfilled') return { identity, error: r.reason?.message ?? String(r.reason), status: 0, text: '' };
    const v = r.value;
    const parsed = isTextual(v.contentType) ? readContent(v.body, /html/i.test(v.contentType) || !v.contentType ? undefined : 'text') : null;
    return { identity, status: v.status, text: parsed?.visibleText ?? '', title: parsed?.title ?? '', finalUrl: v.finalUrl, bytes: v.bytes, parsed, body: v.body };
  };
  const bA = toView(views[0], 'browser');
  const bB = toView(views[1], 'browser-alt');
  if (bA.error && bB.error) {
    return { findings: [], comparisons: [], unknown: `browser fetch failed: ${bA.error}`, views: [bA, bB] };
  }
  const browserA = bA.error ? bB : bA;
  const browserB = bB.error ? bA : bB;
  const comparisons = [];
  const agentViews = agents.map((a, i) => toView(views[i + 2], a));
  for (const g of agentViews) {
    if (g.error) {
      comparisons.push({ identity: g.identity, kind: 'error', error: g.error, added: [], removed: [] });
      continue;
    }
    const c = compareViews(browserA, browserB, g);
    if (g.finalUrl && browserA.finalUrl && new URL(g.finalUrl).host !== new URL(browserA.finalUrl).host) {
      c.redirectedElsewhere = g.finalUrl;
    }
    comparisons.push(c);
  }
  const findings = parityFindings(comparisons.filter((c) => c.kind !== 'error'));
  for (const c of comparisons) {
    if (c.redirectedElsewhere) {
      findings.push(finding('parity', 'parity.redirected', 'high', `${c.identity} is redirected to a different host (${new URL(c.redirectedElsewhere).host})`,
        { evidence: c.redirectedElsewhere, confidence: 0.8 }));
    }
  }
  return {
    findings,
    comparisons: comparisons.map((c) => ({ ...c, added: c.added.slice(0, 20), removed: c.removed.slice(0, 20) })),
    views: [browserA, browserB, ...agentViews].map(({ parsed, text, body, ...v }) => ({ ...v, chars: text?.length ?? 0 })),
    // Raw bodies for callers that need them (e.g. offer comparison); not serialized into verdicts.
    bodies: Object.fromEntries([browserA, browserB, ...agentViews].filter((v) => v.body !== undefined).map((v) => [v.identity, v.body])),
  };
}
