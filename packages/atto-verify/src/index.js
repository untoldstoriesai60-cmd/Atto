// Atto public API.
//
//   import { checkUrl, verifyUrl, scanContent, checkPackage, safeFetch, filterResults } from 'atto-verify';
//
// Every function returns a verdict object (docs/VERDICT.md).

import { buildVerdict, finding, CHECKS, SEVERITIES, STATUSES, severityRank } from './verdict.js';
import { inspectUrl } from './detectors/domain.js';
import { analyzeContent, readContent } from './detectors/content.js';
import { checkPackageFindings, lookalikeFindings, parsePackageSpec } from './detectors/packages.js';
import { checkParity as runParity, compareViews } from './detectors/parity.js';
import { pageProvenanceFindings, domainProvenanceFindings } from './detectors/provenance.js';
import { scanInjection, injectionScore } from './detectors/injection.js';
import { scanCommands, extractInstalls } from './detectors/commands.js';
import { fetchAs, isTextual, IDENTITIES, FetchError, assertPublic } from './fetcher.js';
import { LocalList, listFindings, isAllowed } from './lists.js';
import { urlHashes, canonicalize, splitHost, parseUrl, hashExpressions, sha256Hex } from './url.js';
import { registryInfo, osvAdvisories } from './detectors/packages.js';
import { rdapDomain } from './detectors/provenance.js';
import { parseHtml } from './html.js';
import { sanitize, wrapUntrusted } from './sanitize.js';
import { canonicalJson, signObject, verifyObject, verifyReceipt, verifyChain, generateSigningKey, publicJwkFromPrivatePem, entryHash, sha256 } from './receipt.js';
import { addPatterns } from './detectors/injection.js';
import { extractOffer, compareOffers, checkCart, parseAmount } from './detectors/commerce.js';

export const VERSION = '0.1.0';

export {
  CHECKS, SEVERITIES, STATUSES, LocalList, buildVerdict, finding, severityRank, inspectUrl, analyzeContent, checkPackageFindings,
  splitHost, parseUrl, hashExpressions, sha256Hex, registryInfo, osvAdvisories, rdapDomain, pageProvenanceFindings, domainProvenanceFindings, isTextual, IDENTITIES, FetchError,
  assertPublic, parseHtml, sanitize, wrapUntrusted, addPatterns, scanInjection, parsePackageSpec,
  extractOffer, compareOffers, checkCart, parseAmount,
  canonicalJson, signObject, verifyObject, verifyReceipt, verifyChain, generateSigningKey, publicJwkFromPrivatePem, entryHash, sha256, injectionScore, scanCommands, extractInstalls, compareViews, urlHashes, canonicalize, fetchAs,
};

function now() {
  return typeof performance !== 'undefined' ? performance.now() : Date.now();
}

function withMeta(v, t0, mode) {
  v.meta = { engine: `atto-verify/${VERSION}`, mode, elapsed_ms: Math.round((now() - t0) * 10) / 10, checked_at: new Date().toISOString() };
  return v;
}

/**
 * Fast, offline URL verdict (before reading). No network.
 * @param {string} url
 * @param {{lists?: LocalList[], allowDomains?: string[], brands?: string[]}} opts
 */
export function checkUrl(url, opts = {}) {
  const t0 = now();
  const lists = opts.lists ?? [];
  const findings = isAllowed(url, lists) ? [] : [...listFindings(url, lists), ...inspectUrl(url, opts)];
  return withMeta(buildVerdict({ kind: 'url', value: url }, findings, {
    ran: ['safety'],
    notRun: { parity: 'needs the page fetched as browser and agent', hidden_instructions: 'needs content', provenance: 'needs online lookup', packages: 'no package referenced', sponsored: 'needs content' },
  }), t0, 'url');
}

/**
 * Verdict for content already in hand (after reading).
 * @param {string} content  HTML, markdown or plain text
 * @param {{url?: string, contentType?: 'html'|'text'|'markdown', online?: boolean, lists?: LocalList[], fetchImpl?: Function}} opts
 */
export async function scanContent(content, opts = {}) {
  const t0 = now();
  const { findings, parsed, installs } = analyzeContent(String(content ?? ''), opts);
  const ran = ['safety', 'hidden_instructions', 'sponsored'];
  if (opts.url) {
    findings.push(...listFindings(opts.url, opts.lists ?? []), ...inspectUrl(opts.url, opts));
    findings.push(...pageProvenanceFindings(opts.url, parsed, content));
    ran.push('provenance');
  }
  const pkgs = await packageFindingsFor(installs, opts);
  findings.push(...pkgs.findings);
  if (installs.length) ran.push('packages');
  return withMeta(buildVerdict({ kind: 'content', value: opts.url ?? `${String(content).length} chars` }, findings, {
    ran,
    notRun: { parity: 'needs the URL fetched as browser and agent', packages: 'no install commands found', provenance: 'no URL given' },
    extra: { packages: pkgs.checked },
  }), t0, 'content');
}

async function packageFindingsFor(installs, opts) {
  const checked = [];
  const findings = [];
  for (const p of installs.slice(0, opts.online ? 10 : 25)) {
    const r = await checkPackageFindings(p, opts);
    checked.push({ ecosystem: p.ecosystem, name: p.name, findings: r.findings.length });
    for (const f of r.findings) findings.push({ ...f, message: `${p.ecosystem}:${p.name}: ${f.message}` });
  }
  return { findings, checked };
}

/**
 * Full URL verdict: URL signals, fetch + content checks, optional parity and online provenance.
 * @param {string} url
 * @param {{fetch?: boolean, parity?: boolean, online?: boolean, agents?: string[], identity?: string,
 *          allowPrivate?: boolean, lists?: LocalList[], fetchImpl?: Function, timeoutMs?: number}} opts
 */
export async function verifyUrl(url, opts = {}) {
  const t0 = now();
  const doFetch = opts.fetch !== false;
  const lists = opts.lists ?? [];
  if (isAllowed(url, lists)) {
    return withMeta(buildVerdict({ kind: 'url', value: url }, [], { ran: ['safety'], extra: { allowed: true } }), t0, 'url');
  }
  const findings = [...listFindings(url, lists), ...inspectUrl(url, opts)];
  const ran = ['safety'];
  const notRun = {};
  const unknown = {};
  const extra = {};

  if (doFetch) {
    try {
      const page = await fetchAs(url, { identity: opts.identity ?? 'atto', allowPrivate: opts.allowPrivate, fetchImpl: opts.fetchImpl, timeoutMs: opts.timeoutMs });
      extra.fetch = { status: page.status, final_url: page.finalUrl, content_type: page.contentType, bytes: page.bytes, redirects: page.redirects, truncated: page.truncated,
        content_sha256: sha256(page.body) };
      if (opts.onPage) await opts.onPage(page);
      for (const hop of page.redirects.slice(1).map((r) => r.url).concat(page.finalUrl !== url ? [page.finalUrl] : [])) {
        for (const f of [...listFindings(hop, lists), ...inspectUrl(hop, opts)]) {
          if (f.severity !== 'info' && f.id !== 'url.no_tls') findings.push({ ...f, id: 'redirect.' + f.id, message: `Redirects to ${hop}: ${f.message}` });
        }
      }
      if (isTextual(page.contentType)) {
        const type = /html/i.test(page.contentType) ? 'html' : page.contentType ? 'text' : undefined;
        const { findings: cf, parsed, installs } = analyzeContent(page.body, { ...opts, url: page.finalUrl, contentType: type });
        findings.push(...cf);
        findings.push(...pageProvenanceFindings(page.finalUrl, parsed, page.body));
        ran.push('hidden_instructions', 'sponsored', 'provenance');
        const pkgs = await packageFindingsFor(installs, opts);
        findings.push(...pkgs.findings);
        if (installs.length) { ran.push('packages'); extra.packages = pkgs.checked; }
        else notRun.packages = 'no install commands found';
      } else {
        notRun.hidden_instructions = `content type ${page.contentType} not scanned`;
        if (/application\/(x-msdownload|x-executable|octet-stream|x-msi|vnd\.microsoft\.portable-executable)/i.test(page.contentType)) {
          findings.push(finding('safety', 'fetch.binary', 'medium', `Link downloads a binary (${page.contentType})`, { confidence: 0.6 }));
        }
      }
      if (page.status >= 400) {
        findings.push(finding('safety', 'fetch.http_error', 'info', `HTTP ${page.status} for the agent fetch`, { confidence: 0.9 }));
      }
    } catch (e) {
      extra.fetch = { error: e.message, code: e.code };
      unknown.hidden_instructions = `fetch failed: ${e.message}`;
      ran.push('hidden_instructions');
    }
  } else {
    notRun.hidden_instructions = 'fetch disabled';
  }

  if (opts.parity) {
    try {
      const p = await runParity(url, opts);
      findings.push(...p.findings);
      ran.push('parity');
      if (p.unknown) unknown.parity = p.unknown;
      extra.parity = { comparisons: p.comparisons, views: p.views };
      if (opts.onParity) await opts.onParity(p);
    } catch (e) {
      unknown.parity = e.message;
      ran.push('parity');
    }
  } else {
    notRun.parity = 'not requested';
  }

  if (opts.online) {
    const p = await domainProvenanceFindings(url, { fetchImpl: opts.fetchImpl });
    findings.push(...p.findings);
    if (!ran.includes('provenance')) ran.push('provenance');
    if (p.unknown && p.findings.length === 0 && !doFetch) unknown.provenance = p.unknown;
    extra.provenance = p.info;
  } else if (!ran.includes('provenance')) {
    notRun.provenance = 'offline';
  }

  return withMeta(buildVerdict({ kind: 'url', value: url }, findings, { ran, notRun, unknown, extra }), t0, 'url+fetch');
}

/**
 * Verdict for one package.
 * @param {string|{ecosystem:string,name:string}} spec  e.g. "npm:react", "pypi:requests"
 * @param {{online?: boolean, fetchImpl?: Function}} opts
 */
export async function checkPackage(spec, opts = {}) {
  const t0 = now();
  const { ecosystem, name } = parsePackageSpec(spec);
  const r = await checkPackageFindings({ ecosystem, name }, opts);
  return withMeta(buildVerdict({ kind: 'package', value: `${ecosystem}:${name}` }, r.findings, {
    ran: ['packages'],
    unknown: r.unknown ? { packages: 'registry and advisory lookups failed' } : {},
    extra: { package: r.info },
  }), t0, opts.online ? 'package+online' : 'package');
}

/** Parity only. */
export async function checkParity(url, opts = {}) {
  const t0 = now();
  const p = await runParity(url, opts);
  return withMeta(buildVerdict({ kind: 'url', value: url }, p.findings, {
    ran: ['parity'], unknown: p.unknown ? { parity: p.unknown } : {}, extra: { parity: { comparisons: p.comparisons, views: p.views } },
  }), t0, 'parity');
}

/**
 * Generic entry point.
 *  verify('https://…')                       → verifyUrl
 *  verify({ url })                           → verifyUrl
 *  verify({ content, url?, contentType? })   → scanContent
 *  verify({ package: 'npm:x' })              → checkPackage
 */
export async function verify(input, opts = {}) {
  if (typeof input === 'string') return verifyUrl(input, opts);
  if (input?.package) return checkPackage(input.package, opts);
  if (input?.content !== undefined) return scanContent(input.content, { ...opts, url: input.url ?? opts.url, contentType: input.contentType ?? opts.contentType });
  if (input?.url) return verifyUrl(input.url, opts);
  throw new TypeError('verify() needs a URL, {url}, {content} or {package}');
}

/**
 * Fetch a page for an agent: verdict + sanitized text (hidden text removed,
 * invisible characters stripped). Malicious pages are withheld unless `force`.
 */
export async function safeFetch(url, opts = {}) {
  const t0 = now();
  const pre = checkUrl(url, opts);
  if (pre.verdict === 'malicious' && !opts.force) {
    return { url, verdict: pre, withheld: true, text: '', reason: pre.summary };
  }
  const page = await fetchAs(url, { identity: opts.identity ?? 'atto', allowPrivate: opts.allowPrivate, fetchImpl: opts.fetchImpl, timeoutMs: opts.timeoutMs });
  const type = /html/i.test(page.contentType) ? 'html' : 'text';
  if (!isTextual(page.contentType)) {
    return { url, final_url: page.finalUrl, verdict: pre, withheld: true, text: '', reason: `non-text content (${page.contentType})` };
  }
  const v = await scanContent(page.body, { ...opts, url: page.finalUrl, contentType: type });
  v.meta.elapsed_ms = Math.round((now() - t0) * 10) / 10;
  const clean = sanitize(page.body, { contentType: type, url: page.finalUrl });
  const withheld = v.verdict === 'malicious' && !opts.force && opts.withhold !== false;
  return {
    url,
    final_url: page.finalUrl,
    status: page.status,
    title: clean.title,
    verdict: v,
    withheld,
    reason: withheld ? v.summary : undefined,
    text: withheld ? '' : clean.text.slice(0, opts.maxChars ?? 100000),
    removed: clean.removed,
  };
}

/**
 * Annotate (and optionally drop) search results before they reach a model.
 * results: [{ url, title?, snippet?|content?|text? }]
 * Each result gets `atto: { verdict, score, summary, findings }`. With `drop`, results at or above
 * that verdict are removed; text fields of kept results with hidden instructions are sanitized.
 */
export async function filterResults(results, opts = {}) {
  const drop = opts.drop ?? 'malicious';
  const order = { clean: 0, unknown: 0, suspicious: 1, malicious: 2 };
  const kept = [];
  const dropped = [];
  for (const r of results ?? []) {
    const url = r.url ?? r.link ?? r.href;
    const parts = [];
    const v1 = url ? checkUrl(url, opts) : null;
    const textField = ['content', 'text', 'snippet', 'description', 'highlights'].find((k) => typeof r[k] === 'string' || Array.isArray(r[k]));
    let v2 = null;
    if (textField) {
      const txt = Array.isArray(r[textField]) ? r[textField].join('\n') : r[textField];
      v2 = await scanContent(txt, { ...opts, url, online: false });
    }
    if (v1) parts.push(v1);
    if (v2) parts.push(v2);
    const findings = parts.flatMap((p) => p.findings);
    const merged = buildVerdict({ kind: 'result', value: url ?? '' }, dedupe(findings), { ran: [...new Set(parts.flatMap((p) => Object.entries(p.checks).filter(([, c]) => c.status !== 'not_run').map(([k]) => k)))] });
    const annotated = { ...r, atto: { verdict: merged.verdict, score: merged.score, summary: merged.summary, findings: merged.findings.slice(0, 5) } };
    if (drop !== 'none' && order[merged.verdict] >= order[drop]) dropped.push(annotated);
    else {
      if (textField && v2 && v2.checks.hidden_instructions.status !== 'clean' && typeof r[textField] === 'string') {
        annotated[textField] = sanitize(r[textField], { contentType: 'text' }).text;
      }
      kept.push(annotated);
    }
  }
  return { results: kept, dropped, stats: { total: (results ?? []).length, kept: kept.length, dropped: dropped.length } };
}

function dedupe(findings) {
  const seen = new Set();
  return findings.filter((f) => {
    const k = `${f.id}|${f.evidence ?? ''}`;
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
}

export { lookalikeFindings, readContent };
