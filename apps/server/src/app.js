// atto-server: the full Atto platform in one process. Self-host it as is; the
// hosted Atto Cloud runs this same code. Endpoints are listed in docs/API.md.

import { createServer } from 'node:http';
import { checkUrl, scanContent, checkParity, filterResults, sanitize, safeFetch, urlHashes, LocalList, VERSION as ENGINE_VERSION } from 'atto-verify';
import { loadConfig } from './config.js';
import { openDb } from './db.js';
import { Signer } from './signing.js';
import { Auth, HttpError } from './auth.js';
import { Graph } from './graph.js';
import { Notifier } from './notify.js';
import { Feed } from './products/feed.js';
import { Ledger } from './products/ledger.js';
import { Docs } from './products/docs.js';
import { Contact } from './products/contact.js';
import { Merchant } from './products/merchant.js';
import { IndexReport } from './products/index-report.js';
import { VerdictService, policy } from './verdict.js';
import { Crawler } from './crawler.js';
import { readJson } from './util.js';

export const VERSION = '0.1.0';

/** Wire every component. deps lets tests inject fetchImpl, resolveTxt, rdap, registry, collector. */
export function createContext(overrides = {}, deps = {}) {
  const cfg = loadConfig(deps.env ?? process.env, overrides);
  const db = deps.db ?? openDb(cfg.dbPath);
  const signer = deps.signer ?? Signer.load(cfg.signingKeyPath);
  const fetchImpl = deps.fetchImpl;
  const lists = (deps.lists ?? []).map((l) => (l instanceof LocalList ? l : LocalList.fromObject(l)));
  const log = deps.log ?? (cfg.log === 'silent' ? () => {} : (s) => console.log(s));
  const graph = new Graph(db);
  const notifier = deps.notifier ?? new Notifier(cfg, signer, fetchImpl);
  const feed = new Feed(db);
  const ledger = new Ledger(db, signer, cfg);
  const docs = new Docs({ db, cfg, notifier, fetchImpl, rdap: deps.rdap, registry: deps.registry });
  const contact = new Contact({ db, cfg, notifier, fetchImpl, resolveTxt: deps.resolveTxt });
  const merchant = new Merchant({ db, cfg, fetchImpl });
  const verdicts = new VerdictService({ db, cfg, graph, feed, ledger, signer, docs, merchant, fetchImpl, lists });
  merchant.verdicts = verdicts;
  const index = new IndexReport({ db, feed, graph });
  const auth = new Auth(db, cfg);
  const crawler = new Crawler({ db, cfg, verdicts, feed, contact, docs, ledger, collector: deps.collector, fetchImpl, log });
  return { cfg, db, signer, auth, graph, notifier, feed, ledger, docs, contact, merchant, verdicts, index, crawler, lists, log, fetchImpl };
}

const bool = (v) => v === true || v === 'true' || v === '1' || v === 1;

function needPlan(p, feature, label) {
  if (!p.limits[feature]) throw new HttpError(402, `${label} is not included in plan ${p.plan}`);
}

/** Route table: [method, path pattern, handler, options]. */
function routes(ctx) {
  const { verdicts, feed, ledger, docs, contact, merchant, index, auth, crawler, signer, graph, db, cfg } = ctx;
  const base = () => ({ lists: ctx.lists, allowPrivate: cfg.allowPrivate, fetchImpl: ctx.fetchImpl });
  const admin = { admin: true };
  return [
    ['GET', '/', () => ({ name: 'atto-server', version: VERSION, engine: ENGINE_VERSION, docs: 'https://github.com/untoldstoriesai60-cmd/Atto/blob/main/docs/API.md' }), { public: true }],
    ['GET', '/health', () => ({ ok: true, version: VERSION, engine: ENGINE_VERSION }), { public: true }],
    ['GET', '/v1/health', () => ({ ok: true, version: VERSION, engine: ENGINE_VERSION }), { public: true }],
    ['GET', '/.well-known/atto-keys.json', () => signer.jwks(), { public: true }],

    // --- Atto Verdict
    ['POST', '/v1/verdict', ({ body, p }) => {
      if (body.parity) needPlan(p, 'parity', 'Parity');
      return verdicts.decide(body, p);
    }, { meter: 'verdict' }],
    ['POST', '/v1/verdicts', async ({ body, p }) => {
      const items = body.items;
      if (!Array.isArray(items) || !items.length || items.length > 50) throw new HttpError(400, 'items must be an array of 1–50 verdict requests');
      ctx.auth.meter(p, 'verdict', items.length - 1);
      return { results: await Promise.all(items.map((it) => verdicts.decide(it, p).catch((e) => ({ error: e.message, status: e.status ?? 500 })))) };
    }, { meter: 'verdict' }],

    // --- Basic verdicts (compatible with `atto serve`)
    ['ANY', '/v1/check', ({ q }) => {
      const url = q('url');
      if (!url) throw new HttpError(400, 'url is required');
      const v = checkUrl(url, base());
      const hit = feed.lookup(url);
      return hit.listed ? { ...v, inject_feed: hit } : v;
    }, { meter: 'check' }],
    ['ANY', '/v1/verify', async ({ body, q, p }) => {
      if (body.content !== undefined) return scanContent(body.content, { ...base(), url: body.url, contentType: body.content_type });
      if (q('package')) return (await verdicts.packageVerdict(q('package'), p, body)).verdict;
      const url = q('url');
      if (!url) throw new HttpError(400, 'url, content or package is required');
      if (bool(q('parity'))) needPlan(p, 'parity', 'Parity');
      const r = await verdicts.urlVerdict(url, p, { parity: q('parity') === undefined ? undefined : bool(q('parity')), fresh: bool(q('fresh')), fetch: q('fetch') === undefined ? true : bool(q('fetch')) });
      return { ...r.verdict, cached: r.cached };
    }, { meter: 'verdict' }],
    ['ANY', '/v1/package', async ({ q, p, body }) => {
      const spec = q('package') ?? (q('ecosystem') && q('name') ? `${q('ecosystem')}:${q('name')}` : null);
      if (!spec) throw new HttpError(400, 'package (e.g. npm:react) is required');
      return (await verdicts.packageVerdict(spec, p, body)).verdict;
    }, { meter: 'verdict' }],
    ['ANY', '/v1/parity', async ({ q, p }) => {
      needPlan(p, 'parity', 'Parity');
      const url = q('url');
      if (!url) throw new HttpError(400, 'url is required');
      return checkParity(url, { ...base(), agents: q('agents') ? String(q('agents')).split(',') : cfg.agents });
    }, { meter: 'parity' }],
    ['ANY', '/v1/fetch', async ({ q, p }) => {
      const url = q('url');
      if (!url) throw new HttpError(400, 'url is required');
      const r = await verdicts.urlVerdict(url, p, { parity: false });
      const { decision, read_mode } = policy(r.verdict, 'read');
      if (decision === 'block' && !bool(q('force'))) return { url, decision, verdict: r.verdict, withheld: true, text: '', reason: r.verdict.summary };
      const maxChars = q('max_chars') ? Number(q('max_chars')) : 100000;
      if (r.page?.body) {
        const type = /html/i.test(r.page.contentType) ? 'html' : 'text';
        const clean = sanitize(r.page.body, { contentType: type, url: r.page.finalUrl });
        return { url, final_url: r.page.finalUrl, status: r.page.status, title: clean.title, decision, read_mode, verdict: r.verdict, withheld: false, text: clean.text.slice(0, maxChars), removed: clean.removed };
      }
      const f = await safeFetch(url, { ...base(), force: true, maxChars });
      return { ...f, decision, read_mode, verdict: r.verdict, withheld: false };
    }, { meter: 'verdict' }],
    ['POST', '/v1/filter', async ({ body, p }) => {
      if (!Array.isArray(body.results)) throw new HttpError(400, 'POST {"results": [{url, title, snippet}]}');
      auth.meter(p, 'check', Math.max(0, body.results.length - 1));
      const drop = body.drop ?? 'malicious';
      const out = await filterResults(body.results, { ...base(), drop });
      // Results the Inject Feed knows about are malicious whatever the static check said.
      const kept = [];
      for (const r of out.results) {
        const hit = r.url ? feed.lookup(r.url) : null;
        if (!hit?.listed) { kept.push(r); continue; }
        const flagged = { ...r, atto: { ...r.atto, verdict: 'malicious', inject_feed: hit } };
        if (drop === 'none') kept.push(flagged); else out.dropped.push(flagged);
      }
      out.results = kept;
      out.stats = { ...out.stats, kept: kept.length, dropped: out.dropped.length };
      return out;
    }, { meter: 'check' }],
    ['ANY', '/v1/hash', ({ q }) => {
      const url = q('url');
      if (!url) throw new HttpError(400, 'url is required');
      return { url, expressions: urlHashes(url) };
    }, { public: true }],

    // --- Atto Inject Feed
    ['GET', '/v1/feed/lookup', ({ q }) => {
      if (!q('url')) throw new HttpError(400, 'url is required');
      return feed.lookup(q('url'));
    }, { meter: 'feed' }],
    ['GET', '/v1/feed/list', ({ q, p }) => {
      needPlan(p, 'feed_list', 'The full Inject Feed list');
      return feed.list(q('since') ?? 0);
    }, { meter: 'feed' }],
    ['GET', '/v1/feed/stats', () => feed.stats(), { public: true }],

    // --- Atto Docs
    ['POST', '/v1/docs/sources', ({ body, p }) => docs.addSource(body, p), { meter: 'docs' }],
    ['GET', '/v1/docs/sources', ({ p }) => ({ sources: docs.sources(p) }), {}],
    ['GET', /^\/v1\/docs\/sources\/([\w-]+)$/, ({ m, p }) => docs.source(m[1], p) ?? Promise.reject(new HttpError(404, 'source not found')), {}],
    ['POST', /^\/v1\/docs\/sources\/([\w-]+)\/scan$/, ({ m, p }) => { auth.meter(p, 'docs', 9); return docs.scan(m[1], p); }, { meter: 'docs' }],
    ['GET', /^\/v1\/docs\/sources\/([\w-]+)\/findings$/, ({ m, p, q }) => ({ findings: docs.findings(m[1], p, { all: bool(q('all')) }) }), {}],

    // --- Atto Contact
    ['POST', '/v1/contact/lookup', ({ body, q }) => contact.lookup(body.contact ?? q('contact'), { kind: body.kind ?? q('kind'), brand: body.brand ?? q('brand') }), { meter: 'contact' }],
    ['GET', '/v1/contact/lookup', ({ q }) => contact.lookup(q('contact'), { kind: q('kind'), brand: q('brand') }), { meter: 'contact' }],
    ['POST', '/v1/contact/brands', ({ body, p }) => contact.registerBrand(body, p), {}],
    ['GET', /^\/v1\/contact\/brands\/([\w-]+)$/, ({ m }) => contact.brand(m[1]) ?? Promise.reject(new HttpError(404, 'brand not found')), {}],
    ['POST', /^\/v1\/contact\/brands\/([\w-]+)\/channels$/, ({ m, body, p }) => contact.addChannel(m[1], body, p), {}],
    ['POST', /^\/v1\/contact\/channels\/([\w-]+)\/verify$/, ({ m, body, p }) => contact.verifyChannel(m[1], body, p), {}],

    // --- Atto Merchant
    ['POST', '/v1/merchant/check', ({ body, p }) => { auth.meter(p, 'merchant', 2); return merchant.check(body, p); }, { meter: 'merchant' }],
    ['POST', '/v1/merchant/report', ({ body, p }) => merchant.report(body, p), {}],

    // --- Atto Ledger
    ['POST', '/v1/ledger/receipts', ({ body, p }) => {
      needPlan(p, 'ledger', 'Atto Ledger');
      if (!body.receipt || typeof body.receipt !== 'object') throw new HttpError(400, 'POST {"receipt": {...}, "content"?: "..."}');
      return ledger.append(body.receipt, { content: body.content, retainDays: body.retain_days, keyId: p.id });
    }, { meter: 'ledger' }],
    ['GET', '/v1/ledger/receipts', ({ q, p }) => {
      needPlan(p, 'ledger', 'Atto Ledger');
      return { receipts: ledger.list({ from: q('from'), to: q('to'), url: q('url'), after: q('after') ?? 0, limit: q('limit'), keyId: p.self ? undefined : p.id }) };
    }, {}],
    ['GET', /^\/v1\/ledger\/receipts\/(\d+)$/, ({ m, p, q }) => {
      needPlan(p, 'ledger', 'Atto Ledger');
      return ledger.get(m[1], { keyId: p.self ? undefined : p.id, withContent: bool(q('content')) }) ?? Promise.reject(new HttpError(404, 'receipt not found'));
    }, {}],
    ['GET', '/v1/ledger/verify', () => ledger.verify(), {}],
    ['GET', '/v1/ledger/head', () => ledger.head(), { public: true }],
    ['GET', '/v1/ledger/report', ({ q, p }) => {
      needPlan(p, 'ledger', 'Atto Ledger');
      return ledger.report({ from: q('from'), to: q('to'), keyId: p.self ? undefined : p.id });
    }, {}],

    // --- Atto Open signals (anonymous)
    ['POST', '/v1/signals', ({ body, p }) => {
      const s = Array.isArray(body.signals) ? body.signals.slice(0, 100) : [];
      const ins = db.prepare('insert into signals(url_hash, finding_ids, verdict, key_id, at) values (?, ?, ?, ?, ?)');
      let n = 0;
      for (const x of s) {
        if (!/^[a-f0-9]{64}$/.test(x?.url_hash ?? '')) continue;
        ins.run(x.url_hash, (Array.isArray(x.finding_ids) ? x.finding_ids : []).slice(0, 30).join(',').slice(0, 1000), String(x.verdict ?? '').slice(0, 20), p.id === 'self' ? `anon:${body.instance ?? 'self'}` : p.id, new Date().toISOString());
        n++;
      }
      return { accepted: n };
    }, { meter: 'signals' }],

    ['GET', '/v1/usage', ({ p }) => auth.usage(p), {}],

    // --- Atto Index (free, public)
    ['GET', '/v1/index', () => ({ editions: index.editions(), live: index.live() }), { public: () => cfg.publicIndex }],
    ['GET', /^\/v1\/index\/([\w.-]+)$/, ({ m }) => index.edition(m[1]) ?? Promise.reject(new HttpError(404, 'edition not found')), { public: () => cfg.publicIndex }],

    // --- Admin
    ['POST', '/admin/keys', ({ body }) => auth.createKey(body), admin],
    ['GET', '/admin/keys', () => ({ keys: auth.listKeys() }), admin],
    ['POST', /^\/admin\/keys\/([\w-]+)\/plan$/, ({ m, body }) => ({ ok: auth.setPlan(m[1], body.plan) }), admin],
    ['POST', /^\/admin\/keys\/([\w-]+)\/disable$/, ({ m }) => ({ ok: auth.disable(m[1]) }), admin],
    ['POST', '/admin/crawl', ({ body }) => ({ queued: crawler.enqueue(body.urls ?? [], { priority: body.priority ?? 0, reason: body.reason ?? 'admin' }) }), admin],
    ['POST', '/admin/feed/review', ({ body }) => feed.review(body.url, body.true_positive !== false) ?? Promise.reject(new HttpError(404, 'not in feed')), admin],
    ['POST', /^\/admin\/index\/([\w.-]+)$/, ({ m, body }) => index.importEdition(m[1], body.records), admin],
    ['GET', '/admin/stats', () => ({ graph: graph.stats(), feed: feed.stats(), crawl: crawler.stats(), ledger: ledger.head(), notifications: ctx.notifier.sent.slice(-20) }), admin],
  ];
}

export function createHandler(ctx) {
  const table = routes(ctx);
  return async (req, res) => {
    const started = Date.now();
    const url = new URL(req.url, 'http://localhost');
    let status = 200;
    try {
      if (req.method === 'OPTIONS') return send(res, 204, null);
      const match = find(table, req.method, url.pathname);
      if (!match) throw new HttpError(404, 'not found');
      const [, , handler, opts] = match.route;
      const isPublic = typeof opts.public === 'function' ? opts.public() : opts.public;
      let p = null;
      if (opts.admin) {
        if (!ctx.auth.isAdmin(req.headers)) throw new HttpError(401, 'admin token required (Authorization: Bearer <ATTO_ADMIN_TOKEN>)');
      } else if (!isPublic) {
        p = ctx.auth.authenticate(req.headers);
        if (opts.meter) ctx.auth.check(p, 1);
      }
      const body = req.method === 'POST' ? await readJson(req) : {};
      const q = (k) => body[k] ?? url.searchParams.get(k) ?? undefined;
      const out = await handler({ req, body, q, p, m: match.m, url });
      if (p && opts.meter) ctx.auth.count(p, opts.meter, 1);
      return send(res, 200, out);
    } catch (e) {
      status = e.status ?? (e.code === 'private_address' ? 403 : 500);
      if (status >= 500) ctx.log(`error ${req.method} ${url.pathname}: ${e.stack ?? e.message}`);
      const headers = e.retryAfter ? { 'retry-after': String(e.retryAfter) } : {};
      return send(res, status, { error: status >= 500 && !e.status ? 'internal error' : e.message, code: e.code }, headers);
    } finally {
      if (ctx.cfg.log === 'debug') ctx.log(`${req.method} ${url.pathname} ${res.statusCode} ${Date.now() - started}ms`);
    }
  };
}

function find(table, method, path) {
  for (const route of table) {
    const [m, pattern] = route;
    if (m !== 'ANY' && m !== method) continue;
    if (m === 'ANY' && method !== 'GET' && method !== 'POST') continue;
    if (typeof pattern === 'string') {
      if (pattern === path) return { route, m: [path] };
    } else {
      const mm = pattern.exec(path);
      if (mm) return { route, m: mm };
    }
  }
  return null;
}

function send(res, status, obj, headers = {}) {
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'access-control-allow-origin': '*',
    'access-control-allow-headers': 'content-type, authorization, x-api-key',
    'access-control-allow-methods': 'GET, POST, OPTIONS',
    'cache-control': 'no-store',
    ...headers,
  });
  res.end(obj === null ? '' : JSON.stringify(obj));
}

/** Create and start the server. Returns { server, ctx, url, close }. */
export async function startServer(overrides = {}, deps = {}) {
  const ctx = createContext(overrides, deps);
  const server = createServer(createHandler(ctx));
  await new Promise((resolve) => server.listen(ctx.cfg.port, ctx.cfg.host, resolve));
  const addr = server.address();
  const url = `http://${addr.address === '0.0.0.0' || addr.address === '::' ? '127.0.0.1' : addr.address}:${addr.port}`;
  if (ctx.cfg.worker) ctx.crawler.start();
  return {
    server, ctx, url,
    close: () => new Promise((resolve) => { ctx.crawler.stop(); server.close(() => { ctx.db.close(); resolve(); }); server.closeAllConnections?.(); }),
  };
}
