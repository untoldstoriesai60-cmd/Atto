// Client for an Atto API: a self-hosted `atto-server`, the hosted Atto Cloud, or the
// minimal `atto serve`. Product endpoints (verdict, feed, docs, contact, merchant,
// ledger) need atto-server or Atto Cloud.
//
//   import { AttoClient } from 'atto-verify/client';
//   const atto = new AttoClient({ apiKey: process.env.ATTO_API_KEY });
//   const d = await atto.verdict({ url, action: 'install' });  // { decision: 'block', reasons, ... }


export class AttoClient {
  /**
   * @param {{baseUrl?: string, apiKey?: string, timeoutMs?: number, fetchImpl?: Function}} opts
   */
  constructor(opts = {}) {
    this.baseUrl = (opts.baseUrl ?? process.env.ATTO_API_URL ?? 'http://localhost:8787').replace(/\/$/, '');
    this.apiKey = opts.apiKey ?? process.env.ATTO_API_KEY;
    this.timeoutMs = opts.timeoutMs ?? 20000;
    this.fetchImpl = opts.fetchImpl ?? globalThis.fetch;
  }

  async request(method, path, body) {
    const ctrl = new AbortController();
    const t = setTimeout(() => ctrl.abort(), this.timeoutMs);
    try {
      const res = await this.fetchImpl(this.baseUrl + path, {
        method,
        headers: { 'content-type': 'application/json', ...(this.apiKey ? { authorization: `Bearer ${this.apiKey}` } : {}) },
        body: body === undefined ? undefined : JSON.stringify(body),
        signal: ctrl.signal,
      });
      const json = await res.json().catch(() => ({}));
      if (!res.ok) throw Object.assign(new Error(json.error ?? `HTTP ${res.status}`), { status: res.status, code: json.code, body: json });
      return json;
    } finally {
      clearTimeout(t);
    }
  }

  #post(path, body) { return this.request('POST', path, body); }
  #get(path, query = {}) {
    const q = new URLSearchParams(Object.entries(query).filter(([, v]) => v !== undefined && v !== null).map(([k, v]) => [k, String(v)]));
    return this.request('GET', path + (q.size ? `?${q}` : ''));
  }

  // --- Atto Verdict: one decision per action (allow / warn / confirm / block)
  /** @param {{url?: string, package?: string, content?: string, action?: 'read'|'cite'|'open'|'install'|'run'|'buy', cart?: object, receipt?: boolean, parity?: boolean}} req */
  verdict(req) { return this.#post('/v1/verdict', req); }

  // --- Basic verdicts (also served by the minimal `atto serve`)
  check(url) { return this.#post('/v1/check', { url }); }
  verify(url, opts = {}) { return this.#post('/v1/verify', { url, ...opts }); }
  scanContent(content, opts = {}) { return this.#post('/v1/verify', { content, url: opts.url, content_type: opts.contentType }); }
  checkPackage(spec, opts = {}) { return this.#post('/v1/package', { package: spec, online: opts.online }); }
  parity(url, opts = {}) { return this.#post('/v1/parity', { url, agents: opts.agents?.join(',') }); }
  safeFetch(url, opts = {}) { return this.#post('/v1/fetch', { url, force: opts.force, max_chars: opts.maxChars }); }
  filterResults(results, opts = {}) { return this.#post('/v1/filter', { results, drop: opts.drop }); }

  // --- Atto Inject Feed
  feedLookup(url) { return this.#get('/v1/feed/lookup', { url }); }
  /** Incremental hash list in the local-list format; pass the last `seq` you saw. */
  feedList(since = 0) { return this.#get('/v1/feed/list', { since }); }

  // --- Atto Docs
  docsAddSource(source) { return this.#post('/v1/docs/sources', source); }
  docsSources() { return this.#get('/v1/docs/sources'); }
  docsScan(id) { return this.#post(`/v1/docs/sources/${encodeURIComponent(id)}/scan`, {}); }
  docsFindings(id) { return this.#get(`/v1/docs/sources/${encodeURIComponent(id)}/findings`); }

  // --- Atto Contact
  contactLookup(contact, brand) { return this.#post('/v1/contact/lookup', { contact, brand }); }
  contactRegisterBrand(brand) { return this.#post('/v1/contact/brands', brand); }
  contactAddChannel(brandId, channel) { return this.#post(`/v1/contact/brands/${encodeURIComponent(brandId)}/channels`, channel); }
  contactVerifyChannel(channelId, proof = {}) { return this.#post(`/v1/contact/channels/${encodeURIComponent(channelId)}/verify`, proof); }

  // --- Atto Merchant
  /** @param {{url: string, cart?: {items: object[], total?: number}, requested?: object[], payee?: object}} req */
  merchantCheck(req) { return this.#post('/v1/merchant/check', req); }

  // --- Atto Ledger
  receipts(query = {}) { return this.#get('/v1/ledger/receipts', query); }
  receipt(seq) { return this.#get(`/v1/ledger/receipts/${seq}`); }
  ledgerVerify() { return this.#get('/v1/ledger/verify'); }
  keys() { return this.request('GET', '/.well-known/atto-keys.json'); }

  // --- Atto Open signals (opt-in, anonymous: URL hash + finding ids only)
  sendSignals(signals) { return this.#post('/v1/signals', { signals }); }
}
