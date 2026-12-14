// Thin client for an Atto verdict API (a self-hosted `atto serve`, or any
// compatible service). Same method names as the local library.
//
//   import { AttoClient } from 'atto-verify/client';
//   const atto = new AttoClient({ baseUrl: 'http://localhost:8787' });
//   const v = await atto.check('https://example.com');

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

  async #call(path, body) {
    const ctrl = new AbortController();
    const t = setTimeout(() => ctrl.abort(), this.timeoutMs);
    try {
      const res = await this.fetchImpl(this.baseUrl + path, {
        method: body ? 'POST' : 'GET',
        headers: { 'content-type': 'application/json', ...(this.apiKey ? { authorization: `Bearer ${this.apiKey}` } : {}) },
        body: body ? JSON.stringify(body) : undefined,
        signal: ctrl.signal,
      });
      const json = await res.json().catch(() => ({}));
      if (!res.ok) throw Object.assign(new Error(json.error ?? `HTTP ${res.status}`), { status: res.status, code: json.code });
      return json;
    } finally {
      clearTimeout(t);
    }
  }

  /** Fast URL verdict, no fetch. */
  check(url) { return this.#call('/v1/check', { url }); }
  /** Full URL verdict. opts: { parity, online, fetch } */
  verify(url, opts = {}) { return this.#call('/v1/verify', { url, ...opts }); }
  scanContent(content, opts = {}) { return this.#call('/v1/verify', { content, url: opts.url, content_type: opts.contentType }); }
  checkPackage(spec, opts = {}) { return this.#call('/v1/package', { package: spec, online: opts.online }); }
  parity(url, opts = {}) { return this.#call('/v1/parity', { url, agents: opts.agents?.join(',') }); }
  safeFetch(url, opts = {}) { return this.#call('/v1/fetch', { url, force: opts.force, max_chars: opts.maxChars }); }
  filterResults(results, opts = {}) { return this.#call('/v1/filter', { results, drop: opts.drop }); }
}
