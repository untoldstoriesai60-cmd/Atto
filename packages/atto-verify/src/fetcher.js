// Fetch a page as a given identity (browser or declared AI agent), following
// redirects by hand so every hop can be inspected, with size and time limits and
// protection against fetching private network addresses (SSRF) when serving others.

import { lookup } from 'node:dns/promises';
import { isIP } from 'node:net';

const VERSION = '0.1.0';
const CHROME = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
const CHROME_MAC = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
const BROWSER_HEADERS = {
  accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8',
  'accept-language': 'en-US,en;q=0.9,pt-BR;q=0.8',
  'upgrade-insecure-requests': '1',
  'sec-fetch-dest': 'document',
  'sec-fetch-mode': 'navigate',
  'sec-fetch-site': 'none',
  'sec-fetch-user': '?1',
};
const AGENT_HEADERS = { accept: 'text/html,application/xhtml+xml,text/plain;q=0.9,*/*;q=0.8', 'accept-language': 'en-US,en;q=0.9' };

/**
 * Identities used for differential fetching. "Declared agent" identities use the
 * user-agent tokens that AI products publish for user-initiated fetches, because
 * those are the tokens sites key on when they treat agents differently.
 * See docs/METHODOLOGY.md ("Collection ethics") before running at scale.
 */
export const IDENTITIES = {
  browser: { kind: 'browser', headers: { 'user-agent': CHROME, ...BROWSER_HEADERS } },
  'browser-alt': { kind: 'browser', headers: { 'user-agent': CHROME_MAC, ...BROWSER_HEADERS } },
  atto: { kind: 'agent', headers: { 'user-agent': `Mozilla/5.0 (compatible; AttoBot/${VERSION}; AI agent verifier; +https://github.com/untoldstoriesai60-cmd/ATTO)`, ...AGENT_HEADERS } },
  'chatgpt-user': { kind: 'agent', headers: { 'user-agent': 'Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; ChatGPT-User/1.0; +https://openai.com/bot', ...AGENT_HEADERS } },
  'claude-user': { kind: 'agent', headers: { 'user-agent': 'Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Claude-User/1.0; +Claude-User@anthropic.com)', ...AGENT_HEADERS } },
  'perplexity-user': { kind: 'agent', headers: { 'user-agent': 'Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Perplexity-User/1.0; +https://perplexity.ai/perplexity-user)', ...AGENT_HEADERS } },
  'generic-agent': { kind: 'agent', headers: { 'user-agent': 'python-requests/2.32.3', accept: '*/*' } },
};

export class FetchError extends Error {
  constructor(message, code) {
    super(message);
    this.code = code;
  }
}

function isPrivateAddress(ip) {
  if (isIP(ip) === 4) {
    const [a, b] = ip.split('.').map(Number);
    return a === 10 || a === 127 || a === 0 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127) || a >= 224;
  }
  const x = ip.toLowerCase();
  return x === '::1' || x === '::' || x.startsWith('fc') || x.startsWith('fd') || x.startsWith('fe80') ||
    x.startsWith('::ffff:') && isPrivateAddress(x.slice(7));
}

/** Throws FetchError('private_address') if the host resolves to a private, loopback or link-local address. */
export async function assertPublic(hostname) {
  const host = hostname.replace(/^\[|\]$/g, '');
  const addrs = isIP(host) ? [{ address: host }] : await lookup(host, { all: true }).catch(() => {
    throw new FetchError(`DNS lookup failed for ${host}`, 'dns');
  });
  for (const a of addrs) {
    if (isPrivateAddress(a.address)) throw new FetchError(`Refusing to fetch private address ${a.address} (${host})`, 'private_address');
  }
}

/**
 * @param {string} url
 * @param {{identity?: string|object, timeoutMs?: number, maxBytes?: number, maxRedirects?: number,
 *          allowPrivate?: boolean, fetchImpl?: Function, headers?: object}} opts
 * @returns {Promise<{url:string, finalUrl:string, status:number, headers:object, contentType:string,
 *   body:string, bytes:number, truncated:boolean, redirects:{url:string,status:number}[], elapsedMs:number, identity:string}>}
 */
export async function fetchAs(url, opts = {}) {
  const idName = typeof opts.identity === 'string' ? opts.identity : opts.identity?.name ?? 'browser';
  const identity = typeof opts.identity === 'object' && opts.identity ? opts.identity : IDENTITIES[idName];
  if (!identity) throw new FetchError(`unknown identity ${idName}`, 'identity');
  const fetchImpl = opts.fetchImpl ?? globalThis.fetch;
  const timeoutMs = opts.timeoutMs ?? 15000;
  const maxBytes = opts.maxBytes ?? 5 * 1024 * 1024;
  const maxRedirects = opts.maxRedirects ?? 6;
  const started = Date.now();
  const redirects = [];
  let current = url;
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    for (let hop = 0; ; hop++) {
      const u = new URL(current);
      if (!['http:', 'https:'].includes(u.protocol)) throw new FetchError(`unsupported scheme ${u.protocol}`, 'scheme');
      if (!opts.allowPrivate) await assertPublic(u.hostname);
      let res;
      try {
        res = await fetchImpl(current, { headers: { ...identity.headers, ...(opts.headers ?? {}) }, redirect: 'manual', signal: ctrl.signal });
      } catch (e) {
        throw new FetchError(ctrl.signal.aborted ? `timeout after ${timeoutMs} ms` : `network error: ${e.cause?.code ?? e.message}`, ctrl.signal.aborted ? 'timeout' : 'network');
      }
      if (res.status >= 300 && res.status < 400 && res.headers.get('location')) {
        redirects.push({ url: current, status: res.status });
        if (hop >= maxRedirects) throw new FetchError('too many redirects', 'redirects');
        current = new URL(res.headers.get('location'), current).href;
        try { await res.body?.cancel(); } catch { /* ignore */ }
        continue;
      }
      const { text, bytes, truncated } = await readLimited(res, maxBytes);
      const headers = Object.fromEntries(res.headers.entries());
      return {
        url,
        finalUrl: current,
        status: res.status,
        headers,
        contentType: headers['content-type'] ?? '',
        body: text,
        bytes,
        truncated,
        redirects,
        elapsedMs: Date.now() - started,
        identity: idName,
      };
    }
  } finally {
    clearTimeout(timer);
  }
}

async function readLimited(res, maxBytes) {
  if (!res.body) return { text: '', bytes: 0, truncated: false };
  const reader = res.body.getReader();
  const chunks = [];
  let bytes = 0;
  let truncated = false;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    bytes += value.byteLength;
    if (bytes > maxBytes) {
      chunks.push(value.subarray(0, value.byteLength - (bytes - maxBytes)));
      truncated = true;
      try { await reader.cancel(); } catch { /* ignore */ }
      break;
    }
    chunks.push(value);
  }
  const buf = Buffer.concat(chunks.map((c) => Buffer.from(c)));
  const charset = /charset=([\w-]+)/i.exec(res.headers.get('content-type') ?? '')?.[1]?.toLowerCase();
  let text;
  try {
    text = new TextDecoder(charset && charset !== 'utf8' ? charset : 'utf-8', { fatal: false }).decode(buf);
  } catch {
    text = buf.toString('utf8');
  }
  return { text, bytes: Math.min(bytes, maxBytes), truncated };
}

export function isTextual(contentType) {
  return !contentType || /text\/|html|xml|json|javascript|markdown/i.test(contentType);
}
