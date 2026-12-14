// Local verdict API (the "gateway"). Run with `atto serve`.
// Endpoints are documented in docs/API.md.

import { createServer } from 'node:http';
import { checkUrl, verifyUrl, scanContent, checkPackage, safeFetch, filterResults, checkParity, VERSION } from './index.js';
import { urlHashes } from './url.js';

const MAX_BODY = 2 * 1024 * 1024;

/**
 * @param {{lists?: import('./lists.js').LocalList[], allowPrivate?: boolean, apiKey?: string, online?: boolean, log?: (s:string)=>void}} cfg
 */
export function createAttoServer(cfg = {}) {
  const base = { lists: cfg.lists ?? [], allowPrivate: !!cfg.allowPrivate };
  const log = cfg.log ?? (() => {});

  return createServer(async (req, res) => {
    const started = Date.now();
    const url = new URL(req.url, 'http://localhost');
    try {
      if (req.method === 'OPTIONS') return send(res, 204, null);
      if (url.pathname === '/health' || url.pathname === '/v1/health') return send(res, 200, { ok: true, version: VERSION });
      if (cfg.apiKey && req.headers.authorization !== `Bearer ${cfg.apiKey}` && req.headers['x-api-key'] !== cfg.apiKey) {
        return send(res, 401, { error: 'unauthorized' });
      }
      const body = req.method === 'POST' ? await readJson(req) : {};
      const q = (k) => body[k] ?? url.searchParams.get(k) ?? undefined;
      const bool = (k) => { const v = q(k); return v === true || v === 'true' || v === '1'; };
      const online = cfg.online === true ? bool('online') || q('online') === undefined : bool('online');

      switch (url.pathname) {
        case '/v1/check': {
          const target = q('url');
          if (!target) return send(res, 400, { error: 'url is required' });
          return send(res, 200, checkUrl(target, base));
        }
        case '/v1/verify': {
          if (body.content !== undefined) return send(res, 200, await scanContent(body.content, { ...base, url: body.url, contentType: body.content_type, online }));
          if (q('package')) return send(res, 200, await checkPackage(q('package'), { ...base, online }));
          const target = q('url');
          if (!target) return send(res, 400, { error: 'url, content or package is required' });
          return send(res, 200, await verifyUrl(target, { ...base, parity: bool('parity'), online, fetch: q('fetch') === undefined ? true : bool('fetch') }));
        }
        case '/v1/parity': {
          const target = q('url');
          if (!target) return send(res, 400, { error: 'url is required' });
          return send(res, 200, await checkParity(target, { ...base, agents: q('agents') ? String(q('agents')).split(',') : undefined }));
        }
        case '/v1/package': {
          const spec = q('package') ?? (q('ecosystem') && q('name') ? `${q('ecosystem')}:${q('name')}` : null);
          if (!spec) return send(res, 400, { error: 'package (e.g. npm:react) is required' });
          return send(res, 200, await checkPackage(spec, { online }));
        }
        case '/v1/fetch': {
          const target = q('url');
          if (!target) return send(res, 400, { error: 'url is required' });
          return send(res, 200, await safeFetch(target, { ...base, force: bool('force'), maxChars: q('max_chars') ? Number(q('max_chars')) : undefined }));
        }
        case '/v1/filter': {
          if (!Array.isArray(body.results)) return send(res, 400, { error: 'POST {"results": [{url, title, snippet}]}' });
          return send(res, 200, await filterResults(body.results, { ...base, drop: body.drop ?? 'malicious' }));
        }
        case '/v1/hash': {
          const target = q('url');
          if (!target) return send(res, 400, { error: 'url is required' });
          return send(res, 200, { url: target, expressions: urlHashes(target) });
        }
        default:
          return send(res, 404, { error: 'not found', endpoints: ['/v1/check', '/v1/verify', '/v1/parity', '/v1/package', '/v1/fetch', '/v1/filter', '/v1/hash', '/health'] });
      }
    } catch (e) {
      const status = e.status ?? (e.code === 'private_address' ? 403 : 500);
      return send(res, status, { error: e.message, code: e.code });
    } finally {
      log(`${req.method} ${url.pathname} ${res.statusCode} ${Date.now() - started}ms`);
    }
  });
}

function send(res, status, obj) {
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'access-control-allow-origin': '*',
    'access-control-allow-headers': 'content-type, authorization, x-api-key',
    'access-control-allow-methods': 'GET, POST, OPTIONS',
    'cache-control': 'no-store',
  });
  res.end(obj === null ? '' : JSON.stringify(obj));
}

function readJson(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (c) => {
      size += c.length;
      if (size > MAX_BODY) {
        reject(Object.assign(new Error('body too large'), { status: 413 }));
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on('end', () => {
      if (!chunks.length) return resolve({});
      try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8'))); } catch { reject(Object.assign(new Error('invalid JSON'), { status: 400 })); }
    });
    req.on('error', reject);
  });
}
