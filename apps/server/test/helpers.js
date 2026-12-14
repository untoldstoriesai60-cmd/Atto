import { createServer } from 'node:http';
import { startServer } from '../src/app.js';

/** A local web server: routes maps path → (req) => { status?, type?, body } | string. */
export async function site(routes) {
  const hits = [];
  const server = createServer((req, res) => {
    const path = new URL(req.url, 'http://x').pathname;
    hits.push({ path, ua: req.headers['user-agent'] ?? '' });
    let r = routes[path];
    if (typeof r === 'function') r = r(req);
    if (r === undefined) { res.writeHead(404, { 'content-type': 'text/plain' }); return res.end('not found'); }
    if (typeof r === 'string') r = { body: r };
    res.writeHead(r.status ?? 200, { 'content-type': r.type ?? 'text/html; charset=utf-8' });
    res.end(r.body);
  });
  await new Promise((resolve) => server.listen(0, resolve)); // all interfaces, so "localhost" works on IPv4 and IPv6
  const base = `http://localhost:${server.address().port}`;
  return { base, hits, close: () => new Promise((resolve) => { server.close(resolve); server.closeAllConnections?.(); }) };
}

export const TEST_CFG = {
  port: 0, host: '127.0.0.1', dbPath: ':memory:', signingKeyPath: ':memory:', online: false, allowPrivate: true, worker: false,
  log: 'silent', parityDefault: false, perHostDelayMs: 0, respectRobots: true,
};

export async function server(overrides = {}, deps = {}) {
  const s = await startServer({ ...TEST_CFG, ...overrides }, { env: {}, ...deps });
  const call = async (method, path, body, headers = {}) => {
    const res = await fetch(s.url + path, { method, headers: { 'content-type': 'application/json', ...headers }, body: body === undefined ? undefined : JSON.stringify(body) });
    return { status: res.status, body: await res.json().catch(() => null), headers: res.headers };
  };
  return { ...s, call, post: (p, b, h) => call('POST', p, b, h), get: (p, h) => call('GET', p, undefined, h) };
}
