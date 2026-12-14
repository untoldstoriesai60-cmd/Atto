import { test } from 'node:test';
import assert from 'node:assert/strict';
import { checkPackage } from '../src/index.js';
import { lookalikeFindings, normalizePackageName } from '../src/detectors/packages.js';

test('popular packages are clean offline', async () => {
  for (const s of ['npm:react', 'npm:lodash', 'pypi:requests', 'pypi:python_dateutil', 'npm:@anthropic-ai/sdk']) {
    const v = await checkPackage(s);
    assert.equal(v.verdict, 'clean', s);
  }
});

test('lookalike names', () => {
  const id = (eco, n) => lookalikeFindings(eco, n).map((f) => f.id);
  assert.deepEqual(id('npm', 'lodahs'), ['pkg.typosquat']);
  assert.deepEqual(id('pypi', 'reqeusts'), ['pkg.typosquat']);
  assert.deepEqual(id('pypi', 'pythondateutil'), ['pkg.separator_confusion']);
  assert.deepEqual(id('npm', 'crossenv'), ['pkg.separator_confusion']);
  assert.deepEqual(id('npm', '@evil/react-dom'), ['pkg.scope_confusion']);
  assert.deepEqual(id('npm', 'my-unique-lib-name'), []);
  assert.equal(normalizePackageName('pypi', 'Python_Date.Util'), 'python-date-util');
});

function mockFetch(routes) {
  return async (url, init) => {
    const key = Object.keys(routes).find((k) => String(url).startsWith(k));
    if (!key) return new Response('not found', { status: 404 });
    const r = typeof routes[key] === 'function' ? routes[key](url, init) : routes[key];
    return new Response(JSON.stringify(r.body ?? {}), { status: r.status ?? 200, headers: { 'content-type': 'application/json' } });
  };
}

const NOW = Date.parse('2026-12-14T00:00:00Z');

test('online: hallucinated package (404) is flagged', async () => {
  const fetchImpl = mockFetch({
    'https://registry.npmjs.org/': { status: 404 },
    'https://api.osv.dev/': { body: {} },
  });
  const v = await checkPackage('npm:super-fast-json-parser-ai', { online: true, fetchImpl, now: NOW });
  assert.equal(v.verdict, 'malicious');
  assert.ok(v.findings.some((f) => f.id === 'pkg.not_found'));
});

test('online: new lookalike with install script and MAL advisory is critical', async () => {
  const fetchImpl = mockFetch({
    'https://registry.npmjs.org/': { body: { 'dist-tags': { latest: '1.0.0' }, time: { created: '2026-12-10T00:00:00Z', '1.0.0': '2026-12-10T00:00:00Z' },
      versions: { '1.0.0': { scripts: { postinstall: 'node steal.js' } } }, maintainers: [{ name: 'x' }] } },
    'https://api.npmjs.org/downloads': { body: { downloads: 3 } },
    'https://api.osv.dev/': { body: { vulns: [{ id: 'MAL-2026-1234', summary: 'Malicious code in lodahs (npm)' }] } },
  });
  const v = await checkPackage('npm:lodahs', { online: true, fetchImpl, now: NOW });
  assert.equal(v.verdict, 'malicious');
  const ids = v.findings.map((f) => f.id);
  for (const id of ['pkg.typosquat', 'pkg.typosquat_live', 'pkg.malicious_advisory', 'pkg.new', 'pkg.install_scripts', 'pkg.low_downloads']) {
    assert.ok(ids.includes(id), `missing ${id}: ${ids}`);
  }
  assert.ok(v.score >= 90);
  assert.equal(v.findings[0].severity, 'critical');
});

test('online: old, well-known package stays clean', async () => {
  const fetchImpl = mockFetch({
    'https://pypi.org/pypi/': { body: { info: { version: '2.32.3', author: 'Kenneth Reitz', project_urls: { Source: 'https://github.com/psf/requests' } },
      releases: { '0.2.0': [{ upload_time_iso_8601: '2011-02-14T00:00:00Z' }], '2.32.3': [{ upload_time_iso_8601: '2024-05-29T00:00:00Z' }] } } },
    'https://api.osv.dev/': { body: { vulns: [{ id: 'GHSA-xxxx', summary: 'old CVE' }] } },
  });
  const v = await checkPackage('pypi:requests', { online: true, fetchImpl, now: NOW });
  assert.equal(v.verdict, 'clean');
  assert.equal(v.package.registry.ageDays > 5000, true);
});

test('online lookups failing yield unknown, not clean', async () => {
  const fetchImpl = async () => { throw new Error('offline'); };
  const v = await checkPackage('npm:some-random-pkg-xyz', { online: true, fetchImpl, now: NOW });
  assert.equal(v.verdict, 'unknown');
});
