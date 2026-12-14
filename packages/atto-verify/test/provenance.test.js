import { test } from 'node:test';
import assert from 'node:assert/strict';
import { domainProvenanceFindings, pageProvenanceFindings } from '../src/detectors/provenance.js';
import { readContent } from '../src/detectors/content.js';

const NOW = Date.parse('2026-12-14T00:00:00Z');
const json = (b, status = 200) => new Response(JSON.stringify(b), { status, headers: { 'content-type': 'application/json' } });

function fakeRdap(events, status = []) {
  return async (url) => {
    if (String(url).includes('data.iana.org')) return json({ services: [[['com', 'example'], ['https://rdap.test/']]] });
    if (String(url).startsWith('https://rdap.test/domain/')) return json({ events, status, entities: [] });
    return json({}, 404);
  };
}

test('newly registered domain is flagged', async () => {
  const r = await domainProvenanceFindings('https://fresh-deals.com/x', {
    fetchImpl: fakeRdap([{ eventAction: 'registration', eventDate: '2026-12-11T00:00:00Z' }]), now: NOW, dns: false });
  const f = r.findings.find((x) => x.id === 'prov.new_domain');
  assert.ok(f);
  assert.equal(f.severity, 'high');
  assert.equal(r.info.ageDays, 3);
});

test('recent transfer and hold status are flagged; old domains are not', async () => {
  const r = await domainProvenanceFindings('https://old-site.com', {
    fetchImpl: fakeRdap([{ eventAction: 'registration', eventDate: '2010-01-01T00:00:00Z' }, { eventAction: 'transfer', eventDate: '2026-11-01T00:00:00Z' }], ['client hold']),
    now: NOW, dns: false });
  const ids = r.findings.map((f) => f.id);
  assert.ok(ids.includes('prov.recent_transfer'));
  assert.ok(ids.includes('prov.domain_status'));
  assert.ok(!ids.includes('prov.new_domain'));
});

test('takeover fingerprint and canonical elsewhere', () => {
  const body = `<html><head><link rel="canonical" href="https://other.example/page"></head><body>There isn't a GitHub Pages site here.</body></html>`;
  const ids = pageProvenanceFindings('https://docs.victim.com/', readContent(body, 'html'), body).map((f) => f.id);
  assert.ok(ids.includes('prov.takeover_fingerprint'));
  assert.ok(ids.includes('prov.canonical_elsewhere'));
});
