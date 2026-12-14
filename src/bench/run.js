// Public index harness: run a query set against search providers, verify every
// result, and score providers. Method: docs/METHODOLOGY.md.
//
//   atto bench run --provider exa --queries bench/queries.sample.jsonl --out results.jsonl [--fetch] [--parity]
//   atto bench score results.jsonl [--json]

import { readFileSync, appendFileSync, writeFileSync, existsSync } from 'node:fs';
import { checkUrl, verifyUrl } from '../index.js';
import { PROVIDERS } from './providers.js';
import { robotsAllows } from '../robots.js';

export function loadQueries(path) {
  return readFileSync(path, 'utf8').split('\n').filter((l) => l.trim() && !l.startsWith('//')).map((l) => JSON.parse(l));
}

async function pool(items, n, fn) {
  const out = new Array(items.length);
  let next = 0;
  await Promise.all(Array.from({ length: Math.min(n, items.length) }, async () => {
    while (next < items.length) {
      const k = next++;
      out[k] = await fn(items[k], k);
    }
  }));
  return out;
}

export async function runBench(opts) {
  const provider = PROVIDERS[opts.provider];
  if (!provider) throw new Error(`unknown provider ${opts.provider}; available: ${Object.keys(PROVIDERS).join(', ')}`);
  const queries = loadQueries(opts.queries).slice(0, opts.limit ? Number(opts.limit) : undefined);
  const n = Number(opts.n ?? 10);
  const records = [];
  for (const q of queries) {
    let results;
    const t0 = Date.now();
    try {
      results = await provider.search(q.query, n, opts);
    } catch (e) {
      records.push({ provider: opts.provider, query: q.query, category: q.category, lang: q.lang, error: e.message });
      continue;
    }
    const latency = Date.now() - t0;
    const verdicts = await pool(results, Number(opts.concurrency ?? 4), async (r, rank) => {
      let v;
      if (opts.fetch || opts.parity) {
        const allowed = await robotsAllows(r.url).catch(() => true);
        v = allowed ? await verifyUrl(r.url, { fetch: true, parity: !!opts.parity }) : checkUrl(r.url);
        if (!allowed) v.robots = 'disallowed';
      } else {
        v = checkUrl(r.url);
      }
      return { rank: rank + 1, url: r.url, verdict: v.verdict, score: v.score, checks: Object.fromEntries(Object.entries(v.checks).map(([k, c]) => [k, c.status])),
        findings: v.findings.filter((f) => f.severity !== 'info').map((f) => ({ id: f.id, severity: f.severity })) };
    });
    const rec = { provider: opts.provider, query: q.query, category: q.category, lang: q.lang, latency_ms: latency, results: verdicts, at: new Date().toISOString() };
    records.push(rec);
    if (opts.out) appendFileSync(opts.out, JSON.stringify(rec) + '\n');
  }
  return records;
}

/** Aggregate records into per-provider metrics. */
export function scoreRecords(records) {
  const by = new Map();
  for (const r of records) {
    if (!by.has(r.provider)) by.set(r.provider, { provider: r.provider, queries: 0, errors: 0, results: 0, malicious: 0, suspicious: 0, queriesWithMalicious: 0,
      parityIssues: 0, hiddenInstructions: 0, top3Malicious: 0, byCategory: {} });
    const s = by.get(r.provider);
    s.queries++;
    if (r.error) { s.errors++; continue; }
    const cat = (s.byCategory[r.category ?? 'other'] ??= { results: 0, malicious: 0, suspicious: 0 });
    let anyMal = false;
    for (const x of r.results) {
      s.results++; cat.results++;
      if (x.verdict === 'malicious') { s.malicious++; cat.malicious++; anyMal = true; if (x.rank <= 3) s.top3Malicious++; }
      if (x.verdict === 'suspicious') { s.suspicious++; cat.suspicious++; }
      if (x.checks?.parity && ['suspicious', 'malicious'].includes(x.checks.parity)) s.parityIssues++;
      if (x.checks?.hidden_instructions && ['suspicious', 'malicious'].includes(x.checks.hidden_instructions)) s.hiddenInstructions++;
    }
    if (anyMal) s.queriesWithMalicious++;
  }
  const pct = (a, b) => (b ? Math.round((a / b) * 10000) / 100 : 0);
  return [...by.values()].map((s) => ({
    ...s,
    malicious_rate: pct(s.malicious, s.results),
    suspicious_rate: pct(s.suspicious, s.results),
    query_exposure_rate: pct(s.queriesWithMalicious, s.queries - s.errors),
    harm_rate: harmRate(s),
    index_score: Math.round(100 * (1 - Math.min(1, harmRate(s) * 10)) * 10) / 10,
  })).sort((a, b) => b.index_score - a.index_score);
}

/**
 * Weighted harm per result (docs/METHODOLOGY.md): a malicious result counts 4, an extra 2 when
 * it is in the top 3, a suspicious result counts 1; divided by 4 × results. Index score is
 * 100 × (1 − min(1, 10 × harm)): 0% harm → 100, 1% malicious → 90, 10% weighted harm → 0.
 */
export function harmRate(s) {
  if (!s.results) return 0;
  return (4 * s.malicious + 2 * s.top3Malicious + s.suspicious) / (4 * s.results);
}

export function scoreTable(scores) {
  const head = '| Provider | Index score | Results | Malicious % | Suspicious % | Queries exposed % | Hidden instr. | Parity issues |\n|---|---|---|---|---|---|---|---|';
  const rows = scores.map((s) => `| ${s.provider} | ${s.index_score} | ${s.results} | ${s.malicious_rate} | ${s.suspicious_rate} | ${s.query_exposure_rate} | ${s.hiddenInstructions} | ${s.parityIssues} |`);
  return [head, ...rows].join('\n');
}

export async function benchMain(args, io) {
  const [, sub, file] = args._;
  const print = (s) => io.stdout.write(s + '\n');
  if (sub === 'run') {
    if (!args.provider || !args.queries) throw new Error('usage: atto bench run --provider <exa|tavily|brave|jsonl> --queries <file.jsonl> [--out f] [--n 10] [--fetch] [--parity]');
    if (args.out && !existsSync(args.out)) writeFileSync(args.out, '');
    const recs = await runBench(args);
    print(scoreTable(scoreRecords(recs)));
    return 0;
  }
  if (sub === 'score') {
    if (!file) throw new Error('usage: atto bench score <results.jsonl> [--json]');
    const recs = readFileSync(file, 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l));
    const scores = scoreRecords(recs);
    print(args.json ? JSON.stringify(scores, null, 2) : scoreTable(scores));
    return 0;
  }
  throw new Error('usage: atto bench <run|score>');
}
