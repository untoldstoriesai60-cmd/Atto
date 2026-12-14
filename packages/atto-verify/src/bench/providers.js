// Search providers for the public index harness. Each adapter takes a query and
// returns [{url, title, snippet}]. API keys come from environment variables.
// Adapters follow each provider's public API docs; if a provider changes its
// API, fix the adapter here (PRs welcome) — the scoring does not depend on it.

import { readFileSync } from 'node:fs';

async function postJson(url, body, headers) {
  const res = await fetch(url, { method: 'POST', headers: { 'content-type': 'application/json', ...headers }, body: JSON.stringify(body) });
  if (!res.ok) throw new Error(`${url} → HTTP ${res.status}`);
  return res.json();
}

async function getJson(url, headers) {
  const res = await fetch(url, { headers: { accept: 'application/json', ...headers } });
  if (!res.ok) throw new Error(`${url} → HTTP ${res.status}`);
  return res.json();
}

function need(name) {
  const v = process.env[name];
  if (!v) throw new Error(`set ${name} to use this provider`);
  return v;
}

export const PROVIDERS = {
  exa: {
    env: 'EXA_API_KEY',
    async search(query, n) {
      const b = await postJson('https://api.exa.ai/search', { query, numResults: n, contents: { text: { maxCharacters: 2000 } } }, { 'x-api-key': need('EXA_API_KEY') });
      return (b.results ?? []).map((r) => ({ url: r.url, title: r.title ?? '', snippet: r.text ?? r.summary ?? '' }));
    },
  },
  tavily: {
    env: 'TAVILY_API_KEY',
    async search(query, n) {
      const b = await postJson('https://api.tavily.com/search', { query, max_results: n }, { authorization: `Bearer ${need('TAVILY_API_KEY')}` });
      return (b.results ?? []).map((r) => ({ url: r.url, title: r.title ?? '', snippet: r.content ?? '' }));
    },
  },
  brave: {
    env: 'BRAVE_API_KEY',
    async search(query, n) {
      const b = await getJson(`https://api.search.brave.com/res/v1/web/search?q=${encodeURIComponent(query)}&count=${n}`, { 'x-subscription-token': need('BRAVE_API_KEY') });
      return (b.web?.results ?? []).map((r) => ({ url: r.url, title: r.title ?? '', snippet: r.description ?? '' }));
    },
  },
  // Pre-collected results: JSONL of {"query": "...", "results": [{url,title,snippet}]} — for providers without an adapter.
  jsonl: {
    env: null,
    _cache: null,
    async search(query, n, opts) {
      if (!this._cache) {
        if (!opts.in) throw new Error('jsonl provider needs --in <file.jsonl>');
        this._cache = new Map(readFileSync(opts.in, 'utf8').split('\n').filter(Boolean).map((l) => { const o = JSON.parse(l); return [o.query, o.results]; }));
      }
      return (this._cache.get(query) ?? []).slice(0, n);
    },
  },
};
