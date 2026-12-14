#!/usr/bin/env node
// atto-server: run the full Atto platform.
//
//   atto-server start                       API + background crawler
//   atto-server worker                      crawler only
//   atto-server keys create --name x --plan pro
//   atto-server keys list
//   atto-server crawl <url...> | --file urls.txt
//   atto-server index import <edition> <bench.jsonl>
//   atto-server migrate                     create or upgrade the database

// node:sqlite prints an ExperimentalWarning on Node 22; keep the console clean.
const emit = process.emitWarning;
process.emitWarning = (w, ...a) => (String(w?.message ?? w).includes('SQLite') ? undefined : emit.call(process, w, ...a));

const { readFileSync } = await import('node:fs');
const { startServer, createContext, VERSION } = await import('../src/app.js');

const args = process.argv.slice(2);
const flags = {};
const pos = [];
for (let i = 0; i < args.length; i++) {
  if (args[i].startsWith('--')) {
    const [k, v] = args[i].slice(2).split('=');
    flags[k] = v ?? (args[i + 1] && !args[i + 1].startsWith('--') ? args[++i] : true);
  } else pos.push(args[i]);
}
const cmd = pos[0] ?? 'start';

const HELP = `atto-server ${VERSION}

  atto-server start                 API on $PORT (default 8787) + background crawler
  atto-server worker                background crawler only
  atto-server keys create --name <n> --plan <free|pro|enterprise>
  atto-server keys list
  atto-server crawl <url...> [--file urls.txt]   check now and keep re-checking
  atto-server index import <edition> <bench.jsonl>
  atto-server migrate

Configuration is by environment variable: see docs/SELF_HOSTING.md.`;

async function collectorDeps() {
  if (!['1', 'true'].includes(process.env.ATTO_BROWSER ?? '')) return {};
  const { BrowserCollector } = await import('../src/collectors/browser.js');
  return { collector: await new BrowserCollector().start() };
}

try {
  if (cmd === 'help' || flags.help) {
    console.log(HELP);
  } else if (cmd === 'start') {
    const s = await startServer({}, await collectorDeps());
    const { cfg } = s.ctx;
    console.log(`atto-server ${VERSION} listening on ${s.url}`);
    console.log(`  auth: ${cfg.auth}${cfg.auth === 'none' ? ' (open instance: set ATTO_AUTH=keys to require API keys)' : ''}`);
    console.log(`  data: ${cfg.dbPath}`);
    console.log(`  public key: ${s.url}/.well-known/atto-keys.json (kid ${s.ctx.signer.kid})`);
    console.log(`  crawler: ${cfg.worker ? `on, ${cfg.crawlConcurrency} at a time` : 'off'}${s.ctx.crawler.collector ? ', rendering with a browser' : ''}`);
    const stop = async () => { await s.close(); process.exit(0); };
    process.on('SIGINT', stop);
    process.on('SIGTERM', stop);
  } else if (cmd === 'worker') {
    const ctx = createContext({}, await collectorDeps());
    ctx.crawler.start();
    console.log(`atto-server worker: crawling (${ctx.cfg.crawlConcurrency} at a time)`);
    setInterval(() => {}, 1 << 30);
  } else if (cmd === 'keys') {
    const ctx = createContext();
    if (pos[1] === 'create') {
      const k = ctx.auth.createKey({ name: flags.name ?? '', plan: flags.plan ?? 'free', owner: flags.owner ?? null });
      console.log(JSON.stringify(k, null, 2));
      console.error('Store the key now: only its hash is kept.');
    } else {
      console.log(JSON.stringify(ctx.auth.listKeys(), null, 2));
    }
  } else if (cmd === 'crawl') {
    const ctx = createContext();
    const urls = [...pos.slice(1)];
    if (flags.file) urls.push(...readFileSync(flags.file, 'utf8').split('\n').map((s) => s.trim()).filter((s) => s && !s.startsWith('#')));
    const n = ctx.crawler.enqueue(urls, { priority: 1, reason: 'cli' });
    console.error(`queued ${n} URL(s)`);
    const results = await ctx.crawler.drain();
    for (const r of results) console.log(JSON.stringify(r));
  } else if (cmd === 'index' && pos[1] === 'import') {
    const ctx = createContext();
    const r = ctx.index.importEdition(pos[2], readFileSync(pos[3], 'utf8'));
    console.log(r.table);
  } else if (cmd === 'migrate') {
    const ctx = createContext();
    console.log(`database ready at ${ctx.cfg.dbPath}`);
  } else {
    console.error(HELP);
    process.exit(2);
  }
} catch (e) {
  console.error(`atto-server: ${e.message}`);
  process.exit(1);
}
