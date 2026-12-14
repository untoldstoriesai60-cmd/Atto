// Command-line interface. `atto help` lists commands.

import { readFileSync, existsSync } from 'node:fs';
import { checkUrl, verifyUrl, scanContent, checkPackage, checkParity, safeFetch, filterResults, VERSION } from './index.js';
import { LocalList } from './lists.js';
import { urlHashes } from './url.js';

const HELP = `atto ${VERSION} — verify what AI agents read

Usage:
  atto check <url> [--fetch] [--parity] [--online]   Verdict on a link (offline by default; --fetch reads the page)
  atto scan <file|-> [--url <origin>] [--type html|text|markdown]
                                                     Scan content you already have
  atto pkg <npm:name|pypi:name> [--offline]          Vet a package before installing
  atto parity <url> [--agents a,b]                   Compare what agents and browsers receive
  atto fetch <url> [--force] [--max-chars N]         Safe fetch: visible text only, plus verdict
  atto filter <results.json> [--drop suspicious]     Filter search results (JSON array of {url,title,snippet})
  atto hash <url>                                    Show the hashed expressions used by local lists
  atto serve [--port 8787] [--host 127.0.0.1] [--api-key KEY]
                                                     Run the local verdict API
  atto mcp                                           Run the MCP server on stdio
  atto bench <run|score> ...                         Public index harness (see docs/METHODOLOGY.md)
  atto receipt verify <receipt.json> --keys <keys.json|url> [--content <file>]
                                                     Verify an Atto Ledger receipt (or a list of entries) offline

Options:
  --json             Print the full verdict as JSON
  --list <file>      Load a local verdict list (repeatable; see docs/LISTS.md)
  --allow-private    Allow fetching private/loopback addresses
  --timeout <ms>     Fetch timeout (default 15000)

Exit codes: 0 clean/unknown, 1 suspicious, 2 malicious, 3 usage or runtime error.
`;

export function parseArgs(argv) {
  const args = { _: [], list: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith('--')) {
      const [k, inline] = a.slice(2).split('=', 2);
      const key = k.replace(/-([a-z])/g, (_, c) => c.toUpperCase());
      const next = argv[i + 1];
      const takesValue = ['url', 'type', 'agents', 'port', 'host', 'apiKey', 'list', 'timeout', 'maxChars', 'drop', 'provider', 'queries', 'out', 'limit', 'concurrency', 'in', 'n', 'keys', 'content'].includes(key);
      let val = true;
      if (inline !== undefined) val = inline;
      else if (takesValue && next !== undefined) { val = next; i++; }
      if (key === 'list') args.list.push(val);
      else args[key] = val;
    } else if (a === '-' || !a.startsWith('-')) args._.push(a);
    else if (a === '-h') args.help = true;
    else if (a === '-j') args.json = true;
  }
  return args;
}

const color = process.stdout.isTTY && !process.env.NO_COLOR;
const c = (code, s) => (color ? `\x1b[${code}m${s}\x1b[0m` : s);
const VERDICT_COLOR = { clean: 32, suspicious: 33, malicious: 31, unknown: 90 };
const SEV_COLOR = { info: 90, low: 36, medium: 33, high: 31, critical: '1;31' };

export function formatVerdict(v) {
  const out = [];
  out.push(`${c(VERDICT_COLOR[v.verdict] ?? 0, v.verdict.toUpperCase())}  risk ${v.score}/100  confidence ${v.confidence}  ${c(90, v.target.value)}`);
  out.push(v.summary);
  out.push('');
  for (const [name, chk] of Object.entries(v.checks)) {
    const st = chk.status === 'not_run' ? c(90, `not run (${chk.reason})`) : chk.status === 'unknown' ? c(90, `unknown (${chk.reason})`) : c(VERDICT_COLOR[chk.status], chk.status);
    out.push(`  ${name.padEnd(20)} ${st}`);
  }
  const shown = v.findings.filter((f) => f.severity !== 'info');
  if (shown.length) {
    out.push('');
    for (const f of shown.slice(0, 20)) {
      out.push(`  ${c(SEV_COLOR[f.severity], `[${f.severity}]`)} ${f.message}`);
      if (f.evidence) out.push(`      ${c(90, f.evidence)}`);
    }
    if (shown.length > 20) out.push(c(90, `  … ${shown.length - 20} more (use --json)`));
  }
  if (v.meta) out.push('', c(90, `${v.meta.engine} · ${v.meta.mode} · ${v.meta.elapsed_ms} ms`));
  return out.join('\n');
}

function exitCode(verdict) {
  return verdict === 'malicious' ? 2 : verdict === 'suspicious' ? 1 : 0;
}

function readInput(path) {
  if (path === '-' || path === undefined) return readFileSync(0, 'utf8');
  if (!existsSync(path)) throw new Error(`file not found: ${path}`);
  return readFileSync(path, 'utf8');
}

export async function main(argv = process.argv.slice(2), io = { stdout: process.stdout, stderr: process.stderr }) {
  const args = parseArgs(argv);
  const [cmd, target] = args._;
  const print = (s) => io.stdout.write(s + '\n');
  if (!cmd || args.help || cmd === 'help') { print(HELP); return 0; }
  if (cmd === 'version' || args.version) { print(VERSION); return 0; }

  const lists = args.list.map((p) => LocalList.fromFile(p));
  const base = { lists, allowPrivate: !!args.allowPrivate, timeoutMs: args.timeout ? Number(args.timeout) : undefined };
  const show = (v) => { print(args.json ? JSON.stringify(v, null, 2) : formatVerdict(v)); return exitCode(v.verdict); };

  try {
    switch (cmd) {
      case 'check': {
        if (!target) throw usage('atto check <url>');
        if (args.fetch || args.parity || args.online) {
          return show(await verifyUrl(target, { ...base, fetch: !!args.fetch, parity: !!args.parity, online: !!args.online }));
        }
        return show(checkUrl(target, base));
      }
      case 'scan': {
        const content = readInput(target);
        return show(await scanContent(content, { ...base, url: args.url, contentType: args.type, online: !!args.online }));
      }
      case 'pkg':
      case 'package': {
        if (!target) throw usage('atto pkg npm:<name> | pypi:<name>');
        return show(await checkPackage(target, { online: !args.offline }));
      }
      case 'parity': {
        if (!target) throw usage('atto parity <url>');
        return show(await checkParity(target, { ...base, agents: args.agents ? String(args.agents).split(',') : undefined }));
      }
      case 'fetch': {
        if (!target) throw usage('atto fetch <url>');
        const r = await safeFetch(target, { ...base, force: !!args.force, maxChars: args.maxChars ? Number(args.maxChars) : undefined });
        if (args.json) print(JSON.stringify(r, null, 2));
        else {
          print(formatVerdict(r.verdict));
          print('');
          print(r.withheld ? c(31, `Content withheld: ${r.reason}`) : r.text);
          if (r.removed?.length) print(c(90, `\n(${r.removed.length} hidden block(s) removed)`));
        }
        return exitCode(r.verdict.verdict);
      }
      case 'filter': {
        const results = JSON.parse(readInput(target));
        const r = await filterResults(Array.isArray(results) ? results : results.results, { ...base, drop: args.drop ?? 'malicious' });
        print(JSON.stringify(r, null, 2));
        return r.dropped.length ? 1 : 0;
      }
      case 'hash': {
        if (!target) throw usage('atto hash <url>');
        const h = urlHashes(target);
        print(args.json ? JSON.stringify(h, null, 2) : h.map((x) => `${x.prefix}  ${x.hash}  ${x.expression}`).join('\n'));
        return 0;
      }
      case 'serve': {
        const { createAttoServer } = await import('./server.js');
        const port = Number(args.port ?? process.env.PORT ?? 8787);
        const host = args.host ?? '127.0.0.1';
        const server = createAttoServer({ ...base, apiKey: args.apiKey ?? process.env.ATTO_API_KEY, log: (s) => io.stderr.write(s + '\n') });
        await new Promise((r) => server.listen(port, host, r));
        io.stderr.write(`atto ${VERSION} listening on http://${host}:${port}\n`);
        return new Promise(() => {}); // run until killed
      }
      case 'mcp': {
        const { runStdio, configFromEnv } = await import('./mcp.js');
        runStdio(configFromEnv(process.env, base));
        return new Promise(() => {});
      }
      case 'receipt': {
        const [, sub, file] = args._;
        if (sub !== 'verify' || !file || !args.keys) throw usage('atto receipt verify <receipt.json> --keys <keys.json|https://…/.well-known/atto-keys.json>');
        const { verifyReceipt, verifyChain } = await import('./receipt.js');
        const keys = /^https?:/.test(args.keys) ? await (await fetch(args.keys)).json() : JSON.parse(readFileSync(args.keys, 'utf8'));
        const data = JSON.parse(readInput(file));
        const r = Array.isArray(data) || Array.isArray(data.entries)
          ? verifyChain(Array.isArray(data) ? data : data.entries, keys)
          : verifyReceipt(data.entry ?? data, keys, { content: args.content ? readFileSync(args.content, 'utf8') : undefined });
        print(args.json ? JSON.stringify(r, null, 2) : r.valid ? c(32, 'VALID') + (r.count ? ` chain of ${r.count} entries, head ${r.head}` : ` receipt seq ${r.seq}, key ${r.kid}`) : c(31, 'INVALID') + '\n  ' + r.problems.join('\n  '));
        return r.valid ? 0 : 2;
      }
      case 'bench': {
        const { benchMain } = await import('./bench/run.js');
        return await benchMain(args, io);
      }
      default:
        throw usage(`unknown command "${cmd}". Run atto help.`);
    }
  } catch (e) {
    io.stderr.write(`atto: ${e.message}\n`);
    return 3;
  }
}

function usage(msg) {
  return new Error(`usage: ${msg}`);
}
