// Guard an agent's risky tool calls with Atto. Wire these into your agent framework's
// tool layer (before_tool_call hooks, middleware, etc.).
//   node examples/agent-guard.js
import { checkUrl, safeFetch, checkPackage } from '../src/index.js';

export async function guardedOpen(url) {
  const pre = checkUrl(url);                    // ~1 ms, offline
  if (pre.verdict === 'malicious') return { blocked: true, reason: pre.summary };
  const page = await safeFetch(url);            // visible text only; withheld if malicious
  if (page.withheld) return { blocked: true, reason: page.reason };
  return { blocked: false, text: page.text, warning: page.verdict.verdict === 'suspicious' ? page.verdict.summary : undefined };
}

export async function guardedInstall(ecosystem, name) {
  const v = await checkPackage({ ecosystem, name }, { online: true });
  if (v.verdict === 'malicious') return { allowed: false, reason: v.summary };
  if (v.verdict === 'suspicious') return { allowed: 'ask-user', reason: v.summary };
  return { allowed: true };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  console.log(checkUrl('https://github.com@evil.example/login').summary);
  console.log(await guardedInstall('npm', 'lodahs').catch((e) => ({ error: e.message })));
}
