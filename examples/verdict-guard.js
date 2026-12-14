// Ask atto-server for a decision before each action an agent takes, and keep a
// signed receipt of it in the Ledger.
//
//   npm start &                      # atto-server on localhost:8787
//   node examples/verdict-guard.js

import { AttoClient } from 'atto-verify/client';

const atto = new AttoClient({ baseUrl: process.env.ATTO_API_URL ?? 'http://localhost:8787', apiKey: process.env.ATTO_API_KEY });

async function guard(request) {
  const d = await atto.verdict({ ...request, receipt: true, agent: 'example-agent' });
  const target = request.url ?? request.package;
  if (d.decision === 'block') return console.log(`BLOCK   ${request.action} ${target}: ${d.reasons.join('; ')}`);
  if (d.decision === 'confirm') return console.log(`CONFIRM ${request.action} ${target}: ask the user (${d.reasons.join('; ')})`);
  console.log(`${d.decision.toUpperCase().padEnd(7)} ${request.action} ${target}${d.read_mode === 'sanitized' ? ' (read the sanitized text only)' : ''}`);
}

await guard({ url: 'https://example.com', action: 'cite' });
await guard({ package: 'npm:lodahs', action: 'install' });
await guard({ url: 'https://github.com.evil.io/login', action: 'open' });
console.log('ledger:', await atto.ledgerVerify());
