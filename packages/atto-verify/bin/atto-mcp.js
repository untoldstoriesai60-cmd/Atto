#!/usr/bin/env node
// Atto Open MCP server. Run with `npx -y -p atto-verify atto-mcp`, or `atto mcp`.
// Environment:
//   ATTO_API_URL / ATTO_API_KEY  consult an Atto API (self-hosted atto-server or Atto Cloud) for decisions,
//                                parity, history, Contact and Merchant
//   ATTO_SHARE_SIGNALS=1         opt in to sending anonymous signals (URL hash + finding ids)
//   ATTO_LISTS=a.json,b.json     local verdict lists
//   ATTO_ALLOW_PRIVATE=1         allow fetching private addresses
import { runStdio, configFromEnv } from '../src/mcp.js';
import { LocalList } from '../src/lists.js';

const lists = (process.env.ATTO_LISTS ?? '').split(',').filter(Boolean).map((p) => LocalList.fromFile(p));
runStdio(configFromEnv(process.env, { lists }));
