#!/usr/bin/env node
// MCP server entry point: `npx -y -p atto-verify atto-mcp`, or configure your agent to run `atto-mcp`.
import { runStdio } from '../src/mcp.js';
import { LocalList } from '../src/lists.js';

const lists = (process.env.ATTO_LISTS ?? '').split(',').filter(Boolean).map((p) => LocalList.fromFile(p));
runStdio({ lists, allowPrivate: process.env.ATTO_ALLOW_PRIVATE === '1' });
