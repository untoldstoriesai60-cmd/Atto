# Examples

| File | Shows |
|---|---|
| `mcp-config.json` | Adding Atto as an MCP server to Claude Desktop / Cursor / any MCP client |
| `filter-search-results.js` | Putting Atto between a search API and the model |
| `agent-guard.js` | Guarding an agent's tool calls: open link, install package |
| `python_client.py` | Calling an Atto API from Python with the standard library (see `packages/atto-py` for the SDK) |
| `verdict-guard.js` | Asking `atto-server` for a decision before each action, with Ledger receipts |
| `github-action.yml` | Failing a PR that adds hidden instructions or risky install commands to docs |

Claude Code: `claude mcp add atto -- npx -y -p atto-verify atto-mcp` (from a clone: `node /absolute/path/to/Atto/packages/atto-verify/bin/atto-mcp.js`)

The JS examples import `atto-verify`; from a clone, run `npm install` at the root first.
