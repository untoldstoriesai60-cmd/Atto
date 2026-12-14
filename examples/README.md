# Examples

| File | Shows |
|---|---|
| `mcp-config.json` | Adding Atto as an MCP server to Claude Desktop / Cursor / any MCP client |
| `filter-search-results.js` | Putting Atto between a search API and the model |
| `agent-guard.js` | Guarding an agent's tool calls: open link, install package |
| `python_client.py` | Calling `atto serve` from Python (standard library only) |
| `github-action.yml` | Failing a PR that adds hidden instructions or risky install commands to docs |

Claude Code: `claude mcp add atto -- node /absolute/path/to/ATTO/bin/atto-mcp.js`
