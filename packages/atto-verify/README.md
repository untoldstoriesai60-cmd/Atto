# atto-verify

**Verify what AI agents read.** Atto tells an agent, for a link, page, domain or package, whether it can trust what it received: is it safe, is it the same page a person sees, does it hide instructions, who is behind it, is the package real, is it paid content without a label.

> *Atto* is the metric prefix for 10⁻¹⁸: it finds the tiny detail nobody sees, like the instruction hidden in a page.

The open engine of [Atto](https://github.com/untoldstoriesai60-cmd/Atto): detectors, CLI, MCP server and SDK. Apache-2.0, no runtime dependencies, works offline. The full platform (verdict API with decisions, Inject Feed, Docs, Contact, Merchant, Ledger, Index) is [`atto-server`](https://github.com/untoldstoriesai60-cmd/Atto/tree/main/apps/server), also open source.

[Verdict schema](https://github.com/untoldstoriesai60-cmd/Atto/blob/main/docs/VERDICT.md) · [Detectors](https://github.com/untoldstoriesai60-cmd/Atto/blob/main/docs/DETECTORS.md) · [API](https://github.com/untoldstoriesai60-cmd/Atto/blob/main/docs/API.md) · [Local lists](https://github.com/untoldstoriesai60-cmd/Atto/blob/main/docs/LISTS.md)

```
$ atto check https://github.com.evil.io/login
MALICIOUS  risk 64/100  confidence 0.85  https://github.com.evil.io/login
Host starts with github.com but the real domain is evil.io

$ atto pkg npm:lodahs
MALICIOUS  risk 91/100  confidence 0.95  npm:lodahs
  [critical] Reported as malicious (MAL-2025-25502)
  [medium]   "lodahs" is one typo away from the popular "lodash"
```

## Why

Agents search, read, install packages, run commands and buy things, and nothing on the way checks what they receive. In November 2026 all 8 search services tested by the WebSec benchmark returned malicious content to agents, and the Parallax study found that 17.7% to 27.8% of large sites treat declared agents differently from people. The search service cannot vouch for itself, the model cannot see what was hidden, and the site often does not know what its own CDN serves to agents. Atto is the independent check in the middle.

## What it checks

Every verdict answers six questions, each with a status, a confidence and the evidence behind it:

| Check | Question | Examples of what it finds |
|---|---|---|
| `safety` | Is it safe? | lookalike and homoglyph domains, `brand.com.evil.io`, `user@host` tricks, raw IPs, pipe-to-shell installers, encoded PowerShell, reverse shells, credential theft, known-bad lists |
| `parity` | Does the agent get the same page a person gets? | refusal (403) only for agents, cut-down pages, substituted or added text, redirects elsewhere |
| `hidden_instructions` | Is there text meant for the agent and hidden from people? | `display:none`, off-screen, zero-size, white-on-white, `sr-only`, `<noscript>`, comments, `alt`/`aria-label`, Unicode tag smuggling, bidi controls; instructions in 10+ languages |
| `provenance` | Who is behind it, and since when? | domain age and transfers (RDAP), registry holds, subdomain-takeover fingerprints, canonical pointing elsewhere |
| `packages` | Is the package real and what it claims? | typosquats, separator/scope confusion, hallucinated names that do not exist, brand-new packages, install scripts, OSV advisories including `MAL-*` malicious-package reports |
| `sponsored` | Is it paid content shown to agents without a label? | promotion hidden from people, hidden affiliate links, offers served only to agents |

Verdicts are `clean`, `suspicious`, `malicious` or `unknown`, with a 0–100 risk score. "Clean" means *these detectors found nothing*, not a guarantee.

## Install

Requires Node.js 18.17 or newer. No runtime dependencies.

```bash
npm install -g atto-verify        # or run without installing: npx -p atto-verify atto …
```

## Use it

### Command line

```bash
atto check <url>                     # offline, ~1 ms: lookalikes, URL tricks, local lists
atto check <url> --fetch             # also read the page: hidden instructions, commands, links, promotion
atto check <url> --fetch --parity    # also compare agent vs browser views
atto check <url> --online            # also domain registration data (RDAP)
atto scan page.html --url https://…  # content you already have (HTML, markdown, text; - for stdin)
atto pkg npm:left-pad                # registry + OSV lookups (add --offline to skip)
atto parity <url> --agents claude-user,chatgpt-user
atto fetch <url>                     # visible text only, hidden parts removed; malicious pages withheld
atto filter results.json             # drop/flag search results
atto serve --port 8787               # local verdict API
atto mcp                             # MCP server on stdio
```

Exit codes: `0` clean or unknown, `1` suspicious, `2` malicious, `3` error, so `atto` works as a CI gate (for example on READMEs, docs or `npm install` lines in a PR).

### MCP server (Claude Code, Cursor, Codex, any MCP client)

```bash
claude mcp add atto -- npx -y -p atto-verify atto-mcp   
```

```json
{ "mcpServers": { "atto": { "command": "npx", "args": ["-y", "-p", "atto-verify", "atto-mcp"] } } }
```

Tools: `atto_check_url`, `atto_safe_fetch`, `atto_scan_content`, `atto_check_package`, `atto_filter_results`, `atto_check_contact`, `atto_check_merchant`.

Set `ATTO_API_URL` (and `ATTO_API_KEY`) to have the tools ask an `atto-server` or Atto Cloud for signed decisions that use its accumulated base. `ATTO_SHARE_SIGNALS=1` sends anonymous signals (URL hash + finding ids) to that server.

### Library (SDK)

```js
import { checkUrl, verifyUrl, scanContent, checkPackage, safeFetch, filterResults } from 'atto-verify';

checkUrl('https://paypa1.com/login').verdict;                       // 'malicious' (sync, offline)
const v = await verifyUrl('https://example.com/docs', { parity: true });
const r = await filterResults(searchResults, { drop: 'malicious' }); // before results enter the context
const p = await checkPackage('pypi:reqeusts', { online: true });
const page = await safeFetch('https://example.com');                 // { verdict, text, withheld, removed }
```

### HTTP API

`atto serve` is a minimal local API that exposes `/v1/check`, `/v1/verify`, `/v1/parity`, `/v1/package`, `/v1/fetch`, `/v1/filter`, `/v1/hash`. Any language can call it; `atto-verify/client` is a ready JS client. For decisions, receipts and the products, run `atto-server`.

## Where it sits

```
 agent ──search──► search API ──results──► [ atto filter ] ──► model context
   │                                             ▲
   ├──open link──► [ atto check / safe_fetch ] ──┘
   └──install────► [ atto pkg ] ──► npm / pip
```

## Privacy

Offline checks (`checkUrl`, `scanContent`, offline `checkPackage`) send nothing anywhere. Fetching a page contacts that page's site. `--online` contacts the npm/PyPI registries, OSV.dev and the domain's RDAP registry. Local lists use hashed URL expressions in the Safe Browsing style, so a list can be distributed and checked without revealing what you look up ([docs/LISTS.md](https://github.com/untoldstoriesai60-cmd/Atto/blob/main/docs/LISTS.md)). The server refuses private and loopback addresses unless `--allow-private` is given.

## Limits

Atto's detectors are heuristics, and they say so: every finding carries a confidence and the evidence. Known limits are listed in [docs/DETECTORS.md](https://github.com/untoldstoriesai60-cmd/Atto/blob/main/docs/DETECTORS.md#limits). Most importantly: the HTML reader does not run JavaScript or load external stylesheets, parity needs network access to the site, and the built-in brand and package lists are short. If a verdict is wrong, please [report it](https://github.com/untoldstoriesai60-cmd/Atto/issues/new?template=false_positive.md): the contest process is part of the product.

## Contributing

New languages for the injection patterns, new hiding techniques, brands, packages and false-positive fixtures are the most useful contributions. See [CONTRIBUTING.md](https://github.com/untoldstoriesai60-cmd/Atto/blob/main/CONTRIBUTING.md).

## License

[Apache License 2.0](LICENSE).
