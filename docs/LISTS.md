# Local verdict lists

A local list lets a client check links against known verdicts without sending them anywhere. Load lists with `--list file.json` (CLI, server), `ATTO_LISTS=a.json,b.json` (MCP), or `LocalList.fromFile()` (library).

## Format

```json
{
  "name": "my-org-blocklist",
  "version": 1,
  "entries": [
    { "domain": "phish.example", "verdict": "malicious", "threat": "phishing", "note": "reported 2026-12-01" },
    { "expression": "evil.example/download/", "verdict": "malicious", "threat": "malware" },
    { "hash": "3f0a…64 hex chars…", "verdict": "malicious", "threat": "malware" },
    { "prefix": "3f0a9c12", "verdict": "suspicious", "threat": "unknown" }
  ],
  "allow": ["intranet.mycompany.com"]
}
```

* `domain` matches the domain and all its subdomains.
* `expression` is hashed on load; `hash` is the SHA-256 of an expression; `prefix` is its first 8 hex characters (4 bytes). Distributing hashes or prefixes instead of expressions keeps the list from being a browsable index of bad URLs.
* `allow` entries skip all checks for those domains.
* `verdict`: `malicious` (→ critical, or high for prefix-only matches), `suspicious` (→ medium).

## Expressions

Like Google Safe Browsing, a URL is canonicalized (lowercase host, fragment removed, `.`/`..` resolved, repeated percent-unescaping, minimal re-escaping) and expanded into host-suffix × path-prefix expressions:

```
$ atto hash 'http://a.b.c/1/2.html?param=1'
…  a.b.c/1/2.html?param=1
…  a.b.c/1/2.html
…  a.b.c/
…  a.b.c/1/
…  b.c/1/2.html?param=1
…
```

An entry for `b.c/` therefore matches every URL on `b.c` and its subdomains; an entry for `a.b.c/1/` matches that directory.

With prefix-only lists, a match means "possibly listed". A hosted service can confirm by returning the full hashes for that prefix, so the client never reveals the full URL; `AttoClient` will gain this call when such a service exists.
