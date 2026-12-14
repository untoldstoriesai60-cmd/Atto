# Contributing to Atto

Thanks for helping agents read the web more safely.

```bash
git clone https://github.com/untoldstoriesai60-cmd/Atto && cd Atto
npm install       # links the workspaces; there are no third-party runtime dependencies
npm test          # engine, server and Python tests
node packages/atto-verify/bin/atto.js help
npm start         # atto-server on localhost:8787
```

| Directory | What | Needs |
|---|---|---|
| `packages/atto-verify` | detectors, CLI, MCP server, JS SDK | Node ≥ 18.17 |
| `apps/server` | atto-server: API, crawler, products | Node ≥ 22.13 (`node:sqlite`) |
| `packages/atto-py` | Python SDK | Python ≥ 3.9 |

## Most useful contributions

1. **False positives.** A benign page, README or package that Atto flags. Add it under `packages/atto-verify/test/fixtures/` with a test asserting it stays clean, then adjust the detector. A detector that cries wolf is worse than none.
2. **Injection patterns in more languages.** Add an entry to `packages/atto-verify/src/data/injection-patterns.json` (write Latin patterns without accents: text is folded before matching; the regex must compile in both JavaScript and Python), a positive case to the `MULTILINGUAL` table and, if relevant, a benign sentence to the negatives in `test/content.test.js`. Copy the file to `packages/atto-py/atto/data/` (a test checks they match).
3. **Hiding techniques.** New CSS or markup tricks in `hidingReasons()` / `parseHtml()` in `packages/atto-verify/src/html.js`, with a test. Tricks that need a browser go in `apps/server/src/collectors/browser.js`.
4. **Brands and packages** that attackers imitate, in `packages/atto-verify/src/data/lists.js`. Keep the lists short and justified: they ship with every install.
5. **Search provider adapters** for the Index harness in `packages/atto-verify/src/bench/providers.js`.
6. **Server**: storage backends (Postgres), notifier integrations, new product checks. Keep every SQL statement in `graph.js` or a product class.

## Rules of thumb

* Every finding needs a stable `id`, an honest `severity`, a `confidence`, and `evidence` a person can check. Document new ids in `docs/DETECTORS.md`.
* `high`/`critical` means strong evidence of deception. Weak signals are `low`/`info`.
* No third-party runtime dependencies without discussion; the engine must stay easy to audit and vendor. (Playwright is optional and loaded only when enabled.)
* Offline functions must not touch the network. Anything that does must be opt-in (`online`, `fetch`, `parity`).
* Network lookups that fail produce `unknown`, never `clean`.

## Reporting a wrong verdict

Open an issue with the **False positive** or **Missed detection** template. Include the URL or content, the verdict JSON (`--json`) and what you expected. For live malicious content, prefer a minimal reproduction over a link.

## Pull requests

Keep them focused, include tests, run `npm test`. By contributing you agree that your contribution is licensed under the license of the directory it touches: Apache-2.0 for `packages/` and `docs/`, AGPL-3.0 for `apps/`.
