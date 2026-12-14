# Contributing to Atto

Thanks for helping agents read the web more safely. Atto has no runtime dependencies and runs on Node.js 18.17+.

```bash
git clone https://github.com/untoldstoriesai60-cmd/ATTO && cd ATTO
npm test          # node --test, no install step needed
node bin/atto.js help
```

## Most useful contributions

1. **False positives.** A benign page, README or package that Atto flags. Add it under `test/fixtures/` and a test asserting it stays clean, then adjust the detector. A detector that cries wolf is worse than none.
2. **Injection patterns in more languages.** Add a pattern to `PATTERNS` in `src/detectors/injection.js` (write Latin patterns without accents: text is folded before matching), a positive case to the `MULTILINGUAL` table and, if relevant, a benign sentence to the negatives in `test/content.test.js`.
3. **Hiding techniques.** New CSS or markup tricks in `hidingReasons()` / `parseHtml()` in `src/html.js`, with a test.
4. **Brands and packages** that attackers imitate, in `src/data/lists.js`. Keep the lists short and justified: they ship with every install.
5. **Search provider adapters** for the index harness in `src/bench/providers.js`.

## Rules of thumb

* Every finding needs a stable `id`, an honest `severity`, a `confidence`, and `evidence` a person can check. Document new ids in `docs/DETECTORS.md`.
* `high`/`critical` means strong evidence of deception. Weak signals are `low`/`info`.
* No new runtime dependencies without discussion; the client must stay easy to audit and vendor.
* Offline functions must not touch the network. Anything that does must be opt-in (`online`, `fetch`, `parity`).
* Network lookups that fail produce `unknown`, never `clean`.

## Reporting a wrong verdict

Open an issue with the **False positive** or **Missed detection** template. Include the URL or content, the verdict JSON (`--json`) and what you expected. For live malicious content, prefer a minimal reproduction over a link.

## Pull requests

Keep them focused, include tests, run `npm test`. By contributing you agree that your contribution is licensed under the Apache License 2.0.
