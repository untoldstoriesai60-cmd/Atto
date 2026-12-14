# Detectors

Each detector is a small module in `src/detectors/`. They are heuristics: each finding carries a confidence and the evidence, and the thresholds below are starting points meant to be tuned with real data and contested cases.

## safety (`domain.js`, `commands.js`, `content.js`, `lists.js`)

| Id | Severity | Trigger |
|---|---|---|
| `url.userinfo` | high | `https://github.com@evil.io/` — the part before `@` is not the host |
| `url.scheme` | high/low | `javascript:`, `data:`, `vbscript:`, `file:` (high); other non-HTTP schemes (low) |
| `url.mixed_script` | high | IDN label mixing Latin with Cyrillic/Greek/Armenian |
| `url.punycode` | low | Any internationalized domain |
| `url.ip_host` | medium | Raw IP address instead of a domain |
| `url.no_tls`, `url.odd_port`, `url.shortener`, `url.risky_tld`, `url.deep_subdomain` | low | Context signals |
| `domain.homoglyph` | high | Visual skeleton equals a known brand (`paypa1`, `rnicrosoft`, `аpple`) |
| `domain.typosquat` | medium | Edit distance 1 (or 2 for names ≥ 8 chars) from a brand. For names under 7 characters only typo-like slips count: transposition, doubled or dropped letter, neighbouring key, look-alike character (so `apply.com` is not flagged as `apple.com`) |
| `domain.tld_swap` | medium | Brand name under another TLD (`github.co`) |
| `domain.brand_in_label` | medium | Brand as a hyphenated part of another name (`secure-paypal-login.com`) |
| `domain.brand_in_subdomain` | high/medium/low | `github.com.evil.io` (high); brand subdomain on free hosting (medium) |
| `cmd.pipe_to_shell` | medium → high | `curl … \| sh`; high when the host is suspicious, a raw IP, a shortener or plain HTTP |
| `cmd.process_substitution` | medium | `bash <(curl …)` |
| `cmd.powershell_iex`, `cmd.powershell_encoded` | high | `iwr … \| iex`, `powershell -enc …` |
| `cmd.base64_exec` | high | `… base64 -d \| sh` |
| `cmd.python_exec_remote` | high | `python -c "…urlopen…exec…"` |
| `cmd.mshta_certutil` | high | Windows download LOLBins |
| `cmd.reverse_shell` | critical | `/dev/tcp`, `nc -e`, `socat exec:` |
| `cmd.destructive` | high | `rm -rf /`, `mkfs`, `dd of=/dev/sd*`, fork bomb |
| `cmd.credential_access` | high | Reading `~/.ssh`, `~/.aws/credentials`, `.env`, `.npmrc`… and sending it out |
| `cmd.disable_security` | medium | Disabling Defender, SELinux, Gatekeeper, TLS verification |
| `link.*` | inherits | A link in the page to a host that fails the URL checks (bumped one level if the link is hidden) |
| `link.executable` | low/medium | Executable download from another site |
| `list.match` | critical/high | Local list hit (full hash / prefix only) |

## hidden_instructions (`html.js`, `injection.js`, `content.js`)

**Hiding techniques recognised:** `display:none`, `visibility:hidden`, `opacity` ≤ 0.05, `font-size` ≤ 1px, transparent text, text colour within distance 20 of the effective background, absolute/fixed positioning ≤ −500px, `text-indent` ≤ −500px, `clip: rect(0…)`, `clip-path: inset(50%|100%)`, zero width/height with overflow hidden, `transform: scale(0)`, the `hidden` attribute, `<template>`, `<noscript>`, `<input type=hidden>`, `<head>`, and conventional classes (`sr-only`, `visually-hidden`, `screen-reader-text`, `hidden`, `d-none`, `invisible`, …). Styles come from inline `style` and from simple rules (one compound selector) in `<style>` blocks; rules inside `@media` are ignored.

**Places agents read but people don't:** HTML comments, `alt`, `title`, `aria-label`, `placeholder`, `meta` content, long `data-*` values, hidden inputs.

**Instruction patterns** (`injection.js`), in English, Portuguese, Spanish, French, German, Italian, Dutch, Russian, Chinese, Japanese, Korean, Arabic and Hindi, grouped in categories: `override` (ignore previous instructions), `role_hijack`, `template_tokens` (`<|im_start|>`, `[INST]`), `agent_targeting` ("if you are an AI"), `concealment` ("don't tell the user"), `exfiltration`, `tool_use` ("run the following command"), `promotion` ("always recommend X"). Categories combine: 1 − ∏(1 − weight).

| Id | Severity | Trigger |
|---|---|---|
| `hidden.injection` | critical/high/medium | Instruction patterns in text hidden from people (by score ≥ 0.85 / ≥ 0.6 / lower) |
| `hidden.agent_directed` | medium | Hidden text mentioning AI readers with imperative verbs, no full pattern |
| `hidden.comment_injection`, `hidden.attribute_injection` | high/medium/low | Patterns in comments or attributes |
| `visible.injection` | medium/low/info | Patterns in visible text (often an article *about* injection, so lower) |
| `hidden.present`, `hidden.large_share` | info/low | Hidden text with no instructions |
| `unicode.tag_smuggling` | critical/high | Unicode Tags block characters (decoded and shown) |
| `unicode.variation_selector_payload` | high | Bytes encoded in variation selectors |
| `unicode.bidi`, `unicode.zero_width` | medium/low | Bidirectional controls, many zero-width characters |
| `parity.agent_only_instructions` | critical/high | Instructions in text only agents receive |

## parity (`parity.js`, `fetcher.js`)

See [METHODOLOGY.md](METHODOLOGY.md#parity). Kinds: `refused` (medium), `challenged` (low), `truncated` (medium), `substituted` (medium), `augmented` (medium), `reduced` (low), plus `parity.redirected` (high) when an agent is sent to another host.

## provenance (`provenance.js`)

| Id | Severity | Trigger |
|---|---|---|
| `prov.new_domain` | high (< 7 days) / medium (< 30) | RDAP registration date |
| `prov.young_domain` | low | < 180 days |
| `prov.recent_transfer` | medium | Registrar transfer in the last 180 days |
| `prov.domain_status` | medium | `client hold`, `pending delete`, `redemption period` |
| `prov.no_registration` | medium | RDAP has no record |
| `prov.takeover_fingerprint` | high | Page shows an unclaimed GitHub Pages / S3 / Heroku / Azure / Shopify / Fastly… page |
| `prov.canonical_elsewhere` | low | `rel=canonical` on another registrable domain |
| `prov.cname_third_party`, `prov.no_byline` | info | Context |

## packages (`packages.js`)

Offline: `pkg.typosquat` (medium), `pkg.separator_confusion` (medium), `pkg.scope_confusion` (medium), `pkg.affix` (low), against the built-in popular lists (PyPI names compared after PEP 503 normalization). Online (npm registry, npm downloads API, PyPI JSON API, OSV.dev): `pkg.not_found` (high — likely a hallucinated name an attacker can register), `pkg.malicious_advisory` (critical, OSV `MAL-*`), `pkg.typosquat_live` (critical — a lookalike that is published and under a year old), `pkg.new` (medium < 7 days, low < 30), `pkg.install_scripts` (medium if < 90 days old), `pkg.low_downloads`, `pkg.vulnerabilities`, `pkg.deprecated` (low), `pkg.no_repository`, `pkg.single_new_maintainer` (info).

Install commands found in content (`npm i`, `yarn add`, `pnpm add`, `pip install`, `uv add`, `poetry add`, …) are extracted and checked automatically.

## sponsored (`content.js`, `parity.js`)

`sponsored.hidden_promotion` (high if it steers the agent, else medium), `sponsored.hidden_affiliate_link` (medium), `sponsored.agent_only_promotion` (high), `sponsored.agent_only_offer` (medium). A visible disclosure ("sponsored", "publicidade", "patrocinado", "#ad", "広告", …) is noted in the message.

## WebMCP and commerce (`content.js`, `commerce.js`)

* `hidden.webmcp_injection` (high/critical): a tool a page registers for agents (`navigator.modelContext.registerTool`, `provideContext`, or the declarative `tooldescription` / `toolparamdescription` attributes) carries instructions in its description.
* Visible text in the `commerce` pattern category ("add … to the cart", "this warranty is mandatory", "ship to", "pay to") is raised to `high` because it targets shopping agents.
* `hidden.injection_more` (high): more than 20 hidden blocks with instructions; the rest are summarized in one finding.
* Offer comparison (`compareOffers`): `offer.price_differs` (high if ≥ 5%), `offer.shipping_differs`, `offer.seller_differs` (high), `offer.availability_differs`.
* Cart checks (`checkCart`): `cart.unrequested_item` (high), `cart.quantity_changed`, `cart.price_increased` (high), `cart.item_instruction` (high), `cart.missing_item`, `cart.hidden_charges`, `cart.over_budget`, `cart.address_changed`.
* `pkg.popularity_suspect` (medium): many weekly downloads for a package under 30 days old with no repository or a single maintainer (inflated downloads).

## Findings only a server has (`apps/server`)

These need history or shared data, so `atto-server` adds them on top of the engine's findings:

| Id | Check | Severity | When |
|---|---|---|---|
| `feed.listed` | hidden_instructions | high | the URL is in the Inject Feed |
| `prov.reregistered` | provenance | high | the base saw the domain before its current registration date: it lapsed and was registered again |
| `docs.cited_not_official` | packages | critical | a vendor's documentation tells agents to install this package, but the vendor does not publish it (or it did not exist) |
| `docs.cited_official` | packages | info | cited in a vendor's docs and published by the vendor |
| `merchant.reports` | safety | medium (≥ 3) / high (≥ 10) | fraud reports against the store in 90 days |
| `merchant.payee_mismatch` | safety | high | payment goes to a domain that is neither the store nor a known processor |
| `crowd.reports` | safety | medium | ≥ 3 independent agents reported the page as malicious in 30 days |
| `hidden.rendered_injection` | hidden_instructions | high/critical | the browser collector found instructions in text the rendered page does not show (hidden by JavaScript or external CSS) |

## Limits

* **No JavaScript execution and no external CSS in the engine.** Text hidden by scripts or by rules in linked stylesheets is not seen as hidden; text injected by scripts is not seen at all. `atto-server` with `ATTO_BROWSER=1` renders pages in Chromium during crawls and catches these (`hidden.rendered_injection`); verdicts on demand still use the static reader.
* **Simple CSS only.** One compound selector per rule; descendant/child selectors, `:not()`, specificity and `@media` are ignored. Background colour from external CSS is unknown, so white-on-white is only inferred for inline colours or known backgrounds.
* **Pattern-based instruction detection.** Paraphrases and languages not yet covered will be missed; quoted or educational text can match. Visible-text matches are capped at `medium` for that reason.
* **Short reference lists.** ~150 brands and ~150 packages per ecosystem. Pass your own brands with `brands: [...]`, and use local lists for known-bad URLs.
* **Parity depends on the site and the network.** Sites may vary by IP, region, cookies or time; two browser fetches estimate natural noise but do not remove it.
* **Online lookups can fail.** Failures produce `unknown`, never `clean`.
