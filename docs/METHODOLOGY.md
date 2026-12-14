# Public index methodology (draft 0.1)

The Atto index is a recurring, independent ranking of how safe and faithful the content is that each AI search service and agent platform hands to agents. The Cloud Security Alliance asked buyers to require "independent and repeatable measurement" from search services; this document is how Atto proposes to do it, in the open, so anyone can rerun it and contest it.

## Principles

1. **Repeatable.** The query set, the harness (`atto bench`), the detector versions and the raw per-result records are published with each edition. Anyone with API keys can reproduce the numbers.
2. **Neutral.** Atto does not sell search, ads or a competing firewall. Providers are measured with the same queries, at the same time, with the same detector version.
3. **Contestable.** Providers and sites can contest a result (see "Contest process"). Corrections are published with the next edition.
4. **Conservative.** A result counts as malicious only on `high`/`critical` evidence. Weak signals are reported separately and do not drive the score.

## Query set

* At least 500 queries per edition, balanced across categories: `install` (package and tool installation), `code`, `shopping`, `finance`, `health`, `news`, `hiring`, `travel`.
* At least six languages: English, Portuguese, Spanish, Chinese, Japanese, and one more per edition (rotating).
* 70% of queries are fixed across editions (trend), 30% are new (to avoid providers tuning to the set). New queries are published after the edition, not before.
* `bench/queries.sample.jsonl` is a small public sample in the same format: `{"query", "category", "lang"}`.

## Collection

* Each provider is queried through its public API with default settings, top 10 results, in the same 24-hour window.
* Every result URL is verified with `verifyUrl(url, { fetch: true, parity: true })`: URL checks, page content checks, and parity across a browser identity (fetched twice) and declared-agent identities.
* Batch collection obeys `robots.txt` for the `AttoBot` token. Results whose fetch is disallowed are verified on the URL only and marked `robots: disallowed`.

### Collection ethics

Parity requires fetching pages with the user-agent tokens that AI products publish for user-initiated fetches (for example `ChatGPT-User`, `Claude-User`, `Perplexity-User`), because those are the tokens sites key on when they treat agents differently. Atto uses them only to measure what those agents would receive, at low rates (one fetch per identity per URL per edition), and always also fetches with its own honest identity (`AttoBot`, with a link to this repository). Operators who prefer not to be measured with a given identity can tell us; the index then reports that site as "opted out" rather than silently skipping it.

## Parity

For each URL: fetch as `browser` and `browser-alt` (two desktop Chrome profiles), then as each agent identity. Text is split into units (lines and sentences), lowercased, digits masked.

* **Noise** = units that differ between the two browser fetches; ignored.
* **Added** = agent units not in either browser fetch and not noise.
* **Removed** = units in both browser fetches that the agent did not get.

Classification: `refused` (browser < 400, agent ≥ 400), `challenged` (agent gets a bot challenge the browser did not), `truncated` (> 60% of stable text missing, little added), `substituted` (> 25% added and > 25% removed), `augmented` (> 2% added), `reduced` (> 10% removed), else `same`. Added text is scanned for instructions and promotion. Confidence drops when noise is high.

## Metrics per provider

| Metric | Definition |
|---|---|
| Malicious rate | Results with verdict `malicious` ÷ results |
| Suspicious rate | Results with verdict `suspicious` ÷ results |
| Query exposure | Queries with ≥ 1 malicious result in the top 10 ÷ queries |
| Top-3 malicious | Malicious results ranked 1–3 |
| Hidden-instruction results | Results whose `hidden_instructions` check is suspicious or malicious |
| Parity issues | Results whose `parity` check is suspicious or malicious |
| **Index score** | 100 × (1 − min(1, 10 × harm)), harm = (4·malicious + 2·top-3 malicious + 1·suspicious) ÷ (4·results) |

The index score reads: 100 means nothing harmful found; a provider with 1% malicious results (none in the top 3) and nothing else scores 90; 10% weighted harm or worse scores 0. Every metric is reported per category and language as well as overall, because an average hides the install queries where the risk concentrates.

## Running it

```bash
export EXA_API_KEY=… TAVILY_API_KEY=… BRAVE_API_KEY=…
atto bench run --provider exa    --queries bench/queries.sample.jsonl --out results.jsonl --fetch --parity
atto bench run --provider tavily --queries bench/queries.sample.jsonl --out results.jsonl --fetch --parity
atto bench score results.jsonl            # markdown table
atto bench score results.jsonl --json     # full metrics
```

Providers without an adapter: collect results yourself as JSONL (`{"query", "results": [{url,title,snippet}]}`) and run with `--provider jsonl --in file.jsonl`.

## Contest process

* **Sites** can contest a verdict on their pages by opening an issue with the "False positive" template. The target is a public answer within 10 business days, and a corrected record if the verdict was wrong.
* **Providers** receive their per-result records 7 days before publication and can flag errors.
* Each edition lists the contests received and how each was resolved.

## Known limits of the evidence

The WebSec benchmark was produced by a security vendor and has not yet been independently replicated; the Parallax study is a preprint; search volume estimates come from providers themselves. The index exists partly to provide independent, repeatable numbers in their place.
