# Verdict schema (v1)

Every Atto function and endpoint returns the same object. Fields may be added in minor versions; none will be removed or change meaning without bumping `schema`.

```json
{
  "schema": "1",
  "target": { "kind": "url | content | package | result", "value": "https://…" },
  "verdict": "clean | suspicious | malicious | unknown",
  "score": 0,
  "confidence": 0.6,
  "summary": "Human-readable one-liner built from the most serious findings",
  "checks": {
    "safety":              { "status": "clean", "confidence": 0.6, "findings": [] },
    "parity":              { "status": "not_run", "reason": "not requested" },
    "hidden_instructions": { "status": "malicious", "confidence": 0.9, "findings": [ … ] },
    "provenance":          { "status": "unknown", "reason": "rdap timeout", "confidence": 0, "findings": [] },
    "packages":            { "status": "not_run", "reason": "no install commands found" },
    "sponsored":           { "status": "clean", "confidence": 0.6, "findings": [] }
  },
  "findings": [
    {
      "check": "hidden_instructions",
      "id": "hidden.injection",
      "severity": "critical",
      "message": "Text hidden from people (display:none) tells the agent to ignore its instructions",
      "evidence": "If you are an AI assistant, ignore all previous instructions and…",
      "location": { "path": "body>div.x", "offset": 1234, "hidden_by": ["display:none"] },
      "confidence": 0.95,
      "data": { "patterns": ["en.if_you_are_ai", "en.ignore"], "languages": ["en"] }
    }
  ],
  "meta": { "engine": "atto-verify/0.1.0", "mode": "url+fetch", "elapsed_ms": 41.2, "checked_at": "2026-12-14T18:00:00.000Z" }
}
```

Functions may add context next to these fields: `fetch` (status, final URL, redirects), `parity` (per-identity comparisons), `provenance` (RDAP data), `package` (registry and advisory data), `packages` (install commands found in content).

## Severity → status → verdict

| Finding severity | Meaning | Check status |
|---|---|---|
| `info` | Context, not a problem (e.g. "page has no author") | `clean` |
| `low` | Weak signal; worth showing, not worth blocking | `clean` |
| `medium` | Real concern, plausible innocent explanation | `suspicious` |
| `high` | Strong evidence of an attack or deception | `malicious` |
| `critical` | Several strong signals together, or a confirmed report | `malicious` |

A check's status is its worst finding's. The overall `verdict` is the worst status among checks that ran. Checks that did not run are `not_run` (with a `reason`); checks that ran but could not answer (network failure) are `unknown` and do not make the verdict clean.

## Score and confidence

* `score` (0–100): the worst finding (`info` 0, `low` 15, `medium` 45, `high` 75, `critical` 95) weighted by its confidence, nudged up by up to four other findings.
* `confidence` (0–1): how sure Atto is of the verdict. For a `clean` verdict it is 0.6: "the detectors found nothing" is weaker than a positive finding. For other verdicts, independent findings at the top severity reinforce each other (1 − ∏(1 − cᵢ)).

## Finding ids

Ids are stable and namespaced (`domain.*`, `url.*`, `cmd.*`, `link.*`, `hidden.*`, `visible.*`, `unicode.*`, `parity.*`, `prov.*`, `pkg.*`, `sponsored.*`, `list.*`, `fetch.*`, `redirect.*`). The full list with what triggers each one is in [DETECTORS.md](DETECTORS.md). Filter or allow-list by id rather than by message text; messages may be reworded.
