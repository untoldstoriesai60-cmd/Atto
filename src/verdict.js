// Verdict model: findings → per-check status → overall verdict.
// The schema is documented in docs/VERDICT.md. Keep the two in sync.

export const SCHEMA_VERSION = '1';

/** The six questions a verdict answers. */
export const CHECKS = Object.freeze([
  'safety',               // clean / suspicious / malicious and why
  'parity',               // does the agent get the same page a person gets?
  'hidden_instructions',  // invisible or agent-directed text
  'provenance',           // domain age, owner changes, hijackable hosts, author/date
  'packages',             // package exists, age, maintainers, lookalike names, advisories
  'sponsored',            // paid content shown to agents without disclosure
]);

export const SEVERITIES = Object.freeze(['info', 'low', 'medium', 'high', 'critical']);
const SEVERITY_RANK = Object.fromEntries(SEVERITIES.map((s, i) => [s, i]));
const SEVERITY_SCORE = { info: 0, low: 15, medium: 45, high: 75, critical: 95 };

export const STATUSES = Object.freeze(['clean', 'suspicious', 'malicious', 'unknown', 'not_run']);
const STATUS_RANK = { not_run: -2, unknown: -1, clean: 0, suspicious: 1, malicious: 2 };

export function severityRank(s) {
  return SEVERITY_RANK[s] ?? 0;
}

export function maxSeverity(findings) {
  let best = null;
  for (const f of findings) {
    if (best === null || severityRank(f.severity) > severityRank(best)) best = f.severity;
  }
  return best;
}

/** Map the worst severity of a check's findings to its status. */
export function statusFromSeverity(sev) {
  if (sev === null || sev === undefined) return 'clean';
  if (severityRank(sev) >= SEVERITY_RANK.high) return 'malicious';
  if (severityRank(sev) >= SEVERITY_RANK.medium) return 'suspicious';
  return 'clean';
}

/**
 * Build a finding. Every finding names the check it belongs to, a stable id,
 * a severity, a human message and, where possible, the evidence (the excerpt
 * that triggered it) so a person can confirm or contest it.
 */
export function finding(check, id, severity, message, extra = {}) {
  if (!CHECKS.includes(check)) throw new Error(`unknown check: ${check}`);
  if (!SEVERITIES.includes(severity)) throw new Error(`unknown severity: ${severity}`);
  const f = { check, id, severity, message };
  if (extra.evidence !== undefined) f.evidence = clip(String(extra.evidence), 280);
  if (extra.location !== undefined) f.location = extra.location;
  if (extra.confidence !== undefined) f.confidence = round(extra.confidence);
  if (extra.data !== undefined) f.data = extra.data;
  return f;
}

/**
 * Assemble the final verdict object.
 * @param {object} target  { kind, value }
 * @param {object[]} findings
 * @param {object} opts  { ran: string[] checks that ran, notRun: {check: reason}, extra }
 */
export function buildVerdict(target, findings, opts = {}) {
  const ran = new Set(opts.ran ?? []);
  const notRun = opts.notRun ?? {};
  const checks = {};
  for (const name of CHECKS) {
    const own = findings.filter((f) => f.check === name);
    if (!ran.has(name) && own.length === 0) {
      checks[name] = { status: 'not_run', reason: notRun[name] ?? 'not requested' };
      continue;
    }
    if (opts.unknown?.[name] && own.length === 0) {
      checks[name] = { status: 'unknown', reason: opts.unknown[name], confidence: 0, findings: [] };
      continue;
    }
    const sev = maxSeverity(own);
    checks[name] = {
      status: statusFromSeverity(sev),
      confidence: checkConfidence(own),
      findings: own.sort(bySeverityDesc),
    };
  }

  // Overall verdict: the worst status among checks that produced an answer.
  const answered = CHECKS.map((n) => checks[n].status).filter((s) => STATUS_RANK[s] >= 0);
  const verdict = answered.length === 0
    ? 'unknown'
    : answered.reduce((a, b) => (STATUS_RANK[b] > STATUS_RANK[a] ? b : a), 'clean');

  const sorted = [...findings].sort(bySeverityDesc);
  return {
    schema: SCHEMA_VERSION,
    target,
    verdict,
    score: riskScore(sorted),
    confidence: overallConfidence(sorted, verdict),
    summary: summarize(verdict, sorted),
    checks,
    findings: sorted,
    ...(opts.extra ?? {}),
  };
}

/** 0–100 risk: the worst finding, nudged up by other serious findings. */
export function riskScore(findings) {
  if (findings.length === 0) return 0;
  const scores = findings.map((f) => SEVERITY_SCORE[f.severity] * (f.confidence ?? 1)).sort((a, b) => b - a);
  let s = scores[0];
  for (const extra of scores.slice(1, 5)) s += (100 - s) * (extra / 100) * 0.25;
  return Math.min(100, Math.round(s));
}

function checkConfidence(findings) {
  findings = findings.filter((f) => f.severity !== 'info');
  if (findings.length === 0) return 0.6; // "clean" means "nothing found by these detectors"
  const worst = findings.reduce((a, b) => (severityRank(b.severity) > severityRank(a.severity) ? b : a));
  return round(worst.confidence ?? 0.7);
}

function overallConfidence(findings, verdict) {
  if (verdict === 'unknown') return 0;
  findings = findings.filter((f) => f.severity !== 'info');
  if (findings.length === 0) return 0.6;
  const top = findings[0];
  const sameSev = findings.filter((f) => f.severity === top.severity).map((f) => f.confidence ?? 0.7);
  // Independent signals at the same level reinforce each other.
  const miss = sameSev.reduce((acc, c) => acc * (1 - c), 1);
  return round(1 - miss);
}

function summarize(verdict, findings) {
  const serious = findings.filter((f) => severityRank(f.severity) >= SEVERITY_RANK.medium);
  if (serious.length === 0) {
    return verdict === 'unknown' ? 'No check could run.' : 'No problems found by the checks that ran.';
  }
  const head = serious.slice(0, 3).map((f) => f.message);
  const more = serious.length > 3 ? ` (+${serious.length - 3} more)` : '';
  return head.join('; ') + more;
}

function bySeverityDesc(a, b) {
  return severityRank(b.severity) - severityRank(a.severity) || (b.confidence ?? 0) - (a.confidence ?? 0);
}

export function clip(s, n) {
  s = s.replace(/\s+/g, ' ').trim();
  return s.length > n ? s.slice(0, n - 1) + '…' : s;
}

function round(x) {
  return Math.round(x * 100) / 100;
}
