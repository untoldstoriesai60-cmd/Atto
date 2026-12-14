// Signed receipts (Atto Ledger). A receipt records what an agent read and the
// verdict it got, signed with Ed25519 over canonical JSON. Anyone can verify a
// receipt and a ledger chain with only the public key: no call to Atto needed.

import { createHash, createPublicKey, createPrivateKey, sign, verify, generateKeyPairSync } from 'node:crypto';

/** Deterministic JSON: object keys sorted, no whitespace. */
export function canonicalJson(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value ?? null);
  if (Array.isArray(value)) return '[' + value.map((v) => canonicalJson(v === undefined ? null : v)).join(',') + ']';
  const keys = Object.keys(value).filter((k) => value[k] !== undefined).sort();
  return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonicalJson(value[k])).join(',') + '}';
}

export function sha256(data) {
  return createHash('sha256').update(data).digest('hex');
}

export function generateSigningKey() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const pub = publicKey.export({ format: 'jwk' });
  return {
    privateKeyPem: privateKey.export({ format: 'pem', type: 'pkcs8' }),
    publicJwk: { ...pub, kid: keyId(pub.x), alg: 'EdDSA', use: 'sig' },
  };
}

export function keyId(x) {
  return 'atto-' + sha256(x).slice(0, 16);
}

export function publicJwkFromPrivatePem(pem) {
  const jwk = createPublicKey(createPrivateKey(pem)).export({ format: 'jwk' });
  return { ...jwk, kid: keyId(jwk.x), alg: 'EdDSA', use: 'sig' };
}

/** Sign any JSON object: returns base64url signature over canonicalJson(obj). */
export function signObject(obj, privateKeyPem) {
  return sign(null, Buffer.from(canonicalJson(obj)), createPrivateKey(privateKeyPem)).toString('base64url');
}

export function verifyObject(obj, signature, publicJwk) {
  try {
    const key = createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: publicJwk.x }, format: 'jwk' });
    return verify(null, Buffer.from(canonicalJson(obj)), key, Buffer.from(signature, 'base64url'));
  } catch {
    return false;
  }
}

/**
 * Ledger entry hash: sha256 of the canonical entry without its own hash and signature.
 * entry = { seq, prev_hash, created_at, receipt, entry_hash, signature, kid }
 */
export function entryHash(entry) {
  const { entry_hash, signature, kid, ...body } = entry;
  return sha256(canonicalJson(body));
}

/**
 * Verify one ledger entry (receipt) offline.
 * @param {object} entry
 * @param {object|object[]} keys  public JWK(s), e.g. from /.well-known/atto-keys.json
 * @param {{content?: string}} opts  if the served content is given, its digest is checked too
 */
export function verifyReceipt(entry, keys, opts = {}) {
  const list = Array.isArray(keys) ? keys : keys?.keys ?? [keys];
  const key = list.find((k) => k.kid === entry.kid) ?? (list.length === 1 ? list[0] : null);
  const problems = [];
  if (!key) problems.push(`no public key with kid ${entry.kid}`);
  const h = entryHash(entry);
  if (h !== entry.entry_hash) problems.push('entry hash does not match its contents (entry was modified)');
  if (key && !verifyObject({ entry_hash: entry.entry_hash }, entry.signature, key)) problems.push('signature is not valid for this key');
  if (opts.content !== undefined && entry.receipt?.content_sha256 && sha256(opts.content) !== entry.receipt.content_sha256) {
    problems.push('content does not match the digest in the receipt');
  }
  return { valid: problems.length === 0, problems, kid: entry.kid, seq: entry.seq };
}

/** Verify an ordered chain of ledger entries: each links to the previous hash. */
export function verifyChain(entries, keys) {
  const problems = [];
  let prev = null;
  for (const e of entries) {
    const r = verifyReceipt(e, keys);
    if (!r.valid) problems.push(`seq ${e.seq}: ${r.problems.join('; ')}`);
    if (prev && e.prev_hash !== prev.entry_hash) problems.push(`seq ${e.seq}: prev_hash does not link to seq ${prev.seq}`);
    if (prev && e.seq !== prev.seq + 1) problems.push(`seq ${e.seq}: gap after seq ${prev.seq}`);
    prev = e;
  }
  return { valid: problems.length === 0, problems, count: entries.length, head: prev?.entry_hash ?? null };
}
