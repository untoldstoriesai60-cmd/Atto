// The instance's Ed25519 signing key. Generated on first start and kept in the data
// directory; the public half is published at /.well-known/atto-keys.json so anyone
// can verify decisions and ledger receipts without trusting the server.

import { existsSync, readFileSync, writeFileSync, mkdirSync, chmodSync } from 'node:fs';
import { dirname } from 'node:path';
import { generateSigningKey, publicJwkFromPrivatePem, signObject } from 'atto-verify';

export class Signer {
  constructor(privateKeyPem, extraPublicKeys = []) {
    this.privateKeyPem = privateKeyPem;
    this.jwk = publicJwkFromPrivatePem(privateKeyPem);
    this.kid = this.jwk.kid;
    this.retired = extraPublicKeys; // old public keys still listed so old receipts verify
  }

  static load(path) {
    if (path === ':memory:' || !path) return new Signer(generateSigningKey().privateKeyPem);
    if (!existsSync(path)) {
      mkdirSync(dirname(path), { recursive: true });
      writeFileSync(path, generateSigningKey().privateKeyPem, { mode: 0o600 });
      try { chmodSync(path, 0o600); } catch { /* not supported on this FS */ }
    }
    const retiredPath = path + '.retired.json';
    const retired = existsSync(retiredPath) ? JSON.parse(readFileSync(retiredPath, 'utf8')) : [];
    return new Signer(readFileSync(path, 'utf8'), retired);
  }

  sign(obj) {
    return { kid: this.kid, signature: signObject(obj, this.privateKeyPem) };
  }

  jwks() {
    return { keys: [this.jwk, ...this.retired] };
  }
}
