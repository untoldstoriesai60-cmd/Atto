// Outbound notifications: alerts for Docs owners and verification codes for Contact.
// "console" prints them (self-host default); "webhook" POSTs JSON to a URL you run
// (connect it to email, SMS or chat there). Per-source webhooks are signed with the
// instance key so receivers can check they came from this instance.

import { assertPublic } from 'atto-verify';

export class Notifier {
  constructor(cfg, signer, fetchImpl = globalThis.fetch) {
    this.cfg = cfg;
    this.signer = signer;
    this.fetchImpl = fetchImpl;
    this.sent = []; // last messages, for the admin view and tests
  }

  async send(message, { webhook } = {}) {
    const body = { ...message, at: new Date().toISOString() };
    const { kid, signature } = this.signer.sign(body);
    this.sent.push(body);
    if (this.sent.length > 200) this.sent.shift();
    const url = webhook ?? (this.cfg.notifier === 'webhook' ? this.cfg.notifierWebhook : null);
    if (!url) {
      if (this.cfg.log !== 'silent') console.log(`[atto notify] ${message.type}: ${message.text ?? JSON.stringify(message)}`);
      return { delivered: 'console' };
    }
    try {
      const u = new URL(url);
      if (!/^https?:$/.test(u.protocol)) throw new Error('webhook must be http(s)');
      if (!this.cfg.allowPrivate) await assertPublic(u.hostname); // a customer-supplied URL must not reach the internal network
      const res = await this.fetchImpl(url, {
        redirect: 'manual',
        method: 'POST',
        headers: { 'content-type': 'application/json', 'x-atto-kid': kid, 'x-atto-signature': signature },
        body: JSON.stringify(body),
        signal: AbortSignal.timeout(10000),
      });
      return { delivered: res.ok ? 'webhook' : 'failed', status: res.status };
    } catch (e) {
      return { delivered: 'failed', error: e.message };
    }
  }
}
