'use strict';
// Minimal NIP-47 (NWC) client over WebSocket with NIP-04 encryption.
// Deps: ws (workspace), nostr-tools 2.24.1 (from i80310 node_modules).

const WebSocket = require('ws');
const nt = require('nostr-tools');
const hexToBytes = (hex) => Uint8Array.from(Buffer.from(String(hex), 'hex'));

function parseNwcUri(uri) {
  if (typeof uri !== 'string' || !uri.startsWith('nostr+walletconnect://')) {
    throw new Error('not a nostr+walletconnect URI');
  }
  const u = new URL(uri);
  const walletPubkey = u.hostname.toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(walletPubkey)) throw new Error('bad wallet pubkey in NWC URI');
  const relays = u.searchParams.getAll('relay').filter(Boolean);
  const secret = (u.searchParams.get('secret') || '').toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(secret)) throw new Error('bad secret in NWC URI');
  if (!relays.length) throw new Error('no relay param in NWC URI');
  const clientPubkey = nt.getPublicKey(hexToBytes(secret));
  return {
    uri,
    walletPubkey,
    relays,
    secret,
    clientPubkey,
    lud16: u.searchParams.get('lud16') || null,
  };
}

function sleep(ms) { return new Promise((r) => setTimeout(r, ms)); }

class NwcClient {
  constructor(nwcUri, opts = {}) {
    const parsed = parseNwcUri(nwcUri);
    Object.assign(this, parsed);
    this.defaultTimeoutMs = opts.timeoutMs || 25000;
    this.logger = opts.logger || (() => {});
  }

  async request(method, params = {}, opts = {}) {
    const timeoutMs = opts.timeoutMs || this.defaultTimeoutMs;
    const logger = opts.logger || this.logger;
    const now = Math.floor(Date.now() / 1000);
    const plaintext = JSON.stringify(params && Object.keys(params).length ? { method, params } : { method });
    const ciphertext = nt.nip04.encrypt(this.secret, this.walletPubkey, plaintext);
    const reqEvent = nt.finalizeEvent({
      kind: 23194,
      created_at: now,
      tags: [['p', this.walletPubkey]],
      content: ciphertext,
    }, hexToBytes(this.secret));

    const attempts = [];
    logger({
      type: 'nwc_request_created', method, request_event_id: reqEvent.id,
      client_pubkey: this.clientPubkey, wallet_pubkey: this.walletPubkey,
      relays: this.relays, encrypted_len: ciphertext.length,
      plaintext_len: plaintext.length,
      request_preview: method === 'pay_invoice' ? { invoice_len: (params.invoice || '').length, invoice_prefix: (params.invoice || '').slice(0, 32) } : plaintext.slice(0, 300),
    });

    for (const relay of this.relays) {
      try {
        const res = await this._requestOnRelay(relay, reqEvent, method, timeoutMs, logger);
        return res;
      } catch (e) {
        attempts.push({ relay, error: String(e && e.message ? e.message : e), nwc_error: e && e.nwcError ? e.nwcError : undefined });
        logger({ type: 'nwc_relay_attempt_failed', method, request_event_id: reqEvent.id, relay, error: String(e && e.message ? e.message : e), nwc_error: e && e.nwcError ? e.nwcError : undefined });
        if (e && e.nwcError) {
          // Wallet returned a protocol error: other relays would return the same result; stop trying.
          const err = new Error('NWC wallet error: ' + JSON.stringify(e.nwcError));
          err.nwcError = e.nwcError;
          err.attempts = attempts;
          throw err;
        }
      }
    }
    const err = new Error('all NWC relays failed: ' + JSON.stringify(attempts));
    err.attempts = attempts;
    throw err;
  }

  _requestOnRelay(relay, reqEvent, method, timeoutMs, logger) {
    return new Promise((resolve, reject) => {
      let ws;
      try {
        ws = new WebSocket(relay, { handshakeTimeout: 10000 });
      } catch (e) {
        return reject(e);
      }
      const subId = 'nwc' + Math.random().toString(36).slice(2, 10);
      let done = false;
      let publishedAt = 0;
      const cleanup = () => {
        try { if (ws.readyState === 1) ws.send(JSON.stringify(['CLOSE', subId])); } catch (e) {}
        try { ws.close(); } catch (e) {}
      };
      const finish = (fn, arg) => {
        if (done) return;
        done = true;
        clearTimeout(timer);
        cleanup();
        fn(arg);
      };
      const timer = setTimeout(() => {
        finish(reject, new Error('timeout after ' + timeoutMs + 'ms on ' + relay));
      }, timeoutMs);

      ws.on('open', () => {
        try {
          const since = Math.floor(Date.now() / 1000) - 60;
          ws.send(JSON.stringify(['REQ', subId, {
            kinds: [23195],
            authors: [this.walletPubkey],
            '#p': [this.clientPubkey],
            since,
          }]));
          // Give the relay a beat to register the subscription before EVENT.
          setTimeout(() => {
            if (done) return;
            try {
              ws.send(JSON.stringify(['EVENT', reqEvent]));
              publishedAt = Date.now();
              logger({ type: 'nwc_published', relay, method, request_event_id: reqEvent.id });
            } catch (e) {
              finish(reject, new Error('ws send failed: ' + e.message));
            }
          }, 120);
        } catch (e) {
          finish(reject, e);
        }
      });

      ws.on('message', (data) => {
        let msg;
        try { msg = JSON.parse(data.toString()); } catch (e) { return; }
        if (!Array.isArray(msg)) return;
        const type = msg[0];
        if (type === 'OK' && msg[1] === reqEvent.id) {
          const ok = msg[2];
          const message = msg[3] || '';
          logger({ type: 'nwc_publish_ack', relay, method, request_event_id: reqEvent.id, ok, message });
          if (ok === false && !/duplicate|already have/i.test(message)) {
            // Relay refused the event -> try the next relay.
            finish(reject, new Error('relay rejected event: ' + message));
          }
          return;
        }
        if (type === 'EOSE' && msg[1] === subId) {
          logger({ type: 'nwc_eose', relay, method });
          return;
        }
        if (type === 'NOTICE') {
          logger({ type: 'nwc_notice', relay, message: msg[1] });
          return;
        }
        if (type === 'EVENT' && msg[1] === subId && msg[2]) {
          const ev = msg[2];
          if (ev.kind !== 23195) return;
          if (ev.pubkey !== this.walletPubkey) {
            logger({ type: 'nwc_ignore_response', reason: 'pubkey mismatch', response_pubkey: ev.pubkey });
            return;
          }
          if (!ev.tags.some((t) => t[0] === 'p' && t[1] === this.clientPubkey)) {
            logger({ type: 'nwc_ignore_response', reason: 'missing p tag for client' });
            return;
          }
          const eTag = ev.tags.find((t) => t[0] === 'e');
          if (eTag && eTag[1] !== reqEvent.id) {
            logger({ type: 'nwc_ignore_response', reason: 'e tag mismatch', e_tag: eTag[1], expected: reqEvent.id });
            return;
          }
          if (publishedAt && (ev.created_at * 1000 + 120000 < publishedAt)) {
            logger({ type: 'nwc_ignore_response', reason: 'stale created_at', created_at: ev.created_at });
            return;
          }
          let sigOk = false;
          try { sigOk = nt.verifyEvent(ev); } catch (e) {}
          if (!sigOk) {
            logger({ type: 'nwc_ignore_response', reason: 'invalid signature', response_event_id: ev.id });
            return;
          }
          let plain;
          try {
            plain = nt.nip04.decrypt(this.secret, this.walletPubkey, ev.content);
          } catch (e) {
            logger({ type: 'nwc_decrypt_failed', relay, response_event_id: ev.id, error: String(e && e.message ? e.message : e) });
            return;
          }
          let body;
          try {
            body = JSON.parse(plain);
          } catch (e) {
            logger({ type: 'nwc_bad_json', relay, response_event_id: ev.id, plain_preview: plain.slice(0, 200) });
            return;
          }
          if (body.result_type && body.result_type !== method) {
            logger({ type: 'nwc_ignore_response', reason: 'result_type mismatch', result_type: body.result_type, expected: method });
            return;
          }
          if (body.error) {
            logger({ type: 'nwc_error_response', relay, method, request_event_id: reqEvent.id, response_event_id: ev.id, error: body.error, signature_valid: true, nip04_decrypt_ok: true });
            const e = new Error('NWC error: ' + JSON.stringify(body.error));
            e.nwcError = body.error;
            e.responseEvent = ev;
            e.response = body;
            return finish(reject, e);
          }
          logger({
            type: 'nwc_response', relay, method, request_event_id: reqEvent.id,
            response_event_id: ev.id, signature_valid: true, nip04_decrypt_ok: true,
            result_type: body.result_type || null, result: body.result,
          });
          return finish(resolve, {
            relay,
            request_event_id: reqEvent.id,
            response_event_id: ev.id,
            result_type: body.result_type || method,
            result: body.result,
            response: body,
            event: ev,
            nip04_decrypt_ok: true,
            signature_valid: true,
          });
        }
      });

      ws.on('error', (e) => {
        finish(reject, new Error('ws error on ' + relay + ': ' + (e && e.message ? e.message : e)));
      });
      ws.on('close', () => {
        if (!done) finish(reject, new Error('ws closed before NWC response on ' + relay));
      });
    });
  }

  async getBalance(opts = {}) {
    const r = await this.request('get_balance', {}, opts);
    const balance = r.result && typeof r.result.balance !== 'undefined' ? Number(r.result.balance) : null;
    return { ...r, balance_msats: balance, balance_sats: balance === null ? null : Math.floor(balance / 1000) };
  }

  async getInfo(opts = {}) {
    return this.request('get_info', {}, opts);
  }

  async listTransactions(params = {}, opts = {}) {
    return this.request('list_transactions', params, opts);
  }

  async payInvoice(invoice, params = {}, opts = {}) {
    const p = { invoice, ...params };
    return this.request('pay_invoice', p, opts);
  }
}

module.exports = { NwcClient, parseNwcUri, sleep };
