'use strict';

// coinos.io REST helpers (primary account = payout receiver, second = withdrawal proof).

const { jfetch } = require('./util');

class Coinos {
  constructor(cfg) {
    this.base = String(cfg.base || '').replace(/\/+$/, '');
    this.tokenMain = cfg.tokenMain;
    this.tokenSecond = cfg.tokenSecond;
    this.secondUsername = cfg.secondUsername;
  }

  _headers(token, extra = {}) {
    return { authorization: 'Bearer ' + token, accept: 'application/json', ...extra };
  }

  async me(token = this.tokenMain) {
    const r = await jfetch(this.base + '/me', { headers: this._headers(token) }, 25000);
    const j = r.json || {};
    return {
      status: r.status,
      balance: j.balance !== undefined ? Number(j.balance) : null,
      username: j.username || null,
      id: j.id || null,
      error: r.error || (r.status !== 200 ? String(j.error || r.text || '').slice(0, 200) : null),
    };
  }

  async meSecond() {
    return this.me(this.tokenSecond);
  }

  async createInvoice(amount, memo, token = this.tokenMain) {
    const r = await jfetch(this.base + '/invoice', {
      method: 'POST',
      headers: this._headers(token, { 'content-type': 'application/json' }),
      body: JSON.stringify({ invoice: { amount, type: 'lightning', memo } }),
    }, 30000);
    const j = r.json || {};
    if (r.status !== 200 || !j.id || !j.text) {
      throw new Error('coinos invoice create failed: status=' + r.status + ' ' +
        String(r.text || r.error || '').slice(0, 200));
    }
    return {
      id: j.id,
      amount: j.amount !== undefined ? Number(j.amount) : amount,
      text: j.text,
      paymentHash: j.paymentHash || null,
      created: j.created || null,
    };
  }

  async getInvoice(id, token = this.tokenMain) {
    const r = await jfetch(this.base + '/invoice/' + encodeURIComponent(id), { headers: this._headers(token) }, 25000);
    const j = r.json || {};
    return {
      status: r.status,
      id: j.id || id,
      amount: j.amount !== undefined ? Number(j.amount) : null,
      received: j.received !== undefined ? Number(j.received) : null,
      pending: j.pending !== undefined ? Number(j.pending) : null,
      confirmed: j.confirmed !== undefined ? j.confirmed : null,
      settled: j.settled !== undefined ? j.settled : null,
      error: r.error || null,
    };
  }

  async listInvoices(token = this.tokenMain) {
    const r = await jfetch(this.base + '/invoices', { headers: this._headers(token) }, 30000);
    const arr = Array.isArray(r.json) ? r.json : null;
    return {
      status: r.status,
      error: r.error || null,
      invoices: arr ? arr.map((x) => ({
        id: x.id,
        amount: x.amount !== undefined ? Number(x.amount) : null,
        received: x.received !== undefined ? Number(x.received) : 0,
        pending: x.pending !== undefined ? Number(x.pending) : 0,
        created: x.created || null,
        memo: x.memo || null,
      })) : null,
    };
  }

  async sendToSecond(amount) {
    const r = await jfetch(this.base + '/send', {
      method: 'POST',
      headers: this._headers(this.tokenMain, { 'content-type': 'application/json' }),
      body: JSON.stringify({ amount, username: this.secondUsername }),
    }, 30000);
    return { status: r.status, json: r.json, text: String(r.text || r.error || '').slice(0, 300) };
  }
}

module.exports = { Coinos };
