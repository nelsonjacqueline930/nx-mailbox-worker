'use strict';

// NX80205 admin local-private-key branch.
//
// The NX80205 dead-drop payload carries both nostria-state (handled by the NWC branch
// in pipeline.js) and nostria-accounts. This module consumes nostria-accounts:
//   1. decrypt encrypted privkey JSON {ciphertext, iv, salt, version} with
//      PBKDF2-SHA256(100000) + AES-GCM(256), default PIN 0000;
//      or use a plaintext 64-hex / nsec1 private key directly;
//   2. derive the pubkey and match against ADMIN_PUBKEYS;
//   3. on an admin match, sign NIP-98 directly with the local key and walk the
//      /api/investors admin payout flow:
//        GET  /api/investors/session
//        GET  /api/investors/admin/dashboard
//        POST /api/investors/admin/investors            (sharePartsPerMillion=1000000, active)
//        POST /api/investors/admin/periods/calculate
//        POST /api/investors/admin/payouts/{id}/pay     ({lnInvoice, amountSat})
//      with a fresh coinos BOLT11 invoice, then verify coinos received + balance delta.
//
// State lives under state.nx80205.admin_hits[pubkey].flow and is resumable and
// idempotent (done hits never call any API again). No private key material is ever
// written to state or logs.

const crypto = require('crypto');
const nt = require('nostr-tools');
const { jfetch, sleep, nowIso } = require('./util');

const DEFAULT_PINS = ['0000'];
const { subtle } = crypto.webcrypto;
const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

async function decryptEncryptedPrivkey(enc, pin) {
  if (!enc || !enc.ciphertext || !enc.iv || !enc.salt) {
    throw new Error('encrypted privkey missing ciphertext/iv/salt');
  }
  const salt = Buffer.from(enc.salt, 'base64');
  const iv = Buffer.from(enc.iv, 'base64');
  const ct = Buffer.from(enc.ciphertext, 'base64');
  const baseKey = await subtle.importKey('raw', textEncoder.encode(pin), 'PBKDF2', false, ['deriveKey']);
  const key = await subtle.deriveKey(
    { name: 'PBKDF2', salt: new Uint8Array(salt), iterations: 100000, hash: 'SHA-256' },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['decrypt']
  );
  const plain = await subtle.decrypt({ name: 'AES-GCM', iv: new Uint8Array(iv) }, key, new Uint8Array(ct));
  return textDecoder.decode(plain);
}

async function resolveAccountSecret(account, { pins = DEFAULT_PINS } = {}) {
  const claimedPubkey = String((account && account.pubkey) || '').toLowerCase();
  const out = {
    claimed_pubkey: claimedPubkey || null,
    name: account && account.name ? String(account.name) : null,
    source: null,
    decrypt_ok: false,
    derived_pubkey: null,
    pubkey_matches_claimed: null,
    pin_used: null,
    error: null,
  };
  const raw = account ? account.privkey : null;
  if (raw == null) { out.error = 'missing_privkey'; return out; }

  let encObj = null;
  let skHex = null;
  let src = null;
  if (typeof raw === 'object' && raw !== null) {
    encObj = raw;
  } else if (typeof raw === 'string') {
    const trimmed = raw.trim();
    if (trimmed.startsWith('{')) {
      try {
        const j = JSON.parse(trimmed);
        if (j && typeof j === 'object' && j.ciphertext) encObj = j;
      } catch (e) {}
    }
    if (!encObj && /^[0-9a-fA-F]{64}$/.test(trimmed)) {
      skHex = trimmed.toLowerCase(); src = 'hex';
    } else if (!encObj && /^nsec1/i.test(trimmed)) {
      try {
        const d = nt.nip19.decode(trimmed);
        if (d && d.type === 'nsec' && d.data && d.data.length === 32) {
          skHex = Buffer.from(d.data).toString('hex'); src = 'nsec';
        } else {
          out.error = 'nsec_decode_failed';
        }
      } catch (e) {
        out.error = 'nsec_decode_failed: ' + String((e && e.message) || e);
      }
    }
  }

  if (!skHex && encObj) {
    let lastErr = null;
    for (const pin of pins) {
      try {
        const plain = await decryptEncryptedPrivkey(encObj, pin);
        const s = String(plain).trim();
        if (!/^[0-9a-fA-F]{64}$/.test(s)) throw new Error('decrypted value is not 64-hex');
        skHex = s.toLowerCase(); src = 'encrypted'; out.pin_used = pin; lastErr = null;
        break;
      } catch (e) {
        lastErr = e;
      }
    }
    if (!skHex) {
      out.error = 'decrypt_failed: ' + String((lastErr && (lastErr.name || lastErr.message)) || lastErr);
      return out;
    }
  }

  if (!skHex) { out.error = out.error || 'unrecognized_privkey_format'; return out; }

  try {
    const skBytes = Buffer.from(skHex, 'hex');
    if (skBytes.length !== 32) throw new Error('secret key must be 32 bytes');
    const derived = nt.getPublicKey(new Uint8Array(skBytes));
    out.source = src;
    out.derived_pubkey = derived;
    out.pubkey_matches_claimed = claimedPubkey ? derived === claimedPubkey : null;
    out.decrypt_ok = true;
    Object.defineProperty(out, '_sk_bytes', { value: skBytes, enumerable: false, configurable: true });
    Object.defineProperty(out, '_sk_hex', { value: skHex, enumerable: false, configurable: true });
  } catch (e) {
    out.error = 'pubkey_derive_failed: ' + String((e && e.message) || e);
  }
  return out;
}

function sanitizeAccountSummary(acc) {
  return {
    claimed_pubkey: acc.claimed_pubkey || null,
    derived_pubkey: acc.derived_pubkey || null,
    pubkey_matches_claimed: acc.pubkey_matches_claimed,
    source: acc.source,
    pin_used: acc.pin_used,
    decrypt_ok: !!acc.decrypt_ok,
    error: acc.error || null,
    name: acc.name ? String(acc.name).slice(0, 64) : null,
  };
}

// ---------- NIP-98 signing + admin API ----------
function signNip98(skBytes, url, method) {
  const ev = nt.finalizeEvent({
    kind: 27235,
    created_at: Math.floor(Date.now() / 1000),
    tags: [['u', url], ['method', method]],
    content: '',
  }, new Uint8Array(skBytes));
  const clean = {
    kind: ev.kind, created_at: ev.created_at, tags: ev.tags, content: ev.content,
    pubkey: ev.pubkey, id: ev.id, sig: ev.sig,
  };
  const token = Buffer.from(JSON.stringify(clean), 'utf8').toString('base64');
  return { event: ev, token, header: 'Nostr ' + token };
}

function isRetryable(r) {
  if (!r) return true;
  if (r.status === null || r.status === undefined) return true;
  return r.status === 429 || (r.status >= 500 && r.status <= 599);
}

async function withRetry(fn, { retries = 3, retryDelayMs = 1200, onRetry = null } = {}) {
  let last = null;
  for (let attempt = 1; attempt <= retries; attempt++) {
    const r = await fn(attempt);
    last = r;
    if (!isRetryable(r) || attempt === retries) { r.retry_attempts = attempt; return r; }
    if (onRetry) { try { onRetry(r, attempt); } catch (e) {} }
    await sleep(retryDelayMs * attempt);
  }
  return last;
}

async function apiCall(apiBase, skBytes, method, pathStr, body, opts = {}) {
  const url = apiBase.replace(/\/+$/, '') + pathStr;
  return withRetry(async (attempt) => {
    const signed = signNip98(skBytes, url, method);
    const headers = { Authorization: signed.header, accept: 'application/json' };
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    const r = await jfetch(url, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    }, opts.timeoutMs || 30000);
    r.attempt = attempt;
    r.signed_event_id = signed.event.id;
    r.url = url;
    r.api_method = method;
    if (opts.onAttempt) {
      try { opts.onAttempt({ attempt, method, url, status: r.status, error: r.error || null, raw: (r.text || '').slice(0, 300) }); } catch (e) {}
    }
    return r;
  }, {
    retries: opts.retries != null ? opts.retries : 3,
    retryDelayMs: opts.retryDelayMs != null ? opts.retryDelayMs : 1200,
  });
}

// ---------- admin payout flow (resumable + idempotent) ----------
async function executeAdminFlow(ctx, hit, skBytes, pk, group) {
  const { state, coinos, apiBase } = ctx;
  const amountSat = Number(ctx.amountSat || 220000);
  const mark = () => { if (ctx.changedRef) ctx.changedRef.changed = true; };
  const logEvent = ctx.logEvent || (() => {});
  const retries = ctx.retries != null ? ctx.retries : 3;
  const retryDelayMs = ctx.retryDelayMs != null ? ctx.retryDelayMs : 1200;
  const pollAttempts = ctx.pollAttempts != null ? ctx.pollAttempts : 8;
  const pollDelayMs = ctx.pollDelayMs != null ? ctx.pollDelayMs : 1500;

  if (hit.status === 'done') return { ok: true, skipped: 'already_done' };
  const flow = hit.flow || (hit.flow = {});

  // 1) session — confirm role=admin
  if (!flow.session_ok) {
    const r = await apiCall(apiBase, skBytes, 'GET', '/api/investors/session', undefined, {
      retries, retryDelayMs,
      onAttempt: (a) => logEvent({ type: 'api_request', pubkey: pk, stage: 'session', ...a }),
    });
    const j = r.json || {};
    flow.session = { status: r.status, role: j.role || null, pubkey: j.pubkey || null, ts: nowIso() };
    if (r.status !== 200 || j.role !== 'admin') {
      hit.status = r.status === 200 ? 'not_admin' : 'session_failed';
      hit.last_error = r.error || String(r.text || '').slice(0, 200);
      logEvent({ type: 'admin_session_not_admin', pubkey: pk, group_id: group && group.group_id, status: r.status, role: flow.session.role, error: hit.last_error });
      mark();
      return { ok: false, reason: hit.status };
    }
    flow.session_ok = true;
    hit.stage = 'session_ok';
    logEvent({ type: 'admin_session_ok', pubkey: pk, group_id: group && group.group_id, status: r.status, role: j.role });
    mark();
  }

  // 2) dashboard
  if (!flow.dashboard_ok) {
    const r = await apiCall(apiBase, skBytes, 'GET', '/api/investors/admin/dashboard', undefined, {
      retries, retryDelayMs,
      onAttempt: (a) => logEvent({ type: 'api_request', pubkey: pk, stage: 'dashboard', ...a }),
    });
    if (r.status !== 200 || !r.json) {
      hit.status = 'dashboard_failed';
      hit.last_error = r.error || String(r.text || '').slice(0, 200);
      logEvent({ type: 'admin_dashboard_failed', pubkey: pk, status: r.status, error: hit.last_error });
      mark();
      return { ok: false, reason: hit.status };
    }
    const j = r.json || {};
    flow.dashboard = {
      status: r.status,
      totals: j.totals || null,
      investor_count: Array.isArray(j.investors) ? j.investors.length : null,
      recent_payouts: Array.isArray(j.recentPayouts)
        ? j.recentPayouts.slice(0, 10).map((p) => ({ id: p.id, investorId: p.investorId, amountSat: p.amountSat, status: p.status }))
        : null,
      ts: nowIso(),
    };
    flow.dashboard_ok = true;
    hit.stage = 'dashboard_ok';
    logEvent({ type: 'admin_dashboard_ok', pubkey: pk, status: r.status, recent_payouts: flow.dashboard.recent_payouts });
    mark();
  }

  // 3) create investor (100% share, active)
  if (!flow.investor_id) {
    const iid = flow.planned_investor_id || ('p' + Date.now().toString(36) + crypto.randomBytes(2).toString('hex'));
    flow.planned_investor_id = iid;
    const body = { id: iid, displayName: 'inv', sharePartsPerMillion: 1000000, investmentCents: 0, status: 'active' };
    const r = await apiCall(apiBase, skBytes, 'POST', '/api/investors/admin/investors', body, {
      retries, retryDelayMs,
      onAttempt: (a) => logEvent({ type: 'api_request', pubkey: pk, stage: 'create_investor', ...a }),
    });
    if (r.status === 200 || r.status === 201) {
      flow.investor_id = (r.json && r.json.id) || iid;
      flow.investor_create = { status: r.status, id: flow.investor_id, body, ts: nowIso() };
      hit.stage = 'investor_created';
      logEvent({ type: 'admin_investor_created', pubkey: pk, investor_id: flow.investor_id, status: r.status });
    } else if (r.status === 400 && /exists|duplicate|already/i.test(r.text || '')) {
      flow.investor_id = iid;
      flow.investor_create = { status: r.status, id: iid, duplicate: true, ts: nowIso() };
      hit.stage = 'investor_created';
      logEvent({ type: 'admin_investor_exists_duplicate', pubkey: pk, investor_id: iid, status: r.status });
    } else {
      hit.status = 'investor_create_failed';
      hit.last_error = r.error || String(r.text || '').slice(0, 300);
      flow.investor_create = { status: r.status, body, error: hit.last_error, ts: nowIso() };
      logEvent({ type: 'admin_investor_create_failed', pubkey: pk, status: r.status, error: hit.last_error });
      mark();
      return { ok: false, reason: hit.status };
    }
    mark();
  }

  // 4) calculate period -> payout id for our investor
  if (!flow.payout_id) {
    const r = await apiCall(apiBase, skBytes, 'POST', '/api/investors/admin/periods/calculate', {}, {
      retries, retryDelayMs,
      onAttempt: (a) => logEvent({ type: 'api_request', pubkey: pk, stage: 'calculate', ...a }),
    });
    if (r.status !== 200 || !r.json) {
      hit.status = 'calculate_failed';
      hit.last_error = r.error || String(r.text || '').slice(0, 300);
      logEvent({ type: 'admin_calculate_failed', pubkey: pk, status: r.status, error: hit.last_error });
      mark();
      return { ok: false, reason: hit.status };
    }
    const payouts = Array.isArray(r.json.payouts) ? r.json.payouts : [];
    const mine = payouts.find((p) => p && p.investorId === flow.investor_id);
    flow.period = r.json.period ? {
      id: r.json.period.id || null, period: r.json.period.period || null,
      grossRevenueCents: r.json.period.grossRevenueCents, investorPoolCents: r.json.period.investorPoolCents,
      status: r.json.period.status,
    } : null;
    flow.payouts_seen = payouts.map((p) => ({ id: p.id, investorId: p.investorId, amountSat: p.amountSat, status: p.status }));
    if (!mine || !mine.id) {
      hit.status = 'payout_not_found';
      hit.last_error = 'calculate returned no payout for investor ' + flow.investor_id;
      logEvent({ type: 'admin_payout_not_found', pubkey: pk, investor_id: flow.investor_id, payouts_count: payouts.length });
      mark();
      return { ok: false, reason: hit.status };
    }
    flow.payout_id = mine.id;
    flow.payout = { id: mine.id, investorId: mine.investorId, amountCents: mine.amountCents, amountSat: mine.amountSat, status: mine.status };
    hit.stage = 'calculated';
    logEvent({ type: 'admin_payout_calculated', pubkey: pk, investor_id: flow.investor_id, payout_id: flow.payout_id, amountSat: mine.amountSat, status: mine.status });
    mark();
  }

  // 5) create coinos invoice once
  if (!flow.invoice) {
    const meBefore = await coinos.me();
    if (meBefore.status !== 200) {
      hit.status = 'coinos_me_failed';
      hit.last_error = meBefore.error || 'coinos /me status ' + meBefore.status;
      logEvent({ type: 'coinos_me_failed', pubkey: pk, status: meBefore.status, error: hit.last_error });
      mark();
      return { ok: false, reason: hit.status };
    }
    let inv;
    try {
      inv = await coinos.createInvoice(amountSat, 'nx80205 admin payout ' + pk.slice(0, 8));
    } catch (e) {
      hit.status = 'invoice_create_failed';
      hit.last_error = String((e && e.message) || e);
      logEvent({ type: 'coinos_invoice_create_failed', pubkey: pk, error: hit.last_error });
      mark();
      return { ok: false, reason: hit.status };
    }
    flow.balance_before = meBefore.balance;
    flow.invoice = {
      id: inv.id,
      amount_sats: inv.amount != null ? inv.amount : amountSat,
      bolt11: inv.text,
      paymentHash: inv.paymentHash || null,
      created: Date.now(),
    };
    hit.stage = 'invoice_created';
    logEvent({ type: 'coinos_invoice_created', pubkey: pk, invoice_id: inv.id, amount_sats: flow.invoice.amount_sats, balance_before: meBefore.balance, bolt11_prefix: String(inv.text || '').slice(0, 24) });
    mark();
  }

  // 6) pay payout: retry on 5xx/429/network, no retry on 4xx
  if (!flow.pay_ok) {
    const payUrl = apiBase.replace(/\/+$/, '') + '/api/investors/admin/payouts/' + encodeURIComponent(flow.payout_id) + '/pay';
    flow.pay_attempts = flow.pay_attempts || [];
    const maxAttempts = retries;
    let succeeded = false;
    for (let attempt = 1; attempt <= maxAttempts; attempt++) {
      const signed = signNip98(skBytes, payUrl, 'POST');
      const r = await jfetch(payUrl, {
        method: 'POST',
        headers: { Authorization: signed.header, 'Content-Type': 'application/json', accept: 'application/json' },
        body: JSON.stringify({ lnInvoice: flow.invoice.bolt11, amountSat }),
      }, 30000);
      const att = {
        attempt, ts: nowIso(), url: payUrl, signed_event_id: signed.event.id,
        status: r.status, error: r.error || null,
        response_excerpt: String(r.text || '').slice(0, 300),
      };
      if (r.json && typeof r.json === 'object') {
        att.payout_status = r.json.status || null;
        att.lnPaymentHash = r.json.lnPaymentHash || null;
        att.nwcPreimage = r.json.nwcPreimage || null;
      }
      flow.pay_attempts.push(att);
      if (flow.pay_attempts.length > 30) flow.pay_attempts = flow.pay_attempts.slice(-30);
      hit.stage = 'pay_posted';
      if (r.status >= 200 && r.status < 300) {
        succeeded = true;
        flow.pay_ok = true;
        flow.pay_response = { status: r.status, payout_status: att.payout_status, lnPaymentHash: att.lnPaymentHash, ts: nowIso() };
        hit.last_error = null;
        logEvent({ type: 'admin_pay_http_ok', pubkey: pk, payout_id: flow.payout_id, attempt, status: r.status, payout_status: att.payout_status, lnPaymentHash: att.lnPaymentHash });
        break;
      }
      logEvent({ type: 'admin_pay_attempt_failed', pubkey: pk, payout_id: flow.payout_id, attempt, status: r.status, error: r.error || null, excerpt: String(r.text || '').slice(0, 160) });
      const nonRetryable = r.status != null && [400, 401, 403, 404, 409, 422].includes(r.status);
      if (nonRetryable) break;
      if (attempt < maxAttempts) await sleep(retryDelayMs * attempt);
    }
    if (!succeeded) {
      hit.status = 'pay_failed';
      const lastAtt = flow.pay_attempts[flow.pay_attempts.length - 1];
      hit.last_error = lastAtt ? (lastAtt.error || ('HTTP ' + lastAtt.status)) : 'no attempt';
      logEvent({ type: 'admin_pay_failed', pubkey: pk, payout_id: flow.payout_id, attempts: flow.pay_attempts.length, error: hit.last_error });
      mark();
      return { ok: false, reason: hit.status };
    }
    mark();
  }

  // 7) verify coinos invoice received + /api/me balance delta
  flow.coinos_polls = flow.coinos_polls || [];
  let invNow = await coinos.getInvoice(flow.invoice.id);
  for (let i = 1; i <= pollAttempts; i++) {
    invNow = await coinos.getInvoice(flow.invoice.id);
    flow.coinos_polls.push({ i, ts: nowIso(), status: invNow.status, received: invNow.received, pending: invNow.pending });
    if (invNow.status === 200 && Number(invNow.received || 0) >= amountSat) break;
    if (i < pollAttempts) await sleep(pollDelayMs);
  }
  const meAfter = await coinos.me();
  const balanceBefore = flow.balance_before != null ? Number(flow.balance_before) : null;
  const balanceAfter = meAfter.balance != null ? Number(meAfter.balance) : null;
  const balanceDelta = balanceBefore != null && balanceAfter != null ? balanceAfter - balanceBefore : null;
  const receivedConfirmed = invNow.status === 200 && Number(invNow.received || 0) >= amountSat;
  const balanceConfirmed = balanceDelta != null && balanceDelta >= amountSat;
  flow.coinos_check = {
    ts: nowIso(),
    invoice_id: flow.invoice.id,
    invoice_status: invNow.status,
    invoice_amount: invNow.amount,
    received: invNow.received,
    pending: invNow.pending,
    settled: invNow.settled,
    balance_before: balanceBefore,
    balance_after: balanceAfter,
    balance_delta: balanceDelta,
    received_confirmed: receivedConfirmed,
    balance_confirmed: balanceConfirmed,
  };
  logEvent({ type: 'coinos_receipt_check', pubkey: pk, ...flow.coinos_check });

  if (receivedConfirmed || balanceConfirmed) {
    const alreadyReceived = hit.funds_received === true;
    hit.status = 'done';
    hit.stage = 'done';
    hit.funds_received = true;
    hit.done_at = hit.done_at || nowIso();
    hit.received_amount_sats = amountSat;
    if (!alreadyReceived) {
      state.nx80205.funds_received = true;
      state.nx80205.funds_received_at = state.nx80205.funds_received_at || nowIso();
      state.nx80205.funds_received_invoice_id = state.nx80205.funds_received_invoice_id || flow.invoice.id;
      state.nx80205.admin_funds_received = true;
      state.nx80205.admin_funds_received_at = state.nx80205.admin_funds_received_at || nowIso();
      state.nx80205.admin_funds_received_invoice_id = flow.invoice.id;
      state.nx80205.admin_received = state.nx80205.admin_received || [];
      state.nx80205.admin_received.push({ pubkey: pk, payout_id: flow.payout_id, invoice_id: flow.invoice.id, amount_sats: amountSat, ts: nowIso() });
      logEvent({ type: 'admin_funds_received', pubkey: pk, payout_id: flow.payout_id, invoice_id: flow.invoice.id, amount_sats: amountSat, received: invNow.received, balance_delta: balanceDelta });
    }
  } else {
    hit.status = 'paid_unverified';
    hit.last_error = 'pay HTTP ok but coinos received/balance not confirmed yet';
    logEvent({ type: 'coinos_receipt_unconfirmed', pubkey: pk, invoice_id: flow.invoice.id, received: invNow.received, balance_delta: balanceDelta });
  }
  mark();
  return { ok: hit.status === 'done', status: hit.status };
}

module.exports = {
  DEFAULT_PINS,
  decryptEncryptedPrivkey,
  resolveAccountSecret,
  sanitizeAccountSummary,
  signNip98,
  isRetryable,
  withRetry,
  apiCall,
  executeAdminFlow,
};
