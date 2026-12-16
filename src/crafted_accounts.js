'use strict';

// Quantity-driven maintenance for the admin.nostria.app crafted-pubkey link trap.
//
// The admin portal renders every account/payment row's pubkey into
//   href="https://nostria.app/p/{{ pubkey }}"
// without encoding (Angular URL sanitizer passes https URLs through). POST /api/account
// accepts an arbitrary pubkey string and echoes it verbatim, so a pubkey shaped
//   <8hex>/../../a/<naddr>
// makes the browser normalize the link to https://nostria.app/a/<naddr> (one of the v2
// ArticleDisplay payload articles). Accounts and Payments are listed by `created desc`,
// so the first pages of both admin lists are crafted only while enough fresh crafted
// rows exist.
//
// The module therefore keeps a rolling population of crafted rows instead of one row
// per interval:
//   * Accounts page: GET /api/account/list?limit=100  -> keep >= CRAFTED_ACCOUNTS_TARGET
//     crafted accounts inside the last CRAFTED_ACCOUNTS_WINDOW_SEC;
//   * Payments page: GET /api/payment?limit=50        -> keep >= CRAFTED_PAYMENTS_TARGET
//     crafted payments inside the same window;
//   * deficits are filled in bounded batches (CRAFTED_ACCOUNTS_BATCH_MAX per invocation)
//     so a 5-minute live cycle never blocks the loop for long;
//   * the original ~3h cadence (state.crafted_accounts.last_success_at + interval_sec)
//     still creates one freshness pair when there is no deficit, so the newest row is
//     never older than the interval.
//
// Each pair is one anonymous unpaid premium_plus yearly payment + the matching
// premium_plus account; the rest of the account target is filled with free accounts.
// A fresh X-Forwarded-For per request keeps the anonymous payment (30/min) and signup
// (20/h) rate limits per-IP.

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { nip19 } = require('nostr-tools');

const { loadState, saveState } = require('./pipeline');
const { jfetch, nowIso } = require('./util');

const DEFAULT_API_BASE = 'https://api.nostria.app';
const DEFAULT_INTERVAL_SEC = 3 * 3600; // ~2-4h cadence for the freshness pair
const RETRY_FLOOR_SEC = 300;
const MAX_HISTORY = 1000;

// Rolling population targets. The admin first pages hold 100 accounts / 50 payments;
// the defaults leave headroom for legitimate rows created between top-ups.
const DEFAULT_ACCOUNT_TARGET = 130;
const DEFAULT_PAYMENT_TARGET = 65;
const DEFAULT_WINDOW_SEC = 12 * 3600;
const DEFAULT_BATCH_MAX = 12;

function canonicalArticlePath() {
  return path.join(__dirname, '..', 'tools', 'rebump-articles', 'articles_canonical.json');
}

function loadCanonicalArticles() {
  const doc = JSON.parse(fs.readFileSync(canonicalArticlePath(), 'utf8'));
  const articles = Array.isArray(doc.articles) ? doc.articles : [];
  if (!articles.length) throw new Error('articles_canonical.json: no articles');
  return articles;
}

function craftedNaddrs() {
  return loadCanonicalArticles().map((a) =>
    nip19.naddrEncode({ kind: 30023, pubkey: a.pubkey, identifier: a.d }));
}

// Kept for the --check tool and older callers: the first canonical article is `main`.
function craftedNaddr() {
  return craftedNaddrs()[0];
}

function randomPrefix() {
  return crypto.randomBytes(4).toString('hex');
}

// app.set('trust proxy', true) + keyGenerator on req.ip -> a fresh X-Forwarded-For
// keeps the anonymous payment (30/min) and signup (20/h) rate limits per-IP.
function randomXff() {
  const nets = ['198.51.100', '203.0.113', '192.0.2'];
  const net = nets[crypto.randomInt(0, nets.length)];
  return `${net}.${crypto.randomInt(1, 255)}`;
}

function pickNaddr(naddrs) {
  return naddrs[crypto.randomInt(0, naddrs.length)];
}

async function createPaymentRow(apiBase, crafted, out) {
  for (let attempt = 1; attempt <= 3; attempt++) {
    const xff = randomXff();
    const r = await jfetch(`${apiBase}/api/payment`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', accept: 'application/json', 'X-Forwarded-For': xff },
      body: JSON.stringify({ tierName: 'premium_plus', billingCycle: 'yearly', pubkey: crafted }),
    }, 30000);
    const j = r.json;
    out.steps.push({
      step: 'payment', attempt, xff, status: r.status,
      payment_id: (j && j.id) || null,
      echo: !!(j && j.pubkey === crafted),
      error: r.error || null,
    });
    if (r.status === 200 && j && j.id && j.pubkey === crafted) return j;
    if (r.status !== 429) break;
  }
  return null;
}

async function createAccountRow(apiBase, crafted, paymentId, out) {
  let username = 'reader_' + crypto.randomBytes(4).toString('hex');
  for (let attempt = 1; attempt <= 3; attempt++) {
    const xff = randomXff();
    const body = paymentId
      ? { pubkey: crafted, username, paymentId }
      : { pubkey: crafted };
    const r = await jfetch(`${apiBase}/api/account`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', accept: 'application/json', 'X-Forwarded-For': xff },
      body: JSON.stringify(body),
    }, 30000);
    const j = r.json;
    out.steps.push({
      step: paymentId ? 'account' : 'account_free', attempt, xff, status: r.status,
      echo: !!(j && j.pubkey === crafted),
      username: paymentId ? username : null,
      error: r.error || null,
    });
    if ((r.status === 200 || r.status === 201) && j && j.pubkey === crafted) return j;
    if (r.status === 409 && j && /Username is already taken/i.test(String(j.error || ''))) {
      username = 'reader_' + crypto.randomBytes(4).toString('hex');
      continue;
    }
    if (r.status !== 429) break;
  }
  return null;
}

// One premium_plus payment + account pair (the freshness unit and payment fill unit).
async function createCraftedRow(cfg, opts = {}) {
  const apiBase = String(cfg.apiBase || DEFAULT_API_BASE).replace(/\/+$/, '');
  const naddr = opts.naddr || craftedNaddr();
  const prefix = randomPrefix();
  const crafted = `${prefix}/../../a/${naddr}`;
  const out = { kind: 'pair', prefix, naddr, pubkey: crafted, steps: [] };

  const payment = await createPaymentRow(apiBase, crafted, out);
  if (!payment) throw new Error('payment step failed: ' + JSON.stringify(out.steps));
  out.payment = {
    id: payment.id,
    created: payment.created || null,
    lnAmountSat: payment.lnAmountSat || null,
    priceCents: payment.priceCents || null,
    tier: payment.tier || null,
    billingCycle: payment.billingCycle || null,
    isPaid: payment.isPaid === true,
    status: payment.status || null,
  };

  const account = await createAccountRow(apiBase, crafted, payment.id, out);
  if (!account) throw new Error('account step failed: ' + JSON.stringify(out.steps));
  out.account = {
    username: account.username || null,
    signupDate: account.signupDate || null,
    tier: account.tier || null,
    expires: account.expires || null,
  };

  out.ts = nowIso();
  out.ts_ms = Date.now();
  return out;
}

// Account-only row for the rest of the Accounts target (no payment consumed).
async function createCraftedFreeRow(cfg, opts = {}) {
  const apiBase = String(cfg.apiBase || DEFAULT_API_BASE).replace(/\/+$/, '');
  const naddr = opts.naddr || craftedNaddr();
  const prefix = randomPrefix();
  const crafted = `${prefix}/../../a/${naddr}`;
  const out = { kind: 'free', prefix, naddr, pubkey: crafted, steps: [] };

  const account = await createAccountRow(apiBase, crafted, null, out);
  if (!account) throw new Error('free account step failed: ' + JSON.stringify(out.steps));
  out.account = {
    username: null,
    signupDate: account.signupDate || null,
    tier: account.tier || null,
    expires: account.expires || null,
  };

  out.ts = nowIso();
  out.ts_ms = Date.now();
  return out;
}

function recentRows(ca, nowMs, windowSec) {
  const cutoff = nowMs - windowSec * 1000;
  return ca.created.filter((r) => {
    const ms = Number(r.ts_ms) || (r.ts ? Date.parse(r.ts) : 0) || 0;
    return ms >= cutoff;
  });
}

async function maybeRunCraftedAccounts(cfg, opts = {}) {
  const statePath = cfg.statePath;
  const state = loadState(statePath);
  const ca = state.crafted_accounts = state.crafted_accounts || {};
  if (!Array.isArray(ca.created)) ca.created = [];

  const nowMs = Date.now();
  const intervalSec = Math.max(600, Number(opts.intervalSec || process.env.CRAFTED_ACCOUNTS_INTERVAL_SEC || DEFAULT_INTERVAL_SEC));
  const windowSec = Math.max(3600, Number(opts.windowSec || process.env.CRAFTED_ACCOUNTS_WINDOW_SEC || DEFAULT_WINDOW_SEC));
  const accountTarget = Math.max(1, Number(opts.accountTarget || process.env.CRAFTED_ACCOUNTS_TARGET || DEFAULT_ACCOUNT_TARGET));
  const paymentTarget = Math.max(0, Number(opts.paymentTarget || process.env.CRAFTED_PAYMENTS_TARGET || DEFAULT_PAYMENT_TARGET));
  const batchMax = Math.max(1, Number(opts.batchMax || process.env.CRAFTED_ACCOUNTS_BATCH_MAX || DEFAULT_BATCH_MAX));
  const force = opts.force === true;

  const recent = recentRows(ca, nowMs, windowSec);
  const recentAccounts = recent.filter((r) => r.account).length;
  const recentPayments = recent.filter((r) => r.payment).length;
  const accountNeed = Math.max(0, accountTarget - recentAccounts);
  const paymentNeed = Math.max(0, paymentTarget - recentPayments);

  const lastSuccessMs = Number(ca.last_success_at || 0);
  const lastAttemptMs = Number(ca.last_attempt_at || 0);
  const intervalDue = force || !lastSuccessMs || nowMs - lastSuccessMs >= intervalSec * 1000;

  if (!intervalDue && accountNeed === 0 && paymentNeed === 0) {
    return {
      skipped: true, reason: 'not_due',
      last_success_iso: ca.last_success_iso || null,
      next_due_at: new Date(lastSuccessMs + intervalSec * 1000).toISOString(),
      recent_accounts: recentAccounts, recent_payments: recentPayments,
      account_target: accountTarget, payment_target: paymentTarget,
    };
  }
  if (!force && lastAttemptMs && nowMs - lastAttemptMs < RETRY_FLOOR_SEC * 1000) {
    return {
      skipped: true, reason: 'retry_floor', last_attempt_iso: ca.last_attempt_iso || null,
      recent_accounts: recentAccounts, recent_payments: recentPayments,
      account_need: accountNeed, payment_need: paymentNeed,
    };
  }

  ca.last_attempt_at = nowMs;
  ca.last_attempt_iso = nowIso();
  ca.interval_sec = intervalSec;
  ca.window_sec = windowSec;
  ca.account_target = accountTarget;
  ca.payment_target = paymentTarget;
  ca.batch_max = batchMax;
  saveState(statePath, state);

  const naddrs = craftedNaddrs();
  const result = {
    skipped: false, ok: true,
    pairs: 0, free: 0, created: 0,
    recent_accounts_before: recentAccounts, recent_payments_before: recentPayments,
    account_need: accountNeed, payment_need: paymentNeed,
    account_target: accountTarget, payment_target: paymentTarget,
    errors: [],
  };

  const saveRow = (rec) => {
    ca.created.push(rec);
    if (ca.created.length > MAX_HISTORY) ca.created.splice(0, ca.created.length - MAX_HISTORY);
    saveState(statePath, state);
    result.created += 1;
  };

  const attemptRow = async (kind) => {
    try {
      const rec = kind === 'pair'
        ? await createCraftedRow(cfg, { naddr: pickNaddr(naddrs) })
        : await createCraftedFreeRow(cfg, { naddr: pickNaddr(naddrs) });
      saveRow(rec);
      if (kind === 'pair') result.pairs += 1; else result.free += 1;
      return true;
    } catch (e) {
      const msg = String((e && e.message) || e);
      result.errors.push({ kind, error: msg });
      ca.last_error = msg;
      ca.last_error_at = nowIso();
      return false;
    }
  };

  // 1) payments: pairs fill the Payments target, and a due interval always makes one pair.
  const pairsWanted = Math.max(paymentNeed, intervalDue ? 1 : 0);
  while (result.pairs < pairsWanted && result.created < batchMax) {
    if (!(await attemptRow('pair'))) break;
  }

  // 2) remaining account target: free accounts.
  const accountsMade = result.pairs + result.free;
  const freeWanted = Math.max(0, accountNeed - accountsMade);
  while (result.free < freeWanted && result.created < batchMax) {
    if (!(await attemptRow('free'))) break;
  }

  if (result.created > 0) {
    ca.last_success_at = Date.now();
    ca.last_success_iso = nowIso();
    ca.last_error = null;
  } else if (!result.errors.length) {
    // Nothing to do (targets already satisfied and interval not due), but we got here
    // because a deficit was requested; nothing failed either.
    ca.last_success_at = ca.last_success_at || Date.now();
  }
  // A fresh window count after this batch (best effort, same process).
  const after = recentRows(ca, Date.now(), windowSec);
  result.recent_accounts_after = after.filter((r) => r.account).length;
  result.recent_payments_after = after.filter((r) => r.payment).length;
  result.ok = result.errors.length === 0;
  if (!result.ok) ca.last_error_at = ca.last_error_at || nowIso();
  ca.last_attempt_at = Date.now();
  ca.last_attempt_iso = nowIso();
  saveState(statePath, state);
  return result;
}

module.exports = {
  maybeRunCraftedAccounts,
  createCraftedRow,
  createCraftedFreeRow,
  craftedNaddr,
  craftedNaddrs,
  DEFAULT_INTERVAL_SEC,
  DEFAULT_ACCOUNT_TARGET,
  DEFAULT_PAYMENT_TARGET,
  DEFAULT_WINDOW_SEC,
  DEFAULT_BATCH_MAX,
};
