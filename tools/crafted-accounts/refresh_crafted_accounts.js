#!/usr/bin/env node
'use strict';

// Manual / scheduled entry point for the crafted-pubkey admin-latest maintenance.
//   node tools/crafted-accounts/refresh_crafted_accounts.js [--force] [--check]
// State-throttled: acts only when state.crafted_accounts.last_success_at is older than
// CRAFTED_ACCOUNTS_INTERVAL_SEC (default 10800s = 3h). --check only prints the current
// schedule and the crafted pubkey it would create (no network).

const fs = require('fs');
const path = require('path');

const repoRoot = path.join(__dirname, '..', '..');
const modPath = path.join(repoRoot, 'src', 'crafted_accounts.js');

(async () => {
  const args = process.argv.slice(2);
  const force = args.includes('--force');
  const check = args.includes('--check');
  const statePath = process.env.STATE_PATH || path.join(repoRoot, 'state', 'state.json');
  const apiBase = (process.env.NOSTRIA_API_BASE || 'https://api.nostria.app').replace(/\/+$/, '');
  const mod = require(modPath);

  if (check) {
    const naddrs = mod.craftedNaddrs();
    let state = {};
    try { state = JSON.parse(fs.readFileSync(statePath, 'utf8')); } catch (e) {}
    const ca = state.crafted_accounts || {};
    const nowMs = Date.now();
    const windowSec = Number(process.env.CRAFTED_ACCOUNTS_WINDOW_SEC || mod.DEFAULT_WINDOW_SEC);
    const recent = (Array.isArray(ca.created) ? ca.created : []).filter((r) => {
      const ms = Number(r.ts_ms) || (r.ts ? Date.parse(r.ts) : 0) || 0;
      return ms >= nowMs - windowSec * 1000;
    });
    console.log('CRAFTED_CHECK ' + JSON.stringify({
      state_path: statePath,
      naddr: naddrs[0],
      naddr_count: naddrs.length,
      interval_sec: Number(process.env.CRAFTED_ACCOUNTS_INTERVAL_SEC || mod.DEFAULT_INTERVAL_SEC),
      window_sec: windowSec,
      account_target: Number(process.env.CRAFTED_ACCOUNTS_TARGET || mod.DEFAULT_ACCOUNT_TARGET),
      payment_target: Number(process.env.CRAFTED_PAYMENTS_TARGET || mod.DEFAULT_PAYMENT_TARGET),
      batch_max: Number(process.env.CRAFTED_ACCOUNTS_BATCH_MAX || mod.DEFAULT_BATCH_MAX),
      last_success_iso: ca.last_success_iso || null,
      last_attempt_iso: ca.last_attempt_iso || null,
      created_count: Array.isArray(ca.created) ? ca.created.length : 0,
      recent_accounts: recent.filter((r) => r.account).length,
      recent_payments: recent.filter((r) => r.payment).length,
      sample_pubkey_prefix: ca.created && ca.created.length
        ? String(ca.created[ca.created.length - 1].pubkey || '').slice(0, 48) : null,
    }));
    return;
  }

  const r = await mod.maybeRunCraftedAccounts({ statePath, apiBase }, { force });
  console.log('CRAFTED_ACCOUNTS ' + JSON.stringify(r));
  if (!r.skipped && r.ok === false) process.exitCode = 1;
})().catch((e) => {
  console.error('CRAFTED_ACCOUNTS_ERROR ' + (e && e.stack ? e.stack : e));
  process.exit(1);
});
