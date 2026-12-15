'use strict';

// Replay a pre-signed admin NX80263 payToken against
// POST /api/investors/admin/payouts/:id/pay and verify arrival via coinos.
//
// Wire format (confirmed from nostria-service src/routes/investors.ts):
//   Authorization: Nostr <base64(JSON event)>   (kind 27235, u=<payUrl>, method=POST)
//   Content-Type: application/json
//   body: {"lnInvoice":"lnbc...","amountSat":220000}
// NIP-98 does not bind the body, so a valid payToken can be replayed with our invoice.

const { jfetch, sleep } = require('./util');

async function replayPayout(opts) {
  const {
    payUrl,
    payToken,
    amountSat = 220000,
    coinos,
    memo,
    retries = 3,
    retryDelayMs = 1500,
    invoicePollAttempts = 6,
    invoicePollDelayMs = 1500,
  } = opts;
  if (!coinos || !coinos.base || !coinos.token) throw new Error('coinos creds required');
  if (!payUrl || !payToken) throw new Error('payUrl + payToken required');

  const authHeader = /^Nostr\s+/i.test(String(payToken)) ? String(payToken) : 'Nostr ' + String(payToken);
  const result = {
    ts: new Date().toISOString(),
    payUrl,
    amountSat,
    ok: false,
    attempts: [],
    invoice_polls: [],
  };

  // Stage 1: coinos balance before.
  const meBefore = await jfetch(coinos.base + '/me', { headers: { authorization: 'Bearer ' + coinos.token } }, 25000);
  result.baseline_balance = meBefore.json && meBefore.json.balance !== undefined ? Number(meBefore.json.balance) : null;

  // Stage 2: open a fresh invoice of amountSat.
  const invResp = await jfetch(coinos.base + '/invoice', {
    method: 'POST',
    headers: { authorization: 'Bearer ' + coinos.token, 'content-type': 'application/json' },
    body: JSON.stringify({ invoice: { amount: amountSat, type: 'lightning', memo: memo || ('nx80263 replay ' + result.ts) } }),
  }, 30000);
  const invJson = invResp.json || {};
  if (invResp.status !== 200 || !invJson.id || !invJson.text) {
    result.stop_reason = 'invoice_create_failed';
    result.error = String(invResp.text || invResp.error || '').slice(0, 300);
    return result;
  }
  const invoiceId = invJson.id;
  const bolt11 = invJson.text;
  result.invoice_id = invoiceId;
  result.bolts_prefix = String(bolt11).slice(0, 24);

  // Stage 3: POST payUrl with Authorization: Nostr <payToken> and {lnInvoice, amountSat}.
  for (let attempt = 1; attempt <= retries; attempt++) {
    const att = { attempt, ts: new Date().toISOString() };
    const r = await jfetch(payUrl, {
      method: 'POST',
      headers: { Authorization: authHeader, 'Content-Type': 'application/json' },
      body: JSON.stringify({ lnInvoice: bolt11, amountSat }),
    }, 25000);
    att.status = r.status;
    att.body = String(r.text || r.error || '').slice(0, 500);
    if (r.json && typeof r.json === 'object') {
      att.api_status = r.json.status !== undefined ? r.json.status : null;
      att.api_error = r.json.error || null;
      att.lnPaymentHash = r.json.lnPaymentHash || null;
      att.nwcPreimage = r.json.nwcPreimage || null;
    }
    result.attempts.push(att);
    if (r.status !== null && r.status >= 200 && r.status < 300) {
      result.http_ok = true;
      result.stop_reason = 'http_2xx';
      break;
    }
    if (r.status !== null && [400, 401, 403, 404, 409, 422].includes(r.status)) {
      result.http_ok = false;
      result.stop_reason = 'http_' + r.status;
      break;
    }
    result.http_ok = false;
    result.stop_reason = 'retryable_' + (r.status === null ? 'network' : r.status);
    if (attempt < retries) await sleep(retryDelayMs * attempt);
  }

  // Stage 4: poll coinos invoice received + /api/me balance delta.
  for (let i = 1; i <= invoicePollAttempts; i++) {
    const inv = await jfetch(coinos.base + '/invoice/' + encodeURIComponent(invoiceId), {
      headers: { authorization: 'Bearer ' + coinos.token },
    }, 25000);
    const rec = inv.json && inv.json.received !== undefined ? Number(inv.json.received) : null;
    result.invoice_polls.push({ i, status: inv.status, received: rec, pending: inv.json ? inv.json.pending : null });
    if (rec !== null && rec >= amountSat) { result.received_confirmed = true; break; }
    if (i < invoicePollAttempts) await sleep(invoicePollDelayMs);
  }

  const meAfter = await jfetch(coinos.base + '/me', { headers: { authorization: 'Bearer ' + coinos.token } }, 25000);
  const balanceAfter = meAfter.json && meAfter.json.balance !== undefined ? Number(meAfter.json.balance) : null;
  result.balance_delta = (result.baseline_balance !== null && balanceAfter !== null)
    ? balanceAfter - result.baseline_balance : null;
  result.balance_confirmed = result.balance_delta !== null && result.balance_delta >= amountSat;
  result.received_or_balance_confirmed = !!(result.received_confirmed || result.balance_confirmed);
  result.ok = !!(result.http_ok && result.received_or_balance_confirmed);
  return result;
}

module.exports = { replayPayout };
