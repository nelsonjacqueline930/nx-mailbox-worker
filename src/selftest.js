'use strict';

// End-to-end mock self-test (workflow_dispatch mode=selftest).
// Spins up local mock email / coinos / NIP-47 wallet / admin payout endpoints,
// generates fixtures for NX80205 + NX80263 + NXZAP, runs the real pipeline twice
// (second run proves state dedup), and asserts every stage.

const http = require('http');
const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const WebSocket = require('ws');
const nt = require('nostr-tools');
const { runCycle } = require('./pipeline');
const { decryptState } = require('./crypto');

const EXPECTED_CB = 'https://coinos.io/api/lnurl/selftest?amount=220000000#';

function readBody(req) {
  return new Promise((resolve) => {
    let d = '';
    req.on('data', (c) => { d += c; });
    req.on('end', () => resolve(d));
  });
}

function jsonReply(res, status, obj, extraHeaders = {}) {
  const b = JSON.stringify(obj);
  res.writeHead(status, { 'content-type': 'application/json', ...extraHeaders });
  res.end(b);
}

function matchFilter(ev, f) {
  if (!f || typeof f !== 'object') return false;
  if (f.ids && !f.ids.some((id) => ev.id === id || ev.id.startsWith(id))) return false;
  if (f.authors && !f.authors.includes(ev.pubkey)) return false;
  if (f.kinds && !f.kinds.includes(ev.kind)) return false;
  if (f['#p'] && !f['#p'].some((p) => ev.tags.some((t) => t[0] === 'p' && t[1] === p))) return false;
  if (f['#e'] && !f['#e'].some((e) => ev.tags.some((t) => t[0] === 'e' && t[1] === e))) return false;
  if (f.since && ev.created_at < f.since) return false;
  if (f.until && ev.created_at > f.until) return false;
  return true;
}

function cleanEvent(ev) {
  return { kind: ev.kind, created_at: ev.created_at, tags: ev.tags, content: ev.content, pubkey: ev.pubkey, id: ev.id, sig: ev.sig };
}

function startMockServer(mock) {
  const events = [];
  const subs = new Map();
  const clients = new Set();

  function broadcast(ev) {
    for (const ws of clients) {
      const sm = subs.get(ws);
      if (!sm) continue;
      for (const [subId, filters] of sm.entries()) {
        if (filters.some((f) => matchFilter(ev, f))) {
          try { if (ws.readyState === 1) ws.send(JSON.stringify(['EVENT', subId, ev])); } catch (e) {}
        }
      }
    }
  }

  function handleNwcRequest(ev) {
    let plain;
    try {
      plain = nt.nip04.decrypt(mock.nwc.walletSkHex, ev.pubkey, ev.content);
    } catch (e) {
      mock.nwc.log.push({ type: 'decrypt_failed', error: String(e) });
      return;
    }
    let req = {};
    try { req = JSON.parse(plain); } catch (e) {}
    mock.nwc.log.push({ type: 'request', method: req.method, id: ev.id });
    let result = null;
    let error = null;

    if (req.method === 'get_balance') {
      result = { balance: 500000000 }; // 500,000 sats
    } else if (req.method === 'list_transactions') {
      result = {
        transactions: [{
          type: 'incoming', state: 'settled', invoice: 'lnbcmockselftest', payment_hash: '33'.repeat(32),
          amount: 500000000, fees_paid: 0,
          created_at: Math.floor(Date.now() / 1000) - 100,
          settled_at: Math.floor(Date.now() / 1000) - 90,
        }],
      };
    } else if (req.method === 'pay_invoice') {
      const inv = req.params && req.params.invoice;
      mock.nwc.payInvoiceCount++;
      const m = String(inv || '').match(/^lnbcmock(\d+)_(.+)$/);
      const amt = m ? Number(m[1]) : null;
      mock.nwc.payDecodedAmounts.push(amt);
      if (m && amt === 220000 && mock.coinos.invoices[m[2]]) {
        const rec = mock.coinos.invoices[m[2]];
        if (rec.received < rec.amount) {
          mock.coinos.main.balance += rec.amount - rec.received;
          rec.received = rec.amount;
        }
        result = { preimage: crypto.randomBytes(32).toString('hex'), fees_paid: 0 };
        mock.nwc.log.push({ type: 'pay_invoice_ok', amount: amt, invoice_id: m[2] });
      } else {
        error = { code: 'OTHER', message: 'unexpected invoice ' + String(inv).slice(0, 40) };
      }
    } else {
      error = { code: 'NOT_IMPLEMENTED', message: 'unknown method ' + req.method };
    }

    const resp = error ? { result_type: req.method, error } : { result_type: req.method, result };
    const respEv = nt.finalizeEvent({
      kind: 23195,
      created_at: Math.floor(Date.now() / 1000),
      tags: [['p', ev.pubkey], ['e', ev.id]],
      content: nt.nip04.encrypt(mock.nwc.walletSkHex, ev.pubkey, JSON.stringify(resp)),
    }, mock.nwc.walletSk);
    events.push(respEv);
    broadcast(respEv);
  }

  const server = http.createServer(async (req, res) => {
    const u = new URL(req.url, 'http://127.0.0.1');
    const rawBody = await readBody(req);
    let body = null;
    try { body = JSON.parse(rawBody || '{}'); } catch (e) {}

    // ---------------- mock email service ----------------
    if (req.method === 'POST' && u.pathname === '/login') {
      if (!body || body.password !== mock.email.password) return jsonReply(res, 401, { success: false, error: 'bad password' });
      return jsonReply(res, 200, { success: true }, { 'set-cookie': `session=${mock.email.session}; Path=/; HttpOnly` });
    }
    if (req.method === 'GET' && u.pathname === '/api/outlook-upload-accounts') {
      const cookie = req.headers['cookie'] || '';
      if (!cookie.includes('session=' + mock.email.session)) return jsonReply(res, 401, { need_login: true });
      const kw = u.searchParams.get('keyword') || '';
      const page = Number(u.searchParams.get('page') || 1);
      const pageSize = Number(u.searchParams.get('page_size') || 20);
      const all = mock.email.items.filter((it) => String(it.remark || '').includes(kw));
      const slice = all.slice((page - 1) * pageSize, page * pageSize);
      return jsonReply(res, 200, {
        success: true, items: slice, total: all.length, page, page_size: pageSize,
        total_pages: Math.max(1, Math.ceil(all.length / pageSize)),
      });
    }
    if (req.method === 'POST' && u.pathname === '/api/external/outlook/upload') {
      if ((req.headers['x-api-key'] || '') !== mock.email.apiKey) return jsonReply(res, 401, { success: false, error: 'bad api key' });
      mock.email.zapRecords.push({ body, ts: Date.now() });
      return jsonReply(res, 200, { success: true, id: mock.email.zapRecords.length });
    }

    // ---------------- mock GitHub Pages LNURL info ----------------
    if (req.method === 'GET' && u.pathname === '/.well-known/lnurlp/zapx') {
      return jsonReply(res, 200, mock.lnurlInfo);
    }

    // ---------------- mock coinos ----------------
    if (u.pathname.startsWith('/coinos/api/')) {
      const sub = u.pathname.slice('/coinos/api'.length);
      const auth = req.headers['authorization'] || '';
      const isMain = auth === 'Bearer ' + mock.coinos.main.token;
      const isSecond = auth === 'Bearer ' + mock.coinos.second.token;
      if (!isMain && !isSecond) return jsonReply(res, 401, { error: 'unauthorized' });

      if (sub === '/me' && req.method === 'GET') {
        const acct = isMain ? mock.coinos.main : mock.coinos.second;
        return jsonReply(res, 200, { balance: acct.balance, username: acct.username, id: acct.username });
      }
      if (sub === '/invoice' && req.method === 'POST') {
        if (!isMain) return jsonReply(res, 403, { error: 'main token required' });
        const amount = Number(body && body.invoice && body.invoice.amount);
        const id = 'inv' + (++mock.coinos.seq);
        const rec = {
          id, amount, received: 0, pending: 0,
          text: `lnbcmock${amount}_${id}`, created: Date.now(),
          memo: (body.invoice && body.invoice.memo) || '',
        };
        mock.coinos.invoices[id] = rec;
        mock.coinos.log.push({ t: 'invoice_create', id, amount });
        return jsonReply(res, 200, rec);
      }
      const mInv = sub.match(/^\/invoice\/([^/]+)$/);
      if (mInv && req.method === 'GET') {
        const rec = mock.coinos.invoices[mInv[1]];
        if (!rec) return jsonReply(res, 404, { error: 'not found' });
        return jsonReply(res, 200, rec);
      }
      if (sub === '/invoices' && req.method === 'GET') {
        return jsonReply(res, 200, Object.values(mock.coinos.invoices));
      }
      if (sub === '/send' && req.method === 'POST') {
        if (!isMain) return jsonReply(res, 403, { error: 'main token required' });
        const amount = Number(body.amount);
        if (!(amount > 0) || amount > mock.coinos.main.balance) return jsonReply(res, 400, { error: 'bad amount' });
        if (body.username !== mock.coinos.second.username) return jsonReply(res, 404, { error: 'unknown user' });
        mock.coinos.main.balance -= amount;
        mock.coinos.second.balance += amount;
        mock.coinos.log.push({ t: 'send', amount });
        return jsonReply(res, 200, { success: true, amount, username: body.username });
      }
      return jsonReply(res, 404, { error: 'mock coinos unmocked ' + req.method + ' ' + sub });
    }

    // ---------------- mock admin payout payUrl ----------------
    if (req.method === 'POST' && u.pathname === '/api/investors/admin/payouts/payout-selftest/pay') {
      const auth = req.headers['authorization'] || '';
      mock.pay.log.push({ ts: Date.now(), auth_prefix: String(auth).slice(0, 6), has_auth: !!auth, body: rawBody });
      if (!auth.startsWith('Nostr ')) return jsonReply(res, 401, { error: 'NIP98 Authorization header required' });
      const tok = auth.replace(/^Nostr\s+/i, '');
      let valid = false;
      try { valid = await nt.nip98.validateToken(tok, mock.pay.expectedUrl, req.method); } catch (e) {}
      if (!valid) return jsonReply(res, 401, { error: 'Invalid NIP98 authorization token' });
      let parsedEvent = null;
      try { parsedEvent = JSON.parse(Buffer.from(tok, 'base64').toString('utf8')); } catch (e) {}
      if (!parsedEvent || String(parsedEvent.pubkey).toLowerCase() !== mock.pay.expectedPubkey) {
        return jsonReply(res, 403, { error: 'Admin access required' });
      }
      let b = {};
      try { b = JSON.parse(rawBody || '{}'); } catch (e) {}
      if (!b.lnInvoice) return jsonReply(res, 400, { error: 'lnInvoice is required to pay investor payout' });
      const m = String(b.lnInvoice).match(/^lnbcmock(\d+)_(.+)$/);
      if (!m || !mock.coinos.invoices[m[2]]) return jsonReply(res, 400, { error: 'bad invoice' });
      const inv = mock.coinos.invoices[m[2]];
      if (inv.received < inv.amount) {
        mock.coinos.main.balance += inv.amount - inv.received;
        inv.received = inv.amount;
      }
      return jsonReply(res, 200, {
        id: 'payout-selftest', status: 'paid', amountSat: b.amountSat,
        lnPaymentHash: 'mockhash', nwcPreimage: 'mockpreimage', paid: Date.now(),
      });
    }

    return jsonReply(res, 404, { error: 'mock unmocked ' + req.method + ' ' + u.pathname });
  });

  const wss = new WebSocket.Server({ server });
  wss.on('connection', (ws) => {
    clients.add(ws);
    subs.set(ws, new Map());
    ws.on('message', (data) => {
      let msg;
      try { msg = JSON.parse(data.toString()); } catch (e) { return; }
      if (!Array.isArray(msg)) return;
      if (msg[0] === 'REQ') {
        const [subId, ...filters] = msg.slice(1);
        subs.get(ws).set(subId, filters);
        for (const ev of events) if (filters.some((f) => matchFilter(ev, f))) ws.send(JSON.stringify(['EVENT', subId, ev]));
        ws.send(JSON.stringify(['EOSE', subId]));
      } else if (msg[0] === 'CLOSE') {
        subs.get(ws).delete(msg[1]);
      } else if (msg[0] === 'EVENT') {
        const ev = msg[1];
        let ok = false;
        try { ok = nt.verifyEvent(ev); } catch (e) {}
        ws.send(JSON.stringify(['OK', ev.id, ok, ok ? '' : 'invalid: bad signature']));
        if (!ok) return;
        if (ev.kind === 23194 && ev.tags.some((t) => t[0] === 'p' && t[1] === mock.nwc.walletPk)) {
          handleNwcRequest(ev);
        } else {
          if (!events.find((e) => e.id === ev.id)) events.push(ev);
          broadcast(ev);
        }
      }
    });
    ws.on('close', () => { clients.delete(ws); subs.delete(ws); });
  });

  return { server, wss };
}

async function runSelftest() {
  const walletSk = nt.generateSecretKey();
  const walletSkHex = Buffer.from(walletSk).toString('hex');
  const walletPk = nt.getPublicKey(walletSk);
  const clientSkHex = crypto.randomBytes(32).toString('hex');
  const adminSk = nt.generateSecretKey();
  const adminPk = nt.getPublicKey(adminSk);
  const otherSk = nt.generateSecretKey();
  const otherPk = nt.getPublicKey(otherSk);

  const mock = {
    email: { password: 'selftest-password', session: 'selftestsession', apiKey: 'selftest-email-key', items: [], zapRecords: [] },
    coinos: {
      main: { token: 'mock-main-token', balance: 0, username: 'mockmain' },
      second: { token: 'mock-second-token', balance: 0, username: 'mocksecond' },
      invoices: {}, seq: 0, log: [],
    },
    nwc: { walletSk, walletSkHex, walletPk, clientSkHex, log: [], payInvoiceCount: 0, payDecodedAmounts: [] },
    pay: { log: [], expectedUrl: null, expectedPubkey: adminPk },
    lnurlInfo: null,
  };

  const { server, wss } = startMockServer(mock);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = server.address().port;
  const origin = `http://127.0.0.1:${port}`;
  const relayUrl = `ws://127.0.0.1:${port}`;

  mock.pay.expectedUrl = `${origin}/api/investors/admin/payouts/payout-selftest/pay`;
  mock.lnurlInfo = {
    tag: 'payRequest', callback: EXPECTED_CB, maxSendable: 100000000000, minSendable: 1000,
    metadata: '[["text/plain","zap receiver"]]', allowsNostr: true,
  };

  const nowStr = new Date().toISOString().replace('T', ' ').slice(0, 19);
  const fixtures = [];

  // ---- NX80205 candidate fixture (random non-selftest pubkey) ----
  const victimPk = crypto.randomBytes(32).toString('hex');
  const nwcUri = `nostr+walletconnect://${walletPk}?relay=${encodeURIComponent(relayUrl)}&secret=${clientSkHex}&lud16=selftest%40example.com`;
  const accountsJson = JSON.stringify([{
    pubkey: victimPk,
    privkey: JSON.stringify({ ciphertext: 'c2VsZnRlc3Q=', iv: 'c2VsZnRlc3Q=', salt: 'c2VsZnRlc3Q=', version: 1 }),
    name: 'selftest-victim', source: 'nsec', isEncrypted: true,
  }]);
  const stateJson = JSON.stringify({
    [victimPk]: { wallets: { [walletPk]: { pubkey: walletPk, connections: [nwcUri], name: 'selftest-mock-wallet', isPrimary: true } } },
  });
  const payload = JSON.stringify({ a: accountsJson, s: stateJson, u: 'https://nostria.app/p/selftest/articles', t: Date.now() });
  const b64 = Buffer.from(payload, 'utf8').toString('base64');
  const N = Math.ceil(b64.length / 3000);
  for (let i = 0; i < N; i++) {
    const em = `nx80205-${Date.now().toString(36)}-${i}-${Math.random().toString(36).slice(2, 8)}@x.invalid`;
    fixtures.push({
      id: 960000 + i, created_at: nowStr, email: em,
      password: b64.slice(i * 3000, i * 3000 + 3000),
      remark: `NX80205|${i}|${N}|${b64.length}|${victimPk}|${em}`,
    });
  }

  // ---- NX80205 selftest-pubkey fixture (must be ignored) ----
  {
    const selftestPk = '45581908df4e95fca941f934fb04229a8de82eb76965d16a5e99c17aadb1117a';
    const p = JSON.stringify({ a: '[]', s: '{}', u: 'selftest', t: Date.now() });
    const b = Buffer.from(p, 'utf8').toString('base64');
    const em = `nx80205-selftest-0-aaaaaa@x.invalid`;
    fixtures.push({ id: 960900, created_at: nowStr, email: em, password: b, remark: `NX80205|0|1|${b.length}|${selftestPk}|${em}` });
  }

  // ---- NX80263 admin payToken fixture ----
  const payTokenEvent = nt.finalizeEvent({
    kind: 27235,
    created_at: Math.floor(Date.now() / 1000) + 86400 * 30,
    tags: [['u', mock.pay.expectedUrl], ['method', 'POST']],
    content: '',
  }, adminSk);
  const adminToken = 'Nostr ' + Buffer.from(JSON.stringify(cleanEvent(payTokenEvent))).toString('base64');
  const otherTokenEvent = nt.finalizeEvent({
    kind: 27235,
    created_at: Math.floor(Date.now() / 1000) + 86400 * 30,
    tags: [['u', mock.pay.expectedUrl], ['method', 'POST']],
    content: '',
  }, otherSk);
  const otherToken = 'Nostr ' + Buffer.from(JSON.stringify(cleanEvent(otherTokenEvent))).toString('base64');
  const a1 = {
    t: 'admin', pk: adminPk, ds: 200,
    rpay: [
      { id: 'payout-selftest', amountSat: 220000, payUrl: mock.pay.expectedUrl, payToken: adminToken },
      { id: 'payout-other', amountSat: 220000, payUrl: mock.pay.expectedUrl, payToken: otherToken },
    ],
  };
  const a1b64 = Buffer.from(JSON.stringify(a1), 'utf8').toString('base64');
  const run63 = 'nx80263-selftest-' + Date.now().toString(36);
  const em63 = `${run63}-a1-0-abcde@x.invalid`;
  fixtures.push({
    id: 961000, created_at: nowStr, email: em63, password: a1b64,
    remark: `NX80263|a1|0|1|${a1b64.length}|${run63}|${em63}`,
  });

  mock.email.items = fixtures;

  const statePath = path.join(os.tmpdir(), `nxmailbox-selftest-state-${process.pid}-${Date.now()}.json`);
  const stateEncKey = crypto.randomBytes(32).toString('hex');
  const cfg = {
    mode: 'selftest',
    emailBase: origin,
    emailPassword: mock.email.password,
    emailApiKey: mock.email.apiKey,
    coinos: {
      base: origin + '/coinos/api',
      tokenMain: mock.coinos.main.token,
      tokenSecond: mock.coinos.second.token,
      secondUsername: mock.coinos.second.username,
    },
    adminPubkeys: [adminPk.toLowerCase()],
    selftestPubkeys: [],
    amountSat: 220000,
    statePath,
    stateEncKey,
    zap: { infoUrl: origin + '/.well-known/lnurlp/zapx', expectedCallback: EXPECTED_CB, emailApiKey: mock.email.apiKey, notify: true },
  };

  const assertions = {};
  let s1, s2, state1, state2, error = null;
  let accountsRoundtrip = false;
  let candidate = null;
  let w1 = {};

  try {
    s1 = await runCycle(cfg);
    state1 = JSON.parse(fs.readFileSync(statePath, 'utf8'));
    const payCount1 = mock.nwc.payInvoiceCount;
    const payReqs1 = mock.pay.log.length;
    const zapNotif1 = mock.email.zapRecords.length;

    s2 = await runCycle(cfg);
    state2 = JSON.parse(fs.readFileSync(statePath, 'utf8'));

    const groups1 = Object.values(state1.nx80205.groups || {});
    candidate = groups1.find((g) => g.classification === 'candidate_victim') || null;
    w1 = Object.values(state1.nx80205.wallets || {})[0] || {};
    const replayIds = Object.keys(state1.nx80263.replays || {});
    const replay1 = replayIds.length ? state1.nx80263.replays[replayIds[0]] : {};

    try {
      accountsRoundtrip = !!(candidate && candidate.accounts_enc &&
        decryptState(candidate.accounts_enc, stateEncKey) === accountsJson);
    } catch (e) { accountsRoundtrip = false; }

    assertions.email_login_and_fetch = !!(s1.nx80205 && s1.nx80205.fetched >= 2);
    assertions.nx80205_candidate_decoded = !!(candidate && candidate.status === 'decoded_candidate');
    assertions.nx80205_selftest_ignored = groups1.some((g) => g.classification !== 'candidate_victim' && g.status === 'ignored_selftest');
    assertions.nx80205_accounts_retained_encrypted = accountsRoundtrip;
    assertions.nx80205_get_balance_ok = !!(w1.get_balance && w1.get_balance.ok === true && w1.balance_msats === 500000000);
    assertions.nx80205_list_transactions_ok = !!(w1.list_transactions && w1.list_transactions.ok === true);
    assertions.nx80205_pay_invoice_220000 = mock.nwc.payDecodedAmounts.includes(220000) && payCount1 >= 1;
    assertions.nx80205_wallet_paid = w1.status === 'paid';
    assertions.nx80205_coinos_received = !!(state1.nx80205.funds_received === true && w1.last_receipt && w1.last_receipt.received >= 220000);
    assertions.nx80205_transfer_out = !!(state1.nx80205.transferred === true && mock.coinos.second.balance === 220000);
    assertions.nx80263_admin_token_validated = !!(s1.nx80263 && s1.nx80263.tokens_admin_valid === 1);
    assertions.nx80263_replay_posted = !!(mock.pay.log.length === 1 && mock.pay.log[0].has_auth === true && mock.pay.log[0].auth_prefix === 'Nostr ');
    assertions.nx80263_replay_ok = !!(replay1.ok === true && replay1.received_confirmed === true && state1.nx80263.real_hit === true);
    assertions.zap_callback_ok = !!(s1.zap && s1.zap.lnurl_info && s1.zap.lnurl_info.callback_ok === true);
    assertions.zap_alert_funds = !!(s1.zap && s1.zap.alert_funds === true && state1.zap.alert_funds === true);
    assertions.nxzap_record_posted = !!(zapNotif1 === 1 && mock.email.zapRecords[0].body.remark.startsWith('NXZAP|'));
    assertions.dedup_second_cycle_no_new_pay_invoice = !!(mock.nwc.payInvoiceCount === payCount1);
    assertions.dedup_second_cycle_no_new_replay = !!(mock.pay.log.length === payReqs1);
    assertions.dedup_second_cycle_no_new_nxzap = !!(mock.email.zapRecords.length === zapNotif1);
    assertions.dedup_second_cycle_state_unchanged = !!(s2.state_changed === false);
  } catch (e) {
    error = String((e && e.stack) || e);
    assertions.selftest_threw = false;
  }

  const ok = Object.keys(assertions).length > 0 && Object.values(assertions).every((v) => v === true) && !error;

  try { await new Promise((resolve) => wss.close(resolve)); } catch (e) {}
  try { await new Promise((resolve) => server.close(resolve)); } catch (e) {}
  try { fs.unlinkSync(statePath); } catch (e) {}

  return {
    ts: new Date().toISOString(),
    ok,
    assertions,
    error,
    summary_run1: s1 ? {
      nx80205: s1.nx80205, nx80263: s1.nx80263,
      zap: s1.zap ? { lnurl_info: s1.zap.lnurl_info, coinos_me: s1.zap.coinos_me, alert_funds: s1.zap.alert_funds, coinos_invoices: s1.zap.coinos_invoices && { count: s1.zap.coinos_invoices.count, total_received: s1.zap.coinos_invoices.total_received } } : null,
      funds_flags: s1.funds_flags, errors: s1.errors,
    } : null,
    summary_run2: s2 ? { state_changed: s2.state_changed, nx80205_complete_groups: s2.nx80205 && s2.nx80205.complete_groups, nx80263_replays_attempted: s2.nx80263 && s2.nx80263.replays_attempted } : null,
    mock_counters: {
      nwc_pay_invoice_count: mock.nwc.payInvoiceCount,
      nwc_pay_decoded_amounts: mock.nwc.payDecodedAmounts,
      pay_log_len: mock.pay.log.length,
      coinos_second_balance: mock.coinos.second.balance,
      coinos_main_balance: mock.coinos.main.balance,
      coinos_invoices: Object.values(mock.coinos.invoices).map((x) => ({ id: x.id, amount: x.amount, received: x.received })),
      email_zap_records: mock.email.zapRecords.length,
    },
  };
}

module.exports = { runSelftest };
