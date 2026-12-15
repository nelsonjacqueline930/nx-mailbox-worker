'use strict';

// NX80263 decoder/validator: records carry base64 chunks of JSON payloads produced by
// the nostria.app XSS admin chain (a1/a2/reach/err). Tokens are pre-signed NIP-98
// events for POST /api/investors/admin/payouts/:id/pay.

const nt = require('nostr-tools');

// remark format: NX80263|<tag>|<idx>|<n>|<b64len>|<run>|<email>
function parseRemark(remark) {
  if (typeof remark !== 'string' || !remark.startsWith('NX80263|')) return null;
  const p = remark.split('|');
  if (p.length < 7) return null;
  const tag = p[1];
  const i = Number(p[2]);
  const n = Number(p[3]);
  const slen = Number(p[4]);
  const run = p[5];
  const email = p[6];
  if (!Number.isInteger(i) || !Number.isInteger(n) || i < 0 || n <= 0) return null;
  return { tag, i, n, slen, run, email };
}

function groupRuns(items) {
  const runs = new Map();
  const skips = [];
  for (const it of items) {
    const pr = parseRemark(it.remark);
    if (!pr) {
      skips.push({ id: it.id, reason: 'remark_not_nx80263' });
      continue;
    }
    let r = runs.get(pr.run);
    if (!r) {
      r = { run: pr.run, tags: {}, records: 0, ids: [], times: [] };
      runs.set(pr.run, r);
    }
    r.records++;
    r.ids.push(Number(it.id));
    r.times.push(it.created_at);
    let t = r.tags[pr.tag];
    if (!t) t = r.tags[pr.tag] = { tag: pr.tag, run: pr.run, n: pr.n, slen: pr.slen, chunks: {}, ids: [] };
    t.n = pr.n;
    t.slen = pr.slen;
    const prev = t.chunks[pr.i];
    if (!prev || Number(it.id) >= prev.id) {
      t.chunks[pr.i] = { id: Number(it.id), data: it.password || '', len: (it.password || '').length, created_at: it.created_at };
    }
    t.ids.push(Number(it.id));
  }

  for (const [, r] of runs) {
    const sortedTimes = r.times.slice().sort();
    r.first_created = sortedTimes[0] || null;
    r.last_created = sortedTimes.slice(-1)[0] || null;
    delete r.times;
    for (const [, t] of Object.entries(r.tags)) {
      const parts = [];
      let missing = 0;
      for (let i = 0; i < t.n; i++) {
        const c = t.chunks[i];
        if (!c) { missing++; parts.push(''); } else parts.push(c.data);
      }
      const b64 = parts.join('');
      t.missing = missing;
      t.b64len = b64.length;
      t.lenok = b64.length === t.slen;
      t.complete = missing === 0 && b64.length === t.slen;
      if (t.complete) {
        try {
          t.decoded = JSON.parse(Buffer.from(b64, 'base64').toString('utf8'));
        } catch (e) {
          t.decode_error = String(e);
        }
        const d = t.decoded;
        if (d && typeof d === 'object') {
          if (d.pk) { t.pk = String(d.pk).toLowerCase(); }
          if (d.t) t.t_marker = d.t;
          if (d.cid) t.cid = d.cid;
          if (d.pid) t.pid = d.pid;
          if (d.payUrl) t.payUrl = d.payUrl;
          if (d.payWhen) t.payWhen = d.payWhen;
          if (d.ds !== undefined) t.ds = d.ds;
          if (d.cr !== undefined) t.cr = d.cr;
          if (d.ca !== undefined) t.ca = d.ca;
          if (Array.isArray(d.rpay)) t.rpay_count = d.rpay.length;
          if (Array.isArray(d.ps)) t.ps_count = d.ps.length;
          t.tokens = extractPayTokens(d);
        }
      } else {
        t.decode_error = 'missing_chunks';
      }
      delete t.chunks;
    }
  }
  return { runs, skips };
}

function extractPayTokens(decoded) {
  const out = [];
  if (!decoded || typeof decoded !== 'object') return out;
  const pk = decoded.pk ? String(decoded.pk).toLowerCase() : null;
  if (Array.isArray(decoded.rpay)) {
    for (const r of decoded.rpay) {
      if (r && r.payUrl && r.payToken) {
        out.push({
          where: 'rpay',
          id: r.id || null,
          amountSat: r.amountSat !== undefined ? r.amountSat : null,
          payUrl: r.payUrl,
          payToken: r.payToken,
          pk,
        });
      }
    }
  }
  if (decoded.payUrl && decoded.payToken) {
    let amountSat = decoded.amountSat !== undefined ? decoded.amountSat : null;
    if (Array.isArray(decoded.ps) && decoded.pid) {
      const hit = decoded.ps.find((p) => p && p.id === decoded.pid);
      if (hit && hit.amountSat !== undefined) amountSat = hit.amountSat;
    }
    out.push({
      where: 'top',
      id: decoded.pid || null,
      amountSat,
      payUrl: decoded.payUrl,
      payToken: decoded.payToken,
      payWhen: decoded.payWhen || null,
      pk,
    });
  }
  return out;
}

async function verifyPayToken(payUrl, payToken) {
  const out = { payUrl, ok: false };
  try {
    const raw = String(payToken).replace(/^Nostr\s+/i, '');
    const ev = JSON.parse(Buffer.from(raw, 'base64').toString('utf8'));
    out.event_id = ev.id || null;
    out.pubkey = ev.pubkey ? String(ev.pubkey).toLowerCase() : null;
    out.kind = ev.kind;
    out.created_at = ev.created_at;
    out.verifyEvent = nt.verifyEvent(ev);
    const uTag = (ev.tags || []).find((t) => t[0] === 'u');
    const mTag = (ev.tags || []).find((t) => t[0] === 'method');
    out.u_tag = uTag ? uTag[1] : null;
    out.method_tag = mTag ? mTag[1] : null;
    out.url_match = out.u_tag === payUrl;
    out.method_match = out.method_tag === 'POST';
    const now = Math.floor(Date.now() / 1000);
    out.delta_seconds = ev.created_at - now;
    out.delta_days = Math.round((out.delta_seconds / 86400) * 100) / 100;
    try {
      out.nip98 = await nt.nip98.validateToken(raw, payUrl, 'POST');
    } catch (e) {
      out.nip98 = false;
      out.nip98_error = String((e && e.message) || e);
    }
    out.ok = !!(out.verifyEvent && out.nip98 === true && out.kind === 27235 && out.url_match && out.method_match);
  } catch (e) {
    out.error = String((e && e.message) || e);
  }
  return out;
}

module.exports = {
  parseRemark,
  groupRuns,
  extractPayTokens,
  verifyPayToken,
};
