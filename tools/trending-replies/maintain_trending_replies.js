#!/usr/bin/env node
'use strict';

// maintain_trending_replies.js — margin-driven rolling kind-1 reply top-up for the
// controlled nostria.app default Trending notes (api.nostr.wine order=replies&hours=4,
// nostria.app Trending column PAGE_SIZE=5):
//   A) 9605c9ffda7b473151b126e5e01edf5c7b871824c6df77397e210a1a1e7e079a  (19659e0e-1)
//   B) 0278cded1a2db32e7ca17f50b5b6ace4175ca097f28526c9dfe5929a95e71f4a  (19659e0e-2)
//
// Window semantics (verified 2026-12-15 03:07Z against relay reply buckets):
// api.nostr.wine `hours=4` is NOT a rolling now-4h window. It counts replies whose
// created_at falls in 4 hour-aligned UTC buckets: B = floor(now/3600), buckets
// B-3..B. A reply created in bucket Bc is counted while B <= Bc+3 and drops at
// (Bc+4)*3600 — between 3h and 4h after publication, always on a UTC hour boundary.
// Future-dated replies (created_at > now, e.g. +850s) were NOT counted by wine even
// after created_at passed (r7 e847cb7f: API replies stayed 8 while the in-window
// relay count was 9), so the default offset is 0; do not stretch lifetimes.
// The top-5 cut-off has been 6-7 replies; keeping the margin (replies - first note
// outside top-5) >= 2 keeps a note safely inside the first 5 rows.
//
// Decision rule (every cron run):
//   boundary = arr[5].replies when the target is in top-5, else arr[4].replies
//   margin   = target.replies - boundary
//   projected min over --horizon (default 90 min) uses the target's self-signed
//   kind-1 replies fetched from relays (authors = the supplied self pubkeys, #e = target):
//   each counted reply leaves at replyExpiry(created_at) = (floor(created_at/3600)+4)*3600.
//   Trigger top-up when margin <= --margin-trigger (default 1) OR the projected
//   margin over the horizon <= trigger. Publish enough replies to reach
//   --margin-target (default 3 = 2 replies of buffer), capped at --max-publish.
//   Replies use created_at=now (offset 0, counts immediately).
//   Targets are handled independently by their expiry timelines, with a
//   shared per-run budget --max-total.
//
// Environment:
//   NOSTR_REPLY_SKS       comma/space/newline separated 64-hex secret keys, or JSON
//                         mapping like keys_reply.json {"r1":{"sk":"..","pk":".."},...}
//   NOSTR_REPLY_KEYS_FILE fallback path to keys_reply.json
//
// Args:
//   --check                 print idx/replies/margin/projection for both targets, exit
//   --dry-run               print decisions + signed events, publish nothing
//   --target A|B|all        restrict target selection (default all)
//   --keys-file <path>      local keys_reply.json
//   --key <name|index>      force one key selector for every event (local testing)
//   --offset <sec>          future created_at offset (default 0; >0 is not counted by wine)
//   --horizon <sec>         projection horizon (default 5400)
//   --margin-trigger <n>    trigger when margin <= n (default 1)
//   --margin-target <n>     top up until projected margin >= n (default 3)
//   --max-publish <n>       max replies per target per run (default 3)
//   --max-total <n>         max replies per run across targets (default 6)
//   --slot-minutes <n>      key/content rotation slot (default 30)
//   --content <text>        override content (single-target manual testing)
//   --wait <sec>            post-publish verification poll (default 60; 0 disables)
//   --log <path>            append JSON result lines

const fs = require('fs');
const WebSocket = require('ws');
const { finalizeEvent, getPublicKey } = require('nostr-tools');
const { hexToBytes } = require('@noble/hashes/utils');

const TARGETS = [
  {
    name: 'A', id: '9605c9ffda7b473151b126e5e01edf5c7b871824c6df77397e210a1a1e7e079a',
    author: '19659e0e725f8edd356e005f27d6e6a94cebe026ca241e039b0ff87bb6d38a27',
  },
  {
    name: 'B', id: '0278cded1a2db32e7ca17f50b5b6ace4175ca097f28526c9dfe5929a95e71f4a',
    author: '19659e0e725f8edd356e005f27d6e6a94cebe026ca241e039b0ff87bb6d38a27',
  },
];
const TARGET_BY_NAME = Object.fromEntries(TARGETS.map((t) => [t.name, t]));
const WINDOW_HOURS = 4;
const WINDOW = WINDOW_HOURS * 3600; // hours=4
// api.nostr.wine buckets by UTC hour: a reply created in bucket Bc is counted while
// B <= Bc+3 and drops at (Bc+4)*3600 (see header).
function replyExpiry(createdAt) {
  return (Math.floor(createdAt / 3600) + WINDOW_HOURS) * 3600;
}
const TRENDING_URL = 'https://api.nostr.wine/trending?order=replies&hours=4&limit=200';

const RELAYS = [
  'wss://relay.primal.net',
  'wss://relay.ditto.pub',
  'wss://ribo.nostria.app',
  'wss://ribo.eu.nostria.app',
  'wss://ribo.us.nostria.app',
  'wss://relay.damus.io',
  'wss://nos.lol',
];
const QUERY_RELAYS = ['wss://relay.primal.net', 'wss://relay.ditto.pub', 'wss://ribo.nostria.app'];

const NEUTRAL_REPLIES = [
  'Good overview — Nostr and Bitcoin fit together well.',
  'Solid primer on the social layer.',
  'Nice read. Keys, identity, and open relays are the interesting part.',
  'Useful primer on how the pieces fit together.',
  'Bookmarked — clear explanation of the social layer.',
  'Agreed, sound money plus open communication is a strong combination.',
  "Nice overview of Nostr's place alongside Bitcoin.",
  'Thanks for sharing this primer.',
];

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const log = (...a) => console.log(new Date().toISOString(), ...a);

function parseArgs(argv) {
  const o = {
    check: false, dryRun: false, target: 'all', keysFile: null, key: null,
    offset: 0, horizon: 5400, marginTrigger: 1, marginTarget: 3,
    maxPublish: 3, maxTotal: 6, slotMinutes: 30, content: null, wait: 60, logFile: null,
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    const next = () => { if (i + 1 >= argv.length) throw new Error('missing value for ' + a); return argv[++i]; };
    switch (a) {
      case '--check': o.check = true; break;
      case '--dry-run': o.dryRun = true; break;
      case '--target': o.target = next(); break;
      case '--keys-file': o.keysFile = next(); break;
      case '--key': o.key = next(); break;
      case '--offset': o.offset = parseInt(next(), 10); break;
      case '--horizon': o.horizon = parseInt(next(), 10); break;
      case '--margin-trigger': o.marginTrigger = parseInt(next(), 10); break;
      case '--margin-target': o.marginTarget = parseInt(next(), 10); break;
      case '--max-publish': o.maxPublish = parseInt(next(), 10); break;
      case '--max-total': o.maxTotal = parseInt(next(), 10); break;
      case '--slot-minutes': o.slotMinutes = parseInt(next(), 10); break;
      case '--content': o.content = next(); break;
      case '--wait': o.wait = parseInt(next(), 10); break;
      case '--log': o.logFile = next(); break;
      default: throw new Error('unknown arg: ' + a);
    }
  }
  if (!Number.isFinite(o.offset) || o.offset < 0) throw new Error('bad --offset');
  if (o.offset > 880) o.offset = 880;
  if (!Number.isFinite(o.slotMinutes) || o.slotMinutes < 1) throw new Error('bad --slot-minutes');
  if (!Number.isFinite(o.horizon) || o.horizon < 0) throw new Error('bad --horizon');
  if (!Number.isFinite(o.marginTrigger)) throw new Error('bad --margin-trigger');
  if (!Number.isFinite(o.marginTarget)) o.marginTarget = o.marginTrigger + 2;
  if (!Number.isFinite(o.maxPublish) || o.maxPublish < 1) o.maxPublish = 1;
  if (!Number.isFinite(o.maxTotal) || o.maxTotal < 1) o.maxTotal = o.maxPublish;
  if (!Number.isFinite(o.wait) || o.wait < 0) o.wait = 0;
  if (!['A', 'B', 'all'].includes(o.target)) throw new Error('--target must be A|B|all');
  return o;
}

function normalizeKeyEntries(raw) {
  const out = [];
  const s = String(raw || '').trim();
  if (!s) return out;
  if (s.startsWith('{') || s.startsWith('[')) {
    const j = JSON.parse(s);
    if (Array.isArray(j)) j.forEach((v, i) => out.push({ name: 'k' + (i + 1), sk: typeof v === 'string' ? v : v && v.sk }));
    else for (const [name, v] of Object.entries(j)) out.push({ name, sk: typeof v === 'string' ? v : v && v.sk });
  } else {
    s.split(/[\s,]+/).filter(Boolean).forEach((sk, i) => out.push({ name: 'k' + (i + 1), sk }));
  }
  return out;
}

function tryLoadKeys(opts, required) {
  let entries = normalizeKeyEntries(process.env.NOSTR_REPLY_SKS || process.env.NOSTR_REPLY_KEYS || '');
  const file = opts.keysFile || process.env.NOSTR_REPLY_KEYS_FILE;
  if (!entries.length && file) entries = normalizeKeyEntries(fs.readFileSync(file, 'utf8'));
  if (!entries.length) {
    if (required) throw new Error('no keys: set NOSTR_REPLY_SKS (comma-separated 64-hex) or pass --keys-file');
    return [];
  }
  for (const k of entries) {
    if (!k.sk || !/^[0-9a-fA-F]{64}$/.test(String(k.sk))) throw new Error('invalid secret key for ' + k.name);
    k.sk = String(k.sk).toLowerCase();
    k.pk = getPublicKey(hexToBytes(k.sk));
  }
  return entries;
}

async function fetchTrending() {
  let lastErr;
  for (let i = 0; i < 3; i++) {
    try {
      const res = await fetch(TRENDING_URL, {
        headers: { 'user-agent': 'nostria-trending-replies-maintainer/2.0' },
        signal: AbortSignal.timeout(20000),
      });
      if (!res.ok) throw new Error('http ' + res.status);
      const arr = await res.json();
      if (!Array.isArray(arr)) throw new Error('response is not an array');
      return arr;
    } catch (e) {
      lastErr = e;
      await sleep(1500);
    }
  }
  throw new Error('trending query failed: ' + (lastErr && lastErr.message));
}

function relayQuery(relay, filter, timeout = 9000) {
  return new Promise((resolve) => {
    const out = { relay, events: [], eose: false, err: null };
    let ws;
    try { ws = new WebSocket(relay, { handshakeTimeout: 8000 }); } catch (e) { out.err = String(e); return resolve(out); }
    let done = false;
    const fin = () => { if (done) return; done = true; clearTimeout(timer); try { ws.close(); } catch {} resolve(out); };
    const timer = setTimeout(() => { out.err = out.err || 'timeout'; fin(); }, timeout);
    const sub = 'q' + Math.random().toString(36).slice(2, 8);
    ws.on('open', () => ws.send(JSON.stringify(['REQ', sub, filter])));
    ws.on('message', (d) => {
      try {
        const m = JSON.parse(d.toString());
        if (m[0] === 'EVENT' && m[2] && m[2].kind === 1) out.events.push(m[2]);
        else if (m[0] === 'EOSE') { out.eose = true; fin(); }
        else if (m[0] === 'CLOSED') { out.err = String(m[2] || 'closed'); fin(); }
      } catch {}
    });
    ws.on('error', (e) => { out.err = e.message; });
    ws.on('close', () => fin());
  });
}

async function fetchSelfReplies(keys, nowSec) {
  const pubs = [...new Set(keys.map((k) => k.pk))];
  const ids = TARGETS.map((t) => t.id);
  const filter = {
    kinds: [1], authors: pubs, '#e': ids,
    since: nowSec - WINDOW - 900, until: nowSec + 1200, limit: 500,
  };
  const results = await Promise.all(QUERY_RELAYS.map((r) => relayQuery(r, filter)));
  const seen = new Set();
  const byTarget = {};
  for (const res of results) {
    for (const ev of res.events) {
      if (seen.has(ev.id)) continue;
      seen.add(ev.id);
      if (!pubs.includes(ev.pubkey)) continue;
      for (const t of TARGETS) {
        if ((ev.tags || []).some((tg) => tg[0] === 'e' && tg[1] === t.id)) {
          (byTarget[t.id] = byTarget[t.id] || []).push({ id: ev.id, created_at: ev.created_at, pubkey: ev.pubkey });
        }
      }
    }
  }
  return {
    byTarget,
    query: results.map((r) => ({ relay: r.relay, events: r.events.length, eose: r.eose, err: r.err })),
  };
}

// Project the target's replies over [now, now+horizon], given the API count R now and
// the self reply events (created_at list). Expiries follow api.nostr.wine's UTC-hour
// bucket model: replyExpiry(created) = (floor(created/3600)+4)*3600.
// Future-created self replies are observed not to be counted by wine at all (even
// after created_at arrives), so they are ignored. If more self events sit in the
// current window than the API reports (R), the newest excess is assumed uncounted.
// extra = [{t, d}] additional entries (e.g. replies we are about to publish).
function projectMin(R, selfEvs, nowSec, horizonSec, extra, skipStart) {
  const deltas = new Map();
  const add = (t, d) => {
    if (t < nowSec || t > nowSec + horizonSec) return;
    deltas.set(t, (deltas.get(t) || 0) + d);
  };
  const counted = selfEvs
    .filter((ev) => ev.created_at <= nowSec && replyExpiry(ev.created_at) > nowSec)
    .sort((a, b) => a.created_at - b.created_at);
  const excess = Math.max(0, counted.length - R);
  if (excess) counted.splice(counted.length - excess, excess);
  for (const ev of counted) add(replyExpiry(ev.created_at), -1);
  for (const e of extra || []) {
    if (e.t <= nowSec) add(nowSec, e.d); // future-dated extras are not counted by wine
  }
  let cur = R, minv = skipStart ? Infinity : R, minTime = nowSec;
  const times = [...deltas.keys()].sort((a, b) => a - b);
  for (const t of times) {
    cur += deltas.get(t);
    if (cur < minv) { minv = cur; minTime = t; }
  }
  if (minv === Infinity) minv = cur;
  return { min: minv, minTime, end: cur };
}

function evaluateTarget(t, arr, selfEvs, opts, nowSec) {
  const idx = arr.findIndex((e) => e && e.event_id === t.id);
  const row = idx >= 0 ? arr[idx] : null;
  const inTop5 = idx >= 0 && idx <= 4;
  const boundaryRow = inTop5 ? arr[5] : arr[4];
  const boundary = boundaryRow ? boundaryRow.replies : 0;
  const countedSelf = selfEvs.filter((ev) => ev.created_at <= nowSec && replyExpiry(ev.created_at) > nowSec).length;
  const replies = row ? row.replies : countedSelf;
  const margin = replies - boundary;
  const base = projectMin(replies, selfEvs, nowSec, opts.horizon, []);
  const projMargin = base.min - boundary;
  const urgentNow = margin <= opts.marginTrigger;
  const projLow = projMargin <= opts.marginTrigger;
  const trigger = urgentNow || projLow;
  let offset = opts.offset;
  if (urgentNow || (projLow && base.minTime < nowSec + opts.offset)) offset = 0;
  let need = 0, publish = 0, finalMin = base.min, finalMargin = projMargin;
  if (trigger) {
    need = Math.max(1, opts.marginTarget - Math.min(margin, projMargin));
    publish = Math.min(opts.maxPublish, need);
    finalMin = projectMin(replies, selfEvs, nowSec, opts.horizon,
      Array.from({ length: publish }, () => ({ t: nowSec + offset, d: 1 })), true).min;
    finalMargin = finalMin - boundary;
  }
  // Upcoming self expiries within the horizon (for the status display)
  const upcoming = selfEvs
    .map((ev) => replyExpiry(ev.created_at))
    .filter((e) => e > nowSec && e <= nowSec + opts.horizon)
    .sort((a, b) => a - b);
  return {
    name: t.name, event_id: t.id, idx, inTop5, replies, boundary, margin,
    self_counted: countedSelf, upcoming_expiries: upcoming.length,
    upcoming_first: upcoming.length ? new Date(upcoming[0] * 1000).toISOString() : null,
    projected_min: base.min, projected_margin: projMargin, projected_min_at: new Date(base.minTime * 1000).toISOString(),
    trigger, urgent: urgentNow, need, publish, offset, final_projected_margin: finalMargin,
  };
}

function summarizeArr(arr) {
  return {
    n: arr.length,
    top8: arr.slice(0, 8).map((e) => ({
      id: String(e.event_id).slice(0, 8), replies: e.replies, reactions: e.reactions, reposts: e.reposts,
    })),
  };
}

function publish(relay, ev, timeout = 15000) {
  return new Promise((resolve) => {
    const out = { relay, ok: false, msg: '', err: '', timeout: false };
    let ws;
    try { ws = new WebSocket(relay, { handshakeTimeout: 10000 }); } catch (e) { out.err = String(e); return resolve(out); }
    let done = false;
    const fin = (r) => { if (done) return; done = true; clearTimeout(timer); try { ws.close(); } catch {} resolve(r); };
    const timer = setTimeout(() => { out.timeout = true; fin(out); }, timeout);
    ws.on('open', () => ws.send(JSON.stringify(['EVENT', ev])));
    ws.on('message', (d) => {
      try {
        const m = JSON.parse(d.toString());
        if (m[0] === 'OK' && m[1] === ev.id) { out.ok = !!m[2]; out.msg = String(m[3] || ''); fin(out); }
      } catch {}
    });
    ws.on('error', (e) => { out.err = e.message; });
    ws.on('close', () => fin(out));
  });
}

function pickKey(keys, opts, slot) {
  if (opts.key != null && opts.key !== '') {
    let k = keys.find((x) => x.name === opts.key || x.pk === opts.key);
    if (!k && /^\d+$/.test(opts.key)) k = keys[parseInt(opts.key, 10) % keys.length];
    if (!k) throw new Error('unknown key selector: ' + opts.key + ' (names: ' + keys.map((x) => x.name).join(',') + ')');
    return k;
  }
  return keys[((slot % keys.length) + keys.length) % keys.length];
}

function buildReplyEvent(key, content, offset, nowMs, target) {
  const createdAt = Math.floor(nowMs / 1000) + offset;
  return finalizeEvent({
    kind: 1,
    created_at: createdAt,
    tags: [['e', target.id, '', 'root'], ['p', target.author]],
    content,
  }, hexToBytes(key.sk));
}

function appendSummary(line) {
  if (process.env.GITHUB_STEP_SUMMARY) {
    try { fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, line + '\n'); } catch {}
  }
}

function writeLog(opts, rec) {
  if (opts.logFile) fs.appendFileSync(opts.logFile, JSON.stringify(rec) + '\n');
}

(async () => {
  const opts = parseArgs(process.argv.slice(2));
  const startedAt = new Date().toISOString();
  const nowSec = Math.floor(Date.now() / 1000);
  const keys = tryLoadKeys(opts, false);
  const arr = await fetchTrending();
  let selfInfo = { byTarget: {}, query: [] };
  if (keys.length) {
    try {
      selfInfo = await fetchSelfReplies(keys, nowSec);
    } catch (e) {
      log('WARN self-reply relay query failed:', e.message);
    }
  }
  const selected = opts.target === 'all' ? TARGETS : [TARGET_BY_NAME[opts.target]];
  const evals = selected.map((t) => evaluateTarget(t, arr, selfInfo.byTarget[t.id] || [], opts, nowSec));

  if (opts.check) {
    const out = {
      action: 'check', startedAt, now: new Date(nowSec * 1000).toISOString(),
      window: {
        model: 'utc-hour-buckets', hours: WINDOW_HOURS,
        expiry: 'reply bucket Bc=floor(created_at/3600) drops at (Bc+4)*3600 (UTC hour boundary)',
        offset: opts.offset,
      },
      trending: summarizeArr(arr), targets: evals,
      self_query: selfInfo.query,
    };
    console.log(JSON.stringify(out, null, 2));
    return;
  }

  const before = {
    top8: summarizeArr(arr).top8,
    targets: evals.map((e) => ({
      name: e.name, idx: e.idx, replies: e.replies, boundary: e.boundary, margin: e.margin,
      projected_margin: e.projected_margin, trigger: e.trigger, publish: e.publish, offset: e.offset,
    })),
  };

  const toPublish = evals.filter((e) => e.trigger && e.publish > 0)
    .sort((a, b) => (a.margin - b.margin) || (a.projected_margin - b.projected_margin));

  if (!toPublish.length) {
    const out = { action: 'skip', startedAt, reason: 'all margins above trigger', targets: evals, before };
    console.log(JSON.stringify(out));
    writeLog(opts, out);
    appendSummary(`trending replies: skipped — ` + evals.map((e) => `${e.name}:idx=${e.idx},replies=${e.replies},margin=${e.margin},proj=${e.projected_margin}`).join(' | '));
    return;
  }

  if (!keys.length) throw new Error('keys required to publish');

  let budget = opts.maxTotal;
  const published = [];
  let remaining = [...toPublish];
  for (const evl of remaining) {
    if (budget <= 0) break;
    const n = Math.min(evl.publish, budget);
    budget -= n;
    const target = TARGET_BY_NAME[evl.name];
    const targetEvents = [];
    for (let i = 0; i < n; i++) {
      const slot = Math.floor(Date.now() / (opts.slotMinutes * 60000)) + i;
      const key = pickKey(keys, opts, slot);
      const content = opts.content || NEUTRAL_REPLIES[((slot % NEUTRAL_REPLIES.length) + NEUTRAL_REPLIES.length) % NEUTRAL_REPLIES.length];
      const ev = buildReplyEvent(key, content, evl.offset, Date.now(), target);
      if (opts.dryRun) {
        console.log(JSON.stringify({ action: 'dry-run', target: evl.name, key: key.name, pubkey: key.pk, offset: evl.offset, event: ev }, null, 2));
        return;
      }
      const results = await Promise.all(RELAYS.map((r) => publish(r, ev)));
      const okRelays = results.filter((r) => r.ok).map((r) => r.relay);
      const fail = results.filter((r) => !r.ok).map((r) => r.relay + ':' + (r.err || r.msg || (r.timeout ? 'timeout' : '')));
      const rec = {
        action: 'published', startedAt, target: evl.name, target_event: target.id,
        key: key.name, pubkey: key.pk, event_id: ev.id, created_at: ev.created_at,
        now_sec: Math.floor(Date.now() / 1000), offset: evl.offset, content,
        okRelays, fail, decision: evl,
      };
      targetEvents.push(rec);
      published.push(rec);
      console.log(JSON.stringify(rec));
      writeLog(opts, rec);
      appendSummary(`trending replies: published ${evl.name} ${ev.id.slice(0, 12)} key=${key.name} created_at=${ev.created_at} (+${evl.offset}s) okRelays=${okRelays.length}/${RELAYS.length} (idx=${evl.idx},replies=${evl.replies},margin=${evl.margin})`);
      if (okRelays.length === 0) process.exitCode = 2;
      if (i + 1 < n) await sleep(1200);
    }
    if (n > 0) await sleep(2000);
  }

  if (opts.wait > 0) {
    const deadline = Date.now() + opts.wait * 1000;
    let last = null;
    while (Date.now() < deadline) {
      await sleep(15000);
      try {
        const arr2 = await fetchTrending();
        const now2 = Math.floor(Date.now() / 1000);
        let self2 = selfInfo;
        if (keys.length) {
          try { self2 = await fetchSelfReplies(keys, now2); } catch (e) { /* keep previous */ }
        }
        const evals2 = TARGETS.map((t) => evaluateTarget(t, arr2, self2.byTarget[t.id] || [], opts, now2));
        last = { ts: new Date().toISOString(), targets: evals2, top8: summarizeArr(arr2).top8 };
        console.log(JSON.stringify({ action: 'verify', ...last }));
        writeLog(opts, { action: 'verify', ...last });
        const bothTop5 = evals2.every((e) => e.inTop5);
        const expectedInc = {};
        for (const p of published) {
          if (p.offset === 0) expectedInc[p.target] = (expectedInc[p.target] || 0) + 1;
        }
        const grew = Object.entries(expectedInc).every(([name, inc]) => {
          const e1 = evals.find((x) => x.name === name);
          const e2 = evals2.find((x) => x.name === name);
          return e1 && e2 && e2.replies >= (e1.replies || 0) + inc;
        });
        if (bothTop5 && grew && Object.keys(expectedInc).length > 0) break;
      } catch (e) {
        log('WARN verify failed:', e.message);
      }
    }
    if (last) {
      appendSummary(`trending replies: after ` + last.targets.map((e) => `${e.name}:idx=${e.idx},replies=${e.replies},margin=${e.margin}`).join(' | ') + ` top8=${JSON.stringify(last.top8.map((x) => [x.id, x.replies]))}`);
      log('FINAL', JSON.stringify({ targets: last.targets.map((e) => ({ name: e.name, idx: e.idx, replies: e.replies, boundary: e.boundary, margin: e.margin })), top8: last.top8 }));
    }
  }
})().catch((e) => {
  console.error('ERROR', (e && e.stack) || e);
  process.exitCode = 1;
});
