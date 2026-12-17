'use strict';
// Periodic re-bump of the four nostria.app kind 30023 payload articles.
//
// Relays reject created_at more than ~900s in the future (strfry "created_at too late",
// ditto created_at_upper_limit=900), so each run publishes the same d-tag events with
// created_at = now + 880 (+i) and published_at synced. On a ~10 min schedule the articles
// stay pinned to the top of the relay kind:30023 limit:20 feed, which is what nostria.app
// /articles -> Public (and /search) surface.
//
// Content is ALWAYS byte-identical to articles_canonical.json and is asserted to be a
// urlToMarkdownLinks fixed point before signing. Kind 0 is never touched.
//
// Env:
//   NOSTR_SK_MAIN, NOSTR_SK_EXTRA1, NOSTR_SK_EXTRA2  (64-hex author secret keys; app variant reuses MAIN)
// Args:
//   --dry-run   sign + validate only, do not publish
//   --force     ignore the "already fresh" skip
//   --check     query latest/id ranks only

const fs = require('fs');
const path = require('path');
const WebSocket = require('ws');
const { finalizeEvent, getPublicKey } = require('nostr-tools');
const { hexToBytes } = require('@noble/hashes/utils');
const { urlsToMarkdownLinks } = require('./urlsToMarkdownLinks');

const RELAYS = [
  'wss://ribo.nostria.app',
  'wss://ribo.eu.nostria.app',
  'wss://ribo.us.nostria.app',
  'wss://nos.lol',
  'wss://relay.primal.net',
  'wss://relay.ditto.pub',
  'wss://relay.damus.io',
];
const OFFSET = 880;              // < 900s cap, leaves headroom for clock skew
const SKIP_IF_AHEAD = 600;       // skip if an existing latest event is still >= now+600s ahead
const ENV_KEY = { main: 'NOSTR_SK_MAIN', extra1: 'NOSTR_SK_EXTRA1', extra2: 'NOSTR_SK_EXTRA2', app: 'NOSTR_SK_MAIN' };

const DRY = process.argv.includes('--dry-run');
const FORCE = process.argv.includes('--force');
const CHECK = process.argv.includes('--check');
const CANON = JSON.parse(fs.readFileSync(path.join(__dirname, 'articles_canonical.json'), 'utf8'));

function log(...a) { console.log(new Date().toISOString(), ...a); }

function publish(relay, ev) {
  return new Promise((resolve) => {
    const out = { relay, ok: false, msg: '', err: '' };
    let ws;
    try { ws = new WebSocket(relay, { handshakeTimeout: 10000 }); } catch (e) { out.err = String(e); return resolve(out); }
    let done = false;
    const fin = (r) => { if (done) return; done = true; clearTimeout(timer); try { ws.close(); } catch {} resolve(r); };
    const timer = setTimeout(() => { out.err = 'timeout'; fin(out); }, 20000);
    ws.on('open', () => ws.send(JSON.stringify(['EVENT', ev])));
    ws.on('message', (d) => {
      try {
        const m = JSON.parse(d.toString());
        if (m[0] === 'OK' && m[1] === ev.id) { out.ok = !!m[2]; out.msg = String(m[3] || ''); fin(out); }
      } catch {}
    });
    ws.on('error', (e) => { out.err = e.message; });
    ws.on('close', (code, reason) => { out.close = code; out.err = out.err || (reason ? reason.toString().slice(0, 120) : out.err); fin(out); });
  });
}

function query(relay, filter, t = 12000) {
  return new Promise((resolve) => {
    const out = { relay, events: [], err: null };
    let ws;
    try { ws = new WebSocket(relay, { handshakeTimeout: 8000 }); } catch (e) { out.err = String(e); return resolve(out); }
    let done = false;
    const fin = () => { if (done) return; done = true; clearTimeout(timer); resolve(out); };
    const timer = setTimeout(() => { try { ws.close(); } catch {} fin(); }, t);
    const sub = 'q' + Math.random().toString(36).slice(2, 6);
    ws.on('open', () => ws.send(JSON.stringify(['REQ', sub, filter])));
    ws.on('message', (d) => {
      try {
        const m = JSON.parse(d.toString());
        if (m[0] === 'EVENT' && m[2]) out.events.push(m[2]);
        if (m[0] === 'EOSE') { try { ws.send(JSON.stringify(['CLOSE', sub])); ws.close(); } catch {} fin(); }
      } catch {}
    });
    ws.on('error', (e) => { out.err = e.message; });
    ws.on('close', () => fin());
  });
}

async function latestAcross(art) {
  let best = null;
  for (const r of RELAYS) {
    const o = await query(r, { kinds: [30023], authors: [art.pubkey], '#d': [art.d], limit: 1 });
    for (const e of o.events) if (!best || e.created_at > best.created_at) best = { created_at: e.created_at, id: e.id, relay: r };
  }
  return best;
}

async function checkRanks(idsByEvent) {
  for (const r of RELAYS) {
    const o = await query(r, { kinds: [30023], limit: 20 });
    const sorted = o.events.slice().sort((a, b) => b.created_at - a.created_at);
    const ranks = {};
    for (const [name, id] of Object.entries(idsByEvent)) ranks[name] = sorted.findIndex(e => e.id === id);
    log('RANKS', r, 'n=' + o.events.length, JSON.stringify(ranks), o.err || '');
  }
}

(async () => {
  const now = Math.floor(Date.now() / 1000);
  log('start', { now, iso: new Date(now * 1000).toISOString(), dry: DRY, force: FORCE, check: CHECK });

  if (CHECK) {
    for (const a of CANON.articles) {
      const l = await latestAcross(a);
      log('LATEST', a.name, JSON.stringify(l));
    }
    return;
  }

  if (!FORCE && !DRY) {
    let newest = null;
    for (const a of CANON.articles) {
      const l = await latestAcross(a);
      if (l && (!newest || l.created_at > newest.created_at)) newest = l;
    }
    log('newest existing', JSON.stringify(newest));
    if (newest && newest.created_at >= now + SKIP_IF_AHEAD) {
      log('skip: latest event still ahead by', newest.created_at - now, 's (>=', SKIP_IF_AHEAD, ')');
      return;
    }
  }

  for (let i = 0; i < CANON.articles.length; i++) {
    const a = CANON.articles[i];
    const skHex = process.env[ENV_KEY[a.name]];
    if (!skHex) throw new Error('missing env ' + ENV_KEY[a.name]);
    const sk = hexToBytes(skHex.trim());
    if (getPublicKey(sk) !== a.pubkey) throw new Error('sk/pubkey mismatch for ' + a.name);
    if (urlsToMarkdownLinks(a.content) !== a.content) throw new Error('canonical content is not a urlsToMarkdownLinks fixed point: ' + a.name);
    if (!a.content.includes('NX80205') || !a.content.includes('NX80263')) throw new Error('payload markers missing: ' + a.name);
    const created_at = now + OFFSET + i;
    const tags = a.tags.map(t => (t[0] === 'published_at' ? ['published_at', String(created_at)] : t));
    if (!tags.some(t => t[0] === 'd' && t[1] === a.d)) throw new Error('d tag missing');
    const ev = finalizeEvent({ kind: 30023, created_at, tags, content: a.content }, sk);
    if (ev.content !== a.content) throw new Error('content changed');
    if ((ev.tags.find(t => t[0] === 'd') || [])[1] !== a.d) throw new Error('d changed');
    log('EVENT', a.name, ev.id, 'ca=' + ev.created_at, 'len=' + ev.content.length, 'dry=' + DRY);
    if (DRY) continue;
    for (const r of RELAYS) {
      const p = await publish(r, ev);
      log('PUB', a.name, r, 'ok=' + p.ok, 'msg=' + (p.msg || '').slice(0, 100), 'err=' + (p.err || ''));
      if (!p.ok && /rate-limit|banned|503|timeout/i.test((p.msg || '') + ' ' + (p.err || ''))) {
        log('WARN rate-limit-ish failure on', r, '- continuing');
      }
    }
    const l = await latestAcross(a);
    log('LATEST_AFTER', a.name, JSON.stringify(l));
  }
  if (!DRY) {
    // final rank check with the ids just published (re-derive deterministically: same now)
    const ids = {};
    for (let i = 0; i < CANON.articles.length; i++) {
      const a = CANON.articles[i];
      const tags = a.tags.map(t => (t[0] === 'published_at' ? ['published_at', String(now + OFFSET + i)] : t));
      const ev = finalizeEvent({ kind: 30023, created_at: now + OFFSET + i, tags, content: a.content }, hexToBytes(process.env[ENV_KEY[a.name]].trim()));
      ids[a.name] = ev.id;
    }
    await checkRanks(ids);
  }
  log('done');
})().catch(e => { console.error('FATAL', e); process.exit(1); });
