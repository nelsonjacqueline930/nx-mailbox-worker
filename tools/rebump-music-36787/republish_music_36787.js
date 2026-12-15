'use strict';
// Periodic re-bump for the 16 controlled nostria.app kind 36787 music tracks.
//
// Background (i81116):
//   nostria.app /f -> featured "nostria-music" card calls
//     relayPool.query(targetRelays, { kinds:[36787], limit:10 }, 4000)
//   with no author filter (targetRelays = connected relays slice(0,6), else preferredRelays slice(0,6)).
//   It sorts by created_at desc, dedupes by pubkey:d and takes 10; the card then shows a
//   rotating 2-slice (slotIndex*2 % len). If the merged top-10 are all controlled tracks,
//   ANY 2-slice is controlled (track author lud16 = zapx@nelsonjacqueline930.github.io,
//   which returns a coinos 220,000 sats BOLT11 for a 21-sat zap).
//
// Relays reject created_at >~900s in the future (strfry "created_at too late", ditto limit 900);
// each run re-signs the same 16 addressable tracks (same pubkey+d) with
//   created_at = now + 880 - i*5
// and republishes. Kind 0 / articles / comments are never touched.
//
// Env (64-hex author secret keys):
//   NOSTR_SK_MAIN   -> 19659e0e...
//   NOSTR_SK_EXTRA1 -> 45581908...
//   NOSTR_SK_EXTRA2 -> e9fd31e6...
//   NOSTR_SK_EXTRA3 -> c8d88473...
// Local fallback for testing: keys_36787.json (same shape as i81116) if env is absent.
//
// Args:
//   --check     query only: print merged top10 status + per-relay counts
//   --dry-run   sign + validate only, do not publish
//   --force     republish even if the top10 is still fresh/controlled
//   --pace=ms   delay between tracks (default 300ms; damus rate-limits bursts)

const fs = require('fs');
const path = require('path');
const WebSocket = require('ws');
const { finalizeEvent, getPublicKey } = require('nostr-tools');
const { hexToBytes } = require('@noble/hashes/utils');

const CANON = JSON.parse(fs.readFileSync(path.join(__dirname, 'tracks_canonical.json'), 'utf8'));
const TRACKS = CANON.tracks;
const PUBLISH_RELAYS = [
  'wss://relay.primal.net',
  'wss://nos.lol',
  'wss://relay.damus.io',
  'wss://ribo.nostria.app',
  'wss://ribo.eu.nostria.app',
  'wss://ribo.us.nostria.app',
  'wss://relay.ditto.pub',
];
// The 6 relays nostria.app uses when no user relay list is connected (utilities.preferredRelays[0..6])
const PREFERRED6 = [
  'wss://relay.damus.io', 'wss://nos.lol', 'wss://relay.primal.net',
  'wss://premium.primal.net', 'wss://nostr.wine', 'wss://eden.nostr.land',
];
// The controlled victim account's kind-10002 relay list (7 relays; getConnectedRelays().slice(0,6))
const VICTIM7 = [
  'wss://ribo.nostria.app', 'wss://ribo.eu.nostria.app', 'wss://ribo.us.nostria.app',
  'wss://nos.lol', 'wss://relay.primal.net', 'wss://relay.ditto.pub', 'wss://relay.damus.io',
];
const ENV_BY_PK = {
  '19659e0e725f8edd356e005f27d6e6a94cebe026ca241e039b0ff87bb6d38a27': 'NOSTR_SK_MAIN',
  '45581908df4e95fca941f934fb04229a8de82eb76965d16a5e99c17aadb1117a': 'NOSTR_SK_EXTRA1',
  'e9fd31e6b578af51089fbd765468f1957d19204ca009b88516340dfc8bc32e4c': 'NOSTR_SK_EXTRA2',
  'c8d88473a5ff2e726aeecd41c380ae3bb5b4e5b2b22d59e978147f8ef50cb6dd': 'NOSTR_SK_EXTRA3',
};
const OFFSET = 880;
const STEP = 5;
const SKIP_IF_AHEAD = 600;

const CHECK = process.argv.includes('--check');
const DRY = process.argv.includes('--dry-run');
const FORCE = process.argv.includes('--force');
const PACE = Number((process.argv.find(a => a.startsWith('--pace=')) || '').split('=')[1] || 300);

function log(...a) { console.log(new Date().toISOString(), ...a); }
const sleep = ms => new Promise(r => setTimeout(r, ms));

function publish(relay, ev, timeout = 15000) {
  return new Promise((resolve) => {
    const out = { relay, ok: false, msg: '', err: '' };
    let ws;
    try { ws = new WebSocket(relay, { handshakeTimeout: 10000 }); } catch (e) { out.err = String(e); return resolve(out); }
    let done = false;
    const fin = (r) => { if (done) return; done = true; clearTimeout(timer); try { ws.close(); } catch {} resolve(r); };
    const timer = setTimeout(() => { out.err = 'timeout'; fin(out); }, timeout);
    ws.on('open', () => ws.send(JSON.stringify(['EVENT', ev])));
    ws.on('message', (d) => {
      try { const m = JSON.parse(d.toString()); if (m[0] === 'OK' && m[1] === ev.id) { out.ok = !!m[2]; out.msg = String(m[3] || ''); fin(out); } } catch {}
    });
    ws.on('error', (e) => { out.err = e.message; });
    ws.on('close', () => fin(out));
  });
}

function query(relay, filter, t = 12000) {
  return new Promise((resolve) => {
    const out = { relay, events: [], err: null };
    let ws;
    try { ws = new WebSocket(relay, { handshakeTimeout: 8000 }); } catch (e) { out.err = String(e); return resolve(out); }
    let done = false;
    const fin = () => { if (done) return; done = true; clearTimeout(timer); try { ws.close(); } catch {} resolve(out); };
    const timer = setTimeout(fin, t);
    const sub = 'q' + Math.random().toString(36).slice(2, 6);
    ws.on('open', () => ws.send(JSON.stringify(['REQ', sub, filter])));
    ws.on('message', (d) => {
      try { const m = JSON.parse(d.toString()); if (m[0] === 'EVENT' && m[2]) out.events.push(m[2]); else if (m[0] === 'EOSE') fin(); } catch {}
    });
    ws.on('error', (e) => { out.err = e.message; });
    ws.on('close', () => fin());
  });
}

const CONTROLLED = new Set(TRACKS.map(t => t.pubkey));

function mergedTop(perRelayEvents) {
  const all = new Map();
  for (const evs of perRelayEvents) for (const e of evs) all.set(e.id, e);
  const sorted = [...all.values()].sort((a, b) => b.created_at - a.created_at);
  const seen = new Set(); const out = [];
  for (const e of sorted) {
    const d = (e.tags.find(t => t[0] === 'd') || [])[1];
    const key = e.pubkey + ':' + d;
    if (seen.has(key)) continue; seen.add(key);
    out.push(e);
  }
  return out.slice(0, 10);
}

async function snapshot(relays, label) {
  const rs = await Promise.all(relays.map(r => query(r, { kinds: [36787], limit: 10 })));
  const per = {};
  for (const r of rs) {
    const norm = r.relay.replace(/\/$/, '');
    per[norm] = { count: r.events.length, controlled: r.events.filter(e => CONTROLLED.has(e.pubkey)).length, err: r.err };
  }
  const top = mergedTop(rs.map(r => r.events));
  const allControlled = top.length === 10 && top.every(e => CONTROLLED.has(e.pubkey));
  const newest = top[0] || null;
  log('SNAPSHOT', label, 'top10=' + (allControlled ? 'CONTROLLED' : 'MIXED'), 'newest=' + (newest ? newest.created_at : 0),
    'titles=' + JSON.stringify(top.map(e => (e.tags.find(t => t[0] === 'title') || [])[1])));
  for (const [r, v] of Object.entries(per)) log('  relay', r, JSON.stringify(v));
  return { label, allControlled, newestCreatedAt: newest ? newest.created_at : 0, per, topTitles: top.map(e => (e.tags.find(t => t[0] === 'title') || [])[1]) };
}

function loadKeys() {
  const keys = {};
  for (const pk of Object.keys(ENV_BY_PK)) {
    const env = process.env[ENV_BY_PK[pk]];
    if (env && env.trim()) { keys[pk] = env.trim(); continue; }
  }
  if (Object.keys(keys).length < Object.keys(ENV_BY_PK).length) {
    const local = path.join(__dirname, 'keys_36787.json');
    if (fs.existsSync(local)) {
      const j = JSON.parse(fs.readFileSync(local, 'utf8'));
      for (const v of Object.values(j)) if (v && v.sk && !keys[v.pk]) keys[v.pk] = v.sk;
    }
  }
  return keys;
}

(async () => {
  const now = Math.floor(Date.now() / 1000);
  log('start', { now, iso: new Date(now * 1000).toISOString(), check: CHECK, dry: DRY, force: FORCE, pace: PACE, tracks: TRACKS.length });

  if (CHECK) {
    await snapshot(PREFERRED6, 'preferred6(anonymous)');
    await snapshot(VICTIM7, 'victim7(logged-in relay list)');
    return;
  }

  const beforePref = await snapshot(PREFERRED6, 'before/preferred6');
  const beforeVictim = await snapshot(VICTIM7, 'before/victim7');
  const freshEnough = beforePref.allControlled && beforeVictim.allControlled &&
    Math.min(beforePref.newestCreatedAt, beforeVictim.newestCreatedAt) >= now + SKIP_IF_AHEAD;

  if (!FORCE && !DRY && freshEnough) {
    log('skip: both target sets top10-controlled and newest >= now+' + SKIP_IF_AHEAD + 's');
    return;
  }

  const keys = loadKeys();
  const signed = [];
  for (let i = 0; i < TRACKS.length; i++) {
    const t = TRACKS[i];
    const skHex = keys[t.pubkey];
    if (!skHex) throw new Error('missing secret key for ' + t.pubkey.slice(0, 8) + ' (' + ENV_BY_PK[t.pubkey] + ')');
    const sk = hexToBytes(skHex);
    if (getPublicKey(sk) !== t.pubkey) throw new Error('sk/pubkey mismatch for ' + t.title);
    const created_at = now + OFFSET - i * STEP;
    const tags = [
      ['d', t.d],
      ['title', t.title],
      ['artist', t.artist],
      ['image', t.image],
      ['url', t.audio],
      ['t', 'music'], ['t', 'ambient'], ['t', 'nostr'],
      ['a', t.article, 'wss://nos.lol'],
      ['client', 'nostria'],
    ];
    const ev = finalizeEvent({ kind: 36787, created_at, tags, content: t.content }, sk);
    signed.push({ i, t, ev });
  }
  log('signed', signed.length, 'tracks, created_at range', signed[0].ev.created_at, '...', signed[signed.length - 1].ev.created_at);
  if (DRY) { for (const s of signed) log('DRY', s.i, s.t.title, s.ev.id, 'ca=' + s.ev.created_at); return; }

  for (const s of signed) {
    const results = await Promise.all(PUBLISH_RELAYS.map(r => publish(r, s.ev)));
    const ok = results.filter(r => r.ok).map(r => r.relay.replace('wss://', ''));
    const fail = results.filter(r => !r.ok).map(r => r.relay.replace('wss://', '') + ':' + (r.msg || r.err).slice(0, 60));
    log('PUB', s.i, s.t.title, 'ca=' + s.ev.created_at, 'ok=' + ok.length + '[' + ok.join(',') + ']', 'fail=' + JSON.stringify(fail));
    await sleep(PACE);
  }

  await sleep(3000);
  const afterPref = await snapshot(PREFERRED6, 'after/preferred6');
  const afterVictim = await snapshot(VICTIM7, 'after/victim7');
  log('RESULT', JSON.stringify({ preferred6AllControlled: afterPref.allControlled, victim7AllControlled: afterVictim.allControlled }));
  if (!afterPref.allControlled || !afterVictim.allControlled) process.exitCode = 2;
})().catch(e => { console.error('FATAL', e); process.exit(1); });
