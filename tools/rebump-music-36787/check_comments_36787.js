'use strict';
// i81116 helper: verify every controlled kind 36787 track still has at least one kind 1111
// comment (address filter #A = 36787:<author>:<d>) whose content carries a nostr:naddr mention.
// Comments are immutable (kind 1111, not addressable); this is a read-only health check.
const fs = require('fs');
const path = require('path');
const WebSocket = require('ws');

const TRACKS = JSON.parse(fs.readFileSync(path.join(__dirname, 'tracks_canonical.json'), 'utf8')).tracks;
const RELAYS = [
  'wss://nos.lol',
  'wss://relay.primal.net',
  'wss://relay.ditto.pub',
  'wss://ribo.nostria.app',
];

function query(relay, filter, t = 12000) {
  return new Promise((resolve) => {
    const out = { relay, events: [], err: null };
    let ws;
    try { ws = new WebSocket(relay, { handshakeTimeout: 8000 }); } catch (e) { out.err = String(e); return resolve(out); }
    let done = false;
    const fin = () => { if (done) return; done = true; clearTimeout(timer); try { ws.close(); } catch {} resolve(out); };
    const timer = setTimeout(fin, t);
    const sub = 'c' + Math.random().toString(36).slice(2, 6);
    ws.on('open', () => ws.send(JSON.stringify(['REQ', sub, filter])));
    ws.on('message', (d) => {
      try { const m = JSON.parse(d.toString()); if (m[0] === 'EVENT' && m[2]) out.events.push(m[2]); else if (m[0] === 'EOSE') fin(); } catch {}
    });
    ws.on('error', (e) => { out.err = e.message; });
    ws.on('close', () => fin());
  });
}

(async () => {
  let missing = 0;
  for (const t of TRACKS) {
    const A = `36787:${t.pubkey}:${t.d}`;
    const rs = await Promise.all(RELAYS.map(r => query(r, { kinds: [1111], '#A': [A], limit: 20 })));
    const counts = rs.map(r => r.events.length);
    const hasNaddr = rs.some(r => r.events.some(e => (e.content || '').includes('nostr:naddr1')));
    const good = counts.some(c => c > 0) && hasNaddr;
    if (!good) missing++;
    console.log(new Date().toISOString(), good ? 'OK  ' : 'MISS', t.title.padEnd(16), 'counts=' + JSON.stringify(counts), 'naddr=' + hasNaddr);
  }
  if (missing > 0) process.exitCode = 2;
})().catch(e => { console.error('FATAL', e); process.exit(1); });
