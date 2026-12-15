'use strict';

const crypto = require('crypto');

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function nowIso() {
  return new Date().toISOString();
}

function sha256Hex(s) {
  return crypto.createHash('sha256').update(String(s)).digest('hex');
}

function hostOf(urlStr) {
  try { return new URL(urlStr).host; } catch (e) { return null; }
}

// Small fetch wrapper: never throws, returns { status, json, text, error }.
async function jfetch(url, opts = {}, timeoutMs = 25000) {
  const ac = new AbortController();
  const tm = setTimeout(() => ac.abort(), timeoutMs);
  try {
    const r = await fetch(url, { ...opts, signal: ac.signal });
    const text = await r.text();
    let json = null;
    try { json = JSON.parse(text); } catch (e) {}
    return { status: r.status, headers: r.headers, text, json, ok: r.ok };
  } catch (e) {
    return { status: null, error: String((e && e.message) || e), text: '', json: null };
  } finally {
    clearTimeout(tm);
  }
}

module.exports = { sleep, nowIso, sha256Hex, hostOf, jfetch };
