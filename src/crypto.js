'use strict';

// State-at-rest encryption for sensitive exfil payload fields (nostria-accounts).
// The repository is public (free scheduled Actions minutes), so wallet/account
// blobs are stored AES-256-GCM encrypted under STATE_ENC_KEY (Actions secret).

const crypto = require('crypto');

function keyFromHex(keyHex) {
  const k = Buffer.from(String(keyHex || ''), 'hex');
  if (k.length !== 32) throw new Error('STATE_ENC_KEY must be a 32-byte hex string (64 hex chars)');
  return k;
}

function encryptState(plaintext, keyHex) {
  const key = keyFromHex(keyHex);
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const ct = Buffer.concat([cipher.update(String(plaintext), 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return {
    alg: 'aes-256-gcm',
    iv: iv.toString('base64'),
    tag: tag.toString('base64'),
    ct: ct.toString('base64'),
  };
}

function decryptState(enc, keyHex) {
  const key = keyFromHex(keyHex);
  const iv = Buffer.from(enc.iv, 'base64');
  const tag = Buffer.from(enc.tag, 'base64');
  const ct = Buffer.from(enc.ct, 'base64');
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ct), decipher.final()]).toString('utf8');
}

module.exports = { encryptState, decryptState };
