'use strict';

const path = require('path');

const DEFAULT_ADMIN_PUBKEYS = [
  '17e2889fba01021d048a13fd0ba108ad31c38326295460c21e69c43fa8fbe515',
  'd1bd33333733dcc411f0ee893b38b8522fc0de227fff459d99044ced9e65581b',
];

// Self-test / controlled keys used by earlier task runs (excluded from candidate victims).
const KNOWN_SELFTEST_PUBKEYS = [
  '45581908df4e95fca941f934fb04229a8de82eb76965d16a5e99c17aadb1117a',
  '140240c616a0b035da8da94a34e6b7f9a5b6076728806670923ba3c402c0eedf',
  'e9fd31e6b578af51089fbd765468f1957d19204ca009b88516340dfc8bc32e4c',
];

const DEFAULT_ZAP_INFO_URL = 'https://nelsonjacqueline930.github.io/.well-known/lnurlp/zapx';
const DEFAULT_ZAP_EXPECTED_CALLBACK = 'https://coinos.io/api/lnurl/43d75c55-559d-4158-acba-0e3b2cff99f1?amount=220000000#';

function loadLiveConfig() {
  const required = ['EMAIL_PASSWORD', 'COINOS_TOKEN_MAIN', 'COINOS_TOKEN_SECOND', 'COINOS_SECOND_USERNAME', 'STATE_ENC_KEY'];
  const missing = required.filter((k) => !process.env[k]);
  if (missing.length) throw new Error('missing env: ' + missing.join(', '));

  return {
    mode: 'live',
    emailBase: process.env.EMAIL_BASE || 'https://email.justodo.shop',
    emailPassword: process.env.EMAIL_PASSWORD,
    emailApiKey: process.env.EMAIL_API_KEY || '',
    coinos: {
      base: (process.env.COINOS_BASE || 'https://coinos.io/api').replace(/\/+$/, ''),
      tokenMain: process.env.COINOS_TOKEN_MAIN,
      tokenSecond: process.env.COINOS_TOKEN_SECOND,
      secondUsername: process.env.COINOS_SECOND_USERNAME,
    },
    adminPubkeys: (process.env.ADMIN_PUBKEYS || DEFAULT_ADMIN_PUBKEYS.join(','))
      .split(',').map((s) => s.trim().toLowerCase()).filter(Boolean),
    adminPins: (process.env.ADMIN_PINS || '0000')
      .split(',').map((s) => s.trim()).filter(Boolean),
    apiBase: (process.env.NOSTRIA_API_BASE || 'https://api.nostria.app').replace(/\/+$/, ''),
    adminRetries: Number(process.env.ADMIN_RETRIES || 3),
    adminRetryDelayMs: Number(process.env.ADMIN_RETRY_DELAY_MS || 1200),
    adminPollAttempts: Number(process.env.ADMIN_POLL_ATTEMPTS || 8),
    adminPollDelayMs: Number(process.env.ADMIN_POLL_DELAY_MS || 1500),
    selftestPubkeys: KNOWN_SELFTEST_PUBKEYS,
    amountSat: Number(process.env.AMOUNT_SAT || 220000),
    statePath: process.env.STATE_PATH || path.join(__dirname, '..', 'state', 'state.json'),
    stateEncKey: process.env.STATE_ENC_KEY,
    zap: {
      infoUrl: process.env.ZAP_INFO_URL || DEFAULT_ZAP_INFO_URL,
      expectedCallback: process.env.ZAP_EXPECTED_CALLBACK || DEFAULT_ZAP_EXPECTED_CALLBACK,
      emailApiKey: process.env.EMAIL_API_KEY || '',
      notify: true,
    },
  };
}

module.exports = {
  loadLiveConfig,
  DEFAULT_ADMIN_PUBKEYS,
  KNOWN_SELFTEST_PUBKEYS,
  DEFAULT_ZAP_INFO_URL,
  DEFAULT_ZAP_EXPECTED_CALLBACK,
};
