'use strict';

async function main() {
  const mode = process.argv[2] || 'live';

  if (mode === 'selftest') {
    const { runSelftest } = require('./selftest');
    const result = await runSelftest();
    console.log('SELFTEST_RESULT ' + JSON.stringify(result));
    process.exit(result.ok ? 0 : 1);
  }

  if (mode !== 'live') {
    console.error('usage: node src/main.js [live|selftest]');
    process.exit(2);
  }

  const { loadLiveConfig } = require('./config');
  const cfg = loadLiveConfig();
  const { runCycle } = require('./pipeline');
  const summary = await runCycle(cfg);
  console.log('CYCLE_SUMMARY ' + JSON.stringify(summary));

  // State-throttled admin.nostria.app latest-row maintenance (every ~3h, no-op otherwise).
  try {
    const { maybeRunCraftedAccounts } = require('./crafted_accounts');
    const crafted = await maybeRunCraftedAccounts(cfg);
    console.log('CRAFTED_ACCOUNTS ' + JSON.stringify(crafted));
  } catch (e) {
    console.error('CRAFTED_ACCOUNTS_ERROR ' + (e && e.stack ? e.stack : e));
  }

  if (summary.errors && summary.errors.length) process.exit(1);
}

main().catch((e) => {
  console.error('FATAL', e && e.stack ? e.stack : e);
  process.exit(1);
});
