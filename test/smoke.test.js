'use strict';

const assert = require('assert');
const path = require('path');
const fs = require('fs');
const os = require('os');
const { checkCertificate } = require('../src/check');
const { openStore } = require('../src/store');

(async () => {
  // 1. Live TLS check against a well-known stable host.
  const result = await checkCertificate('github.com', 443);
  assert.strictEqual(result.ok, true, `expected github.com TLS to succeed: ${result.error}`);
  assert.ok(result.daysRemaining > 0, 'cert should have positive days remaining');
  assert.ok(result.chainValid, 'github.com chain should validate');
  assert.ok(result.matchesHost, 'github.com should match its SANs');
  console.log(
    `✓ live TLS check: github.com — ${result.daysRemaining}d remaining, issuer=${result.issuer}`,
  );

  // 2. Store round-trip in a temp DB.
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ssl-cw-'));
  const store = openStore(path.join(tmpDir, 'test.db'));

  const host = store.addHost({ host: 'example.com', port: 443, warnDays: 14, criticalDays: 3 });
  assert.ok(host && host.id, 'addHost should return a row with id');
  assert.strictEqual(store.listHosts().length, 1, 'listHosts should return one row');

  store.recordCheck(host.id, {
    checkedAt: new Date().toISOString(),
    ok: true,
    daysRemaining: 42,
    validTo: new Date(Date.now() + 42 * 86400000).toISOString(),
    issuer: 'Test CA',
    fingerprint: 'AA:BB:CC',
    chainValid: true,
    matchesHost: true,
    elapsedMs: 12,
  });
  const latest = store.latestCheck(host.id);
  assert.strictEqual(latest.days_remaining, 42, 'recorded check should round-trip');

  store.recordAlert(host.id, 'warn', '14d', 'AA:BB:CC');
  const dupe = store.recentAlert(host.id, 'warn', 'AA:BB:CC', 24);
  assert.ok(dupe, 'recentAlert should find the just-recorded alert');

  store.close();
  fs.rmSync(tmpDir, { recursive: true, force: true });
  console.log('✓ store round-trip ok');

  console.log('\nall smoke tests passed');
})().catch((err) => {
  console.error('smoke test failed:', err);
  process.exit(1);
});
