'use strict';

const { checkCertificate } = require('./check');

/**
 * Run checks for a list of hosts, record results, and emit alerts when
 * thresholds are crossed. Dedupe alerts via the alerts table.
 */
async function runChecks(store, notify, { concurrency = 4 } = {}) {
  const hosts = store.listHosts();
  if (hosts.length === 0) return [];

  const results = [];
  const queue = hosts.slice();

  async function worker() {
    while (queue.length > 0) {
      const h = queue.shift();
      const result = await checkCertificate(h.host, h.port);
      store.recordCheck(h.id, result);
      await maybeAlert(store, notify, h, result);
      results.push({ host: h, result });
    }
  }

  const workers = Array.from({ length: Math.min(concurrency, hosts.length) }, worker);
  await Promise.all(workers);
  return results;
}

async function maybeAlert(store, notify, host, result) {
  if (!result.ok) {
    if (!store.recentAlert(host.id, 'error', null, 6)) {
      store.recordAlert(host.id, 'error', result.error);
      await notify({
        severity: 'error',
        host: host.host,
        port: host.port,
        message: `check failed: ${result.error}`,
        payload: result,
      });
    }
    return;
  }

  if (!result.chainValid) {
    if (!store.recentAlert(host.id, 'error', result.fingerprint, 24)) {
      store.recordAlert(host.id, 'error', 'invalid chain', result.fingerprint);
      await notify({
        severity: 'error',
        host: host.host,
        port: host.port,
        message: `invalid certificate chain`,
        payload: result,
      });
    }
    return;
  }

  if (!result.matchesHost) {
    if (!store.recentAlert(host.id, 'error', result.fingerprint, 24)) {
      store.recordAlert(host.id, 'error', 'hostname mismatch', result.fingerprint);
      await notify({
        severity: 'error',
        host: host.host,
        port: host.port,
        message: `hostname not covered by certificate SANs`,
        payload: result,
      });
    }
    return;
  }

  const days = result.daysRemaining;
  if (days <= host.critical_days) {
    if (!store.recentAlert(host.id, 'critical', result.fingerprint, 12)) {
      store.recordAlert(host.id, 'critical', `${days}d remaining`, result.fingerprint);
      await notify({
        severity: 'critical',
        host: host.host,
        port: host.port,
        message: `cert expires in ${days} day(s) (≤ ${host.critical_days})`,
        payload: result,
      });
    }
  } else if (days <= host.warn_days) {
    if (!store.recentAlert(host.id, 'warn', result.fingerprint, 48)) {
      store.recordAlert(host.id, 'warn', `${days}d remaining`, result.fingerprint);
      await notify({
        severity: 'warn',
        host: host.host,
        port: host.port,
        message: `cert expires in ${days} day(s) (≤ ${host.warn_days})`,
        payload: result,
      });
    }
  }
}

module.exports = { runChecks };
