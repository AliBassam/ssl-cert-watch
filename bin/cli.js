#!/usr/bin/env node
'use strict';

const cron = require('node-cron');
const { openStore } = require('../src/store');
const { makeNotifier } = require('../src/notifier');
const { runChecks } = require('../src/runner');
const { checkCertificate } = require('../src/check');

const USAGE = `ssl-cert-watch — monitor TLS certificate expiry

Usage:
  ssl-cert-watch add <host[:port]> [--label=<l>] [--warn=<days>] [--critical=<days>]
  ssl-cert-watch remove <host[:port]>
  ssl-cert-watch list [--json]
  ssl-cert-watch check [<host[:port]>] [--json]
  ssl-cert-watch run [--json]            run all configured checks once, with alerts
  ssl-cert-watch serve [--schedule=<cron>]  run on cron schedule (default: hourly)
  ssl-cert-watch help

Env:
  SSL_CERT_WATCH_HOME       data dir (default ~/.ssl-cert-watch)
  TELEGRAM_BOT_TOKEN        enable Telegram alerts
  TELEGRAM_CHAT_ID          chat id for Telegram
  SSL_CERT_WATCH_WEBHOOK    POST JSON alert payloads here
`;

async function main(argv) {
  const [cmd, ...rest] = argv;
  if (!cmd || cmd === 'help' || cmd === '--help' || cmd === '-h') {
    process.stdout.write(USAGE);
    return 0;
  }

  const args = parseArgs(rest);

  switch (cmd) {
    case 'add':
      return cmdAdd(args);
    case 'remove':
    case 'rm':
      return cmdRemove(args);
    case 'list':
    case 'ls':
      return cmdList(args);
    case 'check':
      return cmdCheck(args);
    case 'run':
      return cmdRun(args);
    case 'serve':
      return cmdServe(args);
    default:
      process.stderr.write(`unknown command: ${cmd}\n\n${USAGE}`);
      return 2;
  }
}

function parseArgs(rest) {
  const positional = [];
  const flags = {};
  for (const tok of rest) {
    if (tok.startsWith('--')) {
      const eq = tok.indexOf('=');
      if (eq === -1) flags[tok.slice(2)] = true;
      else flags[tok.slice(2, eq)] = tok.slice(eq + 1);
    } else {
      positional.push(tok);
    }
  }
  return { positional, flags };
}

function splitHostPort(s) {
  const idx = s.lastIndexOf(':');
  if (idx === -1) return { host: s, port: 443 };
  const port = Number(s.slice(idx + 1));
  if (!Number.isFinite(port)) return { host: s, port: 443 };
  return { host: s.slice(0, idx), port };
}

function cmdAdd({ positional, flags }) {
  if (positional.length === 0) {
    process.stderr.write('add requires a host argument\n');
    return 2;
  }
  const store = openStore();
  const { host, port } = splitHostPort(positional[0]);
  store.addHost({
    host,
    port,
    label: flags.label || null,
    warnDays: flags.warn ? Number(flags.warn) : 30,
    criticalDays: flags.critical ? Number(flags.critical) : 7,
  });
  process.stdout.write(`added ${host}:${port}\n`);
  store.close();
  return 0;
}

function cmdRemove({ positional }) {
  if (positional.length === 0) {
    process.stderr.write('remove requires a host argument\n');
    return 2;
  }
  const store = openStore();
  const { host, port } = splitHostPort(positional[0]);
  const r = store.removeHost(host, port);
  process.stdout.write(`removed ${r.changes} entr${r.changes === 1 ? 'y' : 'ies'}\n`);
  store.close();
  return 0;
}

function cmdList({ flags }) {
  const store = openStore();
  const hosts = store.listHosts().map((h) => {
    const last = store.latestCheck(h.id);
    return {
      host: h.host,
      port: h.port,
      label: h.label,
      warnDays: h.warn_days,
      criticalDays: h.critical_days,
      lastChecked: last?.checked_at || null,
      daysRemaining: last?.days_remaining ?? null,
      lastOk: last ? Boolean(last.ok) : null,
      lastError: last?.error || null,
    };
  });
  if (flags.json) {
    process.stdout.write(JSON.stringify(hosts, null, 2) + '\n');
  } else if (hosts.length === 0) {
    process.stdout.write('(no hosts configured — use `ssl-cert-watch add <host>`)\n');
  } else {
    for (const h of hosts) {
      const days =
        h.daysRemaining == null
          ? 'never checked'
          : h.lastOk
            ? `${h.daysRemaining}d remaining`
            : `error: ${h.lastError}`;
      process.stdout.write(
        `${h.host}:${h.port}  warn=${h.warnDays}  crit=${h.criticalDays}  ${days}\n`,
      );
    }
  }
  store.close();
  return 0;
}

async function cmdCheck({ positional, flags }) {
  if (positional.length > 0) {
    const { host, port } = splitHostPort(positional[0]);
    const result = await checkCertificate(host, port);
    process.stdout.write(JSON.stringify(result, null, flags.json ? 2 : 2) + '\n');
    return result.ok ? 0 : 1;
  }
  return cmdRun({ flags });
}

async function cmdRun({ flags }) {
  const store = openStore();
  const notify = makeNotifier();
  const results = await runChecks(store, notify);
  if (flags.json) {
    process.stdout.write(
      JSON.stringify(
        results.map((r) => ({ host: `${r.host.host}:${r.host.port}`, result: r.result })),
        null,
        2,
      ) + '\n',
    );
  } else {
    for (const { host, result } of results) {
      if (!result.ok) {
        process.stdout.write(`✗ ${host.host}:${host.port}  ${result.error}\n`);
      } else {
        process.stdout.write(
          `✓ ${host.host}:${host.port}  ${result.daysRemaining}d  issuer=${result.issuer}\n`,
        );
      }
    }
  }
  store.close();
  return 0;
}

async function cmdServe({ flags }) {
  const schedule = flags.schedule || '0 * * * *'; // hourly
  if (!cron.validate(schedule)) {
    process.stderr.write(`invalid cron expression: ${schedule}\n`);
    return 2;
  }
  process.stdout.write(`ssl-cert-watch serve — schedule="${schedule}"\n`);
  const store = openStore();
  const notify = makeNotifier();

  const tick = async () => {
    const ts = new Date().toISOString();
    try {
      const results = await runChecks(store, notify);
      process.stdout.write(`[${ts}] checked ${results.length} host(s)\n`);
    } catch (err) {
      process.stderr.write(`[${ts}] runner error: ${err.message}\n`);
    }
  };

  await tick(); // run immediately on start
  cron.schedule(schedule, tick);

  // keep the process alive
  return new Promise(() => {});
}

main(process.argv.slice(2)).then(
  (code) => process.exit(code || 0),
  (err) => {
    process.stderr.write(`fatal: ${err.stack || err.message}\n`);
    process.exit(1);
  },
);
