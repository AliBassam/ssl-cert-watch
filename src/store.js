'use strict';

const path = require('path');
const fs = require('fs');
const Database = require('better-sqlite3');

const DEFAULT_DB_PATH = path.join(
  process.env.SSL_CERT_WATCH_HOME ||
    path.join(require('os').homedir(), '.ssl-cert-watch'),
  'data.db',
);

function openStore(dbPath = DEFAULT_DB_PATH) {
  fs.mkdirSync(path.dirname(dbPath), { recursive: true });
  const db = new Database(dbPath);
  db.pragma('journal_mode = WAL');
  db.pragma('foreign_keys = ON');
  migrate(db);
  return new Store(db);
}

function migrate(db) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS hosts (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      host TEXT NOT NULL,
      port INTEGER NOT NULL DEFAULT 443,
      label TEXT,
      warn_days INTEGER NOT NULL DEFAULT 30,
      critical_days INTEGER NOT NULL DEFAULT 7,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      UNIQUE (host, port)
    );

    CREATE TABLE IF NOT EXISTS checks (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      host_id INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
      checked_at TEXT NOT NULL,
      ok INTEGER NOT NULL,
      days_remaining INTEGER,
      valid_to TEXT,
      issuer TEXT,
      fingerprint TEXT,
      chain_valid INTEGER,
      matches_host INTEGER,
      error TEXT,
      elapsed_ms INTEGER
    );

    CREATE INDEX IF NOT EXISTS idx_checks_host_time
      ON checks (host_id, checked_at DESC);

    CREATE TABLE IF NOT EXISTS alerts (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      host_id INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
      severity TEXT NOT NULL,
      message TEXT NOT NULL,
      fingerprint TEXT,
      sent_at TEXT NOT NULL DEFAULT (datetime('now'))
    );
  `);
}

class Store {
  constructor(db) {
    this.db = db;
  }

  addHost({ host, port = 443, label = null, warnDays = 30, criticalDays = 7 }) {
    const stmt = this.db.prepare(
      `INSERT OR IGNORE INTO hosts (host, port, label, warn_days, critical_days)
       VALUES (?, ?, ?, ?, ?)`,
    );
    const info = stmt.run(host, port, label, warnDays, criticalDays);
    if (info.changes === 0) return this.getHost(host, port);
    return this.getHost(host, port);
  }

  removeHost(host, port = 443) {
    return this.db
      .prepare('DELETE FROM hosts WHERE host = ? AND port = ?')
      .run(host, port);
  }

  getHost(host, port = 443) {
    return this.db
      .prepare('SELECT * FROM hosts WHERE host = ? AND port = ?')
      .get(host, port);
  }

  listHosts() {
    return this.db.prepare('SELECT * FROM hosts ORDER BY host, port').all();
  }

  recordCheck(hostId, result) {
    this.db
      .prepare(
        `INSERT INTO checks (
            host_id, checked_at, ok, days_remaining, valid_to, issuer,
            fingerprint, chain_valid, matches_host, error, elapsed_ms
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        hostId,
        result.checkedAt,
        result.ok ? 1 : 0,
        result.daysRemaining ?? null,
        result.validTo ?? null,
        result.issuer ?? null,
        result.fingerprint ?? null,
        result.chainValid ? 1 : 0,
        result.matchesHost ? 1 : 0,
        result.error ?? null,
        result.elapsedMs ?? null,
      );
  }

  latestCheck(hostId) {
    return this.db
      .prepare(
        `SELECT * FROM checks WHERE host_id = ?
         ORDER BY checked_at DESC LIMIT 1`,
      )
      .get(hostId);
  }

  recentAlert(hostId, severity, fingerprint, withinHours = 24) {
    return this.db
      .prepare(
        `SELECT * FROM alerts
         WHERE host_id = ? AND severity = ?
           AND (fingerprint IS ? OR fingerprint = ?)
           AND sent_at > datetime('now', ?)
         ORDER BY sent_at DESC LIMIT 1`,
      )
      .get(hostId, severity, fingerprint, fingerprint, `-${withinHours} hours`);
  }

  recordAlert(hostId, severity, message, fingerprint = null) {
    this.db
      .prepare(
        `INSERT INTO alerts (host_id, severity, message, fingerprint)
         VALUES (?, ?, ?, ?)`,
      )
      .run(hostId, severity, message, fingerprint);
  }

  close() {
    this.db.close();
  }
}

module.exports = { openStore, DEFAULT_DB_PATH };
