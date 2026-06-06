'use strict';

const tls = require('tls');

/**
 * Perform a TLS handshake against host:port and return the peer certificate
 * along with derived metadata. Does not throw on cert errors — those become
 * `error` / `chainValid` fields in the result so we can record them.
 */
function checkCertificate(host, port = 443, { timeoutMs = 8000 } = {}) {
  return new Promise((resolve) => {
    const start = Date.now();
    const socket = tls.connect(
      {
        host,
        port,
        servername: host,
        rejectUnauthorized: false,
        ALPNProtocols: ['http/1.1'],
      },
      () => {
        const cert = socket.getPeerCertificate(true);
        const authorized = socket.authorized;
        const authError = socket.authorizationError
          ? String(socket.authorizationError)
          : null;
        const protocol = socket.getProtocol();
        socket.end();

        if (!cert || Object.keys(cert).length === 0) {
          resolve(buildError(host, port, 'no-certificate', start));
          return;
        }

        const validFrom = new Date(cert.valid_from);
        const validTo = new Date(cert.valid_to);
        const now = new Date();
        const daysRemaining = Math.floor(
          (validTo.getTime() - now.getTime()) / 86400000,
        );

        const sans = parseSANs(cert.subjectaltname);
        const matchesHost = hostMatchesSANs(host, sans, cert.subject?.CN);

        resolve({
          host,
          port,
          ok: true,
          checkedAt: new Date().toISOString(),
          elapsedMs: Date.now() - start,
          subject: cert.subject?.CN || null,
          issuer: cert.issuer?.O || cert.issuer?.CN || null,
          validFrom: validFrom.toISOString(),
          validTo: validTo.toISOString(),
          daysRemaining,
          sans,
          matchesHost,
          chainValid: authorized,
          authError,
          protocol,
          fingerprint: cert.fingerprint256 || cert.fingerprint || null,
          serialNumber: cert.serialNumber || null,
        });
      },
    );

    socket.setTimeout(timeoutMs, () => {
      socket.destroy(new Error(`timeout after ${timeoutMs}ms`));
    });

    socket.once('error', (err) => {
      resolve(buildError(host, port, err.message || String(err), start));
    });
  });
}

function buildError(host, port, message, start) {
  return {
    host,
    port,
    ok: false,
    checkedAt: new Date().toISOString(),
    elapsedMs: Date.now() - start,
    error: message,
  };
}

function parseSANs(san) {
  if (!san) return [];
  return san
    .split(',')
    .map((s) => s.trim())
    .filter((s) => s.startsWith('DNS:'))
    .map((s) => s.slice(4));
}

function hostMatchesSANs(host, sans, cn) {
  const candidates = sans.length > 0 ? sans : cn ? [cn] : [];
  return candidates.some((pattern) => matchPattern(host, pattern));
}

function matchPattern(host, pattern) {
  if (pattern === host) return true;
  if (pattern.startsWith('*.')) {
    const suffix = pattern.slice(1); // ".example.com"
    const hostBase = host.slice(host.indexOf('.'));
    return suffix === hostBase;
  }
  return false;
}

module.exports = { checkCertificate };
