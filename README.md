# ssl-cert-watch

Monitor TLS certificate expiry across a list of hosts. Persists check history to SQLite,
deduplicates alerts, and delivers warnings to stdout, Telegram, or a webhook before your
certs expire.

## Why

Expired TLS certs cause real outages. The existing options are either a SaaS you pay
for (and route your host list through), or a `cron + openssl s_client | grep` one-liner
that breaks the moment a host returns an odd chain. This is a small, self-hosted daemon
that does the boring thing well: connects, parses the cert with Node's native `tls`
module, records what it saw, and alerts you once — not every hour — when a threshold
is crossed.

## Install

Requires Node.js 18+.

```bash
git clone https://github.com/AliBassam/ssl-cert-watch.git
cd ssl-cert-watch
npm install
npm link        # optional, exposes `ssl-cert-watch` on PATH
```

## Usage

```bash
# Add hosts (default thresholds: warn=30 days, critical=7 days)
ssl-cert-watch add github.com
ssl-cert-watch add api.example.com:8443 --warn=45 --critical=14 --label=prod-api

# One-off check of a single host (no DB writes, no alerts)
ssl-cert-watch check cloudflare.com

# Run all configured checks once (records history, emits alerts)
ssl-cert-watch run

# List with last-known status
ssl-cert-watch list
ssl-cert-watch list --json

# Run as a daemon on a cron schedule (default: hourly)
ssl-cert-watch serve
ssl-cert-watch serve --schedule="*/15 * * * *"
```

## Alerting

Alerts go to stdout by default. To enable Telegram and/or webhook delivery, set:

| Env var                    | Purpose                                  |
|----------------------------|------------------------------------------|
| `TELEGRAM_BOT_TOKEN`       | Bot token from BotFather                 |
| `TELEGRAM_CHAT_ID`         | Chat to send alerts to                   |
| `SSL_CERT_WATCH_WEBHOOK`   | HTTPS endpoint that receives JSON alerts |
| `SSL_CERT_WATCH_HOME`      | Data dir (default `~/.ssl-cert-watch`)   |

Alert severities:

- **warn** — cert expires within `warn_days` (default 30). Re-fires at most every 48h.
- **critical** — cert expires within `critical_days` (default 7). Re-fires at most every 12h.
- **error** — TLS handshake failed, chain invalid, or hostname not in SANs.

## How it works

Each check opens a TLS connection with SNI, pulls the peer certificate from the socket,
and extracts subject, issuer, SANs, expiry, fingerprint, and chain validation result.
Results land in a SQLite database under `SSL_CERT_WATCH_HOME`. The runner reads the
per-host `warn_days` / `critical_days` thresholds, compares them against the latest
check, and only fires an alert if no alert of the same severity has been recorded
recently for the same certificate fingerprint.

The daemon (`serve`) runs the same check loop on a `node-cron` schedule. Default is
hourly; override with `--schedule="<cron expression>"`.

## Tests

```bash
npm test
```

The smoke test performs a live TLS handshake against `github.com` and exercises the
SQLite store. It needs network egress on port 443.

## License

MIT — see [LICENSE](LICENSE).
