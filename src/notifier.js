'use strict';

const https = require('https');
const { URL } = require('url');

function makeNotifier({
  telegramBotToken = process.env.TELEGRAM_BOT_TOKEN,
  telegramChatId = process.env.TELEGRAM_CHAT_ID,
  webhookUrl = process.env.SSL_CERT_WATCH_WEBHOOK,
  logger = console,
} = {}) {
  return async function notify({ severity, host, port, message, payload }) {
    const line = `[${severity.toUpperCase()}] ${host}:${port} — ${message}`;
    logger.log(line);

    const sends = [];
    if (telegramBotToken && telegramChatId) {
      sends.push(
        sendTelegram(telegramBotToken, telegramChatId, line).catch((err) =>
          logger.error('telegram error:', err.message),
        ),
      );
    }
    if (webhookUrl) {
      sends.push(
        sendWebhook(webhookUrl, { severity, host, port, message, payload }).catch(
          (err) => logger.error('webhook error:', err.message),
        ),
      );
    }
    await Promise.all(sends);
  };
}

function sendTelegram(token, chatId, text) {
  const body = JSON.stringify({
    chat_id: chatId,
    text,
    disable_web_page_preview: true,
  });
  return httpRequest(
    `https://api.telegram.org/bot${token}/sendMessage`,
    'POST',
    body,
    { 'content-type': 'application/json' },
  );
}

function sendWebhook(url, payload) {
  return httpRequest(url, 'POST', JSON.stringify(payload), {
    'content-type': 'application/json',
  });
}

function httpRequest(url, method, body, headers) {
  return new Promise((resolve, reject) => {
    const u = new URL(url);
    const req = https.request(
      {
        method,
        hostname: u.hostname,
        port: u.port || 443,
        path: `${u.pathname}${u.search}`,
        headers: {
          ...headers,
          'content-length': Buffer.byteLength(body),
        },
        timeout: 8000,
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          if (res.statusCode >= 200 && res.statusCode < 300) {
            resolve(text);
          } else {
            reject(new Error(`HTTP ${res.statusCode}: ${text.slice(0, 200)}`));
          }
        });
      },
    );
    req.on('timeout', () => req.destroy(new Error('timeout')));
    req.on('error', reject);
    req.end(body);
  });
}

module.exports = { makeNotifier };
