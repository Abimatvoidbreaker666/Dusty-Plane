'use strict';

const { isIP } = require('node:net');

const WINDOW_MS = 60_000;
const MAX_REQUESTS_PER_WINDOW = 24;
const MAX_RATE_LIMIT_ENTRIES = 5_000;
const CLEANUP_INTERVAL_MS = 30_000;
const STORE_KEY = Symbol.for('dusty.plane.turn.rateLimit');
const CLEANUP_KEY = Symbol.for('dusty.plane.turn.rateLimitCleanup');
const DEFAULT_ALLOWED_ORIGINS = ['https://multfinal3.vercel.app'];

function getRateStore() {
  if (!globalThis[STORE_KEY]) globalThis[STORE_KEY] = new Map();
  return globalThis[STORE_KEY];
}

function cleanupRateStore(store, now) {
  for (const [ip, record] of store) {
    if (!record || now - record.startedAt >= WINDOW_MS) store.delete(ip);
  }
  globalThis[CLEANUP_KEY] = now;
}

function allowRequest(ip) {
  if (!ip) return { allowed: false, reason: 'ip_unavailable' };

  const now = Date.now();
  const store = getRateStore();
  const lastCleanup = Number(globalThis[CLEANUP_KEY] || 0);

  if (now - lastCleanup >= CLEANUP_INTERVAL_MS || store.size >= MAX_RATE_LIMIT_ENTRIES) {
    cleanupRateStore(store, now);
  }

  const record = store.get(ip);
  if (record && now - record.startedAt < WINDOW_MS) {
    if (record.count >= MAX_REQUESTS_PER_WINDOW) {
      return {
        allowed: false,
        reason: 'rate_limited',
        retryAfter: Math.max(1, Math.ceil((record.startedAt + WINDOW_MS - now) / 1000))
      };
    }
    record.count += 1;
    return { allowed: true };
  }

  if (store.size >= MAX_RATE_LIMIT_ENTRIES) {
    return { allowed: false, reason: 'capacity' };
  }

  store.set(ip, { startedAt: now, count: 1 });
  return { allowed: true };
}

function getClientIp(req) {
  const headers = req.headers || {};
  const forwarded = String(headers['x-forwarded-for'] || '').split(',')[0].trim();
  const realIp = String(headers['x-real-ip'] || '').trim();

  if (isIP(forwarded)) return forwarded;
  if (isIP(realIp)) return realIp;
  return null;
}

function getAllowedOrigins() {
  const configured = String(process.env.TURN_ALLOWED_ORIGINS || '')
    .split(',')
    .map((origin) => origin.trim())
    .filter(Boolean);

  return new Set([...DEFAULT_ALLOWED_ORIGINS, ...configured]);
}

function isAllowedOrigin(origin) {
  if (getAllowedOrigins().has(origin)) return true;

  if (String(process.env.TURN_ALLOW_LOCALHOST_TEST || '').toLowerCase() !== 'true') {
    return false;
  }

  try {
    const parsed = new URL(origin);
    const port = Number(parsed.port);

    return parsed.protocol === 'http:' &&
      parsed.hostname === '127.0.0.1' &&
      parsed.port !== '' &&
      Number.isInteger(port) &&
      port >= 1 &&
      port <= 65535 &&
      parsed.origin === origin;
  } catch {
    return false;
  }
}

function applyHeaders(req, res) {
  res.setHeader('Cache-Control', 'no-store, max-age=0');
  res.setHeader('Pragma', 'no-cache');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Vary', 'Origin');

  const origin = typeof (req.headers || {}).origin === 'string'
    ? req.headers.origin.trim()
    : '';

  if (!origin) {
    // Same-origin browser GET requests may omit Origin. Accept only an
    // explicit Fetch Metadata same-origin signal in that case.
    return String((req.headers || {})['sec-fetch-site'] || '').toLowerCase() === 'same-origin';
  }
  if (!isAllowedOrigin(origin)) return false;

  res.setHeader('Access-Control-Allow-Origin', origin);
  res.setHeader('Access-Control-Allow-Methods', 'GET, OPTIONS');
  // This endpoint is a read-only GET and does not need a request body.
  res.setHeader('Access-Control-Allow-Headers', 'Accept');
  res.setHeader('Access-Control-Max-Age', '86400');
  return true;
}

function cleanIceServers(entries) {
  if (!Array.isArray(entries)) return [];

  return entries.flatMap((entry) => {
    if (!entry || typeof entry !== 'object') return [];

    const rawUrls = Array.isArray(entry.urls) && entry.urls.length === 0
      ? entry.url
      : entry.urls || entry.url;
    const urls = typeof rawUrls === 'string' && rawUrls.length <= 2048
      ? rawUrls
      : Array.isArray(rawUrls) &&
        rawUrls.length > 0 &&
        rawUrls.length <= 8 &&
        rawUrls.every((url) => typeof url === 'string' && url.length <= 2048)
        ? rawUrls
        : null;

    if (!urls) return [];
    const urlList = Array.isArray(urls) ? urls : [urls];
    if (urlList.some((url) => !/^(stun|stuns|turn|turns):/i.test(url))) return [];

    const clean = { urls };
    if (typeof entry.username === 'string' && entry.username.length <= 1024) {
      clean.username = entry.username;
    }
    if (typeof entry.credential === 'string' && entry.credential.length <= 4096) {
      clean.credential = entry.credential;
    }
    if (typeof entry.credentialType === 'string' &&
        ['password', 'oauth'].includes(entry.credentialType.toLowerCase())) {
      clean.credentialType = entry.credentialType.toLowerCase();
    }
    return [clean];
  });
}

function hasTurnServer(iceServers) {
  return iceServers.some((entry) => {
    const urls = Array.isArray(entry.urls) ? entry.urls : [entry.urls];
    return urls.some((url) => /^turns?:/i.test(url));
  });
}

module.exports = async function handler(req, res) {
  const originAllowed = applyHeaders(req, res);

  if (!originAllowed) {
    return res.status(403).json({ error: 'Origin not allowed.' });
  }

  if (req.method === 'OPTIONS') {
    const headers = req.headers || {};
    const requestedMethod = String(headers['access-control-request-method'] || '').toUpperCase();
    const requestedHeaders = String(headers['access-control-request-headers'] || '')
      .split(',')
      .map((header) => header.trim().toLowerCase())
      .filter(Boolean);

    if (requestedMethod !== 'GET' || requestedHeaders.some((header) => header !== 'accept')) {
      res.setHeader('Allow', 'GET, OPTIONS');
      return res.status(405).json({ error: 'Unsupported CORS preflight request.' });
    }
    return res.status(204).end();
  }

  if (req.method !== 'GET') {
    res.setHeader('Allow', 'GET, OPTIONS');
    return res.status(405).json({ error: 'Method not allowed.' });
  }

  const headers = req.headers || {};
  const contentType = String(headers['content-type'] || '').trim();
  const contentLength = String(headers['content-length'] || '').trim();
  const hasBody = (contentLength !== '' && contentLength !== '0') ||
    Boolean(headers['transfer-encoding']) ||
    (req.body !== undefined && req.body !== null &&
      !(typeof req.body === 'string' && req.body.length === 0));

  if (contentType || hasBody) {
    return res.status(415).json({ error: 'This endpoint accepts GET requests without a body.' });
  }

  const rawRegion = req.query && req.query.region;
  const region = rawRegion == null ? 'eu' : String(rawRegion).trim().toLowerCase();
  if (region !== 'eu' && region !== 'asia') {
    return res.status(400).json({ error: 'Unsupported TURN region. Use eu or asia.' });
  }

  const limit = allowRequest(getClientIp(req));
  if (!limit.allowed) {
    if (limit.reason === 'rate_limited') {
      res.setHeader('Retry-After', String(limit.retryAfter));
      return res.status(429).json({ error: 'Too many requests. Please retry later.' });
    }
    if (limit.reason === 'capacity') {
      res.setHeader('Retry-After', '30');
      return res.status(503).json({ error: 'TURN service is temporarily busy. Please retry later.' });
    }
    return res.status(503).json({ error: 'Could not identify the request source.' });
  }

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 8_000);

  try {
    let upstream;
    let provider;

    if (region === 'eu') {
      const rawDomain = String(process.env.METERED_APP_DOMAIN || '').trim();
      const apiKey = String(process.env.METERED_TURN_API_KEY || '').trim();
      const domain = rawDomain.replace(/^https?:\/\//i, '').replace(/\/+$/, '');

      if (!/^[a-z0-9.-]+\.metered\.live$/i.test(domain) || !apiKey) {
        return res.status(503).json({ error: 'European TURN service is not configured.' });
      }

      const upstreamUrl = new URL('https://' + domain + '/api/v1/turn/credentials');
      upstreamUrl.searchParams.set('apiKey', apiKey);
      upstream = await fetch(upstreamUrl, {
        method: 'GET',
        headers: { Accept: 'application/json' },
        cache: 'no-store',
        signal: controller.signal
      });
      provider = 'Metered';
    } else {
      const ident = String(process.env.XIRSYS_IDENT || '').trim();
      const secret = String(process.env.XIRSYS_SECRET || '').trim();
      const channel = String(process.env.XYRSIS_CHANNEL || process.env.XIRSYS_CHANNEL || '').trim();

      if (!ident || !secret || !/^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/.test(channel)) {
        return res.status(503).json({ error: 'Singapore Xirsys TURN service is not configured.' });
      }

      const authorization = 'Basic ' + Buffer.from(ident + ':' + secret).toString('base64');
      const upstreamUrl = 'https://ss.xirsys.com/_turn/' +
        encodeURIComponent(channel) + '?webrtc=1&expire=60';

      upstream = await fetch(upstreamUrl, {
        method: 'PUT',
        headers: { Authorization: authorization, Accept: 'application/json' },
        cache: 'no-store',
        signal: controller.signal
      });
      provider = 'Xirsys';
    }

    if (!upstream.ok) {
      return res.status(502).json({
        error: provider + ' TURN credentials request failed.',
        upstreamStatus: upstream.status
      });
    }

    const payload = await upstream.json();
    let entries;

    if (region === 'eu') {
      entries = Array.isArray(payload)
        ? payload
        : payload && Array.isArray(payload.iceServers)
          ? payload.iceServers
          : payload && Array.isArray(payload.ice_servers)
            ? payload.ice_servers
            : [];
    } else {
      if (!payload || payload.s !== 'ok' || !payload.v) {
        return res.status(502).json({ error: 'Xirsys returned an unsuccessful response.' });
      }
      entries = payload.v.iceServers;
    }

    const iceServers = cleanIceServers(entries);
    if (!hasTurnServer(iceServers)) {
      return res.status(502).json({ error: provider + ' response did not contain TURN servers.' });
    }

    return res.status(200).json(iceServers);
  } catch (error) {
    const code = error && error.name === 'AbortError' ? 'timeout' : 'request_error';
    return res.status(502).json({ error: 'Could not retrieve TURN credentials.', code });
  } finally {
    clearTimeout(timeout);
  }
};
