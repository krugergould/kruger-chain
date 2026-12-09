'use strict';
// HTTP API for the ledger, built on node:http. JSON in, JSON out, no stack traces on the wire.
// The server never holds decryption keys: encrypted payloads are served exactly as stored.
const http = require('node:http');
const crypto = require('node:crypto');
const { Ledger } = require('./ledger');

const HEX64 = /^[0-9a-f]{64}$/;
const MAX_ID_LEN = 128;
const MAX_TRACKED_KEYS = 10000;
const ADMIN_FAIL_LIMIT = 10;

const failures = new WeakMap(); // store -> Error: persistence failed, memory and disk may disagree

/**
 * Seals pending entries and persists: block line first (fsync), then rewrite of the WAL.
 * If persistence throws, the store is marked failed and further writes are refused (503).
 * Returns the block or null.
 */
function sealAndPersist(ledger, store, now) {
  if (failures.has(store)) throw failures.get(store);
  const block = ledger.seal(now);
  if (!block) return null;
  try {
    store.appendBlock(block);
    store.rewritePendingAfterSeal(block.entries.map((e) => e.id));
  } catch (e) {
    failures.set(store, e);
    throw e;
  }
  return block;
}

/** Fixed-window counter, bounded in size; expired windows are swept and oldest keys evicted when full. */
class RateLimiter {
  constructor(windowMs, max, maxKeys = MAX_TRACKED_KEYS, now = Date.now) {
    this.windowMs = windowMs; this.max = max; this.maxKeys = maxKeys; this.now = now;
    this.map = new Map();
  }

  _sweep(t) {
    for (const [k, v] of this.map) if (t - v.start >= this.windowMs) this.map.delete(k);
    while (this.map.size >= this.maxKeys) this.map.delete(this.map.keys().next().value);
  }

  _slot(key, create) {
    const t = this.now();
    let s = this.map.get(key);
    if (s && t - s.start >= this.windowMs) { this.map.delete(key); s = undefined; }
    if (!s && create) {
      if (this.map.size >= this.maxKeys) this._sweep(t);
      s = { start: t, count: 0 };
      this.map.set(key, s);
    }
    return s;
  }

  /** Counts one hit. Returns 0 if allowed, else seconds to wait. */
  hit(key) {
    const s = this._slot(key, true);
    s.count++;
    return s.count > this.max ? Math.max(1, Math.ceil((s.start + this.windowMs - this.now()) / 1000)) : 0;
  }

  /** Is the key already over the limit (without counting)? Returns seconds to wait or 0. */
  blocked(key) {
    const s = this._slot(key, false);
    return s && s.count >= this.max ? Math.max(1, Math.ceil((s.start + this.windowMs - this.now()) / 1000)) : 0;
  }
}

const sha = (s) => crypto.createHash('sha256').update(String(s)).digest();

function summary(b) {
  return { index: b.index, ts: b.ts, hash: b.hash, prevHash: b.prevHash, merkleRoot: b.merkleRoot, entryCount: b.entries.length };
}

function classifyRejection(e) {
  const m = e && e.message ? String(e.message) : '';
  if (m.includes('duplicate id')) return { status: 409, code: 'duplicate_id', message: 'an entry with this id already exists' };
  if (m.includes('invalid signature')) return { status: 400, code: 'invalid_signature', message: 'entry signature is invalid' };
  if (m.includes('clock skew')) return { status: 400, code: 'timestamp_skew', message: 'entry ts is outside the allowed clock skew' };
  if (m.includes('valid ISO-8601')) return { status: 400, code: 'invalid_timestamp', message: 'entry ts is not a valid ISO-8601 timestamp' };
  return { status: 400, code: 'invalid_entry', message: 'entry is malformed' };
}

class HttpError extends Error {
  constructor(status, code, message, headers) { super(message); this.status = status; this.code = code; this.headers = headers; }
}

function createServer({ ledger, store, detector, anomalyLog, config } = {}) {
  const cfg = config || {};
  if (typeof cfg.adminToken !== 'string' || cfg.adminToken.length < 16) {
    throw new Error('createServer: config.adminToken is required and must be at least 16 characters');
  }
  if (!ledger || !store) throw new Error('createServer: ledger and store are required');
  const adminHash = sha(cfg.adminToken);
  const allowed = Array.isArray(cfg.allowedActors) ? new Set(cfg.allowedActors) : null;
  const maxBody = Number.isInteger(cfg.maxBodyBytes) && cfg.maxBodyBytes > 0 ? cfg.maxBodyBytes : 65536;
  const rl = cfg.rateLimit || {};
  const windowMs = rl.windowMs > 0 ? rl.windowMs : 60000;
  const clock = typeof cfg.rateClock === 'function' ? cfg.rateClock : Date.now;
  const ipLimiter = new RateLimiter(windowMs, rl.perIp > 0 ? rl.perIp : 120, MAX_TRACKED_KEYS, clock);
  const actorLimiter = new RateLimiter(windowMs, rl.perActor > 0 ? rl.perActor : 60, MAX_TRACKED_KEYS, clock);
  const adminFailLimiter = new RateLimiter(windowMs, ADMIN_FAIL_LIMIT, MAX_TRACKED_KEYS, clock);
  const trustProxy = cfg.trustProxy === true;

  function clientIp(req) {
    if (trustProxy) {
      const xff = req.headers['x-forwarded-for'];
      if (typeof xff === 'string' && xff) return xff.split(',').pop().trim().slice(0, 64); // the hop our proxy appended
    }
    return (req.socket.remoteAddress || 'unknown').replace(/^::ffff:/, '');
  }

  function send(res, status, body, extra) {
    const headers = {
      'X-Content-Type-Options': 'nosniff',
      'Cache-Control': 'no-store',
      'Content-Security-Policy': "default-src 'none'",
      ...extra,
    };
    if (status === 204) { res.writeHead(204, headers); res.end(); return; }
    const data = Buffer.from(JSON.stringify(body));
    res.writeHead(status, { ...headers, 'Content-Type': 'application/json; charset=utf-8', 'Content-Length': data.length });
    res.end(data);
  }

  function requireAdmin(req, ip) {
    const wait = adminFailLimiter.blocked(ip);
    if (wait) throw new HttpError(429, 'rate_limited', 'too many failed authentication attempts', { 'Retry-After': String(wait) });
    const h = req.headers.authorization;
    const m = typeof h === 'string' ? /^Bearer (.+)$/.exec(h) : null;
    const ok = m !== null && crypto.timingSafeEqual(sha(m[1]), adminHash);
    if (!ok) {
      adminFailLimiter.hit(ip);
      throw new HttpError(401, 'unauthorized', 'admin token required', { 'WWW-Authenticate': 'Bearer' });
    }
  }

  function readBody(req, res) {
    return new Promise((resolve, reject) => {
      const declared = req.headers['content-length'];
      const tooBig = () => {
        res.setHeader('Connection', 'close');
        reject(new HttpError(413, 'payload_too_large', `body exceeds ${maxBody} bytes`));
      };
      if (declared !== undefined && Number(declared) > maxBody) { req.resume(); tooBig(); return; }
      const chunks = [];
      let size = 0;
      let done = false;
      req.on('data', (c) => {
        if (done) return;
        size += c.length;
        if (size > maxBody) { done = true; chunks.length = 0; tooBig(); return; }
        chunks.push(c);
      });
      req.on('end', () => { if (!done) { done = true; resolve(Buffer.concat(chunks)); } });
      req.on('error', (e) => { if (!done) { done = true; reject(e); } });
      req.on('aborted', () => { if (!done) { done = true; reject(new HttpError(400, 'aborted', 'request aborted')); } });
    });
  }

  function intParam(params, name, def, min, max) {
    const raw = params.get(name);
    if (raw === null) return def;
    if (!/^\d{1,9}$/.test(raw)) throw new HttpError(400, 'bad_parameter', `${name} must be a non-negative integer`);
    const v = Number(raw);
    if (v < min) throw new HttpError(400, 'bad_parameter', `${name} must be >= ${min}`);
    return Math.min(v, max);
  }

  function writable() {
    if (failures.has(store)) throw new HttpError(503, 'storage_failure', 'persistence failed; writes are disabled');
  }

  async function postEntry(req, res, ip) {
    writable();
    const ct = String(req.headers['content-type'] || '').split(';')[0].trim().toLowerCase();
    if (ct !== 'application/json') throw new HttpError(415, 'unsupported_media_type', 'content-type must be application/json');
    const raw = await readBody(req, res);
    let entry;
    try { entry = JSON.parse(raw.toString('utf8')); } catch { throw new HttpError(400, 'invalid_json', 'body is not valid JSON'); }
    if (entry === null || typeof entry !== 'object' || Array.isArray(entry)) throw new HttpError(400, 'invalid_entry', 'body must be a JSON object');
    if (typeof entry.actor !== 'string' || !HEX64.test(entry.actor)) throw new HttpError(400, 'invalid_entry', 'entry.actor must be 64 lowercase hex chars');
    if (typeof entry.id !== 'string' || entry.id.length === 0 || entry.id.length > MAX_ID_LEN) throw new HttpError(400, 'invalid_entry', `entry.id must be a string of 1..${MAX_ID_LEN} chars`);
    if (allowed && !allowed.has(entry.actor)) throw new HttpError(403, 'actor_not_allowed', 'actor is not on the allowlist');
    const wait = actorLimiter.hit(entry.actor);
    if (wait) throw new HttpError(429, 'rate_limited', 'actor rate limit exceeded', { 'Retry-After': String(wait) });
    let entryHash;
    try {
      entryHash = ledger.append(entry);
    } catch (e) {
      const c = classifyRejection(e);
      throw new HttpError(c.status, c.code, c.message);
    }
    const out = { id: entry.id, entryHash };
    if (detector) {
      const result = detector.observe(entry);
      if (anomalyLog) anomalyLog.record(entry, result);
      if (result && Array.isArray(result.flags) && result.flags.length) out.anomaly = { score: result.score, flags: result.flags };
    }
    try {
      store.appendPending(entry); // durable BEFORE we acknowledge
    } catch (e) {
      failures.set(store, e);
      throw new HttpError(503, 'storage_failure', 'could not persist entry');
    }
    send(res, 201, out);
  }

  const routes = [
    { re: /^\/entries$/, methods: { POST: postEntry } },
    {
      re: /^\/seal$/,
      methods: {
        POST: (req, res, ip) => {
          requireAdmin(req, ip);
          writable();
          let block;
          try { block = sealAndPersist(ledger, store); } catch { throw new HttpError(503, 'storage_failure', 'could not persist block'); }
          if (!block) return send(res, 204);
          send(res, 200, { index: block.index, hash: block.hash, merkleRoot: block.merkleRoot, entryCount: block.entries.length });
        },
      },
    },
    {
      re: /^\/blocks$/,
      methods: {
        GET: (req, res, ip, params) => {
          const blocks = ledger.blocks;
          const from = intParam(params, 'from', 0, 0, Number.MAX_SAFE_INTEGER);
          const limit = intParam(params, 'limit', 20, 1, 100);
          const page = blocks.slice(from, from + limit).map(summary);
          const next = from + page.length < blocks.length ? from + page.length : null;
          send(res, 200, { total: blocks.length, from, limit, next, blocks: page });
        },
      },
    },
    {
      re: /^\/blocks\/([^/]+)$/,
      methods: {
        GET: (req, res, ip, params, m) => {
          if (!/^\d{1,9}$/.test(m[1])) throw new HttpError(400, 'bad_parameter', 'block index must be a non-negative integer');
          const b = ledger.blocks[Number(m[1])];
          if (!b) throw new HttpError(404, 'not_found', 'no such block');
          send(res, 200, b);
        },
      },
    },
    {
      re: /^\/entries\/([^/]+)\/proof$/,
      methods: {
        GET: (req, res, ip, params, m) => {
          let id;
          try { id = decodeURIComponent(m[1]); } catch { throw new HttpError(400, 'bad_parameter', 'malformed entry id'); }
          if (id.length > MAX_ID_LEN) throw new HttpError(400, 'bad_parameter', 'entry id too long');
          const p = ledger.proof(id);
          if (!p) throw new HttpError(404, 'not_found', 'entry not found in a sealed block');
          send(res, 200, p);
        },
      },
    },
    {
      re: /^\/verify$/,
      methods: {
        GET: (req, res) => {
          const r = Ledger.validate(ledger.blocks);
          const h = ledger.head;
          send(res, 200, { valid: r.valid, errors: r.errors, head: { index: h.index, hash: h.hash, ts: h.ts } });
        },
      },
    },
    { re: /^\/checkpoint$/, methods: { GET: (req, res) => send(res, 200, ledger.checkpoint()) } },
    {
      re: /^\/health$/,
      methods: {
        GET: (req, res) => {
          const bad = failures.has(store);
          send(res, bad ? 503 : 200, { status: bad ? 'degraded' : 'ok' });
        },
      },
    },
    {
      re: /^\/anomalies$/,
      methods: {
        GET: (req, res, ip, params) => {
          requireAdmin(req, ip);
          const limit = intParam(params, 'limit', 100, 1, 1000);
          send(res, 200, { anomalies: anomalyLog ? anomalyLog.list(limit) : [] });
        },
      },
    },
  ];

  async function handle(req, res) {
    const ip = clientIp(req);
    const wait = ipLimiter.hit(ip);
    if (wait) throw new HttpError(429, 'rate_limited', 'rate limit exceeded', { 'Retry-After': String(wait) });
    let url;
    try { url = new URL(req.url, 'http://localhost'); } catch { throw new HttpError(400, 'bad_request', 'malformed URL'); }
    for (const r of routes) {
      const m = r.re.exec(url.pathname);
      if (!m) continue;
      const fn = Object.prototype.hasOwnProperty.call(r.methods, req.method) ? r.methods[req.method] : null;
      if (!fn) throw new HttpError(405, 'method_not_allowed', 'method not allowed', { Allow: Object.keys(r.methods).join(', ') });
      return fn(req, res, ip, url.searchParams, m);
    }
    throw new HttpError(404, 'not_found', 'no such route');
  }

  const server = http.createServer((req, res) => {
    handle(req, res).catch((e) => {
      if (res.headersSent) { res.destroy(); return; }
      if (e instanceof HttpError) return send(res, e.status, { error: { code: e.code, message: e.message } }, e.headers);
      send(res, 500, { error: { code: 'internal_error', message: 'internal server error' } }); // never leak details
    });
  });
  server.headersTimeout = 15000;
  server.requestTimeout = 30000;
  server.keepAliveTimeout = 5000;
  server.maxHeadersCount = 50;
  server.maxRequestsPerSocket = 1000;
  server.on('clientError', (err, socket) => {
    if (socket.writable) socket.end('HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n');
    else socket.destroy();
  });
  return server;
}

module.exports = { createServer, sealAndPersist, RateLimiter };
