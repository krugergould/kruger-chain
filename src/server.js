'use strict';
// HTTP API for the ledger, built on node:http. JSON in, JSON out, no stack traces on the wire.
// The server never holds decryption keys: encrypted payloads are served exactly as stored.
const http = require('node:http');
const net = require('node:net');
const crypto = require('node:crypto');
const { Ledger, assertEntryLimits } = require('./ledger');

const HEX64 = /^[0-9a-f]{64}$/;
const MAX_ID_LEN = 128;
const MAX_TRACKED_KEYS = 10000;
const ADMIN_FAIL_LIMIT = 10;
const DEFAULT_GLOBAL_APPENDS = 600;
const DEFAULT_VERIFY_PER_IP = 6;
const DEFAULT_MAX_STORE_BYTES = 1024 ** 3; // 1 GiB

// Per-store service state, shared by createServer and sealAndPersist:
//   failure: Error|null  persistence failed, memory and disk may disagree => degraded, writes refused (503)
//   durable: number      how many blocks of ledger.blocks are known to be on disk; reads NEVER serve beyond it
const states = new WeakMap();
function stateOf(ledger, store) {
  let st = states.get(store);
  if (!st) { st = { failure: null, durable: ledger.blocks.length }; states.set(store, st); }
  return st;
}

/**
 * Seals pending entries and persists: block line first (fsync), then rewrite of the WAL.
 * If persistence throws, the store is marked failed (writes refused with 503) and the new block is NOT counted as durable,
 * so it is never served. Returns the block or null.
 */
function sealAndPersist(ledger, store, now) {
  const st = stateOf(ledger, store);
  if (st.failure) throw st.failure;
  const block = ledger.seal(now);
  if (!block) return null;
  try {
    store.appendBlock(block);
    st.durable = block.index + 1; // on disk (fsynced) from here on
    store.rewritePendingAfterSeal(block.entries.map((e) => e.id));
  } catch (e) {
    st.failure = e;
    throw e;
  }
  return block;
}

/**
 * Fixed-window counter, bounded in size. Keys whose count is at the limit are NEVER evicted before their window expires
 * (evicting them would let an attacker reset a blocked counter by flooding fresh keys). When the map is full, expired keys go
 * first, then the oldest key that is still under the limit; if every key is at the limit, a NEW key is refused instead
 * (hit() returns a wait time) rather than evicting anything.
 */
class RateLimiter {
  constructor(windowMs, max, maxKeys = MAX_TRACKED_KEYS, now = Date.now) {
    this.windowMs = windowMs; this.max = max; this.maxKeys = maxKeys; this.now = now;
    this.map = new Map(); // insertion order == window start order
  }

  _wait(s, t) { return Math.max(1, Math.ceil((s.start + this.windowMs - t) / 1000)); }

  /** Makes room for one new key. Returns false if every tracked key is expired-free and at the limit. */
  _makeRoom(t) {
    let victim;
    for (const [k, v] of this.map) {
      if (t - v.start >= this.windowMs) { this.map.delete(k); if (this.map.size < this.maxKeys) return true; continue; }
      if (victim === undefined && v.count < this.max) victim = k;
    }
    if (this.map.size < this.maxKeys) return true;
    if (victim === undefined) return false;
    this.map.delete(victim);
    return true;
  }

  /** Counts one hit. Returns 0 if allowed, else seconds to wait. */
  hit(key) {
    const t = this.now();
    let s = this.map.get(key);
    if (s && t - s.start >= this.windowMs) { this.map.delete(key); s = undefined; }
    if (!s) {
      if (this.map.size >= this.maxKeys && !this._makeRoom(t)) {
        const oldest = this.map.values().next().value; // table full of blocked keys: refuse the NEW key
        return this._wait(oldest, t);
      }
      s = { start: t, count: 0 };
      this.map.set(key, s);
    }
    s.count++;
    return s.count > this.max ? this._wait(s, t) : 0;
  }

  /** Is the key already at/over the limit (without counting)? Returns seconds to wait or 0. */
  blocked(key) {
    const s = this.map.get(key);
    if (!s) return 0;
    const t = this.now();
    if (t - s.start >= this.windowMs) { this.map.delete(key); return 0; }
    return s.count >= this.max ? this._wait(s, t) : 0;
  }
}

const sha = (s) => crypto.createHash('sha256').update(String(s)).digest();

function expandV6(s) {
  const dotted = /(\d+)\.(\d+)\.(\d+)\.(\d+)$/.exec(s);
  if (dotted) {
    const [a, b, c, d] = dotted.slice(1).map(Number);
    s = `${s.slice(0, dotted.index)}${((a << 8) | b).toString(16)}:${((c << 8) | d).toString(16)}`;
  }
  let parts;
  if (s.includes('::')) {
    const [h, t] = s.split('::');
    const hp = h ? h.split(':') : [];
    const tp = t ? t.split(':') : [];
    parts = [...hp, ...Array(Math.max(0, 8 - hp.length - tp.length)).fill('0'), ...tp];
  } else {
    parts = s.split(':');
  }
  return parts.map((p) => p.toLowerCase().padStart(4, '0'));
}

/** Limiter key for an address: IPv4-mapped IPv6 becomes IPv4; IPv6 is keyed by its /64 (a host controls a whole /64). */
function normalizeIp(raw) {
  let s = String(raw === undefined || raw === null ? 'unknown' : raw).trim().replace(/%.*$/, '');
  const m = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(s);
  if (m) s = m[1];
  if (net.isIPv4(s)) return s;
  if (net.isIPv6(s)) return `v6/64:${expandV6(s).slice(0, 4).join(':')}`;
  return `raw:${s.slice(0, 64)}`;
}

function summary(b) {
  return { index: b.index, ts: b.ts, hash: b.hash, prevHash: b.prevHash, merkleRoot: b.merkleRoot, entryCount: b.entries.length };
}

const REJECTIONS = {
  DUPLICATE_ID: [409, 'duplicate_id', 'an entry with this id already exists'],
  ENTRY_SIGNATURE: [400, 'invalid_signature', 'entry signature is invalid'],
  ENTRY_TS_SKEW: [400, 'timestamp_skew', 'entry ts is outside the allowed clock skew'],
  ENTRY_TS: [400, 'invalid_timestamp', 'entry ts is not a valid ISO-8601 timestamp'],
  ENTRY_LEDGER: [400, 'wrong_ledger', 'entry is not signed for this ledger (use "ledger" from GET /checkpoint)'],
  ENTRY_UNKNOWN_FIELD: [400, 'unknown_field', 'entry has a field outside the defined entry fields'],
  ENTRY_LIMITS: [400, 'ENTRY_LIMITS', 'entry exceeds structural limits'],
};

function classifyRejection(e) {
  const r = e && REJECTIONS[e.code];
  if (r) return { status: r[0], code: r[1], message: r[2] };
  return { status: 400, code: 'invalid_entry', message: 'entry is malformed' };
}

class HttpError extends Error {
  constructor(status, code, message, headers) { super(message); this.status = status; this.code = code; this.headers = headers; }
}

/**
 * config: adminToken (>= 16 chars, required), allowedActors (array; omit for open intake), requireAllowlist (default false:
 *   createServer throws unless a non-empty allowedActors is given; the CLI enforces it), maxBodyBytes (65536),
 *   maxStoreBytes (default 1 GiB, 0 = unlimited; writes get 507 and /health shows 'full'),
 *   rateLimit { windowMs (60000), perIp (120), perActor (60), global (600 appends per window over ALL actors),
 *               verify (6 GET /verify per IP per window) },
 *   trustProxy (default false: X-Forwarded-For is IGNORED entirely; true: the LAST hop, the one our own proxy appended, is
 *               the client address), rateClock (tests).
 * A request that presents the valid admin token is never rate limited or locked out by failed-token counters.
 */
function createServer({ ledger, store, detector, anomalyLog, config } = {}) {
  const cfg = config || {};
  if (typeof cfg.adminToken !== 'string' || cfg.adminToken.length < 16) {
    throw new Error('createServer: config.adminToken is required and must be at least 16 characters');
  }
  if (!ledger || !store) throw new Error('createServer: ledger and store are required');
  const adminHash = sha(cfg.adminToken);
  const allowed = Array.isArray(cfg.allowedActors) ? new Set(cfg.allowedActors) : null;
  if (cfg.requireAllowlist === true && (!allowed || allowed.size === 0)) {
    throw new Error('createServer: config.requireAllowlist is set but config.allowedActors is empty');
  }
  const maxBody = Number.isInteger(cfg.maxBodyBytes) && cfg.maxBodyBytes > 0 ? cfg.maxBodyBytes : 65536;
  const maxStoreBytes = cfg.maxStoreBytes === undefined ? DEFAULT_MAX_STORE_BYTES : cfg.maxStoreBytes;
  if (!Number.isInteger(maxStoreBytes) || maxStoreBytes < 0) throw new Error('createServer: config.maxStoreBytes must be a non-negative integer (0 = unlimited)');
  const rl = cfg.rateLimit || {};
  const windowMs = rl.windowMs > 0 ? rl.windowMs : 60000;
  const clock = typeof cfg.rateClock === 'function' ? cfg.rateClock : Date.now;
  const ipLimiter = new RateLimiter(windowMs, rl.perIp > 0 ? rl.perIp : 120, MAX_TRACKED_KEYS, clock);
  const actorLimiter = new RateLimiter(windowMs, rl.perActor > 0 ? rl.perActor : 60, MAX_TRACKED_KEYS, clock);
  const adminFailLimiter = new RateLimiter(windowMs, ADMIN_FAIL_LIMIT, MAX_TRACKED_KEYS, clock); // separate bounded structure
  const verifyLimiter = new RateLimiter(windowMs, rl.verify > 0 ? rl.verify : DEFAULT_VERIFY_PER_IP, MAX_TRACKED_KEYS, clock);
  const globalLimiter = new RateLimiter(windowMs, rl.global > 0 ? rl.global : DEFAULT_GLOBAL_APPENDS, 1, clock);
  const trustProxy = cfg.trustProxy === true;
  const st = stateOf(ledger, store);
  const stats = { verifyComputations: 0 };

  function clientIp(req) {
    if (trustProxy) {
      const xff = req.headers['x-forwarded-for'];
      if (typeof xff === 'string' && xff) {
        const hop = xff.split(',').pop().trim().replace(/%.*$/, '');
        if (net.isIP(hop)) return normalizeIp(hop); // the hop our proxy appended
      }
    }
    return normalizeIp(req.socket.remoteAddress);
  }

  /** Only blocks that are on disk are ever served. */
  const durableBlocks = () => ledger.blocks.slice(0, st.durable);
  const durableHead = () => ledger.blocks[st.durable - 1];

  let needBytes = 0; // size of the last write refused for lack of quota: 'full' until that much room exists again
  function isFull(extra = 0) {
    if (maxStoreBytes === 0 || typeof store.usedBytes !== 'function') return false;
    const full = store.usedBytes() + Math.max(extra, needBytes) > maxStoreBytes;
    if (!full && extra === 0) needBytes = 0;
    return full;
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

  function hasValidAdminToken(req) {
    const h = req.headers.authorization;
    const m = typeof h === 'string' ? /^Bearer (.+)$/.exec(h) : null;
    return m !== null && crypto.timingSafeEqual(sha(m[1]), adminHash);
  }

  /** The valid token is checked FIRST and always accepted; only missing/wrong tokens feed (and are blocked by) the failure counter. */
  function requireAdmin(req, c) {
    if (c.admin) return;
    const wait = adminFailLimiter.blocked(c.ip);
    if (wait) throw new HttpError(429, 'rate_limited', 'too many failed authentication attempts', { 'Retry-After': String(wait) });
    adminFailLimiter.hit(c.ip);
    throw new HttpError(401, 'unauthorized', 'admin token required', { 'WWW-Authenticate': 'Bearer' });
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
    if (st.failure) throw new HttpError(503, 'storage_failure', 'persistence failed; writes are disabled');
    if (isFull()) throw new HttpError(507, 'storage_full', 'storage quota reached; writes are disabled');
  }

  async function postEntry(req, res, c) {
    writable();
    const ct = String(req.headers['content-type'] || '').split(';')[0].trim().toLowerCase();
    if (ct !== 'application/json') throw new HttpError(415, 'unsupported_media_type', 'content-type must be application/json');
    const raw = await readBody(req, res);
    let entry;
    try { entry = JSON.parse(raw.toString('utf8')); } catch { throw new HttpError(400, 'invalid_json', 'body is not valid JSON'); }
    if (entry === null || typeof entry !== 'object' || Array.isArray(entry)) throw new HttpError(400, 'invalid_entry', 'body must be a JSON object');
    // FIRST, before anything reads, hashes, stores or serialises the entry: iterative structural limits (depth/size/keys).
    try { assertEntryLimits(entry); } catch (e) { throw new HttpError(400, 'ENTRY_LIMITS', e && e.code === 'ENTRY_LIMITS' ? e.message : 'entry exceeds structural limits'); }
    if (typeof entry.actor !== 'string' || !HEX64.test(entry.actor)) throw new HttpError(400, 'invalid_entry', 'entry.actor must be 64 lowercase hex chars');
    if (typeof entry.id !== 'string' || entry.id.length === 0 || entry.id.length > MAX_ID_LEN) throw new HttpError(400, 'invalid_entry', `entry.id must be a string of 1..${MAX_ID_LEN} chars`);
    if (allowed && !allowed.has(entry.actor)) throw new HttpError(403, 'actor_not_allowed', 'actor is not on the allowlist');
    // global cap first: random-actor floods must not mint per-actor keys beyond it (no-allowlist deployments)
    const gwait = globalLimiter.hit('all');
    if (gwait) throw new HttpError(429, 'rate_limited', 'global append rate limit exceeded', { 'Retry-After': String(gwait) });
    const wait = actorLimiter.hit(entry.actor);
    if (wait) throw new HttpError(429, 'rate_limited', 'actor rate limit exceeded', { 'Retry-After': String(wait) });
    // an entry that cannot be serialised is rejected HERE, never after it reached the ledger, and never as a storage failure
    let line;
    try { line = JSON.stringify(entry); } catch { throw new HttpError(400, 'ENTRY_LIMITS', 'entry cannot be serialised'); }
    const lineBytes = Buffer.byteLength(line) + 1;
    if (isFull(lineBytes)) { needBytes = lineBytes; throw new HttpError(507, 'storage_full', 'storage quota reached; writes are disabled'); }
    let entryHash;
    try {
      entryHash = ledger.append(entry);
    } catch (e) {
      const k = classifyRejection(e);
      throw new HttpError(k.status, k.code, k.message);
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
      if (e && e.code === 'RECORD_UNSERIALIZABLE') throw new HttpError(400, 'ENTRY_LIMITS', 'entry cannot be serialised');
      st.failure = e;
      throw new HttpError(503, 'storage_failure', 'could not persist entry');
    }
    send(res, 201, out);
  }

  // /verify: result cached by (head hash, durable block count); concurrent computations are shared. A valid result for a
  // prefix cannot be extended safely with Ledger.validate (it needs the whole chain: index, prevHash, ids), so a changed key
  // recomputes in full -- once, then cached again.
  let verifyCache = null;
  const verifyInflight = new Map();
  function validateCached() {
    const blocks = durableBlocks();
    const head = blocks[blocks.length - 1];
    const key = `${head.hash}:${blocks.length}`;
    if (verifyCache && verifyCache.key === key) return Promise.resolve(verifyCache.value);
    if (verifyInflight.has(key)) return verifyInflight.get(key);
    const p = new Promise((resolve, reject) => {
      setImmediate(() => {
        try {
          const r = Ledger.validate(blocks);
          stats.verifyComputations++;
          const value = { valid: r.valid, errors: r.errors, head: { index: head.index, hash: head.hash, ts: head.ts } };
          verifyCache = { key, value };
          resolve(value);
        } catch (e) { reject(e); }
      });
    }).finally(() => verifyInflight.delete(key));
    verifyInflight.set(key, p);
    return p;
  }

  const routes = [
    { re: /^\/entries$/, methods: { POST: postEntry } },
    {
      re: /^\/seal$/,
      methods: {
        POST: (req, res, c) => {
          requireAdmin(req, c);
          writable();
          let block;
          try {
            block = sealAndPersist(ledger, store);
          } catch (e) {
            if (st.failure) throw new HttpError(503, 'storage_failure', 'could not persist block');
            if (e && e.code === 'SEAL_TS_FUTURE') throw new HttpError(409, 'seal_ts_future', 'clock is behind the chain head; not sealing');
            throw e;
          }
          if (!block) return send(res, 204);
          send(res, 200, { index: block.index, hash: block.hash, merkleRoot: block.merkleRoot, entryCount: block.entries.length });
        },
      },
    },
    {
      re: /^\/blocks$/,
      methods: {
        GET: (req, res, c) => {
          const blocks = durableBlocks();
          const from = intParam(c.params, 'from', 0, 0, Number.MAX_SAFE_INTEGER);
          const limit = intParam(c.params, 'limit', 20, 1, 100);
          const page = blocks.slice(from, from + limit).map(summary);
          const next = from + page.length < blocks.length ? from + page.length : null;
          send(res, 200, { total: blocks.length, from, limit, next, blocks: page });
        },
      },
    },
    {
      re: /^\/blocks\/([^/]+)$/,
      methods: {
        GET: (req, res, c) => {
          if (!/^\d{1,9}$/.test(c.m[1])) throw new HttpError(400, 'bad_parameter', 'block index must be a non-negative integer');
          const i = Number(c.m[1]);
          const b = i < st.durable ? ledger.blocks[i] : undefined;
          if (!b) throw new HttpError(404, 'not_found', 'no such block');
          send(res, 200, b);
        },
      },
    },
    {
      re: /^\/entries\/([^/]+)\/proof$/,
      methods: {
        GET: (req, res, c) => {
          let id;
          try { id = decodeURIComponent(c.m[1]); } catch { throw new HttpError(400, 'bad_parameter', 'malformed entry id'); }
          if (id.length > MAX_ID_LEN) throw new HttpError(400, 'bad_parameter', 'entry id too long');
          const p = ledger.proof(id);
          if (!p || p.header.index >= st.durable) throw new HttpError(404, 'not_found', 'entry not found in a sealed block');
          send(res, 200, p);
        },
      },
    },
    {
      re: /^\/verify$/,
      methods: {
        GET: async (req, res, c) => {
          if (!c.admin) {
            const w = verifyLimiter.hit(c.ip);
            if (w) throw new HttpError(429, 'rate_limited', 'verify rate limit exceeded', { 'Retry-After': String(w) });
          }
          send(res, 200, await validateCached());
        },
      },
    },
    {
      re: /^\/checkpoint$/,
      methods: {
        GET: (req, res) => {
          const h = durableHead();
          send(res, 200, { index: h.index, hash: h.hash, ts: h.ts, ledger: ledger.id });
        },
      },
    },
    {
      re: /^\/health$/,
      methods: {
        GET: (req, res) => {
          const status = st.failure ? 'degraded' : isFull() ? 'full' : 'ok';
          send(res, status === 'ok' ? 200 : status === 'full' ? 507 : 503, { status, ledger: ledger.id, allowlist: allowed !== null });
        },
      },
    },
    {
      re: /^\/anomalies$/,
      methods: {
        GET: (req, res, c) => {
          requireAdmin(req, c);
          const limit = intParam(c.params, 'limit', 100, 1, 1000);
          send(res, 200, { anomalies: anomalyLog ? anomalyLog.list(limit) : [] });
        },
      },
    },
  ];

  async function handle(req, res) {
    const ip = clientIp(req);
    const admin = hasValidAdminToken(req); // checked first: the valid token is never throttled or locked out
    if (!admin) {
      const wait = ipLimiter.hit(ip);
      if (wait) throw new HttpError(429, 'rate_limited', 'rate limit exceeded', { 'Retry-After': String(wait) });
    }
    // origin-form only: "//x/entries" (or "/\x/entries") would otherwise be parsed as host x and routed as /entries
    const target = typeof req.url === 'string' ? req.url : '';
    if (target === '/' || !/^\/[^/\\]/.test(target)) throw new HttpError(400, 'bad_request', 'malformed request target');
    const q = target.indexOf('?');
    const pathname = q === -1 ? target : target.slice(0, q);
    const params = new URLSearchParams(q === -1 ? '' : target.slice(q + 1));
    for (const r of routes) {
      const m = r.re.exec(pathname);
      if (!m) continue;
      const fn = Object.prototype.hasOwnProperty.call(r.methods, req.method) ? r.methods[req.method] : null;
      if (!fn) throw new HttpError(405, 'method_not_allowed', 'method not allowed', { Allow: Object.keys(r.methods).join(', ') });
      return fn(req, res, { ip, admin, params, m });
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
  server.stats = stats; // { verifyComputations } for tests/ops
  return server;
}

module.exports = { createServer, sealAndPersist, RateLimiter, normalizeIp };
