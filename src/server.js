'use strict';
// HTTP API for the ledger, built on node:http. JSON in, JSON out, no stack traces on the wire.
// The server never holds decryption keys: encrypted payloads are served exactly as stored.
const http = require('node:http');
const net = require('node:net');
const crypto = require('node:crypto');
const { Ledger, assertEntryLimits } = require('./ledger');
const { WEIGHTS } = require('./anomaly');

const VERSION = (() => { try { return String(require('../package.json').version); } catch { return 'unknown'; } })(); // read once, at load

const HEX64 = /^[0-9a-f]{64}$/;
const MAX_ID_LEN = 128;
const MAX_TRACKED_KEYS = 10000;
const ADMIN_FAIL_LIMIT = 10;
const DEFAULT_GLOBAL_APPENDS = 600;
const DEFAULT_VERIFY_PER_IP = 6;
const DEFAULT_MAX_STORE_BYTES = 1024 ** 3; // 1 GiB
const DEFAULT_HEALTH_PER_IP = 600;
const DEFAULT_SKEW_MS = 5 * 60 * 1000;

/** One sentence per anomaly flag, served by GET /anomalies (docs/OPERATIONS.md has the long form). */
const FLAG_DESCRIPTIONS = Object.freeze({
  new_actor: 'The first entry ever seen from this actor key (not raised for an allowlisted actor unless flagFirstSeenAllowlisted is set).',
  new_type: 'The first entry of this event type from an actor that already has history.',
  size_outlier: 'The payload size is far outside this actor\'s (or this type\'s) usual size.',
  timing_outlier: 'The gap since this actor\'s previous entry is far outside its usual cadence (much faster or much slower).',
  burst: 'Far more entries from this actor inside the burst window than its usual rate.',
  off_hours: 'The entry arrived in a UTC hour of day in which this actor has almost never been active.',
  invalid_entry: 'The detector could not read the entry (missing actor or unreadable fields); advisory only.',
});

// ---- structured logging: one JSON line per event, never request bodies, tokens, payloads or full client addresses ----
const LEVEL_RANK = { error: 1, warn: 2, info: 3 };
const CONFIG_LEVEL = { silent: 0, warn: 2, info: 3 };

/**
 * createLogger({ sink, level }) -> { level, enabled(lvl), error|warn|info(event, fields) }.
 * level: 'silent' (default; nothing), 'warn' (warnings and errors), 'info' (everything). sink: a function(line) or an object with
 * write(line) (default process.stderr). A line is JSON { ts, level, event, ...fields } plus a newline. A failing sink is ignored.
 */
function createLogger({ sink, level = 'silent' } = {}) {
  if (!Object.prototype.hasOwnProperty.call(CONFIG_LEVEL, level)) throw new Error(`logLevel must be one of silent, warn, info (got ${JSON.stringify(level)})`);
  const thr = CONFIG_LEVEL[level];
  const out = (line) => {
    try {
      if (typeof sink === 'function') sink(line);
      else if (sink && typeof sink.write === 'function') sink.write(line);
      else process.stderr.write(line);
    } catch { /* logging must never break the service */ }
  };
  const emit = (lvl, event, fields) => {
    if (LEVEL_RANK[lvl] > thr) return;
    out(`${JSON.stringify({ ts: new Date().toISOString(), level: lvl, event, ...fields })}\n`);
  };
  return { level, enabled: (lvl) => LEVEL_RANK[lvl] <= thr,
    error: (e, f) => emit('error', e, f), warn: (e, f) => emit('warn', e, f), info: (e, f) => emit('info', e, f) };
}

/** Limiter key -> a coarse, loggable prefix: IPv4 as a.b.c.0/24, IPv6 as its /64. Never the full address. */
function ipPrefix(key) {
  const k = String(key);
  const v4 = /^(\d+\.\d+\.\d+)\.\d+$/.exec(k);
  if (v4) return `${v4[1]}.0/24`;
  if (k.startsWith('v6/64:')) return `${k.slice(6)}::/64`;
  return 'unknown';
}

// Per-store service state, shared by createServer and sealAndPersist:
//   failure: Error|null  persistence failed, memory and disk may disagree => degraded, writes refused (503)
//   durable: number      how many blocks of ledger.blocks are known to be on disk; reads NEVER serve beyond it
const states = new WeakMap();
function stateOf(ledger, store) {
  let st = states.get(store);
  if (!st) { st = { failure: null, durable: ledger.blocks.length, logger: null }; states.set(store, st); }
  return st;
}

/** Routes the service's log events (seal, degraded) for this ledger/store pair to a logger. */
function attachLogger(ledger, store, logger) { stateOf(ledger, store).logger = logger; }

/** Marks the store failed (writes refused with 503) and logs the transition once. */
function markFailed(st, e, where) {
  if (!st.failure && st.logger) st.logger.error('state_degraded', { where, code: (e && e.code) || null, message: String((e && e.message) || e).slice(0, 300) });
  st.failure = e;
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
    markFailed(st, e, 'seal');
    throw e;
  }
  if (st.logger) st.logger.info('seal', { index: block.index, entries: block.entries.length });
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
  constructor(status, code, message, headers, extra) { super(message); this.status = status; this.code = code; this.headers = headers; this.extra = extra; }
}

/** 429 with Retry-After and a body carrying retryAfterSeconds and the limiter scope (ip | actor | global | verify). */
function rateLimited(scope, wait, message) {
  return new HttpError(429, 'rate_limited', `${message}; retry in ${wait}s`, { 'Retry-After': String(wait) }, { retryAfterSeconds: wait, scope });
}

/**
 * config: adminToken (>= 16 chars, required), allowedActors (array; omit for open intake), requireAllowlist (default false:
 *   createServer throws unless a non-empty allowedActors is given; the CLI enforces it), maxBodyBytes (65536),
 *   maxStoreBytes (default 1 GiB, 0 = unlimited; writes get 507 and /health shows 'full'),
 *   rateLimit { windowMs (60000), perIp (120), perActor (60), global (600 appends per window over ALL actors),
 *               verify (6 GET /verify per IP per window), health (600 GET /health per IP per window; /health is exempt from perIp) },
 *   trustProxy (default false: X-Forwarded-For is IGNORED entirely; true: the LAST hop, the one our own proxy appended, is
 *               the client address), rateClock (tests).
 * flagFirstSeenAllowlisted (default false): with an allowlist, the first entry of an allowlisted actor does not carry new_actor.
 * logSink / logLevel ('silent' default | 'warn' | 'info'), or pass a prepared `logger` (createLogger) as an option.
 * A request that presents the valid admin token is never rate limited or locked out by failed-token counters.
 */
function createServer({ ledger, store, detector, anomalyLog, config, logger, onAnomaly } = {}) {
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
  const healthLimiter = new RateLimiter(windowMs, rl.health > 0 ? rl.health : DEFAULT_HEALTH_PER_IP, MAX_TRACKED_KEYS, clock);
  const trustProxy = cfg.trustProxy === true;
  const flagFirstSeenAllowlisted = cfg.flagFirstSeenAllowlisted === true;
  const log = logger || createLogger({ sink: cfg.logSink, level: cfg.logLevel });
  const startedAt = Date.now();
  const st = stateOf(ledger, store);
  if (!st.logger) st.logger = log;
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
  let lastFull = false;
  function isFull(extra = 0) {
    if (maxStoreBytes === 0 || typeof store.usedBytes !== 'function') return false;
    const used = store.usedBytes();
    const full = used + Math.max(extra, needBytes) > maxStoreBytes;
    if (!full && extra === 0) needBytes = 0;
    if (full !== lastFull) { lastFull = full; log[full ? 'warn' : 'info'](full ? 'storage_full' : 'storage_recovered', { usedBytes: used, maxStoreBytes }); }
    return full;
  }

  /** Effective settings (no secrets): what the limits and caps in force actually are. */
  function effectiveConfig() {
    return {
      rateLimit: { windowMs, perIp: ipLimiter.max, perActor: actorLimiter.max, global: globalLimiter.max, verify: verifyLimiter.max, healthPerIp: healthLimiter.max, adminFailures: ADMIN_FAIL_LIMIT },
      maxBodyBytes: maxBody,
      skewMs: cfg.skewMs !== undefined ? cfg.skewMs : (ledger._skewMs !== undefined ? ledger._skewMs : DEFAULT_SKEW_MS),
      maxStoreBytes,
      trustProxy,
      allowlistSize: allowed ? allowed.size : 0,
      autoSealMs: cfg.autoSealMs > 0 ? cfg.autoSealMs : 0,
      flagFirstSeenAllowlisted,
      logLevel: log.level,
    };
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
    if (wait) throw rateLimited('ip', wait, 'too many failed authentication attempts');
    adminFailLimiter.hit(c.ip);
    throw new HttpError(401, 'unauthorized', 'admin token missing or incorrect', { 'WWW-Authenticate': 'Bearer' });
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
    if (gwait) throw rateLimited('global', gwait, 'global append rate limit exceeded');
    const wait = actorLimiter.hit(entry.actor);
    if (wait) throw rateLimited('actor', wait, 'actor rate limit exceeded');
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
      let result = detector.observe(entry); // observing also records the actor as known
      if (!flagFirstSeenAllowlisted && allowed && result && Array.isArray(result.flags) && result.flags.includes('new_actor')) {
        // an allowlisted actor's first entry is expected, not suspicious: drop only that flag and divide its weight out of the score
        const keep = (1 - result.score) / (1 - WEIGHTS.new_actor);
        result = { score: Math.max(0, Math.round((1 - keep) * 1e6) / 1e6), flags: result.flags.filter((f) => f !== 'new_actor') };
      }
      if (anomalyLog) anomalyLog.record(entry, result);
      if (result && Array.isArray(result.flags) && result.flags.length) {
        out.anomaly = { score: result.score, flags: result.flags };
        log.info('anomaly', { entryId: entry.id, score: result.score, flags: result.flags });
        if (typeof onAnomaly === 'function') { try { onAnomaly(); } catch { /* advisory */ } }
      }
    }
    try {
      store.appendPending(entry); // durable BEFORE we acknowledge
    } catch (e) {
      if (e && e.code === 'RECORD_UNSERIALIZABLE') throw new HttpError(400, 'ENTRY_LIMITS', 'entry cannot be serialised');
      markFailed(st, e, 'append');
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
    { name: '/entries', re: /^\/entries$/, methods: { POST: postEntry } },
    {
      name: '/seal', re: /^\/seal$/,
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
      name: '/blocks', re: /^\/blocks$/,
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
      name: '/blocks/:index', re: /^\/blocks\/([^/]+)$/,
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
      name: '/entries/:id/proof', re: /^\/entries\/([^/]+)\/proof$/,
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
      name: '/verify', re: /^\/verify$/,
      methods: {
        GET: async (req, res, c) => {
          if (!c.admin) {
            const w = verifyLimiter.hit(c.ip);
            if (w) throw rateLimited('verify', w, 'verify rate limit exceeded');
          }
          send(res, 200, await validateCached());
        },
      },
    },
    {
      name: '/checkpoint', re: /^\/checkpoint$/,
      methods: {
        GET: (req, res) => {
          const h = durableHead();
          send(res, 200, { index: h.index, hash: h.hash, ts: h.ts, ledger: ledger.id });
        },
      },
    },
    {
      name: '/health', re: /^\/health$/,
      methods: {
        GET: (req, res) => {
          const status = st.failure ? 'degraded' : isFull() ? 'full' : 'ok';
          // unauthenticated and cheap (no fs access except the size stat): nothing here is secret
          send(res, status === 'ok' ? 200 : status === 'full' ? 507 : 503, {
            status, ledger: ledger.id, allowlist: allowed !== null,
            version: VERSION, uptimeSeconds: Math.floor((Date.now() - startedAt) / 1000), pending: ledger.pending.length, head: { index: durableHead().index },
          });
        },
      },
    },
    {
      name: '/anomalies', re: /^\/anomalies$/,
      methods: {
        GET: (req, res, c) => {
          requireAdmin(req, c);
          const limit = intParam(c.params, 'limit', 100, 1, 1000);
          send(res, 200, { anomalies: anomalyLog ? anomalyLog.list(limit) : [], flagDescriptions: FLAG_DESCRIPTIONS });
        },
      },
    },
  ];

  async function handle(req, res, meta) {
    const ip = clientIp(req);
    meta.ip = ip;
    const admin = hasValidAdminToken(req); // checked first: the valid token is never throttled or locked out
    // origin-form only: "//x/entries" (or "/\x/entries") would otherwise be parsed as host x and routed as /entries
    const target = typeof req.url === 'string' ? req.url : '';
    const wellFormed = !(target === '/' || !/^\/[^/\\]/.test(target));
    let pathname = '';
    let params = null;
    let hit = null;
    if (wellFormed) {
      const q = target.indexOf('?');
      pathname = q === -1 ? target : target.slice(0, q);
      params = new URLSearchParams(q === -1 ? '' : target.slice(q + 1));
      for (const r of routes) { const m = r.re.exec(pathname); if (m) { hit = { r, m }; break; } }
    }
    meta.route = hit ? hit.r.name : wellFormed ? 'unmatched' : 'malformed';
    if (!admin) {
      // GET /health has its own generous per-IP cap so a probe is not starved by (or used to starve) real traffic.
      // Every other request, including ones that end in 400/404, counts against perIp on purpose: junk floods must not be free.
      if (hit && hit.r.name === '/health' && req.method === 'GET') {
        const hw = healthLimiter.hit(ip);
        if (hw) throw rateLimited('ip', hw, 'health check rate limit exceeded');
      } else {
        const wait = ipLimiter.hit(ip);
        if (wait) throw rateLimited('ip', wait, 'rate limit exceeded');
      }
    }
    if (!wellFormed) throw new HttpError(400, 'bad_request', 'malformed request target');
    if (!hit) throw new HttpError(404, 'not_found', 'no such route');
    const fn = Object.prototype.hasOwnProperty.call(hit.r.methods, req.method) ? hit.r.methods[req.method] : null;
    if (!fn) throw new HttpError(405, 'method_not_allowed', 'method not allowed', { Allow: Object.keys(hit.r.methods).join(', ') });
    return fn(req, res, { ip, admin, params, m: hit.m });
  }

  const server = http.createServer((req, res) => {
    const t0 = process.hrtime.bigint();
    const meta = { route: 'unmatched', ip: null };
    if (log.enabled('info')) {
      // one summary line per request: method, route TEMPLATE (never the raw path), status, duration, /24 or /64 prefix. No bodies, headers or tokens.
      res.on('close', () => {
        log.info('request', { method: String(req.method).slice(0, 10), route: meta.route, status: res.statusCode, ms: Math.round(Number(process.hrtime.bigint() - t0) / 1e5) / 10,
          ip: meta.ip === null ? 'unknown' : ipPrefix(meta.ip), ...(res.writableFinished ? {} : { aborted: true }) });
      });
    }
    handle(req, res, meta).catch((e) => {
      if (res.headersSent) { res.destroy(); return; }
      if (e instanceof HttpError) {
        if (e.status === 429 && e.extra && e.extra.scope) log.info('rate_limited', { scope: e.extra.scope, route: meta.route, retryAfterSeconds: e.extra.retryAfterSeconds, ip: meta.ip === null ? 'unknown' : ipPrefix(meta.ip) });
        return send(res, e.status, { error: { code: e.code, message: e.message }, ...e.extra }, e.headers);
      }
      log.error('internal_error', { route: meta.route, code: (e && e.code) || null }); // no message: it could echo input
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
  server.effectiveConfig = effectiveConfig;
  return server;
}

module.exports = { createServer, sealAndPersist, attachLogger, createLogger, ipPrefix, FLAG_DESCRIPTIONS, RateLimiter, normalizeIp };
