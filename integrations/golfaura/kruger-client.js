// kruger-client.js -- a signing client for a kruger-chain ledger service.
//
// Runs UNCHANGED on Cloudflare Workers / Pages Functions and on Node >= 20 (tested on Node 22).
// It uses only globalThis.crypto.subtle, fetch, AbortController, TextEncoder, btoa/atob. No node: imports, no require,
// no dependencies. It never logs anything: keys and payloads must not reach a console or an error message.
//
// It reproduces the entry format of src/crypto.js and src/canonical.js byte for byte (the test suite checks this):
//   entry     = { id, ledger, actor, ts, type, payload, sig }
//   entryHash = sha256Hex(canonicalize(entry without sig));  sig = Ed25519(raw 32 bytes of entryHash), unpadded base64url
//   payload   = { enc: false, data } | { enc: true, alg: 'aes-256-gcm', keyId, iv, tag, ct }
//   AAD       = utf8(canonicalize({ ledger, id, actor, type, keyId }))
//
// Everything is async because WebCrypto is async.

// ---------------------------------------------------------------------------------------------------------------------
// canonicalize: a copy of src/canonical.js (same output, same rejections, same error types and messages)
// ---------------------------------------------------------------------------------------------------------------------

/** Hard nesting limit: canonicalize throws a RangeError (code CANONICAL_DEPTH) instead of ever overflowing the stack. */
export const MAX_CANONICAL_DEPTH = 64;

function cfail(path, msg) {
  throw new TypeError(`canonicalize: ${msg} at ${path || '<root>'}`);
}

function isPlainObject(v) {
  const p = Object.getPrototypeOf(v);
  return p === Object.prototype || p === null;
}

function walk(value, path, stack, depth) {
  if (value === null) return 'null';
  switch (typeof value) {
    case 'string': return JSON.stringify(value);
    case 'boolean': return value ? 'true' : 'false';
    case 'number':
      if (!Number.isFinite(value)) cfail(path, `non-finite number (${value})`);
      return Object.is(value, -0) ? '0' : JSON.stringify(value);
    case 'undefined': return cfail(path, 'undefined is not allowed');
    case 'function': return cfail(path, 'function is not allowed');
    case 'symbol': return cfail(path, 'symbol is not allowed');
    case 'bigint': return cfail(path, 'bigint is not allowed (use a string)');
  }
  if (stack.has(value)) cfail(path, 'cyclic reference');
  if (depth >= MAX_CANONICAL_DEPTH) {
    const e = new RangeError(`canonicalize: nesting depth exceeds ${MAX_CANONICAL_DEPTH} at ${path || '<root>'}`);
    e.code = 'CANONICAL_DEPTH';
    throw e;
  }
  stack.add(value);
  let out;
  if (Array.isArray(value)) {
    const parts = [];
    for (let i = 0; i < value.length; i++) {
      if (!(i in value)) cfail(`${path}[${i}]`, 'sparse array hole');
      parts.push(walk(value[i], `${path}[${i}]`, stack, depth + 1));
    }
    out = '[' + parts.join(',') + ']';
  } else if (isPlainObject(value)) {
    const keys = Object.keys(value).sort();
    out = '{' + keys.map((k) => JSON.stringify(k) + ':' + walk(value[k], `${path}.${k}`, stack, depth + 1)).join(',') + '}';
  } else {
    cfail(path, `unsupported object type (${value.constructor && value.constructor.name})`);
  }
  stack.delete(value);
  return out;
}

/** Deterministic JSON: keys sorted (code-unit order), no whitespace. Throws TypeError on unsupported input. */
export function canonicalize(value) {
  return walk(value, '', new Set(), 0);
}

// ---------------------------------------------------------------------------------------------------------------------
// entry limits: a copy of src/limits.js (the server enforces these; failing early avoids a pointless round trip)
// ---------------------------------------------------------------------------------------------------------------------

export const LIMITS = Object.freeze({
  MAX_DEPTH: 32,
  MAX_NODES: 10000,
  MAX_STRING: 65536, // UTF-8 bytes per string, object keys included
  MAX_KEYS_PER_OBJECT: 1000,
  MAX_ARRAY_LEN: 10000,
});

const textEncoder = new TextEncoder();
const utf8 = (s) => textEncoder.encode(s);
const utf8Len = (s) => (s.length * 3 <= LIMITS.MAX_STRING ? s.length * 3 : utf8(s).length); // upper bound first, exact only if needed

function limitsError(msg) {
  const e = new RangeError(`entry limits: ${msg}`);
  e.code = 'ENTRY_LIMITS';
  return e;
}

/** Iterative; throws RangeError{code:'ENTRY_LIMITS'} on violation, TypeError for a non-object. */
export function assertEntryLimits(entry, limits = LIMITS) {
  const L = { ...LIMITS, ...limits };
  if (entry === null || typeof entry !== 'object' || Array.isArray(entry)) throw new TypeError('entry must be an object');
  let nodes = 0;
  const stack = [entry, 1];
  while (stack.length) {
    const depth = stack.pop();
    const v = stack.pop();
    if (typeof v === 'string') {
      if (utf8Len(v) > L.MAX_STRING) throw limitsError(`string longer than ${L.MAX_STRING} bytes`);
      continue;
    }
    if (v === null || typeof v !== 'object') continue;
    if (depth > L.MAX_DEPTH) throw limitsError(`nesting deeper than ${L.MAX_DEPTH}`);
    if (Array.isArray(v)) {
      if (v.length > L.MAX_ARRAY_LEN) throw limitsError(`array longer than ${L.MAX_ARRAY_LEN}`);
      nodes += v.length;
      if (nodes > L.MAX_NODES) throw limitsError(`more than ${L.MAX_NODES} values`);
      for (let i = 0; i < v.length; i++) stack.push(v[i], depth + 1);
    } else {
      const keys = Object.keys(v);
      if (keys.length > L.MAX_KEYS_PER_OBJECT) throw limitsError(`object with more than ${L.MAX_KEYS_PER_OBJECT} keys`);
      nodes += keys.length;
      if (nodes > L.MAX_NODES) throw limitsError(`more than ${L.MAX_NODES} values`);
      for (const k of keys) {
        if (utf8Len(k) > L.MAX_STRING) throw limitsError(`key longer than ${L.MAX_STRING} bytes`);
        stack.push(v[k], depth + 1);
      }
    }
  }
}

// ---------------------------------------------------------------------------------------------------------------------
// bytes, hex, base64, base64url
// ---------------------------------------------------------------------------------------------------------------------

const subtle = () => {
  const c = globalThis.crypto;
  if (!c || !c.subtle) throw new Error('kruger-client: globalThis.crypto.subtle is not available');
  return c.subtle;
};

const HEX64 = /^[0-9a-f]{64}$/;
const B64U = /^[A-Za-z0-9_-]*$/;

function toBytes(data) {
  if (typeof data === 'string') return utf8(data);
  if (data instanceof Uint8Array) return data;
  if (data instanceof ArrayBuffer) return new Uint8Array(data);
  throw new TypeError('expected a string, Uint8Array or ArrayBuffer');
}

export function bytesToHex(bytes) {
  let s = '';
  for (const b of bytes) s += b.toString(16).padStart(2, '0');
  return s;
}

export function hexToBytes(hex) {
  if (typeof hex !== 'string' || hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) throw new TypeError('invalid hex');
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
  return out;
}

function bytesToBinary(bytes) {
  let bin = '';
  for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
  return bin;
}

export function bytesToBase64(bytes) {
  return btoa(bytesToBinary(bytes));
}

export function base64ToBytes(b64) {
  const bin = atob(b64.replace(/\s+/g, ''));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/** unpadded base64url, the only spelling the ledger accepts */
export function bytesToB64u(bytes) {
  return bytesToBase64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/** Strict canonical decode, like crypto.decodeB64uCanonical: decodes and re-encodes to the identical string, else null. */
export function b64uToBytesStrict(str, length) {
  if (typeof str !== 'string' || !B64U.test(str) || str.length % 4 === 1) return null;
  let bytes;
  try {
    bytes = base64ToBytes(str.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (str.length % 4)) % 4));
  } catch {
    return null;
  }
  if (bytesToB64u(bytes) !== str) return null;
  if (length !== undefined && bytes.length !== length) return null;
  return bytes;
}

/** sha256 as 64 lowercase hex. data: string (UTF-8), Uint8Array or ArrayBuffer. */
export async function sha256Hex(data) {
  return bytesToHex(new Uint8Array(await subtle().digest('SHA-256', toBytes(data))));
}

/** HMAC-SHA256 as 64 lowercase hex. key and data: string (UTF-8) or bytes. */
export async function hmacSha256Hex(key, data) {
  const k = await subtle().importKey('raw', toBytes(key), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return bytesToHex(new Uint8Array(await subtle().sign('HMAC', k, toBytes(data))));
}

export function randomBytes(n) {
  return globalThis.crypto.getRandomValues(new Uint8Array(n));
}

// ---------------------------------------------------------------------------------------------------------------------
// Ed25519 signing keys (WebCrypto)
// ---------------------------------------------------------------------------------------------------------------------

// Standard name first (Node 22, current Workers); legacy Workers spelling as a fallback.
const ED_ALGS = [{ name: 'Ed25519' }, { name: 'NODE-ED25519', namedCurve: 'NODE-ED25519' }];

async function firstAlg(fn) {
  let last;
  for (const alg of ED_ALGS) {
    try { return await fn(alg); } catch (e) { last = e; }
  }
  throw new Error(`kruger-client: Ed25519 is not supported by this runtime's WebCrypto (${last && last.message})`);
}

const b64uOfJwk = (s) => b64uToBytesStrict(s, 32);

/**
 * pkcs8Base64: standard base64 of the PKCS#8 DER private key (what generateSigningKey().pkcs8Base64 returns).
 * opts.actor: optional 64-hex public key. Only needed on a runtime that cannot export a JWK from an Ed25519 key; it is then
 * checked by a sign/verify round trip, never trusted blindly.
 * Returns { actor, privateKey (non-extractable CryptoKey), alg }.
 */
export async function importSigningKey(pkcs8Base64, opts = {}) {
  if (typeof pkcs8Base64 !== 'string' || pkcs8Base64.length === 0) throw new TypeError('importSigningKey: pkcs8 base64 string required');
  const der = base64ToBytes(pkcs8Base64);
  const probe = await firstAlg(async (alg) => ({ alg, key: await subtle().importKey('pkcs8', der, alg, true, ['sign']) }));
  let actor = null;
  try {
    const jwk = await subtle().exportKey('jwk', probe.key);
    const x = b64uOfJwk(jwk.x);
    if (x) actor = bytesToHex(x);
  } catch { /* fall through to opts.actor */ }
  const privateKey = await subtle().importKey('pkcs8', der, probe.alg, false, ['sign']);
  if (actor === null) {
    if (!opts.actor || !HEX64.test(opts.actor)) throw new Error('importSigningKey: this runtime cannot derive the public key; pass { actor: <64 hex> }');
    const pub = await subtle().importKey('raw', hexToBytes(opts.actor), probe.alg, false, ['verify']);
    const msg = randomBytes(32);
    const sig = await subtle().sign({ name: probe.alg.name }, privateKey, msg);
    if (!(await subtle().verify({ name: probe.alg.name }, pub, sig, msg))) throw new Error('importSigningKey: opts.actor does not match the private key');
    actor = opts.actor;
  } else if (opts.actor !== undefined && opts.actor !== actor) {
    throw new Error('importSigningKey: opts.actor does not match the private key');
  }
  return { actor, privateKey, alg: probe.alg };
}

/** Returns { actor (64 hex raw public key), privateKey, alg, pkcs8Base64 }. Store pkcs8Base64 as a SECRET; it is the only copy. */
export async function generateSigningKey() {
  const made = await firstAlg(async (alg) => ({ alg, pair: await subtle().generateKey(alg, true, ['sign', 'verify']) }));
  const actor = bytesToHex(new Uint8Array(await subtle().exportKey('raw', made.pair.publicKey)));
  const pkcs8Base64 = bytesToBase64(new Uint8Array(await subtle().exportKey('pkcs8', made.pair.privateKey)));
  return { actor, privateKey: made.pair.privateKey, alg: made.alg, pkcs8Base64 };
}

// ---------------------------------------------------------------------------------------------------------------------
// entries
// ---------------------------------------------------------------------------------------------------------------------

/** sha256Hex(canonicalize(entry without sig)) */
export async function entryHash(entry) {
  const { sig, ...rest } = entry; // eslint-disable-line no-unused-vars
  return sha256Hex(canonicalize(rest));
}

/** Merkle leaf value: sha256Hex(canonicalize({ entryHash, sig })) */
export async function entryLeaf(entry) {
  return sha256Hex(canonicalize({ entryHash: await entryHash(entry), sig: entry.sig }));
}

function isoNow(ts) {
  const d = ts instanceof Date ? ts : new Date(ts);
  if (Number.isNaN(d.getTime())) throw new TypeError('invalid timestamp');
  return d.toISOString();
}

/**
 * Builds an UNSIGNED entry { id, ledger, actor, ts, type, payload }.
 * Either payload ({ enc:false, data } or an envelope) or data (wrapped as { enc:false, data }).
 * Encrypt before signing: pass payload from encryptEntryPayload, or use createClient().record(..., { encrypt }).
 */
export function buildEntry({ id, ledger, actor, ts, type, payload, data }) {
  if (typeof ledger !== 'string' || !HEX64.test(ledger)) throw new TypeError('buildEntry: ledger must be 64 lowercase hex chars');
  if (typeof actor !== 'string' || !HEX64.test(actor)) throw new TypeError('buildEntry: actor must be 64 lowercase hex chars');
  if (typeof type !== 'string' || type.length === 0) throw new TypeError('buildEntry: type must be a non-empty string');
  const eid = id === undefined ? globalThis.crypto.randomUUID() : id;
  if (typeof eid !== 'string' || eid.length === 0 || eid.length > 128) throw new TypeError('buildEntry: id must be a string of 1..128 chars');
  if ((payload === undefined) === (data === undefined)) throw new TypeError('buildEntry: pass exactly one of payload or data');
  return {
    id: eid,
    ledger,
    actor,
    ts: isoNow(ts === undefined ? Date.now() : ts),
    type,
    payload: payload === undefined ? { enc: false, data } : payload,
  };
}

/** Signs the raw 32 bytes of entryHash. Returns a new entry { ...unsigned, sig }. */
export async function signEntry(unsignedEntry, signingKey) {
  if (!unsignedEntry || typeof unsignedEntry !== 'object') throw new TypeError('entry must be an object');
  const { sig, ...rest } = unsignedEntry; // eslint-disable-line no-unused-vars
  if (!signingKey || rest.actor !== signingKey.actor) throw new Error('signingKey does not match entry.actor');
  const h = await entryHash(rest);
  const signature = new Uint8Array(await subtle().sign({ name: signingKey.alg.name }, signingKey.privateKey, hexToBytes(h)));
  return { ...rest, sig: bytesToB64u(signature) };
}

/** Verifies an entry signature (async; never throws). Mirrors crypto.verifyEntry for well-formed actors. */
export async function verifyEntry(entry) {
  try {
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) return false;
    const sig = b64uToBytesStrict(entry.sig, 64);
    if (!sig || typeof entry.actor !== 'string' || !HEX64.test(entry.actor)) return false;
    if (entry.payload && entry.payload.enc === true && !isValidEnvelope(entry.payload)) return false;
    const h = hexToBytes(await entryHash(entry));
    return await firstAlg(async (alg) => {
      const pub = await subtle().importKey('raw', hexToBytes(entry.actor), alg, false, ['verify']);
      return subtle().verify({ name: alg.name }, pub, sig, h);
    });
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------------------------------------------------------------
// AES-256-GCM payload encryption (same envelope and AAD as src/crypto.js)
// ---------------------------------------------------------------------------------------------------------------------

const ENVELOPE_KEYS = ['alg', 'ct', 'enc', 'iv', 'keyId', 'tag'];

export function isValidEnvelope(env) {
  if (!env || typeof env !== 'object' || Array.isArray(env)) return false;
  const keys = Object.keys(env).sort();
  if (keys.length !== ENVELOPE_KEYS.length || keys.some((k, i) => k !== ENVELOPE_KEYS[i])) return false;
  if (env.enc !== true || env.alg !== 'aes-256-gcm') return false;
  if (env.keyId !== null && typeof env.keyId !== 'string') return false;
  if (!b64uToBytesStrict(env.iv, 12) || !b64uToBytesStrict(env.tag, 16)) return false;
  const ct = b64uToBytesStrict(env.ct);
  return !!ct && ct.length > 0;
}

function checkKey(key) {
  if (!(key instanceof Uint8Array) || key.length !== 32) throw new TypeError('key must be a 32-byte Uint8Array');
}

const aesKey = (key, usage) => subtle().importKey('raw', key, { name: 'AES-GCM' }, false, [usage]);

/**
 * Binds a ciphertext to its entry: utf8(canonicalize({ ledger, id, actor, type, keyId })). keyId is the envelope keyId (null
 * when none). Returns a Uint8Array. Identical to crypto.payloadAad.
 */
export function payloadAad(entry) {
  const p = entry && entry.payload;
  const keyId = p && typeof p === 'object' && p.keyId !== undefined ? p.keyId : null;
  return utf8(canonicalize({ ledger: entry.ledger, id: entry.id, actor: entry.actor, type: entry.type, keyId }));
}

/** json -> envelope. aad: string | Uint8Array (use payloadAad). A random 96-bit IV per call: rotate keys well before 2^32 uses. */
export async function encryptPayload(json, key, { keyId, aad } = {}) {
  checkKey(key);
  const iv = randomBytes(12);
  const params = { name: 'AES-GCM', iv, tagLength: 128 };
  if (aad !== undefined && aad !== null) params.additionalData = toBytes(aad);
  const sealed = new Uint8Array(await subtle().encrypt(params, await aesKey(key, 'encrypt'), utf8(canonicalize(json))));
  const ct = sealed.subarray(0, sealed.length - 16);
  const tag = sealed.subarray(sealed.length - 16);
  return { enc: true, alg: 'aes-256-gcm', keyId: keyId === undefined ? null : keyId, iv: bytesToB64u(iv), tag: bytesToB64u(tag), ct: bytesToB64u(ct) };
}

export async function decryptPayload(envelope, key, { aad } = {}) {
  checkKey(key);
  if (!envelope || envelope.enc !== true || envelope.alg !== 'aes-256-gcm') throw new Error('not an aes-256-gcm envelope');
  if (!isValidEnvelope(envelope)) throw new Error('malformed envelope');
  const ct = b64uToBytesStrict(envelope.ct);
  const tag = b64uToBytesStrict(envelope.tag, 16);
  const joined = new Uint8Array(ct.length + tag.length);
  joined.set(ct, 0);
  joined.set(tag, ct.length);
  const params = { name: 'AES-GCM', iv: b64uToBytesStrict(envelope.iv, 12), tagLength: 128 };
  if (aad !== undefined && aad !== null) params.additionalData = toBytes(aad);
  try {
    return JSON.parse(new TextDecoder().decode(await subtle().decrypt(params, await aesKey(key, 'decrypt'), joined)));
  } catch {
    throw new Error('decryption failed: wrong key, wrong aad, or tampered data');
  }
}

/** unsigned entry with payload { enc:false, data } -> unsigned entry with an envelope bound to it. Sign AFTER this. */
export async function encryptEntryPayload(entry, key, keyId) {
  if (!entry || typeof entry !== 'object' || !entry.payload || entry.payload.enc !== false || !('data' in entry.payload)) {
    throw new TypeError('entry.payload must be { enc: false, data }');
  }
  const kid = keyId === undefined ? null : keyId;
  const aad = payloadAad({ ...entry, payload: { keyId: kid } });
  return { ...entry, payload: await encryptPayload(entry.payload.data, key, { keyId: kid, aad }) };
}

export function decryptEntryPayload(entry, key) {
  if (!entry || typeof entry !== 'object') throw new TypeError('entry must be an object');
  return decryptPayload(entry.payload, key, { aad: payloadAad(entry) });
}

// ---------------------------------------------------------------------------------------------------------------------
// the HTTP client
// ---------------------------------------------------------------------------------------------------------------------

export class KrugerError extends Error {
  /** code: server error code or a client code; retryable: true if trying again later (e.g. from a queue) could succeed. */
  constructor(message, { status = 0, code = 'client_error', retryable = false, attempts = 0 } = {}) {
    super(message);
    this.name = 'KrugerError';
    this.status = status;
    this.code = code;
    this.retryable = retryable;
    this.attempts = attempts;
  }
}

export class LedgerChangedError extends KrugerError {
  constructor(message) {
    super(message, { code: 'ledger_changed', retryable: false });
    this.name = 'LedgerChangedError';
  }
}

const RETRY_STATUS = new Set([429, 502, 503, 504]); // 400 / 403 are NEVER retried; 409 is success (duplicate)

function parseRetryAfter(value, nowMs) {
  if (value === null || value === undefined) return null;
  const v = String(value).trim();
  if (/^\d{1,9}$/.test(v)) return Number(v) * 1000;
  const t = Date.parse(v);
  return Number.isNaN(t) ? null : Math.max(0, t - nowMs);
}

/**
 * createClient({ baseUrl, signingKey, ledgerId?, fetch?, now?, retries?, timeoutMs?, ... })
 *   signingKey      result of importSigningKey / generateSigningKey (or a promise for it)
 *   ledgerId        optional 64-hex pin. If the server reports another id the client refuses to sign, permanently.
 *   fetch           default globalThis.fetch (called as a plain function; never detached from globalThis)
 *   now             () => ms, default Date.now (entry ts and ledger re-check clock)
 *   retries         extra attempts after the first (default 4): 429/502/503/504 and network errors/timeouts only
 *   timeoutMs       per attempt (default 5000), enforced with AbortController
 *   baseDelayMs / maxDelayMs   exponential backoff with full jitter (defaults 250 / 8000)
 *   maxRetryAfterMs a longer Retry-After than this is not waited for: the call fails as retryable so a queue can retry it (default 30000)
 *   ledgerRecheckMs how long a fetched ledger id is trusted before GET /checkpoint is repeated (default 300000; 0 = every call)
 *   headers         extra request headers (e.g. a Cloudflare Access service token)
 *   sleep, random   injectable for tests
 *   maxBodyBytes    refuse to send a larger entry (default 65536, the server's default cap)
 */
export function createClient(options = {}) {
  const {
    baseUrl, ledgerId, now = Date.now, retries = 4, timeoutMs = 5000, baseDelayMs = 250, maxDelayMs = 8000,
    maxRetryAfterMs = 30000, ledgerRecheckMs = 300000, headers: extraHeaders = {}, maxBodyBytes = 65536,
  } = options;
  const fetchFn = options.fetch || ((...a) => globalThis.fetch(...a));
  const sleep = options.sleep || ((ms) => new Promise((r) => setTimeout(r, ms)));
  const random = options.random || Math.random;
  if (typeof baseUrl !== 'string' || !/^https?:\/\//.test(baseUrl)) throw new TypeError('createClient: baseUrl must be an http(s) URL');
  if (!options.signingKey) throw new TypeError('createClient: signingKey is required');
  if (ledgerId !== undefined && !HEX64.test(ledgerId)) throw new TypeError('createClient: ledgerId must be 64 lowercase hex chars');
  if (!Number.isInteger(retries) || retries < 0 || retries > 10) throw new RangeError('createClient: retries must be an integer 0..10');
  const base = baseUrl.replace(/\/+$/, '');

  let keyPromise = null;
  const getKey = () => {
    if (!keyPromise) keyPromise = Promise.resolve(options.signingKey);
    return keyPromise;
  };

  let cachedLedger = null;
  let checkedAt = 0;
  let halted = null;

  async function request(method, path, body) {
    let attempt = 0;
    for (;;) {
      attempt++;
      const ac = new AbortController();
      const timer = setTimeout(() => ac.abort(), timeoutMs);
      let status = 0;
      let text = '';
      let retryAfter = null;
      let failure = null;
      try {
        const res = await fetchFn(base + path, {
          method,
          headers: { ...extraHeaders, ...(body === undefined ? {} : { 'content-type': 'application/json' }) },
          body,
          signal: ac.signal,
        });
        status = res.status;
        retryAfter = res.headers && typeof res.headers.get === 'function' ? res.headers.get('retry-after') : null;
        text = await res.text();
      } catch (e) {
        failure = e;
      } finally {
        clearTimeout(timer);
      }
      let json = null;
      if (failure === null) { try { json = text ? JSON.parse(text) : null; } catch { json = null; } }
      const serverCode = json && json.error && typeof json.error.code === 'string' ? json.error.code : null;
      const serverMsg = json && json.error && typeof json.error.message === 'string' ? json.error.message : null;

      if (failure === null && status >= 200 && status < 300) return { status, json };
      if (failure === null && !RETRY_STATUS.has(status)) {
        // 409 and 400 wrong_ledger are interpreted by the caller; everything else (400, 403, 413, 415, 507, ...) is final
        return { status, json, serverCode, serverMsg, final: true };
      }
      // retryable: network error, timeout, 429, 502, 503, 504
      const why = failure === null ? `HTTP ${status}${serverCode ? ` ${serverCode}` : ''}` : (ac.signal.aborted ? 'timeout' : 'network error');
      if (attempt > retries) throw new KrugerError(`${method} ${path} failed after ${attempt} attempt(s): ${why}`, { status, code: serverCode || (failure ? 'network' : 'unavailable'), retryable: true, attempts: attempt });
      const exp = Math.min(maxDelayMs, baseDelayMs * 2 ** (attempt - 1));
      let delay = Math.floor(random() * exp); // full jitter
      const ra = parseRetryAfter(retryAfter, now());
      if (ra !== null) {
        if (ra > maxRetryAfterMs) throw new KrugerError(`${method} ${path}: server asked to wait longer than ${maxRetryAfterMs} ms (${why})`, { status, code: serverCode || 'retry_after_too_long', retryable: true, attempts: attempt });
        delay = Math.max(delay, ra);
      }
      await sleep(delay);
    }
  }

  function halt(msg) {
    halted = new LedgerChangedError(msg);
    throw halted;
  }

  /** Fetches (or returns the cached) ledger id. Throws LedgerChangedError, permanently, if it ever differs. */
  async function getLedgerId({ force = false } = {}) {
    if (halted) throw halted;
    const t = now();
    if (!force && cachedLedger && ledgerRecheckMs > 0 && t - checkedAt < ledgerRecheckMs) return cachedLedger;
    const r = await request('GET', '/checkpoint');
    if (r.final || !r.json) throw new KrugerError(`GET /checkpoint failed (HTTP ${r.status})`, { status: r.status, code: r.serverCode || 'bad_checkpoint', retryable: r.status >= 500 });
    const id = r.json.ledger;
    if (typeof id !== 'string' || !HEX64.test(id)) throw new KrugerError('server did not return a valid 64-hex ledger id', { code: 'bad_ledger_id', retryable: false });
    if (ledgerId !== undefined && id !== ledgerId) halt('server ledger id differs from the pinned ledgerId; refusing to sign');
    if (cachedLedger !== null && id !== cachedLedger) halt('server ledger id changed since this client started; refusing to sign');
    cachedLedger = id;
    checkedAt = t;
    return id;
  }

  /**
   * Builds the unsigned, possibly encrypted event ({ id, ledger, type, payload }). No signature, no timestamp and no network
   * write: the result is safe to store in a retry queue (it contains ciphertext, or data you meant to be public).
   * opts: { id?: stable entry id (1..128 chars; default random UUID), encrypt?: { keyId, key: Uint8Array(32) } }
   */
  async function prepare(type, data, opts = {}) {
    if (typeof type !== 'string' || type.length === 0) throw new TypeError('record: type must be a non-empty string');
    const ledger = await getLedgerId();
    const actor = (await getKey()).actor;
    canonicalize(data); // fail early on undefined, NaN, cycles, depth > 64
    let unsigned = buildEntry({ id: opts.id, ledger, actor, ts: now(), type, data });
    if (opts.encrypt) {
      if (typeof opts.encrypt.keyId !== 'string' || opts.encrypt.keyId.length === 0) throw new TypeError('encrypt.keyId must be a non-empty string');
      unsigned = await encryptEntryPayload(unsigned, opts.encrypt.key, opts.encrypt.keyId);
    }
    assertEntryLimits(unsigned);
    return { id: unsigned.id, ledger, type, payload: unsigned.payload };
  }

  /**
   * Signs a prepared event with the CURRENT time and POSTs it. The signed entry is built once, so every retry of this call
   * sends identical bytes. HTTP 409 (duplicate id) counts as success: the entry is already there.
   * Throws KrugerError with .retryable and a non-enumerable .prepared (so a queue can keep it).
   */
  async function submit(prepared) {
    try {
      if (!prepared || typeof prepared !== 'object' || typeof prepared.id !== 'string' || typeof prepared.type !== 'string'
        || typeof prepared.ledger !== 'string' || !prepared.payload || typeof prepared.payload !== 'object') {
        throw new KrugerError('submit: malformed prepared event', { code: 'bad_prepared' });
      }
      const current = await getLedgerId();
      if (prepared.ledger !== current) halt('prepared event was bound to a different ledger id; refusing to sign');
      const key = await getKey();
      const entry = await signEntry(buildEntry({ id: prepared.id, ledger: current, actor: key.actor, ts: now(), type: prepared.type, payload: prepared.payload }), key);
      assertEntryLimits(entry);
      const body = JSON.stringify(entry);
      if (utf8(body).length > maxBodyBytes) throw new KrugerError(`entry is larger than maxBodyBytes (${maxBodyBytes})`, { code: 'entry_too_large' });
      const localHash = await entryHash(entry);
      const r = await request('POST', '/entries', body);
      if (r.status === 201 || (r.status >= 200 && r.status < 300)) {
        if (r.json && typeof r.json.entryHash === 'string' && r.json.entryHash !== localHash) {
          throw new KrugerError('server returned a different entryHash than the one signed', { status: r.status, code: 'entry_hash_mismatch' });
        }
        return { id: entry.id, entryHash: localHash };
      }
      if (r.status === 409) return { id: entry.id, entryHash: localHash, duplicate: true };
      if (r.status === 400 && r.serverCode === 'wrong_ledger') {
        await getLedgerId({ force: true }); // throws LedgerChangedError if the server's ledger really changed
        throw new KrugerError('server rejected the ledger id although it did not change', { status: 400, code: 'wrong_ledger' });
      }
      throw new KrugerError(`POST /entries rejected: HTTP ${r.status}${r.serverCode ? ` ${r.serverCode}` : ''}${r.serverMsg ? ` (${r.serverMsg})` : ''}`, {
        status: r.status, code: r.serverCode || 'rejected', retryable: false,
      });
    } catch (e) {
      if (e && typeof e === 'object') Object.defineProperty(e, 'prepared', { value: prepared, enumerable: false, configurable: true });
      throw e;
    }
  }

  /** record(type, data, { id?, encrypt?: { keyId, key } }) -> { id, entryHash } */
  async function record(type, data, opts = {}) {
    return submit(await prepare(type, data, opts));
  }

  return {
    record,
    prepare,
    submit,
    getLedgerId,
    getActor: async () => (await getKey()).actor,
  };
}
