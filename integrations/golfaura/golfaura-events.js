// golfaura-events.js -- strict, privacy-preserving event builders for the GolfAura audit ledger.
//
// Runs on Cloudflare Workers and Node (imports only ./kruger-client.js, which uses WebCrypto and fetch).
//
// Principles (read docs/GOLFAURA.md):
//  * Fail closed. Every event type has a closed field whitelist. Unknown fields, wrong types and anything that looks like
//    personal data or a secret make the builder THROW. Error messages name the field, never the value.
//  * Users are pseudonymous: pseudoId = HMAC-SHA256(secretSalt, userId). The raw user id and the email never enter an event.
//  * User-linked payloads are encrypted with a per-user random key (crypto-shredding). The key id is the pseudoId. Destroy
//    the key and the history becomes unreadable while the chain and its proofs stay valid. Only the deletion receipt
//    (account.deleted) is plaintext, and it holds nothing but pseudoId, schemaVersion and data categories.
//  * Audit logging must never break the product: see recordSafely.

import {
  hmacSha256Hex, sha256Hex, randomBytes, decryptEntryPayload, canonicalize,
} from './kruger-client.js';

export const SCHEMA_VERSION = 1;

export const PLANS = Object.freeze(['pro_monthly', 'pro_yearly']);
export const PLAN_STATES = Object.freeze(['free', ...PLANS]);
export const DATA_CATEGORIES = Object.freeze([
  'auth_link', 'billing_link', 'cloud_backup', 'coach_history', 'invite_redemptions', 'profile', 'swing_analyses', 'swing_videos', 'usage_counters',
]);

export class EventValidationError extends Error {
  constructor(message, { field = null, reason = 'invalid' } = {}) {
    super(message);
    this.name = 'EventValidationError';
    this.code = 'EVENT_INVALID';
    this.field = field;
    this.reason = reason;
  }
}

const HEX64 = /^[0-9a-f]{64}$/;
const bad = (field, reason, msg) => { throw new EventValidationError(`golfaura-events: ${field}: ${msg}`, { field, reason }); };

// ---------------------------------------------------------------------------------------------------------------------
// PII and secret guard. Deliberately over-broad: a false positive is a thrown error in development, a false negative is
// personal data in an append-only ledger.
// ---------------------------------------------------------------------------------------------------------------------

const EMAIL = /[^\s@]+@[^\s@]+/;
const SECRET_PREFIX = /(?<![A-Za-z0-9])(?:sk|rk|pk|whsec)_[A-Za-z0-9_]{3,}/i;
const OTHER_SECRETS = /(?<![A-Za-z0-9])(?:sk-[A-Za-z0-9_-]{8,}|AIza[0-9A-Za-z_-]{20,}|AKIA[0-9A-Z]{12,}|gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{16,}|xox[abprs]-[A-Za-z0-9-]{8,}|eyJ[A-Za-z0-9_-]{8,}\.|Bearer\s+\S{8,})|_secret_/;
const IPV4 = /(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])/;
const IPV6 = /(?<![A-Za-z0-9:])(?:[0-9a-f]{0,4}:){2,}[0-9a-f]{0,4}(?![A-Za-z0-9:])/i;
const PHONE = /(?<![A-Za-z0-9])\+?\(?\d[\d\s().-]{7,}\d(?![A-Za-z0-9])/g;
const CARD_RUN = /(?<!\d)(?:\d[ -]?){13,19}(?!\d)/g;
const LONG_DIGITS = /\d{13,}/;
const MEDIA_REF = /:\/\/|^(?:data|blob|file):|\.(?:mp4|mov|m4v|webm|avi|mkv|3gp|jpe?g|png|gif|webp|heic|heif|bmp|tiff?)(?![A-Za-z0-9])|[\\/]/i;
const OPAQUE_TOKEN = /[A-Za-z0-9_+=-]{32,}/;

function luhn(digits) {
  let sum = 0;
  let dbl = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = digits.charCodeAt(i) - 48;
    if (dbl) { d *= 2; if (d > 9) d -= 9; }
    sum += d;
    dbl = !dbl;
  }
  return sum % 10 === 0;
}

/** Returns a reason string if the text looks like personal data or a secret, else null. Never echoes the text. */
export function findPii(text, { lenient = false } = {}) {
  if (EMAIL.test(text)) return 'looks like an email address';
  if (SECRET_PREFIX.test(text) || OTHER_SECRETS.test(text)) return 'looks like an API key or secret (sk_, rk_, whsec_, token)';
  if (IPV4.test(text) || IPV6.test(text)) return 'looks like an IP address';
  if (MEDIA_REF.test(text)) return 'looks like a URL, file path or swing video/photo reference';
  if (!lenient) {
    for (const m of text.matchAll(CARD_RUN)) {
      const digits = m[0].replace(/\D/g, '');
      if (digits.length >= 13 && luhn(digits)) return 'looks like a payment card number';
    }
    if (LONG_DIGITS.test(text)) return 'contains a long numeric id (card number or raw provider user id)';
    for (const m of text.matchAll(PHONE)) {
      const digits = m[0].replace(/\D/g, '');
      if (digits.length >= 10 || (m[0].startsWith('+') && digits.length >= 8)) return 'looks like a phone number';
    }
    if (OPAQUE_TOKEN.test(text)) return 'looks like an opaque token, key or storage reference';
  }
  return null;
}

// ---------------------------------------------------------------------------------------------------------------------
// field kinds: each validates strictly and says whether the generic text scan applies
// ---------------------------------------------------------------------------------------------------------------------

const hex64 = { check: (v) => typeof v === 'string' && HEX64.test(v), hint: '64 lowercase hex chars', scan: 'skip' };
const oneOf = (list) => ({ check: (v) => typeof v === 'string' && list.includes(v), hint: `one of ${list.join(', ')}`, scan: 'full' });
const int = (min, max) => ({ check: (v) => Number.isSafeInteger(v) && v >= min && v <= max, hint: `integer ${min}..${max}`, scan: 'none' });
const bool = { check: (v) => typeof v === 'boolean', hint: 'boolean', scan: 'none' };
const re = (rx, hint, scan = 'full') => ({ check: (v) => typeof v === 'string' && rx.test(v), hint, scan });
const categories = {
  check: (v) => Array.isArray(v) && v.length > 0 && v.length <= DATA_CATEGORIES.length && v.every((c) => DATA_CATEGORIES.includes(c)) && new Set(v).size === v.length,
  hint: `non-empty unique list drawn from ${DATA_CATEGORIES.join(', ')}`,
  scan: 'none',
};

const K = {
  pseudoId: hex64,
  sha256: hex64,
  plan: oneOf(PLANS),
  planState: oneOf(PLAN_STATES),
  cents: int(0, 10_000_000),
  currency: re(/^[a-z]{3}$/, 'ISO 4217 code, lowercase'),
  stripeEventId: re(/^evt_[A-Za-z0-9_]{6,100}$/, 'Stripe event id (evt_...)', 'lenient'),
  feature: re(/^[a-z][a-z0-9_]{1,39}$/, 'identifier: [a-z][a-z0-9_]{1,39}'),
  docName: re(/^[A-Za-z][A-Za-z0-9 ._-]{0,63}$/, 'document name, letters digits space . _ -'),
  version: re(/^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$/, 'version label'),
  occurredAt: int(946684800, 4102444800),
};

const req = (kind) => ({ kind, required: true });
const opt = (kind) => ({ kind, required: false });

/** The closed catalogue. `encrypted`: payload is sealed with the user's key (keyId = pseudoId). */
export const EVENT_TYPES = Object.freeze({
  'billing.checkout_completed': {
    encrypted: true,
    fields: { pseudoId: req(K.pseudoId), stripeEventId: req(K.stripeEventId), plan: req(K.plan), amountCents: req(K.cents), currency: req(K.currency), occurredAt: opt(K.occurredAt) },
  },
  'billing.subscription_changed': {
    encrypted: true,
    fields: {
      pseudoId: req(K.pseudoId), stripeEventId: req(K.stripeEventId), fromPlan: req(K.planState), toPlan: req(K.planState),
      reason: req(oneOf(['upgrade', 'downgrade', 'renewal', 'interval_change', 'admin_grant', 'other'])),
      amountCents: opt(K.cents), currency: opt(K.currency), occurredAt: opt(K.occurredAt),
    },
  },
  'billing.subscription_canceled': {
    encrypted: true,
    fields: {
      pseudoId: req(K.pseudoId), stripeEventId: req(K.stripeEventId), plan: req(K.plan),
      effective: req(oneOf(['immediate', 'period_end'])),
      cancelReason: req(oneOf(['user_requested', 'payment_failed', 'dispute', 'admin', 'account_deleted', 'other'])),
      occurredAt: opt(K.occurredAt),
    },
  },
  'billing.payment_failed': {
    encrypted: true,
    fields: {
      pseudoId: req(K.pseudoId), stripeEventId: req(K.stripeEventId), plan: req(K.plan), amountCents: req(K.cents), currency: req(K.currency),
      attempt: req(int(1, 20)), willRetry: req(bool), occurredAt: opt(K.occurredAt),
    },
  },
  'account.deleted': {
    encrypted: false, // the deletion receipt is public by design: pseudoId, schemaVersion, categories and nothing else
    fields: { pseudoId: req(K.pseudoId), categories: req(categories) },
  },
  'ai.coach_run': {
    encrypted: true,
    fields: {
      pseudoId: req(K.pseudoId), feature: req(K.feature), plan: req(K.planState), outcome: req(oneOf(['ok', 'refunded', 'denied'])),
      reason: opt(oneOf(['limit_reached', 'upstream_error', 'user_cancelled', 'plan_required'])), occurredAt: opt(K.occurredAt),
    },
  },
  'terms.accepted': {
    encrypted: true,
    fields: { pseudoId: req(K.pseudoId), document: req(K.docName), version: req(K.version), textSha256: req(K.sha256), occurredAt: opt(K.occurredAt) },
  },
  'code.redeemed': {
    encrypted: true,
    fields: { pseudoId: req(K.pseudoId), codeSha256: req(K.sha256), codeKind: req(oneOf(['invite', 'beta'])), occurredAt: opt(K.occurredAt) },
  },
});

const hasOwn = (o, k) => Object.prototype.hasOwnProperty.call(o, k);

function scanValue(field, kind, value) {
  const walkStrings = Array.isArray(value) ? value : [value];
  for (const s of walkStrings) {
    if (typeof s !== 'string' || kind.scan === 'none' || kind.scan === 'skip') continue;
    const why = findPii(s, { lenient: kind.scan === 'lenient' });
    if (why) bad(field, 'pii', `value ${why}`);
  }
}

/**
 * Validates `input` against the whitelist for `type` and returns { type, data, encrypted } where data starts with schemaVersion.
 * Throws EventValidationError for: unknown type, unknown/missing field, wrong value, PII or secret lookalikes, or (via
 * opts.forbid) a string containing one of the given raw values (pass the raw user id and email: they must never appear).
 */
export function buildEvent(type, input, opts = {}) {
  if (typeof type !== 'string' || !hasOwn(EVENT_TYPES, type)) bad('type', 'unknown_type', 'unknown event type');
  const def = EVENT_TYPES[type];
  if (!input || typeof input !== 'object' || Array.isArray(input) || ![Object.prototype, null].includes(Object.getPrototypeOf(input))) bad('input', 'shape', 'fields must be a plain object');
  const keys = Object.keys(input);
  for (const k of keys) if (!hasOwn(def.fields, k)) bad(k, 'extra_field', `field is not allowed in ${type}`);
  const data = { schemaVersion: SCHEMA_VERSION };
  for (const [name, spec] of Object.entries(def.fields)) {
    const v = hasOwn(input, name) ? input[name] : undefined;
    if (v === undefined) {
      if (spec.required) bad(name, 'missing', `required for ${type}`);
      continue;
    }
    if (!spec.kind.check(v)) bad(name, 'invalid_value', `must be ${spec.kind.hint}`);
    scanValue(name, spec.kind, v);
    data[name] = Array.isArray(v) ? [...v].sort() : v;
  }
  const forbid = (opts.forbid || []).filter((f) => typeof f === 'string' && f.length > 0);
  if (forbid.length) {
    for (const [name, v] of Object.entries(data)) {
      for (const s of Array.isArray(v) ? v : [v]) {
        if (typeof s !== 'string') continue;
        for (const f of forbid) {
          if (s === f || (f.length >= 6 && s.toLowerCase().includes(f.toLowerCase()))) bad(name, 'raw_identifier', 'value contains a raw user identifier');
        }
      }
    }
  }
  canonicalize(data); // anything the ledger would reject fails here, before any network or key work
  return { type, data, encrypted: def.encrypted };
}

/** Per-type builders (same validation as buildEvent). Each takes the whitelisted fields including pseudoId. */
export const builders = Object.freeze(Object.fromEntries(Object.keys(EVENT_TYPES).map((t) => [t, (input, opts) => buildEvent(t, input, opts)])));
export const buildCheckoutCompleted = builders['billing.checkout_completed'];
export const buildSubscriptionChanged = builders['billing.subscription_changed'];
export const buildSubscriptionCanceled = builders['billing.subscription_canceled'];
export const buildPaymentFailed = builders['billing.payment_failed'];
export const buildAccountDeleted = builders['account.deleted'];
export const buildCoachRun = builders['ai.coach_run'];
export const buildTermsAccepted = builders['terms.accepted'];
export const buildCodeRedeemed = builders['code.redeemed'];

// ---------------------------------------------------------------------------------------------------------------------
// pseudonyms, hashes, stable ids
// ---------------------------------------------------------------------------------------------------------------------

function checkSalt(salt) {
  const ok = (typeof salt === 'string' && salt.length >= 32) || (salt instanceof Uint8Array && salt.length >= 32);
  if (!ok) throw new TypeError('golfaura-events: salt must be a secret of at least 32 chars/bytes (keep it in a Cloudflare secret)');
}

/** pseudoId = HMAC-SHA256(secretSalt, userId), 64 hex. Anyone holding the salt can recompute it from a user id: keep it secret. */
export async function pseudonymize(salt, userId) {
  checkSalt(salt);
  if (typeof userId !== 'string' || userId.length === 0 || userId.length > 512) throw new TypeError('golfaura-events: userId must be a non-empty string');
  return hmacSha256Hex(salt, userId);
}

/** sha256 hex of a text: use for terms text and for redeemed codes. The text itself is never stored. */
export async function hashText(text) {
  if (typeof text !== 'string' || text.length === 0) throw new TypeError('hashText: non-empty string required');
  return sha256Hex(text);
}

/**
 * A stable entry id for one logical event, so a redelivered Stripe webhook or a retried request maps to the SAME ledger entry
 * (the ledger rejects a repeated id with 409 and the client counts that as success). `parts` are strings such as a Stripe event
 * id or a run id. They are HMACed with the salt, so the id leaks neither the parts nor the user.
 */
export async function deterministicEntryId(salt, type, ...parts) {
  checkSalt(salt);
  if (parts.length === 0 || parts.some((p) => typeof p !== 'string' || p.length === 0)) throw new TypeError('deterministicEntryId: pass one or more non-empty strings');
  return `ga1:${await hmacSha256Hex(salt, `entry-id\0${type}\0${parts.join('\0')}`)}`;
}

// ---------------------------------------------------------------------------------------------------------------------
// key stores (the caller supplies one; see docs/GOLFAURA.md for a Workers KV / D1 implementation)
// ---------------------------------------------------------------------------------------------------------------------
//   keyStore = {
//     get(pseudoId)     -> Uint8Array(32) | null
//     create(pseudoId)  -> Uint8Array(32)   returns the existing key if there is one (idempotent), else makes a random one
//     destroy(pseudoId) -> void             must make the key unrecoverable (delete the record, do not just flag it)
//   }

/** In-memory key store for tests and local development only. */
export function memoryKeyStore() {
  const keys = new Map();
  return {
    async get(pseudoId) { const k = keys.get(pseudoId); return k ? new Uint8Array(k) : null; },
    async create(pseudoId) {
      if (!keys.has(pseudoId)) keys.set(pseudoId, randomBytes(32));
      return new Uint8Array(keys.get(pseudoId));
    },
    async destroy(pseudoId) { const k = keys.get(pseudoId); if (k) k.fill(0); keys.delete(pseudoId); },
    _size: () => keys.size,
  };
}

/** In-memory queue for tests; production: see the KV queue in docs/GOLFAURA.md. */
export function memoryQueue() {
  let items = [];
  return {
    async push(item) { items.push(item); },
    async drain() { const out = items; items = []; return out; },
    _size: () => items.length,
  };
}

function checkKeyStore(keyStore) {
  if (!keyStore || typeof keyStore.get !== 'function' || typeof keyStore.create !== 'function' || typeof keyStore.destroy !== 'function') {
    throw new TypeError('golfaura-events: keyStore must implement get, create and destroy');
  }
}

// ---------------------------------------------------------------------------------------------------------------------
// recording
// ---------------------------------------------------------------------------------------------------------------------

/**
 * Validates, pseudonymizes, encrypts (when the type is user-linked) and PREPARES an event with client.prepare. Nothing is sent.
 * fields: the whitelisted fields WITHOUT pseudoId (it is derived from userId here). Returns the prepared event, which is safe
 * to keep in a retry queue (ciphertext only, except account.deleted which is public by design).
 */
export async function prepareEvent({ client, keyStore, salt, type, userId, fields = {}, id, now = Date.now }) {
  checkKeyStore(keyStore);
  if (fields && typeof fields === 'object' && ('pseudoId' in fields || 'userId' in fields || 'email' in fields)) {
    throw new EventValidationError('golfaura-events: pass userId separately; pseudoId, userId and email are not event fields', { field: 'pseudoId', reason: 'extra_field' });
  }
  const pseudoId = await pseudonymize(salt, userId);
  const def = EVENT_TYPES[type];
  const withTime = def && hasOwn(def.fields, 'occurredAt') && !(fields && fields.occurredAt !== undefined)
    ? { occurredAt: Math.floor(now() / 1000) } : {};
  const ev = buildEvent(type, { ...withTime, ...fields, pseudoId }, { forbid: [userId] });
  if (!ev.encrypted) return client.prepare(type, ev.data, { id });
  const key = (await keyStore.get(pseudoId)) || (await keyStore.create(pseudoId));
  if (!(key instanceof Uint8Array) || key.length !== 32) throw new TypeError('golfaura-events: keyStore returned an invalid key');
  return client.prepare(type, ev.data, { id, encrypt: { keyId: pseudoId, key } });
}

/** prepareEvent + client.submit. Throws on failure; use recordSafely in request handlers. */
export async function recordEvent(args) {
  return args.client.submit(await prepareEvent(args));
}

/**
 * Audit logging must NEVER block or fail a user-facing request. recordSafely(ctx, fn, { onError, queue }):
 *  - ctx: the Pages Functions context (or anything with waitUntil). With waitUntil the work continues after the response.
 *  - fn: async () => ... the audit work (e.g. () => recorder.record(...)).
 *  - onError(err): your reporter (console.error of err.name/err.code only, a metric, ...). Must not log payloads. It may itself throw: that is swallowed.
 *  - queue: optional { push(item), drain() }. If fn fails with a retryable client error that carries a prepared event, the event is pushed
 *    to the queue (it holds ciphertext only) for drainQueue to retry later.
 * Never throws and never rejects. Returns a promise of { ok, result? , error? } that callers need not await.
 */
export function recordSafely(ctx, fn, { onError, queue } = {}) {
  const report = (err) => { try { if (typeof onError === 'function') onError(err); } catch { /* the reporter must not break the request either */ } };
  const work = (async () => {
    try {
      return { ok: true, result: await fn() };
    } catch (error) {
      if (queue && error && error.retryable !== false && error.prepared) {
        try { await queue.push(error.prepared); } catch (qe) { report(qe); }
      }
      report(error);
      return { ok: false, error };
    }
  })();
  try {
    if (ctx && typeof ctx.waitUntil === 'function') ctx.waitUntil(work);
  } catch (e) {
    report(e);
  }
  return work;
}

/**
 * Retries queued events: re-signs each with the current time (the event time is inside the payload as occurredAt) and submits.
 * Retryable failures go back on the queue, permanent ones are reported through onError and dropped. Never throws.
 */
export async function drainQueue({ queue, client, onError, max = 100 }) {
  const report = (err) => { try { if (typeof onError === 'function') onError(err); } catch { /* ignore */ } };
  const out = { submitted: 0, requeued: 0, dropped: 0 };
  let items = [];
  try { items = await queue.drain(); } catch (e) { report(e); return out; }
  for (let i = 0; i < items.length; i++) {
    const item = items[i];
    if (i >= max) { try { await queue.push(item); out.requeued++; } catch (e) { report(e); } continue; }
    try {
      await client.submit(item);
      out.submitted++;
    } catch (e) {
      if (e && e.retryable !== false) {
        try { await queue.push(item); out.requeued++; } catch (qe) { report(qe); }
      } else {
        out.dropped++;
        report(e);
      }
    }
  }
  return out;
}

// ---------------------------------------------------------------------------------------------------------------------
// crypto-shredding
// ---------------------------------------------------------------------------------------------------------------------

/**
 * Records the UNENCRYPTED deletion receipt, then destroys the user's key. Order matters: a receipt is a statement that the
 * deletion happened, and it must be durably accepted by the ledger before the key (the only way to read the history) is
 * destroyed. If the receipt cannot be recorded this throws and the key is kept so the caller can retry the whole deletion;
 * pass destroyOnReceiptFailure: true to destroy the key anyway (the error is still thrown after destruction).
 *
 * userId + salt (or a precomputed pseudoId). categories: the data categories the caller really deleted (required, truthful).
 * Receipt content: { schemaVersion, pseudoId, categories } and nothing else. Returns { pseudoId, receipt: { id, entryHash }, keyDestroyed }.
 */
export async function shredUser({ userId, salt, pseudoId, keyStore, client, categories, receiptId, destroyOnReceiptFailure = false }) {
  checkKeyStore(keyStore);
  const pid = pseudoId !== undefined ? pseudoId : await pseudonymize(salt, userId);
  const ev = buildEvent('account.deleted', { pseudoId: pid, categories }, { forbid: userId ? [userId] : [] });
  let receipt;
  try {
    receipt = await client.record(ev.type, ev.data, { id: receiptId });
  } catch (e) {
    if (destroyOnReceiptFailure) await keyStore.destroy(pid);
    throw e;
  }
  await keyStore.destroy(pid);
  if ((await keyStore.get(pid)) !== null) throw new Error('golfaura-events: key still present after destroy(); the keyStore did not delete it');
  return { pseudoId: pid, receipt, keyDestroyed: true };
}

/**
 * Reads one ledger entry. Plain entries (the deletion receipt) are returned as they are. Encrypted entries are decrypted with the
 * user's key, which the entry names (keyId = pseudoId). When the key is gone the result is { redacted: true, reason, id, type, ts }:
 * the ledger entry is still there and still verifies, only its content is permanently unreadable.
 * `entry` must come from a ledger you already verified (this function does not check the signature).
 */
export async function readEvent(entry, keyStore) {
  checkKeyStore(keyStore);
  if (!entry || typeof entry !== 'object' || !entry.payload) throw new TypeError('readEvent: entry with payload required');
  const meta = { id: entry.id, type: entry.type, ts: entry.ts };
  if (entry.payload.enc === false) return { redacted: false, encrypted: false, ...meta, data: entry.payload.data };
  const keyId = entry.payload.keyId;
  if (typeof keyId !== 'string' || !HEX64.test(keyId)) return { redacted: true, reason: 'no_user_key', ...meta };
  const key = await keyStore.get(keyId);
  if (!key) return { redacted: true, reason: 'key_destroyed', ...meta };
  try {
    return { redacted: false, encrypted: true, ...meta, data: await decryptEntryPayload(entry, key) };
  } catch {
    return { redacted: true, reason: 'undecryptable', ...meta }; // wrong key (e.g. the user re-registered after deletion) or tampered entry
  }
}

/**
 * Convenience wrapper that binds client, keyStore and salt once (create it per request or per isolate).
 *   const audit = createRecorder({ client, keyStore, salt, queue, onError });
 *   audit.recordSafely(ctx, 'ai.coach_run', userId, { feature, plan, outcome }, { id });
 */
export function createRecorder({ client, keyStore, salt, queue, onError, now = Date.now }) {
  checkKeyStore(keyStore);
  checkSalt(salt);
  return {
    pseudonymize: (userId) => pseudonymize(salt, userId),
    entryId: (type, ...parts) => deterministicEntryId(salt, type, ...parts),
    prepare: (type, userId, fields, opts = {}) => prepareEvent({ client, keyStore, salt, type, userId, fields, id: opts.id, now }),
    record: (type, userId, fields, opts = {}) => recordEvent({ client, keyStore, salt, type, userId, fields, id: opts.id, now }),
    recordSafely: (ctx, type, userId, fields, opts = {}) => recordSafely(
      ctx,
      async () => {
        const prepared = await prepareEvent({ client, keyStore, salt, type, userId, fields, id: opts.id, now });
        return client.submit(prepared); // submit errors carry .prepared for the queue
      },
      { onError, queue },
    ),
    shredUser: (args) => shredUser({ ...args, salt, keyStore, client }),
    readEvent: (entry) => readEvent(entry, keyStore),
    drain: () => drainQueue({ queue, client, onError }),
  };
}
