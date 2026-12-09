// EXAMPLE ONLY -- copy-paste documentation, not part of the kruger-chain package API. It is never imported by anything here.
//
// Where it goes in the golfaura repo:   functions/_lib/audit.js
// Copy next to it:                      functions/_lib/kruger/kruger-client.js and functions/_lib/kruger/golfaura-events.js
//                                       (both files are plain ESM with no dependencies: Pages Functions bundle them as they are)
//
// Secrets and bindings (Cloudflare dashboard -> Pages project -> Settings -> Variables and Secrets; never commit them):
//   KRUGER_URL              plain variable   e.g. https://audit.example.com        (the kruger serve instance, behind TLS)
//   KRUGER_LEDGER_ID        plain variable   64 hex ledger id, pinned (from `kruger checkpoint`); the client refuses any other
//   KRUGER_SIGNING_KEY      SECRET           base64 PKCS#8 of the GolfAura service key (generateSigningKey().pkcs8Base64)
//   AUDIT_SALT              SECRET           >= 32 random chars; pseudoId = HMAC(AUDIT_SALT, userId). Losing it = cannot link users any more
//   AUDIT_KEK               SECRET           base64 of 32 random bytes; wraps the per-user keys at rest in KV
//   AUDIT_KV                KV namespace     holds wrapped per-user keys and the retry queue
//   KRUGER_ACCESS_CLIENT_ID / KRUGER_ACCESS_CLIENT_SECRET   optional Cloudflare Access service token in front of the server

import { importSigningKey, createClient, base64ToBytes, bytesToBase64, randomBytes } from './kruger/kruger-client.js';
import { createRecorder } from './kruger/golfaura-events.js';

const te = new TextEncoder();

/**
 * Per-user key store on Workers KV. Keys are wrapped with AES-256-GCM under AUDIT_KEK (AAD = pseudoId), so a KV dump alone is
 * useless and a wrapped key cannot be moved to another user.
 *
 * KNOWN WEAKNESS: KV is eventually consistent and has no compare-and-set. Two requests creating the first key for the same
 * user at the same moment, or a read in another region within ~60 s of the write, can mint two keys; events sealed under the
 * losing key are then unreadable. Mitigations: call keyStore.create(pseudoId) when the account is created (before any event),
 * or implement this interface on a Durable Object or D1 (single writer, transactional) instead. The interface is identical.
 */
export function kvKeyStore(kv, kekBase64) {
  const kekP = crypto.subtle.importKey('raw', base64ToBytes(kekBase64), { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
  const k = (pseudoId) => `ukey:${pseudoId}`;
  const wrap = async (key, pseudoId) => {
    const iv = randomBytes(12);
    const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: te.encode(pseudoId) }, await kekP, key));
    return bytesToBase64(new Uint8Array([...iv, ...ct]));
  };
  const unwrap = async (b64, pseudoId) => {
    const raw = base64ToBytes(b64);
    return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: raw.slice(0, 12), additionalData: te.encode(pseudoId) }, await kekP, raw.slice(12)));
  };
  return {
    async get(pseudoId) {
      const v = await kv.get(k(pseudoId));
      return v ? unwrap(v, pseudoId) : null;
    },
    async create(pseudoId) {
      const existing = await this.get(pseudoId);
      if (existing) return existing;
      const key = randomBytes(32);
      await kv.put(k(pseudoId), await wrap(key, pseudoId));
      return key;
    },
    async destroy(pseudoId) {
      await kv.delete(k(pseudoId)); // KV deletes propagate globally within about 60 s: the shred is not instantaneous
    },
  };
}

/** Retry queue on KV: holds PREPARED events (ciphertext only). Items expire after 7 days. */
export function kvQueue(kv, { prefix = 'auditq:', ttlSeconds = 7 * 24 * 3600, batch = 50 } = {}) {
  return {
    async push(item) {
      await kv.put(`${prefix}${Date.now()}:${item.id}`, JSON.stringify(item), { expirationTtl: ttlSeconds });
    },
    async drain() {
      const { keys } = await kv.list({ prefix, limit: batch });
      const items = [];
      for (const { name } of keys) {
        const v = await kv.get(name);
        await kv.delete(name); // drainQueue pushes an item back if it still cannot be delivered
        if (v) { try { items.push(JSON.parse(v)); } catch { /* corrupt item: dropped */ } }
      }
      return items;
    },
  };
}

let cached = null; // one client per isolate: it caches the ledger id

/** getAudit(env) -> recorder. Never throws; if the audit config is missing it returns null and callers skip auditing. */
export async function getAudit(env) {
  try {
    if (!cached) {
      cached = (async () => {
        const signingKey = await importSigningKey(env.KRUGER_SIGNING_KEY);
        const headers = env.KRUGER_ACCESS_CLIENT_ID
          ? { 'CF-Access-Client-Id': env.KRUGER_ACCESS_CLIENT_ID, 'CF-Access-Client-Secret': env.KRUGER_ACCESS_CLIENT_SECRET }
          : {};
        const client = createClient({ baseUrl: env.KRUGER_URL, signingKey, ledgerId: env.KRUGER_LEDGER_ID, retries: 2, timeoutMs: 4000, headers });
        return createRecorder({
          client,
          keyStore: kvKeyStore(env.AUDIT_KV, env.AUDIT_KEK),
          salt: env.AUDIT_SALT,
          queue: kvQueue(env.AUDIT_KV),
          onError: (e) => console.error('audit failed', e && e.name, e && e.code, e && e.status), // never log payloads, keys or e.prepared
        });
      })();
    }
    return await cached;
  } catch (e) {
    cached = null;
    console.error('audit unavailable', e && e.name);
    return null;
  }
}

let lastDrain = 0;
/** Pages Functions have no cron triggers. Call this from a busy endpoint: it drains the queue at most once a minute per isolate. */
export function maybeDrain(audit, ctx) {
  if (!audit || Date.now() - lastDrain < 60000) return;
  lastDrain = Date.now();
  if (ctx && ctx.waitUntil) ctx.waitUntil(audit.drain());
}
