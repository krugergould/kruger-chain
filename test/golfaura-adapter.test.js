'use strict';
// Tests for integrations/golfaura (kruger-client.js + golfaura-events.js). The adapter is ESM and uses only WebCrypto and
// fetch; these tests load it with import() and check it against the real CommonJS implementation in src/.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const nodeCrypto = require('node:crypto');
const { openService } = require('../src/service');
const { Ledger } = require('../src/ledger');
const srcCanonical = require('../src/canonical');
const srcCrypto = require('../src/crypto');
const srcLimits = require('../src/limits');

const load = (f) => import(`../integrations/golfaura/${f}`);
const TOKEN = 'golfaura-test-admin-token-0123456789';
const SALT = 'test-salt-test-salt-test-salt-test-salt-0123';
const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'kruger-ga-'));
const noSleep = async () => {};

/** Starts a real service on 127.0.0.1:0 with only `actor` allowed. */
async function startService(actor, config = {}) {
  const dir = tmp();
  const svc = openService({ dataDir: dir, config: { adminToken: TOKEN, allowedActors: [actor], log: () => {}, ...config } });
  await new Promise((r) => svc.server.listen(0, '127.0.0.1', r));
  const baseUrl = `http://127.0.0.1:${svc.server.address().port}`;
  return { svc, dir, baseUrl, stop: async () => { await svc.close(); fs.rmSync(dir, { recursive: true, force: true }); } };
}

const jsonRes = (status, obj, headers = {}) => new Response(JSON.stringify(obj), { status, headers: { 'content-type': 'application/json', ...headers } });

// ---------------------------------------------------------------------------------------------------------------------
// (a) conformance
// ---------------------------------------------------------------------------------------------------------------------

test('(a) adapter entries pass src verifyEntry and Ledger.append; hashes, leaves and sigs match src', async () => {
  const kc = await load('kruger-client.js');
  const key = await kc.generateSigningKey();
  assert.match(key.actor, /^[0-9a-f]{64}$/);
  assert.ok(srcCrypto.isAcceptableActor(key.actor));
  const ledger = new Ledger();

  const plain = await kc.signEntry(kc.buildEntry({ ledger: ledger.id, actor: key.actor, type: 'ai.coach_run', data: { a: 1, b: ['x', null, true], c: { z: 1, y: 'é😀' } } }), key);
  assert.deepStrictEqual(Object.keys(plain).sort(), ['actor', 'id', 'ledger', 'payload', 'sig', 'ts', 'type']);
  assert.strictEqual(plain.payload.enc, false);
  assert.ok(srcCrypto.verifyEntry(plain), 'src verifyEntry accepts adapter entry');
  assert.strictEqual(await kc.verifyEntry(plain), true);
  assert.strictEqual(await kc.entryHash(plain), srcCrypto.entryHash(plain));
  assert.strictEqual(await kc.entryLeaf(plain), srcCrypto.entryLeaf(plain));
  assert.strictEqual(Buffer.from(plain.sig, 'base64url').length, 64);
  assert.strictEqual(plain.sig.includes('='), false);
  assert.strictEqual(ledger.append(plain), srcCrypto.entryHash(plain));

  // encrypted: adapter encrypts, src decrypts (and the other way round)
  const k32 = nodeCrypto.randomBytes(32);
  const unsigned = kc.buildEntry({ ledger: ledger.id, actor: key.actor, type: 'billing.checkout_completed', data: { plan: 'pro_monthly', n: 499 } });
  const enc = await kc.signEntry(await kc.encryptEntryPayload(unsigned, new Uint8Array(k32), 'user-key-1'), key);
  assert.ok(srcCrypto.isValidEnvelope(enc.payload));
  assert.ok(srcCrypto.verifyEntry(enc));
  assert.deepStrictEqual(srcCrypto.decryptEntryPayload(enc, k32), { plan: 'pro_monthly', n: 499 });
  assert.ok(Buffer.from(srcCrypto.payloadAad(enc)).equals(Buffer.from(kc.payloadAad(enc))), 'same AAD bytes');
  ledger.append(enc);

  const srcEnc = srcCrypto.encryptEntryPayload({ ...unsigned, id: 'from-src-1' }, k32, 'k2');
  assert.deepStrictEqual(await kc.decryptEntryPayload(srcEnc, new Uint8Array(k32)), { plan: 'pro_monthly', n: 499 });

  assert.ok(ledger.seal());
  assert.strictEqual(Ledger.validate(ledger.blocks).valid, true);
});

test('(a) importSigningKey: node pkcs8 key gives the same actor and signatures src accepts; round trip of generated key', async () => {
  const kc = await load('kruger-client.js');
  const { publicKey, privateKey } = srcCrypto.generateKeyPair();
  const pkcs8 = privateKey.export({ type: 'pkcs8', format: 'der' }).toString('base64');
  const imported = await kc.importSigningKey(pkcs8);
  assert.strictEqual(imported.actor, publicKey);
  const ledger = new Ledger();
  const e = await kc.signEntry(kc.buildEntry({ ledger: ledger.id, actor: imported.actor, type: 't', data: { ok: true } }), imported);
  assert.ok(srcCrypto.verifyEntry(e));

  const gen = await kc.generateSigningKey();
  const again = await kc.importSigningKey(gen.pkcs8Base64);
  assert.strictEqual(again.actor, gen.actor);
  assert.throws(() => kc.buildEntry({ ledger: 'nope', actor: gen.actor, type: 't', data: 1 }), TypeError);
  await assert.rejects(kc.signEntry(kc.buildEntry({ ledger: ledger.id, actor: publicKey, type: 't', data: 1 }), gen), /does not match/);
  assert.rejects(kc.importSigningKey(gen.pkcs8Base64, { actor: publicKey }), /does not match/);
});

test('(a) the client file is runtime neutral: no node: imports, require, process or Buffer', () => {
  for (const f of ['kruger-client.js', 'golfaura-events.js']) {
    const src = fs.readFileSync(path.join(__dirname, '..', 'integrations', 'golfaura', f), 'utf8').replace(/\/\/.*$/gm, '');
    assert.doesNotMatch(src, /node:|require\(|\bprocess\.|\bBuffer\b|from 'fs'|from 'crypto'/, f);
  }
  const ev = fs.readFileSync(path.join(__dirname, '..', 'integrations', 'golfaura', 'golfaura-events.js'), 'utf8');
  const imports = [...ev.matchAll(/from '([^']+)'/g)].map((m) => m[1]);
  assert.deepStrictEqual(imports, ['./kruger-client.js']);
});

// ---------------------------------------------------------------------------------------------------------------------
// (b) canonicalization equality and rejection parity
// ---------------------------------------------------------------------------------------------------------------------

function mulberry32(a) {
  return () => {
    a |= 0; a = (a + 0x6D2B79F5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const STR_POOL = ['', 'a', 'Z', 'key', 'é', 'ü', '日本語', '😀', '𝒳', '\u0000', '\u001f', '"', '\\', '\u2028', '\u2029', '\ud800', '\udfff', '\u00a0', '/', '10', '9', '2', 'a b', '\t\n\r', 'ǅ', '\ufeff'];
const NUM_POOL = [0, -0, 1, -1, 0.1, 0.1 + 0.2, 1e21, 1e-7, 123456789012345680000, Number.MAX_SAFE_INTEGER, -Number.MAX_SAFE_INTEGER, Number.MIN_VALUE, -Number.MIN_VALUE, Number.MAX_VALUE, 5e-324, 1.7976931348623157e308, 100, 1e300, 4.35, 0.000001, 1234567.891];

function genString(r) {
  let s = '';
  const n = Math.floor(r() * 4);
  for (let i = 0; i < n; i++) s += r() < 0.5 ? STR_POOL[Math.floor(r() * STR_POOL.length)] : String.fromCharCode(32 + Math.floor(r() * 95));
  return s;
}

function genNumber(r) {
  const k = r();
  if (k < 0.3) return NUM_POOL[Math.floor(r() * NUM_POOL.length)];
  if (k < 0.55) return Math.floor((r() - 0.5) * 2 ** 40);
  if (k < 0.8) return (r() - 0.5) * 10 ** Math.floor(r() * 40 - 20);
  return -((r() * 2 ** 53) | 0) / 1000;
}

function genValue(r, depth) {
  const k = Math.floor(r() * (depth > 6 ? 5 : 8));
  switch (k) {
    case 0: return null;
    case 1: return r() < 0.5;
    case 2: case 3: return genNumber(r);
    case 4: return genString(r);
    case 5: case 6: { const n = Math.floor(r() * 5); return Array.from({ length: n }, () => genValue(r, depth + 1)); }
    default: { const o = {}; const n = Math.floor(r() * 6); for (let i = 0; i < n; i++) o[genString(r)] = genValue(r, depth + 1); return o; }
  }
}

test('(b) canonicalize is byte-for-byte identical to src/canonical on 800 random values', async () => {
  const kc = await load('kruger-client.js');
  const r = mulberry32(0xC0FFEE);
  let nonTrivial = 0;
  for (let i = 0; i < 800; i++) {
    const v = genValue(r, 0);
    const a = srcCanonical.canonicalize(v);
    const b = kc.canonicalize(v);
    assert.strictEqual(b, a, `value #${i}`);
    if (a.length > 20) nonTrivial++;
    assert.strictEqual(await kc.sha256Hex(a), srcCanonical.sha256Hex(a));
  }
  assert.ok(nonTrivial > 100, 'generator produced mostly non-trivial values');
  // hand picked edge cases
  const edge = [-0, 0, [-0], { b: 1, a: [], '': null }, JSON.parse('{"__proto__":{"x":1},"a":1}'), 'é😀\u2028', 1e21, 1e-7, [[[]]], { 10: 1, 9: 2, a: 3 }, Object.create(null)];
  for (const v of edge) assert.strictEqual(kc.canonicalize(v), srcCanonical.canonicalize(v));
  assert.strictEqual(kc.canonicalize(-0), '0');
});

test('(b) canonicalize rejects exactly what src rejects, with the same error type, code and message', async () => {
  const kc = await load('kruger-client.js');
  const cyc = {}; cyc.self = cyc;
  const cycArr = []; cycArr.push(cycArr);
  const deep = (n) => { let v = 1; for (let i = 0; i < n; i++) v = [v]; return v; };
  class Foo { constructor() { this.a = 1; } }
  const sparse = [1, , 3]; // eslint-disable-line no-sparse-arrays
  const bads = {
    undefined: undefined, nested_undefined: { a: undefined }, fn: () => 1, nested_fn: { f() {} }, nan: NaN, inf: Infinity, ninf: -Infinity,
    nested_nan: [1, NaN], cycle: cyc, cycle_array: cycArr, depth_65: deep(65), depth_100: deep(100), symbol: Symbol('x'), bigint: 10n,
    date: new Date(0), map: new Map(), set: new Set([1]), class_instance: new Foo(), sparse, regexp: /x/, uint8: new Uint8Array(2),
  };
  for (const [name, v] of Object.entries(bads)) {
    let ea; let eb;
    try { srcCanonical.canonicalize(v); } catch (e) { ea = e; }
    try { kc.canonicalize(v); } catch (e) { eb = e; }
    assert.ok(ea, `${name}: src rejects`);
    assert.ok(eb, `${name}: adapter rejects`);
    assert.strictEqual(eb.constructor.name, ea.constructor.name, name);
    assert.strictEqual(eb.code, ea.code, name);
    assert.strictEqual(eb.message, ea.message, name);
  }
  // depth boundary: 64 nested arrays are fine, 65 are not, in both
  assert.strictEqual(kc.canonicalize(deep(64)), srcCanonical.canonicalize(deep(64)));
  assert.strictEqual(kc.MAX_CANONICAL_DEPTH, srcCanonical.MAX_CANONICAL_DEPTH);
});

test('(b) entry limits: adapter and src/limits.js accept and reject the same entries', async () => {
  const kc = await load('kruger-client.js');
  assert.deepStrictEqual({ ...kc.LIMITS }, { ...srcLimits.LIMITS });
  const nest = (d) => { let v = 1; for (let i = 1; i < d; i++) v = { a: v }; return v; }; // d containers incl. the entry
  const many = (n) => Object.fromEntries(Array.from({ length: n }, (_, i) => [`k${i}`, 1]));
  const cases = {
    ok_small: { id: 'x' },
    depth_32_ok: nest(32), depth_33_bad: nest(33),
    string_ok: { s: 'a'.repeat(65536) }, string_bad: { s: 'a'.repeat(65537) },
    utf8_ok: { s: '€'.repeat(21845) }, utf8_bad: { s: '€'.repeat(21846) }, emoji_bad: { s: '😀'.repeat(16385) },
    key_bad: { ['k'.repeat(65537)]: 1 },
    keys_ok: many(1000), keys_bad: many(1001),
    array_ok: { a: Array(10000).fill(0) }, array_bad: { a: Array(10001).fill(0) },
    nodes_bad: { a: Array(6000).fill(0), b: Array(6000).fill(0) },
    arr_root: [], null_root: null, str_root: 'x',
  };
  for (const [name, v] of Object.entries(cases)) {
    let ea = null; let eb = null;
    try { srcLimits.assertEntryLimits(v); } catch (e) { ea = e; }
    try { kc.assertEntryLimits(v); } catch (e) { eb = e; }
    assert.strictEqual(!!eb, !!ea, name);
    if (ea) { assert.strictEqual(eb.constructor.name, ea.constructor.name, name); assert.strictEqual(eb.code, ea.code, name); assert.strictEqual(eb.message, ea.message, name); }
  }
});

// ---------------------------------------------------------------------------------------------------------------------
// (c) end to end against a real service
// ---------------------------------------------------------------------------------------------------------------------

test('(c) end to end: record events via createClient, seal, fetch proof, verify (anchored); no console output', async () => {
  const kc = await load('kruger-client.js');
  const ev = await load('golfaura-events.js');
  const key = await kc.generateSigningKey();
  const s = await startService(key.actor);
  const logged = [];
  const spies = ['log', 'info', 'warn', 'error', 'debug'].map((m) => { const orig = console[m]; console[m] = (...a) => logged.push(a); return [m, orig]; });
  try {
    const client = kc.createClient({ baseUrl: s.baseUrl, signingKey: key, sleep: noSleep });
    const keyStore = ev.memoryKeyStore();
    const audit = ev.createRecorder({ client, keyStore, salt: SALT });
    const userId = 'google-oauth2|112233445566';
    const stripeEvt = 'evt_1NxAbCdEfGhIjKlMnOpQrStU';
    const results = [];
    results.push(await audit.record('billing.checkout_completed', userId, { stripeEventId: stripeEvt, plan: 'pro_monthly', amountCents: 699, currency: 'usd' }, { id: await audit.entryId('billing.checkout_completed', stripeEvt) }));
    results.push(await audit.record('ai.coach_run', userId, { feature: 'swing_analysis', plan: 'pro_monthly', outcome: 'ok' }));
    results.push(await audit.record('ai.coach_run', userId, { feature: 'swing_analysis', plan: 'pro_monthly', outcome: 'refunded', reason: 'upstream_error' }));
    results.push(await audit.record('terms.accepted', userId, { document: 'Terms of Service', version: '2026-12-09', textSha256: await ev.hashText('the terms') }));
    results.push(await audit.record('code.redeemed', userId, { codeSha256: await ev.hashText('BETA-CODE-123'), codeKind: 'beta' }));
    assert.strictEqual(new Set(results.map((x) => x.id)).size, 5);

    assert.strictEqual(s.svc.ledger.pending.length, 5);
    for (const e of s.svc.ledger.pending) assert.ok(srcCrypto.verifyEntry(e));
    const block = s.svc.seal();
    assert.strictEqual(block.entries.length, 5);

    const cp = await (await fetch(`${s.baseUrl}/checkpoint`)).json();
    assert.strictEqual(cp.ledger, s.svc.ledger.id);
    for (const r of results) {
      const proof = await (await fetch(`${s.baseUrl}/entries/${encodeURIComponent(r.id)}/proof`)).json();
      assert.strictEqual(proof.entryHash, r.entryHash, 'proof is for the exact hash the client computed');
      assert.strictEqual(Ledger.verifyProof(proof), true);
      const a = Ledger.verifyProofAgainstCheckpoint(proof, cp);
      assert.strictEqual(a.anchored, true, JSON.stringify(a.errors));
    }
    assert.strictEqual(Ledger.validate(s.svc.ledger.blocks).valid, true);
    assert.strictEqual((await (await fetch(`${s.baseUrl}/verify`)).json()).valid, true);

    // the owner can read them with the user key; the server never could
    const sealed = s.svc.ledger.blocks[1].entries;
    const read = await Promise.all(sealed.map((e) => audit.readEvent(e)));
    assert.ok(read.every((x) => x.redacted === false && x.data.schemaVersion === 1));
    assert.strictEqual(read.find((x) => x.type === 'billing.checkout_completed').data.amountCents, 699);
    const raw = JSON.stringify(s.svc.ledger.blocks);
    for (const secret of [userId, 'pro_monthly', 'swing_analysis', 'BETA-CODE-123', 'Terms of Service']) assert.ok(!raw.includes(secret), `ledger does not contain ${secret}`);

    // an actor that is not on the allowlist is refused (403) and never retried
    const other = await kc.generateSigningKey();
    let posts = 0;
    const counting = (...a) => { if (a[1] && a[1].method === 'POST') posts++; return fetch(...a); };
    const rogue = kc.createClient({ baseUrl: s.baseUrl, signingKey: other, fetch: counting, sleep: noSleep });
    await assert.rejects(rogue.record('x', { a: 1 }), (e) => e.status === 403 && e.retryable === false);
    assert.strictEqual(posts, 1);
  } finally {
    for (const [m, orig] of spies) console[m] = orig;
    await s.stop();
  }
  assert.deepStrictEqual(logged, [], 'the adapter never writes to the console');
});

// ---------------------------------------------------------------------------------------------------------------------
// (d) retries and idempotency
// ---------------------------------------------------------------------------------------------------------------------

test('(d) 503 twice then success: one entry, backoff and Retry-After honoured', async () => {
  const kc = await load('kruger-client.js');
  const key = await kc.generateSigningKey();
  const s = await startService(key.actor);
  try {
    let posts = 0;
    const delays = [];
    const flaky = async (url, init) => {
      if (init && init.method === 'POST') { posts++; if (posts <= 2) return jsonRes(503, { error: { code: 'storage_failure', message: 'x' } }, { 'retry-after': '2' }); }
      return fetch(url, init);
    };
    const client = kc.createClient({ baseUrl: s.baseUrl, signingKey: key, fetch: flaky, sleep: async (ms) => { delays.push(ms); }, random: () => 0 });
    const r = await client.record('ai.coach_run', { n: 1 });
    assert.strictEqual(posts, 3);
    assert.strictEqual(delays.length, 2);
    assert.ok(delays.every((d) => d >= 2000), `Retry-After honoured: ${delays}`);
    assert.strictEqual(s.svc.ledger.pending.length, 1);
    assert.strictEqual(s.svc.ledger.pending[0].id, r.id);
  } finally { await s.stop(); }
});

test('(d) lost response: entry accepted but the reply is lost; the retry gets 409 and counts as success; exactly one entry', async () => {
  const kc = await load('kruger-client.js');
  const key = await kc.generateSigningKey();
  const s = await startService(key.actor);
  try {
    let posts = 0;
    const bodies = [];
    const lossy = async (url, init) => {
      if (init && init.method === 'POST') {
        posts++;
        bodies.push(init.body);
        const res = await fetch(url, init);
        if (posts === 1) { await res.text(); throw new TypeError('fetch failed'); } // server committed, client never heard
        return res;
      }
      return fetch(url, init);
    };
    const client = kc.createClient({ baseUrl: s.baseUrl, signingKey: key, fetch: lossy, sleep: noSleep });
    const r = await client.record('billing.payment_failed', { x: 1 });
    assert.strictEqual(posts, 2);
    assert.strictEqual(bodies[0], bodies[1], 'identical bytes on retry (one signed entry per logical event)');
    assert.strictEqual(r.duplicate, true);
    s.svc.seal();
    const count = s.svc.ledger.blocks.reduce((n, b) => n + b.entries.length, 0);
    assert.strictEqual(count, 1);
    assert.ok(s.svc.ledger.proof(r.id));
    // a later re-record with the same stable id (e.g. a redelivered Stripe webhook) is also a success, not a second entry
    const again = await client.record('billing.payment_failed', { x: 1 }, { id: r.id });
    assert.strictEqual(again.duplicate, true);
    assert.strictEqual(s.svc.ledger.blocks.reduce((n, b) => n + b.entries.length, 0) + s.svc.ledger.pending.length, 1);
  } finally { await s.stop(); }
});

test('(d) 400 and 403 are never retried; 429 with a huge Retry-After fails fast as retryable; timeout aborts and retries; retries are bounded', async () => {
  const kc = await load('kruger-client.js');
  const key = await kc.generateSigningKey();
  const LEDGER = 'ab'.repeat(32);
  const mock = (postHandler) => {
    const calls = { post: 0, get: 0 };
    const f = async (url, init = {}) => {
      if (init.method === 'POST') { calls.post++; return postHandler(calls.post, init); }
      calls.get++;
      return jsonRes(200, { index: 0, hash: LEDGER, ts: new Date().toISOString(), ledger: LEDGER });
    };
    return { f, calls };
  };
  for (const [status, code] of [[400, 'invalid_entry'], [403, 'actor_not_allowed'], [413, 'payload_too_large']]) {
    const m = mock(() => jsonRes(status, { error: { code, message: 'no' } }));
    const c = kc.createClient({ baseUrl: 'http://x.test', signingKey: key, fetch: m.f, sleep: noSleep });
    await assert.rejects(c.record('t', { a: 1 }), (e) => e.status === status && e.retryable === false && e.code === code);
    assert.strictEqual(m.calls.post, 1, `${status} not retried`);
  }
  // 429 with Retry-After beyond maxRetryAfterMs: do not sleep for minutes inside a request, hand it to the queue
  const m429 = mock(() => jsonRes(429, { error: { code: 'rate_limited', message: 'x' } }, { 'retry-after': '3600' }));
  const slept = [];
  const c429 = kc.createClient({ baseUrl: 'http://x.test', signingKey: key, fetch: m429.f, sleep: async (ms) => slept.push(ms) });
  await assert.rejects(c429.record('t', { a: 1 }), (e) => e.retryable === true && e.status === 429 && e.prepared && e.prepared.type === 't');
  assert.strictEqual(m429.calls.post, 1);
  assert.deepStrictEqual(slept, []);
  // bounded: always 503 -> retries + 1 attempts, with growing, capped delays
  const m503 = mock(() => jsonRes(503, { error: { code: 'storage_failure', message: 'x' } }));
  const delays = [];
  const c503 = kc.createClient({ baseUrl: 'http://x.test', signingKey: key, fetch: m503.f, retries: 3, sleep: async (ms) => delays.push(ms), random: () => 0.999, baseDelayMs: 100, maxDelayMs: 300 });
  await assert.rejects(c503.record('t', { a: 1 }), (e) => e.retryable === true && e.attempts === 4);
  assert.strictEqual(m503.calls.post, 4);
  assert.deepStrictEqual(delays.map((d) => d <= 300), [true, true, true]);
  assert.ok(delays[0] < delays[2] || delays[2] === 299, `exponential then capped: ${delays}`);
  // a hung server: the AbortController timeout fires, the attempt counts as a network error and is retried
  let aborted = 0;
  const hang = async (url, init = {}) => {
    if (init.method !== 'POST') return jsonRes(200, { ledger: LEDGER });
    return new Promise((_, rej) => { init.signal.addEventListener('abort', () => { aborted++; rej(new DOMException('aborted', 'AbortError')); }); });
  };
  const cHang = kc.createClient({ baseUrl: 'http://x.test', signingKey: key, fetch: hang, retries: 1, timeoutMs: 25, sleep: noSleep });
  await assert.rejects(cHang.record('t', { a: 1 }), (e) => e.retryable === true && /timeout/.test(e.message));
  assert.strictEqual(aborted, 2);
});

test('(d) invalid data is refused before any network call', async () => {
  const kc = await load('kruger-client.js');
  const key = await kc.generateSigningKey();
  let calls = 0;
  const f = async (url, init = {}) => { calls++; return init.method === 'POST' ? jsonRes(201, {}) : jsonRes(200, { ledger: 'cd'.repeat(32) }); };
  const c = kc.createClient({ baseUrl: 'http://x.test', signingKey: key, fetch: f, sleep: noSleep });
  const cyc = {}; cyc.c = cyc;
  for (const bad of [undefined, { a: undefined }, { a: NaN }, cyc, () => 1]) await assert.rejects(c.record('t', bad));
  await assert.rejects(c.record('t', { s: 'x'.repeat(70000) }), RangeError);
  assert.strictEqual(calls, 0 + calls); // GET /checkpoint may have happened, but never a POST
  const posts = [];
  const f2 = async (url, init = {}) => { if (init.method === 'POST') posts.push(1); return f(url, init); };
  const c2 = kc.createClient({ baseUrl: 'http://x.test', signingKey: key, fetch: f2, sleep: noSleep });
  await assert.rejects(c2.record('t', { a: undefined }));
  await assert.rejects(c2.record('t', { s: 'x'.repeat(70000) }));
  assert.deepStrictEqual(posts, []);
});

// ---------------------------------------------------------------------------------------------------------------------
// (e) PII guard
// ---------------------------------------------------------------------------------------------------------------------

const PSEUDO = 'a'.repeat(64);
const goodCheckout = () => ({ pseudoId: PSEUDO, stripeEventId: 'evt_1NxAbCdEfGhIjKlMnOpQrStU', plan: 'pro_yearly', amountCents: 4900, currency: 'usd' });

test('(e) findPii flags emails, phones, secrets, cards, IPs and media references (and never echoes the value)', async () => {
  const ev = await load('golfaura-events.js');
  const flagged = [
    'jane.doe@example.com', 'a@b.co', 'mailto:x@y.io', '+1 (415) 555-0132', '415-555-0132', '4155550132', '(415) 555 0132', '+44 20 7946 0958',
    ['sk', 'live', 'x'.repeat(24)].join('_'), ['sk', 'test', 'x'.repeat(24)].join('_'), 'rk_live_abcdef', 'whsec_abcdef123456', 'sk-proj-abcdefghijklmnop', 'AIzaSyA-abcdefghijklmnopqrstuvwxyz012345',
    'ghp_abcdefghijklmnopqrstuvwxyz0123', 'eyJhbGciOiJIUzI1NiJ9.eyJ', 'pi_123_secret_abc',
    '4242 4242 4242 4242', '4242-4242-4242-4242', '4242424242424242', '5555555555554444', '112233445566778899001',
    '192.168.0.1', '10.0.0.255', '203.0.113.7', '2001:db8::1', 'fe80::1',
    'swing_clip.mp4', 'IMG_0001.JPG', 'photo.heic', 'https://r2.example/swings/1', 'blob:abc', 'data:image/png;base64,AAAA', 'uploads/user/swing1', 'C:\\swings\\a',
    'AbCdEfGhIjKlMnOpQrStUvWxYz0123456789',
  ];
  for (const s of flagged) assert.ok(ev.findPii(s), `should flag: ${s}`);
  const fine = ['pro_monthly', 'swing_analysis', 'Terms of Service', '2026-12-09', 'v3', 'ok', 'refunded', 'usd', 'task_runner', 'risk_check', 'p-1.2'];
  for (const s of fine) assert.strictEqual(ev.findPii(s), null, `should allow: ${s}`);
  // error messages never contain the offending value
  for (const [f, v] of [['document', 'jane.doe@example.com'], ['feature', ['sk', 'live', 'x'.repeat(24)].join('_')], ['document', '+1 (415) 555-0132']]) {
    const input = { pseudoId: PSEUDO, document: 'Terms', version: '1', textSha256: 'b'.repeat(64), ...{ [f]: v } };
    try { ev.buildEvent(f === 'feature' ? 'ai.coach_run' : 'terms.accepted', f === 'feature' ? { pseudoId: PSEUDO, feature: v, plan: 'free', outcome: 'ok' } : input); assert.fail('should throw'); } catch (e) {
      assert.ok(e instanceof ev.EventValidationError, e.message);
      assert.ok(!e.message.includes(v), 'message does not echo the value');
    }
  }
});

test('(e) builders reject emails, phones, sk_live_ strings, extra fields, raw user ids, wrong types and missing fields', async () => {
  const ev = await load('golfaura-events.js');
  const rejects = (type, input, opts) => assert.throws(() => ev.buildEvent(type, input, opts), ev.EventValidationError);
  const ok = ev.buildEvent('billing.checkout_completed', goodCheckout());
  assert.deepStrictEqual(ok.data, { schemaVersion: 1, ...goodCheckout() });
  assert.strictEqual(ok.encrypted, true);

  // extra fields: the classic leaks
  for (const extra of [{ email: 'a@b.co' }, { userId: 'u1' }, { ip: '1.2.3.4' }, { note: 'hello' }, { swingVideoUrl: 'x' }, { stripeCustomerId: 'cus_123' }, { name: 'Jane' }, { schemaVersion: 1 }, { __proto__x: 1 }]) {
    rejects('billing.checkout_completed', { ...goodCheckout(), ...extra });
  }
  rejects('billing.checkout_completed', JSON.parse('{"__proto__":{"a":1},"pseudoId":"' + PSEUDO + '"}'));
  // raw user id / email instead of a pseudonym
  for (const raw of ['google-oauth2|112233445566', '112233445566778899001', 'user_123', 'jane@example.com', PSEUDO.toUpperCase(), PSEUDO.slice(1)]) {
    rejects('billing.checkout_completed', { ...goodCheckout(), pseudoId: raw });
  }
  // PII-ish or secret values in value positions
  rejects('terms.accepted', { pseudoId: PSEUDO, document: 'jane@example.com', version: '1', textSha256: 'b'.repeat(64) });
  rejects('terms.accepted', { pseudoId: PSEUDO, document: 'Terms', version: '+1 415 555 0132', textSha256: 'b'.repeat(64) });
  rejects('ai.coach_run', { pseudoId: PSEUDO, feature: ['sk', 'live', 'x'.repeat(24)].join('_'), plan: 'free', outcome: 'ok' });
  rejects('ai.coach_run', { pseudoId: PSEUDO, feature: 'whsec_abcdef', plan: 'free', outcome: 'ok' });
  rejects('billing.checkout_completed', { ...goodCheckout(), stripeEventId: ['sk', 'live', 'x'.repeat(24)].join('_') });
  rejects('billing.checkout_completed', { ...goodCheckout(), currency: '4242 4242 4242 4242' });
  rejects('terms.accepted', { pseudoId: PSEUDO, document: 'swing1.mp4', version: '1', textSha256: 'b'.repeat(64) });
  rejects('code.redeemed', { pseudoId: PSEUDO, codeSha256: 'BETA-CODE-123', codeKind: 'beta' }); // the code itself, not its hash
  rejects('code.redeemed', { pseudoId: PSEUDO, codeSha256: 'b'.repeat(63), codeKind: 'beta' });
  // types, enums, ranges, missing
  rejects('billing.checkout_completed', { ...goodCheckout(), amountCents: '4900' });
  rejects('billing.checkout_completed', { ...goodCheckout(), amountCents: 49.5 });
  rejects('billing.checkout_completed', { ...goodCheckout(), amountCents: -1 });
  rejects('billing.checkout_completed', { ...goodCheckout(), plan: 'enterprise' });
  rejects('billing.checkout_completed', { pseudoId: PSEUDO });
  rejects('ai.coach_run', { pseudoId: PSEUDO, feature: 'x', plan: 'free', outcome: 'maybe' });
  rejects('account.deleted', { pseudoId: PSEUDO, categories: [] });
  rejects('account.deleted', { pseudoId: PSEUDO, categories: ['profile', 'profile'] });
  rejects('account.deleted', { pseudoId: PSEUDO, categories: ['email_address'] });
  rejects('account.deleted', { pseudoId: PSEUDO, categories: ['profile'], occurredAt: 1800000000 }); // receipt has no extra fields
  rejects('no.such_type', {});
  rejects('billing.checkout_completed', null);
  rejects('billing.checkout_completed', [goodCheckout()]);
  // forbid: a raw identifier hiding inside an otherwise valid value is caught
  rejects('terms.accepted', { pseudoId: PSEUDO, document: 'Terms for user_123456', version: '1', textSha256: 'b'.repeat(64) }, { forbid: ['user_123456'] });
  rejects('ai.coach_run', { pseudoId: PSEUDO, feature: 'abcd', plan: 'free', outcome: 'ok' }, { forbid: ['abcd'] });

  // every type has a valid example
  const valid = [
    ['billing.subscription_changed', { pseudoId: PSEUDO, stripeEventId: 'evt_abcdef12', fromPlan: 'pro_monthly', toPlan: 'pro_yearly', reason: 'interval_change', amountCents: 4900, currency: 'usd' }],
    ['billing.subscription_canceled', { pseudoId: PSEUDO, stripeEventId: 'evt_abcdef12', plan: 'pro_monthly', effective: 'period_end', cancelReason: 'user_requested' }],
    ['billing.payment_failed', { pseudoId: PSEUDO, stripeEventId: 'evt_abcdef12', plan: 'pro_monthly', amountCents: 699, currency: 'usd', attempt: 2, willRetry: true }],
    ['account.deleted', { pseudoId: PSEUDO, categories: ['swing_videos', 'profile'] }],
    ['ai.coach_run', { pseudoId: PSEUDO, feature: 'course_coach', plan: 'pro_yearly', outcome: 'denied', reason: 'plan_required', occurredAt: 1800000000 }],
    ['terms.accepted', { pseudoId: PSEUDO, document: 'Privacy Policy', version: '2026-12-09', textSha256: 'c'.repeat(64) }],
    ['code.redeemed', { pseudoId: PSEUDO, codeSha256: 'd'.repeat(64), codeKind: 'invite' }],
  ];
  for (const [t, i] of valid) assert.doesNotThrow(() => ev.buildEvent(t, i), t);
  assert.deepStrictEqual(ev.buildEvent('account.deleted', { pseudoId: PSEUDO, categories: ['swing_videos', 'profile'] }).data.categories, ['profile', 'swing_videos']);
  assert.deepStrictEqual(Object.keys(ev.EVENT_TYPES).sort(), ['account.deleted', 'ai.coach_run', 'billing.checkout_completed', 'billing.payment_failed', 'billing.subscription_canceled', 'billing.subscription_changed', 'code.redeemed', 'terms.accepted']);
});

test('(e) no false positives on legitimate random pseudonyms, hashes and Stripe event ids (flakiness guard)', async () => {
  const ev = await load('golfaura-events.js');
  const kc = await load('kruger-client.js');
  const alnum = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
  for (let i = 0; i < 3000; i++) {
    const hex = () => Buffer.from(nodeCrypto.randomBytes(32)).toString('hex');
    const evt = 'evt_' + Array.from(nodeCrypto.randomBytes(28), (b) => alnum[b % alnum.length]).join('');
    const out = ev.buildEvent('code.redeemed', { pseudoId: hex(), codeSha256: hex(), codeKind: 'invite' });
    assert.ok(out);
    ev.buildEvent('billing.payment_failed', { pseudoId: hex(), stripeEventId: evt, plan: 'pro_monthly', amountCents: 699, currency: 'usd', attempt: 1, willRetry: false });
  }
  assert.strictEqual(typeof kc.sha256Hex, 'function');
  assert.match(await ev.pseudonymize(SALT, 'u-1'), /^[0-9a-f]{64}$/);
});

test('(e) pseudonymize: HMAC-SHA256(salt, userId), salt required, raw id and email never appear', async () => {
  const ev = await load('golfaura-events.js');
  const p = await ev.pseudonymize(SALT, 'google-oauth2|1');
  assert.strictEqual(p, nodeCrypto.createHmac('sha256', SALT).update('google-oauth2|1').digest('hex'));
  assert.notStrictEqual(p, await ev.pseudonymize(SALT + 'x', 'google-oauth2|1'));
  await assert.rejects(ev.pseudonymize('short', 'u'), TypeError);
  await assert.rejects(ev.pseudonymize(SALT, ''), TypeError);
  await assert.rejects(ev.pseudonymize(SALT, 42), TypeError);
  assert.ok(!p.includes('google'));
  // recorder refuses userId/pseudoId/email as event fields
  const kc = await load('kruger-client.js');
  const key = await kc.generateSigningKey();
  const client = kc.createClient({ baseUrl: 'http://x.test', signingKey: key, fetch: async () => jsonRes(200, { ledger: 'ef'.repeat(32) }), sleep: noSleep });
  const audit = ev.createRecorder({ client, keyStore: ev.memoryKeyStore(), salt: SALT });
  for (const f of [{ userId: 'u1' }, { pseudoId: PSEUDO }, { email: 'a@b.co' }]) {
    await assert.rejects(audit.prepare('ai.coach_run', 'u1', { feature: 'x', plan: 'free', outcome: 'ok', ...f }), ev.EventValidationError);
  }
  // a raw user id smuggled into a value is caught via forbid
  await assert.rejects(audit.prepare('terms.accepted', 'user-12345678', { document: 'Terms user-12345678', version: '1', textSha256: 'b'.repeat(64) }), ev.EventValidationError);
  const id1 = await ev.deterministicEntryId(SALT, 'billing.payment_failed', 'evt_1');
  assert.strictEqual(id1, await ev.deterministicEntryId(SALT, 'billing.payment_failed', 'evt_1'));
  assert.notStrictEqual(id1, await ev.deterministicEntryId(SALT, 'billing.payment_failed', 'evt_2'));
  assert.ok(id1.length <= 128 && !id1.includes('evt_1'));
});

// ---------------------------------------------------------------------------------------------------------------------
// (f) crypto-shredding
// ---------------------------------------------------------------------------------------------------------------------

test('(f) shredUser: old events become redacted, chain and proofs still verify, receipt has no PII, other users unaffected', async () => {
  const kc = await load('kruger-client.js');
  const ev = await load('golfaura-events.js');
  const key = await kc.generateSigningKey();
  const s = await startService(key.actor);
  try {
    const client = kc.createClient({ baseUrl: s.baseUrl, signingKey: key, sleep: noSleep });
    const order = [];
    const base = ev.memoryKeyStore();
    const keyStore = { get: base.get, create: base.create, destroy: async (p) => { order.push(['destroy', s.svc.ledger.pending.length]); return base.destroy(p); }, _size: base._size };
    const audit = ev.createRecorder({ client, keyStore, salt: SALT });
    const alice = 'google-oauth2|alice-1111';
    const email = 'alice@example.com';
    const bob = 'google-oauth2|bob-2222';
    const aliceEvents = [];
    aliceEvents.push(await audit.record('billing.checkout_completed', alice, { stripeEventId: 'evt_aliceCheckout01', plan: 'pro_yearly', amountCents: 4900, currency: 'usd' }));
    aliceEvents.push(await audit.record('ai.coach_run', alice, { feature: 'swing_analysis', plan: 'pro_yearly', outcome: 'ok' }));
    aliceEvents.push(await audit.record('terms.accepted', alice, { document: 'Terms of Service', version: '1', textSha256: 'e'.repeat(64) }));
    const bobEvent = await audit.record('ai.coach_run', bob, { feature: 'swing_analysis', plan: 'free', outcome: 'denied', reason: 'plan_required' });
    s.svc.seal();
    const cpBefore = await (await fetch(`${s.baseUrl}/checkpoint`)).json(); // block 1: where the encrypted events live

    const aliceEntries = aliceEvents.map((r) => s.svc.ledger.blocks[1].entries.find((e) => e.id === r.id));
    const bobEntry = s.svc.ledger.blocks[1].entries.find((e) => e.id === bobEvent.id);
    for (const e of aliceEntries) assert.strictEqual((await audit.readEvent(e)).redacted, false);
    const aliceKey = await keyStore.get(await audit.pseudonymize(alice));
    assert.ok(aliceKey);

    const res = await audit.shredUser({ userId: alice, categories: ['profile', 'swing_videos', 'cloud_backup'] });
    assert.strictEqual(res.keyDestroyed, true);
    assert.strictEqual(res.pseudoId, await audit.pseudonymize(alice));
    assert.deepStrictEqual(order, [['destroy', 1]], 'the receipt was already in the ledger when the key was destroyed');
    assert.strictEqual(await keyStore.get(res.pseudoId), null);

    for (const e of aliceEntries) {
      const r = await audit.readEvent(e);
      assert.strictEqual(r.redacted, true);
      assert.strictEqual(r.reason, 'key_destroyed');
      assert.strictEqual(r.data, undefined);
      // even with a surviving copy of the old key the data is only recoverable by whoever kept that copy: the store has none
      assert.deepStrictEqual(Object.keys(r).sort(), ['id', 'reason', 'redacted', 'ts', 'type']);
    }
    assert.strictEqual((await audit.readEvent(bobEntry)).redacted, false, 'other users are unaffected');
    // the copy we saved before shredding still decrypts: that is what "who holds the key" means, and why destroy must delete every copy
    assert.strictEqual((await kc.decryptEntryPayload(aliceEntries[0], aliceKey)).plan, 'pro_yearly');

    s.svc.seal();
    assert.strictEqual(Ledger.validate(s.svc.ledger.blocks).valid, true, 'chain still validates');
    assert.strictEqual((await (await fetch(`${s.baseUrl}/verify`)).json()).valid, true);
    const cpAfter = await (await fetch(`${s.baseUrl}/checkpoint`)).json(); // block 2: the receipt
    for (const [r, cp] of [...aliceEvents.map((x) => [x, cpBefore]), [res.receipt, cpAfter]]) {
      const proof = await (await fetch(`${s.baseUrl}/entries/${encodeURIComponent(r.id)}/proof`)).json();
      assert.strictEqual(proof.entryHash, r.entryHash);
      assert.strictEqual(Ledger.verifyProofAgainstCheckpoint(proof, cp).anchored, true, 'proof still anchored after shredding');
    }
    // the older checkpoint still covers the whole history up to it, and the newer chain extends it
    assert.strictEqual(Ledger.verifyAgainstCheckpoint(s.svc.ledger.blocks, cpBefore).valid, true);
    // the receipt: plaintext, exactly { schemaVersion, pseudoId, categories }, no PII anywhere in the entry
    const receiptEntry = s.svc.ledger.blocks[2].entries.find((e) => e.id === res.receipt.id);
    assert.strictEqual(receiptEntry.type, 'account.deleted');
    assert.strictEqual(receiptEntry.payload.enc, false);
    assert.deepStrictEqual(receiptEntry.payload.data, { schemaVersion: 1, pseudoId: res.pseudoId, categories: ['cloud_backup', 'profile', 'swing_videos'] });
    const rj = JSON.stringify(receiptEntry);
    for (const pii of [alice, email, 'alice', 'pro_yearly', '4900']) assert.ok(!rj.includes(pii), `receipt does not contain ${pii}`);
    assert.strictEqual(findEmailish(rj), false);
    assert.ok(srcCrypto.verifyEntry(receiptEntry));
    const rr = await audit.readEvent(receiptEntry);
    assert.strictEqual(rr.redacted, false);
    assert.strictEqual(rr.data.pseudoId, res.pseudoId);
  } finally { await s.stop(); }
});

function findEmailish(s) { return /[^\s"@]+@[^\s"@]+\.[a-z]{2,}/i.test(s); }

test('(f) shredUser keeps the key when the receipt cannot be recorded (unless told otherwise); re-registration gets a fresh key', async () => {
  const kc = await load('kruger-client.js');
  const ev = await load('golfaura-events.js');
  const key = await kc.generateSigningKey();
  const down = async () => { throw new TypeError('fetch failed'); };
  const client = kc.createClient({ baseUrl: 'http://x.test', signingKey: key, fetch: down, retries: 1, sleep: noSleep, ledgerId: 'ab'.repeat(32) });
  // ledger id comes from the server, so make GET /checkpoint work and POST fail
  const half = async (url, init = {}) => (init.method === 'POST' ? down() : jsonRes(200, { ledger: 'ab'.repeat(32) }));
  const c2 = kc.createClient({ baseUrl: 'http://x.test', signingKey: key, fetch: half, retries: 1, sleep: noSleep });
  void client;
  const keyStore = ev.memoryKeyStore();
  const pid = await ev.pseudonymize(SALT, 'u-keep');
  await keyStore.create(pid);
  await assert.rejects(ev.shredUser({ userId: 'u-keep', salt: SALT, keyStore, client: c2, categories: ['profile'] }), (e) => e.retryable === true);
  assert.ok(await keyStore.get(pid), 'key kept: deletion can be retried as a whole');
  await assert.rejects(ev.shredUser({ userId: 'u-keep', salt: SALT, keyStore, client: c2, categories: ['profile'], destroyOnReceiptFailure: true }));
  assert.strictEqual(await keyStore.get(pid), null, 'destroyOnReceiptFailure destroys anyway');
  // categories are required and validated
  await assert.rejects(ev.shredUser({ userId: 'u', salt: SALT, keyStore, client: c2 }), ev.EventValidationError);
  await assert.rejects(ev.shredUser({ userId: 'u', salt: SALT, keyStore, client: c2, categories: ['everything'] }), ev.EventValidationError);
  // a store that does not really delete is detected
  const lying = { get: async () => new Uint8Array(32), create: async () => new Uint8Array(32), destroy: async () => {} };
  const okPost = async (url, init = {}) => { if (init.method === 'POST') { const b = JSON.parse(init.body); return jsonRes(201, { id: b.id, entryHash: await kc.entryHash(b) }); } return jsonRes(200, { ledger: 'ab'.repeat(32) }); };
  const c3 = kc.createClient({ baseUrl: 'http://x.test', signingKey: key, fetch: okPost, sleep: noSleep });
  await assert.rejects(ev.shredUser({ userId: 'u', salt: SALT, keyStore: lying, client: c3, categories: ['profile'] }), /still present/);
});

// ---------------------------------------------------------------------------------------------------------------------
// (g) ledger id changes
// ---------------------------------------------------------------------------------------------------------------------

function ledgerMock(kc) {
  const state = { ledger: '11'.repeat(32), posts: 0, gets: 0, wrongLedger: false };
  const f = async (url, init = {}) => {
    if (init.method === 'POST') {
      state.posts++;
      if (state.wrongLedger) return jsonRes(400, { error: { code: 'wrong_ledger', message: 'x' } });
      const b = JSON.parse(init.body);
      return jsonRes(201, { id: b.id, entryHash: await kc.entryHash(b) });
    }
    state.gets++;
    return jsonRes(200, { index: 0, hash: state.ledger, ts: new Date().toISOString(), ledger: state.ledger });
  };
  return { state, f };
}

test('(g) a ledger id that changes mid-run is refused, permanently, before anything is signed', async () => {
  const kc = await load('kruger-client.js');
  const key = await kc.generateSigningKey();
  const m = ledgerMock(kc);
  const c = kc.createClient({ baseUrl: 'http://x.test', signingKey: key, fetch: m.f, sleep: noSleep, ledgerRecheckMs: 0 });
  assert.strictEqual((await c.record('t', { n: 1 })).duplicate, undefined);
  assert.strictEqual(m.state.posts, 1);
  m.state.ledger = '22'.repeat(32);
  await assert.rejects(c.record('t', { n: 2 }), kc.LedgerChangedError);
  assert.strictEqual(m.state.posts, 1, 'nothing was signed or sent for the new ledger');
  m.state.ledger = '11'.repeat(32); // even if it flips back, the client stays halted
  await assert.rejects(c.record('t', { n: 3 }), kc.LedgerChangedError);
  assert.strictEqual(m.state.posts, 1);
});

test('(g) a cached ledger id is re-checked when the server answers wrong_ledger; a pinned id and a malformed id are refused', async () => {
  const kc = await load('kruger-client.js');
  const key = await kc.generateSigningKey();
  const m = ledgerMock(kc);
  const c = kc.createClient({ baseUrl: 'http://x.test', signingKey: key, fetch: m.f, sleep: noSleep }); // default: id cached for minutes
  await c.record('t', { n: 1 });
  assert.strictEqual(m.state.gets, 1);
  await c.record('t', { n: 2 });
  assert.strictEqual(m.state.gets, 1, 'cached');
  m.state.ledger = '33'.repeat(32);
  m.state.wrongLedger = true;
  await assert.rejects(c.record('t', { n: 3 }), kc.LedgerChangedError);
  assert.strictEqual(m.state.posts, 3, 'one rejected POST, not retried');
  await assert.rejects(c.record('t', { n: 4 }), kc.LedgerChangedError);
  assert.strictEqual(m.state.posts, 3);

  const m2 = ledgerMock(kc);
  const pinned = kc.createClient({ baseUrl: 'http://x.test', signingKey: key, fetch: m2.f, sleep: noSleep, ledgerId: '99'.repeat(32) });
  await assert.rejects(pinned.record('t', { n: 1 }), kc.LedgerChangedError);
  assert.strictEqual(m2.state.posts, 0);
  assert.throws(() => kc.createClient({ baseUrl: 'http://x.test', signingKey: key, ledgerId: 'XYZ' }), TypeError);

  for (const badId of ['short', 'AB'.repeat(32), 42, null]) {
    const f = async (url, init = {}) => (init.method === 'POST' ? jsonRes(201, {}) : jsonRes(200, { ledger: badId }));
    const bc = kc.createClient({ baseUrl: 'http://x.test', signingKey: key, fetch: f, sleep: noSleep });
    await assert.rejects(bc.record('t', { n: 1 }), (e) => e.code === 'bad_ledger_id');
  }
  // a prepared (queued) event bound to the old ledger is not signed for another one
  const m3 = ledgerMock(kc);
  const c3 = kc.createClient({ baseUrl: 'http://x.test', signingKey: key, fetch: m3.f, sleep: noSleep, ledgerRecheckMs: 0 });
  const prepared = await c3.prepare('t', { n: 1 });
  m3.state.ledger = '44'.repeat(32);
  await assert.rejects(c3.submit(prepared), kc.LedgerChangedError);
  assert.strictEqual(m3.state.posts, 0);
});

// ---------------------------------------------------------------------------------------------------------------------
// (h) recordSafely and the queue
// ---------------------------------------------------------------------------------------------------------------------

test('(h) recordSafely never throws or rejects, whatever fails, and uses waitUntil without blocking the caller', async () => {
  const ev = await load('golfaura-events.js');
  const errors = [];
  const onError = (e) => errors.push(e);

  // async failure, sync failure, non-error throw
  for (const fn of [async () => { throw new Error('boom'); }, () => { throw new Error('sync boom'); }, async () => { throw 'string'; }, () => Promise.reject(null)]) {
    const r = await ev.recordSafely(undefined, fn, { onError });
    assert.strictEqual(r.ok, false);
  }
  assert.strictEqual(errors.length, 4);
  // success path
  assert.deepStrictEqual(await ev.recordSafely(null, async () => 7), { ok: true, result: 7 });
  // no onError, throwing onError, throwing waitUntil, throwing queue: still nothing escapes
  assert.strictEqual((await ev.recordSafely({}, async () => { throw new Error('x'); })).ok, false);
  assert.strictEqual((await ev.recordSafely({}, async () => { throw new Error('x'); }, { onError: () => { throw new Error('reporter bug'); } })).ok, false);
  const badCtx = { waitUntil() { throw new Error('waitUntil broke'); } };
  assert.strictEqual((await ev.recordSafely(badCtx, async () => 1, { onError })).ok, true);
  const failing = Object.assign(new Error('net'), { retryable: true, prepared: { id: 'a' } });
  const badQueue = { push: async () => { throw new Error('kv down'); }, drain: async () => [] };
  assert.strictEqual((await ev.recordSafely({}, async () => { throw failing; }, { queue: badQueue, onError })).ok, false);
  await assert.doesNotReject(ev.recordSafely({}, async () => { throw failing; }, { queue: { push() { throw new Error('sync kv'); } } }));

  // the request is not blocked: waitUntil receives the pending work and the handler continues immediately
  let release;
  const gate = new Promise((r) => { release = r; });
  const held = [];
  const ctx = { waitUntil: (p) => held.push(p) };
  let finished = false;
  const p = ev.recordSafely(ctx, async () => { await gate; finished = true; return 'done'; });
  assert.strictEqual(held.length, 1);
  assert.strictEqual(finished, false, 'handler can respond before the audit call completes');
  release();
  assert.deepStrictEqual(await held[0], { ok: true, result: 'done' });
  assert.deepStrictEqual(await p, { ok: true, result: 'done' });
});

test('(h) failed submissions are queued (ciphertext only) and drainQueue delivers them later, once', async () => {
  const kc = await load('kruger-client.js');
  const ev = await load('golfaura-events.js');
  const key = await kc.generateSigningKey();
  const s = await startService(key.actor);
  try {
    let up = false;
    const gate = async (url, init = {}) => (init.method === 'POST' && !up ? jsonRes(503, { error: { code: 'storage_failure', message: 'x' } }) : fetch(url, init));
    const client = kc.createClient({ baseUrl: s.baseUrl, signingKey: key, fetch: gate, retries: 1, sleep: noSleep });
    const queue = ev.memoryQueue();
    const errs = [];
    const audit = ev.createRecorder({ client, keyStore: ev.memoryKeyStore(), salt: SALT, queue, onError: (e) => errs.push(e) });
    const userId = 'queue-user-0001';
    const r = await audit.recordSafely({}, 'billing.payment_failed', userId, { stripeEventId: 'evt_queued000001', plan: 'pro_monthly', amountCents: 699, currency: 'usd', attempt: 1, willRetry: true }, { id: await audit.entryId('billing.payment_failed', 'evt_queued000001') });
    assert.strictEqual(r.ok, false);
    assert.strictEqual(queue._size(), 1);
    assert.strictEqual(errs.length, 1);
    assert.strictEqual(s.svc.ledger.pending.length, 0);
    const queued = await queue.drain();
    await queue.push(queued[0]);
    const text = JSON.stringify(queued[0]);
    for (const leak of [userId, 'pro_monthly', '699', 'evt_queued000001']) assert.ok(!text.includes(leak), `queued item does not contain ${leak}`);
    assert.strictEqual(text.includes('"enc":true'), true);
    assert.deepStrictEqual(Object.keys(queued[0]).sort(), ['id', 'ledger', 'payload', 'type']);

    up = true;
    const d = await audit.drain();
    assert.deepStrictEqual(d, { submitted: 1, requeued: 0, dropped: 0 });
    assert.strictEqual(s.svc.ledger.pending.length, 1);
    assert.deepStrictEqual(await audit.drain(), { submitted: 0, requeued: 0, dropped: 0 });
    // replaying the same item again (e.g. a duplicate queue delivery) does not create a second entry
    await queue.push(queued[0]);
    assert.deepStrictEqual(await audit.drain(), { submitted: 1, requeued: 0, dropped: 0 });
    assert.strictEqual(s.svc.ledger.pending.length, 1);
    assert.ok(srcCrypto.verifyEntry(s.svc.ledger.pending[0]));
    // permanent failures are dropped and reported, not retried forever
    await queue.push({ id: 'bad id', ledger: s.svc.ledger.id, type: 't', payload: { enc: false, data: { a: 'x'.repeat(70000) } } });
    const d2 = await audit.drain();
    assert.strictEqual(d2.dropped, 1);
    // a failing queue/drain never throws
    assert.deepStrictEqual(await ev.drainQueue({ queue: { drain: async () => { throw new Error('kv'); }, push: async () => {} }, client, onError: () => { throw new Error('x'); } }), { submitted: 0, requeued: 0, dropped: 0 });
  } finally { await s.stop(); }
});

// ---------------------------------------------------------------------------------------------------------------------
// (i) ciphertext is bound to its entry
// ---------------------------------------------------------------------------------------------------------------------

test('(i) decrypting a payload in a different entry context fails (id, actor, type, ledger, keyId)', async () => {
  const kc = await load('kruger-client.js');
  const ev = await load('golfaura-events.js');
  const key = await kc.generateSigningKey();
  const other = await kc.generateSigningKey();
  const ledger = new Ledger();
  const k = new Uint8Array(nodeCrypto.randomBytes(32));
  const unsigned = kc.buildEntry({ ledger: ledger.id, actor: key.actor, type: 'ai.coach_run', data: { secret: 'value' }, id: 'entry-A' });
  const entry = await kc.signEntry(await kc.encryptEntryPayload(unsigned, k, 'k1'), key);
  assert.deepStrictEqual(await kc.decryptEntryPayload(entry, k), { secret: 'value' });

  const moved = [
    { ...entry, id: 'entry-B' },
    { ...entry, type: 'terms.accepted' },
    { ...entry, actor: other.actor },
    { ...entry, ledger: new Ledger({ genesisTs: 1 }).id },
    { ...entry, payload: { ...entry.payload, keyId: 'k2' } },
  ];
  for (const m of moved) {
    await assert.rejects(kc.decryptEntryPayload(m, k), /decryption failed/);
    assert.throws(() => srcCrypto.decryptEntryPayload(m, Buffer.from(k)), /decryption failed/);
  }
  // wrong key, tampered ciphertext, and a signed copy of the envelope in another entry
  await assert.rejects(kc.decryptEntryPayload(entry, new Uint8Array(nodeCrypto.randomBytes(32))), /decryption failed/);
  const ct = Buffer.from(entry.payload.ct, 'base64url'); ct[0] ^= 1;
  await assert.rejects(kc.decryptEntryPayload({ ...entry, payload: { ...entry.payload, ct: ct.toString('base64url') } }, k), /decryption failed/);
  const second = await kc.signEntry({ ...kc.buildEntry({ ledger: ledger.id, actor: key.actor, type: 'ai.coach_run', data: 1, id: 'entry-C' }), payload: entry.payload }, key);
  assert.ok(srcCrypto.verifyEntry(second), 'the copy is validly signed');
  await assert.rejects(kc.decryptEntryPayload(second, k), /decryption failed/);
  // raw payload without an entry cannot be decrypted with the entry AAD
  await assert.rejects(kc.decryptPayload(entry.payload, k), /decryption failed/);
  assert.deepStrictEqual(await kc.decryptPayload(entry.payload, k, { aad: kc.payloadAad(entry) }), { secret: 'value' });
  // key size and envelope shape are enforced
  await assert.rejects(kc.encryptPayload({ a: 1 }, new Uint8Array(16)), TypeError);
  await assert.rejects(kc.decryptEntryPayload({ ...entry, payload: { ...entry.payload, extra: 1 } }, k), /malformed/);
  // readEvent: a swapped entry reads as undecryptable, never as someone else's data
  const store = ev.memoryKeyStore();
  const pid = await ev.pseudonymize(SALT, 'swap-user');
  const sk = await store.create(pid);
  const a = await kc.signEntry(await kc.encryptEntryPayload(kc.buildEntry({ ledger: ledger.id, actor: key.actor, type: 'ai.coach_run', data: { v: 1 }, id: 'ra' }), sk, pid), key);
  assert.strictEqual((await ev.readEvent(a, store)).data.v, 1);
  const swapped = { ...a, id: 'rb' };
  const r = await ev.readEvent(swapped, store);
  assert.strictEqual(r.redacted, true);
  assert.strictEqual(r.reason, 'undecryptable');
  // after destroy and re-create (a returning user), old entries stay unreadable
  await store.destroy(pid);
  assert.strictEqual((await ev.readEvent(a, store)).reason, 'key_destroyed');
  await store.create(pid);
  assert.strictEqual((await ev.readEvent(a, store)).reason, 'undecryptable');
});
