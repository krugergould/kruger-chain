'use strict';
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('../src/crypto');

const LEDGER = 'ab'.repeat(32);
const mk = (kp, over = {}) => ({ id: 'e1', ledger: LEDGER, actor: kp.publicKey, ts: '2026-01-01T00:00:00.000Z', type: 't', payload: { enc: false, data: { a: 1 } }, ...over });

test('sign/verify roundtrip; actor is 64-hex raw key', () => {
  const kp = crypto.generateKeyPair();
  assert.match(kp.publicKey, /^[0-9a-f]{64}$/);
  const e = crypto.signEntry(mk(kp), kp.privateKey);
  assert.ok(crypto.verifyEntry(e));
  assert.strictEqual(crypto.entryHash(e), crypto.entryHash({ ...e, sig: 'x' }));
});
test('tampered fields fail verification', () => {
  const kp = crypto.generateKeyPair();
  const e = crypto.signEntry(mk(kp), kp.privateKey);
  assert.ok(!crypto.verifyEntry({ ...e, type: 'other' }));
  assert.ok(!crypto.verifyEntry({ ...e, payload: { enc: false, data: { a: 2 } } }));
  const other = crypto.generateKeyPair();
  assert.ok(!crypto.verifyEntry({ ...e, actor: other.publicKey }));
});
test('verifyEntry never throws on garbage', () => {
  for (const g of [null, undefined, 1, 'x', [], {}, { sig: 1 }, { sig: 'a', actor: 'b' }, { sig: 'a'.repeat(86), actor: 'g'.repeat(64) },
    { sig: 'a'.repeat(86), actor: 'a'.repeat(64), x: undefined }]) assert.strictEqual(crypto.verifyEntry(g), false);
});
test('signEntry refuses key/actor mismatch', () => {
  const a = crypto.generateKeyPair(); const b = crypto.generateKeyPair();
  assert.throws(() => crypto.signEntry(mk(a), b.privateKey), /does not match/);
});
test('AES-GCM roundtrip, random IV, aad enforced', () => {
  const key = require('node:crypto').randomBytes(32);
  const p = { secret: [1, { x: 'y' }] };
  const e1 = crypto.encryptPayload(p, key, { keyId: 'k1', aad: 'id1' });
  const e2 = crypto.encryptPayload(p, key, { keyId: 'k1', aad: 'id1' });
  assert.strictEqual(e1.enc, true); assert.strictEqual(e1.alg, 'aes-256-gcm'); assert.strictEqual(e1.keyId, 'k1');
  assert.notStrictEqual(e1.iv, e2.iv);
  assert.strictEqual(Buffer.from(e1.iv, 'base64url').length, 12);
  for (const f of ['iv', 'tag', 'ct']) assert.match(e1[f], /^[A-Za-z0-9_-]+$/);
  assert.deepStrictEqual(crypto.decryptPayload(e1, key, { aad: 'id1' }), p);
  assert.throws(() => crypto.decryptPayload(e1, key, { aad: 'id2' }), /decryption failed/);
  assert.throws(() => crypto.decryptPayload(e1, key), /decryption failed/);
  assert.throws(() => crypto.decryptPayload(e1, require('node:crypto').randomBytes(32), { aad: 'id1' }), /decryption failed/);
  const ct = Buffer.from(e1.ct, 'base64url'); ct[0] ^= 1;
  assert.throws(() => crypto.decryptPayload({ ...e1, ct: ct.toString('base64url') }, key, { aad: 'id1' }), /decryption failed/);
  assert.throws(() => crypto.encryptPayload(p, Buffer.alloc(16)), /32-byte/);
});
test('keystore: roundtrip, 0600, per-file salt/iv, wrong passphrase fails cleanly, no secret in file', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ks-'));
  const kp = crypto.generateKeyPair();
  const f1 = path.join(dir, 'a.json'); const f2 = path.join(dir, 'b.json');
  const fast = { kdf: { N: 1024 } };
  crypto.saveKeystore(f1, kp.privateKey, 'correct horse', fast);
  crypto.saveKeystore(f2, kp.privateKey, 'correct horse', fast);
  assert.strictEqual(fs.statSync(f1).mode & 0o777, 0o600);
  const a = JSON.parse(fs.readFileSync(f1, 'utf8')); const b = JSON.parse(fs.readFileSync(f2, 'utf8'));
  assert.notStrictEqual(a.salt, b.salt); assert.notStrictEqual(a.iv, b.iv); assert.notStrictEqual(a.ct, b.ct);
  const loaded = crypto.loadKeystore(f1, 'correct horse');
  assert.strictEqual(loaded.publicKey, kp.publicKey);
  const e = crypto.signEntry(mk(kp), loaded.privateKey);
  assert.ok(crypto.verifyEntry(e));
  assert.throws(() => crypto.loadKeystore(f1, 'wrong'), (err) => /wrong passphrase/.test(err.message) && !err.message.includes('correct horse'));
  a.ct = Buffer.from(a.ct, 'base64url').map((x, i) => (i === 0 ? x ^ 1 : x)).toString('base64url');
  fs.writeFileSync(f1, JSON.stringify(a));
  assert.throws(() => crypto.loadKeystore(f1, 'correct horse'), /wrong passphrase or corrupted/);
  assert.throws(() => crypto.loadKeystore(path.join(dir, 'nope'), 'x'), /unreadable/);
  fs.rmSync(dir, { recursive: true });
});
test('keystore header is authenticated (cannot swap kdf params)', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ks-'));
  const kp = crypto.generateKeyPair(); const f = path.join(dir, 'a.json');
  crypto.saveKeystore(f, kp.privateKey, 'pw', { kdf: { N: 1024 } });
  const j = JSON.parse(fs.readFileSync(f, 'utf8')); j.publicKey = 'a'.repeat(64);
  fs.writeFileSync(f, JSON.stringify(j));
  assert.throws(() => crypto.loadKeystore(f, 'pw'), /wrong passphrase or corrupted/);
  fs.rmSync(dir, { recursive: true });
});
test('safeEqual', () => {
  assert.ok(crypto.safeEqual('abc', 'abc')); assert.ok(!crypto.safeEqual('abc', 'abd')); assert.ok(!crypto.safeEqual('abc', 'ab'));
});

// ================= security regression tests =================
const nc = require('node:crypto');

test('F10 identity-point actor with sig = identity point + 32 zero bytes is rejected (verified for ANY message on old code)', () => {
  const actor = '01' + '00'.repeat(31);
  const sig = Buffer.concat([Buffer.from('01' + '00'.repeat(31), 'hex'), Buffer.alloc(32)]).toString('base64url');
  for (const type of ['anything', 'else']) {
    assert.strictEqual(crypto.verifyEntry({ id: 'e', ledger: LEDGER, actor, ts: '2026-01-01T00:00:00.000Z', type, payload: { enc: false, data: type }, sig }), false);
  }
  // control: the raw primitive really does accept this forgery, so only our check stands in the way
  const spki = Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), Buffer.from(actor, 'hex')]);
  assert.strictEqual(nc.verify(null, Buffer.from('any message'), nc.createPublicKey({ key: spki, format: 'der', type: 'spki' }), Buffer.from(sig, 'base64url')), true);
});
test('F10 all small-order encodings and non-canonical y are rejected as actors; ordinary keys accepted', () => {
  assert.strictEqual(crypto.SMALL_ORDER_KEYS.size, 14);
  for (const k of crypto.SMALL_ORDER_KEYS) assert.strictEqual(crypto.isAcceptableActor(k), false, k);
  assert.throws(() => crypto.publicKeyFromHex('01' + '00'.repeat(31)), /small-order|canonical/);
  // y >= p that is not in the list (p+5 .. 2^255-1): non-canonical, rejected generically
  assert.strictEqual(crypto.isAcceptableActor('f0' + 'ff'.repeat(30) + '7f'), false);
  assert.strictEqual(crypto.isAcceptableActor('ff'.repeat(32)), false);
  assert.strictEqual(crypto.isAcceptableActor('A'.repeat(64)), false);
  for (let i = 0; i < 20; i++) assert.ok(crypto.isAcceptableActor(crypto.generateKeyPair().publicKey));
});
test('F3 non-canonical base64url spellings of sig are rejected (all 15 variants, padding, wrong length)', () => {
  const kp = crypto.generateKeyPair();
  const e = crypto.signEntry(mk(kp), kp.privateKey);
  assert.ok(crypto.verifyEntry(e));
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
  const last = alphabet.indexOf(e.sig[85]); let n = 0;
  for (let low = 0; low < 16; low++) {
    const c = alphabet[(last & ~15) | low]; if (c === e.sig[85]) continue;
    n++; assert.strictEqual(crypto.verifyEntry({ ...e, sig: e.sig.slice(0, 85) + c }), false);
  }
  assert.strictEqual(n, 15);
  for (const bad of [e.sig + '==', e.sig.slice(0, 85), e.sig + 'A', e.sig.replace(/.$/, '+'), '']) assert.strictEqual(crypto.verifyEntry({ ...e, sig: bad }), false);
});
test('F3 encryption envelope fields must be canonical base64url of the exact size', () => {
  const key = nc.randomBytes(32);
  const env = crypto.encryptPayload({ a: 1 }, key, { keyId: 'k' });
  assert.ok(crypto.isValidEnvelope(env));
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
  for (const [f, unusedMask] of [['iv', 3], ['tag', 3]]) { // 12 bytes = 16 chars (no spare bits); 16 bytes = 22 chars (4 spare bits)
    const v = env[f]; const last = alphabet.indexOf(v[v.length - 1]);
    const alt = alphabet[last ^ (f === 'tag' ? 1 : 0)];
    if (f === 'tag') assert.ok(!crypto.isValidEnvelope({ ...env, [f]: v.slice(0, -1) + alt }));
    assert.ok(!crypto.isValidEnvelope({ ...env, [f]: v + '=' }), f);
    assert.ok(!crypto.isValidEnvelope({ ...env, [f]: v.slice(0, -2) }), f);
    assert.ok(unusedMask);
  }
  assert.ok(!crypto.isValidEnvelope({ ...env, ct: '' }));
  assert.ok(!crypto.isValidEnvelope({ ...env, ct: env.ct + '=' }));
  assert.ok(!crypto.isValidEnvelope({ ...env, extra: 1 }));
  assert.ok(!crypto.isValidEnvelope({ ...env, alg: 'aes-128-gcm' }));
  assert.ok(!crypto.isValidEnvelope({ ...env, keyId: 5 }));
  assert.throws(() => crypto.decryptPayload({ ...env, tag: env.tag + '=' }, key), /malformed/);
  // verifyEntry refuses a signed entry that carries a malformed envelope
  const kp = crypto.generateKeyPair();
  const bad = crypto.signEntry(mk(kp, { payload: { ...env, ct: env.ct + '=' } }), kp.privateKey);
  assert.strictEqual(crypto.verifyEntry(bad), false);
  assert.ok(crypto.verifyEntry(crypto.signEntry(mk(kp, { payload: env }), kp.privateKey)));
});
test('F4 payloadAad / encryptEntryPayload / decryptEntryPayload bind ciphertext to ledger, id, actor, type, keyId', () => {
  const kp = crypto.generateKeyPair(); const key = nc.randomBytes(32);
  const plain = mk(kp, { type: 'secret.note', payload: { enc: false, data: { pin: 1234 } } });
  const enc = crypto.encryptEntryPayload(plain, key, 'k1');
  assert.strictEqual(enc.payload.enc, true); assert.strictEqual(enc.payload.keyId, 'k1');
  assert.deepStrictEqual(crypto.decryptEntryPayload(enc, key), { pin: 1234 });
  assert.deepStrictEqual(crypto.decryptEntryPayload(crypto.signEntry(enc, kp.privateKey), key), { pin: 1234 });
  assert.strictEqual(crypto.payloadAad(enc).toString('utf8'), `{"actor":"${kp.publicKey}","id":"e1","keyId":"k1","ledger":"${LEDGER}","type":"secret.note"}`);
  assert.strictEqual(crypto.payloadAad(plain).toString('utf8').includes('"keyId":null'), true);
  // attack: copy the ciphertext envelope into another entry (new id / actor / type / ledger / keyId), even re-signed by the attacker
  const evil = crypto.generateKeyPair();
  for (const over of [{ id: 'e2' }, { type: 'other' }, { ledger: 'cd'.repeat(32) }, { actor: evil.publicKey }]) {
    const moved = { ...enc, ...over };
    assert.throws(() => crypto.decryptEntryPayload(moved, key), /decryption failed/, JSON.stringify(Object.keys(over)));
  }
  assert.throws(() => crypto.decryptEntryPayload({ ...enc, payload: { ...enc.payload, keyId: 'k2' } }, key), /decryption failed/);
  assert.throws(() => crypto.encryptEntryPayload(mk(kp), nc.randomBytes(16), 'k'), /32-byte|payload/);
  assert.throws(() => crypto.encryptEntryPayload({ ...plain, payload: { enc: true } }, key, 'k'), /payload/);
  // plaintext keyId null
  const n = crypto.encryptEntryPayload(plain, key);
  assert.strictEqual(n.payload.keyId, null); assert.deepStrictEqual(crypto.decryptEntryPayload(n, key), { pin: 1234 });
});
test('keystore: default scrypt is N=2^17; r>16, p>4, N>2^20 refused before deriving (fast, no derivation)', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ks-'));
  const kp = crypto.generateKeyPair(); const f = path.join(dir, 'a.json');
  crypto.saveKeystore(f, kp.privateKey, 'pw', { kdf: { N: 1024 } });
  const good = JSON.parse(fs.readFileSync(f, 'utf8'));
  for (const bad of [{ N: 1 << 21 }, { r: 17 }, { p: 5 }, { N: 1000 }, { r: 0 }, { p: 1.5 }, { N: 'x' }]) {
    fs.writeFileSync(f, JSON.stringify({ ...good, ...bad }));
    const t = Date.now();
    assert.throws(() => crypto.loadKeystore(f, 'pw'), /out of bounds/, JSON.stringify(bad));
    assert.ok(Date.now() - t < 500, 'must refuse before deriving');
  }
  assert.throws(() => crypto.deriveKey('pw', Buffer.alloc(16), { r: 17 }), RangeError);
  assert.throws(() => crypto.deriveKey('pw', Buffer.alloc(16), { p: 5 }), RangeError);
  const t0 = Date.now();
  crypto.saveKeystore(f, kp.privateKey, 'pw'); // default params
  assert.strictEqual(JSON.parse(fs.readFileSync(f, 'utf8')).N, 131072);
  assert.strictEqual(crypto.loadKeystore(f, 'pw').publicKey, kp.publicKey);
  assert.ok(Date.now() - t0 < 30000);
  fs.rmSync(dir, { recursive: true });
});
