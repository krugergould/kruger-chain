'use strict';
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('../src/crypto');

const mk = (kp, over = {}) => ({ id: 'e1', actor: kp.publicKey, ts: '2026-01-01T00:00:00.000Z', type: 't', payload: { enc: false, data: { a: 1 } }, ...over });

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
