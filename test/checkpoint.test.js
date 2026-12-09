'use strict';
const test = require('node:test');
const assert = require('node:assert');
const { generateKeyPair } = require('../src/crypto');
const kcp = require('../src/checkpoint');

const base = { index: 3, hash: 'a'.repeat(64), ts: '2026-01-01T00:00:00.000Z', ledger: 'b'.repeat(64) };

test('validateCheckpointShape: well formed, malformed and legacy', () => {
  assert.deepStrictEqual(kcp.validateCheckpointShape(base), []);
  assert.strictEqual(kcp.validateCheckpointShape({ ...base, hash: 'zz' })[0].code, 'CHECKPOINT_MALFORMED');
  assert.strictEqual(kcp.validateCheckpointShape({ ...base, index: 1.5 })[0].code, 'CHECKPOINT_MALFORMED');
  const { ledger, ...legacy } = base; // eslint-disable-line no-unused-vars
  assert.strictEqual(kcp.validateCheckpointShape(legacy)[0].code, 'CHECKPOINT_LEGACY');
  assert.deepStrictEqual(kcp.validateCheckpointShape(legacy, { allowLegacy: true }), []);
});

test('sign and verify: valid, tampered field, wrong signer, unsigned, signature moved to another checkpoint', () => {
  const k = generateKeyPair();
  const o = generateKeyPair();
  const cp = kcp.signCheckpoint(base, k.privateKey);
  assert.strictEqual(cp.signer, k.publicKey);
  assert.strictEqual(kcp.verifyCheckpointSignature(cp, k.publicKey).ok, true);
  for (const field of ['index', 'hash', 'ts', 'ledger']) {
    const t = { ...cp, [field]: field === 'index' ? 4 : field === 'ts' ? '2027-01-01T00:00:00.000Z' : 'c'.repeat(64) };
    assert.strictEqual(kcp.verifyCheckpointSignature(t, k.publicKey).code, 'CHECKPOINT_SIGNATURE', field);
  }
  assert.strictEqual(kcp.verifyCheckpointSignature(cp, o.publicKey).code, 'CHECKPOINT_SIGNER');
  assert.strictEqual(kcp.verifyCheckpointSignature(base, k.publicKey).code, 'CHECKPOINT_UNSIGNED');
  assert.strictEqual(kcp.verifyCheckpointSignature(cp, 'nothex').code, 'CHECKPOINT_SIGNER');
  // the signature does not cover signer/sig themselves, and re-signing replaces them
  const again = kcp.signCheckpoint(cp, o.privateKey);
  assert.strictEqual(again.signer, o.publicKey);
  assert.strictEqual(kcp.verifyCheckpointSignature(again, o.publicKey).ok, true);
  assert.match(kcp.verifyCheckpointSignature(cp, k.publicKey).message, /NOT publication time/);
});
