'use strict';
const test = require('node:test');
const assert = require('node:assert');
const { sha256Hex } = require('../src/canonical');
const { merkleRoot, merkleProof, verifyMerkleProof } = require('../src/merkle');

const leaves = (n) => Array.from({ length: n }, (_, i) => sha256Hex('leaf' + i));

test('empty root is sha256("")', () => {
  assert.strictEqual(merkleRoot([]), sha256Hex(''));
  assert.throws(() => merkleProof([], 0), RangeError);
});
test('single leaf root is domain-separated, not the raw hash', () => {
  const [h] = leaves(1);
  const expected = require('node:crypto').createHash('sha256').update(Buffer.concat([Buffer.from([0]), Buffer.from(h, 'hex')])).digest('hex');
  assert.strictEqual(merkleRoot([h]), expected);
  assert.notStrictEqual(merkleRoot([h]), h);
});
test('two-leaf root matches manual construction', () => {
  const [a, b] = leaves(2);
  const c = require('node:crypto');
  const L = (x) => c.createHash('sha256').update(Buffer.concat([Buffer.from([0]), Buffer.from(x, 'hex')])).digest();
  const root = c.createHash('sha256').update(Buffer.concat([Buffer.from([1]), L(a), L(b)])).digest('hex');
  assert.strictEqual(merkleRoot([a, b]), root);
});
test('odd node is promoted, not duplicated', () => {
  const [a, b, c] = leaves(3);
  assert.notStrictEqual(merkleRoot([a, b, c]), merkleRoot([a, b, c, c]));
});
for (const n of [1, 2, 3, 5, 8]) {
  test(`proofs verify for every leaf, n=${n}`, () => {
    const hs = leaves(n); const root = merkleRoot(hs);
    for (let i = 0; i < n; i++) {
      const p = merkleProof(hs, i);
      assert.ok(verifyMerkleProof(hs[i], p, root), `leaf ${i}`);
      assert.ok(!verifyMerkleProof(sha256Hex('tampered'), p, root));
      if (p.length) {
        const bad = p.map((s) => ({ ...s })); bad[0].hash = sha256Hex('x');
        assert.ok(!verifyMerkleProof(hs[i], bad, root));
        assert.ok(!verifyMerkleProof(hs[i], p.slice(1), root));
        const flipped = p.map((s) => ({ ...s })); flipped[0].position = flipped[0].position === 'left' ? 'right' : 'left';
        assert.ok(!verifyMerkleProof(hs[i], flipped, root));
      }
    }
  });
}
test('different order or content gives different root; wrong root fails', () => {
  const hs = leaves(4);
  assert.notStrictEqual(merkleRoot(hs), merkleRoot([hs[1], hs[0], hs[2], hs[3]]));
  assert.ok(!verifyMerkleProof(hs[0], merkleProof(hs, 0), sha256Hex('nope')));
});
test('second-preimage: an inner node cannot pass as a leaf', () => {
  const hs = leaves(4); const root = merkleRoot(hs);
  const c = require('node:crypto');
  const L = (x) => c.createHash('sha256').update(Buffer.concat([Buffer.from([0]), Buffer.from(x, 'hex')])).digest();
  const inner = c.createHash('sha256').update(Buffer.concat([Buffer.from([1]), L(hs[0]), L(hs[1])])).digest('hex');
  assert.ok(!verifyMerkleProof(inner, [{ hash: merkleProof(hs, 2)[0].hash, position: 'right' }], root));
});
test('verify never throws on malformed input', () => {
  for (const [h, p, r] of [[null, [], 'x'], ['a'.repeat(64), null, 'x'], ['a'.repeat(64), [null], 'x'], ['a'.repeat(64), [{ hash: 'z', position: 'left' }], 'x'], ['a'.repeat(64), [{ hash: 'a'.repeat(64), position: 'up' }], 'x']])
    assert.strictEqual(verifyMerkleProof(h, p, r), false);
  assert.throws(() => merkleRoot(['nothex']), TypeError);
});
