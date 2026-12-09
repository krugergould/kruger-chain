'use strict';
const test = require('node:test');
const assert = require('node:assert');
const { canonicalize, sha256Hex } = require('../src/canonical');

test('sorts keys, no whitespace, nested stable', () => {
  assert.strictEqual(canonicalize({ b: 1, a: { d: [3, { z: 1, y: 2 }], c: null } }), '{"a":{"c":null,"d":[3,{"y":2,"z":1}]},"b":1}');
  assert.strictEqual(canonicalize({ a: 1, b: 2 }), canonicalize({ b: 2, a: 1 }));
  assert.strictEqual(canonicalize([[1, [2]], []]), '[[1,[2]],[]]');
});
test('arrays keep order', () => {
  assert.notStrictEqual(canonicalize([1, 2]), canonicalize([2, 1]));
});
test('rejects undefined, functions, NaN, Infinity with path', () => {
  assert.throws(() => canonicalize({ a: undefined }), /undefined.*\.a/);
  assert.throws(() => canonicalize([() => 1]), /function/);
  assert.throws(() => canonicalize({ n: NaN }), /non-finite/);
  assert.throws(() => canonicalize(Infinity), /non-finite/);
  assert.throws(() => canonicalize(1n), /bigint/);
  assert.throws(() => canonicalize(new Date()), /unsupported object/);
});
test('rejects cycles but allows shared (non-cyclic) references', () => {
  const a = { x: 1 }; a.self = a;
  assert.throws(() => canonicalize(a), /cyclic/);
  const shared = { k: 1 };
  assert.strictEqual(canonicalize({ p: shared, q: shared }), '{"p":{"k":1},"q":{"k":1}}');
});
test('-0 normalised, unicode escaped by JSON rules', () => {
  assert.strictEqual(canonicalize(-0), '0');
  assert.strictEqual(canonicalize('é"'), '"é\\""');
});
test('sha256Hex known vector', () => {
  assert.strictEqual(sha256Hex(''), 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
});
test('depth guard: nesting beyond 64 throws a RangeError with the path, never overflows the stack', () => {
  const nest = (d, obj) => { let v = 0; for (let i = 0; i < d; i++) v = obj ? { k: v } : [v]; return v; };
  assert.doesNotThrow(() => canonicalize(nest(64)));
  for (const d of [65, 100, 3400, 100000]) {
    for (const obj of [false, true]) {
      assert.throws(() => canonicalize(nest(d, obj)), (e) => e instanceof RangeError && e.code === 'CANONICAL_DEPTH' && /depth exceeds 64 at /.test(e.message));
    }
  }
  assert.throws(() => canonicalize({ a: { b: nest(70) } }), /at \.a\.b/);
});
