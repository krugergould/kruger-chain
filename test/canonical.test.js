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
