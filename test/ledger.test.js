'use strict';
const test = require('node:test');
const assert = require('node:assert');
const { randomUUID } = require('node:crypto');
const { Ledger } = require('../src/ledger');
const { generateKeyPair, signEntry, entryHash } = require('../src/crypto');
const { canonicalize } = require('../src/canonical');
const { computeBlockHash, createGenesis } = require('../src/block');

const T0 = Date.parse('2026-06-01T12:00:00.000Z');
const iso = (ms) => new Date(ms).toISOString();
const clone = (x) => JSON.parse(JSON.stringify(x));

function setup() {
  let now = T0;
  const clock = () => now;
  const ledger = new Ledger({ clock });
  const kp = generateKeyPair();
  const mkEntry = (over = {}) => signEntry({ id: randomUUID(), actor: kp.publicKey, ts: iso(now), type: 'event', payload: { enc: false, data: { n: 1 } }, ...over }, kp.privateKey);
  const tick = (ms = 1000) => { now += ms; };
  return { ledger, kp, mkEntry, tick, clock, set: (v) => { now = v; } };
}

// builds a 4-block chain (genesis + 3 sealed blocks, 2 entries each)
function build() {
  const s = setup();
  for (let b = 0; b < 3; b++) {
    s.tick(); s.ledger.append(s.mkEntry({ payload: { enc: false, data: { b, i: 0 } } }));
    s.ledger.append(s.mkEntry({ payload: { enc: false, data: { b, i: 1 } } }));
    s.ledger.seal();
  }
  return { ...s, blocks: clone(s.ledger.blocks) };
}
const codes = (r) => r.errors.map((e) => e.code);

test('genesis is real: zero prevHash, computed hash, valid', () => {
  const { ledger } = setup();
  const g = ledger.head;
  assert.strictEqual(g.index, 0); assert.strictEqual(g.prevHash, '0'.repeat(64)); assert.deepStrictEqual(g.entries, []);
  assert.strictEqual(g.hash, computeBlockHash(g)); assert.match(g.hash, /^[0-9a-f]{64}$/);
  assert.ok(Ledger.validate(ledger.blocks).valid);
});
test('append/seal happy path, linkage, proof', () => {
  const s = build();
  assert.ok(Ledger.validate(s.blocks).valid);
  assert.strictEqual(s.blocks.length, 4);
  assert.strictEqual(s.blocks[2].prevHash, s.blocks[1].hash);
  const id = s.blocks[2].entries[1].id;
  const p = s.ledger.proof(id);
  assert.strictEqual(p.blockIndex, 2); assert.strictEqual(p.blockHash, s.blocks[2].hash);
  assert.ok(Ledger.verifyProof(p));
  assert.ok(!Ledger.verifyProof({ ...p, entryHash: 'a'.repeat(64) }));
  assert.ok(!Ledger.verifyProof({ ...p, merkleRoot: 'b'.repeat(64) }));
  assert.ok(!Ledger.verifyProof(null));
  assert.strictEqual(s.ledger.proof('missing'), null);
});
test('seal returns null when nothing pending; pending not in chain', () => {
  const s = setup();
  assert.strictEqual(s.ledger.seal(), null);
  s.ledger.append(s.mkEntry());
  assert.strictEqual(s.ledger.pending.length, 1);
  assert.strictEqual(s.ledger.proof(s.ledger.pending[0].id), null);
});
test('checkpoint reflects head', () => {
  const s = build();
  assert.deepStrictEqual(s.ledger.checkpoint(), { index: 3, hash: s.blocks[3].hash, ts: s.blocks[3].ts });
});
test('append rejects: bad sig, duplicate id (pending and sealed), missing type, skew past/future, bad ts', () => {
  const s = setup();
  const e = s.mkEntry();
  assert.throws(() => s.ledger.append({ ...e, payload: { enc: false, data: { n: 2 } } }), /invalid signature/);
  assert.throws(() => s.ledger.append(s.mkEntry({ type: '' })), /type/);
  assert.throws(() => s.ledger.append(signEntry({ id: 'x', actor: s.kp.publicKey, ts: iso(T0), type: 5, payload: {} }, s.kp.privateKey)), /type/);
  s.ledger.append(e);
  assert.throws(() => s.ledger.append(e), /duplicate id/);
  s.ledger.seal();
  assert.throws(() => s.ledger.append(e), /duplicate id/);
  assert.throws(() => s.ledger.append(s.mkEntry({ ts: iso(T0 - 5 * 60 * 1000 - 1) })), /skew/);
  assert.throws(() => s.ledger.append(s.mkEntry({ ts: iso(T0 + 5 * 60 * 1000 + 1) })), /skew/);
  s.ledger.append(s.mkEntry({ ts: iso(T0 - 5 * 60 * 1000) }));
  assert.throws(() => s.ledger.append(s.mkEntry({ ts: 'yesterday' })), /ISO-8601/);
  assert.throws(() => s.ledger.append(null), TypeError);
});
test('skew window is configurable', () => {
  const kp = generateKeyPair();
  const l = new Ledger({ clock: () => T0, skewMs: 1000 });
  const mk = (ms) => signEntry({ id: randomUUID(), actor: kp.publicKey, ts: iso(T0 + ms), type: 't', payload: {} }, kp.privateKey);
  l.append(mk(900));
  assert.throws(() => l.append(mk(1500)), /skew/);
});
test('append stores a copy: mutating the caller object cannot alter the ledger', () => {
  const s = setup(); const e = s.mkEntry();
  s.ledger.append(e); e.payload.data.n = 999;
  s.ledger.seal();
  assert.ok(Ledger.validate(s.ledger.blocks).valid);
});
test('seal timestamps never go backwards', () => {
  const s = setup(); s.ledger.append(s.mkEntry()); const b1 = s.ledger.seal();
  s.set(T0 - 60000); s.ledger.append(s.mkEntry()); const b2 = s.ledger.seal();
  assert.ok(Date.parse(b2.ts) >= Date.parse(b1.ts));
  assert.ok(Ledger.validate(s.ledger.blocks).valid);
});
test('constructor loads valid chain, throws (fail closed) on invalid', () => {
  const s = build();
  const l2 = new Ledger({ blocks: s.blocks, clock: s.clock });
  assert.strictEqual(l2.head.hash, s.blocks[3].hash);
  assert.throws(() => l2.append(s.blocks[1].entries[0]), /duplicate id/);
  const bad = clone(s.blocks); bad[1].entries[0].payload.data.b = 'evil';
  assert.throws(() => new Ledger({ blocks: bad }), (e) => Array.isArray(e.errors) && e.errors.length > 0);
});

// ---------- adversarial ----------
test('ADV edit payload after sealing', () => {
  const { blocks } = build();
  blocks[2].entries[0].payload.data.b = 'tampered';
  const r = Ledger.validate(blocks);
  assert.ok(!r.valid);
  assert.ok(codes(r).includes('ENTRY_SIGNATURE')); assert.ok(codes(r).includes('MERKLE_ROOT'));
  assert.ok(r.errors.every((e) => e.blockIndex === 2));
});
test('ADV edit payload AND re-sign AND fix merkle/hash locally: next block linkage still breaks', () => {
  const s = build(); const blocks = s.blocks;
  const b = blocks[1];
  b.entries[0] = signEntry({ ...b.entries[0], payload: { enc: false, data: { forged: true } } }, s.kp.privateKey);
  b.merkleRoot = require('../src/merkle').merkleRoot(b.entries.map(entryHash));
  b.hash = computeBlockHash(b);
  const r = Ledger.validate(blocks);
  assert.ok(!r.valid); assert.ok(codes(r).includes('PREV_HASH')); assert.strictEqual(r.errors[0].blockIndex, 2);
});
test('ADV delete a block from the middle', () => {
  const { blocks } = build();
  blocks.splice(2, 1);
  const r = Ledger.validate(blocks);
  assert.ok(!r.valid); assert.ok(codes(r).includes('INDEX')); assert.ok(codes(r).includes('PREV_HASH'));
});
test('ADV reorder blocks', () => {
  const { blocks } = build();
  [blocks[1], blocks[2]] = [blocks[2], blocks[1]];
  const r = Ledger.validate(blocks);
  assert.ok(!r.valid); assert.ok(codes(r).includes('INDEX')); assert.ok(codes(r).includes('PREV_HASH'));
});
test('ADV swap an entry between blocks', () => {
  const { blocks } = build();
  const tmp = blocks[1].entries[0]; blocks[1].entries[0] = blocks[3].entries[0]; blocks[3].entries[0] = tmp;
  const r = Ledger.validate(blocks);
  assert.ok(!r.valid);
  const m = r.errors.filter((e) => e.code === 'MERKLE_ROOT').map((e) => e.blockIndex).sort();
  assert.deepStrictEqual(m, [1, 3]);
});
test('ADV forge a signature (other key, and random bytes)', () => {
  const s = build(); const blocks = s.blocks;
  const evil = generateKeyPair();
  const forged = signEntry({ ...blocks[1].entries[0], actor: evil.publicKey }, evil.privateKey);
  assert.throws(() => s.ledger.append({ ...forged, actor: s.kp.publicKey }), /invalid signature/);
  blocks[1].entries[0].sig = Buffer.alloc(64, 7).toString('base64url');
  assert.ok(codes(Ledger.validate(blocks)).includes('ENTRY_SIGNATURE'));
  const s2 = setup();
  assert.throws(() => s2.ledger.append({ ...s2.mkEntry(), sig: Buffer.alloc(64, 1).toString('base64url') }), /invalid signature/);
});
test('ADV replay: duplicate id across blocks is caught by validate even when internally consistent', () => {
  const s = build(); const blocks = s.blocks;
  const replay = clone(blocks[1].entries[0]);
  const prev = blocks[3];
  const nb = require('../src/block').createBlock({ index: 4, ts: prev.ts, prevHash: prev.hash, entries: [replay] });
  blocks.push(nb);
  const r = Ledger.validate(blocks);
  assert.ok(!r.valid); assert.deepStrictEqual(codes(r), ['DUPLICATE_ID']); assert.strictEqual(r.errors[0].blockIndex, 4);
  assert.throws(() => s.ledger.append(replay), /duplicate id/);
});
test('ADV non-monotonic block timestamps', () => {
  const { blocks } = build();
  const b = blocks[2]; b.ts = '2000-01-01T00:00:00.000Z'; b.hash = computeBlockHash(b);
  blocks[3].prevHash = b.hash; blocks[3].hash = computeBlockHash(blocks[3]);
  assert.ok(codes(Ledger.validate(blocks)).includes('TS_NOT_MONOTONIC'));
});
test('ADV bad genesis shape', () => {
  const { blocks } = build();
  blocks[0].prevHash = 'f'.repeat(64);
  assert.ok(codes(Ledger.validate(blocks)).includes('GENESIS_SHAPE'));
  assert.ok(!Ledger.validate([]).valid); assert.ok(!Ledger.validate(null).valid); assert.ok(!Ledger.validate([null]).valid);
});
test('ADV truncate tail: validate alone cannot detect it, pinned checkpoint can', () => {
  const s = build();
  const cp = s.ledger.checkpoint();
  const truncated = s.blocks.slice(0, 2);
  assert.ok(Ledger.validate(truncated).valid, 'plain validate accepts a truncated chain');
  const r = Ledger.verifyAgainstCheckpoint(truncated, cp);
  assert.ok(!r.valid); assert.deepStrictEqual(codes(r), ['CHECKPOINT_TRUNCATED']);
  assert.ok(Ledger.verifyAgainstCheckpoint(s.blocks, cp).valid);
  // chain that grew after pinning still matches
  s.tick(); s.ledger.append(s.mkEntry()); s.ledger.seal();
  assert.ok(Ledger.verifyAgainstCheckpoint(s.ledger.blocks, cp).valid);
  // rewritten history with same length fails
  const alt = setup(); alt.tick(); alt.ledger.append(alt.mkEntry()); alt.ledger.seal();
  alt.ledger.append(alt.mkEntry()); alt.ledger.seal(); alt.ledger.append(alt.mkEntry()); alt.ledger.seal();
  const r2 = Ledger.verifyAgainstCheckpoint(alt.ledger.blocks, cp);
  assert.ok(codes(r2).includes('CHECKPOINT_MISMATCH'));
  assert.ok(codes(Ledger.verifyAgainstCheckpoint(s.blocks, null)).includes('CHECKPOINT_MALFORMED'));
});
test('ADV [object Object] collision is impossible', () => {
  const s = setup();
  const a = s.mkEntry({ id: 'a', payload: { enc: false, data: { x: { deep: 1 } } } });
  const b = s.mkEntry({ id: 'a', payload: { enc: false, data: { x: { deep: 2 } } } });
  assert.notStrictEqual(entryHash(a), entryHash(b));
  assert.notStrictEqual(canonicalize({ p: { q: 1 } }), canonicalize({ p: { q: 2 } }));
  assert.ok(!canonicalize({ p: { q: 1 } }).includes('[object Object]'));
  // and the block-level commitment differs
  const l1 = new Ledger({ clock: s.clock }); const l2 = new Ledger({ clock: s.clock });
  l1.append(a); l2.append(b);
  assert.notStrictEqual(l1.seal(T0).merkleRoot, l2.seal(T0).merkleRoot);
});
test('validate reports all errors with block indexes', () => {
  const { blocks } = build();
  blocks[1].entries[0].type = 'x'; blocks[3].entries[1].payload.data.i = 9;
  const r = Ledger.validate(blocks);
  const idx = new Set(r.errors.map((e) => e.blockIndex));
  assert.ok(idx.has(1) && idx.has(3));
});
test('genesis helper determinism', () => {
  assert.deepStrictEqual(createGenesis('2026-01-01T00:00:00Z'), createGenesis('2026-01-01T00:00:00Z'));
});
