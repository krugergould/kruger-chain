'use strict';
const test = require('node:test');
const assert = require('node:assert');
const { randomUUID } = require('node:crypto');
const { Ledger } = require('../src/ledger');
const { generateKeyPair, signEntry, entryHash, entryLeaf } = require('../src/crypto');
const { assertEntryLimits } = require('../src/ledger');
const { createBlock, parseTs } = require('../src/block');
const { merkleRoot, merkleProof } = require('../src/merkle');
const { sha256Hex } = require('../src/canonical');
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
  const mkEntry = (over = {}) => signEntry({ id: randomUUID(), ledger: ledger.id, actor: kp.publicKey, ts: iso(now), type: 'event', payload: { enc: false, data: { n: 1 } }, ...over }, kp.privateKey);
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
  assert.strictEqual(p.header.index, 2); assert.strictEqual(p.blockHash, s.blocks[2].hash);
  assert.strictEqual(p.leafIndex, 1); assert.strictEqual(p.treeSize, 2);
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
  assert.strictEqual(s.ledger.id, s.blocks[0].hash);
});
test('append rejects: bad sig, duplicate id (pending and sealed), missing type, skew past/future, bad ts', () => {
  const s = setup();
  const e = s.mkEntry();
  assert.throws(() => s.ledger.append({ ...e, payload: { enc: false, data: { n: 2 } } }), /invalid signature/);
  assert.throws(() => s.ledger.append(s.mkEntry({ type: '' })), /type/);
  assert.throws(() => s.ledger.append(signEntry({ id: 'x', ledger: s.ledger.id, actor: s.kp.publicKey, ts: iso(T0), type: 5, payload: {} }, s.kp.privateKey)), /type/);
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
  const mk = (ms) => signEntry({ id: randomUUID(), ledger: l.id, actor: kp.publicKey, ts: iso(T0 + ms), type: 't', payload: {} }, kp.privateKey);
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
  b.merkleRoot = require('../src/merkle').merkleRoot(b.entries.map(entryLeaf));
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


// ================= security regression tests =================
const rejectsWith = (fn, code) => assert.throws(fn, (e) => e.code === code, `expected code ${code}`);
const nested = (depth, kind = 'array') => {
  let v = 'leaf';
  for (let i = 0; i < depth; i++) v = kind === 'array' ? [v] : { k: v };
  return v;
};

test('F1 forged proof: fake merkleRoot + real blockHash is NOT valid and NOT anchored', () => {
  const s = build();
  const real = s.ledger.proof(s.blocks[2].entries[0].id);
  const cp = { index: 2, hash: s.blocks[2].hash };
  assert.ok(Ledger.verifyProofAgainstCheckpoint(real, cp).anchored);
  // attacker invents an entry and a whole fake tree, but reuses the genuine blockHash and header
  const fakeEntryHash = sha256Hex('never happened');
  const fakeSig = Buffer.alloc(64, 9).toString('base64url');
  const fakeLeaf = sha256Hex(canonicalize({ entryHash: fakeEntryHash, sig: fakeSig }));
  const fakeRoot = merkleRoot([fakeLeaf, sha256Hex('x')]);
  const forged = { ...real, entryHash: fakeEntryHash, sig: fakeSig, leafIndex: 0, proof: merkleProof([fakeLeaf, sha256Hex('x')], 0), merkleRoot: fakeRoot };
  assert.strictEqual(Ledger.verifyProof(forged), false);
  const r = Ledger.verifyProofAgainstCheckpoint(forged, cp);
  assert.strictEqual(r.anchored, false); assert.strictEqual(r.valid, false);
});
test('F1 proof cannot be reused with another leafIndex, treeSize, header or block', () => {
  const s = build();
  const p = s.ledger.proof(s.blocks[2].entries[0].id);
  assert.ok(Ledger.verifyProof(p));
  assert.ok(!Ledger.verifyProof({ ...p, leafIndex: 1 }));
  assert.ok(!Ledger.verifyProof({ ...p, treeSize: 3 }));
  assert.ok(!Ledger.verifyProof({ ...p, treeSize: 3, header: { ...p.header, entryCount: 3 } }));
  assert.ok(!Ledger.verifyProof({ ...p, header: { ...p.header, entryCount: 3 } }));
  assert.ok(!Ledger.verifyProof({ ...p, header: { ...p.header, index: 3 } }));
  assert.ok(!Ledger.verifyProof({ ...p, header: { ...p.header, ts: '2030-01-01T00:00:00.000Z' } }));
  assert.ok(!Ledger.verifyProof({ ...p, header: { ...p.header, extra: 1 } }));
  assert.ok(!Ledger.verifyProof({ ...p, blockHash: s.blocks[3].hash }));
  assert.ok(!Ledger.verifyProof({ ...p, sig: Buffer.alloc(64, 1).toString('base64url') }));
  assert.ok(!Ledger.verifyProof({ ...p, proof: [] }));
  assert.ok(!Ledger.verifyProof({ ...p, proof: [{ ...p.proof[0], position: p.proof[0].position === 'left' ? 'right' : 'left' }] }));
  for (const g of [null, undefined, 1, 'x', [], {}, { ...p, header: null }, { ...p, leafIndex: 1.5 }, { ...p, leafIndex: -1 }]) assert.strictEqual(Ledger.verifyProof(g), false);
});
test('F1 verifyProofAgainstCheckpoint: anchored needs matching hash AND index', () => {
  const s = build();
  const p = s.ledger.proof(s.blocks[1].entries[1].id);
  const ok = Ledger.verifyProofAgainstCheckpoint(p, { index: 1, hash: s.blocks[1].hash });
  assert.deepStrictEqual({ valid: ok.valid, anchored: ok.anchored, n: ok.errors.length }, { valid: true, anchored: true, n: 0 });
  const wrongHash = Ledger.verifyProofAgainstCheckpoint(p, { index: 1, hash: s.blocks[3].hash });
  assert.ok(wrongHash.valid && !wrongHash.anchored && wrongHash.errors.length > 0);
  const wrongIdx = Ledger.verifyProofAgainstCheckpoint(p, { index: 3, hash: s.blocks[1].hash });
  assert.ok(wrongIdx.valid && !wrongIdx.anchored);
  assert.ok(!Ledger.verifyProofAgainstCheckpoint(p, null).anchored);
  assert.ok(!Ledger.verifyProofAgainstCheckpoint(null, { index: 1, hash: 'a' }).anchored);
});
test('F1 proofs for a 5-entry block verify for every index (odd promotion) and not across indexes', () => {
  const s = setup(); s.tick();
  for (let i = 0; i < 5; i++) s.ledger.append(s.mkEntry());
  s.ledger.seal();
  const ids = s.ledger.blocks[1].entries.map((e) => e.id);
  const ps = ids.map((id) => s.ledger.proof(id));
  ps.forEach((p, i) => { assert.ok(Ledger.verifyProof(p), `idx ${i}`); assert.strictEqual(p.leafIndex, i); });
  assert.ok(!Ledger.verifyProof({ ...ps[0], leafIndex: 4 }));
  assert.ok(!Ledger.verifyProof({ ...ps[4], leafIndex: 3 }));
});

test('F2 assertEntryLimits: depth/nodes/string/keys/array limits, cleanly, with no recursion', () => {
  const base = { id: 'x', payload: { enc: false, data: null } };
  for (const depth of [100, 3400, 100000]) {
    for (const kind of ['array', 'object']) {
      assert.throws(() => assertEntryLimits({ ...base, payload: { enc: false, data: nested(depth, kind) } }), (e) => e.code === 'ENTRY_LIMITS' && e instanceof RangeError, `${kind} ${depth}`);
    }
  }
  assert.doesNotThrow(() => assertEntryLimits({ ...base, payload: { enc: false, data: nested(28) } }));
  assert.throws(() => assertEntryLimits({ ...base, payload: { enc: false, data: nested(31) } }), /deeper/);
  assert.throws(() => assertEntryLimits({ s: 'a'.repeat(65537) }), /string/);
  assert.throws(() => assertEntryLimits({ s: 'é'.repeat(40000) }), /string/); // bytes, not chars
  assert.doesNotThrow(() => assertEntryLimits({ s: 'a'.repeat(65536) }));
  assert.throws(() => assertEntryLimits({ a: new Array(10001).fill(0) }), /array/);
  assert.throws(() => assertEntryLimits({ o: Object.fromEntries(Array.from({ length: 1001 }, (_, i) => [`k${i}`, 1])) }), /keys/);
  assert.throws(() => assertEntryLimits({ a: Array.from({ length: 11 }, () => new Array(1000).fill(0)) }), /values/);
  const cyc = { a: 1 }; cyc.self = cyc;
  assert.throws(() => assertEntryLimits(cyc), (e) => e.code === 'ENTRY_LIMITS');
  for (const bad of [null, 1, 'x', []]) assert.throws(() => assertEntryLimits(bad), TypeError);
});
test('F2 deeply nested signed-looking entry is rejected BEFORE hashing; ledger stays usable and sealable', () => {
  const s = setup();
  for (const depth of [40, 100, 3400, 100000]) {
    const e = { id: randomUUID(), ledger: s.ledger.id, actor: s.kp.publicKey, ts: iso(T0), type: 'event', payload: { enc: false, data: nested(depth) }, sig: Buffer.alloc(64, 3).toString('base64url') };
    rejectsWith(() => s.ledger.append(e), 'ENTRY_LIMITS'); // old code: 'invalid signature' / stack overflow, never a limits error
  }
  // a really signed depth-40 entry (below canonicalize's own 64 cap) is also refused by the limits
  rejectsWith(() => s.ledger.append(s.mkEntry({ payload: { enc: false, data: nested(40) } })), 'ENTRY_LIMITS');
  assert.strictEqual(s.ledger.pending.length, 0);
  s.ledger.append(s.mkEntry()); const b = s.ledger.seal();
  assert.ok(b); assert.doesNotThrow(() => JSON.stringify(s.ledger.blocks));
  assert.ok(Ledger.validate(s.ledger.blocks).valid);
});
test('F2 validate rejects stored over-limit / deeply nested entries without overflowing', () => {
  const s = build();
  const blocks = s.blocks;
  blocks[1].entries[0].payload.data = nested(100000);
  const r = Ledger.validate(blocks);
  assert.ok(!r.valid); assert.ok(codes(r).includes('ENTRY_LIMITS'));
  assert.throws(() => new Ledger({ blocks }), (e) => e.errors.some((x) => x.code === 'ENTRY_LIMITS'));
});

test('F3 extra property on a block is rejected by validate and by the constructor', () => {
  const s = build();
  const blocks = s.blocks; blocks[2].note = 'covered by no hash';
  const r = Ledger.validate(blocks);
  assert.ok(!r.valid); assert.ok(codes(r).includes('BLOCK_UNKNOWN_FIELD')); assert.strictEqual(r.errors.find((e) => e.code === 'BLOCK_UNKNOWN_FIELD').blockIndex, 2);
  assert.throws(() => new Ledger({ blocks }), (e) => e.errors.some((x) => x.code === 'BLOCK_UNKNOWN_FIELD'));
  const b2 = s.blocks; delete b2[1].hash;
  assert.ok(codes(Ledger.validate(b2)).includes('BLOCK_MISSING_FIELD'));
});
test('F3 extra entry property is rejected by validate and by append', () => {
  const s = build();
  const blocks = s.blocks; blocks[1].entries[0].extra = 1;
  assert.ok(codes(Ledger.validate(blocks)).includes('ENTRY_UNKNOWN_FIELD'));
  rejectsWith(() => s.ledger.append({ ...s.mkEntry(), extra: 1 }), 'ENTRY_UNKNOWN_FIELD');
});
test('F3 all 15 non-canonical base64url spellings of a signature are rejected (append and validate)', () => {
  const s = build();
  const e = s.blocks[1].entries[0];
  assert.strictEqual(e.sig.length, 86);
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
  const last = alphabet.indexOf(e.sig[85]);
  let variants = 0;
  for (let low = 0; low < 16; low++) {
    const c = alphabet[(last & ~15) | low];
    if (c === e.sig[85]) continue;
    const variant = e.sig.slice(0, 85) + c;
    assert.ok(Buffer.from(variant, 'base64url').equals(Buffer.from(e.sig, 'base64url')), 'same signature bytes');
    variants++;
    rejectsWith(() => s.ledger.append({ ...s.mkEntry(), sig: variant }), 'ENTRY_SIGNATURE');
    const blocks = s.blocks; blocks[1].entries[0].sig = variant;
    assert.ok(!Ledger.validate(blocks).valid, 'chain with respelled signature must not validate');
  }
  assert.strictEqual(variants, 15);
  const padded = s.blocks; padded[1].entries[0].sig = e.sig + '==';
  assert.ok(!Ledger.validate(padded).valid);
});
test('F3 signature is committed into the Merkle leaf and block root', () => {
  const s = build();
  const e = s.blocks[1].entries[0];
  const other = { ...e, sig: Buffer.alloc(64, 5).toString('base64url') };
  assert.notStrictEqual(entryLeaf(e), entryLeaf(other));
  assert.strictEqual(entryHash(e), entryHash(other)); // entryHash alone does not cover sig, the leaf does
  assert.strictEqual(entryLeaf(e), sha256Hex(canonicalize({ entryHash: entryHash(e), sig: e.sig })));
  const blocks = s.blocks; blocks[1].entries[0] = other;
  assert.ok(codes(Ledger.validate(blocks)).includes('MERKLE_ROOT'));
  assert.notStrictEqual(createBlock({ index: 1, ts: T0, prevHash: s.blocks[0].hash, entries: [e] }).merkleRoot, createBlock({ index: 1, ts: T0, prevHash: s.blocks[0].hash, entries: [other] }).merkleRoot);
});

test('F12 strict timestamps: calendar-invalid, offsets, short millis, garbage are rejected for entries', () => {
  const s = setup();
  for (const ts of ['2026-02-31T00:00:00Z', '2026-06-01T12:00:00.000+00:00', '2026-06-01T12:00:00+00:00', '2026-06-01T12:00:00.5Z', '2026-06-01T12:00:00.123456Z', '2026-06-01T12:00:60.000Z', '2026-06-01 12:00:00Z', '2026-13-01T00:00:00Z', '2026-06-01T24:00:00Z']) {
    rejectsWith(() => s.ledger.append(s.mkEntry({ ts })), 'ENTRY_TS');
  }
  s.ledger.append(s.mkEntry({ ts: '2026-06-01T12:00:00Z' })); // no millis is fine
  s.ledger.append(s.mkEntry({ ts: '2026-06-01T12:00:00.250Z' }));
  assert.ok(Number.isNaN(parseTs('2026-02-31T00:00:00Z'))); assert.strictEqual(parseTs('2026-06-01T12:00:00Z'), T0);
});
test('F12 block ts in a stored chain must be strict; sealing cannot run ahead of the clock + skew', () => {
  const s = build();
  const blocks = s.blocks; const b = blocks[3];
  b.ts = '2026-06-01T12:00:03.000+00:00'; b.hash = computeBlockHash(b);
  assert.ok(codes(Ledger.validate(blocks)).includes('TS_INVALID'));
  const b2 = s.blocks; b2[3].ts = '2026-02-31T00:00:00Z'; b2[3].hash = computeBlockHash(b2[3]);
  assert.ok(codes(Ledger.validate(b2)).includes('TS_INVALID'));
  const t = setup(); t.ledger.append(t.mkEntry());
  rejectsWith(() => t.ledger.seal(T0 + 5 * 60 * 1000 + 1), 'SEAL_TS_FUTURE');
  assert.strictEqual(t.ledger.pending.length, 1);
  assert.ok(t.ledger.seal(T0 + 5 * 60 * 1000));
});

test('F16 ledger id = genesis hash; deterministic given genesisTs; different ts -> different id', () => {
  const a = new Ledger({ clock: () => T0, genesisTs: '2026-01-01T00:00:00Z' });
  const b = new Ledger({ clock: () => T0 + 99, genesisTs: '2026-01-01T00:00:00Z' });
  const c = new Ledger({ clock: () => T0 });
  assert.match(a.id, /^[0-9a-f]{64}$/); assert.strictEqual(a.id, b.id); assert.strictEqual(a.id, a.blocks[0].hash);
  assert.notStrictEqual(a.id, c.id);
  assert.strictEqual(new Ledger({ blocks: a.blocks }).id, a.id);
});
test('F16 cross-ledger replay: an entry signed for ledger A is rejected by ledger B, and by validate of B\'s chain', () => {
  const kp = generateKeyPair();
  const A = new Ledger({ clock: () => T0, genesisTs: '2026-01-01T00:00:00Z' });
  const B = new Ledger({ clock: () => T0, genesisTs: '2026-01-02T00:00:00Z' });
  const mk = (ledger, over = {}) => signEntry({ id: randomUUID(), ledger, actor: kp.publicKey, ts: iso(T0), type: 't', payload: { enc: false, data: 1 }, ...over }, kp.privateKey);
  const e = mk(A.id);
  A.append(e);
  rejectsWith(() => B.append(e), 'ENTRY_LEDGER');
  assert.throws(() => B.append(e), /signed for ledger/);
  rejectsWith(() => B.append(signEntry((({ ledger, sig, ...r }) => r)(e), kp.privateKey)), 'ENTRY_LEDGER'); // missing ledger
  // operator splices the foreign entry into B's chain and fixes every hash: validate still refuses
  const g = B.blocks[0];
  const blk = createBlock({ index: 1, ts: T0, prevHash: g.hash, entries: [e] });
  const r = Ledger.validate([JSON.parse(JSON.stringify(g)), JSON.parse(JSON.stringify(blk))]);
  assert.ok(!r.valid); assert.deepStrictEqual(codes(r), ['ENTRY_LEDGER']);
  B.append(mk(B.id)); assert.ok(B.seal());
});
