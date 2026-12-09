'use strict';
const test = require('node:test');
const assert = require('node:assert');
const { randomBytes } = require('node:crypto');
const { generateKeyPair } = require('../src/crypto');
const { Ledger } = require('../src/ledger');
const audit = require('../src/audit');
const kcp = require('../src/checkpoint');
const { makeChain, cpAt, signed } = require('./fixtures');

const blocksOf = (l) => l.blocks.map((b) => structuredClone(b));

// ------------------------------------------------------------ checkCheckpoint

test('coverage: full when the head is the checkpoint, partial (with the count) when blocks follow it, none on failure', () => {
  const { ledger } = makeChain({ blocks: 4 });
  const blocks = blocksOf(ledger);
  const full = audit.checkCheckpoint(blocks, cpAt(ledger, 4));
  assert.deepStrictEqual([full.coverage, full.checkpointIndex, full.headIndex, full.blocksAfterCheckpoint, full.errors.length], ['full', 4, 4, 0, 0]);
  const part = audit.checkCheckpoint(blocks, cpAt(ledger, 2));
  assert.deepStrictEqual([part.coverage, part.checkpointIndex, part.headIndex, part.blocksAfterCheckpoint, part.errors.length], ['partial', 2, 4, 2, 0]);
  assert.strictEqual(audit.unprotectedText(2), '2 block(s) after the checkpoint are not protected by it');
  const bad = audit.checkCheckpoint(blocks, { ...cpAt(ledger, 2), hash: 'e'.repeat(64) });
  assert.strictEqual(bad.coverage, 'none');
  assert.strictEqual(bad.errors[0].code, 'CHECKPOINT_MISMATCH');
});

test('a checkpoint of a different ledger reports CHECKPOINT_LEDGER first and never says history was rewritten', () => {
  const a = makeChain({ blocks: 2 }).ledger;
  const b = makeChain({ blocks: 4 }).ledger;
  const foreign = audit.checkCheckpoint(blocksOf(a), cpAt(b, 4)); // index 4 does not even exist in `a`: still no TRUNCATED/MISMATCH
  assert.strictEqual(foreign.errors.length, 1);
  assert.strictEqual(foreign.errors[0].code, 'CHECKPOINT_LEDGER');
  assert.strictEqual(foreign.errors[0].message, `this checkpoint belongs to a different ledger (${b.id}), not this chain (${a.id})`);
  assert.ok(!/rewrit/i.test(JSON.stringify(foreign)));
  assert.strictEqual(foreign.coverage, 'none');
});

test('malformed checkpoints get their own error, legacy (no ledger) is refused unless allowed', () => {
  const { ledger } = makeChain({ blocks: 2 });
  const blocks = blocksOf(ledger);
  const good = cpAt(ledger, 2);
  for (const bad of [null, [], 'x', { ...good, hash: '00' }, { ...good, index: -1 }, { ...good, index: 1.5 }, { ...good, index: '2' }, { ...good, ledger: 'zz' }, { ...good, ts: 5 }]) {
    const r = audit.checkCheckpoint(blocks, bad);
    assert.strictEqual(r.errors[0].code, 'CHECKPOINT_MALFORMED', JSON.stringify(bad));
    assert.ok(!/rewrit/i.test(r.errors[0].message));
  }
  const { ledger: _l, ...legacy } = good; // eslint-disable-line no-unused-vars
  const refused = audit.checkCheckpoint(blocks, legacy);
  assert.strictEqual(refused.errors[0].code, 'CHECKPOINT_LEGACY');
  assert.strictEqual(refused.coverage, 'none');
  const allowed = audit.checkCheckpoint(blocks, legacy, { allowLegacy: true });
  assert.strictEqual(allowed.errors.length, 0);
  assert.strictEqual(allowed.coverage, 'full');
});

test('CHECKPOINT_TRUNCATED states heights unambiguously', () => {
  const { ledger } = makeChain({ blocks: 4 });
  const cp = cpAt(ledger, 4);
  const short = blocksOf(ledger).slice(0, 4); // genesis + 3 blocks
  const r = audit.checkCheckpoint(short, cp);
  assert.strictEqual(r.errors[0].code, 'CHECKPOINT_TRUNCATED');
  assert.match(r.errors[0].message, /chain has 4 blocks including genesis/);
  assert.match(r.errors[0].message, /checkpoint needs index 4/);
});

test('signed checkpoints: verified with the expected signer, refused when unsigned, wrong signer or modified', () => {
  const { ledger } = makeChain({ blocks: 2 });
  const blocks = blocksOf(ledger);
  const signer = generateKeyPair();
  const other = generateKeyPair();
  const cp = kcp.signCheckpoint(cpAt(ledger, 2), signer.privateKey);
  assert.strictEqual(cp.signer, signer.publicKey);
  assert.strictEqual(audit.checkCheckpoint(blocks, cp, { signer: signer.publicKey }).errors.length, 0);
  assert.strictEqual(audit.checkCheckpoint(blocks, cpAt(ledger, 2), { signer: signer.publicKey }).errors[0].code, 'CHECKPOINT_UNSIGNED');
  assert.strictEqual(audit.checkCheckpoint(blocks, cp, { signer: other.publicKey }).errors[0].code, 'CHECKPOINT_SIGNER');
  const forged = { ...cp, ts: '2020-01-01T00:00:00.000Z' };
  assert.strictEqual(audit.checkCheckpoint(blocks, forged, { signer: signer.publicKey }).errors[0].code, 'CHECKPOINT_SIGNATURE');
  const resigned = { ...cp, signer: other.publicKey };
  assert.strictEqual(audit.checkCheckpoint(blocks, resigned, { signer: other.publicKey }).errors[0].code, 'CHECKPOINT_SIGNATURE');
  // without a required signer an attached signature is reported as NOT checked
  assert.strictEqual(audit.checkCheckpoint(blocks, cp).signature.ok, null);
  assert.throws(() => kcp.signCheckpoint({ index: 1, hash: 'a'.repeat(64), ts: 'x' }, signer.privateKey), /ledger/);
});

// ------------------------------------------------------------ proofs

test('proofFindings names the field that does not match', () => {
  const { ledger, ids } = makeChain({ blocks: 3 });
  const p = ledger.proof(ids[1][0]);
  assert.deepStrictEqual(audit.proofFindings(p), []);
  const merkle = audit.proofFindings({ ...p, merkleRoot: 'c'.repeat(64) });
  assert.strictEqual(merkle[0].code, 'PROOF_INVALID');
  assert.strictEqual(merkle[merkle.length - 1].field, 'merkleRoot');
  const blockHash = audit.proofFindings({ ...p, blockHash: 'd'.repeat(64) });
  assert.strictEqual(blockHash[blockHash.length - 1].field, 'blockHash');
  const header = audit.proofFindings({ ...p, header: { ...p.header, ts: '2001-01-01T00:00:00.000Z' } });
  assert.strictEqual(header[header.length - 1].field, 'blockHash'); // a header edit surfaces as a blockHash mismatch and says so
  assert.match(header[header.length - 1].message, /header field/);
  const entry = audit.proofFindings({ ...p, entryHash: 'b'.repeat(64) });
  assert.match(entry[entry.length - 1].field, /entryHash/);
  assert.strictEqual(audit.proofFindings({ ...p, header: { ...p.header, index: 0 } })[0].field, 'header.index');
  assert.strictEqual(audit.proofFindings({ ...p, merkleRoot: 'xyz' })[0].field, 'merkleRoot');
  assert.strictEqual(audit.proofFindings(null)[0].field, 'proof');
});

test('proofThroughChain anchors an OLDER proof through a later checkpoint, and refuses newer-than-checkpoint or foreign proofs', () => {
  const { ledger, ids } = makeChain({ blocks: 4 });
  const blocks = blocksOf(ledger);
  const cpInfo = audit.checkCheckpoint(blocks, cpAt(ledger, 3));
  const old = audit.proofThroughChain(ledger.proof(ids[0][1]), blocks, cpInfo);
  assert.strictEqual(old.valid, true);
  assert.strictEqual(old.anchored, true);
  const after = audit.proofThroughChain(ledger.proof(ids[3][0]), blocks, cpInfo); // block 4 is after checkpoint 3
  assert.strictEqual(after.matchesChain, true);
  assert.strictEqual(after.anchored, false);
  assert.match(after.note, /after the checkpoint/);
  const other = makeChain({ blocks: 4 });
  const foreign = audit.proofThroughChain(other.ledger.proof(other.ids[0][0]), blocks, cpInfo);
  assert.strictEqual(foreign.anchored, false);
  assert.strictEqual(foreign.errors[foreign.errors.length - 1].code, 'PROOF_CHAIN_MISMATCH');
  assert.match(foreign.errors[foreign.errors.length - 1].message, /blockHash/);
  const noCp = audit.proofThroughChain(ledger.proof(ids[0][0]), blocks, null);
  assert.strictEqual(noCp.anchored, false);
  const tooFar = audit.proofThroughChain(ledger.proof(ids[3][0]), blocks.slice(0, 3), cpInfo);
  assert.strictEqual(tooFar.errors[tooFar.errors.length - 1].code, 'PROOF_BLOCK_MISSING');
});

// ------------------------------------------------------------ audit verdicts

const status = (r, id) => r.sections.find((s) => s.id === id).status;

test('audit: head == checkpoint, everything provided passes => AUTHENTIC, exit 0', () => {
  const { ledger, ids, entries } = makeChain({ blocks: 3 });
  const r = audit.runAudit({ blocks: blocksOf(ledger), checkpoint: cpAt(ledger, 3), proof: ledger.proof(ids[0][0]), entry: entries[0] });
  assert.strictEqual(r.verdict, 'AUTHENTIC');
  assert.strictEqual(r.exitCode, 0);
  assert.strictEqual(r.coverage, 'full');
  for (const id of ['chain', 'identity', 'coverage', 'truncation', 'proof', 'authorship']) assert.strictEqual(status(r, id), 'pass', id);
  assert.strictEqual(status(r, 'decryption'), 'skipped');
  assert.match(audit.formatAudit(r), /Chain integrity[\s\S]*Ledger identity[\s\S]*Checkpoint coverage[\s\S]*Truncation[\s\S]*Proof anchoring[\s\S]*Entry authorship[\s\S]*Decryption/);
});

test('audit: no checkpoint is INCONCLUSIVE (exit 3), never AUTHENTIC, even for a perfect chain; --require-head makes it exit 2', () => {
  const { ledger } = makeChain({ blocks: 3 });
  const r = audit.runAudit({ blocks: blocksOf(ledger) });
  assert.strictEqual(r.verdict, 'INCONCLUSIVE');
  assert.strictEqual(r.exitCode, 3);
  assert.match(r.summary, /without a checkpoint/);
  assert.strictEqual(status(r, 'truncation'), 'inconclusive');
  const rh = audit.runAudit({ blocks: blocksOf(ledger), requireHead: true });
  assert.strictEqual(rh.exitCode, 2);
});

test('audit: blocks after the checkpoint => partial coverage, exit 3, says how many are unprotected; --require-head => exit 2', () => {
  const { ledger } = makeChain({ blocks: 4 });
  const r = audit.runAudit({ blocks: blocksOf(ledger), checkpoint: cpAt(ledger, 2) });
  assert.strictEqual(r.exitCode, 3);
  assert.strictEqual(r.coverage, 'partial');
  assert.strictEqual(r.blocksAfterCheckpoint, 2);
  assert.match(r.summary, /2 block\(s\) after the checkpoint are not protected by it/);
  assert.match(audit.formatAudit(r), /2 block\(s\) after the checkpoint are not protected by it/);
  const strict = audit.runAudit({ blocks: blocksOf(ledger), checkpoint: cpAt(ledger, 2), requireHead: true });
  assert.strictEqual(strict.exitCode, 2);
  assert.strictEqual(strict.verdict, 'FAILED');
});

test('audit: truncation, rewrite, foreign checkpoint and corrupt chains all FAIL with exit 2', () => {
  const { ledger } = makeChain({ blocks: 4 });
  const cp = cpAt(ledger, 4);
  const trunc = audit.runAudit({ blocks: blocksOf(ledger).slice(0, 4), checkpoint: cp });
  assert.strictEqual(trunc.exitCode, 2);
  assert.strictEqual(status(trunc, 'truncation'), 'fail');
  const foreign = audit.runAudit({ blocks: blocksOf(makeChain({ blocks: 4 }).ledger), checkpoint: cp });
  assert.strictEqual(foreign.exitCode, 2);
  assert.strictEqual(status(foreign, 'identity'), 'fail');
  assert.match(foreign.sections.find((s) => s.id === 'identity').text, /different ledger/);
  assert.ok(!/rewrit/i.test(JSON.stringify(foreign.sections.map((s) => s.text))));
  const tampered = blocksOf(ledger);
  tampered[2].entries[0].payload.data.b = 'evil';
  const t = audit.runAudit({ blocks: tampered, checkpoint: cp });
  assert.strictEqual(t.exitCode, 2);
  assert.strictEqual(status(t, 'chain'), 'fail');
  const parse = audit.runAudit({ blocks: [], parseErrors: [{ blockIndex: 1, code: 'PARSE', message: 'line 2 of blocks.jsonl is not valid JSON' }], checkpoint: cp });
  assert.strictEqual(parse.exitCode, 2);
});

test('audit: entry authorship, entry/proof mismatch and entries from other ledgers', () => {
  const { ledger, ids, entries, kp } = makeChain({ blocks: 3 });
  const base = { blocks: blocksOf(ledger), checkpoint: cpAt(ledger, 3) };
  const ok = audit.runAudit({ ...base, entry: entries[2] });
  const a = ok.sections.find((s) => s.id === 'authorship');
  assert.strictEqual(a.status, 'pass');
  assert.strictEqual(a.actor, kp.publicKey);
  assert.match(a.text, /signed this entry/);
  assert.match(a.text, /not who the person is/);
  const forged = structuredClone(entries[2]);
  forged.payload.data.b = 'changed';
  assert.strictEqual(status(audit.runAudit({ ...base, entry: forged }), 'authorship'), 'fail');
  const mismatch = audit.runAudit({ ...base, entry: entries[2], proof: ledger.proof(ids[0][0]) });
  assert.strictEqual(status(mismatch, 'authorship'), 'fail');
  assert.match(mismatch.sections.find((s) => s.id === 'authorship').text, /not the one the proof is for/);
  const elsewhere = makeChain({ blocks: 1 });
  const wrongLedger = audit.runAudit({ ...base, entry: elsewhere.entries[0] });
  assert.strictEqual(status(wrongLedger, 'authorship'), 'fail');
  const pending = signed(ledger, kp);
  const notIn = audit.runAudit({ ...base, entry: pending });
  assert.strictEqual(status(notIn, 'authorship'), 'inconclusive');
  assert.strictEqual(notIn.exitCode, 3);
});

test('audit: decryption distinguishes pass, no key, wrong key with a valid signature, and says what it cannot tell', () => {
  const ledger = new Ledger();
  const kp = generateKeyPair();
  const key = randomBytes(32);
  const e = signed(ledger, kp, { data: { secret: 1 }, key, keyId: 'k1' });
  ledger.append(e);
  ledger.seal();
  const base = { blocks: blocksOf(ledger), checkpoint: cpAt(ledger, 1), entry: e };
  assert.strictEqual(status(audit.runAudit({ ...base, key }), 'decryption'), 'pass');
  const nokey = audit.runAudit(base).sections.find((s) => s.id === 'decryption');
  assert.strictEqual(nokey.status, 'skipped');
  assert.match(nokey.text, /k1/);
  const wrong = audit.runAudit({ ...base, key: randomBytes(32) });
  const d = wrong.sections.find((s) => s.id === 'decryption');
  assert.strictEqual(d.status, 'inconclusive');
  assert.match(d.text, /signature is valid/);
  assert.match(d.text, /cannot tell/);
  assert.match(d.text, /key id "k1"/);
  assert.strictEqual(wrong.exitCode, 3); // a wrong key is not evidence of tampering: never "FAILED"
  // ciphertext modified after signing: authorship fails and decryption says it cannot tell wrong key from tampering
  const tampered = structuredClone(e);
  tampered.payload.ct = Buffer.from(randomBytes(24)).toString('base64url');
  const t = audit.runAudit({ ...base, entry: tampered, key });
  assert.strictEqual(status(t, 'authorship'), 'fail');
  assert.match(t.sections.find((s) => s.id === 'decryption').text, /cannot tell a wrong key from tampered ciphertext/);
});
