'use strict';
// Verification and audit logic behind `kruger verify`, `verify-proof` and `audit`. Pure functions (no I/O, no process state) so
// every verdict is unit-testable. The guiding rule: a result may only say AUTHENTIC when every check that could fail was run and
// the checkpoint covers the whole chain. Anything weaker must say, in plain words, what is NOT established.
const { Ledger } = require('./ledger');
const kcrypto = require('./crypto');
const { computeBlockHash, parseTs } = require('./block');
const { verifyMerkleProofAt } = require('./merkle');
const { canonicalize, sha256Hex } = require('./canonical');
const { validateCheckpointShape, verifyCheckpointSignature } = require('./checkpoint');

const HEX64 = /^[0-9a-f]{64}$/;
const HEADER_KEYS = ['entryCount', 'index', 'prevHash', 'ts'];

const plural = (n, one, many) => `${n} ${n === 1 ? one : many}`;

// ---------------------------------------------------------------- checkpoint vs chain

/**
 * Checks a checkpoint against a chain of blocks (the chain itself is validated separately with Ledger.validate).
 * Order: shape -> ledger identity (short-circuits: a foreign checkpoint is never reported as "history was rewritten") ->
 * signature -> truncation -> hash match. Returns
 * { errors, checkpointIndex, headIndex, blocksAfterCheckpoint, coverage: 'full'|'partial'|'none', ledgerMatches, signature }.
 * coverage is 'none' whenever any check fails.
 */
function checkCheckpoint(blocks, cp, { allowLegacy = false, signer } = {}) {
  const errors = [];
  const headIndex = Array.isArray(blocks) && blocks.length ? blocks.length - 1 : null;
  const res = { errors, checkpointIndex: null, headIndex, blocksAfterCheckpoint: null, coverage: 'none', ledgerMatches: null, signature: null };
  const shape = validateCheckpointShape(cp, { allowLegacy });
  if (shape.length) {
    for (const e of shape) errors.push({ blockIndex: null, ...e });
    return res;
  }
  res.checkpointIndex = cp.index;
  const chainLedger = Array.isArray(blocks) && blocks[0] && typeof blocks[0] === 'object' ? blocks[0].hash : undefined;
  if (cp.ledger !== undefined) {
    res.ledgerMatches = cp.ledger === chainLedger;
    if (!res.ledgerMatches) {
      errors.push({ blockIndex: 0, code: 'CHECKPOINT_LEDGER', message: `this checkpoint belongs to a different ledger (${cp.ledger}), not this chain (${chainLedger})` });
      return res;
    }
  }
  if (signer !== undefined) {
    const s = verifyCheckpointSignature(cp, signer);
    res.signature = { required: true, ok: s.ok, signer: s.signer || null, message: s.message };
    if (!s.ok) errors.push({ blockIndex: null, code: s.code, message: s.message });
  } else if (typeof cp.sig === 'string') {
    res.signature = { required: false, ok: null, signer: cp.signer || null, message: 'checkpoint carries a signature that was NOT checked (pass --checkpoint-signer <actorHex> to require and verify it)' };
  }
  if (headIndex === null || headIndex < cp.index) {
    const n = headIndex === null ? 0 : headIndex + 1;
    errors.push({ blockIndex: null, code: 'CHECKPOINT_TRUNCATED', message: `chain has ${plural(n, 'block', 'blocks')} including genesis, checkpoint needs index ${cp.index} (the chain's last index is ${n - 1}): the chain was truncated or is older than the checkpoint` });
  } else if (!blocks[cp.index] || blocks[cp.index].hash !== cp.hash) {
    errors.push({ blockIndex: cp.index, code: 'CHECKPOINT_MISMATCH', message: `block ${cp.index} of this chain has a different hash than the checkpoint pins: history before the checkpoint differs from what was published` });
  }
  if (errors.length === 0) {
    res.blocksAfterCheckpoint = headIndex - cp.index;
    res.coverage = res.blocksAfterCheckpoint === 0 ? 'full' : 'partial';
  }
  return res;
}

const NO_CHECKPOINT_NOTE = 'No --checkpoint was given: only internal consistency was checked (the chain agrees with itself). Truncation or wholesale replacement (deleting the newest blocks, or swapping in another self-consistent chain) CANNOT be detected without a checkpoint you obtained independently.';

function unprotectedText(n) {
  return `${n} block(s) after the checkpoint are not protected by it`;
}

/**
 * One-line plain English result of a chain check.
 * chain: { valid }, cpInfo: result of checkCheckpoint or null when no checkpoint was given.
 */
function chainSummary(chainValid, cpInfo, headIndex) {
  if (!chainValid) return 'chain is INVALID: it does not verify internally (see errors)';
  if (!cpInfo) return `chain is internally consistent (head block ${headIndex}); no checkpoint given, so truncation or replacement of the chain cannot be detected`;
  if (cpInfo.errors.length) return `chain is internally consistent but the checkpoint check FAILED: ${cpInfo.errors[0].message}`;
  if (cpInfo.coverage === 'full') return `chain is valid and its head (block ${headIndex}) is exactly the checkpoint: fully covered`;
  return `chain is valid and contains the checkpoint at block ${cpInfo.checkpointIndex}, but ${unprotectedText(cpInfo.blocksAfterCheckpoint)}; blocks ${cpInfo.checkpointIndex + 1}..${headIndex} could have been altered or deleted undetected`;
}

// ---------------------------------------------------------------- proofs

/**
 * Names what is wrong with a proof. Returns [] if it is internally consistent, otherwise findings
 * [{ code, field, message }] (the first is always code PROOF_INVALID for compatibility).
 */
function proofFindings(p) {
  if (Ledger.verifyProof(p)) return [];
  const out = [];
  const add = (field, message) => out.push({ code: out.length === 0 ? 'PROOF_INVALID' : 'PROOF_FIELD', field, message });
  if (!p || typeof p !== 'object' || Array.isArray(p)) { add('proof', 'proof is not a JSON object'); return out; }
  const h = p.header;
  if (!h || typeof h !== 'object' || Array.isArray(h)) add('header', 'header is missing or not an object');
  else {
    const keys = Object.keys(h).sort();
    if (keys.length !== HEADER_KEYS.length || keys.some((k, i) => k !== HEADER_KEYS[i])) add('header', `header must have exactly the fields ${HEADER_KEYS.join(', ')}`);
    if (!Number.isSafeInteger(h.index) || h.index < 1) add('header.index', 'header.index must be an integer >= 1');
    if (Number.isNaN(parseTs(h.ts))) add('header.ts', 'header.ts is not a valid ISO-8601 timestamp');
    if (typeof h.prevHash !== 'string' || !HEX64.test(h.prevHash)) add('header.prevHash', 'header.prevHash must be 64 lowercase hex characters');
    if (h.entryCount !== p.treeSize) add('header.entryCount', 'header.entryCount must equal treeSize');
  }
  if (!Number.isSafeInteger(p.treeSize) || p.treeSize < 1) add('treeSize', 'treeSize must be an integer >= 1');
  if (!Number.isSafeInteger(p.leafIndex) || p.leafIndex < 0 || (Number.isSafeInteger(p.treeSize) && p.leafIndex >= p.treeSize)) add('leafIndex', 'leafIndex must be an integer in [0, treeSize)');
  for (const f of ['merkleRoot', 'blockHash', 'entryHash']) if (typeof p[f] !== 'string' || !HEX64.test(p[f])) add(f, `${f} must be 64 lowercase hex characters`);
  if (typeof p.sig !== 'string') add('sig', 'sig must be a string');
  if (out.length) return out;
  // Everything is well-formed; find which relationship breaks.
  const leaf = sha256Hex(canonicalize({ entryHash: p.entryHash, sig: p.sig }));
  const pathOk = verifyMerkleProofAt(leaf, p.proof, p.merkleRoot, p.leafIndex, p.treeSize);
  let blockHashOk = false;
  try { blockHashOk = computeBlockHash({ index: p.header.index, ts: p.header.ts, prevHash: p.header.prevHash, entryCount: p.header.entryCount, merkleRoot: p.merkleRoot }) === p.blockHash; } catch { /* stays false */ }
  if (!pathOk && blockHashOk) add('entryHash/sig/proof', 'the path from entryHash, sig and proof does not reach merkleRoot (merkleRoot itself agrees with blockHash): entryHash, sig or the proof path was altered, or they belong to a different entry');
  else if (pathOk && !blockHashOk) add('blockHash', 'blockHash does not match the hash recomputed from header and merkleRoot: blockHash or a header field (index, ts, prevHash, entryCount) was altered');
  else add('merkleRoot', 'merkleRoot does not match: neither the path from entryHash/sig/proof nor blockHash agrees with it, so merkleRoot (or header) was altered');
  return out;
}

/**
 * Anchors a proof through a chain whose checkpoint check is cpInfo (from checkCheckpoint). The proof's blockHash must equal the
 * block at that index IN THE CHAIN, and that block must be at or below the checkpoint index to be protected by it.
 * Returns { valid, matchesChain, anchored, blockIndex, blockHash, errors, findings, note }.
 */
function proofThroughChain(p, blocks, cpInfo) {
  const findings = proofFindings(p);
  const errors = findings.map(({ code, message, field }) => ({ code, field, message }));
  const blockIndex = p && p.header && typeof p.header === 'object' ? p.header.index : undefined;
  const r = { valid: findings.length === 0, matchesChain: false, anchored: false, blockIndex, blockHash: p && p.blockHash, errors, findings, note: null };
  if (!r.valid) return r;
  const blk = blocks[blockIndex];
  if (!blk) {
    errors.push({ code: 'PROOF_BLOCK_MISSING', field: 'header.index', message: `the chain has no block ${blockIndex} (it ends at block ${blocks.length - 1}): the proof is for a different chain or the chain was truncated` });
    return r;
  }
  if (blk.hash !== p.blockHash) {
    errors.push({ code: 'PROOF_CHAIN_MISMATCH', field: 'blockHash', message: `proof blockHash ${p.blockHash} differs from block ${blockIndex} of the validated chain (${blk.hash}): the proof is not from this chain` });
    return r;
  }
  r.matchesChain = true;
  if (!cpInfo || cpInfo.errors.length) {
    r.note = 'the proof matches the supplied chain, but the chain is not anchored by a valid checkpoint, so this is not authenticity';
  } else if (blockIndex > cpInfo.checkpointIndex) {
    r.note = `the proof matches block ${blockIndex} of the chain, but that block is after the checkpoint (block ${cpInfo.checkpointIndex}) and is not protected by it`;
  } else {
    r.anchored = true;
  }
  return r;
}

// ---------------------------------------------------------------- audit

const STATUS_ORDER = { fail: 3, inconclusive: 2, pass: 1, skipped: 0, info: 0 };

/**
 * The audit verdict. Input:
 *   blocks, parseErrors   the data dir as loaded (parseErrors non-empty => chain cannot be trusted at all)
 *   checkpoint            object or undefined
 *   proof, entry, key     optional inputs (key: 32-byte Buffer)
 *   allowLegacy, signer, requireHead
 * Output: { verdict, exitCode, summary, ledger, head, coverage, checkpointIndex, headIndex, blocksAfterCheckpoint, sections }
 * verdict: AUTHENTIC (exit 0) | FAILED (exit 2) | INCONCLUSIVE (exit 3).
 * AUTHENTIC needs: valid chain, valid checkpoint, coverage 'full', and every supplied proof/entry check passing.
 */
function runAudit({ blocks = [], parseErrors = [], checkpoint, proof, entry, key, allowLegacy = false, signer, requireHead = false } = {}) {
  const sections = [];
  const add = (id, title, status, text, extra = {}) => { const s = { id, title, status, text, ...extra }; sections.push(s); return s; };
  const headIndex = blocks.length ? blocks.length - 1 : null;
  const ledger = blocks[0] && typeof blocks[0] === 'object' && typeof blocks[0].hash === 'string' ? blocks[0].hash : null;
  const head = blocks.length && !parseErrors.length ? { index: headIndex, hash: blocks[headIndex].hash, ts: blocks[headIndex].ts } : null;

  // 1. chain integrity
  const chain = parseErrors.length ? { valid: false, errors: parseErrors } : Ledger.validate(blocks);
  if (chain.valid) {
    const entries = blocks.reduce((n, b) => n + b.entries.length, 0);
    add('chain', 'Chain integrity', 'pass', `All ${plural(blocks.length, 'block', 'blocks')} (including genesis) and ${plural(entries, 'entry', 'entries')} verify: hashes chain, Merkle roots match, every entry signature is valid. This shows the data is internally consistent, not that it is the original.`, { errors: [] });
  } else {
    add('chain', 'Chain integrity', 'fail', `The chain does NOT verify (${plural(chain.errors.length, 'error', 'errors')}); first: ${chain.errors[0].message}`, { errors: chain.errors });
  }

  // 2/3/4. checkpoint-derived sections
  const cpInfo = checkpoint === undefined || checkpoint === null ? null : checkCheckpoint(blocks, checkpoint, { allowLegacy, signer });
  const cpErr = (codes) => (cpInfo ? cpInfo.errors.filter((e) => codes.includes(e.code)) : []);
  let identity;
  if (!ledger) identity = add('identity', 'Ledger identity', 'fail', 'No readable genesis block, so there is no ledger id.');
  else if (!cpInfo) identity = add('identity', 'Ledger identity', 'inconclusive', `This chain's ledger id is ${ledger}. No checkpoint was given, so it cannot be confirmed that this is the ledger you expect; a different, self-consistent ledger would pass the same way.`, { ledger });
  else if (cpErr(['CHECKPOINT_MALFORMED', 'CHECKPOINT_LEGACY']).length) {
    const e = cpErr(['CHECKPOINT_MALFORMED', 'CHECKPOINT_LEGACY'])[0];
    identity = add('identity', 'Ledger identity', 'fail', e.message, { ledger });
  } else if (cpInfo.ledgerMatches === false) identity = add('identity', 'Ledger identity', 'fail', cpErr(['CHECKPOINT_LEDGER'])[0].message, { ledger });
  else if (cpInfo.ledgerMatches === true) identity = add('identity', 'Ledger identity', 'pass', `The checkpoint and this chain are the same ledger (${ledger}).`, { ledger });
  else identity = add('identity', 'Ledger identity', 'inconclusive', `The checkpoint has no ledger id (legacy checkpoint), so the ledger binding was not checked. This chain's ledger id is ${ledger}.`, { ledger });

  let coverageSection;
  if (!cpInfo) {
    coverageSection = add('coverage', 'Checkpoint coverage', requireHead ? 'fail' : 'inconclusive', `No checkpoint was given. Nothing anchors this chain to a trusted point in time. Obtain a checkpoint published independently of the operator and pass --checkpoint.${requireHead ? ' --require-head was given, so this is a failure.' : ''}`, { coverage: 'none' });
  } else if (cpInfo.errors.length) {
    coverageSection = add('coverage', 'Checkpoint coverage', 'fail', `The checkpoint check failed: ${cpInfo.errors[0].message}`, { coverage: 'none' });
  } else if (cpInfo.coverage === 'full') {
    coverageSection = add('coverage', 'Checkpoint coverage', 'pass', `The checkpoint (block ${cpInfo.checkpointIndex}) is the head of this chain: every block is protected by it.`, { coverage: 'full' });
  } else {
    coverageSection = add('coverage', 'Checkpoint coverage', requireHead ? 'fail' : 'inconclusive', `The checkpoint protects blocks 0..${cpInfo.checkpointIndex}. ${unprotectedText(cpInfo.blocksAfterCheckpoint)} (blocks ${cpInfo.checkpointIndex + 1}..${headIndex}); they could have been altered or removed by whoever controls the data.${requireHead ? ' --require-head was given, so this is a failure.' : ''}`, { coverage: 'partial' });
  }
  if (cpInfo && cpInfo.signature) {
    add('signature', 'Checkpoint signature', cpInfo.signature.required ? (cpInfo.signature.ok ? 'pass' : 'fail') : 'info', cpInfo.signature.message);
  }

  let trunc;
  if (!cpInfo) trunc = add('truncation', 'Truncation', 'inconclusive', 'Cannot tell: without a checkpoint, deleting the newest blocks is invisible.');
  else if (cpErr(['CHECKPOINT_TRUNCATED']).length) trunc = add('truncation', 'Truncation', 'fail', cpErr(['CHECKPOINT_TRUNCATED'])[0].message);
  else if (cpErr(['CHECKPOINT_MISMATCH']).length) trunc = add('truncation', 'Truncation', 'fail', `The chain is long enough but block ${cpInfo.checkpointIndex} differs from the checkpoint: ${cpErr(['CHECKPOINT_MISMATCH'])[0].message}`);
  else if (cpInfo.errors.length) trunc = add('truncation', 'Truncation', 'inconclusive', 'Not evaluated because an earlier checkpoint check failed.');
  else if (cpInfo.coverage === 'full') trunc = add('truncation', 'Truncation', 'pass', `Nothing is missing relative to the checkpoint: the chain ends at block ${headIndex}, exactly where the checkpoint was taken. Blocks appended after the checkpoint was published would not be here.`);
  else trunc = add('truncation', 'Truncation', 'inconclusive', `The chain still contains everything up to the checkpoint (block ${cpInfo.checkpointIndex}). Whether blocks after it were removed cannot be told, because nothing pins them.`);

  const cpOk = !!cpInfo && cpInfo.errors.length === 0;

  // 5. proof anchoring
  if (proof !== undefined) {
    const r = proofThroughChain(proof, blocks, cpInfo);
    if (!r.valid) add('proof', 'Proof anchoring through the chain', 'fail', `The proof is internally inconsistent: ${r.findings[r.findings.length - 1].message}`, { fields: r.findings.map((f) => f.field), errors: r.errors });
    else if (!r.matchesChain) add('proof', 'Proof anchoring through the chain', 'fail', r.errors[r.errors.length - 1].message, { errors: r.errors });
    else if (r.anchored) add('proof', 'Proof anchoring through the chain', 'pass', `The proof is consistent, its block ${r.blockIndex} is exactly block ${r.blockIndex} of the validated chain, and that block is covered by the checkpoint.`, { blockIndex: r.blockIndex, anchored: true });
    else add('proof', 'Proof anchoring through the chain', 'inconclusive', r.note, { blockIndex: r.blockIndex, anchored: false });
  } else add('proof', 'Proof anchoring through the chain', 'skipped', 'No --proof given.');

  // 6. entry authorship (+ location in chain)
  let sigValid = null;
  if (entry !== undefined) {
    sigValid = kcrypto.verifyEntry(entry);
    const actor = entry && typeof entry === 'object' ? entry.actor : undefined;
    if (!sigValid) add('authorship', 'Entry authorship', 'fail', `The entry's signature is missing or INVALID: the entry was modified or was not signed by its stated actor (${actor}).`, { actor });
    else {
      let where = null;
      let inChainHash = null;
      for (const b of blocks) {
        const e = b && Array.isArray(b.entries) ? b.entries.find((x) => x && x.id === entry.id) : null;
        if (e) { where = b.index; inChainHash = kcrypto.entryHash(e); break; }
      }
      const myHash = kcrypto.entryHash(entry);
      const problems = [];
      if (ledger && entry.ledger !== ledger) problems.push(`the entry is signed for ledger ${entry.ledger}, not this chain (${ledger})`);
      if (where !== null && inChainHash !== myHash) problems.push(`an entry with this id is in block ${where} but its content differs (entryHash ${myHash} vs ${inChainHash} in the chain)`);
      if (proof !== undefined && proof && proof.entryHash !== undefined && proof.entryHash !== myHash) problems.push(`the entry's entryHash (${myHash}) is not the proof's entryHash (${proof.entryHash}): the entry file is not the one the proof is for`);
      if (problems.length) add('authorship', 'Entry authorship', 'fail', `The signature is valid for actor ${actor}, but ${problems.join('; ')}.`, { actor, entryHash: myHash });
      else if (where === null) add('authorship', 'Entry authorship', 'inconclusive', `The signature is valid: the holder of key ${actor} signed this entry (entryHash ${myHash}). The entry was not found in any sealed block of this chain, so inclusion is not established. Who holds that key is outside this tool.`, { actor, entryHash: myHash });
      else {
        const covered = cpOk && where <= cpInfo.checkpointIndex;
        add('authorship', 'Entry authorship', covered ? 'pass' : 'inconclusive', `The signature is valid: the holder of key ${actor} signed this entry (entryHash ${myHash}). It is in block ${where} of this chain${covered ? ', which the checkpoint protects' : cpOk ? `, which is AFTER the checkpoint (block ${cpInfo.checkpointIndex}) and so not protected` : ', but the chain is not anchored by a valid checkpoint'}. A signature proves control of a key, not who the person is.`, { actor, entryHash: myHash, blockIndex: where });
      }
    }
  } else add('authorship', 'Entry authorship', 'skipped', 'No --entry given.');

  // 7. decryption
  if (entry === undefined) add('decryption', 'Decryption', 'skipped', 'No --entry given.');
  else if (!entry || !entry.payload || entry.payload.enc !== true) add('decryption', 'Decryption', 'skipped', 'The entry payload is not encrypted.');
  else if (!key) add('decryption', 'Decryption', 'skipped', `The entry is encrypted${entry.payload.keyId ? ` (needs key id "${entry.payload.keyId}")` : ''}; no --key-file given.`);
  else {
    try {
      kcrypto.decryptEntryPayload(entry, key);
      add('decryption', 'Decryption', 'pass', `The payload decrypted with the supplied key${entry.payload.keyId ? ` (entry key id "${entry.payload.keyId}")` : ''} and its authentication tag verified against this entry's ledger, id, actor, type and key id.`);
    } catch (e) {
      const keyId = entry.payload.keyId ? ` The entry expects key id "${entry.payload.keyId}".` : '';
      if (sigValid) add('decryption', 'Decryption', 'inconclusive', `Decryption FAILED. The entry's signature is valid, so the ciphertext and the context it is bound to were not changed after signing. The remaining causes are: a wrong key, or the author encrypted under a different key or context. This tool cannot tell those two apart.${keyId}`);
      else add('decryption', 'Decryption', 'inconclusive', `Decryption FAILED, and the entry signature is invalid too. This tool cannot tell a wrong key from tampered ciphertext or a wrong context.${keyId}`);
    }
  }

  // verdict
  const worst = sections.reduce((w, s) => Math.max(w, STATUS_ORDER[s.status]), 0);
  const coverage = cpInfo ? cpInfo.coverage : 'none';
  let verdict;
  let summary;
  if (worst >= 3) {
    verdict = 'FAILED';
    const f = sections.filter((s) => s.status === 'fail').map((s) => s.title).join(', ');
    summary = `NOT AUTHENTIC: a check failed (${f}).`;
  } else if (!cpInfo) {
    verdict = 'INCONCLUSIVE';
    summary = 'INCONCLUSIVE: the data is internally consistent, but without a checkpoint nothing shows it is complete or original.';
  } else if (coverage !== 'full') {
    verdict = 'INCONCLUSIVE';
    summary = `PARTIAL: authentic through block ${cpInfo.checkpointIndex} only. ${unprotectedText(cpInfo.blocksAfterCheckpoint)}.`;
  } else if (worst >= 2) {
    verdict = 'INCONCLUSIVE';
    summary = `INCONCLUSIVE: chain and checkpoint agree, but a requested check could not be completed (${sections.filter((s) => s.status === 'inconclusive').map((s) => s.title).join(', ')}).`;
  } else {
    verdict = 'AUTHENTIC';
    summary = `AUTHENTIC through block ${headIndex}: the chain verifies and its head is exactly the checkpoint. This does not prove WHEN the checkpoint was published (see SECURITY.md).`;
  }
  return {
    verdict, exitCode: verdict === 'AUTHENTIC' ? 0 : verdict === 'FAILED' ? 2 : 3, summary, ledger, head, coverage,
    checkpointIndex: cpInfo ? cpInfo.checkpointIndex : null, headIndex, blocksAfterCheckpoint: cpInfo ? cpInfo.blocksAfterCheckpoint : null, sections,
  };
}

function formatAudit(r) {
  const mark = { pass: 'PASS        ', fail: 'FAIL        ', inconclusive: 'INCONCLUSIVE', skipped: 'skipped     ', info: 'note        ' };
  const lines = [`VERDICT: ${r.summary}`, ''];
  for (const s of r.sections) lines.push(`[${mark[s.status]}] ${s.title}`, `    ${s.text}`, '');
  lines.push(`Exit code ${r.exitCode}: 0 = authentic through the checkpoint with full coverage, 2 = a check failed, 3 = inconclusive or partial coverage.`);
  return `${lines.join('\n')}\n`;
}

module.exports = { checkCheckpoint, chainSummary, proofFindings, proofThroughChain, runAudit, formatAudit, unprotectedText, NO_CHECKPOINT_NOTE };
