'use strict';
const { createHash } = require('node:crypto');
const { sha256Hex } = require('./canonical');

const HEX64 = /^[0-9a-f]{64}$/;
const h = (prefix, ...bufs) => createHash('sha256').update(Buffer.from([prefix])).update(Buffer.concat(bufs)).digest();
const leafHash = (hex) => h(0x00, Buffer.from(hex, 'hex'));
const nodeHash = (l, r) => h(0x01, l, r);

function checkHashes(hashes) {
  if (!Array.isArray(hashes)) throw new TypeError('hashes must be an array');
  for (const x of hashes) if (typeof x !== 'string' || !HEX64.test(x)) throw new TypeError('each leaf must be a 64-char lowercase hex hash');
}

function levels(hashes) {
  const out = [hashes.map(leafHash)];
  while (out[out.length - 1].length > 1) {
    const cur = out[out.length - 1];
    const next = [];
    for (let i = 0; i < cur.length; i += 2) next.push(i + 1 < cur.length ? nodeHash(cur[i], cur[i + 1]) : cur[i]); // odd node promoted
    out.push(next);
  }
  return out;
}

function merkleRoot(hashes) {
  checkHashes(hashes);
  if (hashes.length === 0) return sha256Hex('');
  const lv = levels(hashes);
  return lv[lv.length - 1][0].toString('hex');
}

/** proof: array of { hash: hex, position: 'left'|'right' } from leaf to root. */
function merkleProof(hashes, index) {
  checkHashes(hashes);
  if (!Number.isInteger(index) || index < 0 || index >= hashes.length) throw new RangeError('index out of range');
  const lv = levels(hashes);
  const proof = [];
  let i = index;
  for (let d = 0; d < lv.length - 1; d++) {
    const level = lv[d];
    if (i % 2 === 1) proof.push({ hash: level[i - 1].toString('hex'), position: 'left' });
    else if (i + 1 < level.length) proof.push({ hash: level[i + 1].toString('hex'), position: 'right' });
    i = Math.floor(i / 2);
  }
  return proof;
}

function fold(hash, steps, root) {
  let cur = leafHash(hash);
  for (const step of steps) {
    const sib = Buffer.from(step.hash, 'hex');
    cur = step.position === 'left' ? nodeHash(sib, cur) : nodeHash(cur, sib);
  }
  return cur.toString('hex') === root;
}

/** Strict: hash/root must be 64 lowercase hex, steps exactly { hash, position }. Never throws; false on malformed input. */
function verifyMerkleProof(hash, proof, root) {
  try {
    if (typeof hash !== 'string' || !HEX64.test(hash) || !Array.isArray(proof) || typeof root !== 'string' || !HEX64.test(root)) return false;
    if (proof.length > 64) return false;
    for (const step of proof) {
      if (!step || typeof step !== 'object' || typeof step.hash !== 'string' || !HEX64.test(step.hash)) return false;
      if (step.position !== 'left' && step.position !== 'right') return false;
    }
    return fold(hash, proof, root);
  } catch {
    return false;
  }
}

/** Sibling positions (leaf to root) implied by a leaf index in a tree of treeSize leaves (odd nodes are promoted, no step). */
function expectedPositions(leafIndex, treeSize) {
  const out = [];
  let i = leafIndex;
  let n = treeSize;
  while (n > 1) {
    if (i % 2 === 1) out.push('left');
    else if (i + 1 < n) out.push('right');
    i = Math.floor(i / 2);
    n = Math.ceil(n / 2);
  }
  return out;
}

/**
 * Like verifyMerkleProof but the path SHAPE is derived from (leafIndex, treeSize), never trusted from the proof:
 * the proof length must equal the depth of that leaf, and every sibling position must match. A proof therefore cannot be
 * replayed for another index or another tree size. Steps may be hex strings or { hash, position }. Never throws.
 */
function verifyMerkleProofAt(hash, proof, root, leafIndex, treeSize) {
  try {
    if (typeof hash !== 'string' || !HEX64.test(hash) || typeof root !== 'string' || !HEX64.test(root) || !Array.isArray(proof)) return false;
    if (!Number.isSafeInteger(leafIndex) || !Number.isSafeInteger(treeSize) || treeSize < 1 || leafIndex < 0 || leafIndex >= treeSize) return false;
    const pos = expectedPositions(leafIndex, treeSize);
    if (proof.length !== pos.length) return false;
    const steps = [];
    for (let k = 0; k < pos.length; k++) {
      const st = proof[k];
      if (typeof st === 'string') {
        if (!HEX64.test(st)) return false;
        steps.push({ hash: st, position: pos[k] });
      } else if (st && typeof st === 'object' && !Array.isArray(st)) {
        if (typeof st.hash !== 'string' || !HEX64.test(st.hash) || st.position !== pos[k]) return false;
        steps.push({ hash: st.hash, position: pos[k] });
      } else return false;
    }
    return fold(hash, steps, root);
  } catch {
    return false;
  }
}

module.exports = { merkleRoot, merkleProof, verifyMerkleProof, verifyMerkleProofAt, expectedPositions };
