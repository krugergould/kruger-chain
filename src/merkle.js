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

/** Never throws; false on malformed input. */
function verifyMerkleProof(hash, proof, root) {
  try {
    if (typeof hash !== 'string' || !HEX64.test(hash) || !Array.isArray(proof) || typeof root !== 'string') return false;
    let cur = leafHash(hash);
    for (const step of proof) {
      if (!step || typeof step.hash !== 'string' || !HEX64.test(step.hash)) return false;
      const sib = Buffer.from(step.hash, 'hex');
      if (step.position === 'left') cur = nodeHash(sib, cur);
      else if (step.position === 'right') cur = nodeHash(cur, sib);
      else return false;
    }
    return cur.toString('hex') === root;
  } catch {
    return false;
  }
}

module.exports = { merkleRoot, merkleProof, verifyMerkleProof };
