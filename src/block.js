'use strict';
const { canonicalize, sha256Hex } = require('./canonical');
const { merkleRoot } = require('./merkle');
const { entryHash } = require('./crypto');

const ZERO_HASH = '0'.repeat(64);

function toIso(ts) {
  const d = ts instanceof Date ? ts : new Date(ts);
  if (Number.isNaN(d.getTime())) throw new TypeError('invalid timestamp');
  return d.toISOString();
}

/** hash = sha256Hex(canonical({ index, ts, prevHash, merkleRoot, entryCount })) */
function computeBlockHash(block) {
  const entryCount = Array.isArray(block.entries) ? block.entries.length : block.entryCount;
  return sha256Hex(canonicalize({ index: block.index, ts: block.ts, prevHash: block.prevHash, merkleRoot: block.merkleRoot, entryCount }));
}

function createGenesis(ts) {
  const b = { index: 0, ts: toIso(ts === undefined ? Date.now() : ts), prevHash: ZERO_HASH, merkleRoot: merkleRoot([]), entries: [] };
  b.hash = computeBlockHash(b);
  return b;
}

function createBlock({ index, ts, prevHash, entries }) {
  const b = { index, ts: toIso(ts), prevHash, merkleRoot: merkleRoot(entries.map(entryHash)), entries };
  b.hash = computeBlockHash(b);
  return b;
}

module.exports = { ZERO_HASH, createGenesis, computeBlockHash, createBlock, toIso };
