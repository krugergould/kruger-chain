'use strict';
const { canonicalize, sha256Hex } = require('./canonical');
const { merkleRoot } = require('./merkle');
const { entryLeaf } = require('./crypto');

const ZERO_HASH = '0'.repeat(64);
const BLOCK_KEYS = Object.freeze(['index', 'ts', 'prevHash', 'merkleRoot', 'entries', 'hash']);
const STRICT_TS = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(\.\d{3})?Z$/;

/**
 * Strict ISO-8601 UTC timestamp: YYYY-MM-DDTHH:mm:ss(.fff)?Z that survives a Date round trip (so 2026-02-31 and :60 seconds
 * are rejected instead of being silently normalised). Returns epoch ms, or NaN.
 */
function parseTs(ts) {
  if (typeof ts !== 'string' || !STRICT_TS.test(ts)) return NaN;
  const norm = ts.endsWith('Z') && !ts.includes('.') ? ts.slice(0, -1) + '.000Z' : ts; // millis optional, normalised only for comparison
  const d = new Date(norm);
  if (Number.isNaN(d.getTime()) || d.toISOString() !== norm) return NaN;
  return d.getTime();
}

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

/** Deterministic for a given ts. The genesis hash IS the ledger id. */
function createGenesis(ts) {
  const b = { index: 0, ts: toIso(ts === undefined ? Date.now() : ts), prevHash: ZERO_HASH, merkleRoot: merkleRoot([]), entries: [] };
  b.hash = computeBlockHash(b);
  return b;
}

/** Leaves commit to the signature too: leaf = sha256Hex(canonical({ entryHash, sig })) (see crypto.entryLeaf). */
function createBlock({ index, ts, prevHash, entries }) {
  const b = { index, ts: toIso(ts), prevHash, merkleRoot: merkleRoot(entries.map(entryLeaf)), entries };
  b.hash = computeBlockHash(b);
  return b;
}

module.exports = { ZERO_HASH, BLOCK_KEYS, createGenesis, computeBlockHash, createBlock, toIso, parseTs };
