'use strict';
const { verifyEntry, entryHash } = require('./crypto');
const { merkleRoot, merkleProof, verifyMerkleProof } = require('./merkle');
const { ZERO_HASH, createGenesis, computeBlockHash, createBlock, toIso } = require('./block');

const HEX64 = /^[0-9a-f]{64}$/;
const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$/;
const DEFAULT_SKEW_MS = 5 * 60 * 1000;

function parseTs(ts) {
  if (typeof ts !== 'string' || !ISO.test(ts)) return NaN;
  return Date.parse(ts);
}

function deepFreeze(o) {
  if (o && typeof o === 'object' && !Object.isFrozen(o)) {
    Object.freeze(o);
    for (const v of Object.values(o)) deepFreeze(v);
  }
  return o;
}

class Ledger {
  /**
   * @param {{ blocks?: object[], clock?: () => number, skewMs?: number }} [opts]
   * Throws (fail closed) if supplied blocks do not validate.
   */
  constructor({ blocks, clock = Date.now, skewMs = DEFAULT_SKEW_MS } = {}) {
    this._clock = clock;
    this._skewMs = skewMs;
    this._pending = [];
    this._ids = new Set();
    if (blocks === undefined || blocks === null) {
      this._blocks = [deepFreeze(createGenesis(clock()))];
    } else {
      const r = Ledger.validate(blocks);
      if (!r.valid) {
        const e = new Error(`ledger: chain failed validation (${r.errors.length} error(s)); first: ${r.errors[0].message}`);
        e.errors = r.errors;
        throw e;
      }
      this._blocks = blocks.map((b) => deepFreeze(structuredClone(b)));
      for (const b of this._blocks) for (const en of b.entries) this._ids.add(en.id);
    }
  }

  get blocks() { return this._blocks.slice(); }
  get head() { return this._blocks[this._blocks.length - 1]; }
  get pending() { return this._pending.slice(); }

  /** Verifies sig, type, id uniqueness and ts skew. Returns the entryHash. Throws on rejection. */
  append(entry) {
    if (!entry || typeof entry !== 'object') throw new TypeError('entry must be an object');
    if (typeof entry.type !== 'string' || entry.type.length === 0) throw new TypeError('entry.type must be a non-empty string');
    if (typeof entry.id !== 'string' || entry.id.length === 0) throw new TypeError('entry.id must be a non-empty string');
    if (!verifyEntry(entry)) throw new Error('entry rejected: invalid signature');
    const t = parseTs(entry.ts);
    if (Number.isNaN(t)) throw new Error('entry rejected: ts is not a valid ISO-8601 timestamp');
    if (Math.abs(t - this._clock()) > this._skewMs) throw new Error('entry rejected: ts outside allowed clock skew');
    if (this._ids.has(entry.id)) throw new Error(`entry rejected: duplicate id ${entry.id}`);
    const copy = deepFreeze(structuredClone(entry));
    this._ids.add(copy.id);
    this._pending.push(copy);
    return entryHash(copy);
  }

  /** now: Date | ms | ISO string (default: clock()). Block ts never goes backwards. */
  seal(now) {
    if (this._pending.length === 0) return null;
    const head = this.head;
    let ts = toIso(now === undefined ? this._clock() : now);
    if (Date.parse(ts) < Date.parse(head.ts)) ts = head.ts;
    const block = deepFreeze(createBlock({ index: head.index + 1, ts, prevHash: head.hash, entries: this._pending }));
    this._blocks.push(block);
    this._pending = [];
    return block;
  }

  checkpoint() {
    const h = this.head;
    return { index: h.index, hash: h.hash, ts: h.ts };
  }

  /** Returns null if the entry is not in a sealed block. */
  proof(entryId) {
    for (const b of this._blocks) {
      const i = b.entries.findIndex((e) => e.id === entryId);
      if (i === -1) continue;
      const hashes = b.entries.map(entryHash);
      return { blockIndex: b.index, entryHash: hashes[i], proof: merkleProof(hashes, i), merkleRoot: b.merkleRoot, blockHash: b.hash };
    }
    return null;
  }

  /** Checks the entry is committed to merkleRoot. Compare p.blockHash/p.merkleRoot to a pinned block to anchor it. */
  static verifyProof(p) {
    try {
      return !!p && HEX64.test(p.merkleRoot) && verifyMerkleProof(p.entryHash, p.proof, p.merkleRoot);
    } catch {
      return false;
    }
  }

  /** Full-chain validation. Returns { valid, errors: [{ blockIndex, code, message }] }. */
  static validate(blocks) {
    const errors = [];
    const err = (blockIndex, code, message) => errors.push({ blockIndex, code, message });
    if (!Array.isArray(blocks) || blocks.length === 0) {
      err(null, 'EMPTY_CHAIN', 'chain must be a non-empty array of blocks');
      return { valid: false, errors };
    }
    const seen = new Map();
    let prev = null;
    let prevTs = NaN;
    blocks.forEach((b, pos) => {
      if (!b || typeof b !== 'object' || !Array.isArray(b.entries)) {
        err(pos, 'MALFORMED_BLOCK', `block at position ${pos} is malformed`);
        prev = null;
        return;
      }
      const idx = b.index;
      if (idx !== pos) err(pos, 'INDEX', `expected index ${pos}, found ${idx}`);
      const ts = parseTs(b.ts);
      if (Number.isNaN(ts)) err(pos, 'TS_INVALID', 'block ts is not a valid ISO-8601 timestamp');
      else if (!Number.isNaN(prevTs) && ts < prevTs) err(pos, 'TS_NOT_MONOTONIC', 'block ts is earlier than previous block ts');
      if (!Number.isNaN(ts)) prevTs = ts;
      if (pos === 0) {
        if (b.prevHash !== ZERO_HASH) err(pos, 'GENESIS_SHAPE', 'genesis prevHash must be 64 zeros');
        if (b.entries.length !== 0) err(pos, 'GENESIS_SHAPE', 'genesis must have no entries');
      } else if (prev === null || b.prevHash !== prev.hash) {
        err(pos, 'PREV_HASH', 'prevHash does not match previous block hash');
      }
      if (typeof b.hash !== 'string' || !HEX64.test(b.hash)) err(pos, 'HASH_FORMAT', 'hash is not 64 lowercase hex chars');
      let recomputed = null;
      try { recomputed = computeBlockHash(b); } catch (e) { err(pos, 'HASH_COMPUTE', `cannot compute block hash: ${e.message}`); }
      if (recomputed !== null && recomputed !== b.hash) err(pos, 'BLOCK_HASH', 'recomputed block hash does not match stored hash');
      let hashes = [];
      try {
        hashes = b.entries.map(entryHash);
        if (merkleRoot(hashes) !== b.merkleRoot) err(pos, 'MERKLE_ROOT', 'recomputed merkleRoot does not match stored merkleRoot');
      } catch (e) {
        err(pos, 'ENTRY_MALFORMED', `cannot hash entries: ${e.message}`);
      }
      b.entries.forEach((en, i) => {
        if (!verifyEntry(en)) err(pos, 'ENTRY_SIGNATURE', `entry ${i} (${en && en.id}) has an invalid signature`);
        if (!en || typeof en.type !== 'string' || en.type.length === 0) err(pos, 'ENTRY_TYPE', `entry ${i} has no type`);
        const id = en && en.id;
        if (typeof id !== 'string' || id.length === 0) err(pos, 'ENTRY_ID', `entry ${i} has no id`);
        else if (seen.has(id)) err(pos, 'DUPLICATE_ID', `entry id ${id} already appears in block ${seen.get(id)}`);
        else seen.set(id, pos);
      });
      prev = b;
    });
    return { valid: errors.length === 0, errors };
  }

  /**
   * Validates the chain AND checks it still contains the pinned checkpoint. This is what detects tail truncation.
   * Returns { valid, errors }.
   */
  static verifyAgainstCheckpoint(blocks, checkpoint) {
    const r = Ledger.validate(blocks);
    const errors = r.errors.slice();
    const cp = checkpoint;
    if (!cp || !Number.isInteger(cp.index) || typeof cp.hash !== 'string') {
      errors.push({ blockIndex: null, code: 'CHECKPOINT_MALFORMED', message: 'checkpoint must have integer index and string hash' });
    } else if (!Array.isArray(blocks) || blocks.length <= cp.index) {
      errors.push({ blockIndex: null, code: 'CHECKPOINT_TRUNCATED', message: `chain has ${Array.isArray(blocks) ? blocks.length : 0} block(s) but checkpoint pins index ${cp.index}: chain was truncated` });
    } else if (!blocks[cp.index] || blocks[cp.index].hash !== cp.hash) {
      errors.push({ blockIndex: cp.index, code: 'CHECKPOINT_MISMATCH', message: 'block hash at checkpoint index differs from pinned checkpoint: history was rewritten' });
    }
    return { valid: errors.length === 0, errors };
  }
}

Ledger.DEFAULT_SKEW_MS = DEFAULT_SKEW_MS;
module.exports = { Ledger };
