'use strict';
const { verifyEntry, entryHash, entryLeaf } = require('./crypto');
const { merkleRoot, merkleProof, verifyMerkleProofAt } = require('./merkle');
const { ZERO_HASH, BLOCK_KEYS, createGenesis, computeBlockHash, createBlock, toIso, parseTs } = require('./block');
const { LIMITS, assertEntryLimits } = require('./limits');
const { canonicalize, sha256Hex } = require('./canonical');

const HEX64 = /^[0-9a-f]{64}$/;
const DEFAULT_SKEW_MS = 5 * 60 * 1000;
const ENTRY_KEYS = Object.freeze(['id', 'ledger', 'actor', 'ts', 'type', 'payload', 'sig']);
const HEADER_KEYS = Object.freeze(['entryCount', 'index', 'prevHash', 'ts']);

/** Iterative: cannot overflow the stack whatever the depth. */
function deepFreeze(root) {
  const stack = [root];
  while (stack.length) {
    const o = stack.pop();
    if (o && typeof o === 'object' && !Object.isFrozen(o)) {
      Object.freeze(o);
      for (const v of Object.values(o)) stack.push(v);
    }
  }
  return root;
}

function reject(code, message) {
  const e = new Error(message);
  e.code = code;
  return e;
}

const hasExactKeys = (o, keys) => {
  const k = Object.keys(o).sort();
  const w = keys.slice().sort();
  return k.length === w.length && k.every((x, i) => x === w[i]);
};

class Ledger {
  /**
   * @param {{ blocks?: object[], clock?: () => number, skewMs?: number, genesisTs?: Date|number|string }} [opts]
   * Throws (fail closed) if supplied blocks do not validate. A fresh ledger's genesis ts is genesisTs or clock().
   */
  constructor({ blocks, clock = Date.now, skewMs = DEFAULT_SKEW_MS, genesisTs } = {}) {
    this._clock = clock;
    this._skewMs = skewMs;
    this._pending = [];
    this._ids = new Set();
    if (blocks === undefined || blocks === null) {
      this._blocks = [deepFreeze(createGenesis(genesisTs === undefined ? clock() : genesisTs))];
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

  /** Ledger id = hash of the genesis block (64 hex). Entries must carry it in their signed `ledger` field. */
  get id() { return this._blocks[0].hash; }
  get blocks() { return this._blocks.slice(); }
  get head() { return this._blocks[this._blocks.length - 1]; }
  get pending() { return this._pending.slice(); }

  /**
   * Order: structural limits, field whitelist, shape, ledger id, signature, ts, skew, duplicate id. Returns the entryHash.
   * Throws an Error with .code (ENTRY_LIMITS | ENTRY_UNKNOWN_FIELD | ENTRY_MALFORMED | ENTRY_LEDGER | ENTRY_SIGNATURE |
   * ENTRY_TS | ENTRY_TS_SKEW | DUPLICATE_ID).
   */
  append(entry) {
    assertEntryLimits(entry); // before ANY hashing / verification (RangeError code ENTRY_LIMITS, TypeError if not an object)
    for (const k of Object.keys(entry)) if (!ENTRY_KEYS.includes(k)) throw reject('ENTRY_UNKNOWN_FIELD', `entry rejected: unknown field ${JSON.stringify(k)}`);
    if (typeof entry.type !== 'string' || entry.type.length === 0) throw new TypeError('entry.type must be a non-empty string');
    if (typeof entry.id !== 'string' || entry.id.length === 0) throw new TypeError('entry.id must be a non-empty string');
    if (typeof entry.ledger !== 'string' || !HEX64.test(entry.ledger)) throw reject('ENTRY_LEDGER', 'entry rejected: missing or malformed ledger id (fetch it from GET /checkpoint before signing)');
    if (entry.ledger !== this.id) throw reject('ENTRY_LEDGER', `entry rejected: signed for ledger ${entry.ledger} but this ledger is ${this.id}`);
    if (!verifyEntry(entry)) throw reject('ENTRY_SIGNATURE', 'entry rejected: invalid signature');
    const t = parseTs(entry.ts);
    if (Number.isNaN(t)) throw reject('ENTRY_TS', 'entry rejected: ts is not a valid ISO-8601 timestamp (YYYY-MM-DDTHH:mm:ss(.fff)?Z)');
    if (Math.abs(t - this._clock()) > this._skewMs) throw reject('ENTRY_TS_SKEW', 'entry rejected: ts outside allowed clock skew');
    if (this._ids.has(entry.id)) throw reject('DUPLICATE_ID', `entry rejected: duplicate id ${entry.id}`);
    const copy = deepFreeze(structuredClone(entry));
    this._ids.add(copy.id);
    this._pending.push(copy);
    return entryHash(copy);
  }

  /** now: Date | ms | ISO string (default: clock()). Block ts never goes backwards. */
  seal(now) {
    if (this._pending.length === 0) return null;
    const head = this.head;
    const clockNow = this._clock();
    let ts = toIso(now === undefined ? clockNow : now);
    if (Date.parse(ts) > clockNow + this._skewMs) throw reject('SEAL_TS_FUTURE', 'seal rejected: block ts is further ahead of the clock than skewMs');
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

  /**
   * Returns null if the entry is not in a sealed block. Shape:
   * { entryHash, sig, leafIndex, treeSize, proof: [{hash,position}], merkleRoot, header: { index, ts, prevHash, entryCount }, blockHash }
   * (`sig` is included because the Merkle leaf commits to { entryHash, sig }.)
   */
  proof(entryId) {
    for (const b of this._blocks) {
      const i = b.entries.findIndex((e) => e.id === entryId);
      if (i === -1) continue;
      const hashes = b.entries.map(entryLeaf);
      return {
        entryHash: entryHash(b.entries[i]), sig: b.entries[i].sig, leafIndex: i, treeSize: hashes.length, proof: merkleProof(hashes, i),
        merkleRoot: b.merkleRoot, header: { index: b.index, ts: b.ts, prevHash: b.prevHash, entryCount: b.entries.length }, blockHash: b.hash,
      };
    }
    return null;
  }

  /** Internal consistency only: path (shape derived from leafIndex/treeSize) -> merkleRoot, and merkleRoot+header -> blockHash. */
  static verifyProof(p) {
    try {
      if (!p || typeof p !== 'object') return false;
      const h = p.header;
      if (!h || typeof h !== 'object' || Array.isArray(h) || !hasExactKeys(h, HEADER_KEYS)) return false;
      if (!Number.isSafeInteger(p.leafIndex) || !Number.isSafeInteger(p.treeSize) || p.treeSize < 1 || p.leafIndex < 0 || p.leafIndex >= p.treeSize) return false;
      if (h.entryCount !== p.treeSize || !Number.isSafeInteger(h.index) || h.index < 1) return false;
      if (Number.isNaN(parseTs(h.ts)) || typeof h.prevHash !== 'string' || !HEX64.test(h.prevHash)) return false;
      if (typeof p.merkleRoot !== 'string' || !HEX64.test(p.merkleRoot) || typeof p.blockHash !== 'string' || !HEX64.test(p.blockHash)) return false;
      if (typeof p.entryHash !== 'string' || !HEX64.test(p.entryHash) || typeof p.sig !== 'string') return false;
      const leaf = sha256Hex(canonicalize({ entryHash: p.entryHash, sig: p.sig }));
      if (!verifyMerkleProofAt(leaf, p.proof, p.merkleRoot, p.leafIndex, p.treeSize)) return false;
      return computeBlockHash({ index: h.index, ts: h.ts, prevHash: h.prevHash, entryCount: h.entryCount, merkleRoot: p.merkleRoot }) === p.blockHash;
    } catch {
      return false;
    }
  }

  /** anchored only if the proof is internally valid AND its block is exactly the pinned checkpoint block. */
  static verifyProofAgainstCheckpoint(p, checkpoint) {
    const errors = [];
    const valid = Ledger.verifyProof(p);
    if (!valid) errors.push({ code: 'PROOF_INVALID', message: 'proof is malformed or not internally consistent' });
    const cp = checkpoint;
    if (!cp || typeof cp !== 'object' || !Number.isInteger(cp.index) || typeof cp.hash !== 'string') {
      errors.push({ code: 'CHECKPOINT_MALFORMED', message: 'checkpoint must have integer index and string hash' });
      return { valid, anchored: false, errors };
    }
    if (valid && p.blockHash !== cp.hash) errors.push({ code: 'CHECKPOINT_HASH', message: 'proof blockHash differs from checkpoint hash' });
    if (valid && p.header.index !== cp.index) errors.push({ code: 'CHECKPOINT_INDEX', message: 'proof block index differs from checkpoint index' });
    return { valid, anchored: valid && errors.length === 0, errors };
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
    const ledgerId = blocks[0] && typeof blocks[0] === 'object' ? blocks[0].hash : undefined;
    blocks.forEach((b, pos) => {
      if (!b || typeof b !== 'object' || Array.isArray(b) || !Array.isArray(b.entries)) {
        err(pos, 'MALFORMED_BLOCK', `block at position ${pos} is malformed`);
        prev = null;
        return;
      }
      for (const k of Object.keys(b)) if (!BLOCK_KEYS.includes(k)) err(pos, 'BLOCK_UNKNOWN_FIELD', `block has field ${JSON.stringify(k)} that no hash covers`);
      for (const k of BLOCK_KEYS) if (!(k in b)) err(pos, 'BLOCK_MISSING_FIELD', `block is missing field ${k}`);
      const idx = b.index;
      if (idx !== pos) err(pos, 'INDEX', `expected index ${pos}, found ${idx}`);
      const ts = parseTs(b.ts);
      if (Number.isNaN(ts)) err(pos, 'TS_INVALID', 'block ts is not a valid ISO-8601 timestamp (YYYY-MM-DDTHH:mm:ss(.fff)?Z)');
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
      // structural limits first: nothing below may recurse into or hash an entry that violates them
      let shapeOk = true;
      b.entries.forEach((en, i) => {
        try { assertEntryLimits(en); } catch (e) { shapeOk = false; err(pos, 'ENTRY_LIMITS', `entry ${i}: ${e.message}`); return; }
        for (const k of Object.keys(en)) {
          if (!ENTRY_KEYS.includes(k)) { shapeOk = false; err(pos, 'ENTRY_UNKNOWN_FIELD', `entry ${i} has field ${JSON.stringify(k)} outside the defined entry fields`); }
        }
      });
      if (shapeOk) {
        try {
          if (merkleRoot(b.entries.map(entryLeaf)) !== b.merkleRoot) err(pos, 'MERKLE_ROOT', 'recomputed merkleRoot does not match stored merkleRoot');
        } catch (e) {
          err(pos, 'ENTRY_MALFORMED', `cannot hash entries: ${e.message}`);
        }
        b.entries.forEach((en, i) => {
          if (!verifyEntry(en)) err(pos, 'ENTRY_SIGNATURE', `entry ${i} (${en && en.id}) has an invalid signature`);
          if (typeof en.type !== 'string' || en.type.length === 0) err(pos, 'ENTRY_TYPE', `entry ${i} has no type`);
          if (typeof en.ledger !== 'string' || en.ledger !== ledgerId) err(pos, 'ENTRY_LEDGER', `entry ${i} (${en.id}) is bound to ledger ${en.ledger}, not this chain's genesis ${ledgerId}`);
          if (Number.isNaN(parseTs(en.ts))) err(pos, 'ENTRY_TS', `entry ${i} ts is not a valid ISO-8601 timestamp`);
          const id = en.id;
          if (typeof id !== 'string' || id.length === 0) err(pos, 'ENTRY_ID', `entry ${i} has no id`);
          else if (seen.has(id)) err(pos, 'DUPLICATE_ID', `entry id ${id} already appears in block ${seen.get(id)}`);
          else seen.set(id, pos);
        });
      }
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
module.exports = { Ledger, assertEntryLimits, LIMITS };
