'use strict';
// Shared in-process fixtures for the audit / backup / CLI tests (no scrypt, no child processes).
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { Ledger } = require('../src/ledger');
const { generateKeyPair, signEntry, encryptEntryPayload } = require('../src/crypto');

const tmp = (label = 'kruger-t-') => fs.mkdtempSync(path.join(os.tmpdir(), label));
const rm = (d) => fs.rmSync(d, { recursive: true, force: true });

let counter = 0;
function signed(ledger, kp, { type = 'event', data = { n: 1 }, key, keyId } = {}) {
  let unsigned = { id: `fx-${process.pid}-${++counter}`, ledger: ledger.id, actor: kp.publicKey, ts: new Date().toISOString(), type, payload: { enc: false, data } };
  if (key) unsigned = encryptEntryPayload(unsigned, key, keyId);
  return signEntry(unsigned, kp.privateKey);
}

/** genesis + `blocks` sealed blocks of `perBlock` entries each. Returns { ledger, kp, ids, entries } (ids[b] = ids of block b+1). */
function makeChain({ blocks = 4, perBlock = 2, kp = generateKeyPair() } = {}) {
  const ledger = new Ledger();
  const ids = [];
  const entries = [];
  for (let b = 0; b < blocks; b++) {
    const here = [];
    for (let i = 0; i < perBlock; i++) {
      const e = signed(ledger, kp, { data: { b, i } });
      ledger.append(e);
      here.push(e.id);
      entries.push(e);
    }
    ledger.seal();
    ids.push(here);
  }
  return { ledger, kp, ids, entries };
}

function writeDataDir(dir, ledger) {
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, 'blocks.jsonl'), `${ledger.blocks.map((b) => JSON.stringify(b)).join('\n')}\n`);
  return dir;
}

const cpAt = (ledger, index) => { const b = ledger.blocks[index]; return { index, hash: b.hash, ts: b.ts, ledger: ledger.id }; };

module.exports = { tmp, rm, signed, makeChain, writeDataDir, cpAt };
