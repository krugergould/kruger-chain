'use strict';
// Runnable with plain node, no server and no files: node examples/quickstart.js
// Creates a key, signs entries (one encrypted), seals a block, proves inclusion, verifies,
// then shows that tampering and truncation are detected.
const { randomUUID, randomBytes } = require('node:crypto');
const { Ledger } = require('../src/ledger');
const { generateKeyPair, signEntry, encryptEntryPayload, decryptEntryPayload } = require('../src/crypto');

const show = (label, value) => console.log(`${label}:`, typeof value === 'string' ? value : JSON.stringify(value));
const clone = (x) => JSON.parse(JSON.stringify(x));

// 1. An actor is an Ed25519 key pair; the public key hex is the actor id.
const alice = generateKeyPair();
show('actor id', alice.publicKey);

// 2. Every entry carries the ledger id (the genesis block hash) inside its signature, so it is valid on ONE ledger only.
//    With a server you obtain it from GET /checkpoint (`ledger`); here we create the ledger in-process and read ledger.id.
//    Encrypt BEFORE signing: the ciphertext is bound (AES-GCM AAD) to { ledger, id, actor, type, keyId }.
const ledger = new Ledger();
const dataKey = randomBytes(32);
const mk = (type, data, { encryptWith, keyId } = {}) => {
  let unsigned = { id: randomUUID(), ledger: ledger.id, actor: alice.publicKey, ts: new Date().toISOString(), type, payload: { enc: false, data } };
  if (encryptWith) unsigned = encryptEntryPayload(unsigned, encryptWith, keyId);
  return signEntry(unsigned, alice.privateKey);
};
show('ledger id', ledger.id);
const plain = mk('login', { user: 'bob', ok: true });
const secret = mk('credential.issued', { subject: 'bob', serial: 'X-1001' }, { encryptWith: dataKey, keyId: 'demo-1' });
ledger.append(plain);
ledger.append(secret);
show('pending entries', ledger.pending.length);

// 3. Seal them into a block, and take a checkpoint (this is the value you publish somewhere you do not control).
const block = ledger.seal();
show('sealed block', { index: block.index, entries: block.entries.length, hash: block.hash });
const checkpoint = ledger.checkpoint();
show('checkpoint', checkpoint);

// 4. Prove one entry is in the ledger, and verify the proof offline.
//    verifyProof alone shows only INTERNAL consistency (anyone can fabricate a self-consistent proof). It is anchored only
//    when checked against a checkpoint you pinned out of band, and only for that checkpoint's exact block.
const proof = ledger.proof(secret.id);
show('proof internally consistent', Ledger.verifyProof(proof));
show('proof vs pinned checkpoint', Ledger.verifyProofAgainstCheckpoint(proof, checkpoint));

// 5. Decrypt the encrypted payload (only the key holder can). The AAD check ties it to this entry.
const stored = ledger.blocks[1].entries[1];
show('decrypted', decryptEntryPayload(stored, dataKey));
try {
  decryptEntryPayload({ ...stored, id: randomUUID() }, dataKey); // same ciphertext moved to another entry id
} catch (e) {
  show('moved ciphertext', `rejected (${e.message})`);
}

// 6. Verify the whole chain, then show tampering and truncation are caught.
show('chain valid', Ledger.validate(ledger.blocks).valid);

const tampered = clone(ledger.blocks);
tampered[1].entries[0].payload.data.user = 'mallory';
const t = Ledger.validate(tampered);
show('tampered chain valid', t.valid);
show('tampered chain errors', t.errors.map((e) => e.code));

// Truncate AFTER the checkpoint was pinned: only the checkpoint can reveal this.
const next = mk('logout', { user: 'bob' });
ledger.append(next);
ledger.seal();
const pinned = ledger.checkpoint();
// An older block's proof is NOT anchored by a newer checkpoint; the chain check below is what covers older blocks.
show('older proof vs newer checkpoint', Ledger.verifyProofAgainstCheckpoint(proof, pinned));
const truncated = clone(ledger.blocks).slice(0, 2);
show('truncated chain valid on its own', Ledger.validate(truncated).valid);
show('truncated chain vs pinned checkpoint', Ledger.verifyAgainstCheckpoint(truncated, pinned).errors.map((e) => e.code));
