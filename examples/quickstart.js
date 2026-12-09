'use strict';
// Runnable with plain node, no server and no files: node examples/quickstart.js
// Creates a key, signs entries (one encrypted), seals a block, proves inclusion, verifies,
// then shows that tampering and truncation are detected.
const { randomUUID, randomBytes } = require('node:crypto');
const { Ledger } = require('../src/ledger');
const { generateKeyPair, signEntry, encryptPayload, decryptPayload } = require('../src/crypto');

const show = (label, value) => console.log(`${label}:`, typeof value === 'string' ? value : JSON.stringify(value));
const clone = (x) => JSON.parse(JSON.stringify(x));

// 1. An actor is an Ed25519 key pair; the public key hex is the actor id.
const alice = generateKeyPair();
show('actor id', alice.publicKey);

const mk = (type, payload) => signEntry(
  { id: randomUUID(), actor: alice.publicKey, ts: new Date().toISOString(), type, payload },
  alice.privateKey,
);

// 2. Append signed entries. One payload is encrypted with a 32-byte key that only you hold.
const ledger = new Ledger();
const dataKey = randomBytes(32);
const plain = mk('login', { enc: false, data: { user: 'bob', ok: true } });
const secret = mk('credential.issued', encryptPayload({ subject: 'bob', serial: 'X-1001' }, dataKey, { keyId: 'demo-1' }));
ledger.append(plain);
ledger.append(secret);
show('pending entries', ledger.pending.length);

// 3. Seal them into a block, and take a checkpoint (this is the value you publish somewhere you do not control).
const block = ledger.seal();
show('sealed block', { index: block.index, entries: block.entries.length, hash: block.hash });
const checkpoint = ledger.checkpoint();
show('checkpoint', checkpoint);

// 4. Prove one entry is in the ledger, and verify the proof offline.
const proof = ledger.proof(secret.id);
show('proof verifies', Ledger.verifyProof(proof));
show('proof anchored to checkpoint', proof.blockHash === checkpoint.hash);

// 5. Decrypt the encrypted payload (only the key holder can).
show('decrypted', decryptPayload(ledger.blocks[1].entries[1].payload, dataKey));

// 6. Verify the whole chain, then show tampering and truncation are caught.
show('chain valid', Ledger.validate(ledger.blocks).valid);

const tampered = clone(ledger.blocks);
tampered[1].entries[0].payload.data.user = 'mallory';
const t = Ledger.validate(tampered);
show('tampered chain valid', t.valid);
show('tampered chain errors', t.errors.map((e) => e.code));

// Truncate AFTER the checkpoint was pinned: only the checkpoint can reveal this.
const next = mk('logout', { enc: false, data: { user: 'bob' } });
ledger.append(next);
ledger.seal();
const pinned = ledger.checkpoint();
const truncated = clone(ledger.blocks).slice(0, 2);
show('truncated chain valid on its own', Ledger.validate(truncated).valid);
show('truncated chain vs pinned checkpoint', Ledger.verifyAgainstCheckpoint(truncated, pinned).errors.map((e) => e.code));
