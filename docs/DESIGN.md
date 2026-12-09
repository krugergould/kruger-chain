# kruger-chain design: tamper-evident audit ledger

Goal: a real, usable append-only audit ledger. Anyone holding a checkpoint (head hash) can detect
any later edit, deletion or reordering of history. Entries are signed by their author, payloads can
be encrypted at rest, and unusual activity is flagged by an anomaly detector.

Non-goals: no coin, no token, no public consensus network. Single operator, optional external anchoring
of the head hash (publish it somewhere you do not control, e.g. a git tag, a transparency page, a public chain).

## Security principles
- Use only vetted primitives from Node's `node:crypto`: SHA-256, Ed25519, AES-256-GCM, scrypt. Never invent crypto.
- "AI" is used only for anomaly detection. It never touches keys, hashing, signing or encryption.
- Zero runtime dependencies. Node >= 20. Tests use `node:test` and `node:assert`.
- Fail closed: if the stored chain does not validate on load, refuse to start.
- Constant-time comparison for secrets. Never log keys, passphrases, or plaintext of encrypted payloads.

## Data model (all hashing over canonical JSON: keys sorted, no whitespace, UTF-8)
Entry:
  { id: uuid, actor: <hex Ed25519 public key, 64 chars>, ts: ISO-8601, type: string,
    payload: { enc: false, data: <json> } | { enc: true, alg: "aes-256-gcm", keyId, iv, tag, ct } (base64url),
    sig: <base64url Ed25519 signature over entryHash> }
  entryHash = sha256Hex(canonical(entry without `sig`))
Block:
  { index, ts, prevHash, merkleRoot, entries: Entry[], hash }
  merkleRoot = Merkle root over entryHash leaves (domain-separated: leaf = sha256(0x00||h), node = sha256(0x01||l||r);
  odd node is promoted, not duplicated). Empty block root = sha256Hex("").
  hash = sha256Hex(canonical({ index, ts, prevHash, merkleRoot, entryCount }))
  Genesis: index 0, prevHash = 64 zeros, no entries, real computed hash (no placeholder strings).
Checkpoint: { index, hash, ts, sig? }  head summary a verifier can pin or publish.

## Module contract
src/canonical.js   canonicalize(value) -> string ; sha256Hex(strOrBuf) -> hex
src/crypto.js      generateKeyPair() -> { publicKey: hex, privateKey: <KeyObject or PEM> }
                   signEntry(unsignedEntry, privateKey) -> signed Entry ; verifyEntry(entry) -> boolean
                   encryptPayload(json, key32Buf, { keyId, aad }) -> payload envelope ; decryptPayload(envelope, key32Buf, { aad }) -> json
                   deriveKey / saveKeystore(path, privateKey, passphrase) / loadKeystore(path, passphrase)  (scrypt + AES-256-GCM)
src/merkle.js      merkleRoot(hashes) ; merkleProof(hashes, index) ; verifyMerkleProof(hash, proof, root)
src/ledger.js      class Ledger { constructor({ blocks }?) ; append(entry) (verifies sig, rejects dup id, skew-checked ts) ;
                     seal(now?) -> Block | null ; get blocks ; get head ; checkpoint() ;
                     proof(entryId) -> { blockIndex, entryHash, proof, merkleRoot, blockHash } ;
                     static validate(blocks) -> { valid, errors[] } ; static verifyProof(p) -> boolean }
src/store.js       class FileStore(dir): append-only JSONL for sealed blocks + write-ahead log for pending entries, fsync on write,
                     load() revalidates entire chain and throws on any corruption
src/anomaly.js     class AnomalyDetector({ ... }) observe(entry) -> { score, flags[] } ; online statistics only (Welford/EWMA, robust z-scores):
                     inter-arrival time per actor, payload size, burst rate, never-seen actor, off-hours novelty
src/server.js      createServer({ ledger, store, detector, config }) built on node:http. Endpoints:
                     POST /entries   (signed entry; actor allowlist optional; body-size cap; per-IP and per-actor rate limit)
                     POST /seal      (admin token, timing-safe compare)      GET /blocks  GET /blocks/:index
                     GET /entries/:id/proof   GET /verify (full-chain validation)   GET /checkpoint   GET /anomalies (admin)   GET /health
bin/kruger.js      CLI: keygen | append | seal | verify | serve | proof | checkpoint
Also: Dockerfile, .github/workflows/ci.yml (node --test), README.md, SECURITY.md (threat model, what is and is not guaranteed).

## Threat model (put in SECURITY.md)
Detects: edits, deletions, reorderings, forged entries (bad signatures), replayed entries (dup id, ts skew), chain truncation
(only if a checkpoint was pinned externally).
Does not prevent: a fully trusted operator rewriting the whole chain before any checkpoint was published; loss of actor private keys;
compromise of the host. Mitigation: publish checkpoints externally, rotate keys, keep keystores encrypted.
