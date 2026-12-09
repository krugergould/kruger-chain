# kruger-chain

A tamper-evident audit ledger. Entries are signed by their author with Ed25519, grouped into blocks whose
Merkle roots are hash-chained with SHA-256, and optionally encrypted with AES-256-GCM. Anyone who holds a
checkpoint (the head block hash) can later prove that history was not edited, deleted, reordered or truncated,
and can verify that a single entry is included in the ledger without seeing the rest. It ships as a library,
a CLI (`kruger`) and a small HTTP server. Zero dependencies, Node 20 or newer, nothing but `node:crypto`.

## Honest scope

- It is **not a cryptocurrency**. There is no coin, no token, no mining, no consensus network.
- It is a **single-operator** audit ledger. One server owns the chain. Tamper *evidence* comes from signatures,
  hash chaining and checkpoints you publish somewhere the operator does not control. It does not make a dishonest
  operator impossible, it makes them detectable (see [SECURITY.md](SECURITY.md)).
- It is young software and has not had an independent security audit.

## 60-second quickstart

```sh
# 1. create an author key (encrypted keystore); prints the actor id (public key)
export KRUGER_PASSPHRASE='use a long passphrase'      # or omit it and be prompted
node bin/kruger.js keygen --out alice.keystore

# 2. run a server (admin token comes from the environment only, 16+ chars)
export KRUGER_ADMIN_TOKEN="$(node -e "console.log(require('crypto').randomBytes(24).toString('hex'))")"
node bin/kruger.js serve --data-dir ./data --port 8080 &

# 3. append a signed entry; the output includes its id
node bin/kruger.js append --keystore alice.keystore --type login \
  --data '{"user":"bob"}' --server http://127.0.0.1:8080

# 4. seal pending entries into a block, then fetch an inclusion proof
node bin/kruger.js seal --server http://127.0.0.1:8080
node bin/kruger.js proof --server http://127.0.0.1:8080 --id <entry id> --out proof.json

# 5. save a checkpoint (publish it somewhere you do not control) and verify offline
node bin/kruger.js checkpoint --server http://127.0.0.1:8080 --out checkpoint.json
node bin/kruger.js verify-proof --proof proof.json --checkpoint checkpoint.json
node bin/kruger.js verify --data-dir ./data --checkpoint checkpoint.json   # after stopping the server
```

No server needed? Run `node examples/quickstart.js` for the same flow using the library in-process.
Full reference: [docs/USAGE.md](docs/USAGE.md).

## How encryption works

Payloads can be encrypted before they are signed and stored, using **AES-256-GCM** from `node:crypto`.

- **What it protects:** confidentiality and integrity of the payload `data`. Without the 32-byte key, the stored
  ciphertext reveals only its approximate size. GCM authenticates it, so a modified ciphertext fails to decrypt.
- **What it does not protect:** the entry metadata (`id`, `actor`, `ts`, `type`) stays in clear so the ledger can
  be validated, rate limited and audited. Do not put secrets in `type`.
- **Who holds keys:** you do. The server never receives or stores encryption keys; it stores and serves the
  ciphertext exactly as submitted. Encryption happens in the client (`kruger append --encrypt-key-file`), and keys are
  only read from a file, never from a command-line argument. Use `--key-id` to label which key was used so you can
  rotate. Authors sign with Ed25519 keys kept in a passphrase-protected keystore (scrypt + AES-256-GCM).
- Because entries are signed over the *ciphertext*, you can verify integrity and inclusion of an encrypted entry
  without being able to read it. Only key holders can run `kruger decrypt`.

## What "AI" is used for

Anomaly detection only. `src/anomaly.js` keeps online statistics per actor (inter-arrival time, payload size,
burst rate, never-seen actors and entry types, unusual hours) and flags entries that look unusual. Flags are
returned to the submitter and listed at `GET /anomalies` for the admin. They never block or alter an entry.

**No encryption, hashing, signing or key handling is performed by AI.** All cryptography uses vetted
`node:crypto` primitives (SHA-256, Ed25519, AES-256-GCM, scrypt). The detector is a small statistical model that
runs locally; it calls no external service and never sees keys or the plaintext of encrypted payloads.

## Architecture

```text
   author (CLI / library)                           operator host
  +-----------------------+                 +------------------------------------+
  | keystore (Ed25519,    |   signed entry  |  server.js  HTTP API (node:http)   |
  |  scrypt+AES-GCM)      | --------------> |   body cap, rate limits, allowlist |
  | optional AES-256-GCM  |  POST /entries  |        |                 |         |
  |  payload encryption   |                 |        v                 v         |
  +-----------------------+                 |  ledger.js          anomaly.js     |
                                            |  verify sig, dup id, (flags only,  |
   anyone with a checkpoint                 |  ts skew, seal       never blocks) |
  +-----------------------+                 |        |                           |
  | kruger verify         |   GET /proof    |        v                           |
  | kruger verify-proof   | <-------------- |  store.js  blocks.jsonl (append-   |
  | (offline, no server)  |  GET /checkpoint|            only) + pending.wal    |
  +-----------------------+                 +------------------------------------+
        ^                                                   |
        |  head hash published externally (git tag, timestamping service, public chain)
        +---------------------------------------------------+

  block N-1 --hash--> block N: { index, ts, prevHash, merkleRoot, entries[], hash }
  merkleRoot = Merkle tree over sha256(canonical(entry minus sig)) leaves
```

## Use cases

- **Audit logs:** administrative actions, access to sensitive records, configuration changes.
- **Compliance evidence:** hand an auditor a block range plus a checkpoint they can verify offline.
- **Provenance:** record who produced or approved an artifact and when, with per-entry inclusion proofs.
- **Credential issuance logs:** log issuance and revocation of certificates or API keys (encrypt the details,
  keep serial numbers and timestamps verifiable).

## Library

```js
const { Ledger } = require('kruger-chain');           // src/ledger.js
const { generateKeyPair, signEntry } = require('kruger-chain/src/crypto');
```

See [examples/quickstart.js](examples/quickstart.js).

## Limitations

- A single operator can rewrite the whole chain if no checkpoint was published before they did so. Publish
  checkpoints regularly to somewhere independent.
- Tail truncation is only detectable against a pinned checkpoint; `kruger verify` alone cannot see it.
- Timestamps are claimed by authors and only checked against the server clock within a skew window (default
  5 minutes). They are not trusted time. Use an external timestamping service for that.
- Entries are append-only and permanent. There is no delete, so do not store data you may be required to erase
  (store it encrypted and destroy the key, or keep it off-ledger and store only its hash).
- The server speaks plain HTTP and has no TLS: run it on loopback or behind a TLS reverse proxy. Rate limits use
  the socket address, so behind a proxy all clients share the proxy's limit unless the proxy enforces its own.
- One writer process per data directory (it holds a lock). No replication or clustering.
- The whole chain is held in memory; this suits audit-log volumes, not high-throughput data.
- Lost author private keys cannot be recovered. A compromised host can read anything that host can read.
- No independent security audit yet.

## Development

```sh
npm test          # node --test, no dependencies to install
```

Design notes: [docs/DESIGN.md](docs/DESIGN.md). Threat model and reporting: [SECURITY.md](SECURITY.md).
Docker: see the [Dockerfile](Dockerfile); provide `KRUGER_ADMIN_TOKEN` at run time, never at build time.
