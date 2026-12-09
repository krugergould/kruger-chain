# Usage reference

All CLI commands print machine-readable JSON to stdout on success. Failures print one message to stderr and exit
non-zero. Unknown flags are errors. `kruger <command> --help` prints help for any command.

Run the CLI as `node bin/kruger.js` or, once installed, `kruger`.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Success (for `verify` / `verify-proof`: valid) |
| 1 | Error or bad usage (unreadable file, bad flag, server error, wrong passphrase) |
| 2 | Verification ran and the chain or proof is **invalid** |

## Environment variables

| Variable | Used by | Purpose |
| --- | --- | --- |
| `KRUGER_PASSPHRASE` | `keygen`, `append` | Keystore passphrase. If unset and stdin is a TTY, a no-echo prompt is used. Otherwise the command fails. |
| `KRUGER_ADMIN_TOKEN` | `serve`, `seal` | Admin token, 16+ characters. Read only from the environment, never from a flag, never printed. |

Secrets are never accepted on the command line, to keep them out of shell history and process listings.

## Commands

### keygen

```
kruger keygen --out <keystore path>
```

Creates an Ed25519 key pair and writes the private key to an encrypted keystore (scrypt + AES-256-GCM, mode 0600).
Refuses to overwrite an existing file. Passphrase minimum 8 characters (asked twice on a TTY).
Prints `{"actor":"<64 hex chars>"}`: the public key, which is your actor id.

### append

```
kruger append --keystore <path> --type <string> --data <json|@file>
              [--encrypt-key-file <path>] [--key-id <id>] [--out <file> | --server <url>]
```

Builds an entry `{id (random UUID), actor, ts (now), type, payload}`, signs it, and either writes it to `--out`,
POSTs it to `<server>/entries`, or (with neither) includes it in the stdout JSON. `--out` and `--server` are
mutually exclusive.

- `--data` is inline JSON, or `@path` to read JSON from a file.
- `--encrypt-key-file` encrypts the payload with AES-256-GCM. The file holds exactly 32 raw bytes or 64 hex characters;
  any other length is refused. `--key-id` labels the key in the envelope (not secret). Without encryption the payload
  is `{"enc":false,"data":...}`.

Output: `{"id","actor","entryHash","encrypted", ...}` plus `out`, `server` (the server's response, including any
`anomaly` flags) or `entry`.

### serve

```
kruger serve --data-dir <dir> --port <n> [--host 127.0.0.1] [--allow <actorHex>]...
             [--auto-seal-ms <n>] [--pin <checkpoint.json>]
```

Runs the HTTP server (see the API below). Requires `KRUGER_ADMIN_TOKEN`.

- `--host` defaults to `127.0.0.1`. Use `0.0.0.0` only inside a container or behind a TLS proxy.
- `--port 0` picks a free port; the startup line reports the real one.
- `--allow` (repeatable) restricts accepted entries to those actors. Without it any validly signed entry is accepted.
- `--auto-seal-ms` seals pending entries into a block on that interval.
- `--pin` refuses to start if the stored chain does not contain that checkpoint.
- Refuses to start if the stored chain fails validation.

Prints one startup line, for example
`{"event":"listening","host":"127.0.0.1","port":8080,"url":"http://127.0.0.1:8080","dataDir":"./data","allowedActors":0,"autoSealMs":null,"pinned":false}`.
`SIGINT` and `SIGTERM` close the service cleanly and exit 0.

Data directory contents: `blocks.jsonl` (one sealed block per line, append-only, genesis first), `pending.wal`
(unsealed entries), `pending.rejected` (quarantined entries), `anomaly.json`, `lock`.

### seal

```
kruger seal --server <url>
```

Seals pending entries into a new block (admin). Prints `{"sealed":true,"index","hash","merkleRoot","entryCount"}` or
`{"sealed":false,"reason":"no pending entries"}`.

### verify

```
kruger verify --data-dir <dir> [--checkpoint <file>]
```

Offline. Loads `blocks.jsonl`, runs `Ledger.validate`, and with `--checkpoint` also `Ledger.verifyAgainstCheckpoint`
(which detects truncation and rewrites). Prints `{"valid","blocks","head","checkpointChecked","errors":[{blockIndex,code,message}]}`.
Exit 0 valid, 2 invalid. Only sealed blocks are verified. Stop the server or copy the directory first for a
consistent view.

### proof

```
kruger proof --server <url> --id <entry id> [--out <file>]
```

Fetches the inclusion proof for a sealed entry: `{blockIndex, entryHash, proof, merkleRoot, blockHash}`. A 404 means
the entry is unknown or not yet sealed.

### verify-proof

```
kruger verify-proof --proof <file> [--checkpoint <file>]
```

Offline. Checks that `entryHash` is committed to `merkleRoot`. With `--checkpoint` it also requires the proof's block
to be the checkpointed block (same `index`) with the same hash, which anchors the proof to something you pinned.
For a proof of an older block, use a checkpoint of that block or verify the whole chain with `verify`. Prints
`{"valid","blockIndex","blockHash","anchored","errors"}`; exit 0 valid, 2 invalid. Note that the proof shows
inclusion of an *entry hash*; compare it with the hash of the entry you hold (`entryHash` in `append` output) to bind it
to specific content.

### checkpoint

```
kruger checkpoint (--server <url> | --data-dir <dir>) [--out <file>]
```

Prints `{index, hash, ts}` for the head block, from a running server or computed offline from `blocks.jsonl` (the
chain must validate). `--out` also saves it. Publish this somewhere you do not control (see SECURITY.md).

### decrypt

```
kruger decrypt --entry <file> --key-file <path>
```

Offline. Verifies the entry signature, then decrypts the AES-256-GCM payload and prints the plaintext JSON. Wrong key
or modified ciphertext fails with `decryption failed`.

## Entry format

```json
{
  "id": "uuid",
  "actor": "<64 hex Ed25519 public key>",
  "ts": "2026-06-01T12:00:00.000Z",
  "type": "login",
  "payload": { "enc": false, "data": {} },
  "sig": "<base64url Ed25519 signature over entryHash>"
}
```

Encrypted payload: `{"enc":true,"alg":"aes-256-gcm","keyId":"k1","iv":"...","tag":"...","ct":"..."}` (base64url).
`entryHash = sha256Hex(canonical(entry without sig))`, where canonical JSON has sorted keys and no whitespace.

## HTTP API

JSON in, JSON out. Errors are `{"error":{"code","message"}}`. Admin endpoints need `Authorization: Bearer <token>`.
Responses carry `X-Content-Type-Options: nosniff` and a restrictive CSP.

| Method and path | Auth | Description |
| --- | --- | --- |
| `POST /entries` | none | Submit a signed entry (`Content-Type: application/json`). |
| `POST /seal` | admin | Seal pending entries into a block. |
| `GET /blocks?from=0&limit=20` | none | Page of block summaries (`limit` max 100). |
| `GET /blocks/:index` | none | One full block with its entries. |
| `GET /entries/:id/proof` | none | Inclusion proof for a sealed entry. |
| `GET /verify` | none | Validate the full in-memory chain. |
| `GET /checkpoint` | none | Head `{index, hash, ts}`. |
| `GET /anomalies?limit=100` | admin | Recent anomaly records (`limit` max 1000). |
| `GET /health` | none | `{"status":"ok"}`, or 503 `{"status":"degraded"}` after a storage failure. |

### POST /entries

`201 {"id","entryHash"}`, plus `"anomaly":{"score","flags"}` if the detector flagged it. The entry is durable in the
write-ahead log before this response; it is covered by a block and proofs only after sealing.

| Status | Code | Meaning |
| --- | --- | --- |
| 400 | `invalid_json`, `invalid_entry`, `invalid_signature`, `invalid_timestamp`, `timestamp_skew` | Malformed or rejected entry |
| 403 | `actor_not_allowed` | Actor not on the `--allow` list |
| 409 | `duplicate_id` | Entry id already used |
| 413 | `payload_too_large` | Body over the cap (default 65536 bytes) |
| 415 | `unsupported_media_type` | Wrong content type |
| 429 | `rate_limited` | Per-IP (default 120) or per-actor (default 60) per 60 s window; see `Retry-After` |
| 503 | `storage_failure` | Persistence failed; writes are disabled until restart |

### POST /seal

`200 {"index","hash","merkleRoot","entryCount"}`, or `204` with no body if nothing is pending. `401` for a wrong token
(repeated failures from one IP are rate limited with `429`).

### GET /entries/:id/proof

`200 {"blockIndex","entryHash","proof":[...],"merkleRoot","blockHash"}` or `404`.

```sh
curl -s -X POST http://127.0.0.1:8080/seal -H "Authorization: Bearer $KRUGER_ADMIN_TOKEN"
curl -s http://127.0.0.1:8080/checkpoint
```

## Library API

```js
const { Ledger } = require('./src/ledger');
const { generateKeyPair, signEntry, verifyEntry, encryptPayload, decryptPayload,
        saveKeystore, loadKeystore } = require('./src/crypto');
```

- `new Ledger({ blocks?, clock?, skewMs? })`, `append(entry)`, `seal(now?)`, `checkpoint()`, `proof(id)`
- `Ledger.validate(blocks)`, `Ledger.verifyProof(proof)`, `Ledger.verifyAgainstCheckpoint(blocks, checkpoint)`
- `openService({ dataDir, config })` from `src/service.js` wires ledger, file store, detector and HTTP server.
  `config`: `adminToken`, `allowedActors`, `maxBodyBytes`, `rateLimit {windowMs, perIp, perActor}`, `autoSealMs`,
  `pinnedCheckpoint`.

A runnable walkthrough is in `examples/quickstart.js`.
