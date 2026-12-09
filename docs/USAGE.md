# Usage reference

All CLI commands print machine-readable JSON to stdout on success. Failures print one message to stderr and exit
non-zero. Unknown flags are errors. `kruger <command> --help` prints help for any command.

Run the CLI as `node bin/kruger.js` from a checkout, or as `kruger` once installed.

## Install (outside the checkout)

```sh
npm install -g github:krugergould/kruger-chain     # puts `kruger` on your PATH (Node 20 or newer, no dependencies)
kruger --version

npx github:krugergould/kruger-chain --help         # one-off, nothing installed globally
npx github:krugergould/kruger-chain verify --data-dir ./data
```

Every `node bin/kruger.js ...` example in these docs works as `kruger ...` after installing.

## Exit codes

One scale for every command:

| Code | Meaning |
| --- | --- |
| 0 | Success. For `verify`, `verify-proof`, `audit`: valid / anchored / authentic. |
| 1 | The command could not run: bad usage or flag, unreadable file, wrong passphrase, server unreachable or answered an error, refused to overwrite. |
| 2 | A check **failed**: invalid chain, bad or unanchored proof, bad checkpoint, `--require-head` / `--require-anchor` not satisfied, unhealthy `status`, a backup that does not verify. |
| 3 | `audit` only: **inconclusive or partial**. Nothing failed, but the evidence is not enough to call the data authentic (no checkpoint, blocks after the checkpoint, or a requested check could not complete). |

Per command:

| Command | 0 | 1 | 2 | 3 |
| --- | --- | --- | --- | --- |
| `keygen`, `actor`, `init`, `checkpoint`, `seal`, `proof`, `entry`, `hash-entry`, `decrypt` | ok | any error (`entry`: not found; `decrypt`: bad signature or wrong key) | - | - |
| `append` | accepted / signed | error; with `--batch`, any line failed or was not attempted (stdout JSON says which) | - | - |
| `serve` | clean shutdown (SIGINT/SIGTERM) | refused to start (no ledger, no allowlist, corrupt chain, port busy, ...) | - | - |
| `verify` | chain valid (partial coverage still 0, with a warning) | could not run | invalid, checkpoint check failed, or `--require-head` not met | - |
| `verify-proof` | consistent (and anchored when a checkpoint is given) | could not run | invalid, not anchored (with a checkpoint), or `--require-anchor` not met | - |
| `audit` | AUTHENTIC: everything checked passes and the checkpoint is the chain head | could not run | a check FAILED | INCONCLUSIVE / PARTIAL |
| `status` | healthy / consistent | could not run or unreachable | degraded, full, rate limited, inconsistent | - |
| `backup` | backup written / verified | error (e.g. destination not empty) | the backup does not verify, or the source chain is invalid | - |

## Environment variables

| Variable | Used by | Purpose |
| --- | --- | --- |
| `KRUGER_PASSPHRASE` | `keygen`, `append`, `checkpoint --keystore` | Keystore passphrase. If unset and stdin is a TTY, a no-echo prompt is used. Otherwise the command fails. |
| `KRUGER_ADMIN_TOKEN` | `serve`, `seal` | Admin token, 16+ characters. Read only from the environment, never from a flag, never printed. |
| `KRUGER_ALLOWED_ACTORS` | `serve` | Comma-separated 64-char lowercase hex actor ids; an alternative to (and merged with) `--allow`. |

Secrets are never accepted on the command line, to keep them out of shell history and process listings.

## Output files

Every command that writes a file (`keygen --out`, `append --out`, `proof --out`, `checkpoint --out`, `entry --out`) creates it
exclusively and never follows a symlink. It refuses to overwrite an existing file unless you pass `--force`, and even
with `--force` it refuses a symlink or a non-regular file. Keystores are created with mode 0600, other outputs with 0644.

## Commands

### keygen

```
kruger keygen --out <keystore path> [--force]
```

Creates an Ed25519 key pair and writes the private key to an encrypted keystore (scrypt + AES-256-GCM, mode 0600).
Refuses to overwrite an existing file unless `--force`. Passphrase minimum 8 characters (asked twice on a TTY).
Prints `{"actor":"<64 hex chars>"}`: the public key, which is your actor id.

### append

```
kruger append --keystore <path> --type <string> --data <json|@file> [--ledger <id>]
              [--encrypt-key-file <path>] [--key-id <id>] [--out <file> [--force]] [--server <url>]
kruger append --keystore <path> --batch <file.jsonl> [--server <url>] [--out <file.jsonl>] [--max-retries <n>] ...
```

Builds an entry `{id (random UUID), ledger, actor, ts (now), type, payload}`, signs it, and writes it to `--out`, POSTs it
to `<server>/entries`, or (with neither) includes it in the stdout JSON. `--out` and `--server` may be combined: the signed
entry is saved first (so it is never lost) and then posted. Keep that file: it is the exact entry whose `entryHash` a proof
will commit to (`kruger hash-entry --entry file` recomputes the hash, `kruger audit --entry file` checks it).

- `--ledger <64-hex id>` is the ledger id (the genesis block hash), signed into the entry so it is valid on one ledger
  only. With `--server` and no `--ledger` the CLI fetches it from `GET /checkpoint` (`ledger`); that trusts the server to
  say which ledger you are writing to, so pin `--ledger` when that matters. With `--out` (or stdout) and no `--ledger`
  the command fails with a clear error. Get the id from `kruger checkpoint`.
- `--data` is inline JSON, or `@path` to read JSON from a file.
- `--encrypt-key-file` encrypts the payload with AES-256-GCM (`encryptEntryPayload`). The file holds exactly 32 raw
  bytes or 64 hex characters; any other length is refused. The ciphertext is bound by AAD to `{ledger, id, actor, type,
  keyId}`. `--key-id` labels the key in the envelope (not secret, and visible to everyone). Rotate keys by changing the
  id, and never encrypt more than about 2^32 messages under one key (random 96-bit IVs). Without encryption the payload
  is `{"enc":false,"data":...}`.

Output: `{"id","ledger","actor","entryHash","encrypted", ...}` plus `out`, `server` (the server's response, including any
`anomaly` flags) or `entry`. An HTTP 429 is reported with its `Retry-After` seconds. A keystore readable by other users
produces a warning.

#### Bulk append: `--batch`

Each `kruger append` process pays the keystore's scrypt cost (about 0.3 s). For many entries use one process:

```sh
cat > events.jsonl <<'EOF'
{"type":"invoice.created","data":{"invoice":"A-1","cents":1200}}
{"type":"invoice.paid","data":{"invoice":"A-1"}}
EOF
kruger append --keystore svc.keystore --batch events.jsonl --server http://127.0.0.1:8080 --out signed-events.jsonl
```

One JSON object per line with exactly `type` and `data` (`--type`/`--data` cannot be combined with `--batch`; `--encrypt-key-file`
and `--key-id` apply to every line). The whole file is validated first: a bad line means **nothing** is signed or sent, and every
bad line is listed. Then the keystore is unlocked **once**, and entries are signed and posted in order. On HTTP 429 the entry is
retried unchanged after the server's `Retry-After` (each wait capped at 60 s, `--max-retries` default 5). A per-entry rejection
(400, 409, 413) is recorded and the batch continues; a systemic failure (server unreachable, 401/403, 429 after the retries, 5xx,
507) stops it. The stdout JSON is the record, and the process exits 1 if any line failed or was not attempted:

```json
{"batch":{"lines":4,"accepted":3,"failed":1,"notAttempted":0},
 "accepted":[{"line":1,"id":"...","entryHash":"..."}],
 "failed":[{"line":4,"id":"...","entryHash":"...","error":"server responded 400: ...","status":400}],
 "notAttempted":[], "ids":["..."]}
```

Accepted lines are already in the ledger: do not resend them; fix and resubmit only the failed and not-attempted lines. With
`--out file.jsonl` every signed entry is also appended to that file as it is signed. Without `--server`, give `--ledger <id>` and
`--out` to sign offline. Rate limit defaults (60 appends per minute per actor) and how to raise them: [OPERATIONS.md](OPERATIONS.md).

### Appending from your own Node app

For a long-running service, load the keystore once and sign in-process (no CLI, no per-entry scrypt):

```js
const { loadKeystore, signEntry } = require('kruger-chain/src/crypto');
const { randomUUID } = require('node:crypto');
const kp = loadKeystore('/etc/svc/svc.keystore', process.env.KRUGER_PASSPHRASE);   // once, at startup
const ledger = process.env.KRUGER_LEDGER_ID;                                       // pin it: from `kruger init` / `kruger status`
async function record(type, data) {
  const entry = signEntry({ id: randomUUID(), ledger, actor: kp.publicKey, ts: new Date().toISOString(), type, payload: { enc: false, data } }, kp.privateKey);
  const res = await fetch('http://127.0.0.1:8080/entries', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(entry) });
  if (res.status === 429) { /* wait Retry-After seconds and retry the SAME entry */ }
  if (!res.ok) throw new Error(`ledger refused entry: ${res.status}`);
  return entry;                                                                     // keep it: its entryHash is what proofs commit to
}
```

### serve

```
kruger serve --data-dir <dir> --port <n> [--host 127.0.0.1] (--allow <actorHex>... | --open-registration)
             [--auto-seal-ms <n>] [--pin <checkpoint.json>] [--trust-proxy] [--max-body-bytes <n>]
             [--rate-ip <n>] [--rate-actor <n>] [--rate-global <n>] [--skew-ms <n>] [--max-store-bytes <n>]
             [--init] [--log-level silent|warn|info]
```

Runs the HTTP server (see the API below). Requires `KRUGER_ADMIN_TOKEN`.

- **A missing or empty `--data-dir` is refused**: `no ledger found in D; run `kruger init --data-dir D` or pass --init to create one`.
  This stops a mistyped path from silently starting a brand new ledger (clients would then fail with `wrong_ledger`). Create the
  ledger once with `kruger init`, or pass `--init` on the first start. The startup line says `"created": true` when it happened.
- `--log-level` (default `info`) sets the one-JSON-line-per-event log on stderr; see [OPERATIONS.md](OPERATIONS.md) for the lines,
  the rate limit defaults, anomaly flags and the runbook.

- `--host` defaults to `127.0.0.1`. Use `0.0.0.0` only inside a container or behind a TLS proxy.
- `--port 0` picks a free port; the startup line reports the real one.
- `--allow` (repeatable) restricts accepted entries to those actors; values must be 64-char lowercase hex and an
  acceptable Ed25519 key (small-order keys are refused). `KRUGER_ALLOWED_ACTORS` (comma-separated) is merged in.
- **Secure by default:** the server refuses to start with no allowed actors unless you pass `--open-registration`, which
  prints a warning because anyone can then append and fill the disk (and flood the anomaly detector).
- `--auto-seal-ms` seals pending entries into a block on that interval.
- `--pin` refuses to start if the stored chain does not contain that checkpoint.
- `--trust-proxy` takes the client address from the forwarded header. Use it only behind a proxy you control that
  overwrites that header; without it, clients behind a proxy share the proxy's per-IP limit, and with it but without
  such a proxy, clients can spoof their address.
- `--max-body-bytes` request body cap (default 65536). `--rate-ip`, `--rate-actor`, `--rate-global` set the per-window
  request budgets per IP, per actor and for the whole server. `--skew-ms` is the allowed entry timestamp skew.
  `--max-store-bytes` makes writes fail with 507 once the data directory reaches that size.
- Refuses to start if the stored chain fails validation (fails closed: see SECURITY.md for recovery).

Prints one startup line, for example
`{"event":"listening","ledger":"<64 hex>","created":false,"host":"127.0.0.1","port":8080,"url":"http://127.0.0.1:8080","dataDir":"./data","allowedActors":1,"openRegistration":false,"trustProxy":false,"autoSealMs":null,"pinned":false}`.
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
kruger verify --data-dir <dir> [--checkpoint <file> [--require-head] [--checkpoint-signer <actorHex>] [--allow-legacy-checkpoint]]
```

Offline. Loads `blocks.jsonl` and validates the whole chain. `--data-dir` must be the directory that contains `blocks.jsonl`.
Prints:

```json
{"valid":true,"blocks":5,"head":{"index":4,"hash":"...","ts":"..."},"checkpointChecked":true,
 "ledger":"<id>","entries":8,"checkpointIndex":2,"headIndex":4,"blocksAfterCheckpoint":2,"coverage":"partial",
 "summary":"chain is valid and contains the checkpoint at block 2, but 2 block(s) after the checkpoint are not protected by it; ...",
 "errors":[]}
```

**Read `coverage`.** A checkpoint protects the chain only up to its own index:

| `coverage` | Meaning |
| --- | --- |
| `full` | The chain head **is** the checkpoint. Nothing is unprotected. |
| `partial` | The chain contains the checkpoint, but `blocksAfterCheckpoint` blocks follow it. Those could have been altered, or deleted, without detection. Stderr prints a warning; the exit code is still 0 unless you pass `--require-head`. |
| `none` | No checkpoint was given, or the checkpoint check failed. |

Without `--checkpoint` only internal consistency is checked: **truncation (dropping the newest blocks) and replacement by another
self-consistent chain cannot be detected** (the output has a `note` saying so). The output always includes `ledger` and `head`
so you can compare them with what you expect.

- `--require-head` exits 2 unless the chain head is exactly the checkpoint (`coverage: "full"`); with no checkpoint it also fails.
- Checkpoint validation, in this order: a malformed checkpoint is `CHECKPOINT_MALFORMED`; one without a `ledger` field is
  `CHECKPOINT_LEGACY` (refused unless `--allow-legacy-checkpoint`, because the ledger binding cannot be checked); one whose ledger
  differs from the chain is `CHECKPOINT_LEDGER` (`this checkpoint belongs to a different ledger (<id>), not this chain (<id>)`) and
  is reported **instead of** any claim that history was rewritten; then `CHECKPOINT_TRUNCATED` (`chain has N blocks including
  genesis, checkpoint needs index I`) and `CHECKPOINT_MISMATCH` (block I has a different hash).
- `--checkpoint-signer <actorHex>` additionally requires a valid Ed25519 signature by that actor (see `checkpoint --keystore`):
  `CHECKPOINT_UNSIGNED`, `CHECKPOINT_SIGNER` or `CHECKPOINT_SIGNATURE` otherwise.

Exit 0 valid, 2 invalid. Only sealed blocks are verified. Use a backup or a copy for a consistent view of a running server
(`kruger backup`).

### proof

```
kruger proof --server <url> --id <entry id> [--out <file> [--force]]
```

Fetches the inclusion proof for a sealed entry:

```json
{ "entryHash": "<hex>", "sig": "<base64url>", "leafIndex": 0, "treeSize": 2,
  "proof": [{ "hash": "<hex>", "position": "right" }], "merkleRoot": "<hex>",
  "header": { "index": 1, "ts": "...", "prevHash": "<hex>", "entryCount": 2 }, "blockHash": "<hex>" }
```

`sig` is included because the Merkle leaf commits to `{entryHash, sig}`. A 404 means the entry is unknown or not yet sealed.

### verify-proof

```
kruger verify-proof --proof <file> [--checkpoint <file> [--data-dir <dir>]] [--require-anchor]
                    [--checkpoint-signer <actorHex>] [--allow-legacy-checkpoint]
```

Offline. Three modes:

- **Without `--checkpoint`:** checks only internal consistency (the entry is committed to the proof's own block header). The
  output says `"anchored": false` with a `note`, stderr prints `WARNING: ... NOT anchored`, and the exit code is 0 for
  compatibility. Anyone can fabricate a consistent proof, so this does not show the entry is in *your* ledger. Pass
  `--require-anchor` to turn "not anchored" into exit 2.
- **With `--checkpoint`:** exit 0 **only if the proof is valid and its block is exactly the checkpointed block** (same index and
  hash). A proof for any other block is `valid: true, anchored: false`, exit 2.
- **With `--checkpoint` and `--data-dir`:** the chain in the data directory is validated against the checkpoint (as in `verify`),
  then the proof's `blockHash` must equal the block at that index **in the chain**. This anchors a proof for an **older** block
  through the validated chain. Output adds `anchoredThrough: "chain"`, `checkpointIndex`, `headIndex`, `blocksAfterCheckpoint` and
  `coverage`. A proof whose block is after the checkpoint matches the chain but is not protected, so it is not anchored.

A proof that is not consistent names the field that does not match, in `errors[].field` and on stderr: `merkleRoot` (altered root),
`blockHash` or a header field (altered hash or header), `entryHash/sig/proof` (the entry does not lead to the root), `header.index`,
and so on; the first error always has code `PROOF_INVALID`.

Prints `{"valid","consistent","anchored","anchoredThrough"?,"blockIndex","blockHash","coverage","errors","summary","note"?}`. The proof
shows inclusion of an *entry hash*; to bind it to specific content compute the hash of the entry you hold with
`kruger hash-entry --entry file` (or `kruger audit --entry`).

### checkpoint

```
kruger checkpoint (--server <url> | --data-dir <dir>) [--keystore <path>] [--out <file> [--force]]
```

Prints `{index, hash, ts, ledger}` for the head block, from a running server or computed offline from `blocks.jsonl`
(the chain must validate). `ledger` is the ledger id (genesis block hash), the value `append --ledger` needs. `ts` is the head
block's time, **not** the time you published the checkpoint. `--out` also saves it. Publish it somewhere you do not control
(see SECURITY.md).

With `--keystore` the checkpoint is **signed**: it gains `signer` (the actor hex) and `sig` (Ed25519 over the canonical JSON of
`{index, hash, ts, ledger}`). `verify`, `verify-proof` and `audit` accept `--checkpoint-signer <actorHex>` and then fail if the
signature is missing, wrong or by someone else. A signature proves who issued the checkpoint. It does **not** prove when: to
show a checkpoint existed before a date you need an independent timestamp of the file (SECURITY.md).

### audit

```
kruger audit --data-dir <dir> --checkpoint <file> [--proof <file>] [--entry <file> [--key-file <path>]]
             [--require-head] [--checkpoint-signer <actorHex>] [--allow-legacy-checkpoint] [--json]
```

Offline. One plain-language verdict for a reviewer, with a section per question: **Chain integrity**, **Ledger identity**,
**Checkpoint coverage** (explicit about blocks after the checkpoint), **Truncation**, **Proof anchoring through the chain**,
**Entry authorship** (actor key and signature, and that the entry is in the chain and matches the proof) and **Decryption**
(what it can and cannot tell apart). `--json` prints the same result as JSON (`verdict`, `exitCode`, `summary`, `coverage`,
`sections[]`).

| Exit | Verdict | When |
| --- | --- | --- |
| 0 | `AUTHENTIC` | The chain verifies, the checkpoint is valid for this ledger **and is the chain head**, and every supplied proof, entry and key check passed |
| 2 | `FAILED` | Any check failed: broken chain, foreign or mismatching checkpoint, truncation, bad signature, proof not from this chain, entry that is not the one the proof is for; or `--require-head` with blocks after the checkpoint |
| 3 | `INCONCLUSIVE` | Nothing failed but the evidence is not enough: **no checkpoint** (never AUTHENTIC without one), **blocks after the checkpoint** (`PARTIAL`), an entry not found in the chain, or a decryption that failed with a valid signature |

A decryption failure alone is never `FAILED`: with a valid entry signature the ciphertext was not altered after signing, so the
remaining causes are a wrong key or an author who encrypted under a different key; the library cannot tell those apart and says so.
If the signature is also invalid it says it cannot tell a wrong key from tampering. The entry's expected `keyId` is printed.

### entry and hash-entry

```
kruger entry --data-dir <dir> --id <entry id> [--out <file> [--force]]
kruger hash-entry --entry <file>
```

`entry` finds an entry in `blocks.jsonl` and prints `{id, entryHash, actor, blockIndex, blockHash, chainValid[, entry]}`; with `--out`
it saves the entry JSON. `hash-entry` recomputes `{id, entryHash, actor, signatureValid}` from an entry file, so the record you
hold can be compared with a proof's `entryHash`.

### actor

```
kruger actor --keystore <path>
```

Prints the public actor id **without a passphrase**. The keystore header stores the public key in clear text (it is not secret);
the header is authenticated as AES-GCM AAD, so a hand-edited value is detected when the keystore is next unlocked. Use it to
build the `--allow` list.

### init

```
kruger init --data-dir <dir>
```

Creates a new empty ledger (a genesis block) in `<dir>` (mode 0700) and prints `{ledger, dataDir, genesisTs}`. Refuses a directory
that already holds a ledger. Run it once, then `kruger serve --data-dir <dir>` (which refuses to create ledgers by itself).

### status

```
kruger status (--server <url> | --data-dir <dir>)
```

`--server` reads `/health` and `/checkpoint`: health, ledger id, head index, pending count, whether an allowlist is active, version
and uptime. `--data-dir` inspects the directory read-only (safe while a server runs): head and ledger id, whether the chain
validates, pending entries in `pending.wal`, disk bytes, the lock holder and whether it is alive, torn or leftover files, and a
`consistent` verdict. Exit 0 healthy, 2 degraded / full / rate limited / inconsistent, 1 unreachable.

### backup

```
kruger backup --data-dir <dir> --out <backup dir>
kruger backup --verify <backup dir>
```

A backup that is consistent **while the server is running**. It copies `pending.wal` first and `blocks.jsonl` second, each cut at
its last complete newline (so a half-written line is never copied), plus `pending.rejected` and `anomaly.json` if present. It never
copies `lock`, lock guards or temp files. An entry sealed between the two copies is in both, which startup recovery handles; the
reverse order could lose it. It writes `MANIFEST.json` (sha256 and size of every file, and the head checkpoint), fsyncs, creates
the directory 0700 and the files 0600, and **refuses to write into a non-empty directory**. `--verify` re-hashes every file,
rejects stray files (a copied `lock`), re-validates the chain and compares the head with the manifest (exit 2 on any problem).

Restore:

```sh
mkdir -m 700 /var/lib/kruger-restore                      # must be EMPTY, and the server must not be running on it
kruger backup --verify /backups/2026-12-09                # re-hash and re-validate first
cp -p /backups/2026-12-09/blocks.jsonl /backups/2026-12-09/pending.wal /var/lib/kruger-restore/    # also pending.rejected, anomaly.json if present
kruger verify --data-dir /var/lib/kruger-restore --checkpoint latest-checkpoint.json
kruger serve --data-dir /var/lib/kruger-restore ...
```

A backup older than your latest published checkpoint fails the `verify` step with `CHECKPOINT_TRUNCATED` (the blocks sealed after
it are gone): take backups at least as often as you seal. Entries that were pending when the backup was taken come back through
`pending.wal`; entries acknowledged after it are lost from the restore and the application must re-append them.

### decrypt

```
kruger decrypt --entry <file> --key-file <path>
```

Offline. Requires a full signed entry (a bare payload envelope cannot be decrypted, because the ciphertext is bound to
its entry). It **requires a valid entry signature** and refuses otherwise, then decrypts the AES-256-GCM payload with the
AAD `{ledger, id, actor, type, keyId}` and prints the plaintext JSON. A wrong key, modified ciphertext, or a ciphertext
copied into a different entry (different id, actor, type or ledger) fails with `decryption failed` (the library cannot tell
which; `kruger audit --entry --key-file` explains what the signature rules out).

## Entry format

```json
{
  "id": "uuid",
  "ledger": "<64 hex: the ledger id = genesis block hash>",
  "actor": "<64 hex Ed25519 public key>",
  "ts": "2026-06-01T12:00:00.000Z",
  "type": "login",
  "payload": { "enc": false, "data": {} },
  "sig": "<unpadded base64url Ed25519 signature over entryHash>"
}
```

Exactly these fields; unknown fields are rejected. Encrypted payload:
`{"enc":true,"alg":"aes-256-gcm","keyId":"k1","iv":"...","tag":"...","ct":"..."}` (canonical base64url), authenticated
with AAD `{ledger, id, actor, type, keyId}`.
`entryHash = sha256Hex(canonical(entry without sig))`, where canonical JSON has sorted keys and no whitespace. The
Merkle leaf is `sha256Hex(canonical({entryHash, sig}))`. Obtain the `ledger` id from `GET /checkpoint`.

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
| `GET /checkpoint` | none | Head `{index, hash, ts, ledger}`; `ledger` is the id to sign into entries. |
| `GET /anomalies?limit=100` | admin | Recent anomaly records (`limit` max 1000). |
| `GET /health` | none | Health, see below. 200 `ok`, 503 `degraded` after a storage failure, 507 `full`. Not charged to the per-IP rate limit. |

### POST /entries

`201 {"id","entryHash"}`, plus `"anomaly":{"score","flags"}` if the detector flagged it. The entry is durable in the
write-ahead log before this response; it is covered by a block and proofs only after sealing.

| Status | Code | Meaning |
| --- | --- | --- |
| 400 | `invalid_json`, `invalid_entry`, `invalid_signature`, `invalid_timestamp`, `timestamp_skew` | Malformed or rejected entry (including a missing or wrong `ledger` id, unknown fields, limit violations) |
| 403 | `actor_not_allowed` | Actor not on the allowlist |
| 409 | `duplicate_id` | Entry id already used |
| 413 | `payload_too_large` | Body over the cap (default 65536 bytes, `--max-body-bytes`) |
| 415 | `unsupported_media_type` | Wrong content type |
| 429 | `rate_limited` | A per-IP, per-actor or global budget was exceeded in the window; see `Retry-After`. Behind a proxy all clients share the proxy's IP unless `--trust-proxy` |
| 503 | `storage_failure` | Persistence failed; writes are disabled until restart |
| 507 | storage full | The data directory reached `--max-store-bytes`; writes are refused until space is freed |

### GET /health

Real output of a fresh server:

```json
{"status":"ok","ledger":"cd57a89c1ea103e35c1e98c81010dbcf606d6186dc9cdbabc4acc80fdaa52cdc","allowlist":true,"version":"0.2.0","uptimeSeconds":1,"pending":0,"head":{"index":0}}
```

`status` is `ok` (HTTP 200), `degraded` (503, persistence failed, writes refused) or `full` (507); the other fields are the same.
`kruger status --server <url>` prints this in a friendlier form. Details and what to do about each state: [OPERATIONS.md](OPERATIONS.md).

### POST /seal

`200 {"index","hash","merkleRoot","entryCount"}`, or `204` with no body if nothing is pending. `401` for a wrong token
(repeated failures from one IP are rate limited with `429`).

### GET /entries/:id/proof

`200` with the proof shape shown under `proof` above (`entryHash`, `sig`, `leafIndex`, `treeSize`, `proof`, `merkleRoot`,
`header`, `blockHash`), or `404`. Check it with `Ledger.verifyProofAgainstCheckpoint`; without a pinned checkpoint of that
block it is not anchored.

```sh
curl -s -X POST http://127.0.0.1:8080/seal -H "Authorization: Bearer $KRUGER_ADMIN_TOKEN"
curl -s http://127.0.0.1:8080/checkpoint
```

## Library API

```js
const { Ledger } = require('./src/ledger');
const { generateKeyPair, signEntry, verifyEntry, encryptEntryPayload, decryptEntryPayload,
        saveKeystore, loadKeystore } = require('./src/crypto');
```

- `new Ledger({ blocks?, clock?, skewMs?, genesisTs? })`, `ledger.id`, `append(entry)`, `seal(now?)`, `checkpoint()`,
  `proof(id)`
- `Ledger.validate(blocks)`, `Ledger.verifyAgainstCheckpoint(blocks, checkpoint)`, `Ledger.verifyProof(proof)`
  (internal consistency only) and `Ledger.verifyProofAgainstCheckpoint(proof, checkpoint)` -> `{ valid, anchored, errors }`
- `encryptEntryPayload(entry, key32, keyId)` / `decryptEntryPayload(entry, key32)` (AAD-bound; use these rather than
  `encryptPayload`/`decryptPayload` for ledger entries), `isAcceptableActor(hex)`
- `openService({ dataDir, config })` from `src/service.js` wires ledger, file store, detector and HTTP server.
  `config`: `adminToken`, `allowedActors`, `maxBodyBytes`, `rateLimit {windowMs, perIp, perActor, global, verify}`,
  `trustProxy`, `skewMs`, `maxStoreBytes`, `autoSealMs`, `pinnedCheckpoint`.

A runnable walkthrough is in `examples/quickstart.js`.
