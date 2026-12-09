# Security

## What the ledger guarantees

Given a checkpoint (block index and head hash) obtained from a source you trust, `kruger verify --checkpoint`
and `kruger verify-proof --checkpoint` detect:

| Attack | How it is detected |
| --- | --- |
| Editing an entry or its payload | Entry signature fails, entry hash no longer matches the block Merkle root |
| Editing an entry and re-signing it with a stolen key | The block hash changes, so the next block's `prevHash` and every later hash break, and the pinned checkpoint no longer matches |
| Deleting, inserting or reordering blocks or entries | Index, `prevHash`, Merkle root or block hash mismatch |
| Forged entries | Ed25519 signature verification against the `actor` public key fails |
| Replayed entries | Duplicate entry `id` is rejected on append and flagged by validation; timestamp must be within the skew window |
| Chain truncation (dropping the newest blocks) | Only with a pinned checkpoint: the chain is shorter than the checkpoint index (`CHECKPOINT_TRUNCATED`) |
| Rewriting history from some point on | Only with a pinned checkpoint at or after that point (`CHECKPOINT_MISMATCH`) |

The server fails closed: on startup it validates the entire stored chain (and the pinned checkpoint, if given)
and refuses to run if anything is wrong. Pending entries are written to a write-ahead log and fsynced before
they are acknowledged.

## What it does not guarantee (threat model)

- **A trusted operator rewriting everything before any checkpoint exists.** The operator holds the files. If
  they rebuild the entire chain from scratch (with valid signatures only if they hold the author keys, or by
  dropping entries that no longer verify) before you pinned any checkpoint, nothing local can expose it.
  Mitigation: publish checkpoints early and often to somewhere the operator does not control.
- **Loss or theft of an author's private key.** A thief can sign valid new entries as that author. Lost keys cannot
  be recovered. Mitigation: encrypted keystores, strong passphrases, per-service keys, an allowlist
  (`--allow`) so only known actors are accepted, and rotation (see below).
- **Compromise of the host.** An attacker who controls the server process can read the admin token, stop or
  delay sealing, withhold entries, and read any key the host holds. They still cannot forge author signatures or
  silently alter sealed history that is anchored in a published checkpoint.
- **Denial of service and availability.** Rate limits and a body-size cap exist, but this is not hardened against
  determined floods. Put it behind a reverse proxy.
- **Trusted time.** Timestamps are author claims within a skew window, not proof of when something happened.
- **Confidentiality of metadata.** `id`, `actor`, `ts`, `type` and payload size are visible. Only the payload data
  can be encrypted.
- **Unsealed entries.** An entry is committed to the chain only when it is sealed into a block. Until then it is
  durable (in `pending.wal`) but not covered by any checkpoint or proof. Use `--auto-seal-ms` or seal on a schedule.

Cryptographic primitives are vetted ones from `node:crypto` only: SHA-256, Ed25519, AES-256-GCM, scrypt.
Secret comparisons are constant-time. Keys, passphrases and the plaintext of encrypted payloads are never logged.
Anomaly detection is statistical and advisory; it is not a security control and no cryptography is done by it.

## Key management guidance

- **Author keys:** one key per service or person. Keep keystore files out of version control and backups that are
  more widely readable than the key should be (files are created with mode 0600). Use a long random passphrase from
  a secret manager via `KRUGER_PASSPHRASE`, not a value typed into shell history; the CLI has no flag for it.
- **Rotation:** generate a new keystore, add the new actor id to the server's `--allow` list, switch the author over,
  then remove the old id. Old entries stay valid because they are verified against the public key in the entry.
  Record the rotation itself as a signed entry from the old key.
- **Payload encryption keys:** 32 random bytes (for example `openssl rand -hex 32 > data.key`, mode 0600), held by
  the people who must read payloads, never by the ledger server. Label them with `--key-id`. To rotate, start using
  a new key id; old entries remain readable with the old key, so retire a key only when you accept losing access, or
  re-encrypt into new entries. Destroying a key is the only way to "erase" an encrypted payload.
- **Admin token:** at least 16 random characters, supplied through `KRUGER_ADMIN_TOKEN` (environment or an
  orchestrator secret). It is never accepted as a flag and never printed. Rotate by restarting with a new value.
  It authorizes sealing and reading anomalies only; it cannot create entries or alter the chain.
- **Transport:** terminate TLS in front of the server. The CLI sends the admin token as a bearer header and warns
  if you use plain http to a non-loopback host.

## Checkpoint anchoring guidance

A checkpoint is `{ index, hash, ts }`. It is only worth something if kept where the operator cannot change it. Options,
from simple to strong:

1. **Signed git tag, daily:** `kruger checkpoint --server $URL --out cp.json`, commit it to a repository the operator
   cannot force-push to, and `git tag -s checkpoint-$(date -u +%F) -m "$(cat cp.json)"`. Push the tag.
2. **Public timestamping service** such as OpenTimestamps: stamp the file `cp.json` (or just the `hash`). You get an
   independently verifiable "existed no later than" proof.
3. **Public chain or transparency log:** publish the `hash` in a transaction or log entry.
4. **Out-of-band copies:** email it to auditors, print it in a report, post it to a channel the operator cannot edit.

Verify against the **latest** checkpoint you hold, offline, with `kruger verify --data-dir <copy> --checkpoint cp.json`
(or run the server with `--pin cp.json` so it refuses to start on a history that contradicts it). Anchor at least as
often as the amount of history you are unwilling to lose silently. Keep several, older ones as well: any single
checkpoint covers everything up to its block.

## Reporting a vulnerability

Please do not open a public issue for security problems. Use GitHub private vulnerability reporting: go to the
repository's **Security** tab and choose **Report a vulnerability**. Include the affected version, a description,
reproduction steps and impact. You will get an acknowledgement, and fixes are coordinated with you before disclosure.

## Known limitations

- No independent security audit has been performed.
- Single operator, single process per data directory; no replication, no consensus.
- The full chain is held in memory and validated in full on start.
- No TLS in the server itself; per-IP rate limiting uses the socket address (shared behind a proxy).
- The anomaly detector can be gamed by an actor who slowly shifts its own baseline, and it is advisory only.
- Entries cannot be deleted. Plan for retention and privacy requirements before writing personal data.
- Clock skew checks rely on the server's clock being right.
- The scrypt parameters in a keystore are stored in the keystore file; use a strong passphrase regardless.
