# Operating kruger-chain

What the server does under load and under failure, what it logs, and what to do about it. Everything here describes the
server in `src/server.js`, `src/service.js` and `src/store.js`. Commands are shown with the `kruger` CLI.

## Rate limits

All limits are fixed windows of **60 seconds** (`rateLimit.windowMs`). Counters live in memory, so a restart resets them. Each
table is bounded (10,000 keys); a counter that is at its limit is never evicted early.

| Limiter | Default | Counts | Protects against | Setting |
|---|---|---|---|---|
| per IP | 120 / window | every request **except** `GET /health`, including requests that end in 400, 404 or 405 | one client flooding the server, junk or valid | `--rate-ip`, `rateLimit.perIp` |
| health, per IP | 600 / window | `GET /health` only | a probe being starved by other traffic, and `/health` itself being used as a free flood | `rateLimit.health` |
| per actor | 60 / window | `POST /entries` that reach the limiter (allowlist and shape checks passed), including entries later rejected, e.g. for a bad signature | one key (or one stolen key) filling the ledger | `--rate-actor`, `rateLimit.perActor` |
| global appends | 600 / window | all `POST /entries` that reach the limiter, over every actor | many keys together (matters most with `--open-registration`) | `--rate-global`, `rateLimit.global` |
| verify, per IP | 6 / window | `GET /verify` from callers without the admin token | the full-chain validation being used to burn CPU | `rateLimit.verify` |
| failed admin auth, per IP | 10 / window | admin endpoints (`/seal`, `/anomalies`) called with a missing or wrong token | guessing the admin token | fixed |

Rules worth knowing:

- **400s count on purpose.** Malformed requests spend the per-IP budget exactly like valid ones, so a noisy or hostile client on
  an address cannot probe for free. The consequence: a misbehaving client on the same IP (or behind the same proxy without
  `--trust-proxy`) can starve a real application on that address. Fix the client, or give the application its own address.
- **`GET /health` is not charged to the per-IP limiter.** Container and uptime probes keep working while a client is rate limited.
- **A request with the valid admin token is never rate limited** and never counted as a failed login.
- A billing-style service that appends more than 60 entries a minute needs `--rate-actor` raised (and `--rate-global` if it has
  many keys); the defaults suit interactive traffic, not bulk loads.
- The effective values are printed in the `server_start` log line and are available as `service.effectiveConfig()`.

### 429 response format

```
HTTP/1.1 429 Too Many Requests
Retry-After: 60
```

```json
{"error":{"code":"rate_limited","message":"actor rate limit exceeded; retry in 60s"},"retryAfterSeconds":60,"scope":"actor"}
```

`error` keeps its original `{ code, message }` shape. `retryAfterSeconds` equals the `Retry-After` header. `scope` is which
limiter refused: `ip` (per-IP, health, and the failed-admin-auth lockout), `actor`, `global`, or `verify`.

## Logging

The server writes **one JSON object per line** to stderr (library: `config.logSink`, a function or an object with `write`).
Levels: `silent` (library default; nothing), `warn` (warnings and errors only), `info` (everything). Set `config.logLevel`.

Never logged: request bodies, payloads, tokens or Authorization headers, raw request paths or query strings, full client
addresses, keys. The client address is logged only as its `/24` (IPv4) or `/64` (IPv6) prefix, and the route as a template.

Every line has `ts`, `level` and `event`. Events:

| event | level | fields |
|---|---|---|
| `server_start` | info | `ledger`, `head {index, hash}`, `port`, `config` (the effective configuration, no secrets) |
| `request` | info | `method`, `route` (`/entries`, `/blocks/:index`, `/entries/:id/proof`, `unmatched`, `malformed`...), `status`, `ms`, `ip` (prefix), `aborted` if the client went away |
| `rate_limited` | info | `scope`, `route`, `retryAfterSeconds`, `ip` |
| `seal` | info | `index`, `entries` |
| `anomaly` | info | `entryId`, `score`, `flags` |
| `ledger_created` | info | `ledger` (a new genesis block was written) |
| `wal_recovery` | info, or warn if anything was quarantined or a torn tail dropped | `replayed`, `alreadySealed`, `quarantined`, `truncatedTail` |
| `lock_reclaimed` | warn | `pid`, `startedAt` of the dead holder whose lock was taken over |
| `storage_full` / `storage_recovered` | warn / info | `usedBytes`, `maxStoreBytes` |
| `state_degraded` | error | `where` (`append` or `seal`), `code`, `message` |
| `auto_seal_failed` | error | `code` |
| `internal_error` | error | `route`, `code` |
| `notice` | warn | `message` (startup notices such as a quarantined entry) |

Examples:

```
{"ts":"2026-12-09T18:52:34.770Z","level":"info","event":"server_start","ledger":"97d49f48...3480e","head":{"index":0,"hash":"97d49f48...3480e"},"port":45267,"config":{"rateLimit":{"windowMs":60000,"perIp":120,"perActor":2,"global":600,"verify":6,"healthPerIp":600,"adminFailures":10},"maxBodyBytes":65536,"skewMs":300000,"maxStoreBytes":1073741824,"trustProxy":false,"allowlistSize":1,"autoSealMs":0,"flagFirstSeenAllowlisted":false,"logLevel":"info"}}
{"ts":"2026-12-09T18:52:34.816Z","level":"info","event":"request","method":"POST","route":"/entries","status":201,"ms":3.3,"ip":"127.0.0.0/24"}
{"ts":"2026-12-09T18:52:34.820Z","level":"info","event":"anomaly","entryId":"export6c1a1e","score":0.4,"flags":["new_type"]}
{"ts":"2026-12-09T18:52:34.822Z","level":"info","event":"rate_limited","scope":"actor","route":"/entries","retryAfterSeconds":60,"ip":"127.0.0.0/24"}
{"ts":"2026-12-09T18:52:34.825Z","level":"info","event":"seal","index":1,"entries":2}
```

Useful filters: `jq 'select(.event=="rate_limited")'`, `jq 'select(.level!="info")'`, and
`jq 'select(.event=="request" and .status>=500)'`.

## Reading anomaly flags

Flags are **advisory**: a statistical hint that an entry looks unlike that actor's own history. They are not a security control
and never block an entry. They are returned to the submitter (`anomaly` in the 201 response), written as an `anomaly` log line,
and listed by `GET /anomalies?limit=100` (admin token; newest first, with a `flagDescriptions` map). The list holds the most
recent `anomalyLogSize` (default 1000) flagged entries. It is saved with the detector baseline in `anomaly.json` (at most every
30 seconds, about a second after a flag, and on clean shutdown) and restored on start. Only entry id, actor, `ts`, score and flag
names are stored, never payloads. The detector looks at payload *size*, never content, and never decrypts anything.

Score is a noisy-or of the flag weights, between 0 and 1. A flag at its threshold counts for half its weight.

| Flag | Weight | Meaning | A benign cause looks like |
|---|---|---|---|
| `new_actor` | 0.6 | First entry ever seen from this key. **Not raised for an allowlisted actor** (it is still remembered); set `flagFirstSeenAllowlisted: true` to get it back. | Only possible without an allowlist, or with the option on: a new integration or key rotation. |
| `new_type` | 0.4 | First entry of this `type` from an actor that already has history (the detector remembers up to 32 types per actor). | A new feature or event type shipped. Expect one per new type, then silence. |
| `size_outlier` | 0.7 | Payload size far from this actor's (or this type's) usual size. Needs 20 prior entries. | A bulk export, a batch event, or a payload format change. |
| `timing_outlier` | 0.5 | Gap since the actor's previous entry far faster or slower than its usual cadence. Needs 20 prior entries. | A service that was down or idle overnight, then resumed. |
| `burst` | 0.8 | Many more entries inside one second than the actor's usual. Needs 20 prior entries. | A retry storm or a nightly batch job. |
| `off_hours` | 0.4 | Entry in a UTC hour in which the actor has been active in under 2% of its history. Needs 40 prior entries. | A timezone shift, daylight saving, or a one-off late-night job. |
| `invalid_entry` | 0.5 | The detector could not read the entry. | Should not occur for entries that passed signature checks; report it. |

How to read them: one flag on a day-one ledger is noise (baselines need about 20 entries per actor before the statistical flags
can fire). Look for a flag that repeats, a high score (0.8 and up), or several flags at once, then check the entry with the
application that signed it.

**Evasion caveat.** The baseline is learned from the actor's own traffic, with values clipped so a sudden spike cannot drag it
along, but a patient attacker who stays within the actor's normal size, rhythm and hours is never flagged, and a stolen key used
that way looks exactly like its owner. A quiet `/anomalies` list is not evidence that nothing is wrong. Entry signatures and
checkpoints are the integrity controls; this is only a tripwire.

## `/health`

Unauthenticated, cheap (no file reads; one file-size check for the disk quota), and rate limited separately from other endpoints.
Real output:

```json
{"status":"ok","ledger":"97d49f48752187263d210972092b6cccb957605171d2c5adbdcfcd072613480e","allowlist":true,"version":"0.2.0","uptimeSeconds":0,"pending":0,"head":{"index":1}}
```

| Field | Meaning |
|---|---|
| `status` | `ok` (HTTP 200), `full` (507: quota reached, writes refused), `degraded` (503: persistence failed) |
| `ledger` | Ledger id (the genesis hash). Public by design: clients need it to sign entries. |
| `allowlist` | Whether an allowlist is active. The actor ids themselves are never shown. |
| `version` | Package version, read once at start. |
| `uptimeSeconds` | Seconds since this server object was created. |
| `pending` | Entries accepted but not yet sealed into a block. |
| `head` | `{ index }` of the newest block that is durable on disk (the one `/checkpoint` reports). |

Nothing here is secret: no token, key, actor id, payload, path or hash of the head block.

## Locks and crash recovery

The data directory holds a `lock` file, `{ pid, nonce, startedAt, host, pidStart }`, so only one server writes to it.

- **`kill -9`, power loss or an OOM kill is safe.** A lock whose holder is dead is taken over automatically on the next start, and
  `lock_reclaimed` is logged. Entries that were acknowledged are in `pending.wal` and are replayed (`wal_recovery`); a torn final
  WAL line (crash mid-write) is dropped, and anything that no longer validates is moved to `pending.rejected`, never lost silently.
- A holder counts as dead when its pid does not exist, **or is a zombie** (killed but not yet reaped by its parent: this used to
  cause a false "locked by live process" right after `kill -9`), or the pid now belongs to a different process (the lock records
  the process start time, `pidStart`, on Linux), or the lock names another host (a previous container).
- On platforms without `/proc` (macOS, Windows), or for a lock written by an older version, a reused pid looks alive.
- **Manual removal is needed only when** the error says `locked by live process N` and you have confirmed that process is not a
  kruger server (`ps -p N`), or the message says the lock file is unreadable. Never delete a lock while a server may be running:
  two writers corrupt the WAL. If it is a different server, stop it first.
- A copy of a live data directory must not include `lock` (copy `blocks.jsonl` first, then `pending.wal`).

## Disk full (507)

`--max-store-bytes` (default 1 GiB, 0 = unlimited) caps the data files. When the next write would exceed it, `POST /entries` and
`POST /seal` return **507** `storage_full`, `/health` returns 507 with `status: "full"`, and `storage_full` is logged. Reads, proofs
and `/verify` keep working. The server recovers by itself once there is room again: free space (archive old data, move to a
bigger volume) or restart with a higher `--max-store-bytes`. Clients should retry later; nothing that returned 201 is lost. This
quota is separate from the filesystem: if the disk itself fills, the write fails and the server goes **degraded** (below).

## Degraded (503)

If writing to disk fails (full disk, I/O error, permissions), the server refuses all writes with **503** `storage_failure`,
`/health` returns 503 `degraded`, and a `state_degraded` error line is logged once. It only serves blocks known to be on disk.
The state is sticky because memory and disk may disagree. What to do:

1. Read the `state_degraded` line (`where`, `code`) and fix the cause (free space, permissions, hardware).
2. Restart the server. Startup validates the chain and replays the WAL. Entries that were acknowledged (201) are recovered.
3. Entries that got a 503 were **not** persisted and must be sent again; appending an id that did arrive is rejected as a duplicate,
   so retry safely by id.

## Runbook

- **Start:** `kruger serve --data-dir <dir> --port 8080 --allow <actorHex> --auto-seal-ms 60000` with `KRUGER_ADMIN_TOKEN` set.
  Check the `server_start` line (effective limits) and `curl -s localhost:8080/health`. For an existing ledger use the option that
  maps to `requireExisting` so a wrong `--data-dir` fails with `STORE_MISSING` instead of silently creating a new ledger.
- **Stop gracefully:** `SIGTERM` (or Ctrl-C). It closes connections, saves the anomaly state, releases the lock and exits 0. It
  does not seal: unsealed entries stay in `pending.wal` and are replayed on start. Seal first (`kruger seal --server <url>`) if you
  want them in a block before a planned stop.
- **Crash recovery:** just start again (see Locks). Check for `wal_recovery` with `quarantined` above 0 and inspect
  `pending.rejected`.
- **Corrupt chain:** startup refuses and the error names the failing block, the error codes (first three) and `blocks.jsonl`:

  ```
  refusing to start: stored chain failed validation: 2 error(s): block 1 MERKLE_ROOT (recomputed merkleRoot does not match stored merkleRoot); ... Inspect /data/blocks.jsonl (run `kruger verify --data-dir /data` on a COPY for the full list); recovery steps: SECURITY.md#recovering-from-a-corrupt-chain
  ```

  Stop, copy the directory as evidence, run `kruger verify` on the copy, then follow SECURITY.md ("Recovering from a corrupt
  chain"). The server never repairs or skips a bad line itself.
