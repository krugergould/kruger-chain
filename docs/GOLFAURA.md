# GolfAura integration: a verifiable record of trust-relevant events

Status: reference integration, young software, no independent audit. Nothing here is legal advice (see
[Limitations and open questions](#limitations-and-open-questions)).

Files: `integrations/golfaura/kruger-client.js` (signing client, runs on Workers and Node),
`integrations/golfaura/golfaura-events.js` (event schema, PII guard, pseudonyms, crypto-shredding, safe recording),
`integrations/golfaura/examples/` (copy-paste snippets for the GolfAura repo; documentation, not package API),
`test/golfaura-adapter.test.js`.

## 1. Purpose and honest value assessment

GolfAura (golfaura.ai) is a swing-analysis app on Cloudflare Pages with Google sign-in, cloud backup, a Pro plan through
Stripe, an AI coach with usage limits and refunds, invite codes, and account deletion. It has no company entity: the operator is
one person. The goal is a record of *trust-relevant* events that the owner can show to a customer, a payment-dispute reviewer
or a regulator, without turning the audit log into a second copy of the user database.

**What this proves.** Each event is signed by a GolfAura service key, committed to a Merkle-sealed, hash-chained block, and
checkable against a checkpoint published somewhere the operator does not control. A third party who holds the checkpoint can
verify, offline, that an entry existed no later than that checkpoint, was not edited, and was not removed or reordered. It
does not need the owner's server or the owner's word.

**What Stripe's own event log already does.** Stripe keeps an authoritative log of payments, subscriptions, refunds and
disputes, and a payment-dispute reviewer will trust Stripe over anything the merchant produces. This ledger does not replace
that and cannot overrule it. For billing facts it is a cross-reference (each billing entry carries the Stripe event id so a
reviewer can compare).

**Where this adds something Stripe does not have:**

1. *Entitlement and product facts Stripe never sees.* "Did the AI coach run, was the slot refunded, was the user denied
   because the Free plan has zero runs, which Terms version did they accept (with the hash of its exact text), which code
   did they redeem." These are the facts in a "you charged me for X but I got nothing" dispute.
2. *Independence from the operator.* A merely local log is whatever the owner says it is. A signed ledger with published
   checkpoints makes later edits detectable. It is still a single-operator system: before the first checkpoint is published
   the operator could rebuild everything, and the operator can keep the service key and sign false events from the start.
   Tamper evidence is about history *after* publication, not about the truth of what was recorded.
3. *Verifiable deletion receipts.* An append-only record and a right to delete look contradictory. Encrypting user-linked data
   under a per-user key and destroying that key (crypto-shredding), plus a signed receipt, gives a defensible answer
   (section 5), and the receipt is itself independently verifiable.

**What it does not prove.** That an event really happened in the world (the service key signs what the code reports, so a bug
or a compromised Worker produces authentic false entries); that data was deleted from systems other than the key store
(the receipt states categories the code claims to have deleted); trusted time (timestamps are the Worker's clock, checked
against the server within 5 minutes, and anchored only as late as the next published checkpoint).

## 2. Topology

```text
  Cloudflare Pages (Functions on the Workers runtime)                     your VPS / Docker host
 +-------------------------------------------------------+        +--------------------------------------------+
 | webhook.js  delete.js  ai.js                          |        | TLS reverse proxy (Caddy / Cloudflare      |
 |   | recordSafely(ctx, ...)  (waitUntil, never throws) |        |   Tunnel + Access service token)           |
 |   v                                                   | HTTPS  |   |                                        |
 | golfaura-events.js  validate -> pseudonymize ->       | -----> |   v                                        |
 |   encrypt with per-user key (keyId = pseudoId)        | POST   | kruger serve --allow <service actor only>  |
 | kruger-client.js    sign (Ed25519), retry, idempotent | /entries|   --auto-seal-ms 60000  /data volume     |
 |                                                       |        |   |                                        |
 | secrets: KRUGER_SIGNING_KEY  AUDIT_SALT  AUDIT_KEK    |        |   +--> daily: checkpoint -> signed git tag |
 | KV: AUDIT_KV  (wrapped user keys, retry queue)        |        |        in a PUBLIC repo you cannot rewrite |
 +-------------------------------------------------------+        +--------------------------------------------+
                                                                          ^
        owner / customer / reviewer: GET /entries/:id/proof, GET /checkpoint, offline `kruger verify-proof`
```

`kruger-chain` needs a filesystem and a long-lived process, so it cannot run on Workers. Workers only sign and POST.
The server never receives a key; it sees ciphertext, entry ids, `ts`, `type` and the service actor.

## 3. Event catalogue

Every payload carries `schemaVersion` (currently `1`). Every builder has a closed field whitelist and throws on any other
field. "Enc" means the payload is AES-256-GCM encrypted under the user's key (`keyId` = the user's pseudoId).
`occurredAt` is epoch seconds, filled in automatically; it preserves the real event time when an entry is delivered late from
the retry queue (the entry `ts` is the time it was signed).

| Type | Enc | Fields (all required unless marked optional) |
| --- | --- | --- |
| `billing.checkout_completed` | yes | `pseudoId`, `stripeEventId` (`evt_...`), `plan` (`pro_monthly`/`pro_yearly`), `amountCents`, `currency`, `occurredAt`(opt) |
| `billing.subscription_changed` | yes | `pseudoId`, `stripeEventId`, `fromPlan`, `toPlan` (`free`/`pro_monthly`/`pro_yearly`), `reason` (`upgrade`/`downgrade`/`renewal`/`interval_change`/`admin_grant`/`other`), `amountCents`(opt), `currency`(opt), `occurredAt`(opt) |
| `billing.subscription_canceled` | yes | `pseudoId`, `stripeEventId`, `plan`, `effective` (`immediate`/`period_end`), `cancelReason` (`user_requested`/`payment_failed`/`dispute`/`admin`/`account_deleted`/`other`), `occurredAt`(opt) |
| `billing.payment_failed` | yes | `pseudoId`, `stripeEventId`, `plan`, `amountCents`, `currency`, `attempt` (1..20), `willRetry`, `occurredAt`(opt) |
| `ai.coach_run` | yes | `pseudoId`, `feature` (`[a-z][a-z0-9_]{1,39}`), `plan` (incl. `free`), `outcome` (`ok`/`refunded`/`denied`), `reason`(opt: `limit_reached`/`upstream_error`/`user_cancelled`/`plan_required`), `occurredAt`(opt) |
| `terms.accepted` | yes | `pseudoId`, `document` (name), `version`, `textSha256` (hash of the exact text), `occurredAt`(opt) |
| `code.redeemed` | yes | `pseudoId`, `codeSha256` (hash only), `codeKind` (`invite`/`beta`), `occurredAt`(opt) |
| `account.deleted` | **no** | `pseudoId`, `categories` (list from: `auth_link`, `billing_link`, `cloud_backup`, `coach_history`, `invite_redemptions`, `profile`, `swing_analyses`, `swing_videos`, `usage_counters`). Nothing else. |

Entry ids: pass a stable id per logical event (`recorder.entryId(type, stripeEventId)` is an HMAC of the parts). A Stripe
redelivery or a retried request then maps to the same entry; the server answers 409 and the client treats that as success.
Caveat: a 409 means "an entry with this id exists", not "my exact bytes exist". Use ids derived from the event, never ids an
attacker could choose.

## 4. What is deliberately not recorded

Email addresses, names, Google ids, IP addresses, user agents, phone numbers, card or bank data, Stripe customer or
subscription ids, Stripe secrets, swing videos or photos or their storage keys or URLs, prompts and AI answers, invite or
beta codes themselves (only a hash), and free-text notes. The builders enforce this: unknown fields are rejected, and every
string value is scanned for emails, phone numbers, IPv4/IPv6 addresses, `sk_`/`rk_`/`whsec_`/token prefixes, card numbers
(Luhn), long numeric ids, media extensions, URLs and paths, and opaque 32+ character tokens. The scan is deliberately
over-broad (fail closed): a false positive is an exception in development, a false negative is personal data in an append-only
ledger. Error messages name the field, never the value. The scan is a backstop, not the design: the design is the closed
whitelist plus strictly typed fields (enums, integers, hex hashes).

Hash caveat: `codeSha256` and `textSha256` are plain SHA-256. If invite codes are short or guessable, anyone with the ledger and
a dictionary can brute-force the hash. The entry is encrypted per user, which protects it, but use codes with at least 80 bits
of randomness or hash them with the salt (HMAC) before passing them in.

## 5. Privacy analysis: CCPA right to delete versus an append-only ledger

Three layers, none sufficient alone:

1. **Pseudonymize.** `pseudoId = HMAC-SHA256(AUDIT_SALT, userId)`. The raw Google id and the email never enter an event.
2. **Encrypt.** Everything user-linked is sealed under a random 32-byte per-user key (`keyId` = pseudoId, AAD binds the
   ciphertext to its entry). The key lives in a store *you* control (Workers KV wrapped under `AUDIT_KEK`, or better a
   Durable Object / D1). The ledger server never holds it.
3. **Shred.** `shredUser` records the unencrypted receipt `{ schemaVersion, pseudoId, categories }`, then destroys the key.
   The old ciphertext stays in the chain, signed and provable, but nobody can read it. `readEvent` returns
   `{ redacted: true, reason: 'key_destroyed', id, type, ts }`.

**What remains after deletion, stated plainly.**

- Metadata is permanent: `actor` (the service key), `type`, `ts`, entry `id`, ciphertext size, and the `keyId`, which *is* the
  pseudoId. Anyone reading the ledger can count how many events a given pseudonym had and when.
- A pseudonym is re-linkable by anyone who holds `AUDIT_SALT` and a candidate user id: compute the HMAC and look it up. So the
  salt is a secret of the same class as the signing key. If it leaks, every pseudonym in the ledger, including those of deleted
  users, can be re-linked to anyone whose user id or Google id is known. Rotating the salt does not unlink history.
- The receipt itself is an event about a pseudonym: "pseudonym P was deleted at time T". That is personal data in the same
  weak sense as the pseudonym.
- Crypto-shredding is only as good as key destruction: every copy of the key (KV replicas, backups of the KV namespace or
  the key database, logs, exports) must be gone. Back up the *ledger*, not the user keys, or accept that a backup restore
  resurrects readability.
- Ciphertext is retained. If a future break of AES-256-GCM or a leaked key copy exists, retained ciphertext is retained risk.

**Whether this satisfies a deletion request is a legal question.** The common reading is that data which is encrypted with a
destroyed key and cannot be re-identified without that key is no longer personal information the business holds, but
regulators have not uniformly said so. Check the current CCPA/CPRA text and regulations for your situation, and see
[open questions](#limitations-and-open-questions). The design does not depend on that reading for the data that matters most:
swing videos, analyses, backups, profile and billing links live in GolfAura's own stores and are deleted there; the ledger
holds only the small audit facts above.

## 6. Deployment

1. **Create the service key** (once, on a trusted machine) and keep it out of every repo:
   ```sh
   node -e "import('./integrations/golfaura/kruger-client.js').then(async k => { const g = await k.generateSigningKey(); console.log(JSON.stringify({ actor: g.actor, pkcs8Base64: g.pkcs8Base64 })); })"
   ```
   Store `pkcs8Base64` as a Cloudflare Pages secret (`KRUGER_SIGNING_KEY`), keep one offline encrypted copy, and use the printed
   `actor` as the allowlist entry. Do not commit it, do not paste it into issues or chat.
2. **Generate the other secrets:** `AUDIT_SALT` (>= 32 random characters) and `AUDIT_KEK` (`openssl rand -base64 32`). Back up
   `AUDIT_SALT` offline: losing it means you can no longer link a user id to a pseudonym.
3. **Run the server** on a VPS or Docker host, allowlisting only the GolfAura service actor, with auto-seal:
   ```sh
   export KRUGER_ADMIN_TOKEN="$(openssl rand -hex 24)"      # keep it in your password manager, never in the Worker
   docker run -d --name kruger --restart unless-stopped \
     -e KRUGER_ADMIN_TOKEN -e KRUGER_ALLOWED_ACTORS="<service actor hex>" \
     -v kruger-data:/data -p 127.0.0.1:8080:8080 \
     --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges \
     kruger-chain --port 8080 --auto-seal-ms 60000 --rate-actor 1200 --rate-global 2400 --rate-ip 2400 --trust-proxy
   ```
   Rate limits: the defaults (60 appends per actor per minute, 120 per IP) are too low for one entry per AI run. All Workers
   traffic comes from one actor, and may share Cloudflare egress addresses, so size `--rate-actor` to your peak runs per minute.
   Use `--trust-proxy` only if your proxy overwrites `X-Forwarded-For` and nothing else can reach port 8080.
4. **TLS and access:** terminate TLS in Caddy/nginx, or use a Cloudflare Tunnel with a Cloudflare Access service token
   (`KRUGER_ACCESS_CLIENT_ID` / `KRUGER_ACCESS_CLIENT_SECRET`, sent as headers by the client). The server has no authentication on
   `POST /entries` other than the actor allowlist plus signature, which is what protects it; the Access token limits who can even
   reach it. Keep `POST /seal` and `/anomalies` (admin token) off the public path if you can.
5. **Pin the ledger id** after the first start: `kruger checkpoint --server https://audit.example.com` prints `ledger`; put it in
   `KRUGER_LEDGER_ID`. The client then refuses to sign for any other ledger, and refuses forever if the server's id ever changes.
6. **Install the adapter** into the GolfAura repo: copy `kruger-client.js` and `golfaura-events.js` to `functions/_lib/kruger/`,
   `examples/workers-bindings.example.js` to `functions/_lib/audit.js`, bind the `AUDIT_KV` namespace, and add the AUDIT lines from
   the other three examples (`stripe-webhook`, `account-delete`, `ai-run`). Nothing in this repository modifies the GolfAura repo.
7. **Publish checkpoints.** Daily, from a machine other than the ledger host:
   ```sh
   kruger checkpoint --server https://audit.example.com --out cp.json
   git -C ~/golfaura-checkpoints pull && cp cp.json ~/golfaura-checkpoints/cp-$(date -u +%F).json
   git -C ~/golfaura-checkpoints add . && git -C ~/golfaura-checkpoints commit -m "checkpoint $(date -u +%F)"
   git -C ~/golfaura-checkpoints tag -s "checkpoint-$(date -u +%F)" -m "$(cat cp.json)" && git -C ~/golfaura-checkpoints push --follow-tags
   ```
   The repository must be public (or readable by the people you will show proofs to) and you must not be able to rewrite it
   silently: enable branch and tag protection, and keep the signing key for tags separate from the service key. A timestamping
   service (OpenTimestamps) on the same file adds an independent "no later than" proof. A checkpoint is only a checkpoint of
   *sealed* blocks: set `--auto-seal-ms` so events are covered within about a minute.

## 7. Failure policy

- **The audit path must never break the product.** Handlers call `recordSafely(ctx, fn, { onError, queue })`. It uses
  `ctx.waitUntil` when present, catches everything (including a throwing `onError`, `waitUntil` or queue), and never throws or
  rejects. Stripe always gets its 200, the AI coach still answers, the user can still delete their account.
- **Retries:** the client retries network errors, timeouts, 429, 502, 503 and 504 with exponential backoff, full jitter and
  `Retry-After` (a `Retry-After` longer than 30 s is not waited for; the event is queued instead). It never retries 400 or 403,
  or any other 4xx. 409 duplicate is success. One signed entry is built per attempt sequence, so retries send identical bytes.
- **Queue:** after retries are exhausted, a retryable failure pushes the *prepared* event (ciphertext only, bound to the ledger
  id) to a queue (`{ push(item), drain() }`, KV-backed example provided). `drainQueue` re-signs with the current time and
  resubmits; permanent failures are reported and dropped. KV queue items expire after 7 days, so a longer outage loses events.
  Pages Functions have no cron triggers: the example drains opportunistically at most once a minute per isolate, or run a small
  cron Worker.
- **Fail closed on the data side:** an invalid or suspicious event is not recorded and not queued (it is a bug to fix, reported
  through `onError`). A changed ledger id halts the client permanently until the process restarts with a deliberate decision.
- **Deletion is the exception:** `shredUser` records the receipt first and only then destroys the key; if the receipt cannot be
  recorded it throws and keeps the key so the whole deletion can be retried (`destroyOnReceiptFailure: true` reverses that
  trade-off). The example deletes the user's data regardless and parks the shred job in KV.
- **Gaps are possible.** Best-effort logging means a Worker eviction mid-`waitUntil`, a KV outage plus a crash, or a queue
  expiry can lose an event. The ledger therefore proves what it contains, not that it is complete. Compare periodically with
  Stripe's log and note any gaps in writing.

## 8. Backups

Back up `/data` (the whole directory: `blocks.jsonl`, `pending.wal`, `pending.rejected`) on a schedule, to storage the VPS
account cannot delete, and test a restore with `kruger verify --data-dir <restored copy> --checkpoint <latest cp.json>`. Stop the
server or copy a snapshot for a consistent view. A restore older than a published checkpoint fails with `CHECKPOINT_TRUNCATED`:
that is the feature, and the recovery procedure is in [SECURITY.md](../SECURITY.md#recovering-from-a-corrupt-chain). Do **not**
back up the per-user key store together with the ledger on the same schedule and retention without thinking: backups of keys
defeat shredding. Back up `AUDIT_SALT`, `AUDIT_KEK` and the service key offline and separately.

## 9. Showing proof for an event

The owner holds the ledger directory and the secrets. Examples assume the server is `https://audit.example.com`.

1. **Find the entry id.** Billing entries use `recorder.entryId('billing.payment_failed', '<stripe event id>')`; run it with
   your salt locally (`deterministicEntryId` from `golfaura-events.js`). Other entries: list blocks with
   `GET /blocks/<index>` and pick by `type` and `ts` (metadata is visible without keys).
2. **Fetch the proof** and the checkpoint of that block:
   ```sh
   kruger proof --server https://audit.example.com --id "<entry id>" --out proof.json
   ```
   The proof contains `header.index` and `blockHash`. The reviewer needs a checkpoint **of that exact block** from a source they
   trust: the published git tag for the day, or `GET /blocks/<index>` hashed against the tag's chain. For older blocks the
   reviewer pins a later checkpoint and runs the chain check in step 4.
3. **Verify the proof against the checkpoint** (offline, no server):
   ```sh
   kruger verify-proof --proof proof.json --checkpoint cp-block.json     # exit 0 only if valid AND anchored
   ```
   Also compare `entryHash` in the proof with the hash of the entry the owner presents (`entryHash(entry)` exported by
   `kruger-client.js`, which equals `entryHash` in `src/crypto.js`). A proof without a checkpoint shows nothing.
4. **Verify the whole history** from a copy of the ledger directory:
   ```sh
   kruger verify --data-dir ./ledger-copy --checkpoint cp-latest.json
   ```
5. **Show the content** of an encrypted entry (owner only). Export the user's key, write it to a mode-0600 file as 64 hex
   characters, and decrypt the entry JSON (`GET /blocks/<index>`, pick the entry):
   ```sh
   kruger decrypt --entry entry.json --key-file user.key
   ```
   Revealing the key reveals *all* events of that user (one key per user), so prefer showing the reviewer the decrypted event
   plus the signed entry and proof, and give the key only when the reviewer must check decryption themselves. After the user
   was deleted there is no key and this step is impossible by design; the proof of the (redacted) entry and the receipt remain.
6. **Deletion receipt.** Show the `account.deleted` entry (plaintext), its proof and checkpoint, and the statement "pseudonym P
   belongs to this user", which only the owner can make (it rests on the salt, which must not be disclosed). The receipt proves a
   deletion was recorded at that time by the service key, not that every system was purged.

## Limitations and open questions

Limitations:

- Single operator and single writer. Tamper evidence depends on checkpoints being published somewhere the operator cannot edit.
- The service key signs whatever the Workers code reports. A compromised Worker, key or salt yields authentic false entries or
  re-linkable pseudonyms. Rotate by adding a new actor to the allowlist, then removing the old one; record the rotation.
- Metadata (type, time, pseudoId, sizes, sequence) is visible to anyone who can read the ledger, including a reviewer who is
  given a copy. Share copies deliberately.
- KV has no compare-and-set and is eventually consistent: the example key store can mint two keys for the same new user
  under a race, leaving some events unreadable. Create keys at sign-up, or use a Durable Object / D1 key store.
- A user who deletes and later re-registers with the same Google id gets the same pseudoId and a fresh key. Old entries stay
  redacted (`undecryptable`), but the pseudoId links the old receipt to the new life. Late webhooks after deletion also recreate
  a key; cancel the Stripe subscription first, as the delete example does.
- Plain SHA-256 of low-entropy codes is guessable (see section 4).
- One AES-GCM key per user is far below the 2^32-message limit. The entry carries no key version: rotating a user key means
  re-encrypting into new entries.
- Timestamps are the Worker's clock; the server accepts entries within a 5 minute skew. Queue replays are re-signed with the
  replay time; the true time is `occurredAt` inside the encrypted payload.
- Verified in Node 22 only. Workers behaviour is assumed from documentation (see the build notes below); run the smoke test in
  `wrangler dev` or a deployed preview before relying on it.
- The `findPii` scan is heuristic and English/US centred. It is a backstop behind the closed whitelist.

Open questions for the owner:

1. Is a keyed pseudonym plus destroyed-key ciphertext enough for your reading of the CCPA/CPRA deletion duty, and what do
   you tell users? A lawyer or the California privacy regulator's guidance should answer this, not this document.
2. Do you want the audit ledger disclosed in the Privacy Policy (what is kept after deletion: pseudonymous metadata and
   receipts), and for how long (retention policy for the ledger itself)?
3. Should a deleted user who returns get the same pseudonym (current behaviour) or a new salt epoch?
4. Should `destroyOnReceiptFailure` be on, i.e. is erasure more important than the receipt when the audit service is down?
5. Which ledger host and who has access: the host operator can read the plaintext of `account.deleted` entries, ciphertext of
   everything else, and can stop or withhold the service.
6. How often to publish checkpoints and where (a public repository you cannot rewrite is the minimum).
7. Whether the plan names (`pro_monthly`, `pro_yearly`), feature identifiers and the set of data categories match the real
   product; they are placeholders in the schema and must be updated together with `EVENT_TYPES` and the tests.

### Build notes: Workers and Node assumptions

The client uses only `crypto.subtle`, `fetch`, `AbortController`, `TextEncoder`, `btoa`/`atob`, `crypto.randomUUID`. It was tested on
Node 22, not on Workers. Assumed for Workers: Ed25519 is available in WebCrypto under the standard name `Ed25519`, with the
legacy `NODE-ED25519` name tried as a fallback; `importKey('pkcs8')` and `exportKey('jwk')` work for Ed25519 (the client derives
the public key from the JWK, and falls back to a supplied `actor` verified by a sign/verify round trip); AES-GCM with 96-bit IV,
128-bit tag and `additionalData` behaves as in the WebCrypto spec; `fetch` honours `AbortSignal`. The client calls
`globalThis.fetch` as a plain function (never detached), as Workers requires.
