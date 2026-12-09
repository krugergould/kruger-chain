'use strict';
// Checkpoint shape validation and (optional) Ed25519 signatures. Zero dependencies.
//
// A checkpoint is { index, hash, ts, ledger } (the head block when it was taken). A SIGNED checkpoint adds
//   signer: actor hex (64 lowercase hex Ed25519 public key)
//   sig:    base64url Ed25519 signature over utf8(canonicalize({ index, hash, ts, ledger }))
// A signature proves WHO issued the checkpoint. It does NOT prove WHEN it was published: `ts` is the head block time and the
// signer can sign at any moment. "Recorded before date D" needs an independent timestamp of the checkpoint file (a public git
// commit or tag, a transparency log, OpenTimestamps).
const nodeCrypto = require('node:crypto');
const { canonicalize } = require('./canonical');
const { publicKeyOf, publicKeyFromHex, isAcceptableActor, decodeB64uCanonical } = require('./crypto');

const HEX64 = /^[0-9a-f]{64}$/;

function signedPayload(cp) {
  return canonicalize({ index: cp.index, hash: cp.hash, ts: cp.ts, ledger: cp.ledger });
}

/**
 * Returns a list of { code, message } problems. Codes:
 *   CHECKPOINT_MALFORMED  not an object, index not a non-negative integer, hash not 64 hex, ts/ledger present but wrong type
 *   CHECKPOINT_LEGACY     well formed but has no `ledger` (the ledger binding cannot be checked); refused unless allowLegacy
 */
function validateCheckpointShape(cp, { allowLegacy = false } = {}) {
  const bad = (message) => [{ code: 'CHECKPOINT_MALFORMED', message }];
  if (!cp || typeof cp !== 'object' || Array.isArray(cp)) return bad('checkpoint is not a JSON object with { index, hash, ts, ledger }');
  if (!Number.isSafeInteger(cp.index) || cp.index < 0) return bad('checkpoint is malformed: `index` must be a non-negative integer');
  if (typeof cp.hash !== 'string' || !HEX64.test(cp.hash)) return bad('checkpoint is malformed: `hash` must be 64 lowercase hex characters');
  if (cp.ts !== undefined && typeof cp.ts !== 'string') return bad('checkpoint is malformed: `ts` must be a string');
  if (cp.ledger !== undefined && (typeof cp.ledger !== 'string' || !HEX64.test(cp.ledger))) return bad('checkpoint is malformed: `ledger` must be 64 lowercase hex characters');
  if (cp.ledger === undefined && !allowLegacy) {
    return [{ code: 'CHECKPOINT_LEGACY', message: 'checkpoint has no `ledger` field, so it cannot be bound to a ledger; regenerate it with `kruger checkpoint` or pass --allow-legacy-checkpoint to accept it without that check' }];
  }
  return [];
}

/** cp + signer/sig, signed with the keystore's private key. The checkpoint must carry `ledger`. */
function signCheckpoint(cp, privateKey) {
  const probs = validateCheckpointShape(cp);
  if (probs.length) throw new Error(probs[0].message);
  if (typeof cp.ts !== 'string') throw new Error('checkpoint has no ts; cannot sign');
  const { signer, sig, ...rest } = cp; // eslint-disable-line no-unused-vars
  const sg = nodeCrypto.sign(null, Buffer.from(signedPayload(rest), 'utf8'), privateKey);
  return { ...rest, signer: publicKeyOf(privateKey), sig: sg.toString('base64url') };
}

/**
 * Checks the signature of a checkpoint. `expectedSigner` (actor hex) is what the caller trusts; the signature must be by that key.
 * Returns { ok, code, message, signer }. code: CHECKPOINT_UNSIGNED | CHECKPOINT_SIGNER | CHECKPOINT_SIGNATURE | null.
 */
function verifyCheckpointSignature(cp, expectedSigner) {
  const fail = (code, message) => ({ ok: false, code, message, signer: cp && cp.signer });
  if (typeof expectedSigner !== 'string' || !HEX64.test(expectedSigner) || !isAcceptableActor(expectedSigner)) {
    return fail('CHECKPOINT_SIGNER', '--checkpoint-signer must be a 64 character lowercase hex actor id');
  }
  if (!cp || typeof cp.sig !== 'string' || typeof cp.signer !== 'string') return fail('CHECKPOINT_UNSIGNED', `checkpoint is not signed (no signer/sig) but a signature by ${expectedSigner} was required`);
  if (cp.signer !== expectedSigner) return fail('CHECKPOINT_SIGNER', `checkpoint is signed by ${cp.signer}, not by the expected signer ${expectedSigner}`);
  if (typeof cp.ts !== 'string' || typeof cp.ledger !== 'string') return fail('CHECKPOINT_SIGNATURE', 'signed checkpoints must carry ts and ledger');
  try {
    const sig = decodeB64uCanonical(cp.sig, 64);
    if (!sig) return fail('CHECKPOINT_SIGNATURE', 'checkpoint signature is not a canonical 64-byte base64url value');
    const good = nodeCrypto.verify(null, Buffer.from(signedPayload(cp), 'utf8'), publicKeyFromHex(cp.signer), sig);
    return good ? { ok: true, code: null, message: `checkpoint signature is valid for signer ${cp.signer} (proves authorship, NOT publication time)`, signer: cp.signer }
      : fail('CHECKPOINT_SIGNATURE', 'checkpoint signature is INVALID: the checkpoint was modified or was not signed by that key');
  } catch {
    return fail('CHECKPOINT_SIGNATURE', 'checkpoint signature could not be verified');
  }
}

module.exports = { validateCheckpointShape, signCheckpoint, verifyCheckpointSignature, signedPayload };
