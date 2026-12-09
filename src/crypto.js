'use strict';
const nodeCrypto = require('node:crypto');
const fs = require('node:fs');
const { canonicalize, sha256Hex } = require('./canonical');

const SPKI_ED25519_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');
const HEX64 = /^[0-9a-f]{64}$/;
const b64u = (buf) => Buffer.from(buf).toString('base64url');
const B64U = /^[A-Za-z0-9_-]*$/;

/** Strict canonical unpadded base64url: charset ok, decodes, and re-encodes to the identical string. Returns the Buffer or null. */
function decodeB64uCanonical(str, bytes) {
  if (typeof str !== 'string' || !B64U.test(str)) return null;
  const buf = Buffer.from(str, 'base64url');
  if (buf.toString('base64url') !== str) return null; // rejects padding, stray bits in the last char, etc.
  if (bytes !== undefined && buf.length !== bytes) return null;
  return buf;
}

// Ed25519 small-order points (8 of them) plus every non-canonical encoding of them (sign bit set on x=0, y >= p).
// A public key in this list makes (R = identity, S = 0) a valid signature on EVERY message, so they are all rejected.
const SMALL_ORDER_KEYS = new Set([
  '0000000000000000000000000000000000000000000000000000000000000000',
  '0000000000000000000000000000000000000000000000000000000000000080',
  '0100000000000000000000000000000000000000000000000000000000000000',
  '0100000000000000000000000000000000000000000000000000000000000080',
  'ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
  'ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff',
  'edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
  'edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff',
  'eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
  'eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff',
  'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a',
  'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa',
  '26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05',
  '26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85',
]);
const P25519 = (1n << 255n) - 19n;

/** true iff `hex` is a 64-char lowercase hex actor that is a canonical (y < p), non-small-order Ed25519 point encoding. */
function isAcceptableActor(hex) {
  if (typeof hex !== 'string' || !HEX64.test(hex)) return false;
  if (SMALL_ORDER_KEYS.has(hex)) return false;
  const b = Buffer.from(hex, 'hex');
  b[31] &= 0x7f; // drop the x sign bit, remaining 255 bits are y (little endian)
  let y = 0n;
  for (let i = 31; i >= 0; i--) y = (y << 8n) | BigInt(b[i]);
  return y < P25519;
}

function safeEqual(a, b) {
  const x = Buffer.from(String(a));
  const y = Buffer.from(String(b));
  if (x.length !== y.length) return false;
  return nodeCrypto.timingSafeEqual(x, y);
}

function publicKeyHex(publicKeyObj) {
  const der = publicKeyObj.export({ type: 'spki', format: 'der' });
  return der.subarray(der.length - 32).toString('hex');
}

function publicKeyFromHex(hex) {
  if (!isAcceptableActor(hex)) throw new TypeError('actor must be 64 lowercase hex chars encoding a canonical, non-small-order Ed25519 key');
  return nodeCrypto.createPublicKey({
    key: Buffer.concat([SPKI_ED25519_PREFIX, Buffer.from(hex, 'hex')]),
    format: 'der',
    type: 'spki',
  });
}

function generateKeyPair() {
  const { publicKey, privateKey } = nodeCrypto.generateKeyPairSync('ed25519');
  return { publicKey: publicKeyHex(publicKey), privateKey };
}

function publicKeyOf(privateKey) {
  return publicKeyHex(nodeCrypto.createPublicKey(privateKey));
}

/** sha256Hex(canonical(entry without sig)) */
function entryHash(entry) {
  const { sig, ...rest } = entry; // eslint-disable-line no-unused-vars
  return sha256Hex(canonicalize(rest));
}

/**
 * Merkle leaf value for an entry: sha256Hex(canonical({ entryHash, sig })). It commits the signature bytes into the block's
 * merkleRoot (the leaf then goes through merkle.js domain separation), so changing a stored signature changes the block root.
 */
function entryLeaf(entry) {
  return sha256Hex(canonicalize({ entryHash: entryHash(entry), sig: entry.sig }));
}

/** Signs the raw 32 bytes of entryHash. Returns a new entry with `sig` (base64url). */
function signEntry(unsignedEntry, privateKey) {
  if (!unsignedEntry || typeof unsignedEntry !== 'object') throw new TypeError('entry must be an object');
  const { sig, ...rest } = unsignedEntry; // eslint-disable-line no-unused-vars
  if (publicKeyOf(privateKey) !== rest.actor) throw new Error('privateKey does not match entry.actor');
  const h = entryHash(rest);
  const signature = nodeCrypto.sign(null, Buffer.from(h, 'hex'), privateKey);
  return { ...rest, sig: b64u(signature) };
}

/** Never throws; false on any malformed input. */
function verifyEntry(entry) {
  try {
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) return false;
    const sig = decodeB64uCanonical(entry.sig, 64); // exactly one spelling per signature
    if (!sig) return false;
    if (!isAcceptableActor(entry.actor)) return false;
    if (entry.payload && entry.payload.enc === true && !isValidEnvelope(entry.payload)) return false;
    const h = entryHash(entry);
    return nodeCrypto.verify(null, Buffer.from(h, 'hex'), publicKeyFromHex(entry.actor), sig);
  } catch {
    return false;
  }
}

function toAad(aad) {
  if (aad === undefined || aad === null) return null;
  return Buffer.isBuffer(aad) ? aad : Buffer.from(String(aad), 'utf8');
}

function checkKey(key) {
  if (!Buffer.isBuffer(key) || key.length !== 32) throw new TypeError('key must be a 32-byte Buffer');
}

const ENVELOPE_KEYS = ['alg', 'ct', 'enc', 'iv', 'keyId', 'tag'];

/** Strict shape + canonical base64url (iv 12 bytes, tag 16 bytes, ct non-empty) for an encrypted payload envelope. */
function isValidEnvelope(env) {
  if (!env || typeof env !== 'object' || Array.isArray(env)) return false;
  const keys = Object.keys(env).sort();
  if (keys.length !== ENVELOPE_KEYS.length || keys.some((k, i) => k !== ENVELOPE_KEYS[i])) return false;
  if (env.enc !== true || env.alg !== 'aes-256-gcm') return false;
  if (env.keyId !== null && typeof env.keyId !== 'string') return false;
  if (!decodeB64uCanonical(env.iv, 12) || !decodeB64uCanonical(env.tag, 16)) return false;
  const ct = decodeB64uCanonical(env.ct);
  return !!ct && ct.length > 0;
}

/**
 * NOTE (AES-GCM nonce limit): IVs are random 96-bit values. With random IVs a single key must NOT encrypt more than about
 * 2^32 messages (birthday bound on IV collision; a repeated IV under one key is catastrophic for GCM). Rotate keyId well before.
 */
function encryptPayload(json, key, { keyId, aad } = {}) {
  checkKey(key);
  const iv = nodeCrypto.randomBytes(12);
  const c = nodeCrypto.createCipheriv('aes-256-gcm', key, iv);
  const a = toAad(aad);
  if (a) c.setAAD(a);
  const ct = Buffer.concat([c.update(canonicalize(json), 'utf8'), c.final()]);
  return { enc: true, alg: 'aes-256-gcm', keyId: keyId === undefined ? null : keyId, iv: b64u(iv), tag: b64u(c.getAuthTag()), ct: b64u(ct) };
}

function decryptPayload(envelope, key, { aad } = {}) {
  checkKey(key);
  if (!envelope || envelope.enc !== true || envelope.alg !== 'aes-256-gcm') throw new Error('not an aes-256-gcm envelope');
  if (!isValidEnvelope(envelope)) throw new Error('malformed envelope');
  const iv = Buffer.from(envelope.iv, 'base64url');
  const tag = Buffer.from(envelope.tag, 'base64url');
  const d = nodeCrypto.createDecipheriv('aes-256-gcm', key, iv);
  d.setAuthTag(tag);
  const a = toAad(aad);
  if (a) d.setAAD(a);
  try {
    const pt = Buffer.concat([d.update(Buffer.from(envelope.ct, 'base64url')), d.final()]);
    return JSON.parse(pt.toString('utf8'));
  } catch {
    throw new Error('decryption failed: wrong key, wrong aad, or tampered data');
  }
}

/**
 * Binds a ciphertext to its entry: utf8(canonical({ ledger, id, actor, type, keyId })). keyId is the envelope keyId (null for
 * plaintext / no key id). Moving a ciphertext to another entry (id, actor, type or ledger) makes GCM authentication fail.
 */
function payloadAad(entry) {
  const p = entry && entry.payload;
  const keyId = p && typeof p === 'object' && p.keyId !== undefined ? p.keyId : null;
  return Buffer.from(canonicalize({ ledger: entry.ledger, id: entry.id, actor: entry.actor, type: entry.type, keyId }), 'utf8');
}

/** unsigned entry with payload { enc:false, data } -> unsigned entry with an envelope bound to it via payloadAad. Sign AFTER this. */
function encryptEntryPayload(entry, key, keyId) {
  if (!entry || typeof entry !== 'object' || !entry.payload || entry.payload.enc !== false || !('data' in entry.payload)) {
    throw new TypeError('entry.payload must be { enc: false, data }');
  }
  const kid = keyId === undefined ? null : keyId;
  const aad = payloadAad({ ...entry, payload: { keyId: kid } });
  return { ...entry, payload: encryptPayload(entry.payload.data, key, { keyId: kid, aad }) };
}

function decryptEntryPayload(entry, key) {
  if (!entry || typeof entry !== 'object') throw new TypeError('entry must be an object');
  return decryptPayload(entry.payload, key, { aad: payloadAad(entry) });
}

// scrypt memory = 128*N*r bytes: N=2^17, r=8 is ~128 MiB, inside the 256 MiB maxmem bound below.
const DEFAULT_KDF = { N: 1 << 17, r: 8, p: 1 };
const MAX_N = 1 << 20;
const MAX_R = 16;
const MAX_P = 4;

function deriveKey(passphrase, salt, params = {}) {
  if (typeof passphrase !== 'string' || passphrase.length === 0) throw new TypeError('passphrase must be a non-empty string');
  const { N, r, p } = { ...DEFAULT_KDF, ...params };
  if (!Number.isInteger(N) || N > MAX_N || N < 2 || (N & (N - 1)) !== 0) throw new RangeError('invalid scrypt N');
  if (!Number.isInteger(r) || r < 1 || r > MAX_R) throw new RangeError('invalid scrypt r');
  if (!Number.isInteger(p) || p < 1 || p > MAX_P) throw new RangeError('invalid scrypt p');
  return nodeCrypto.scryptSync(passphrase.normalize('NFKC'), salt, 32, { N, r, p, maxmem: 256 * 1024 * 1024 });
}

function saveKeystore(path, privateKey, passphrase, opts = {}) {
  const kdf = { ...DEFAULT_KDF, ...(opts.kdf || {}) };
  const salt = nodeCrypto.randomBytes(16);
  const iv = nodeCrypto.randomBytes(12);
  const key = deriveKey(passphrase, salt, kdf);
  const header = { v: 1, kdf: 'scrypt', N: kdf.N, r: kdf.r, p: kdf.p, salt: b64u(salt), alg: 'aes-256-gcm', publicKey: publicKeyOf(privateKey) };
  const c = nodeCrypto.createCipheriv('aes-256-gcm', key, iv);
  c.setAAD(Buffer.from(canonicalize(header)));
  const ct = Buffer.concat([c.update(privateKey.export({ type: 'pkcs8', format: 'der' })), c.final()]);
  const file = { ...header, iv: b64u(iv), tag: b64u(c.getAuthTag()), ct: b64u(ct) };
  fs.writeFileSync(path, JSON.stringify(file), { mode: 0o600 });
  fs.chmodSync(path, 0o600);
  key.fill(0);
}

function loadKeystore(path, passphrase) {
  const bad = () => new Error('keystore: wrong passphrase or corrupted keystore');
  let f;
  try { f = JSON.parse(fs.readFileSync(path, 'utf8')); } catch { throw new Error('keystore: unreadable or not valid JSON'); }
  if (!f || f.v !== 1 || f.kdf !== 'scrypt' || f.alg !== 'aes-256-gcm') throw new Error('keystore: unsupported format');
  if (!Number.isInteger(f.N) || !Number.isInteger(f.r) || !Number.isInteger(f.p)
    || f.N < 2 || f.N > MAX_N || (f.N & (f.N - 1)) !== 0 || f.r < 1 || f.r > MAX_R || f.p < 1 || f.p > MAX_P) {
    throw new Error('keystore: kdf parameters out of bounds (refusing to derive)');
  }
  let key;
  try {
    const { iv, tag, ct, ...header } = f;
    key = deriveKey(passphrase, Buffer.from(f.salt, 'base64url'), { N: f.N, r: f.r, p: f.p });
    const d = nodeCrypto.createDecipheriv('aes-256-gcm', key, Buffer.from(iv, 'base64url'));
    d.setAAD(Buffer.from(canonicalize(header)));
    d.setAuthTag(Buffer.from(tag, 'base64url'));
    const der = Buffer.concat([d.update(Buffer.from(ct, 'base64url')), d.final()]);
    const privateKey = nodeCrypto.createPrivateKey({ key: der, format: 'der', type: 'pkcs8' });
    const publicKey = publicKeyOf(privateKey);
    if (publicKey !== f.publicKey) throw bad();
    return { publicKey, privateKey };
  } catch {
    throw bad();
  } finally {
    if (key) key.fill(0);
  }
}

module.exports = {
  generateKeyPair, publicKeyOf, publicKeyFromHex, entryHash, entryLeaf, signEntry, verifyEntry,
  isAcceptableActor, SMALL_ORDER_KEYS, decodeB64uCanonical, isValidEnvelope,
  encryptPayload, decryptPayload, payloadAad, encryptEntryPayload, decryptEntryPayload, deriveKey, saveKeystore, loadKeystore, safeEqual,
};
