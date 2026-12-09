'use strict';
const nodeCrypto = require('node:crypto');
const fs = require('node:fs');
const { canonicalize, sha256Hex } = require('./canonical');

const SPKI_ED25519_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');
const HEX64 = /^[0-9a-f]{64}$/;
const b64u = (buf) => Buffer.from(buf).toString('base64url');
const B64U = /^[A-Za-z0-9_-]*$/;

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
  if (typeof hex !== 'string' || !HEX64.test(hex)) throw new TypeError('actor must be 64 lowercase hex chars');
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
    if (typeof entry.sig !== 'string' || !B64U.test(entry.sig) || entry.sig.length !== 86) return false;
    if (typeof entry.actor !== 'string' || !HEX64.test(entry.actor)) return false;
    const h = entryHash(entry);
    return nodeCrypto.verify(null, Buffer.from(h, 'hex'), publicKeyFromHex(entry.actor), Buffer.from(entry.sig, 'base64url'));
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
  for (const f of ['iv', 'tag', 'ct']) {
    if (typeof envelope[f] !== 'string' || !B64U.test(envelope[f])) throw new Error(`malformed envelope field: ${f}`);
  }
  const iv = Buffer.from(envelope.iv, 'base64url');
  const tag = Buffer.from(envelope.tag, 'base64url');
  if (iv.length !== 12 || tag.length !== 16) throw new Error('malformed envelope');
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

const DEFAULT_KDF = { N: 1 << 15, r: 8, p: 1 };
const MAX_N = 1 << 20;

function deriveKey(passphrase, salt, params = {}) {
  if (typeof passphrase !== 'string' || passphrase.length === 0) throw new TypeError('passphrase must be a non-empty string');
  const { N, r, p } = { ...DEFAULT_KDF, ...params };
  if (!Number.isInteger(N) || N > MAX_N || N < 2 || (N & (N - 1)) !== 0) throw new RangeError('invalid scrypt N');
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
  generateKeyPair, publicKeyOf, publicKeyFromHex, entryHash, signEntry, verifyEntry,
  encryptPayload, decryptPayload, deriveKey, saveKeystore, loadKeystore, safeEqual,
};
