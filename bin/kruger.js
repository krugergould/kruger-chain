#!/usr/bin/env node
'use strict';
/*
 * kruger: command line interface for the kruger-chain tamper-evident audit ledger.
 * Zero dependencies. All commands print machine-readable JSON to stdout on success and a
 * plain message to stderr (non-zero exit) on failure. Secrets (passphrases, admin token,
 * encryption keys) are never accepted on the command line and never printed.
 *
 * Exit codes (all commands): 0 ok | 1 error or bad usage (could not run) | 2 a check failed (verify, verify-proof, audit, status,
 * backup --verify, or a --require-* flag not satisfied) | 3 inconclusive or partial coverage (audit only).
 */
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { parseArgs } = require('node:util');
const { randomUUID } = require('node:crypto');
const { Ledger } = require('../src/ledger');
const kcrypto = require('../src/crypto');
const audit = require('../src/audit');
const kcheckpoint = require('../src/checkpoint');
const backup = require('../src/backup');

const HEX64 = /^[0-9a-f]{64}$/;
const HTTP_TIMEOUT_MS = 15000;

class CliError extends Error {
  constructor(message, code = 1) {
    super(message);
    this.exitCode = code;
  }
}

// ---------------------------------------------------------------- helpers

function out(obj) {
  process.stdout.write(`${JSON.stringify(obj)}\n`);
}

function warn(msg) {
  process.stderr.write(`kruger: warning: ${msg}\n`);
}

/**
 * Safe output file creation. Never follows a symlink (O_NOFOLLOW) and never silently overwrites: without `force` the file is
 * created with O_EXCL (fails if anything, including a dangling symlink, exists); with `force` an existing REGULAR file is
 * truncated, but a symlink is still refused. Mode 0600 for secret-bearing files, 0644 otherwise.
 */
function writeNewFile(file, data, { force = false, secret = false } = {}) {
  const C = fs.constants;
  const mode = secret ? 0o600 : 0o644;
  const flags = C.O_WRONLY | C.O_CREAT | (C.O_NOFOLLOW || 0) | (force ? 0 : C.O_EXCL);
  let fd;
  try {
    if (force) {
      const st = fs.lstatSync(file, { throwIfNoEntry: false });
      if (st && st.isSymbolicLink()) throw new CliError(`refusing to write through a symlink: ${file}`);
      if (st && !st.isFile()) throw new CliError(`refusing to overwrite ${file}: not a regular file`);
    }
    fd = fs.openSync(file, flags, mode);
    const st = fs.fstatSync(fd);
    if (!st.isFile()) throw new CliError(`refusing to write ${file}: not a regular file`);
    if (force) {
      fs.ftruncateSync(fd, 0);
      fs.fchmodSync(fd, mode);
    }
    fs.writeSync(fd, data);
  } catch (e) {
    if (e instanceof CliError) throw e;
    if (e.code === 'EEXIST') throw new CliError(`refusing to overwrite existing file ${file} (use --force to replace a regular file)`);
    if (e.code === 'ELOOP') throw new CliError(`refusing to write through a symlink: ${file}`);
    throw new CliError(`cannot write ${file}: ${e.code || e.message}`);
  } finally {
    if (fd !== undefined) fs.closeSync(fd);
  }
}

function writeJsonFile(file, obj, opts) {
  writeNewFile(file, `${JSON.stringify(obj, null, 2)}\n`, opts);
}

function readJsonFile(file, label) {
  let text;
  try {
    text = fs.readFileSync(file, 'utf8');
  } catch (e) {
    throw new CliError(`cannot read ${label} file ${file}: ${e.code || e.message}`);
  }
  try {
    return JSON.parse(text);
  } catch {
    throw new CliError(`${label} file ${file} is not valid JSON`);
  }
}

function need(opts, name, cmd) {
  if (opts[name] === undefined) throw new CliError(`${cmd}: missing required option --${name} (see: kruger ${cmd} --help)`);
  return opts[name];
}

function parsePort(v) {
  if (!/^\d+$/.test(String(v))) throw new CliError('--port must be an integer between 0 and 65535');
  const n = Number(v);
  if (n > 65535) throw new CliError('--port must be an integer between 0 and 65535');
  return n;
}

/** Hidden (no-echo) prompt on a TTY using raw mode. */
function promptHidden(question) {
  return new Promise((resolve, reject) => {
    const stdin = process.stdin;
    let buf = '';
    const done = (fn, v) => {
      stdin.removeListener('data', onData);
      stdin.setRawMode(false);
      stdin.pause();
      process.stderr.write('\n');
      fn(v);
    };
    const onData = (chunk) => {
      for (const c of Array.from(chunk)) {
        if (c === '\r' || c === '\n' || c === '\u0004') return done(resolve, buf);
        if (c === '\u0003') return done(reject, new CliError('aborted', 130));
        if (c === '\u007f' || c === '\b') buf = Array.from(buf).slice(0, -1).join('');
        else buf += c;
      }
    };
    process.stderr.write(question);
    stdin.setRawMode(true);
    stdin.setEncoding('utf8');
    stdin.resume();
    stdin.on('data', onData);
  });
}

async function getPassphrase({ confirm = false } = {}) {
  const env = process.env.KRUGER_PASSPHRASE;
  if (env) return env;
  if (!process.stdin.isTTY || typeof process.stdin.setRawMode !== 'function') {
    throw new CliError('no passphrase: set KRUGER_PASSPHRASE or run in an interactive terminal');
  }
  const p = await promptHidden('Keystore passphrase: ');
  if (!p) throw new CliError('passphrase must not be empty');
  if (confirm) {
    const p2 = await promptHidden('Repeat passphrase: ');
    if (p !== p2) throw new CliError('passphrases do not match');
  }
  return p;
}

/** Key file: 32 raw bytes, or 64 hex chars (surrounding whitespace allowed). Anything else is refused. */
function readKeyFile(file) {
  let buf;
  try {
    buf = fs.readFileSync(file);
  } catch (e) {
    throw new CliError(`cannot read key file ${file}: ${e.code || e.message}`);
  }
  // A 32-byte file made only of hex characters is almost certainly a mistaken 128-bit hex key, not a random raw key.
  if (buf.length === 32 && !/^[0-9a-fA-F]{32}$/.test(buf.toString('latin1'))) return Buffer.from(buf);
  const text = buf.toString('utf8').trim();
  if (/^[0-9a-fA-F]{64}$/.test(text)) return Buffer.from(text, 'hex');
  throw new CliError('key file must contain exactly 32 raw bytes or 64 hex characters (AES-256 needs a 32-byte key)');
}

function loadBlocks(dir) {
  const file = path.join(dir, 'blocks.jsonl');
  let text;
  try {
    text = fs.readFileSync(file, 'utf8');
  } catch (e) {
    let hint = '';
    if (e.code === 'ENOENT') {
      if (fs.existsSync(dir) && fs.statSync(dir).isFile()) hint = ' (--data-dir must be the directory that contains blocks.jsonl, not a file)';
      else if (fs.existsSync(path.join(dir, 'data', 'blocks.jsonl'))) hint = ` (did you mean --data-dir ${path.join(dir, 'data')}?)`;
      else if (fs.existsSync(dir)) hint = ' (--data-dir must be the directory that contains blocks.jsonl)';
    }
    throw new CliError(`cannot read ${file}: ${e.code || e.message}${hint}`);
  }
  const blocks = [];
  const parseErrors = [];
  const lines = text.split('\n');
  while (lines.length && lines[lines.length - 1].trim() === '') lines.pop();
  lines.forEach((line, i) => {
    try {
      blocks.push(JSON.parse(line));
    } catch {
      parseErrors.push({ blockIndex: i, code: 'PARSE', message: `line ${i + 1} of blocks.jsonl is not valid JSON` });
    }
  });
  return { blocks, parseErrors };
}

function readCheckpointFile(file) {
  const cp = readJsonFile(file, 'checkpoint');
  return cp && typeof cp === 'object' && cp.checkpoint && typeof cp.checkpoint === 'object' ? cp.checkpoint : cp;
}

function normalizeServer(server) {
  let u;
  try {
    u = new URL(server);
  } catch {
    throw new CliError(`--server is not a valid URL: ${server}`);
  }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') throw new CliError('--server must be an http:// or https:// URL');
  return { base: u.origin + u.pathname.replace(/\/+$/, ''), url: u };
}

async function http(server, method, p, { body, token, what, raw } = {}) {
  const { base, url } = normalizeServer(server);
  if (token && url.protocol === 'http:' && !['127.0.0.1', 'localhost', '[::1]'].includes(url.hostname)) {
    warn('sending the admin token over plain http to a non-loopback host; use https');
  }
  const headers = { accept: 'application/json' };
  if (body !== undefined) headers['content-type'] = 'application/json';
  if (token) headers.authorization = `Bearer ${token}`;
  let res;
  try {
    res = await fetch(base + p, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: AbortSignal.timeout(HTTP_TIMEOUT_MS),
    });
  } catch (e) {
    throw new CliError(`could not reach the server at ${base} (${what || `${method} ${p}`}): ${(e.cause && e.cause.code) || e.name || e.message}`);
  }
  const text = await res.text();
  let json;
  try { json = JSON.parse(text); } catch { json = undefined; }
  if (raw) return { status: res.status, json };
  if (!res.ok) {
    const e = json && (json.error || json.message);
    const detail = e && typeof e === 'object' ? [e.code, e.message].filter(Boolean).join(': ') : e ? String(e) : text.slice(0, 300);
    const ra = res.headers.get('retry-after');
    const wait = res.status === 429 && ra !== null && /^\d+$/.test(ra.trim()) ? Number(ra.trim()) : null;
    const err = new CliError(`server responded ${res.status}${detail ? `: ${detail}` : ''}${wait !== null ? ` (Retry-After: ${wait} s; wait that long before retrying)` : ''}`);
    err.status = res.status;
    err.retryAfter = wait;
    throw err;
  }
  if (res.status === 204) return null;
  if (json === undefined) throw new CliError('server returned a non-JSON response');
  return json;
}

function adminToken() {
  const t = process.env.KRUGER_ADMIN_TOKEN;
  if (!t) throw new CliError('KRUGER_ADMIN_TOKEN is not set (the admin token is read only from the environment)');
  return t;
}

function unwrapProof(p) {
  if (p && typeof p === 'object' && !Array.isArray(p.proof) && p.proof && typeof p.proof === 'object' && p.proof.merkleRoot) return p.proof;
  return p;
}

// ---------------------------------------------------------------- commands

async function cmdKeygen(o) {
  const file = need(o, 'out', 'keygen');
  if (fs.lstatSync(file, { throwIfNoEntry: false }) && !o.force) throw new CliError(`refusing to overwrite existing file ${file} (use --force to replace a regular file)`);
  const passphrase = await getPassphrase({ confirm: true });
  if (passphrase.length < 8) throw new CliError('passphrase must be at least 8 characters');
  const kp = kcrypto.generateKeyPair();
  // saveKeystore writes with a plain writeFileSync (follows symlinks), so build the keystore in a private temp dir and then
  // create the real file with writeNewFile (O_NOFOLLOW, O_EXCL unless --force, mode 0600).
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'kruger-ks-'));
  try {
    const tmpFile = path.join(tmpDir, 'ks');
    kcrypto.saveKeystore(tmpFile, kp.privateKey, passphrase);
    writeNewFile(file, fs.readFileSync(tmpFile), { force: !!o.force, secret: true });
  } catch (e) {
    if (e instanceof CliError) throw e;
    throw new CliError(`cannot write keystore: ${e.code || e.message}`);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
  out({ actor: kp.publicKey });
}

function parseJsonArg(rawData) {
  try {
    return JSON.parse(rawData.startsWith('@') ? fs.readFileSync(rawData.slice(1), 'utf8') : rawData);
  } catch {
    throw new CliError('--data is not valid JSON (or the @file could not be read)');
  }
}

/** Ledger id: pinned via --ledger, otherwise fetched from the server we are about to submit to (pin it when you do not trust the server). */
async function resolveLedgerId(o) {
  if (o.ledger !== undefined) return o.ledger;
  const cp = readServerCheckpoint(await http(o.server, 'GET', '/checkpoint', { what: 'fetching the ledger id' }));
  const id = cp && cp.ledger;
  if (typeof id !== 'string' || !HEX64.test(id)) throw new CliError('server /checkpoint did not return a valid `ledger` id; pass --ledger explicitly');
  return id;
}

async function unlockKeystore(file) {
  warnLooseKeystore(file);
  const passphrase = await getPassphrase();
  try {
    return kcrypto.loadKeystore(file, passphrase);
  } catch (e) {
    throw new CliError(e.message);
  }
}

function warnLooseKeystore(file) {
  try {
    if (process.platform !== 'win32' && (fs.statSync(file).mode & 0o077) !== 0) warn(`keystore ${file} is readable by other users (mode ${(fs.statSync(file).mode & 0o777).toString(8)}); run: chmod 600 ${file}`);
  } catch { /* the load below reports unreadable files */ }
}

/** Encrypt first (AAD binds ciphertext to ledger, id, actor, type and keyId), then sign. */
function buildSignedEntry(kp, ledgerId, type, data, key, keyId) {
  let unsigned = { id: randomUUID(), ledger: ledgerId, actor: kp.publicKey, ts: new Date().toISOString(), type, payload: { enc: false, data } };
  if (key) unsigned = kcrypto.encryptEntryPayload(unsigned, key, keyId);
  const encrypted = unsigned.payload.enc === true;
  const entry = kcrypto.signEntry(unsigned, kp.privateKey);
  return { entry, summary: { id: entry.id, ledger: entry.ledger, actor: entry.actor, entryHash: kcrypto.entryHash(entry), encrypted } };
}

async function cmdAppend(o) {
  if (o.batch !== undefined) return cmdAppendBatch(o);
  const keystore = need(o, 'keystore', 'append');
  const type = need(o, 'type', 'append');
  const rawData = need(o, 'data', 'append');
  if (type.length === 0) throw new CliError('--type must be a non-empty string');
  if (o['key-id'] !== undefined && o['encrypt-key-file'] === undefined) throw new CliError('--key-id requires --encrypt-key-file');
  if (o.ledger !== undefined && !HEX64.test(o.ledger)) throw new CliError('--ledger must be a 64-character lowercase hex ledger id');
  if (o.ledger === undefined && o.server === undefined) {
    throw new CliError('append: the ledger id is required: pass --ledger <64-hex id> (the genesis block hash; get it from `kruger checkpoint --server <url>`) or use --server to fetch it');
  }
  const data = parseJsonArg(rawData);
  // Validate key before asking for the passphrase.
  const key = o['encrypt-key-file'] !== undefined ? readKeyFile(o['encrypt-key-file']) : null;
  const ledgerId = await resolveLedgerId(o);
  const kp = await unlockKeystore(keystore);
  const { entry, summary } = buildSignedEntry(kp, ledgerId, type, data, key, o['key-id']);
  if (key) key.fill(0);

  if (o.server !== undefined) {
    // --out together with --server keeps the signed entry. It is written BEFORE posting so that it is never lost.
    if (o.out !== undefined) writeJsonFile(o.out, entry, { force: !!o.force });
    let res;
    try {
      res = await http(o.server, 'POST', '/entries', { body: entry, what: 'submitting the entry' });
    } catch (e) {
      if (o.out !== undefined && e instanceof CliError) e.message += ` (the signed entry was saved to ${o.out} but was NOT accepted by the server)`;
      throw e;
    }
    out({ ...summary, ...(o.out !== undefined ? { out: o.out } : {}), server: res });
  } else if (o.out !== undefined) {
    writeJsonFile(o.out, entry, { force: !!o.force });
    out({ ...summary, out: o.out });
  } else {
    out({ ...summary, entry });
  }
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const MAX_RETRY_WAIT_S = 60;

/** POST with bounded retries on 429, honouring Retry-After (each wait capped at 60 s). */
async function postWithRetry(server, entry, maxRetries) {
  for (let attempt = 0; ; attempt++) {
    try {
      return await http(server, 'POST', '/entries', { body: entry, what: 'submitting the entry' });
    } catch (e) {
      if (!(e instanceof CliError) || e.status !== 429 || attempt >= maxRetries) throw e;
      const wait = Math.min(e.retryAfter === null || e.retryAfter === undefined ? 5 : e.retryAfter, MAX_RETRY_WAIT_S);
      warn(`rate limited (HTTP 429, Retry-After ${e.retryAfter === null || e.retryAfter === undefined ? 'not given' : `${e.retryAfter} s`}); waiting ${wait} s, retry ${attempt + 1} of ${maxRetries}`);
      await sleep(wait * 1000);
    }
  }
}

/** Parses a batch file: one JSON object per line, {"type": "...", "data": ...}. Returns { items:[{line,type,data}], errors:[{line,error}] }. */
function parseBatchFile(file) {
  let text;
  try { text = fs.readFileSync(file, 'utf8'); } catch (e) { throw new CliError(`cannot read batch file ${file}: ${e.code || e.message}`); }
  const items = [];
  const errors = [];
  text.split('\n').forEach((raw, i) => {
    const line = i + 1;
    if (raw.trim() === '') return;
    let j;
    try { j = JSON.parse(raw); } catch { errors.push({ line, error: 'not valid JSON' }); return; }
    if (!j || typeof j !== 'object' || Array.isArray(j)) { errors.push({ line, error: 'must be a JSON object {"type": ..., "data": ...}' }); return; }
    const extra = Object.keys(j).filter((k) => k !== 'type' && k !== 'data');
    if (extra.length) { errors.push({ line, error: `unknown field(s) ${extra.map((k) => JSON.stringify(k)).join(', ')}; only "type" and "data" are allowed` }); return; }
    if (typeof j.type !== 'string' || j.type.length === 0) { errors.push({ line, error: '"type" must be a non-empty string' }); return; }
    if (!('data' in j)) { errors.push({ line, error: 'missing "data"' }); return; }
    items.push({ line, type: j.type, data: j.data });
  });
  return { items, errors };
}

async function cmdAppendBatch(o) {
  const keystore = need(o, 'keystore', 'append');
  for (const f of ['type', 'data']) if (o[f] !== undefined) throw new CliError(`append: --${f} cannot be combined with --batch (each line carries its own type and data)`);
  if (o['key-id'] !== undefined && o['encrypt-key-file'] === undefined) throw new CliError('--key-id requires --encrypt-key-file');
  if (o.ledger !== undefined && !HEX64.test(o.ledger)) throw new CliError('--ledger must be a 64-character lowercase hex ledger id');
  if (o.server === undefined && (o.ledger === undefined || o.out === undefined)) throw new CliError('append --batch: give --server <url>, or --ledger <id> with --out <file.jsonl> to only sign offline');
  let maxRetries = 5;
  if (o['max-retries'] !== undefined) {
    if (!/^\d{1,3}$/.test(o['max-retries'])) throw new CliError('--max-retries must be an integer between 0 and 999');
    maxRetries = Number(o['max-retries']);
  }
  const { items, errors } = parseBatchFile(o.batch);
  if (errors.length) {
    out({ batch: { lines: items.length + errors.length, accepted: 0, failed: errors.length, notAttempted: items.length }, accepted: [], failed: errors, ids: [] });
    throw new CliError(`batch file ${o.batch} has ${errors.length} invalid line(s) (first: line ${errors[0].line}: ${errors[0].error}); nothing was signed or sent`);
  }
  if (items.length === 0) throw new CliError(`batch file ${o.batch} contains no entries`);
  const key = o['encrypt-key-file'] !== undefined ? readKeyFile(o['encrypt-key-file']) : null;
  const ledgerId = await resolveLedgerId(o);
  if (o.out !== undefined) writeNewFile(o.out, '', { force: !!o.force });
  const kp = await unlockKeystore(keystore); // the scrypt cost is paid ONCE for the whole batch

  const accepted = [];
  const failed = [];
  const notAttempted = [];
  let stopped = null;
  for (const it of items) {
    if (stopped) { notAttempted.push(it.line); continue; }
    let built;
    try {
      built = buildSignedEntry(kp, ledgerId, it.type, it.data, key, o['key-id']);
    } catch (e) {
      failed.push({ line: it.line, error: `could not sign: ${e.message}` });
      continue;
    }
    if (o.out !== undefined) fs.appendFileSync(o.out, `${JSON.stringify(built.entry)}\n`);
    if (o.server === undefined) { accepted.push({ line: it.line, id: built.summary.id, entryHash: built.summary.entryHash }); continue; }
    try {
      await postWithRetry(o.server, built.entry, maxRetries);
      accepted.push({ line: it.line, id: built.summary.id, entryHash: built.summary.entryHash });
    } catch (e) {
      const msg = e instanceof CliError ? e.message : String(e && e.message);
      failed.push({ line: it.line, id: built.summary.id, entryHash: built.summary.entryHash, error: msg, ...(e && e.status ? { status: e.status } : {}) });
      const perLine = e && [400, 409, 413, 422].includes(e.status);
      if (!perLine) stopped = msg; // network down, auth refused, rate limit exhausted, server full or failing: further lines would fail the same way
    }
  }
  if (key) key.fill(0);
  const result = {
    batch: { lines: items.length, accepted: accepted.length, failed: failed.length, notAttempted: notAttempted.length, ...(o.server === undefined ? { mode: 'signed offline, nothing posted' } : {}) },
    accepted, failed, notAttempted, ids: accepted.map((a) => a.id),
    ...(o.out !== undefined ? { out: o.out } : {}),
  };
  out(result);
  if (failed.length || notAttempted.length) {
    process.stderr.write(`kruger: batch: ${accepted.length} of ${items.length} accepted. ${failed.length ? `Failed lines: ${failed.map((f) => f.line).join(', ')}. ` : ''}${notAttempted.length ? `Not attempted (stopped after: ${stopped}): lines ${notAttempted.join(', ')}. ` : ''}Accepted entries are already in the ledger; do NOT resend them (accepted lines: ${accepted.map((a) => a.line).join(', ') || 'none'}).\n`);
    process.exitCode = 1;
  }
}

async function cmdServe(o) {
  const token = process.env.KRUGER_ADMIN_TOKEN;
  if (!token) throw new CliError('KRUGER_ADMIN_TOKEN is not set: the admin token is read only from the environment');
  if (token.length < 16) throw new CliError('KRUGER_ADMIN_TOKEN is too short (minimum 16 characters)');
  const dataDir = need(o, 'data-dir', 'serve');
  const port = parsePort(need(o, 'port', 'serve'));
  const host = o.host || '127.0.0.1';
  const envAllowed = (process.env.KRUGER_ALLOWED_ACTORS || '').split(',').map((x) => x.trim()).filter(Boolean);
  const allowed = [...new Set([...(o.allow || []), ...envAllowed])];
  for (const a of allowed) {
    if (!HEX64.test(a)) throw new CliError(`allowed actors must be 64-character lowercase hex ids (--allow / KRUGER_ALLOWED_ACTORS), got: ${a.slice(0, 80)}`);
    if (!kcrypto.isAcceptableActor(a)) throw new CliError(`allowed actor is not an acceptable Ed25519 public key (small-order or non-canonical): ${a}`);
  }
  if (allowed.length === 0 && !o['open-registration']) {
    throw new CliError('serve: refusing to start without an allowlist. Pass at least one --allow <actorHex> (or set KRUGER_ALLOWED_ACTORS to a comma-separated list), or pass --open-registration to let ANY key append');
  }
  if (allowed.length === 0) warn('--open-registration: ANY holder of a fresh key can append entries and fill the disk, and can flood the anomaly detector with new actor ids. Use only on a trusted network.');
  const posInt = (name, { min = 1 } = {}) => {
    const v = o[name];
    if (v === undefined) return undefined;
    if (!/^\d{1,15}$/.test(v) || Number(v) < min) throw new CliError(`--${name} must be an integer >= ${min}`);
    return Number(v);
  };
  const maxBodyBytes = posInt('max-body-bytes');
  const rateIp = posInt('rate-ip');
  const rateActor = posInt('rate-actor');
  const rateGlobal = posInt('rate-global');
  const skewMs = posInt('skew-ms', { min: 0 });
  const maxStoreBytes = posInt('max-store-bytes');
  const trustProxy = o['trust-proxy'] === true;
  let autoSealMs;
  if (o['auto-seal-ms'] !== undefined) {
    if (!/^\d+$/.test(o['auto-seal-ms']) || Number(o['auto-seal-ms']) < 1) throw new CliError('--auto-seal-ms must be a positive integer');
    autoSealMs = Number(o['auto-seal-ms']);
  }
  const pinnedCheckpoint = o.pin !== undefined ? readCheckpointFile(o.pin) : undefined;
  const logLevel = o['log-level'] === undefined ? 'info' : o['log-level'];
  if (!['silent', 'warn', 'info'].includes(logLevel)) throw new CliError('--log-level must be silent, warn or info');
  // A wrong --data-dir must never silently start a brand new, empty ledger (clients would then fail with wrong_ledger).
  const noLedgerMsg = `no ledger found in ${dataDir}; run \`kruger init --data-dir ${dataDir}\` or pass --init to create one`;
  const hadLedger = (() => { try { return fs.statSync(path.join(dataDir, 'blocks.jsonl')).size > 0; } catch { return false; } })();
  if (!hadLedger && !o.init) throw new CliError(noLedgerMsg);

  let service;
  try {
    service = require('../src/service');
  } catch (e) {
    if (e && e.code === 'MODULE_NOT_FOUND' && /service/.test(e.message)) throw new CliError('this install has no src/service.js; cannot serve');
    throw e;
  }
  fs.mkdirSync(dataDir, { recursive: true, mode: 0o700 });
  const rateLimit = {};
  if (rateIp !== undefined) rateLimit.perIp = rateIp;
  if (rateActor !== undefined) rateLimit.perActor = rateActor;
  if (rateGlobal !== undefined) rateLimit.global = rateGlobal;
  const config = {
    adminToken: token,
    allowedActors: allowed.length ? allowed : undefined,
    autoSealMs,
    pinnedCheckpoint,
    trustProxy: trustProxy || undefined,
    maxBodyBytes,
    skewMs,
    maxStoreBytes,
    rateLimit: Object.keys(rateLimit).length ? rateLimit : undefined,
    requireExisting: o.init ? undefined : true,
    logLevel,
  };
  for (const k of Object.keys(config)) if (config[k] === undefined) delete config[k];

  let svc;
  try {
    svc = await service.openService({ dataDir, config });
  } catch (e) {
    if (e && e.code === 'STORE_MISSING') throw new CliError(noLedgerMsg);
    throw new CliError(`failed to open service (refusing to start): ${e.message}`);
  }
  await new Promise((resolve, reject) => {
    svc.server.once('error', reject);
    svc.server.listen(port, host, resolve);
  }).catch((e) => {
    throw new CliError(`cannot listen on ${host}:${port}: ${e.code || e.message}`);
  });
  const addr = svc.server.address();
  const urlHost = host.includes(':') ? `[${host}]` : host;
  out({
    event: 'listening',
    ledger: svc.ledger.id,
    created: !hadLedger,
    host,
    port: addr.port,
    url: `http://${urlHost}:${addr.port}`,
    dataDir,
    allowedActors: allowed.length,
    openRegistration: allowed.length === 0,
    trustProxy,
    autoSealMs: autoSealMs || null,
    pinned: !!pinnedCheckpoint,
  });

  let closing = false;
  const shutdown = async () => {
    if (closing) return;
    closing = true;
    const t = setTimeout(() => process.exit(1), 10000);
    t.unref();
    try {
      await svc.close();
    } catch (e) {
      process.stderr.write(`kruger: error during shutdown: ${e.message}\n`);
      process.exit(1);
    }
    process.exit(0);
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
  await new Promise(() => {}); // run until signalled
}

async function cmdSeal(o) {
  const res = await http(need(o, 'server', 'seal'), 'POST', '/seal', { body: {}, token: adminToken() });
  out(res === null ? { sealed: false, reason: 'no pending entries' } : { sealed: true, ...res });
}

function checkpointOpts(o, cmd) {
  if (o['checkpoint-signer'] !== undefined && o.checkpoint === undefined) throw new CliError(`${cmd}: --checkpoint-signer needs --checkpoint`);
  if (o['allow-legacy-checkpoint'] && o.checkpoint === undefined) throw new CliError(`${cmd}: --allow-legacy-checkpoint needs --checkpoint`);
  return { allowLegacy: !!o['allow-legacy-checkpoint'], signer: o['checkpoint-signer'] };
}

function cmdVerify(o) {
  const dir = need(o, 'data-dir', 'verify');
  const cpo = checkpointOpts(o, 'verify');
  const { blocks, parseErrors } = loadBlocks(dir);
  const chain = parseErrors.length ? { valid: false, errors: parseErrors } : Ledger.validate(blocks);
  let cpInfo = null;
  if (o.checkpoint !== undefined && !parseErrors.length) cpInfo = audit.checkCheckpoint(blocks, readCheckpointFile(o.checkpoint), cpo);
  const errors = [...(cpInfo ? cpInfo.errors : []), ...chain.errors];
  const coverage = cpInfo && !chain.errors.length ? cpInfo.coverage : 'none';
  if (o['require-head'] && !errors.length && coverage !== 'full') {
    errors.push({
      blockIndex: null,
      code: 'CHECKPOINT_NOT_HEAD',
      message: cpInfo ? `--require-head: ${audit.unprotectedText(cpInfo.blocksAfterCheckpoint)}` : '--require-head: no --checkpoint was given, so nothing covers the chain',
    });
  }
  const valid = errors.length === 0;
  const head = blocks.length ? blocks[blocks.length - 1] : null;
  const headIndex = blocks.length ? blocks.length - 1 : null;
  const result = {
    valid,
    blocks: blocks.length,
    head: head && !parseErrors.length ? { index: head.index, hash: head.hash, ts: head.ts } : null,
    checkpointChecked: o.checkpoint !== undefined,
    ledger: blocks[0] && typeof blocks[0].hash === 'string' ? blocks[0].hash : null,
    entries: parseErrors.length ? null : blocks.reduce((n, b) => n + (b && Array.isArray(b.entries) ? b.entries.length : 0), 0),
    checkpointIndex: cpInfo ? cpInfo.checkpointIndex : null,
    headIndex,
    blocksAfterCheckpoint: cpInfo ? cpInfo.blocksAfterCheckpoint : null,
    coverage,
    summary: audit.chainSummary(chain.valid, cpInfo, headIndex),
    errors,
  };
  if (cpInfo && cpInfo.signature) result.checkpointSignature = cpInfo.signature;
  if (o.checkpoint === undefined) result.note = audit.NO_CHECKPOINT_NOTE;
  out(result);
  if (!valid) {
    process.stderr.write(`kruger: chain INVALID (${errors.length} error(s): ${[...new Set(errors.map((e) => e.code))].join(', ')}); first: ${errors[0].message}\n`);
    process.exitCode = 2;
  } else if (o.checkpoint === undefined) {
    process.stderr.write('kruger: warning: no --checkpoint given. Only internal consistency was checked; truncation or wholesale replacement of this chain cannot be detected.\n');
  } else if (coverage === 'partial') {
    process.stderr.write(`kruger: warning: ${audit.unprotectedText(cpInfo.blocksAfterCheckpoint)} (blocks ${cpInfo.checkpointIndex + 1}..${headIndex}); use a newer checkpoint, or --require-head to make this an error.\n`);
  }
}

async function cmdProof(o) {
  const id = need(o, 'id', 'proof');
  const p = await http(need(o, 'server', 'proof'), 'GET', `/entries/${encodeURIComponent(id)}/proof`, { what: 'fetching the proof' });
  if (o.out !== undefined) {
    writeJsonFile(o.out, p, { force: !!o.force });
    out({ ok: true, out: o.out, blockIndex: p.header && p.header.index, blockHash: p.blockHash });
  } else {
    out(p);
  }
}

const NOT_ANCHORED_NOTE = 'This proof is NOT anchored. Without a checkpoint it only shows the entry is committed to the proof\'s own block header; anyone can fabricate a self-consistent proof. Pass --checkpoint (and --data-dir to anchor an older proof through the chain).';

function cmdVerifyProof(o) {
  const p = unwrapProof(readJsonFile(need(o, 'proof', 'verify-proof'), 'proof'));
  const cpo = checkpointOpts(o, 'verify-proof');
  if (o['data-dir'] !== undefined && o.checkpoint === undefined) throw new CliError('verify-proof: --data-dir needs --checkpoint (a chain nobody pinned proves nothing about a proof)');
  const blockIndex = p && p.header && typeof p.header === 'object' ? p.header.index : undefined;
  const blockHash = p && p.blockHash;
  const findings = audit.proofFindings(p);
  const valid = findings.length === 0;
  const proofErrors = findings.map(({ code, field, message }) => ({ code, field, message }));
  let result;
  if (o['data-dir'] !== undefined) {
    const { blocks, parseErrors } = loadBlocks(o['data-dir']);
    const chain = parseErrors.length ? { valid: false, errors: parseErrors } : Ledger.validate(blocks);
    const cpInfo = parseErrors.length ? null : audit.checkCheckpoint(blocks, readCheckpointFile(o.checkpoint), cpo);
    const chainErrors = [...(cpInfo ? cpInfo.errors : []), ...chain.errors];
    const r = audit.proofThroughChain(p, blocks, chainErrors.length ? { ...(cpInfo || {}), errors: chainErrors.length ? chainErrors : [] } : cpInfo);
    const anchored = r.anchored && chainErrors.length === 0;
    result = {
      valid, consistent: valid, anchored, anchoredThrough: 'chain', blockIndex, blockHash,
      checkpointIndex: cpInfo ? cpInfo.checkpointIndex : null, headIndex: blocks.length ? blocks.length - 1 : null,
      blocksAfterCheckpoint: cpInfo ? cpInfo.blocksAfterCheckpoint : null, coverage: cpInfo && !chain.errors.length ? cpInfo.coverage : 'none',
      errors: [...chainErrors, ...r.errors],
    };
    if (chainErrors.length) result.note = `the chain or checkpoint did not validate (${chainErrors[0].code}), so nothing is anchored`;
    else if (r.note) result.note = r.note;
    result.summary = anchored
      ? `proof is anchored: its block ${blockIndex} is block ${blockIndex} of the validated chain, protected by the checkpoint at block ${cpInfo.checkpointIndex}`
      : `proof is NOT anchored${result.note ? `: ${result.note}` : ''}`;
  } else if (o.checkpoint !== undefined) {
    const cp = readCheckpointFile(o.checkpoint);
    const errors = [...proofErrors];
    const shape = kcheckpoint.validateCheckpointShape(cp, { allowLegacy: cpo.allowLegacy });
    errors.push(...shape);
    if (!shape.length && cpo.signer !== undefined) {
      const sg = kcheckpoint.verifyCheckpointSignature(cp, cpo.signer);
      if (!sg.ok) errors.push({ code: sg.code, message: sg.message });
    }
    if (!shape.length && valid) {
      if (blockHash !== cp.hash) errors.push({ code: 'CHECKPOINT_HASH', message: `proof blockHash (${blockHash}) differs from checkpoint hash (${cp.hash}): the checkpoint is not this proof's block` });
      if (blockIndex !== cp.index) errors.push({ code: 'CHECKPOINT_INDEX', message: `proof block index (${blockIndex}) differs from checkpoint index (${cp.index})` });
    }
    const anchored = valid && errors.length === 0;
    result = { valid, consistent: valid, anchored, anchoredThrough: anchored ? 'checkpoint' : null, blockIndex, blockHash, coverage: anchored ? 'full' : 'none', errors };
    if (valid && !anchored && !shape.length) {
      result.note = 'proof is internally consistent but NOT anchored: the pinned checkpoint is not this proof\'s block. To anchor an older proof, run again with --data-dir <dir> (a chain that contains the checkpoint), or use a checkpoint of this exact block.';
    }
    result.summary = anchored ? `proof is anchored: its block ${blockIndex} is exactly the checkpoint block` : `proof is NOT anchored${valid ? '' : ' and is not internally consistent'}`;
  } else {
    result = { valid, consistent: valid, anchored: false, blockIndex, blockHash, coverage: 'none', errors: proofErrors, note: NOT_ANCHORED_NOTE, summary: valid ? 'proof is internally consistent but NOT anchored (no checkpoint given)' : 'proof is invalid' };
  }
  out(result);
  if (!result.valid) {
    process.stderr.write(`kruger: proof INVALID: ${result.errors.map((e) => `${e.code}${e.field ? ` (${e.field})` : ''}: ${e.message}`).join('; ')}\n`);
    process.exitCode = 2;
  } else if (o.checkpoint !== undefined) {
    if (!result.anchored) {
      process.stderr.write(`kruger: proof NOT ANCHORED (${result.errors.length ? result.errors.map((e) => e.code).join(', ') : 'internally consistent but not tied to the pinned checkpoint'})\n`);
      process.exitCode = 2;
    } else if (result.coverage === 'partial') {
      process.stderr.write(`kruger: warning: ${audit.unprotectedText(result.blocksAfterCheckpoint)}\n`);
    }
  } else {
    process.stderr.write('kruger: WARNING: proof is internally consistent but NOT anchored (no --checkpoint given). Anyone can fabricate a self-consistent proof; this does not show the entry is in the real ledger.\n');
    if (o['require-anchor']) {
      process.stderr.write('kruger: --require-anchor: refusing to accept an unanchored proof\n');
      process.exitCode = 2;
    }
  }
  if (o['require-anchor'] && o.checkpoint !== undefined && !result.anchored) process.exitCode = 2;
}

async function cmdCheckpoint(o) {
  if ((o.server === undefined) === (o['data-dir'] === undefined)) throw new CliError('checkpoint: give exactly one of --server or --data-dir');
  let cp;
  if (o.server !== undefined) {
    cp = readServerCheckpoint(await http(o.server, 'GET', '/checkpoint', { what: 'fetching the checkpoint' }));
  } else {
    const { blocks, parseErrors } = loadBlocks(o['data-dir']);
    const r = parseErrors.length ? { valid: false, errors: parseErrors } : Ledger.validate(blocks);
    if (!r.valid) throw new CliError(`refusing to checkpoint an invalid chain (${r.errors.length} error(s)); run: kruger verify --data-dir ${o['data-dir']}`);
    const h = blocks[blocks.length - 1];
    cp = { index: h.index, hash: h.hash, ts: h.ts, ledger: blocks[0].hash };
  }
  if (o.keystore !== undefined) {
    const kp = await unlockKeystore(o.keystore);
    try {
      cp = kcheckpoint.signCheckpoint(cp, kp.privateKey);
    } catch (e) {
      throw new CliError(`cannot sign the checkpoint: ${e.message}`);
    }
  }
  if (o.out !== undefined) writeJsonFile(o.out, cp, { force: !!o.force });
  out(cp);
}

function cmdAudit(o) {
  const dir = need(o, 'data-dir', 'audit');
  const cpo = checkpointOpts(o, 'audit');
  if (o['key-file'] !== undefined && o.entry === undefined) throw new CliError('audit: --key-file needs --entry');
  const { blocks, parseErrors } = loadBlocks(dir);
  const checkpoint = o.checkpoint !== undefined ? readCheckpointFile(o.checkpoint) : undefined;
  const proof = o.proof !== undefined ? unwrapProof(readJsonFile(o.proof, 'proof')) : undefined;
  let entry;
  if (o.entry !== undefined) entry = unwrapEntry(readJsonFile(o.entry, 'entry'));
  const key = o['key-file'] !== undefined ? readKeyFile(o['key-file']) : undefined;
  let r;
  try {
    r = audit.runAudit({ blocks, parseErrors, checkpoint, proof, entry, key, allowLegacy: cpo.allowLegacy, signer: cpo.signer, requireHead: !!o['require-head'] });
  } finally {
    if (key) key.fill(0);
  }
  if (o.json) out(r);
  else process.stdout.write(audit.formatAudit(r));
  process.exitCode = r.exitCode;
}

function unwrapEntry(e) {
  return e && typeof e === 'object' && !Array.isArray(e) && e.entry && typeof e.entry === 'object' && !('payload' in e) ? e.entry : e;
}

function cmdEntry(o) {
  const dir = need(o, 'data-dir', 'entry');
  const id = need(o, 'id', 'entry');
  const { blocks, parseErrors } = loadBlocks(dir);
  let found = null;
  for (const b of blocks) {
    const e = b && Array.isArray(b.entries) ? b.entries.find((x) => x && x.id === id) : null;
    if (e) { found = { entry: e, block: b }; break; }
  }
  if (!found) throw new CliError(`entry ${id} not found in any sealed block of ${dir} (it may still be pending, or the id is wrong)`);
  const chainValid = !parseErrors.length && Ledger.validate(blocks).valid;
  if (!chainValid) warn('the chain in this data directory does not validate; the extracted entry is not trustworthy until `kruger verify` passes');
  const res = { id, entryHash: kcrypto.entryHash(found.entry), actor: found.entry.actor, blockIndex: found.block.index, blockHash: found.block.hash, chainValid };
  if (o.out !== undefined) {
    writeJsonFile(o.out, found.entry, { force: !!o.force });
    out({ ...res, out: o.out });
  } else {
    out({ ...res, entry: found.entry });
  }
}

function cmdHashEntry(o) {
  const e = unwrapEntry(readJsonFile(need(o, 'entry', 'hash-entry'), 'entry'));
  if (!e || typeof e !== 'object' || Array.isArray(e)) throw new CliError('entry file must contain a JSON object');
  let h;
  try { h = kcrypto.entryHash(e); } catch (err) { throw new CliError(`cannot hash this entry: ${err.message}`); }
  out({ id: e.id, entryHash: h, actor: e.actor, signatureValid: kcrypto.verifyEntry(e) });
}

function cmdActor(o) {
  const file = need(o, 'keystore', 'actor');
  let f;
  try { f = JSON.parse(fs.readFileSync(file, 'utf8')); } catch (e) { throw new CliError(`cannot read keystore ${file}: ${e.code || 'not valid JSON'}`); }
  if (!f || f.v !== 1 || typeof f.publicKey !== 'string' || !kcrypto.isAcceptableActor(f.publicKey)) throw new CliError(`${file} is not a kruger keystore (no valid public key in its header)`);
  out({
    actor: f.publicKey,
    note: 'Read from the keystore header, which stores the public key in clear text: no passphrase is needed or asked for. The header is authenticated (AES-GCM AAD), so a hand-edited value is detected the next time the keystore is unlocked.',
  });
}

function cmdInit(o) {
  const dir = need(o, 'data-dir', 'init');
  const { FileStore } = require('../src/store');
  const file = path.join(dir, 'blocks.jsonl');
  const st = fs.lstatSync(file, { throwIfNoEntry: false });
  if (st && st.size > 0) {
    let id = '';
    try { id = ` (ledger ${JSON.parse(fs.readFileSync(file, 'utf8').split('\n')[0]).hash})`; } catch { /* unreadable */ }
    throw new CliError(`refusing to initialise: ${dir} already holds a ledger${id}`);
  }
  const ledger = new Ledger();
  const store = new FileStore(dir);
  try {
    store.open();
    store.appendBlock(ledger.blocks[0]);
  } catch (e) {
    throw new CliError(`cannot initialise ${dir}: ${e.message}`);
  } finally {
    store.close();
  }
  out({ ledger: ledger.id, dataDir: dir, genesisTs: ledger.blocks[0].ts });
}

async function cmdStatus(o) {
  if ((o.server === undefined) === (o['data-dir'] === undefined)) throw new CliError('status: give exactly one of --server or --data-dir');
  if (o.server !== undefined) {
    const h = await http(o.server, 'GET', '/health', { raw: true, what: 'reading /health' });
    const c = await http(o.server, 'GET', '/checkpoint', { raw: true, what: 'reading /checkpoint' });
    const hj = h.json && typeof h.json === 'object' ? h.json : {};
    const cj = c.status === 200 && c.json && typeof c.json === 'object' ? (c.json.checkpoint || c.json) : {};
    const health = typeof hj.status === 'string' ? hj.status : h.status === 429 ? 'rate_limited' : 'unknown';
    const res = {
      source: 'server', url: o.server, health, httpStatus: h.status,
      ledger: hj.ledger || cj.ledger || null,
      headIndex: Number.isInteger(cj.index) ? cj.index : null, headHash: cj.hash || null, headTs: cj.ts || null,
      pending: Number.isInteger(hj.pending) ? hj.pending : null,
      allowlist: typeof hj.allowlist === 'boolean' ? hj.allowlist : null,
      diskBytes: Number.isInteger(hj.diskBytes) ? hj.diskBytes : null,
      version: typeof hj.version === 'string' ? hj.version : null,
      uptimeSeconds: Number.isInteger(hj.uptimeSeconds) ? hj.uptimeSeconds : null,
      consistent: null,
      notes: [],
    };
    if (res.pending === null) res.notes.push('this server does not report its pending entry count; use `status --data-dir` on the host');
    if (h.status === 429) res.notes.push('rate limited: wait and retry (see docs/OPERATIONS.md)');
    out(res);
    if (h.status !== 200) {
      process.stderr.write(`kruger: server health is ${health} (HTTP ${h.status})\n`);
      process.exitCode = 2;
    }
    return;
  }
  const info = backup.inspectDataDir(o['data-dir']);
  const res = {
    source: 'data-dir', dataDir: o['data-dir'], health: info.consistent ? 'ok' : 'inconsistent', ledger: info.ledger,
    headIndex: info.head ? info.head.index : null, headHash: info.head ? info.head.hash : null, headTs: info.head ? info.head.ts : null,
    blocks: info.blocks, pending: info.pending, allowlist: null, diskBytes: info.diskBytes, consistent: info.consistent,
    lock: info.lock, problems: info.problems,
    notes: [info.lock && info.lock.alive ? `a live process (pid ${info.lock.pid}) holds this data directory: a server is running` : 'no live server holds this data directory', 'allowlist is a server setting and cannot be read from the data directory'],
  };
  out(res);
  if (!info.consistent) {
    process.stderr.write(`kruger: data directory looks INCONSISTENT: ${info.problems.join('; ') || 'chain invalid'}\n`);
    process.exitCode = 2;
  }
}

function cmdBackup(o) {
  try {
    if (o.verify !== undefined) {
      if (o['data-dir'] !== undefined || o.out !== undefined) throw new CliError('backup --verify takes only the backup directory');
      const r = backup.verifyBackup(o.verify);
      out({ ok: r.ok, dir: r.dir, ledger: r.ledger, blocks: r.blocks, head: r.head, files: r.files, errors: r.errors });
      if (!r.ok) {
        process.stderr.write(`kruger: backup NOT OK (${r.errors.length} error(s)); first: ${r.errors[0].message}\n`);
        process.exitCode = 2;
      }
      return;
    }
    const r = backup.createBackup({ dataDir: need(o, 'data-dir', 'backup'), outDir: need(o, 'out', 'backup') });
    out({ ok: r.chainValid, out: r.outDir, ledger: r.ledger, blocks: r.blocks, head: r.head, chainValid: r.chainValid, files: r.files, errors: r.errors,
      next: `verify it with: kruger backup --verify ${o.out}` });
    if (!r.chainValid) {
      process.stderr.write('kruger: the backup was written but the chain in it does NOT validate (the source is corrupt); see SECURITY.md#recovering-from-a-corrupt-chain\n');
      process.exitCode = 2;
    }
  } catch (e) {
    if (e instanceof backup.BackupError) throw new CliError(e.message);
    throw e;
  }
}

function readServerCheckpoint(res) {
  return res && res.checkpoint && typeof res.checkpoint === 'object' ? res.checkpoint : res;
}

function cmdDecrypt(o) {
  const entry = readJsonFile(need(o, 'entry', 'decrypt'), 'entry');
  const key = readKeyFile(need(o, 'key-file', 'decrypt'));
  try {
    if (!entry || typeof entry !== 'object' || !entry.payload || entry.payload.enc !== true) throw new CliError('entry payload is not encrypted (a full signed entry is required)');
    // The signature is mandatory: it covers ledger, id, actor, type and the ciphertext, so a missing or bad one means the
    // entry (or the ciphertext inside it) may have been substituted. The AAD check below then binds ciphertext to that entry.
    if (!kcrypto.verifyEntry(entry)) throw new CliError('entry signature is missing or invalid; refusing to decrypt');
    let plain;
    try {
      plain = kcrypto.decryptEntryPayload(entry, key);
    } catch (e) {
      throw new CliError(e.message);
    }
    out(plain);
  } finally {
    key.fill(0);
  }
}

// ---------------------------------------------------------------- command table / help

const COMMANDS = {
  keygen: {
    summary: 'create an encrypted Ed25519 keystore and print the actor id (public key hex)',
    usage: 'kruger keygen --out <keystore> [--force]',
    options: { out: { type: 'string' }, force: { type: 'boolean' } },
    help: [
      '  --out <path>   where to write the keystore (must not exist; created with mode 0600, never through a symlink)',
      '  --force        replace an existing regular file (a symlink is still refused)',
      '',
      'Passphrase: KRUGER_PASSPHRASE env var, or a no-echo prompt on a TTY. Minimum 8 characters.',
      'Prints {"actor": "<public key hex>"}. The private key never leaves the keystore.',
    ],
    run: cmdKeygen,
  },
  append: {
    summary: 'build and sign an entry (or a whole --batch file); write it to a file and/or POST it to a server',
    usage: 'kruger append --keystore <path> (--type <string> --data <json|@file> | --batch <file.jsonl>) [--encrypt-key-file <path>] [--key-id <id>] [--ledger <id>]\n         [--out <file>] [--server <url>] [--max-retries <n>] [--force]',
    options: {
      keystore: { type: 'string' }, type: { type: 'string' }, data: { type: 'string' },
      'encrypt-key-file': { type: 'string' }, 'key-id': { type: 'string' }, out: { type: 'string' }, server: { type: 'string' },
      ledger: { type: 'string' }, force: { type: 'boolean' }, batch: { type: 'string' }, 'max-retries': { type: 'string' },
    },
    help: [
      '  --keystore <path>          keystore made by `kruger keygen` (passphrase from KRUGER_PASSPHRASE or prompt)',
      '  --batch <file.jsonl>       sign and post many entries: one JSON object per line, {"type": "...", "data": ...}. The keystore is',
      '                             unlocked ONCE (scrypt costs about 0.3 s per command), entries are signed and posted in order, HTTP 429 is',
      '                             retried (bounded, honouring Retry-After). The result lists accepted lines (already in the ledger: do not',
      '                             resend them), failed lines and lines not attempted. With --out it is a JSONL file of every signed entry.',
      '  --max-retries <n>          retries per entry after HTTP 429 in --batch (default 5; each wait is capped at 60 s)',
      '  --type <string>            entry type, e.g. "login" (non-empty)',
      '  --data <json|@file>        payload data: inline JSON, or @path to read JSON from a file',
      '  --encrypt-key-file <path>  encrypt the payload with AES-256-GCM; file holds 32 raw bytes or 64 hex chars',
      '  --key-id <id>              label stored in the envelope to say which key was used (not secret)',
      '  --ledger <id>              64-hex ledger id (genesis block hash). Signed into the entry so it is valid on one ledger only.',
      '                             Required with --out or stdout; with --server it defaults to GET <url>/checkpoint .ledger',
      '                             (pin it explicitly if you do not trust the server to tell you which ledger you are writing to)',
      '  --out <file>               write the signed entry JSON here (refuses to overwrite or follow a symlink). May be combined with',
      '                             --server so you keep the exact signed entry you submitted (written before posting).',
      '  --server <url>             POST the signed entry to <url>/entries',
      '  --force                    allow --out to replace an existing regular file',
      '',
      'The ciphertext is bound (AES-GCM AAD) to { ledger, id, actor, type, keyId }, so it cannot be moved to another entry.',
      'With neither --out nor --server, the signed entry is included in the JSON on stdout.',
      'Exit codes: 0 ok, 1 error (in --batch: any line failed or was not attempted; the JSON says which).',
      'Encryption keys are only ever read from a file, never from the command line.',
    ],
    run: cmdAppend,
  },
  serve: {
    summary: 'run the HTTP ledger server',
    usage: 'kruger serve --data-dir <dir> --port <n> [--host 127.0.0.1] [--allow <actorHex>]... [--auto-seal-ms <n>] [--pin <checkpoint.json>]\n         [--open-registration] [--trust-proxy] [--max-body-bytes <n>] [--rate-ip <n>] [--rate-actor <n>] [--rate-global <n>]\n         [--skew-ms <n>] [--max-store-bytes <n>] [--init] [--log-level silent|warn|info]',
    options: {
      'data-dir': { type: 'string' }, port: { type: 'string' }, host: { type: 'string' },
      allow: { type: 'string', multiple: true }, 'auto-seal-ms': { type: 'string' }, pin: { type: 'string' },
      'open-registration': { type: 'boolean' }, 'trust-proxy': { type: 'boolean' }, 'max-body-bytes': { type: 'string' },
      'rate-ip': { type: 'string' }, 'rate-actor': { type: 'string' }, 'rate-global': { type: 'string' },
      'skew-ms': { type: 'string' }, 'max-store-bytes': { type: 'string' }, init: { type: 'boolean' }, 'log-level': { type: 'string' },
    },
    help: [
      '  --data-dir <dir>      storage directory holding an existing ledger. A missing or empty directory is REFUSED (a mistyped path must',
      '                        not silently start a fresh ledger): create it once with `kruger init --data-dir <dir>`, or pass --init',
      '  --init                allow creating a brand new ledger in an empty --data-dir (first run only)',
      '  --log-level <l>       silent | warn | info (default info): server log lines on stderr',
      '  --port <n>            TCP port (0 picks a free port; the startup line reports it)',
      '  --host <addr>         bind address (default 127.0.0.1; use 0.0.0.0 only behind TLS/a trusted network)',
      '  --allow <actorHex>    only accept entries from this actor (64 lowercase hex); repeat for several. Also read from',
      '                        KRUGER_ALLOWED_ACTORS (comma-separated). At least one is REQUIRED unless --open-registration.',
      '  --open-registration   accept entries from ANY key (warns: anyone can append and fill the disk)',
      '  --trust-proxy         take the client IP from X-Forwarded-For (only behind a proxy that overwrites it; otherwise clients can spoof it)',
      '  --max-body-bytes <n>  request body cap in bytes',
      '  --rate-ip <n> --rate-actor <n> --rate-global <n>   requests per rate window per IP / per actor / for the whole server',
      '  --skew-ms <n>         allowed clock skew for entry timestamps (milliseconds)',
      '  --max-store-bytes <n> refuse writes (507) once the data directory would exceed this size',
      '  --auto-seal-ms <n>    seal pending entries into a block every n milliseconds',
      '  --pin <file>          pinned checkpoint JSON; the server refuses to start if the stored chain does not contain it',
      '',
      'The admin token is read ONLY from the KRUGER_ADMIN_TOKEN environment variable (min 16 chars).',
      'Prints one startup JSON line (with the ledger id), handles SIGINT/SIGTERM by closing cleanly and exiting 0.',
      'Exit codes: 0 clean shutdown, 1 refused to start or failed. Rate limit defaults and logs: docs/OPERATIONS.md.',
    ],
    run: cmdServe,
  },
  seal: {
    summary: 'ask a server to seal pending entries into a block (admin)',
    usage: 'kruger seal --server <url>',
    options: { server: { type: 'string' } },
    help: ['  --server <url>   server base URL', '', 'Admin token from the KRUGER_ADMIN_TOKEN environment variable.', 'Exit codes: 0 ok (sealed or nothing pending), 1 error.'],
    run: cmdSeal,
  },
  verify: {
    summary: 'offline: validate the chain in a data directory (exit 0 valid, 2 invalid)',
    usage: 'kruger verify --data-dir <dir> [--checkpoint <file> [--require-head] [--checkpoint-signer <actorHex>] [--allow-legacy-checkpoint]]',
    options: { 'data-dir': { type: 'string' }, checkpoint: { type: 'string' }, 'require-head': { type: 'boolean' }, 'checkpoint-signer': { type: 'string' }, 'allow-legacy-checkpoint': { type: 'boolean' } },
    help: [
      '  --data-dir <dir>      directory containing blocks.jsonl',
      '  --checkpoint <file>   also require the chain to contain this pinned checkpoint (detects truncation and rewrites).',
      '                        COVERAGE: a checkpoint only protects blocks up to its own index. Blocks after it are NOT protected;',
      '                        the output says so (coverage "full" | "partial" | "none", blocksAfterCheckpoint) and warns on stderr.',
      '  --require-head        exit 2 unless the chain head IS the checkpoint (coverage "full"); also fails with no --checkpoint',
      '  --checkpoint-signer   require the checkpoint to carry a valid Ed25519 signature by this actor (64 hex)',
      '  --allow-legacy-checkpoint  accept a checkpoint without a `ledger` field (skips the ledger-binding check; refused by default)',
      '',
      'Prints {valid, blocks, head, ledger, entries, checkpointChecked, checkpointIndex, headIndex, blocksAfterCheckpoint, coverage, summary, errors}.',
      'Without --checkpoint only internal consistency is checked: truncation or wholesale replacement cannot be detected (a `note` says so).',
      'Exit codes: 0 valid (partial coverage still exits 0 with a warning; use --require-head to forbid it), 2 invalid / checkpoint check failed, 1 could not run.',
    ],
    run: cmdVerify,
  },
  proof: {
    summary: 'fetch an inclusion proof for a sealed entry',
    usage: 'kruger proof --server <url> --id <entry id> [--out <file>] [--force]',
    options: { server: { type: 'string' }, id: { type: 'string' }, out: { type: 'string' }, force: { type: 'boolean' } },
    help: ['  --server <url>   server base URL', '  --id <entry id>  id printed by `kruger append`', '  --out <file>     save the proof here (refuses to overwrite)', '  --force          allow --out to replace an existing regular file', 'Exit codes: 0 ok, 1 error (404 = not sealed yet: run `kruger seal` or wait for auto-seal).'],
    run: cmdProof,
  },
  'verify-proof': {
    summary: 'offline: verify an inclusion proof, optionally against a pinned checkpoint',
    usage: 'kruger verify-proof --proof <file> [--checkpoint <file> [--data-dir <dir>]] [--require-anchor] [--checkpoint-signer <actorHex>] [--allow-legacy-checkpoint]',
    options: { proof: { type: 'string' }, checkpoint: { type: 'string' }, 'data-dir': { type: 'string' }, 'require-anchor': { type: 'boolean' }, 'checkpoint-signer': { type: 'string' }, 'allow-legacy-checkpoint': { type: 'boolean' } },
    help: [
      '  --proof <file>        proof JSON from `kruger proof`',
      '  --checkpoint <file>   checkpoint JSON. Alone: the proof must be for exactly that block (same index and hash).',
      '  --data-dir <dir>      with --checkpoint: validate the chain against the checkpoint, then require the proof\'s blockHash to equal the',
      '                        block at that index IN THE CHAIN. This anchors an OLDER proof through the chain. A proof for a block after the',
      '                        checkpoint is not anchored (the output reports coverage).',
      '  --require-anchor      exit 2 unless the proof is anchored (without it, an unanchored proof exits 0 with a loud warning)',
      '',
      'Without --checkpoint the proof is only checked for internal consistency and is NOT anchored (stderr and `note` say so): anyone can',
      'build a self-consistent proof. A malformed proof names the field that does not match (merkleRoot, blockHash, header, ...).',
      'Exit codes: 0 consistent (and anchored when a checkpoint is given), 2 invalid or not anchored, 1 could not run.',
    ],
    run: cmdVerifyProof,
  },
  checkpoint: {
    summary: 'print (and optionally save) the current head checkpoint',
    usage: 'kruger checkpoint (--server <url> | --data-dir <dir>) [--keystore <path>] [--out <file>] [--force]',
    options: { server: { type: 'string' }, 'data-dir': { type: 'string' }, out: { type: 'string' }, force: { type: 'boolean' }, keystore: { type: 'string' } },
    help: ['  --keystore <path> sign the checkpoint: adds `signer` (actor hex) and `sig` (Ed25519 over canonical {index,hash,ts,ledger}).',
      '                    A signature proves authorship, NOT when it was published: timestamp the file independently (SECURITY.md).',
      '  --server <url>    read from a running server', '  --data-dir <dir>  compute offline from blocks.jsonl (chain must validate)', '  --out <file>      also save as JSON (refuses to overwrite)', '  --force           allow --out to replace an existing regular file', '', 'Prints {index, hash, ts, ledger}; `ledger` is the ledger id (genesis block hash) that `append --ledger` needs.', 'Exit codes: 0 ok, 1 error.'],
    run: cmdCheckpoint,
  },
  audit: {
    summary: 'offline: plain-language authenticity verdict for a data dir, checkpoint, proof and entry',
    usage: 'kruger audit --data-dir <dir> --checkpoint <file> [--proof <file>] [--entry <file> [--key-file <path>]] [--require-head] [--checkpoint-signer <actorHex>]\n         [--allow-legacy-checkpoint] [--json]',
    options: {
      'data-dir': { type: 'string' }, checkpoint: { type: 'string' }, proof: { type: 'string' }, entry: { type: 'string' }, 'key-file': { type: 'string' },
      'require-head': { type: 'boolean' }, 'checkpoint-signer': { type: 'string' }, 'allow-legacy-checkpoint': { type: 'boolean' }, json: { type: 'boolean' },
    },
    help: [
      '  --data-dir <dir>      directory containing blocks.jsonl (required)',
      '  --checkpoint <file>   a checkpoint you got from a source you trust. Without it the verdict is INCONCLUSIVE, never AUTHENTIC.',
      '  --proof <file>        also anchor this proof through the validated chain (works for proofs of OLDER blocks)',
      '  --entry <file>        also check authorship (signature, actor key), that the entry is in the chain, and that it matches --proof',
      '  --key-file <path>     with --entry: also try to decrypt it (says what can and cannot be told apart when it fails)',
      '  --require-head        treat blocks after the checkpoint (or no checkpoint) as a failure',
      '  --checkpoint-signer   require the checkpoint to be signed by this actor (64 hex)',
      '  --json                machine-readable result instead of the plain-language report',
      '',
      'Sections: chain integrity, ledger identity, checkpoint coverage, truncation, proof anchoring, entry authorship, decryption.',
      'Exit codes: 0 AUTHENTIC (everything checked passes AND the checkpoint is the chain head), 2 a check FAILED,',
      '            3 INCONCLUSIVE or PARTIAL (no checkpoint, blocks after the checkpoint, or a requested check could not complete), 1 could not run.',
    ],
    run: cmdAudit,
  },
  entry: {
    summary: 'offline: extract one entry from a data dir and print its entryHash',
    usage: 'kruger entry --data-dir <dir> --id <entry id> [--out <file>] [--force]',
    options: { 'data-dir': { type: 'string' }, id: { type: 'string' }, out: { type: 'string' }, force: { type: 'boolean' } },
    help: ['  --data-dir <dir>  directory containing blocks.jsonl', '  --id <entry id>   entry id', '  --out <file>      save the entry JSON (refuses to overwrite; --force replaces)', '', 'Prints {id, entryHash, actor, blockIndex, blockHash, chainValid[, entry]}. Exit codes: 0 found, 1 not found / error.'],
    run: cmdEntry,
  },
  'hash-entry': {
    summary: 'offline: compute the entryHash of a signed entry file (and check its signature)',
    usage: 'kruger hash-entry --entry <file>',
    options: { entry: { type: 'string' } },
    help: ['  --entry <file>  full signed entry JSON (the `entry` printed by `kruger append`, or from `kruger entry`)', '', 'Prints {id, entryHash, actor, signatureValid}. Compare entryHash with the proof entryHash. Exit codes: 0 ok, 1 error.'],
    run: cmdHashEntry,
  },
  actor: {
    summary: 'print the public actor id of a keystore (no passphrase needed)',
    usage: 'kruger actor --keystore <path>',
    options: { keystore: { type: 'string' } },
    help: ['  --keystore <path>  keystore made by `kruger keygen`', '', 'The keystore header holds the public key in clear text, so no passphrase is asked for. Exit codes: 0 ok, 1 error.'],
    run: cmdActor,
  },
  init: {
    summary: 'create a new, empty ledger (genesis block) in a data directory and print the ledger id',
    usage: 'kruger init --data-dir <dir>',
    options: { 'data-dir': { type: 'string' } },
    help: ['  --data-dir <dir>  created (mode 0700) if missing; refused if it already holds a ledger or a server is running on it', '', 'Prints {ledger, dataDir, genesisTs}. Run once, then `kruger serve --data-dir <dir>`. Exit codes: 0 ok, 1 error.'],
    run: cmdInit,
  },
  status: {
    summary: 'head, ledger id, pending count, health and disk usage of a server or a data dir',
    usage: 'kruger status (--server <url> | --data-dir <dir>)',
    options: { server: { type: 'string' }, 'data-dir': { type: 'string' } },
    help: [
      '  --server <url>    ask a running server (/health and /checkpoint)',
      '  --data-dir <dir>  inspect a data directory read-only (safe while a server runs): chain valid, pending entries, disk bytes, lock holder, torn files',
      '',
      'Exit codes: 0 healthy / consistent, 2 degraded, full, rate limited or inconsistent, 1 could not run (unreachable, unreadable).',
    ],
    run: cmdStatus,
  },
  backup: {
    summary: 'consistent backup of a data dir (safe while the server runs), or verify one',
    usage: 'kruger backup --data-dir <dir> --out <backup dir>\n       kruger backup --verify <backup dir>',
    options: { 'data-dir': { type: 'string' }, out: { type: 'string' }, verify: { type: 'string' } },
    help: [
      '  --data-dir <dir>  data directory to copy',
      '  --out <dir>       new or empty directory (mode 0700, files 0600; a non-empty one is refused). Gets blocks.jsonl, pending.wal,',
      '                    pending.rejected, anomaly.json (those that exist) and MANIFEST.json (sha256 of each file + the head checkpoint).',
      '                    Files are cut at the last complete line; the lock file and temp files are never copied.',
      '  --verify <dir>    re-hash every file against MANIFEST.json and re-validate the chain',
      '',
      'Restore: copy the files into an EMPTY data dir, run `kruger verify --data-dir <dir> --checkpoint <your latest checkpoint>`, then start the server.',
      'Exit codes: 0 ok, 2 backup does not verify (or the source chain is invalid), 1 error (e.g. destination not empty).',
    ],
    run: cmdBackup,
  },
  decrypt: {
    summary: 'offline: decrypt an encrypted entry payload to stdout',
    usage: 'kruger decrypt --entry <file> --key-file <path>',
    options: { entry: { type: 'string' }, 'key-file': { type: 'string' } },
    help: [
      '  --entry <file>     full signed entry JSON (a bare payload envelope cannot be decrypted: it is bound to its entry)',
      '  --key-file <path>  32 raw bytes or 64 hex chars',
      '',
      'REQUIRES a valid entry signature (refuses otherwise), then decrypts with the AAD { ledger, id, actor, type, keyId }.',
      'A ciphertext copied into a different entry fails to decrypt.',
      'Exit codes: 0 decrypted, 1 error (bad signature, wrong key, ...).',
    ],
    run: cmdDecrypt,
  },
};

function topHelp() {
  const w = Math.max(...Object.keys(COMMANDS).map((k) => k.length));
  return [
    'kruger: tamper-evident audit ledger',
    '',
    'Usage: kruger <command> [options]',
    '',
    'Commands:',
    ...Object.entries(COMMANDS).map(([k, c]) => `  ${k.padEnd(w)}  ${c.summary}`),
    '',
    'Run `kruger <command> --help` for options. Output is JSON on stdout (`audit` prints a report unless --json); errors go to stderr.',
    'Exit codes: 0 ok | 1 error or bad usage | 2 a check failed | 3 inconclusive or partial (audit). Full table: docs/USAGE.md.',
    'Environment: KRUGER_PASSPHRASE (keystore passphrase), KRUGER_ADMIN_TOKEN (serve, seal), KRUGER_ALLOWED_ACTORS (serve).',
    '',
  ].join('\n');
}

async function main(argv) {
  const [name, ...rest] = argv;
  if (name === undefined || name === '--help' || name === '-h' || name === 'help') {
    process.stdout.write(topHelp());
    return name === undefined ? 1 : 0;
  }
  if (name === '--version' || name === '-v') {
    process.stdout.write(`${require('../package.json').version}\n`);
    return 0;
  }
  const cmd = Object.prototype.hasOwnProperty.call(COMMANDS, name) ? COMMANDS[name] : null;
  if (!cmd) throw new CliError(`unknown command: ${name} (see: kruger --help)`);
  let parsed;
  try {
    parsed = parseArgs({
      args: rest,
      options: { ...cmd.options, help: { type: 'boolean', short: 'h' } },
      allowPositionals: false,
      strict: true,
    });
  } catch (e) {
    throw new CliError(`${name}: ${e.message.split('\n')[0]} (see: kruger ${name} --help)`);
  }
  if (parsed.values.help) {
    process.stdout.write(`${cmd.summary}\n\nUsage:\n  ${cmd.usage}\n\nOptions:\n${cmd.help.join('\n')}\n`);
    return 0;
  }
  await cmd.run(parsed.values);
  return process.exitCode || 0;
}

main(process.argv.slice(2)).then(
  (code) => { process.exitCode = code; },
  (e) => {
    process.stderr.write(`kruger: ${e instanceof CliError ? e.message : `unexpected error: ${e && e.stack ? e.stack : e}`}\n`);
    process.exitCode = e instanceof CliError ? e.exitCode : 1;
  },
);
