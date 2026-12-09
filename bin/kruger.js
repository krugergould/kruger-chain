#!/usr/bin/env node
'use strict';
/*
 * kruger: command line interface for the kruger-chain tamper-evident audit ledger.
 * Zero dependencies. All commands print machine-readable JSON to stdout on success and a
 * plain message to stderr (non-zero exit) on failure. Secrets (passphrases, admin token,
 * encryption keys) are never accepted on the command line and never printed.
 *
 * Exit codes: 0 ok | 1 error or bad usage | 2 verification failed (verify, verify-proof)
 */
const fs = require('node:fs');
const path = require('node:path');
const { parseArgs } = require('node:util');
const { randomUUID } = require('node:crypto');
const { Ledger } = require('../src/ledger');
const kcrypto = require('../src/crypto');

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

function writeJsonFile(file, obj) {
  fs.writeFileSync(file, `${JSON.stringify(obj, null, 2)}\n`);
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
    throw new CliError(`cannot read ${file}: ${e.code || e.message}`);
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

async function http(server, method, p, { body, token } = {}) {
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
    throw new CliError(`request to ${base}${p} failed: ${(e.cause && e.cause.code) || e.name || e.message}`);
  }
  const text = await res.text();
  let json;
  try { json = JSON.parse(text); } catch { json = undefined; }
  if (!res.ok) {
    const e = json && (json.error || json.message);
    const detail = e && typeof e === 'object' ? [e.code, e.message].filter(Boolean).join(': ') : e ? String(e) : text.slice(0, 300);
    throw new CliError(`server responded ${res.status}${detail ? `: ${detail}` : ''}`);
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
  if (fs.existsSync(file)) throw new CliError(`refusing to overwrite existing file ${file}`);
  const passphrase = await getPassphrase({ confirm: true });
  if (passphrase.length < 8) throw new CliError('passphrase must be at least 8 characters');
  const kp = kcrypto.generateKeyPair();
  try {
    kcrypto.saveKeystore(file, kp.privateKey, passphrase);
  } catch (e) {
    throw new CliError(`cannot write keystore: ${e.code || e.message}`);
  }
  out({ actor: kp.publicKey });
}

async function cmdAppend(o) {
  const keystore = need(o, 'keystore', 'append');
  const type = need(o, 'type', 'append');
  const rawData = need(o, 'data', 'append');
  if (type.length === 0) throw new CliError('--type must be a non-empty string');
  if (o.out !== undefined && o.server !== undefined) throw new CliError('use either --out or --server, not both');
  if (o['key-id'] !== undefined && o['encrypt-key-file'] === undefined) throw new CliError('--key-id requires --encrypt-key-file');

  let data;
  try {
    data = JSON.parse(rawData.startsWith('@') ? fs.readFileSync(rawData.slice(1), 'utf8') : rawData);
  } catch {
    throw new CliError('--data is not valid JSON (or the @file could not be read)');
  }
  // Validate key before asking for the passphrase.
  const key = o['encrypt-key-file'] !== undefined ? readKeyFile(o['encrypt-key-file']) : null;

  const passphrase = await getPassphrase();
  let kp;
  try {
    kp = kcrypto.loadKeystore(keystore, passphrase);
  } catch (e) {
    throw new CliError(e.message);
  }
  const payload = key
    ? kcrypto.encryptPayload(data, key, { keyId: o['key-id'] })
    : { enc: false, data };
  if (key) key.fill(0);
  const entry = kcrypto.signEntry(
    { id: randomUUID(), actor: kp.publicKey, ts: new Date().toISOString(), type, payload },
    kp.privateKey,
  );
  const summary = { id: entry.id, actor: entry.actor, entryHash: kcrypto.entryHash(entry), encrypted: payload.enc === true };

  if (o.server !== undefined) {
    const res = await http(o.server, 'POST', '/entries', { body: entry });
    out({ ...summary, server: res });
  } else if (o.out !== undefined) {
    fs.writeFileSync(o.out, `${JSON.stringify(entry, null, 2)}\n`);
    out({ ...summary, out: o.out });
  } else {
    out({ ...summary, entry });
  }
}

async function cmdServe(o) {
  const token = process.env.KRUGER_ADMIN_TOKEN;
  if (!token) throw new CliError('KRUGER_ADMIN_TOKEN is not set: the admin token is read only from the environment');
  if (token.length < 16) throw new CliError('KRUGER_ADMIN_TOKEN is too short (minimum 16 characters)');
  const dataDir = need(o, 'data-dir', 'serve');
  const port = parsePort(need(o, 'port', 'serve'));
  const host = o.host || '127.0.0.1';
  const allowed = (o.allow || []).map((a) => {
    const h = String(a).toLowerCase();
    if (!HEX64.test(h)) throw new CliError(`--allow expects a 64-character hex actor id, got: ${a}`);
    return h;
  });
  let autoSealMs;
  if (o['auto-seal-ms'] !== undefined) {
    if (!/^\d+$/.test(o['auto-seal-ms']) || Number(o['auto-seal-ms']) < 1) throw new CliError('--auto-seal-ms must be a positive integer');
    autoSealMs = Number(o['auto-seal-ms']);
  }
  const pinnedCheckpoint = o.pin !== undefined ? readCheckpointFile(o.pin) : undefined;

  let service;
  try {
    service = require('../src/service');
  } catch (e) {
    if (e && e.code === 'MODULE_NOT_FOUND' && /service/.test(e.message)) throw new CliError('this install has no src/service.js; cannot serve');
    throw e;
  }
  fs.mkdirSync(dataDir, { recursive: true, mode: 0o700 });
  const config = { adminToken: token, allowedActors: allowed.length ? allowed : undefined, autoSealMs, pinnedCheckpoint };
  for (const k of Object.keys(config)) if (config[k] === undefined) delete config[k];

  let svc;
  try {
    svc = await service.openService({ dataDir, config });
  } catch (e) {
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
    host,
    port: addr.port,
    url: `http://${urlHost}:${addr.port}`,
    dataDir,
    allowedActors: allowed.length,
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

function cmdVerify(o) {
  const dir = need(o, 'data-dir', 'verify');
  const { blocks, parseErrors } = loadBlocks(dir);
  let result;
  if (parseErrors.length) {
    result = { valid: false, errors: parseErrors };
  } else if (o.checkpoint !== undefined) {
    result = Ledger.verifyAgainstCheckpoint(blocks, readCheckpointFile(o.checkpoint));
  } else {
    result = Ledger.validate(blocks);
  }
  const head = blocks.length ? blocks[blocks.length - 1] : null;
  out({
    valid: result.valid,
    blocks: blocks.length,
    head: head && !parseErrors.length ? { index: head.index, hash: head.hash, ts: head.ts } : null,
    checkpointChecked: o.checkpoint !== undefined,
    errors: result.errors,
  });
  if (!result.valid) {
    process.stderr.write(`kruger: chain INVALID (${result.errors.length} error(s))\n`);
    process.exitCode = 2;
  }
}

async function cmdProof(o) {
  const id = need(o, 'id', 'proof');
  const p = await http(need(o, 'server', 'proof'), 'GET', `/entries/${encodeURIComponent(id)}/proof`);
  if (o.out !== undefined) {
    writeJsonFile(o.out, p);
    out({ ok: true, out: o.out, blockIndex: p.blockIndex, blockHash: p.blockHash });
  } else {
    out(p);
  }
}

function cmdVerifyProof(o) {
  const p = unwrapProof(readJsonFile(need(o, 'proof', 'verify-proof'), 'proof'));
  const proofValid = Ledger.verifyProof(p);
  const result = { valid: proofValid, blockIndex: p && p.blockIndex, blockHash: p && p.blockHash, anchored: null, errors: [] };
  if (!proofValid) result.errors.push({ code: 'PROOF_INVALID', message: 'entry hash is not committed to the merkle root' });
  if (o.checkpoint !== undefined) {
    const cp = readCheckpointFile(o.checkpoint);
    if (!cp || !Number.isInteger(cp.index) || typeof cp.hash !== 'string') {
      result.anchored = false;
      result.errors.push({ code: 'CHECKPOINT_MALFORMED', message: 'checkpoint must have integer index and string hash' });
    } else if (!p || p.blockIndex !== cp.index) {
      result.anchored = false;
      result.errors.push({ code: 'CHECKPOINT_BLOCK', message: `proof is for block ${p && p.blockIndex} but the checkpoint pins block ${cp.index}; supply a checkpoint of the proof's block, or verify the full chain` });
    } else if (p.blockHash !== cp.hash) {
      result.anchored = false;
      result.errors.push({ code: 'CHECKPOINT_MISMATCH', message: 'proof blockHash differs from the pinned checkpoint hash' });
    } else {
      result.anchored = true;
    }
  }
  result.valid = result.errors.length === 0;
  out(result);
  if (!result.valid) {
    process.stderr.write(`kruger: proof INVALID (${result.errors.map((e) => e.code).join(', ')})\n`);
    process.exitCode = 2;
  }
}

async function cmdCheckpoint(o) {
  if ((o.server === undefined) === (o['data-dir'] === undefined)) throw new CliError('checkpoint: give exactly one of --server or --data-dir');
  let cp;
  if (o.server !== undefined) {
    cp = readServerCheckpoint(await http(o.server, 'GET', '/checkpoint'));
  } else {
    const { blocks, parseErrors } = loadBlocks(o['data-dir']);
    const r = parseErrors.length ? { valid: false, errors: parseErrors } : Ledger.validate(blocks);
    if (!r.valid) throw new CliError(`refusing to checkpoint an invalid chain (${r.errors.length} error(s)); run: kruger verify --data-dir ${o['data-dir']}`);
    const h = blocks[blocks.length - 1];
    cp = { index: h.index, hash: h.hash, ts: h.ts };
  }
  if (o.out !== undefined) writeJsonFile(o.out, cp);
  out(cp);
}

function readServerCheckpoint(res) {
  return res && res.checkpoint && typeof res.checkpoint === 'object' ? res.checkpoint : res;
}

function cmdDecrypt(o) {
  const entry = readJsonFile(need(o, 'entry', 'decrypt'), 'entry');
  const key = readKeyFile(need(o, 'key-file', 'decrypt'));
  const payload = entry && entry.payload ? entry.payload : entry;
  if (!payload || payload.enc !== true) throw new CliError('entry payload is not encrypted');
  if (entry && entry.payload && entry.sig !== undefined && !kcrypto.verifyEntry(entry)) {
    throw new CliError('entry signature is invalid; refusing to decrypt a tampered entry');
  }
  let plain;
  try {
    plain = kcrypto.decryptPayload(payload, key);
  } catch (e) {
    throw new CliError(e.message);
  } finally {
    key.fill(0);
  }
  out(plain);
}

// ---------------------------------------------------------------- command table / help

const COMMANDS = {
  keygen: {
    summary: 'create an encrypted Ed25519 keystore and print the actor id (public key hex)',
    usage: 'kruger keygen --out <keystore>',
    options: { out: { type: 'string' } },
    help: [
      '  --out <path>   where to write the keystore (must not exist; written with mode 0600)',
      '',
      'Passphrase: KRUGER_PASSPHRASE env var, or a no-echo prompt on a TTY. Minimum 8 characters.',
      'Prints {"actor": "<public key hex>"}. The private key never leaves the keystore.',
    ],
    run: cmdKeygen,
  },
  append: {
    summary: 'build and sign an entry; write it to a file or POST it to a server',
    usage: 'kruger append --keystore <path> --type <string> --data <json|@file> [--encrypt-key-file <path>] [--key-id <id>] [--out <file> | --server <url>]',
    options: {
      keystore: { type: 'string' }, type: { type: 'string' }, data: { type: 'string' },
      'encrypt-key-file': { type: 'string' }, 'key-id': { type: 'string' }, out: { type: 'string' }, server: { type: 'string' },
    },
    help: [
      '  --keystore <path>          keystore made by `kruger keygen` (passphrase from KRUGER_PASSPHRASE or prompt)',
      '  --type <string>            entry type, e.g. "login" (non-empty)',
      '  --data <json|@file>        payload data: inline JSON, or @path to read JSON from a file',
      '  --encrypt-key-file <path>  encrypt the payload with AES-256-GCM; file holds 32 raw bytes or 64 hex chars',
      '  --key-id <id>              label stored in the envelope to say which key was used (not secret)',
      '  --out <file>               write the signed entry JSON here',
      '  --server <url>             POST the signed entry to <url>/entries',
      '',
      'With neither --out nor --server, the signed entry is included in the JSON on stdout.',
      'Encryption keys are only ever read from a file, never from the command line.',
    ],
    run: cmdAppend,
  },
  serve: {
    summary: 'run the HTTP ledger server',
    usage: 'kruger serve --data-dir <dir> --port <n> [--host 127.0.0.1] [--allow <actorHex>]... [--auto-seal-ms <n>] [--pin <checkpoint.json>]',
    options: {
      'data-dir': { type: 'string' }, port: { type: 'string' }, host: { type: 'string' },
      allow: { type: 'string', multiple: true }, 'auto-seal-ms': { type: 'string' }, pin: { type: 'string' },
    },
    help: [
      '  --data-dir <dir>      storage directory (created with mode 0700 if missing)',
      '  --port <n>            TCP port (0 picks a free port; the startup line reports it)',
      '  --host <addr>         bind address (default 127.0.0.1; use 0.0.0.0 only behind TLS/a trusted network)',
      '  --allow <actorHex>    only accept entries from this actor; repeat for several (default: any valid signer)',
      '  --auto-seal-ms <n>    seal pending entries into a block every n milliseconds',
      '  --pin <file>          pinned checkpoint JSON; the server refuses to start if the stored chain does not contain it',
      '',
      'The admin token is read ONLY from the KRUGER_ADMIN_TOKEN environment variable (min 16 chars).',
      'Prints one startup JSON line, handles SIGINT/SIGTERM by closing cleanly and exiting 0.',
    ],
    run: cmdServe,
  },
  seal: {
    summary: 'ask a server to seal pending entries into a block (admin)',
    usage: 'kruger seal --server <url>',
    options: { server: { type: 'string' } },
    help: ['  --server <url>   server base URL', '', 'Admin token from the KRUGER_ADMIN_TOKEN environment variable.'],
    run: cmdSeal,
  },
  verify: {
    summary: 'offline: validate the chain in a data directory (exit 0 valid, 2 invalid)',
    usage: 'kruger verify --data-dir <dir> [--checkpoint <file>]',
    options: { 'data-dir': { type: 'string' }, checkpoint: { type: 'string' } },
    help: [
      '  --data-dir <dir>      directory containing blocks.jsonl',
      '  --checkpoint <file>   also require the chain to contain this pinned checkpoint (detects truncation and rewrites)',
      '',
      'Prints {valid, blocks, head, errors}. Exit code 0 = valid, 2 = invalid, 1 = could not run.',
    ],
    run: cmdVerify,
  },
  proof: {
    summary: 'fetch an inclusion proof for a sealed entry',
    usage: 'kruger proof --server <url> --id <entry id> [--out <file>]',
    options: { server: { type: 'string' }, id: { type: 'string' }, out: { type: 'string' } },
    help: ['  --server <url>   server base URL', '  --id <entry id>  id printed by `kruger append`', '  --out <file>     save the proof here'],
    run: cmdProof,
  },
  'verify-proof': {
    summary: 'offline: verify an inclusion proof, optionally against a pinned checkpoint',
    usage: 'kruger verify-proof --proof <file> [--checkpoint <file>]',
    options: { proof: { type: 'string' }, checkpoint: { type: 'string' } },
    help: [
      '  --proof <file>        proof JSON from `kruger proof`',
      '  --checkpoint <file>   checkpoint JSON; the proof blockHash must equal its hash (same block index)',
      '',
      'Without --checkpoint the proof only shows the entry is committed to the stated merkle root.',
      'Exit code 0 = valid, 2 = invalid.',
    ],
    run: cmdVerifyProof,
  },
  checkpoint: {
    summary: 'print (and optionally save) the current head checkpoint',
    usage: 'kruger checkpoint (--server <url> | --data-dir <dir>) [--out <file>]',
    options: { server: { type: 'string' }, 'data-dir': { type: 'string' }, out: { type: 'string' } },
    help: ['  --server <url>    read from a running server', '  --data-dir <dir>  compute offline from blocks.jsonl (chain must validate)', '  --out <file>      also save as JSON'],
    run: cmdCheckpoint,
  },
  decrypt: {
    summary: 'offline: decrypt an encrypted entry payload to stdout',
    usage: 'kruger decrypt --entry <file> --key-file <path>',
    options: { entry: { type: 'string' }, 'key-file': { type: 'string' } },
    help: [
      '  --entry <file>     signed entry JSON (or a bare encrypted payload envelope)',
      '  --key-file <path>  32 raw bytes or 64 hex chars',
      '',
      'Verifies the entry signature first, then prints the plaintext JSON.',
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
    'Run `kruger <command> --help` for options. Output is JSON on stdout; errors go to stderr.',
    'Environment: KRUGER_PASSPHRASE (keystore passphrase), KRUGER_ADMIN_TOKEN (serve, seal).',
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
