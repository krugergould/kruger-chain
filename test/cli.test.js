'use strict';
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn, spawnSync } = require('node:child_process');
const { randomBytes } = require('node:crypto');
const { Ledger } = require('../src/ledger');
const { verifyEntry, signEntry, generateKeyPair, isAcceptableActor, loadKeystore } = require('../src/crypto');
const { randomUUID } = require('node:crypto');

const BIN = path.join(__dirname, '..', 'bin', 'kruger.js');
const PASS = 'correct horse battery staple';
const TOKEN = 'test-admin-token-0123456789abcdef';

function tmp() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'kruger-cli-'));
}

function childEnv(extra = {}) {
  const env = { ...process.env };
  delete env.KRUGER_ADMIN_TOKEN;
  delete env.KRUGER_PASSPHRASE;
  return { ...env, KRUGER_PASSPHRASE: PASS, ...extra };
}

function run(args, env = {}) {
  const r = spawnSync(process.execPath, [BIN, ...args], { encoding: 'utf8', env: childEnv(env), timeout: 60000, stdin: 'ignore' });
  let json;
  try { json = JSON.parse(r.stdout); } catch { json = undefined; }
  return { status: r.status, stdout: r.stdout, stderr: r.stderr, json };
}

function keygen(dir, name = 'alice.keystore') {
  const ks = path.join(dir, name);
  const r = run(['keygen', '--out', ks]);
  assert.strictEqual(r.status, 0, r.stderr);
  return { ks, actor: r.json.actor };
}

const LEDGER = 'a'.repeat(64);

function appendToFile(dir, ks, outName, extra = [], data = '{"hello":"world"}', ledger = LEDGER) {
  const file = path.join(dir, outName);
  const r = run(['append', '--keystore', ks, '--type', 'test.event', '--data', data, '--ledger', ledger, '--out', file, ...extra]);
  return { r, file };
}

const readJson = (f) => JSON.parse(fs.readFileSync(f, 'utf8'));

test('keygen creates a keystore and prints only the actor id; refuses to overwrite', () => {
  const dir = tmp();
  const ks = path.join(dir, 'k.keystore');
  const r = run(['keygen', '--out', ks]);
  assert.strictEqual(r.status, 0, r.stderr);
  assert.match(r.json.actor, /^[0-9a-f]{64}$/);
  assert.ok(!r.stdout.includes(PASS));
  assert.ok(!fs.readFileSync(ks, 'utf8').includes(PASS));
  if (process.platform !== 'win32') assert.strictEqual(fs.statSync(ks).mode & 0o777, 0o600);

  const before = fs.readFileSync(ks, 'utf8');
  const r2 = run(['keygen', '--out', ks]);
  assert.notStrictEqual(r2.status, 0);
  assert.match(r2.stderr, /overwrite/);
  assert.strictEqual(fs.readFileSync(ks, 'utf8'), before);
});

test('keygen without a passphrase source fails instead of hanging', () => {
  const dir = tmp();
  const r = run(['keygen', '--out', path.join(dir, 'k')], { KRUGER_PASSPHRASE: '' });
  assert.notStrictEqual(r.status, 0);
  assert.match(r.stderr, /KRUGER_PASSPHRASE/);
});

test('keygen then append to file produces a valid signed entry', () => {
  const dir = tmp();
  const { ks, actor } = keygen(dir);
  const { r, file } = appendToFile(dir, ks, 'e.json');
  assert.strictEqual(r.status, 0, r.stderr);
  const entry = readJson(file);
  assert.ok(verifyEntry(entry));
  assert.strictEqual(entry.actor, actor);
  assert.strictEqual(entry.type, 'test.event');
  assert.deepStrictEqual(entry.payload, { enc: false, data: { hello: 'world' } });
  assert.strictEqual(entry.ledger, LEDGER);
  assert.deepStrictEqual(Object.keys(entry).sort(), ['actor', 'id', 'ledger', 'payload', 'sig', 'ts', 'type']);
  assert.match(entry.id, /^[0-9a-f-]{36}$/);
  assert.ok(Math.abs(Date.parse(entry.ts) - Date.now()) < 60000);
  assert.strictEqual(r.json.id, entry.id);
  // wrong passphrase fails without leaking it
  const bad = run(['append', '--keystore', ks, '--type', 't', '--data', '{}', '--ledger', LEDGER, '--out', path.join(dir, 'x.json')], { KRUGER_PASSPHRASE: 'wrong passphrase!' });
  assert.notStrictEqual(bad.status, 0);
  assert.ok(!bad.stderr.includes('wrong passphrase!'));
  assert.ok(!fs.existsSync(path.join(dir, 'x.json')));
});

test('append reads --data from @file and rejects invalid JSON', () => {
  const dir = tmp();
  const { ks } = keygen(dir);
  const df = path.join(dir, 'data.json');
  fs.writeFileSync(df, '{"from":"file","n":[1,2]}');
  const { r, file } = appendToFile(dir, ks, 'e.json', [], `@${df}`);
  assert.strictEqual(r.status, 0, r.stderr);
  assert.deepStrictEqual(readJson(file).payload.data, { from: 'file', n: [1, 2] });
  const bad = appendToFile(dir, ks, 'e2.json', [], '{not json');
  assert.notStrictEqual(bad.r.status, 0);
  assert.match(bad.r.stderr, /valid JSON/);
});

test('encrypted append then decrypt roundtrip (hex key file and raw key file)', () => {
  const dir = tmp();
  const { ks } = keygen(dir);
  const key = randomBytes(32);
  const hexKey = path.join(dir, 'key.hex');
  const rawKey = path.join(dir, 'key.bin');
  fs.writeFileSync(hexKey, `${key.toString('hex')}\n`);
  fs.writeFileSync(rawKey, key);
  const secret = { ssn: 'top-secret-value-123' };

  for (const kf of [hexKey, rawKey]) {
    const { r, file } = appendToFile(dir, ks, `enc-${path.basename(kf)}.json`, ['--encrypt-key-file', kf, '--key-id', 'k1'], JSON.stringify(secret));
    assert.strictEqual(r.status, 0, r.stderr);
    const text = fs.readFileSync(file, 'utf8');
    assert.ok(!text.includes('top-secret-value-123'), 'plaintext must not appear in the entry');
    const entry = JSON.parse(text);
    assert.ok(verifyEntry(entry));
    assert.strictEqual(entry.payload.enc, true);
    assert.strictEqual(entry.payload.alg, 'aes-256-gcm');
    assert.strictEqual(entry.payload.keyId, 'k1');
    const d = run(['decrypt', '--entry', file, '--key-file', kf]);
    assert.strictEqual(d.status, 0, d.stderr);
    assert.deepStrictEqual(d.json, secret);
  }

  // wrong key fails cleanly
  const other = path.join(dir, 'other.hex');
  fs.writeFileSync(other, randomBytes(32).toString('hex'));
  const { file } = appendToFile(dir, ks, 'enc3.json', ['--encrypt-key-file', hexKey], JSON.stringify(secret));
  const bad = run(['decrypt', '--entry', file, '--key-file', other]);
  assert.notStrictEqual(bad.status, 0);
  assert.match(bad.stderr, /decryption failed/);
  assert.strictEqual(bad.stdout, '');

  // tampered ciphertext is rejected (signature check first)
  const tampered = readJson(file);
  tampered.payload.ct = tampered.payload.ct.replace(/^./, (c) => (c === 'A' ? 'B' : 'A'));
  const tf = path.join(dir, 'tampered.json');
  fs.writeFileSync(tf, JSON.stringify(tampered));
  assert.notStrictEqual(run(['decrypt', '--entry', tf, '--key-file', hexKey]).status, 0);

  // decrypting a plaintext entry is an error
  const plain = appendToFile(dir, ks, 'plain.json');
  assert.notStrictEqual(run(['decrypt', '--entry', plain.file, '--key-file', hexKey]).status, 0);
});

test('keys of the wrong length are rejected and nothing is written', () => {
  const dir = tmp();
  const { ks } = keygen(dir);
  const cases = { short: randomBytes(16), long: randomBytes(33), badhex: Buffer.from('zz'.repeat(32)), shorthex: Buffer.from(randomBytes(16).toString('hex')) };
  for (const [name, content] of Object.entries(cases)) {
    const kf = path.join(dir, `${name}.key`);
    fs.writeFileSync(kf, content);
    const { r, file } = appendToFile(dir, ks, `${name}.json`, ['--encrypt-key-file', kf]);
    assert.notStrictEqual(r.status, 0, name);
    assert.match(r.stderr, /32/, name);
    assert.ok(!fs.existsSync(file), name);
  }
  // the key can never be passed on the command line
  const r = run(['append', '--keystore', ks, '--type', 't', '--data', '{}', '--ledger', LEDGER, '--encrypt-key', 'ab'.repeat(32)]);
  assert.notStrictEqual(r.status, 0);
  assert.ok(!r.stderr.includes('ab'.repeat(32)) || /unknown option/i.test(r.stderr));
});

// Builds blocks.jsonl directly with the Ledger (one JSON block per line), using CLI-signed entries.
function buildDataDir(dir, n = 3) {
  const { ks } = keygen(dir);
  const ledger = new Ledger();
  const ids = [];
  for (let b = 0; b < n; b++) {
    for (let i = 0; i < 2; i++) {
      const { r, file } = appendToFile(dir, ks, `b${b}e${i}.json`, [], JSON.stringify({ b, i }), ledger.id);
      assert.strictEqual(r.status, 0, r.stderr);
      const e = readJson(file);
      ledger.append(e);
      ids.push(e.id);
    }
    ledger.seal();
  }
  const dataDir = path.join(dir, 'data');
  fs.mkdirSync(dataDir);
  const lines = ledger.blocks.map((blk) => JSON.stringify(blk)).join('\n') + '\n';
  fs.writeFileSync(path.join(dataDir, 'blocks.jsonl'), lines);
  return { dataDir, ledger, ids, ks };
}

test('verify: good data dir exits 0, corrupted blocks.jsonl exits 2, checkpoint detects truncation', () => {
  const dir = tmp();
  const { dataDir, ledger } = buildDataDir(dir);
  const ok = run(['verify', '--data-dir', dataDir]);
  assert.strictEqual(ok.status, 0, ok.stderr);
  assert.strictEqual(ok.json.valid, true);
  assert.strictEqual(ok.json.blocks, 4);
  assert.deepStrictEqual(ok.json.errors, []);

  // checkpoint roundtrip
  const cpFile = path.join(dir, 'cp.json');
  const cp = run(['checkpoint', '--data-dir', dataDir, '--out', cpFile]);
  assert.strictEqual(cp.status, 0, cp.stderr);
  assert.deepStrictEqual(cp.json, { ...ledger.checkpoint(), ledger: ledger.id });
  assert.deepStrictEqual(readJson(cpFile), { ...ledger.checkpoint(), ledger: ledger.id });
  assert.strictEqual(run(['verify', '--data-dir', dataDir, '--checkpoint', cpFile]).status, 0);

  // truncation: plain verify passes, pinned checkpoint fails
  const file = path.join(dataDir, 'blocks.jsonl');
  const original = fs.readFileSync(file, 'utf8');
  fs.writeFileSync(file, original.split('\n').slice(0, 3).join('\n') + '\n');
  assert.strictEqual(run(['verify', '--data-dir', dataDir]).status, 0);
  const t = run(['verify', '--data-dir', dataDir, '--checkpoint', cpFile]);
  assert.strictEqual(t.status, 2);
  assert.strictEqual(t.json.errors[0].code, 'CHECKPOINT_TRUNCATED');

  // hand-corrupt a payload in block 2
  const lines = original.trim().split('\n');
  const blk = JSON.parse(lines[2]);
  blk.entries[0].payload.data.b = 'tampered';
  lines[2] = JSON.stringify(blk);
  fs.writeFileSync(file, lines.join('\n') + '\n');
  const bad = run(['verify', '--data-dir', dataDir]);
  assert.strictEqual(bad.status, 2);
  assert.strictEqual(bad.json.valid, false);
  assert.ok(bad.json.errors.length > 0);
  assert.ok(bad.json.errors.some((e) => e.code === 'ENTRY_SIGNATURE'));

  // unparsable line is also exit 2, missing dir is exit 1
  lines[1] = '{"index": 1, broken';
  fs.writeFileSync(file, lines.join('\n') + '\n');
  const garbage = run(['verify', '--data-dir', dataDir]);
  assert.strictEqual(garbage.status, 2);
  assert.strictEqual(garbage.json.errors[0].code, 'PARSE');
  assert.strictEqual(run(['verify', '--data-dir', path.join(dir, 'nope')]).status, 1);
});

test('checkpoint --data-dir refuses an invalid chain', () => {
  const dir = tmp();
  const { dataDir } = buildDataDir(dir, 2);
  const file = path.join(dataDir, 'blocks.jsonl');
  const lines = fs.readFileSync(file, 'utf8').trim().split('\n');
  const blk = JSON.parse(lines[1]);
  blk.entries[0].type = 'evil';
  lines[1] = JSON.stringify(blk);
  fs.writeFileSync(file, lines.join('\n') + '\n');
  const r = run(['checkpoint', '--data-dir', dataDir]);
  assert.notStrictEqual(r.status, 0);
  assert.strictEqual(r.stdout, '');
});

test('verify-proof: unanchored without a checkpoint, anchored with one, wrong checkpoint and tampering exit 2', () => {
  const dir = tmp();
  const { ledger, ids } = buildDataDir(dir);
  const proof = ledger.proof(ids[ids.length - 1]); // last sealed block == head
  const pf = path.join(dir, 'proof.json');
  fs.writeFileSync(pf, JSON.stringify(proof));
  const ok = run(['verify-proof', '--proof', pf]);
  assert.strictEqual(ok.status, 0, ok.stderr);
  assert.strictEqual(ok.json.valid, true);
  assert.strictEqual(ok.json.anchored, false);
  assert.match(ok.json.note, /not anchored|anchored: false/i);
  assert.match(ok.stderr, /NOT anchored/);

  const cpFile = path.join(dir, 'cp.json');
  fs.writeFileSync(cpFile, JSON.stringify({ ...ledger.checkpoint(), ledger: ledger.id }));
  const anchored = run(['verify-proof', '--proof', pf, '--checkpoint', cpFile]);
  assert.strictEqual(anchored.status, 0, anchored.stderr);
  assert.strictEqual(anchored.json.anchored, true);
  assert.strictEqual(anchored.json.valid, true);

  // wrong checkpoint hash
  fs.writeFileSync(cpFile, JSON.stringify({ ...ledger.checkpoint(), ledger: ledger.id, hash: 'a'.repeat(64) }));
  const mm = run(['verify-proof', '--proof', pf, '--checkpoint', cpFile]);
  assert.strictEqual(mm.status, 2);
  assert.strictEqual(mm.json.anchored, false);
  assert.ok(mm.json.errors.some((e) => e.code === 'CHECKPOINT_HASH'));

  // proof for an older block than the checkpoint pins: valid but NOT anchored, exit 2
  const early = path.join(dir, 'early.json');
  fs.writeFileSync(early, JSON.stringify(ledger.proof(ids[0])));
  fs.writeFileSync(cpFile, JSON.stringify({ ...ledger.checkpoint(), ledger: ledger.id }));
  const older = run(['verify-proof', '--proof', early, '--checkpoint', cpFile]);
  assert.strictEqual(older.status, 2);
  assert.strictEqual(older.json.valid, true);
  assert.strictEqual(older.json.anchored, false);
  assert.match(older.stderr, /NOT ANCHORED/);

  // tampered entry hash
  fs.writeFileSync(pf, JSON.stringify({ ...proof, entryHash: 'b'.repeat(64) }));
  const bad = run(['verify-proof', '--proof', pf]);
  assert.strictEqual(bad.status, 2);
  assert.strictEqual(bad.json.valid, false);
});

test('verify-proof: forged proof (fake merkleRoot + real blockHash) is rejected against a real checkpoint', () => {
  const dir = tmp();
  const { ledger, ids } = buildDataDir(dir);
  const real = ledger.proof(ids[ids.length - 1]);
  const forged = { ...real, merkleRoot: 'c'.repeat(64), entryHash: 'd'.repeat(64), proof: [] };
  const pf = path.join(dir, 'forged.json');
  const cpFile = path.join(dir, 'cp.json');
  fs.writeFileSync(pf, JSON.stringify(forged));
  fs.writeFileSync(cpFile, JSON.stringify({ ...ledger.checkpoint(), ledger: ledger.id }));
  const r = run(['verify-proof', '--proof', pf, '--checkpoint', cpFile]);
  assert.strictEqual(r.status, 2, r.stdout);
  assert.strictEqual(r.json.anchored, false);
  assert.strictEqual(r.json.valid, false);
  assert.ok(r.json.errors.some((e) => e.code === 'PROOF_INVALID'));
  // and a self-consistent forgery for a fake block is "valid" without a checkpoint but never anchored with one
  const none = run(['verify-proof', '--proof', pf]);
  assert.strictEqual(none.status, 2);
});

test('append requires a ledger id: no --ledger with --out is a clear error; bad id rejected; nothing written', () => {
  const dir = tmp();
  const { ks } = keygen(dir);
  const f = path.join(dir, 'e.json');
  const none = run(['append', '--keystore', ks, '--type', 't', '--data', '{}', '--out', f]);
  assert.notStrictEqual(none.status, 0);
  assert.match(none.stderr, /ledger/i);
  const bad = run(['append', '--keystore', ks, '--type', 't', '--data', '{}', '--ledger', 'XYZ', '--out', f]);
  assert.notStrictEqual(bad.status, 0);
  assert.match(bad.stderr, /64/);
  assert.ok(!fs.existsSync(f));
});

test('F4: a ciphertext moved into another entry (different id/actor/type/ledger) fails to decrypt via the CLI', () => {
  const dir = tmp();
  const { ks } = keygen(dir);
  const keyFile = path.join(dir, 'key.hex');
  fs.writeFileSync(keyFile, randomBytes(32).toString('hex'));
  const { r, file } = appendToFile(dir, ks, 'orig.json', ['--encrypt-key-file', keyFile, '--key-id', 'k1'], '{"secret":"s3"}');
  assert.strictEqual(r.status, 0, r.stderr);
  const orig = readJson(file);
  assert.deepStrictEqual(run(['decrypt', '--entry', file, '--key-file', keyFile]).json, { secret: 's3' });

  const author = loadKeystore(ks, PASS);
  const mallory = generateKeyPair();
  const variants = {
    id: [{ id: randomUUID() }, author.privateKey],
    type: [{ type: 'other.type' }, author.privateKey],
    ledger: [{ ledger: 'b'.repeat(64) }, author.privateKey],
    actor: [{ actor: mallory.publicKey }, mallory.privateKey],
  };
  for (const [name, [patch, signer]] of Object.entries(variants)) {
    // a signer (even the genuine author) re-signs a perfectly valid entry around the copied ciphertext
    const { sig, ...rest } = orig; // eslint-disable-line no-unused-vars
    const moved = signEntry({ ...rest, ...patch }, signer);
    assert.ok(verifyEntry(moved), name);
    const mf = path.join(dir, `moved-${name}.json`);
    fs.writeFileSync(mf, JSON.stringify(moved));
    const d = run(['decrypt', '--entry', mf, '--key-file', keyFile]);
    assert.notStrictEqual(d.status, 0, name);
    assert.strictEqual(d.stdout, '', name);
    assert.match(d.stderr, /decryption failed/, `${name}: signature is valid, AAD must not match`);
  }
});

test('decrypt refuses an entry with a missing or invalid signature', () => {
  const dir = tmp();
  const { ks } = keygen(dir);
  const keyFile = path.join(dir, 'key.hex');
  fs.writeFileSync(keyFile, randomBytes(32).toString('hex'));
  const { file } = appendToFile(dir, ks, 'e.json', ['--encrypt-key-file', keyFile]);
  const e = readJson(file);
  const { sig, ...nosig } = e; // eslint-disable-line no-unused-vars
  const f1 = path.join(dir, 'nosig.json');
  fs.writeFileSync(f1, JSON.stringify(nosig));
  const r1 = run(['decrypt', '--entry', f1, '--key-file', keyFile]);
  assert.notStrictEqual(r1.status, 0);
  assert.match(r1.stderr, /signature/);
  assert.strictEqual(r1.stdout, '');
  // a bare envelope (no entry around it) cannot be decrypted either
  const f2 = path.join(dir, 'bare.json');
  fs.writeFileSync(f2, JSON.stringify(e.payload));
  assert.notStrictEqual(run(['decrypt', '--entry', f2, '--key-file', keyFile]).status, 0);
});

test('F11: --out refuses to overwrite without --force, and never follows symlinks (even with --force)', { skip: process.platform === 'win32' }, () => {
  const dir = tmp();
  const { ks } = keygen(dir);
  const base = ['append', '--keystore', ks, '--type', 't', '--data', '{}', '--ledger', LEDGER];

  const f = path.join(dir, 'e.json');
  assert.strictEqual(run([...base, '--out', f]).status, 0);
  assert.strictEqual(fs.statSync(f).mode & 0o777, 0o644);
  const before = fs.readFileSync(f, 'utf8');
  const again = run([...base, '--out', f]);
  assert.notStrictEqual(again.status, 0);
  assert.match(again.stderr, /overwrite/);
  assert.strictEqual(fs.readFileSync(f, 'utf8'), before);
  assert.strictEqual(run([...base, '--out', f, '--force']).status, 0);
  assert.notStrictEqual(fs.readFileSync(f, 'utf8'), before);

  // symlink to a victim file: refused with and without --force, victim untouched
  const victim = path.join(dir, 'victim.txt');
  fs.writeFileSync(victim, 'precious');
  const link = path.join(dir, 'link.json');
  fs.symlinkSync(victim, link);
  for (const extra of [[], ['--force']]) {
    const r = run([...base, '--out', link, ...extra]);
    assert.notStrictEqual(r.status, 0, extra.join(' '));
    assert.match(r.stderr, /symlink|overwrite/, extra.join(' '));
    assert.strictEqual(fs.readFileSync(victim, 'utf8'), 'precious');
  }
  // dangling symlink is refused too
  const dangling = path.join(dir, 'dangling.json');
  fs.symlinkSync(path.join(dir, 'does-not-exist'), dangling);
  assert.notStrictEqual(run([...base, '--out', dangling]).status, 0);
  assert.ok(!fs.existsSync(path.join(dir, 'does-not-exist')));

  // keygen: symlink and overwrite refusal, keystore mode 0600
  const klink = path.join(dir, 'klink.keystore');
  fs.symlinkSync(victim, klink);
  for (const extra of [[], ['--force']]) {
    const k = run(['keygen', '--out', klink, ...extra]);
    assert.notStrictEqual(k.status, 0, extra.join(' '));
    assert.strictEqual(fs.readFileSync(victim, 'utf8'), 'precious');
  }
  const ksFile = path.join(dir, 'k2.keystore');
  assert.strictEqual(run(['keygen', '--out', ksFile]).status, 0);
  assert.strictEqual(fs.statSync(ksFile).mode & 0o777, 0o600);
  assert.notStrictEqual(run(['keygen', '--out', ksFile]).status, 0);
  assert.strictEqual(run(['keygen', '--out', ksFile, '--force']).status, 0);
  assert.strictEqual(fs.statSync(ksFile).mode & 0o777, 0o600);

  // checkpoint --out
  const sub = path.join(dir, 'sub');
  fs.mkdirSync(sub);
  const { dataDir } = buildDataDir(sub);
  const cpf = path.join(dir, 'cp.json');
  assert.strictEqual(run(['checkpoint', '--data-dir', dataDir, '--out', cpf]).status, 0);
  assert.notStrictEqual(run(['checkpoint', '--data-dir', dataDir, '--out', cpf]).status, 0);
  assert.strictEqual(run(['checkpoint', '--data-dir', dataDir, '--out', cpf, '--force']).status, 0);
});

test('serve: refuses to start without an allowlist unless --open-registration; validates --allow', () => {
  const dir = tmp();
  const d = path.join(dir, 'd');
  const base = ['serve', '--data-dir', d, '--port', '0'];
  const env = { KRUGER_ADMIN_TOKEN: TOKEN };
  const none = run(base, env);
  assert.notStrictEqual(none.status, 0);
  assert.match(none.stderr, /allowlist/);
  assert.match(none.stderr, /--open-registration/);
  assert.ok(!fs.existsSync(d));
  for (const bad of ['xyz', 'A'.repeat(64), 'ab'.repeat(31), '0'.repeat(64), `01${'0'.repeat(62)}`]) {
    const r = run([...base, '--allow', bad], env);
    assert.notStrictEqual(r.status, 0, bad);
    assert.match(r.stderr, /allow|actor/i, bad);
    assert.ok(!fs.existsSync(d), bad);
  }
  assert.ok(isAcceptableActor(generateKeyPair().publicKey));
  const envBad = run(base, { ...env, KRUGER_ALLOWED_ACTORS: `${generateKeyPair().publicKey},nothex` });
  assert.notStrictEqual(envBad.status, 0);
  for (const flag of [['--rate-ip', '0'], ['--max-body-bytes', 'x'], ['--skew-ms', '-1'], ['--max-store-bytes', '1.5'], ['--rate-global', 'abc'], ['--rate-actor', '']]) {
    const r = run([...base, '--allow', generateKeyPair().publicKey, ...flag], env);
    assert.notStrictEqual(r.status, 0, flag.join(' '));
    assert.match(r.stderr, new RegExp(flag[0].slice(2)), flag.join(' '));
  }
});

test('unknown flags, unknown commands, positionals and missing options are errors', () => {
  const dir = tmp();
  for (const args of [
    ['keygen', '--out', path.join(dir, 'k'), '--bogus'],
    ['verify', '--data-dir', dir, '--nope', '1'],
    ['seal', '--server', 'http://127.0.0.1:1', '--token', 'abc'],
    ['serve', '--password', 'x'],
    ['frobnicate'],
    ['verify', 'positional'],
    ['keygen'],
    ['append', '--type', 't'],
  ]) {
    const r = run(args);
    assert.notStrictEqual(r.status, 0, args.join(' '));
    assert.ok(r.stderr.length > 0, args.join(' '));
  }
  const bogus = run(['keygen', '--out', path.join(dir, 'k2'), '--bogus']);
  assert.match(bogus.stderr, /bogus/);
  assert.ok(!fs.existsSync(path.join(dir, 'k2')));
});

test('--help works for every command and exits 0', () => {
  const top = run(['--help']);
  assert.strictEqual(top.status, 0);
  for (const c of ['keygen', 'append', 'serve', 'seal', 'verify', 'proof', 'verify-proof', 'checkpoint', 'decrypt', 'audit', 'entry', 'hash-entry', 'actor', 'init', 'status', 'backup']) {
    assert.match(top.stdout, new RegExp(`\\b${c}\\b`));
    const h = run([c, '--help']);
    assert.strictEqual(h.status, 0, c);
    assert.match(h.stdout, /Usage:/, c);
  }
});

test('serve refuses to start without a (long enough) admin token', () => {
  const dir = tmp();
  const args = ['serve', '--data-dir', path.join(dir, 'd'), '--port', '0'];
  const none = run(args);
  assert.notStrictEqual(none.status, 0);
  assert.match(none.stderr, /KRUGER_ADMIN_TOKEN/);
  const short = run(args, { KRUGER_ADMIN_TOKEN: 'short' });
  assert.notStrictEqual(short.status, 0);
  assert.match(short.stderr, /too short/);
  assert.ok(!short.stderr.includes('short\n') || /KRUGER_ADMIN_TOKEN/.test(short.stderr));
  assert.ok(!fs.existsSync(path.join(dir, 'd')), 'must not create the data dir before the token check passes');
  const tokenOnCli = run([...args, '--admin-token', 'x'.repeat(32)]);
  assert.notStrictEqual(tokenOnCli.status, 0);
});

test('seal without KRUGER_ADMIN_TOKEN fails before any network call', () => {
  const r = run(['seal', '--server', 'http://127.0.0.1:1']);
  assert.notStrictEqual(r.status, 0);
  assert.match(r.stderr, /KRUGER_ADMIN_TOKEN/);
});

// ---------------------------------------------------------------- end to end (needs src/service.js)
const SERVICE_PRESENT = fs.existsSync(path.join(__dirname, '..', 'src', 'service.js'));

test('end to end: serve + append --server + seal + proof + verify-proof + verify', { skip: SERVICE_PRESENT ? false : 'src/service.js does not exist yet' }, async () => {
  const dir = tmp();
  const dataDir = path.join(dir, 'data');
  const { ks, actor } = keygen(dir);
  // a first run needs `init` (serve refuses a missing data dir so a typo cannot start a fresh ledger)
  const init = run(['init', '--data-dir', dataDir]);
  assert.strictEqual(init.status, 0, init.stderr);
  // allowlist via KRUGER_ALLOWED_ACTORS (the env alternative to --allow)
  const server = spawn(process.execPath, [BIN, 'serve', '--data-dir', dataDir, '--port', '0', '--rate-ip', '1000', '--rate-actor', '1000', '--rate-global', '5000'], {
    env: childEnv({ KRUGER_ADMIN_TOKEN: TOKEN, KRUGER_ALLOWED_ACTORS: actor }),
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let stderr = '';
  server.stderr.on('data', (d) => { stderr += d; });
  const exited = new Promise((resolve) => server.on('exit', (code, sig) => resolve({ code, sig })));
  try {
    const started = await new Promise((resolve, reject) => {
      let buf = '';
      const timer = setTimeout(() => reject(new Error(`server did not start: ${stderr}`)), 15000);
      server.stdout.on('data', (d) => {
        buf += d;
        const nl = buf.indexOf('\n');
        if (nl !== -1) { clearTimeout(timer); try { resolve(JSON.parse(buf.slice(0, nl))); } catch (e) { reject(e); } }
      });
      exited.then((x) => { clearTimeout(timer); reject(new Error(`server exited early (${x.code}): ${stderr}`)); });
    });
    assert.strictEqual(started.host, '127.0.0.1');
    assert.strictEqual(started.allowedActors, 1);
    assert.strictEqual(started.openRegistration, false);
    assert.ok(started.port > 0);
    const url = started.url;

    // ledger id comes from GET /checkpoint when --ledger is not given
    const ap = run(['append', '--keystore', ks, '--type', 'e2e', '--data', '{"k":"v"}', '--server', url]);
    assert.strictEqual(ap.status, 0, ap.stderr);
    assert.strictEqual(ap.json.actor, actor);
    assert.match(ap.json.ledger, /^[0-9a-f]{64}$/);

    // a non-allowlisted actor is refused with 403
    const other = keygen(dir, 'other.keystore');
    const denied = run(['append', '--keystore', other.ks, '--type', 'e2e', '--data', '{}', '--server', url]);
    assert.notStrictEqual(denied.status, 0);
    assert.match(denied.stderr, /403/);
    const id = ap.json.id;

    const seal = run(['seal', '--server', url], { KRUGER_ADMIN_TOKEN: TOKEN });
    assert.strictEqual(seal.status, 0, seal.stderr);
    assert.strictEqual(seal.json.sealed, true);
    assert.strictEqual(seal.json.entryCount, 1);
    const again = run(['seal', '--server', url], { KRUGER_ADMIN_TOKEN: TOKEN });
    assert.strictEqual(again.status, 0, again.stderr);
    assert.strictEqual(again.json.sealed, false);
    const badSeal = run(['seal', '--server', url], { KRUGER_ADMIN_TOKEN: 'wrong-token-wrong-token' });
    assert.notStrictEqual(badSeal.status, 0);
    assert.match(badSeal.stderr, /401/);
    assert.ok(!badSeal.stderr.includes('wrong-token'));

    const pf = path.join(dir, 'proof.json');
    const pr = run(['proof', '--server', url, '--id', id, '--out', pf]);
    assert.strictEqual(pr.status, 0, pr.stderr);
    assert.strictEqual(run(['verify-proof', '--proof', pf]).status, 0);

    const cpFile = path.join(dir, 'cp.json');
    const cp = run(['checkpoint', '--server', url, '--out', cpFile]);
    assert.strictEqual(cp.status, 0, cp.stderr);
    assert.strictEqual(cp.json.ledger, ap.json.ledger);
    const vp = run(['verify-proof', '--proof', pf, '--checkpoint', cpFile]);
    assert.strictEqual(vp.status, 0, vp.stderr + vp.stdout);
    assert.strictEqual(vp.json.anchored, true);

    // clean shutdown on SIGTERM exits 0
    server.kill('SIGTERM');
    const x = await exited;
    assert.strictEqual(x.code, 0, stderr);

    // offline verification of what the server stored, pinned to the checkpoint
    const v = run(['verify', '--data-dir', dataDir, '--checkpoint', cpFile]);
    assert.strictEqual(v.status, 0, v.stderr + v.stdout);
  } finally {
    if (server.exitCode === null) server.kill('SIGKILL');
  }
});

// ================================================================ verification layer: coverage, audit, signed checkpoints
const http = require('node:http');
const fx = require('./fixtures');

function fixtureDir(blocks = 4) {
  const dir = tmp();
  const c = fx.makeChain({ blocks });
  const dataDir = fx.writeDataDir(path.join(dir, 'data'), c.ledger);
  const cpFile = (index, name = `cp${index}.json`, over = {}) => {
    const f = path.join(dir, name);
    fs.writeFileSync(f, JSON.stringify({ ...fx.cpAt(c.ledger, index), ...over }));
    return f;
  };
  const jf = (name, obj) => { const f = path.join(dir, name); fs.writeFileSync(f, JSON.stringify(obj)); return f; };
  return { dir, dataDir, cpFile, jf, ...c };
}

test('verify --checkpoint states coverage: partial warns about unprotected blocks, full does not, --require-head enforces it', () => {
  const f = fixtureDir(4);
  const part = run(['verify', '--data-dir', f.dataDir, '--checkpoint', f.cpFile(2)]);
  assert.strictEqual(part.status, 0, part.stderr);
  assert.strictEqual(part.json.valid, true); // existing fields keep their meaning
  assert.strictEqual(part.json.checkpointChecked, true);
  assert.strictEqual(part.json.checkpointIndex, 2);
  assert.strictEqual(part.json.headIndex, 4);
  assert.strictEqual(part.json.blocksAfterCheckpoint, 2);
  assert.strictEqual(part.json.coverage, 'partial');
  assert.match(part.json.summary, /2 block\(s\) after the checkpoint are not protected by it/);
  assert.match(part.stderr, /2 block\(s\) after the checkpoint are not protected by it/);
  assert.strictEqual(part.json.ledger, f.ledger.id);

  const strict = run(['verify', '--data-dir', f.dataDir, '--checkpoint', f.cpFile(2), '--require-head']);
  assert.strictEqual(strict.status, 2);
  assert.ok(strict.json.errors.some((e) => e.code === 'CHECKPOINT_NOT_HEAD'));
  assert.strictEqual(strict.json.valid, false);

  const full = run(['verify', '--data-dir', f.dataDir, '--checkpoint', f.cpFile(4), '--require-head']);
  assert.strictEqual(full.status, 0, full.stderr);
  assert.strictEqual(full.json.coverage, 'full');
  assert.strictEqual(full.json.blocksAfterCheckpoint, 0);
  assert.doesNotMatch(full.stderr, /not protected/);
});

test('verify without a checkpoint reports ledger and head and says only internal consistency was checked', () => {
  const f = fixtureDir(3);
  const r = run(['verify', '--data-dir', f.dataDir]);
  assert.strictEqual(r.status, 0);
  assert.strictEqual(r.json.ledger, f.ledger.id);
  assert.strictEqual(r.json.head.hash, f.ledger.head.hash);
  assert.strictEqual(r.json.coverage, 'none');
  assert.match(r.json.note, /only internal consistency/);
  assert.match(r.json.note, /truncation or wholesale replacement/i);
  assert.match(r.stderr, /no --checkpoint/);
  assert.strictEqual(run(['verify', '--data-dir', f.dataDir, '--require-head']).status, 2);
});

test('verify: checkpoint validation errors are specific (malformed, legacy, foreign ledger first, truncated wording)', () => {
  const f = fixtureDir(4);
  const mal = run(['verify', '--data-dir', f.dataDir, '--checkpoint', f.cpFile(2, 'mal.json', { hash: '00' })]);
  assert.strictEqual(mal.status, 2);
  assert.strictEqual(mal.json.errors[0].code, 'CHECKPOINT_MALFORMED');
  assert.ok(!mal.json.errors.some((e) => /rewrit/.test(e.message)));

  const legacyFile = f.jf('legacy.json', { index: 2, hash: f.ledger.blocks[2].hash, ts: f.ledger.blocks[2].ts });
  const legacy = run(['verify', '--data-dir', f.dataDir, '--checkpoint', legacyFile]);
  assert.strictEqual(legacy.status, 2);
  assert.strictEqual(legacy.json.errors[0].code, 'CHECKPOINT_LEGACY');
  const allowed = run(['verify', '--data-dir', f.dataDir, '--checkpoint', legacyFile, '--allow-legacy-checkpoint']);
  assert.strictEqual(allowed.status, 0, allowed.stderr);

  const other = fx.makeChain({ blocks: 4 });
  const foreign = f.jf('foreign.json', fx.cpAt(other.ledger, 4));
  const fr = run(['verify', '--data-dir', f.dataDir, '--checkpoint', foreign]);
  assert.strictEqual(fr.status, 2);
  assert.strictEqual(fr.json.errors[0].code, 'CHECKPOINT_LEDGER');
  assert.strictEqual(fr.json.errors[0].message, `this checkpoint belongs to a different ledger (${other.ledger.id}), not this chain (${f.ledger.id})`);
  assert.ok(!fr.json.errors.some((e) => e.code === 'CHECKPOINT_MISMATCH' || /rewrit/.test(e.message)));

  const file = path.join(f.dataDir, 'blocks.jsonl');
  fs.writeFileSync(file, fs.readFileSync(file, 'utf8').split('\n').slice(0, 4).join('\n') + '\n');
  const tr = run(['verify', '--data-dir', f.dataDir, '--checkpoint', f.cpFile(4)]);
  assert.strictEqual(tr.status, 2);
  assert.strictEqual(tr.json.errors[0].code, 'CHECKPOINT_TRUNCATED');
  assert.match(tr.json.errors[0].message, /chain has 4 blocks including genesis, checkpoint needs index 4/);
});

test('verify-proof without a checkpoint is loudly NOT anchored; --require-anchor makes it exit 2', () => {
  const f = fixtureDir(3);
  const pf = f.jf('p.json', f.ledger.proof(f.ids[0][0]));
  const r = run(['verify-proof', '--proof', pf]);
  assert.strictEqual(r.status, 0);
  assert.strictEqual(r.json.anchored, false);
  assert.match(r.json.note, /NOT anchored/);
  assert.match(r.stderr, /WARNING.*NOT anchored/);
  const strict = run(['verify-proof', '--proof', pf, '--require-anchor']);
  assert.strictEqual(strict.status, 2);
});

test('verify-proof --data-dir --checkpoint anchors an OLDER proof through the validated chain and reports coverage', () => {
  const f = fixtureDir(4);
  const older = f.jf('old.json', f.ledger.proof(f.ids[0][0])); // block 1
  const direct = run(['verify-proof', '--proof', older, '--checkpoint', f.cpFile(3)]);
  assert.strictEqual(direct.status, 2); // checkpoint alone cannot anchor it
  assert.match(direct.json.note, /--data-dir/);
  const viaChain = run(['verify-proof', '--proof', older, '--checkpoint', f.cpFile(3), '--data-dir', f.dataDir]);
  assert.strictEqual(viaChain.status, 0, viaChain.stderr + viaChain.stdout);
  assert.strictEqual(viaChain.json.anchored, true);
  assert.strictEqual(viaChain.json.anchoredThrough, 'chain');
  assert.strictEqual(viaChain.json.coverage, 'partial');
  assert.strictEqual(viaChain.json.blocksAfterCheckpoint, 1);
  // a proof from the block after the checkpoint is consistent but not protected
  const newer = f.jf('new.json', f.ledger.proof(f.ids[3][0]));
  const nr = run(['verify-proof', '--proof', newer, '--checkpoint', f.cpFile(3), '--data-dir', f.dataDir]);
  assert.strictEqual(nr.status, 2);
  assert.strictEqual(nr.json.valid, true);
  assert.strictEqual(nr.json.anchored, false);
  assert.match(nr.json.note, /after the checkpoint/);
  // a proof from a different chain
  const other = fx.makeChain({ blocks: 4 });
  const fp = run(['verify-proof', '--proof', f.jf('foreign.json', other.ledger.proof(other.ids[0][0])), '--checkpoint', f.cpFile(3), '--data-dir', f.dataDir]);
  assert.strictEqual(fp.status, 2);
  assert.ok(fp.json.errors.some((e) => e.code === 'PROOF_CHAIN_MISMATCH' && e.field === 'blockHash'));
  // chain/checkpoint failure: nothing is anchored
  const bad = run(['verify-proof', '--proof', older, '--checkpoint', f.cpFile(3, 'bad.json', { hash: 'f'.repeat(64) }), '--data-dir', f.dataDir]);
  assert.strictEqual(bad.status, 2);
  assert.strictEqual(bad.json.anchored, false);
  // --data-dir needs a checkpoint
  assert.strictEqual(run(['verify-proof', '--proof', older, '--data-dir', f.dataDir]).status, 1);
});

test('verify-proof names the field that is wrong', () => {
  const f = fixtureDir(3);
  const p = f.ledger.proof(f.ids[1][0]);
  const cases = [['merkleRoot', { merkleRoot: 'c'.repeat(64) }], ['blockHash', { blockHash: 'd'.repeat(64) }], ['header.index', { header: { ...p.header, index: 0 } }]];
  for (const [field, over] of cases) {
    const r = run(['verify-proof', '--proof', f.jf('x.json', { ...p, ...over })]);
    assert.strictEqual(r.status, 2, field);
    assert.ok(r.json.errors.some((e) => e.field === field), `${field}: ${JSON.stringify(r.json.errors)}`);
    assert.match(r.stderr, new RegExp(field.replace('.', '\\.')));
    assert.ok(r.json.errors.some((e) => e.code === 'PROOF_INVALID'));
  }
});

test('audit CLI: exit 0 AUTHENTIC, 3 partial / no checkpoint, 2 on failure; --json; plain-language sections', () => {
  const f = fixtureDir(4);
  const entryFile = f.jf('entry.json', f.entries[0]);
  const proofFile = f.jf('proof.json', f.ledger.proof(f.ids[0][0]));
  const ok = run(['audit', '--data-dir', f.dataDir, '--checkpoint', f.cpFile(4), '--proof', proofFile, '--entry', entryFile]);
  assert.strictEqual(ok.status, 0, ok.stdout + ok.stderr);
  assert.match(ok.stdout, /VERDICT: AUTHENTIC/);
  for (const h of ['Chain integrity', 'Ledger identity', 'Checkpoint coverage', 'Truncation', 'Proof anchoring through the chain', 'Entry authorship', 'Decryption']) assert.match(ok.stdout, new RegExp(h), h);
  const j = run(['audit', '--data-dir', f.dataDir, '--checkpoint', f.cpFile(4), '--json']);
  assert.strictEqual(j.json.verdict, 'AUTHENTIC');
  assert.strictEqual(j.json.exitCode, 0);

  const partial = run(['audit', '--data-dir', f.dataDir, '--checkpoint', f.cpFile(2)]);
  assert.strictEqual(partial.status, 3);
  assert.match(partial.stdout, /2 block\(s\) after the checkpoint are not protected by it/);
  assert.strictEqual(run(['audit', '--data-dir', f.dataDir, '--checkpoint', f.cpFile(2), '--require-head']).status, 2);

  const none = run(['audit', '--data-dir', f.dataDir]);
  assert.strictEqual(none.status, 3);
  assert.match(none.stdout, /INCONCLUSIVE/);
  assert.doesNotMatch(none.stdout, /VERDICT: AUTHENTIC/);

  const file = path.join(f.dataDir, 'blocks.jsonl');
  const orig = fs.readFileSync(file, 'utf8');
  fs.writeFileSync(file, orig.split('\n').slice(0, 4).join('\n') + '\n');
  const trunc = run(['audit', '--data-dir', f.dataDir, '--checkpoint', f.cpFile(4)]);
  assert.strictEqual(trunc.status, 2);
  assert.match(trunc.stdout, /NOT AUTHENTIC/);
  fs.writeFileSync(file, orig);
  const foreign = run(['audit', '--data-dir', f.dataDir, '--checkpoint', f.jf('fc.json', fx.cpAt(fx.makeChain({ blocks: 4 }).ledger, 4)), '--json']);
  assert.strictEqual(foreign.status, 2);
  assert.match(foreign.json.sections.find((s) => s.id === 'identity').text, /different ledger/);
  assert.strictEqual(run(['audit', '--data-dir', f.dataDir, '--key-file', f.jf('k', {})]).status, 1);
});

test('signed checkpoints: checkpoint --keystore signs; verify/audit --checkpoint-signer accept, reject unsigned/wrong/tampered', () => {
  const f = fixtureDir(3);
  const { ks, actor } = keygen(f.dir);
  const signedFile = path.join(f.dir, 'signed.json');
  const cp = run(['checkpoint', '--data-dir', f.dataDir, '--keystore', ks, '--out', signedFile]);
  assert.strictEqual(cp.status, 0, cp.stderr);
  assert.strictEqual(cp.json.signer, actor);
  assert.match(cp.json.sig, /^[A-Za-z0-9_-]{86}$/);
  assert.deepStrictEqual(readJson(signedFile), cp.json);
  const ok = run(['verify', '--data-dir', f.dataDir, '--checkpoint', signedFile, '--checkpoint-signer', actor, '--require-head']);
  assert.strictEqual(ok.status, 0, ok.stderr);
  assert.strictEqual(ok.json.checkpointSignature.ok, true);
  assert.strictEqual(run(['audit', '--data-dir', f.dataDir, '--checkpoint', signedFile, '--checkpoint-signer', actor]).status, 0);
  // unsigned checkpoint when a signature is required
  const unsigned = run(['verify', '--data-dir', f.dataDir, '--checkpoint', f.cpFile(3), '--checkpoint-signer', actor]);
  assert.strictEqual(unsigned.status, 2);
  assert.strictEqual(unsigned.json.errors[0].code, 'CHECKPOINT_UNSIGNED');
  // another signer expected
  const wrong = run(['verify', '--data-dir', f.dataDir, '--checkpoint', signedFile, '--checkpoint-signer', generateKeyPair().publicKey]);
  assert.strictEqual(wrong.status, 2);
  assert.strictEqual(wrong.json.errors[0].code, 'CHECKPOINT_SIGNER');
  // tampered ts
  const tampered = f.jf('t.json', { ...cp.json, ts: '2001-01-01T00:00:00.000Z' });
  const tr = run(['audit', '--data-dir', f.dataDir, '--checkpoint', tampered, '--checkpoint-signer', actor]);
  assert.strictEqual(tr.status, 2);
  assert.strictEqual(run(['verify-proof', '--proof', f.jf('p.json', f.ledger.proof(f.ids[2][0])), '--checkpoint', tampered, '--checkpoint-signer', actor]).status, 2);
  assert.strictEqual(run(['verify', '--data-dir', f.dataDir, '--checkpoint-signer', actor]).status, 1); // needs --checkpoint
});

test('entry extracts an entry and prints its entryHash; hash-entry recomputes it; both match the proof', () => {
  const f = fixtureDir(3);
  const id = f.ids[1][1];
  const outFile = path.join(f.dir, 'got.json');
  const e = run(['entry', '--data-dir', f.dataDir, '--id', id, '--out', outFile]);
  assert.strictEqual(e.status, 0, e.stderr);
  const proof = f.ledger.proof(id);
  assert.strictEqual(e.json.entryHash, proof.entryHash);
  assert.strictEqual(e.json.blockIndex, 2);
  assert.strictEqual(e.json.chainValid, true);
  assert.deepStrictEqual(readJson(outFile), f.entries.find((x) => x.id === id));
  const h = run(['hash-entry', '--entry', outFile]);
  assert.strictEqual(h.status, 0);
  assert.strictEqual(h.json.entryHash, proof.entryHash);
  assert.strictEqual(h.json.signatureValid, true);
  const inline = run(['entry', '--data-dir', f.dataDir, '--id', id]);
  assert.deepStrictEqual(inline.json.entry, readJson(outFile));
  assert.strictEqual(run(['entry', '--data-dir', f.dataDir, '--id', 'nope']).status, 1);
  const tampered = f.jf('tam.json', { ...readJson(outFile), type: 'evil' });
  assert.strictEqual(run(['hash-entry', '--entry', tampered]).json.signatureValid, false);
});

// ---------------------------------------------------------------- operator commands

test('actor prints the public id WITHOUT a passphrase', () => {
  const dir = tmp();
  const { ks, actor } = keygen(dir);
  const r = run(['actor', '--keystore', ks], { KRUGER_PASSPHRASE: '' });
  assert.strictEqual(r.status, 0, r.stderr);
  assert.strictEqual(r.json.actor, actor);
  assert.match(r.json.note, /no passphrase/);
  assert.strictEqual(run(['actor', '--keystore', path.join(dir, 'missing')]).status, 1);
  fs.writeFileSync(path.join(dir, 'junk'), '{"v":1}');
  assert.strictEqual(run(['actor', '--keystore', path.join(dir, 'junk')]).status, 1);
});

test('init creates a ledger and prints its id; refuses to re-initialise; serve refuses a missing or empty data dir without --init', () => {
  const dir = tmp();
  const d = path.join(dir, 'data');
  const env = { KRUGER_ADMIN_TOKEN: TOKEN };
  const allow = ['--allow', generateKeyPair().publicKey];
  const missing = run(['serve', '--data-dir', d, '--port', '0', ...allow], env);
  assert.strictEqual(missing.status, 1);
  assert.match(missing.stderr, new RegExp(`no ledger found in ${d.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}; run \`kruger init --data-dir .*\` or pass --init to create one`));
  assert.ok(!fs.existsSync(d), 'a refused serve must not create the directory');
  fs.mkdirSync(d, { mode: 0o700 });
  const empty = run(['serve', '--data-dir', d, '--port', '0', ...allow], env);
  assert.strictEqual(empty.status, 1);
  assert.match(empty.stderr, /no ledger found/);
  assert.deepStrictEqual(fs.readdirSync(d), [], 'a refused serve must leave the directory untouched (no lock, no genesis)');
  const init = run(['init', '--data-dir', d]);
  assert.strictEqual(init.status, 0, init.stderr);
  assert.match(init.json.ledger, /^[0-9a-f]{64}$/);
  const v = run(['verify', '--data-dir', d]);
  assert.strictEqual(v.json.ledger, init.json.ledger);
  assert.strictEqual(v.json.blocks, 1);
  const again = run(['init', '--data-dir', d]);
  assert.strictEqual(again.status, 1);
  assert.match(again.stderr, /already holds a ledger/);
  assert.strictEqual(run(['verify', '--data-dir', d]).json.ledger, init.json.ledger);
});

test('serve --init creates a ledger on first run and reports it; a later start without --init reuses it', { skip: SERVICE_PRESENT ? false : 'no service' }, async () => {
  const dir = tmp();
  const d = path.join(dir, 'data');
  const start = async (extra) => {
    const child = spawn(process.execPath, [BIN, 'serve', '--data-dir', d, '--port', '0', '--allow', generateKeyPair().publicKey, ...extra], { env: childEnv({ KRUGER_ADMIN_TOKEN: TOKEN }), stdio: ['ignore', 'pipe', 'pipe'] });
    let err = '';
    child.stderr.on('data', (x) => { err += x; });
    const line = await new Promise((resolve, reject) => {
      let buf = '';
      const t = setTimeout(() => reject(new Error(`no start: ${err}`)), 15000);
      child.stdout.on('data', (x) => { buf += x; const nl = buf.indexOf('\n'); if (nl !== -1) { clearTimeout(t); resolve(JSON.parse(buf.slice(0, nl))); } });
      child.on('exit', (c) => { clearTimeout(t); reject(new Error(`exit ${c}: ${err}`)); });
    });
    const stop = async () => { child.kill('SIGTERM'); await new Promise((r) => { if (child.exitCode !== null) r(); else child.on('exit', r); }); };
    return { line, stop };
  };
  const first = await start(['--init']);
  assert.strictEqual(first.line.created, true);
  assert.match(first.line.ledger, /^[0-9a-f]{64}$/);
  await first.stop();
  const second = await start([]);
  assert.strictEqual(second.line.created, false);
  assert.strictEqual(second.line.ledger, first.line.ledger);
  await second.stop();
});

/** Fake ledger server. `script(entryNumber, entry)` returns { status, headers?, body? } for each POST /entries (1-based call count). */
function fakeServer(script, { ledger = 'b'.repeat(64) } = {}) {
  const log = { posts: [], gets: [] };
  const srv = http.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => {
      const send = (status, obj, headers = {}) => { res.writeHead(status, { 'content-type': 'application/json', ...headers }); res.end(JSON.stringify(obj)); };
      log.gets.push(`${req.method} ${req.url}`);
      if (req.method === 'GET' && req.url === '/checkpoint') return send(200, { index: 0, hash: ledger, ts: new Date().toISOString(), ledger });
      if (req.method === 'GET' && req.url === '/health') return send(200, { status: 'ok', ledger, allowlist: true });
      if (req.method === 'POST' && req.url === '/entries') {
        const entry = JSON.parse(body);
        log.posts.push(entry);
        const r = script(log.posts.length, entry);
        return send(r.status, r.body || { error: { code: 'x', message: 'x' } }, r.headers);
      }
      return send(404, { error: { code: 'not_found', message: 'no' } });
    });
  });
  return new Promise((resolve) => srv.listen(0, '127.0.0.1', () => resolve({ url: `http://127.0.0.1:${srv.address().port}`, log, close: () => new Promise((r) => { srv.closeAllConnections(); srv.close(r); }), ledger })));
}

const runAsync = (args, env = {}) => new Promise((resolve) => {
  const c = spawn(process.execPath, [BIN, ...args], { env: childEnv(env), stdio: ['ignore', 'pipe', 'pipe'] });
  let stdout = ''; let stderr = '';
  c.stdout.on('data', (d) => { stdout += d; });
  c.stderr.on('data', (d) => { stderr += d; });
  c.on('close', (status) => { let json; try { json = JSON.parse(stdout); } catch { json = undefined; } resolve({ status, stdout, stderr, json }); });
});

test('append --server together with --out keeps the exact signed entry that was posted', async () => {
  const dir = tmp();
  const { ks } = keygen(dir);
  const fake = await fakeServer(() => ({ status: 201, body: { accepted: true } }));
  try {
    const outFile = path.join(dir, 'kept.json');
    const r = await runAsync(['append', '--keystore', ks, '--type', 'bill', '--data', '{"cents":5}', '--server', fake.url, '--out', outFile]);
    assert.strictEqual(r.status, 0, r.stderr);
    assert.strictEqual(r.json.out, outFile);
    const kept = readJson(outFile);
    assert.deepStrictEqual(kept, fake.log.posts[0]);
    assert.strictEqual(r.json.entryHash, run(['hash-entry', '--entry', outFile]).json.entryHash);
    assert.ok(verifyEntry(kept));
    // refuses to clobber, and then posts nothing
    const again = await runAsync(['append', '--keystore', ks, '--type', 'bill', '--data', '{}', '--server', fake.url, '--out', outFile]);
    assert.notStrictEqual(again.status, 0);
    assert.strictEqual(fake.log.posts.length, 1);
  } finally { await fake.close(); }
});

test('append --server 429 message shows the Retry-After seconds', async () => {
  const dir = tmp();
  const { ks } = keygen(dir);
  const fake = await fakeServer(() => ({ status: 429, headers: { 'retry-after': '42' }, body: { error: { code: 'rate_limited', message: 'actor rate limit exceeded' } } }));
  try {
    const r = await runAsync(['append', '--keystore', ks, '--type', 't', '--data', '{}', '--server', fake.url]);
    assert.strictEqual(r.status, 1);
    assert.match(r.stderr, /429/);
    assert.match(r.stderr, /Retry-After: 42 s/);
  } finally { await fake.close(); }
});

test('append --batch: one unlock, signs and posts in order, retries 429 honouring Retry-After, reports accepted/failed lines', { timeout: 60000 }, async () => {
  const dir = tmp();
  const { ks } = keygen(dir);
  // call 2 is rate limited once (Retry-After 1) then accepted; the entry of line 4 is rejected with 400; everything else is accepted
  let calls = 0;
  const seenIds = [];
  const fake = await fakeServer((n, entry) => {
    calls++;
    seenIds.push(entry.id);
    if (calls === 2) return { status: 429, headers: { 'retry-after': '1' }, body: { error: { code: 'rate_limited', message: 'actor rate limit exceeded' } } };
    if (entry.type === 'bad') return { status: 400, body: { error: { code: 'ENTRY_TS_SKEW', message: 'ts outside allowed clock skew' } } };
    return { status: 201, body: { accepted: true } };
  });
  try {
    const batch = path.join(dir, 'b.jsonl');
    fs.writeFileSync(batch, [
      JSON.stringify({ type: 'a', data: { i: 1 } }),
      JSON.stringify({ type: 'a', data: { i: 2 } }),
      '',
      JSON.stringify({ type: 'bad', data: { i: 3 } }),
      JSON.stringify({ type: 'a', data: { i: 4 } }),
    ].join('\n') + '\n');
    const keep = path.join(dir, 'signed.jsonl');
    const t0 = Date.now();
    const r = await runAsync(['append', '--keystore', ks, '--batch', batch, '--server', fake.url, '--out', keep]);
    assert.strictEqual(r.status, 1, r.stderr); // one line failed
    assert.ok(Date.now() - t0 >= 1000, 'the 429 must be waited out');
    assert.match(r.stderr, /Retry-After 1 s/);
    assert.deepStrictEqual(r.json.batch, { lines: 4, accepted: 3, failed: 1, notAttempted: 0 });
    assert.deepStrictEqual(r.json.accepted.map((a) => a.line), [1, 2, 5]);
    assert.deepStrictEqual(r.json.failed.map((x) => x.line), [4]);
    assert.strictEqual(r.json.failed[0].status, 400);
    assert.match(r.json.failed[0].error, /ENTRY_TS_SKEW/);
    assert.strictEqual(r.json.ids.length, 3);
    assert.match(r.stderr, /accepted lines: 1, 2, 5/);
    // the 429'd entry was retried unchanged (same id twice), and every entry is signed by the one keystore
    assert.strictEqual(seenIds[1], seenIds[2]);
    const signedLines = fs.readFileSync(keep, 'utf8').trim().split('\n').map((l) => JSON.parse(l));
    assert.strictEqual(signedLines.length, 4);
    assert.ok(signedLines.every((e) => verifyEntry(e) && e.ledger === fake.ledger));
    assert.deepStrictEqual(signedLines.map((e) => e.id).slice(0, 2), r.json.ids.slice(0, 2));
    assert.deepStrictEqual(signedLines[1].payload.data, { i: 2 });
  } finally { await fake.close(); }
});

test('append --batch: an invalid line sends nothing; a dead server stops cleanly and lists what was not attempted; offline needs --ledger and --out', { timeout: 60000 }, async () => {
  const dir = tmp();
  const { ks } = keygen(dir);
  const fake = await fakeServer(() => ({ status: 201, body: {} }));
  try {
    const bad = path.join(dir, 'bad.jsonl');
    fs.writeFileSync(bad, `${JSON.stringify({ type: 'a', data: 1 })}\nnot json\n${JSON.stringify({ type: '', data: 1 })}\n${JSON.stringify({ type: 'a' })}\n`);
    const r = await runAsync(['append', '--keystore', ks, '--batch', bad, '--server', fake.url]);
    assert.strictEqual(r.status, 1);
    assert.deepStrictEqual(r.json.failed.map((f) => f.line), [2, 3, 4]);
    assert.strictEqual(fake.log.posts.length, 0);
    assert.match(r.stderr, /nothing was signed or sent/);
    // type/data cannot be combined with --batch
    assert.strictEqual((await runAsync(['append', '--keystore', ks, '--batch', bad, '--type', 'x', '--server', fake.url])).status, 1);
    // authentication refused on line 1: stop, do not hammer the server with the other lines
    const fake403 = await fakeServer(() => ({ status: 403, body: { error: { code: 'actor_not_allowed', message: 'actor is not allowed' } } }));
    try {
      const ok = path.join(dir, 'ok.jsonl');
      fs.writeFileSync(ok, [1, 2, 3].map((i) => JSON.stringify({ type: 'a', data: i })).join('\n'));
      const r2 = await runAsync(['append', '--keystore', ks, '--batch', ok, '--server', fake403.url]);
      assert.strictEqual(r2.status, 1);
      assert.strictEqual(fake403.log.posts.length, 1);
      assert.deepStrictEqual(r2.json.notAttempted, [2, 3]);
      assert.deepStrictEqual(r2.json.batch, { lines: 3, accepted: 0, failed: 1, notAttempted: 2 });
      // offline signing
      const off = path.join(dir, 'off.jsonl');
      assert.strictEqual((await runAsync(['append', '--keystore', ks, '--batch', ok])).status, 1);
      const o = await runAsync(['append', '--keystore', ks, '--batch', ok, '--ledger', 'c'.repeat(64), '--out', off]);
      assert.strictEqual(o.status, 0, o.stderr);
      assert.strictEqual(o.json.batch.accepted, 3);
      assert.strictEqual(fs.readFileSync(off, 'utf8').trim().split('\n').length, 3);
    } finally { await fake403.close(); }
  } finally { await fake.close(); }
});

test('status --data-dir reports head, ledger, pending, disk and consistency; --server reports health and exits 2 when degraded', async () => {
  const f = fixtureDir(3);
  fs.writeFileSync(path.join(f.dataDir, 'pending.wal'), `${JSON.stringify(fx.signed(f.ledger, f.kp))}\n`);
  const r = run(['status', '--data-dir', f.dataDir]);
  assert.strictEqual(r.status, 0, r.stderr);
  assert.strictEqual(r.json.health, 'ok');
  assert.strictEqual(r.json.consistent, true);
  assert.strictEqual(r.json.ledger, f.ledger.id);
  assert.strictEqual(r.json.headIndex, 3);
  assert.strictEqual(r.json.pending, 1);
  assert.ok(r.json.diskBytes > 0);
  assert.strictEqual(r.json.allowlist, null);
  const file = path.join(f.dataDir, 'blocks.jsonl');
  fs.writeFileSync(file, fs.readFileSync(file, 'utf8').replace('"b":1', '"b":9'));
  const bad = run(['status', '--data-dir', f.dataDir]);
  assert.strictEqual(bad.status, 2);
  assert.strictEqual(bad.json.consistent, false);
  assert.strictEqual(run(['status']).status, 1);
  assert.strictEqual(run(['status', '--data-dir', f.dataDir, '--server', 'http://127.0.0.1:1']).status, 1);

  const fake = await fakeServer(() => ({ status: 201 }));
  try {
    const s = await runAsync(['status', '--server', fake.url]);
    assert.strictEqual(s.status, 0, s.stderr);
    assert.strictEqual(s.json.health, 'ok');
    assert.strictEqual(s.json.ledger, fake.ledger);
    assert.strictEqual(s.json.headIndex, 0);
    assert.strictEqual(s.json.allowlist, true);
  } finally { await fake.close(); }
  const unreachable = await runAsync(['status', '--server', 'http://127.0.0.1:1']);
  assert.strictEqual(unreachable.status, 1);
  assert.match(unreachable.stderr, /could not reach the server/);
});

test('backup CLI: creates, verifies, refuses a non-empty destination, and verify exits 2 on tampering', () => {
  const f = fixtureDir(3);
  const out = path.join(f.dir, 'bk');
  fs.writeFileSync(path.join(f.dataDir, 'lock'), JSON.stringify({ pid: process.pid, nonce: 'x', host: 'h', startedAt: 'now' }));
  const r = run(['backup', '--data-dir', f.dataDir, '--out', out]);
  assert.strictEqual(r.status, 0, r.stderr);
  assert.strictEqual(r.json.head.hash, f.ledger.head.hash);
  assert.ok(!fs.existsSync(path.join(out, 'lock')));
  assert.strictEqual(run(['verify', '--data-dir', out, '--checkpoint', f.cpFile(3), '--require-head']).status, 0);
  const v = run(['backup', '--verify', out]);
  assert.strictEqual(v.status, 0, v.stderr);
  assert.strictEqual(v.json.ok, true);
  const again = run(['backup', '--data-dir', f.dataDir, '--out', out]);
  assert.strictEqual(again.status, 1);
  assert.match(again.stderr, /not empty/);
  fs.appendFileSync(path.join(out, 'blocks.jsonl'), '\n');
  const bad = run(['backup', '--verify', out]);
  assert.strictEqual(bad.status, 2);
  assert.ok(bad.json.errors.length > 0);
  assert.strictEqual(run(['backup', '--data-dir', f.dataDir]).status, 1);
});
