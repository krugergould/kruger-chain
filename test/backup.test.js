'use strict';
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const { spawn } = require('node:child_process');
const { openService } = require('../src/service');
const { generateKeyPair } = require('../src/crypto');
const backup = require('../src/backup');
const { tmp, rm, signed, makeChain, writeDataDir } = require('./fixtures');

const BIN = path.join(__dirname, '..', 'bin', 'kruger.js');
const TOKEN = 'backup-test-admin-token-0123456789';
const kp = generateKeyPair();
const open = (dir, extra = {}) => openService({ dataDir: dir, config: { adminToken: TOKEN, allowedActors: [kp.publicKey], log: () => {}, rateLimit: { perIp: 1e6, perActor: 1e6, global: 1e6 }, ...extra } });
const listen = (svc) => new Promise((resolve) => svc.server.listen(0, '127.0.0.1', () => resolve(`http://127.0.0.1:${svc.server.address().port}`)));
const post = (url, entry) => fetch(`${url}/entries`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(entry) });

/** Copies a backup into a fresh data dir the way the docs say (everything but MANIFEST.json) and opens it as a service. */
function restore(backupDir, dest) {
  fs.mkdirSync(dest, { mode: 0o700 });
  for (const f of fs.readdirSync(backupDir)) if (f !== backup.MANIFEST) fs.copyFileSync(path.join(backupDir, f), path.join(dest, f));
  return open(dest);
}

test('createBackup copies only complete lines, never the lock or temp files, writes a manifest, and verifies', () => {
  const dir = tmp();
  try {
    const { ledger } = makeChain({ blocks: 3 });
    const data = writeDataDir(path.join(dir, 'data'), ledger);
    const wal = signed(ledger, kp);
    fs.writeFileSync(path.join(data, 'pending.wal'), `${JSON.stringify(wal)}\n{"id":"torn-half-written`);
    fs.appendFileSync(path.join(data, 'blocks.jsonl'), '{"index":4,"half');
    fs.writeFileSync(path.join(data, 'lock'), JSON.stringify({ pid: process.pid }));
    fs.writeFileSync(path.join(data, '.lock-tmp-1-abc'), 'x');
    fs.writeFileSync(path.join(data, 'lock.reclaim'), 'x');
    const out = path.join(dir, 'bk');
    const r = backup.createBackup({ dataDir: data, outDir: out });
    assert.strictEqual(r.chainValid, true);
    assert.deepStrictEqual(fs.readdirSync(out).sort(), ['MANIFEST.json', 'blocks.jsonl', 'pending.wal']);
    assert.ok(fs.readFileSync(path.join(out, 'blocks.jsonl'), 'utf8').endsWith('}\n'));
    assert.strictEqual(fs.readFileSync(path.join(out, 'pending.wal'), 'utf8'), `${JSON.stringify(wal)}\n`);
    const m = JSON.parse(fs.readFileSync(path.join(out, 'MANIFEST.json'), 'utf8'));
    assert.strictEqual(m.head.index, 3);
    assert.strictEqual(m.checkpoint.hash, ledger.head.hash);
    assert.strictEqual(m.checkpoint.ledger, ledger.id);
    assert.match(m.files['blocks.jsonl'].sha256, /^[0-9a-f]{64}$/);
    if (process.platform !== 'win32') {
      assert.strictEqual(fs.statSync(out).mode & 0o777, 0o700);
      for (const f of fs.readdirSync(out)) assert.strictEqual(fs.statSync(path.join(out, f)).mode & 0o777, 0o600, f);
    }
    assert.strictEqual(backup.verifyBackup(out).ok, true);
    // the source was not touched
    assert.ok(fs.readFileSync(path.join(data, 'blocks.jsonl'), 'utf8').endsWith('{"index":4,"half'));
  } finally { rm(dir); }
});

test('createBackup refuses a non-empty destination, the data dir itself and a missing ledger', () => {
  const dir = tmp();
  try {
    const data = writeDataDir(path.join(dir, 'data'), makeChain({ blocks: 1 }).ledger);
    const full = path.join(dir, 'full');
    fs.mkdirSync(full);
    fs.writeFileSync(path.join(full, 'keep.txt'), 'precious');
    assert.throws(() => backup.createBackup({ dataDir: data, outDir: full }), (e) => e.code === 'DEST_NOT_EMPTY');
    assert.strictEqual(fs.readFileSync(path.join(full, 'keep.txt'), 'utf8'), 'precious');
    assert.throws(() => backup.createBackup({ dataDir: data, outDir: path.join(data, 'inside') }), /itself/);
    assert.throws(() => backup.createBackup({ dataDir: path.join(dir, 'nope'), outDir: path.join(dir, 'o') }), (e) => e.code === 'NO_LEDGER');
    const empty = path.join(dir, 'empty');
    fs.mkdirSync(empty);
    assert.strictEqual(backup.createBackup({ dataDir: data, outDir: empty }).chainValid, true); // an empty directory is fine
  } finally { rm(dir); }
});

test('verifyBackup catches modified files, torn files, extra lock files and a corrupt chain', () => {
  const dir = tmp();
  try {
    const data = writeDataDir(path.join(dir, 'data'), makeChain({ blocks: 3 }).ledger);
    const out = path.join(dir, 'bk');
    backup.createBackup({ dataDir: data, outDir: out });
    assert.strictEqual(backup.verifyBackup(out).ok, true);
    const bf = path.join(out, 'blocks.jsonl');
    const orig = fs.readFileSync(bf, 'utf8');
    // flip one byte inside a payload
    fs.writeFileSync(bf, orig.replace('"b":1', '"b":9'));
    const r1 = backup.verifyBackup(out);
    assert.strictEqual(r1.ok, false);
    assert.ok(r1.errors.some((e) => e.code === 'FILE_HASH'));
    assert.ok(r1.errors.some((e) => e.code === 'MERKLE_ROOT' || e.code === 'ENTRY_SIGNATURE'));
    fs.writeFileSync(bf, orig);
    assert.strictEqual(backup.verifyBackup(out).ok, true);
    fs.writeFileSync(path.join(out, 'lock'), '1');
    assert.ok(backup.verifyBackup(out).errors.some((e) => e.code === 'UNEXPECTED_FILE'));
    fs.unlinkSync(path.join(out, 'lock'));
    fs.unlinkSync(path.join(out, 'MANIFEST.json'));
    assert.strictEqual(backup.verifyBackup(out).errors[0].code, 'MANIFEST_MISSING');
  } finally { rm(dir); }
});

test('backup while a server is appending in this process: every acknowledged entry survives, restore starts and verifies', async () => {
  const dir = tmp();
  const data = path.join(dir, 'data');
  const svc = open(data);
  const url = await listen(svc);
  try {
    const acked = [];
    const backups = [];
    for (let round = 0; round < 12; round++) {
      // fire a burst of appends without awaiting them, seal in the middle, and take the backup while they are in flight
      const burst = [];
      for (let i = 0; i < 5; i++) {
        const e = signed(svc.ledger, kp);
        burst.push(post(url, e).then((r) => { if (r.status === 201 || r.status === 200) acked.push(e.id); return r; }));
      }
      if (round % 2 === 0) svc.seal();
      const before = acked.slice(); // acknowledged BEFORE this backup started
      const out = path.join(dir, `bk${round}`);
      const r = backup.createBackup({ dataDir: data, outDir: out });
      assert.strictEqual(r.chainValid, true, `round ${round}`);
      backups.push({ out, before });
      await Promise.all(burst);
      if (round % 3 === 0) svc.seal();
    }
    assert.ok(acked.length >= 50, `only ${acked.length} appends acknowledged`);
    for (const { out, before } of backups) {
      assert.strictEqual(backup.verifyBackup(out).ok, true, out);
      const restored = restore(out, `${out}-restored`);
      try {
        const have = new Set();
        for (const b of restored.ledger.blocks) for (const en of b.entries) have.add(en.id);
        for (const en of restored.ledger.pending) have.add(en.id);
        for (const id of before) assert.ok(have.has(id), `entry ${id} was acknowledged before the backup but is missing from the restore`);
      } finally { await restored.close(); }
    }
  } finally {
    await svc.close();
    rm(dir);
  }
});

test('backup while a SEPARATE server process seals and appends concurrently (true race)', { timeout: 90000 }, async () => {
  const dir = tmp();
  const data = path.join(dir, 'data');
  const env = { ...process.env, KRUGER_ADMIN_TOKEN: TOKEN };
  delete env.KRUGER_PASSPHRASE;
  const child = spawn(process.execPath, [BIN, 'serve', '--init', '--data-dir', data, '--port', '0', '--allow', kp.publicKey, '--auto-seal-ms', '5', '--rate-ip', '1000000', '--rate-actor', '1000000', '--rate-global', '1000000', '--log-level', 'silent'], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  let stderr = '';
  child.stderr.on('data', (d) => { stderr += d; });
  try {
    const started = await new Promise((resolve, reject) => {
      let buf = '';
      const t = setTimeout(() => reject(new Error(`no startup line: ${stderr}`)), 15000);
      child.stdout.on('data', (d) => { buf += d; const nl = buf.indexOf('\n'); if (nl !== -1) { clearTimeout(t); resolve(JSON.parse(buf.slice(0, nl))); } });
      child.on('exit', (c) => { clearTimeout(t); reject(new Error(`server exited ${c}: ${stderr}`)); });
    });
    const url = started.url;
    const ledgerId = started.ledger;
    const shadow = { id: ledgerId }; // signed() only needs ledger.id
    let stop = false;
    const acked = [];
    const writer = (async () => {
      while (!stop) {
        const e = signed(shadow, kp);
        const r = await post(url, e);
        if (r.status === 201 || r.status === 200) acked.push(e.id);
      }
    })();
    const taken = [];
    for (let i = 0; i < 8; i++) {
      const before = acked.slice();
      const out = path.join(dir, `bk${i}`);
      const r = backup.createBackup({ dataDir: data, outDir: out });
      assert.strictEqual(r.chainValid, true, JSON.stringify(r.errors));
      taken.push({ out, before });
      await new Promise((res) => setTimeout(res, 15));
    }
    stop = true;
    await writer;
    assert.ok(acked.length > 10, `only ${acked.length} appends`);
    for (const { out, before } of taken) {
      assert.strictEqual(backup.verifyBackup(out).ok, true);
      const restored = restore(out, `${out}-restored`);
      try {
        const have = new Set();
        for (const b of restored.ledger.blocks) for (const en of b.entries) have.add(en.id);
        for (const en of restored.ledger.pending) have.add(en.id);
        for (const id of before) assert.ok(have.has(id), `lost acknowledged entry ${id}`);
      } finally { await restored.close(); }
    }
  } finally {
    child.kill('SIGTERM');
    await new Promise((res) => { if (child.exitCode !== null) res(); else child.on('exit', res); });
    rm(dir);
  }
});

test('inspectDataDir: consistent dir, pending count, torn tail, leftovers, missing ledger', () => {
  const dir = tmp();
  try {
    const { ledger } = makeChain({ blocks: 2 });
    const data = writeDataDir(path.join(dir, 'data'), ledger);
    fs.writeFileSync(path.join(data, 'pending.wal'), `${JSON.stringify(signed(ledger, kp))}\n${JSON.stringify(signed(ledger, kp))}\n`);
    let i = backup.inspectDataDir(data);
    assert.deepStrictEqual([i.consistent, i.chainValid, i.pending, i.blocks, i.head.index, i.ledger], [true, true, 2, 3, 2, ledger.id]);
    assert.ok(i.diskBytes > 0);
    fs.writeFileSync(path.join(data, 'lock'), JSON.stringify({ pid: process.pid, nonce: 'n', host: 'h' }));
    assert.strictEqual(backup.inspectDataDir(data).lock.alive, true);
    fs.appendFileSync(path.join(data, 'blocks.jsonl'), '{"half');
    i = backup.inspectDataDir(data);
    assert.ok(i.problems.some((p) => /partial line/.test(p)));
    assert.strictEqual(i.chainValid, true);
    const b = path.join(data, 'blocks.jsonl');
    fs.writeFileSync(b, fs.readFileSync(b, 'utf8').replace('"b":1', '"b":7'));
    i = backup.inspectDataDir(data);
    assert.strictEqual(i.consistent, false);
    const empty = path.join(dir, 'empty');
    fs.mkdirSync(empty);
    assert.strictEqual(backup.inspectDataDir(empty).consistent, false);
    assert.throws(() => backup.inspectDataDir(path.join(dir, 'missing')), (e) => e instanceof backup.BackupError);
  } finally { rm(dir); }
});
