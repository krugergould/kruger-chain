'use strict';
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { FileStore } = require('../src/store');
const { Ledger } = require('../src/ledger');
const { generateKeyPair, signEntry } = require('../src/crypto');

const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'kruger-store-'));
const rm = (d) => fs.rmSync(d, { recursive: true, force: true });
const kp = generateKeyPair();
let n = 0;
const entry = () => signEntry({ id: `e-${++n}-${Date.now()}`, actor: kp.publicKey, ts: new Date().toISOString(), type: 'event', payload: { enc: false, data: { n } } }, kp.privateKey);

function withStore(fn) {
  const dir = tmp();
  const s = new FileStore(dir).open();
  try { return fn(s, dir); } finally { s.close(); rm(dir); }
}

test('permissions: dir 0700, files 0600', () => withStore((s, dir) => {
  const l = new Ledger();
  s.appendBlock(l.blocks[0]); s.appendPending(entry()); s.saveAnomalyState({ v: 1, actors: [] });
  assert.strictEqual(fs.statSync(dir).mode & 0o777, 0o700);
  for (const f of ['blocks.jsonl', 'pending.wal', 'anomaly.json', 'lock']) assert.strictEqual(fs.statSync(path.join(dir, f)).mode & 0o777, 0o600, f);
}));

test('blocks round trip and validate', () => withStore((s) => {
  const l = new Ledger();
  l.append(entry()); l.seal();
  l.blocks.forEach((b) => s.appendBlock(b));
  const loaded = s.loadBlocks();
  assert.deepStrictEqual(loaded, JSON.parse(JSON.stringify(l.blocks)));
  assert.ok(Ledger.validate(loaded).valid);
}));

test('empty store loads nothing', () => withStore((s) => {
  assert.deepStrictEqual(s.loadBlocks(), []);
  assert.deepStrictEqual(s.loadPending(), { entries: [], truncatedTail: false });
  assert.strictEqual(s.loadAnomalyState(), null);
}));

test('blocks.jsonl: truncated last line throws with line number', () => withStore((s, dir) => {
  const l = new Ledger(); l.append(entry()); l.seal();
  l.blocks.forEach((b) => s.appendBlock(b));
  const f = path.join(dir, 'blocks.jsonl');
  const text = fs.readFileSync(f, 'utf8');
  fs.writeFileSync(f, text.slice(0, text.length - 20));
  assert.throws(() => s.loadBlocks(), (e) => e.code === 'STORE_CORRUPT' && e.line === 2 && /line 2/.test(e.message));
}));

test('blocks.jsonl: garbage in the middle throws, never skipped', () => withStore((s, dir) => {
  const l = new Ledger(); s.appendBlock(l.blocks[0]);
  fs.appendFileSync(path.join(dir, 'blocks.jsonl'), 'not json\n');
  s.appendBlock(l.blocks[0]);
  assert.throws(() => s.loadBlocks(), /line 2/);
}));

test('blocks.jsonl: complete JSON missing only its newline still throws', () => withStore((s, dir) => {
  const l = new Ledger();
  fs.writeFileSync(path.join(dir, 'blocks.jsonl'), JSON.stringify(l.blocks[0]));
  assert.throws(() => s.loadBlocks(), /line 1.*partial/);
}));

test('pending.wal: append, load, truncated tail recovered and repaired', () => withStore((s, dir) => {
  const a = entry(); const b = entry();
  s.appendPending(a); s.appendPending(b);
  const f = path.join(dir, 'pending.wal');
  fs.appendFileSync(f, '{"id":"half","actor":"ab');
  const r = s.loadPending();
  assert.strictEqual(r.truncatedTail, true);
  assert.deepStrictEqual(r.entries, [a, b]);
  // file was repaired: next append does not glue onto the fragment
  const c = entry(); s.appendPending(c);
  const r2 = s.loadPending();
  assert.strictEqual(r2.truncatedTail, false);
  assert.deepStrictEqual(r2.entries, [a, b, c]);
}));

test('pending.wal: corruption in a complete line throws', () => withStore((s, dir) => {
  s.appendPending(entry());
  fs.appendFileSync(path.join(dir, 'pending.wal'), 'garbage\n');
  s.appendPending(entry());
  assert.throws(() => s.loadPending(), /pending\.wal line 2/);
}));

test('pending.wal: newline-terminated bad LAST line is corruption, not a crash artifact', () => withStore((s, dir) => {
  s.appendPending(entry());
  fs.appendFileSync(path.join(dir, 'pending.wal'), '{bad}\n');
  assert.throws(() => s.loadPending(), /line 2/);
}));

test('rewritePendingAfterSeal keeps only unsealed; clearPending empties', () => withStore((s) => {
  const a = entry(); const b = entry(); const c = entry();
  [a, b, c].forEach((e) => s.appendPending(e));
  s.rewritePendingAfterSeal([a.id, b.id]);
  assert.deepStrictEqual(s.loadPending().entries, [c]);
  s.clearPending();
  assert.deepStrictEqual(s.loadPending().entries, []);
  assert.deepStrictEqual(fs.readdirSync(s.dir).filter((f) => f.includes('.tmp-')), []);
}));

test('anomaly state: atomic save/load; corrupt file throws', () => withStore((s, dir) => {
  s.saveAnomalyState({ v: 1, actors: [] });
  assert.deepStrictEqual(s.loadAnomalyState(), { v: 1, actors: [] });
  fs.writeFileSync(path.join(dir, 'anomaly.json'), '{oops');
  assert.throws(() => s.loadAnomalyState());
}));

test('lock: second open in a live process refused; close releases; stale pid lock is reclaimed', () => {
  const dir = tmp();
  try {
    const a = new FileStore(dir).open();
    assert.throws(() => new FileStore(dir).open(), (e) => e.code === 'STORE_LOCKED');
    a.close();
    assert.ok(!fs.existsSync(path.join(dir, 'lock')));
    const dead = spawnSync(process.execPath, ['-e', 'process.stdout.write(String(process.pid))']);
    fs.writeFileSync(path.join(dir, 'lock'), dead.stdout.toString());
    const b = new FileStore(dir).open();
    assert.strictEqual(fs.readFileSync(path.join(dir, 'lock'), 'utf8'), String(process.pid));
    b.close();
    fs.writeFileSync(path.join(dir, 'lock'), 'garbage');
    assert.throws(() => new FileStore(dir).open(), (e) => e.code === 'STORE_LOCKED');
  } finally { rm(dir); }
});

test('writes after close are refused', () => {
  const dir = tmp();
  try {
    const s = new FileStore(dir).open(); s.close();
    assert.throws(() => s.appendPending(entry()), (e) => e.code === 'STORE_CLOSED');
  } finally { rm(dir); }
});
