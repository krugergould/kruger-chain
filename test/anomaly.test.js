'use strict';
const test = require('node:test');
const assert = require('node:assert');
const { AnomalyDetector, AnomalyLog } = require('../src/anomaly.js');

const BASE = Date.UTC(2026, 0, 5, 10, 0, 0); // Monday 10:00 UTC
const iso = (ms) => new Date(ms).toISOString();
let seq = 0;
const mk = (actor, ms, o = {}) => ({ id: 'e' + seq++, actor, ts: iso(ms), type: o.type || 'login',
  payload: { enc: false, data: 'x'.repeat(o.len === undefined ? 100 : o.len) } });
// deterministic jitter in [0,1)
const jit = (i) => ((i * 7919) % 100) / 100;

function train(d, actor, n, stepMs = 5000, start = BASE) {
  const out = [];
  for (let i = 0; i < n; i++) out.push(d.observe(mk(actor, start + i * stepMs + jit(i) * 500, { len: 95 + Math.floor(jit(i) * 10) })));
  return out;
}

test('steady traffic gives low scores', () => {
  const d = new AnomalyDetector({ now: () => BASE });
  const res = train(d, 'a1', 200);
  assert.ok(res[0].flags.includes('new_actor'));
  for (const r of res.slice(1)) {
    assert.deepStrictEqual(r.flags, []);
    assert.strictEqual(r.score, 0);
  }
});

test('50x payload gets size_outlier', () => {
  const d = new AnomalyDetector();
  train(d, 'a1', 40);
  const r = d.observe(mk('a1', BASE + 40 * 5000, { len: 5000 }));
  assert.ok(r.flags.includes('size_outlier'), JSON.stringify(r));
  assert.ok(r.score > 0.3);
});

test('burst of 100 entries in a second gets burst', () => {
  const d = new AnomalyDetector();
  train(d, 'a1', 40, 60000);
  const start = BASE + 40 * 60000;
  const results = [];
  for (let i = 0; i < 100; i++) results.push(d.observe(mk('a1', start + i * 10)));
  assert.ok(results.some((r) => r.flags.includes('burst')));
  assert.ok(results[99].flags.includes('burst'));
  assert.ok(results[99].score > 0.5);
});

test('never-seen actor gets new_actor, new type for known actor gets new_type', () => {
  const d = new AnomalyDetector();
  train(d, 'a1', 5);
  const r = d.observe(mk('stranger', BASE + 1e6));
  assert.deepStrictEqual(r.flags, ['new_actor']);
  const t = d.observe(mk('a1', BASE + 1e6, { type: 'delete_all' }));
  assert.deepStrictEqual(t.flags, ['new_type']);
});

test('warm-up emits only new_actor/new_type', () => {
  const d = new AnomalyDetector({ minSamples: 20 });
  for (let i = 0; i < 15; i++) {
    const r = d.observe(mk('w', BASE + i * 1000, { len: i === 14 ? 100000 : 100 }));
    for (const f of r.flags) assert.ok(['new_actor', 'new_type'].includes(f), f);
  }
});

test('off-hours after training a daytime pattern', () => {
  const d = new AnomalyDetector();
  for (let day = 0; day < 3; day++) {
    for (let h = 9; h <= 17; h++) for (const m of [0, 30]) {
      d.observe(mk('dev', BASE - 3600e3 + day * 86400e3 + (h - 9) * 3600e3 + m * 60e3));
    }
  }
  const night = d.observe(mk('dev', Date.UTC(2026, 0, 8, 3, 0, 0)));
  assert.ok(night.flags.includes('off_hours'), JSON.stringify(night));
  const noon = d.observe(mk('dev', Date.UTC(2026, 0, 8, 12, 0, 0)));
  assert.ok(!noon.flags.includes('off_hours'));
});

test('LRU eviction caps memory', () => {
  const d = new AnomalyDetector({ maxActors: 50 });
  d.observe(mk('keeper', BASE));
  for (let i = 0; i < 1000; i++) {
    d.observe(mk('fake' + i, BASE + i));
    if (i % 10 === 0) d.observe(mk('keeper', BASE + i)); // keep it recently used
  }
  assert.strictEqual(d.size, 50);
  assert.strictEqual(d.snapshot().actors.length, 50);
  assert.ok(!d.observe(mk('keeper', BASE + 5000)).flags.includes('new_actor'));
  assert.ok(d.observe(mk('fake0', BASE + 5000)).flags.includes('new_actor'));
});

test('snapshot/restore gives identical subsequent scores and holds no payload', () => {
  const a = new AnomalyDetector();
  train(a, 'a1', 60);
  train(a, 'a2', 30, 9000);
  const snap = JSON.parse(JSON.stringify(a.snapshot()));
  assert.ok(!JSON.stringify(snap).includes('xxxx'));
  const b = new AnomalyDetector();
  b.restore(snap);
  const next = [];
  for (let i = 0; i < 40; i++) {
    next.push(mk(i % 2 ? 'a1' : 'a2', BASE + 1e6 + i * (i % 7 === 0 ? 100 : 6000), { len: i % 9 === 0 ? 4000 : 100, type: i === 20 ? 'odd' : 'login' }));
  }
  next.push(mk('new', BASE + 2e6));
  assert.deepStrictEqual(next.map((e) => b.observe(e)), next.map((e) => a.observe(e)));
  assert.throws(() => b.restore({ nope: 1 }), TypeError);
});

test('deterministic given an injected clock', () => {
  const run = () => {
    let t = BASE;
    const d = new AnomalyDetector({ now: () => (t += 1000) });
    const out = [];
    for (let i = 0; i < 80; i++) out.push(d.observe({ id: 'x' + i, actor: 'a', type: 't', payload: { enc: false, data: 'y'.repeat(i % 13 === 0 ? 900 : 50) } }));
    return out;
  };
  assert.deepStrictEqual(run(), run());
});

test('encrypted envelopes are sized without decrypting', () => {
  const d = new AnomalyDetector();
  const enc = (n) => ({ id: 'q', actor: 'a', ts: iso(BASE + seq++ * 5000), type: 't', payload: { enc: true, alg: 'aes-256-gcm', keyId: 'k', iv: 'iv', tag: 'tg', ct: 'A'.repeat(n) } });
  for (let i = 0; i < 40; i++) d.observe(enc(100 + (i % 5)));
  assert.ok(d.observe(enc(6000)).flags.includes('size_outlier'));
});

test('garbage input does not throw', () => {
  const d = new AnomalyDetector();
  const circ = {}; circ.self = circ;
  const bad = [undefined, null, 0, 'str', [], {}, { actor: 'a' }, { actor: 7 }, { actor: 'a', ts: 'garbage' },
    { actor: 'a', ts: {}, type: {}, payload: circ }, { actor: 'a', payload: { data: 10n } }, { actor: 'b', ts: NaN, type: null }];
  for (const g of bad) {
    const r = d.observe(g);
    assert.ok(r.score >= 0 && r.score <= 1);
    assert.ok(Array.isArray(r.flags));
  }
  assert.doesNotThrow(() => d.snapshot());
  assert.deepStrictEqual(d.observe({}).flags, ['invalid_entry']);
});

test('AnomalyLog ring buffer returns newest first and only flagged results', () => {
  const log = new AnomalyLog(3);
  assert.strictEqual(log.record({ id: 'skip', actor: 'a', ts: 't' }, { score: 0, flags: [] }), false);
  for (let i = 1; i <= 5; i++) log.record({ id: 'e' + i, actor: 'a', ts: 't' + i }, { score: i / 10, flags: ['burst'] });
  assert.strictEqual(log.size, 3);
  assert.deepStrictEqual(log.list(10).map((x) => x.entryId), ['e5', 'e4', 'e3']);
  assert.deepStrictEqual(log.list(1), [{ entryId: 'e5', actor: 'a', ts: 't5', score: 0.5, flags: ['burst'] }]);
  assert.deepStrictEqual(log.list(0), []);
});
