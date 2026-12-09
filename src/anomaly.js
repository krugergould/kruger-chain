'use strict';
// Anomaly detection for the audit ledger. Zero dependencies, deterministic, bounded memory.
// It never decrypts anything: only the serialized byte size of `payload` is used, and snapshots
// hold numbers/strings (actor ids, type names, statistics) but never payload content.
//
// Statistics: robust modified z-score over a bounded per-signal window (median / MAD),
//   z = (x - median) / max(1.4826 * MAD, floor)     (1.4826*MAD == MAD / 0.6745)
// The floor keeps perfectly regular traffic (MAD = 0) from flagging on tiny jitter.
// Values are winsorized to median +/- zThreshold*scale before entering a window, so an attacker
// cannot quickly drag the baseline toward their traffic.
//
// SCORE FORMULA (noisy-or, always in [0,1]):
//   score = 1 - PRODUCT over raised flags f of (1 - W[f] * s_f)
//   W = { new_actor .6, new_type .4, size_outlier .7, timing_outlier .5, burst .8, off_hours .4 }
//   s_f = 1 for new_actor/new_type/off_hours; for statistical flags s_f = min(1, |z| / (2*zThreshold)),
//   so a flag at the threshold has s = 0.5. No flags -> score 0. invalid_entry -> 0.5.

const WEIGHTS = { new_actor: 0.6, new_type: 0.4, size_outlier: 0.7, timing_outlier: 0.5, burst: 0.8, off_hours: 0.4 };
const MAD_K = 1.4826;
const MAX_ID_LEN = 128;

function median(arr) {
  const s = arr.slice().sort((a, b) => a - b);
  const m = s.length >> 1;
  return s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2;
}

// Returns { med, scale } for a window, or null if empty.
function robust(win, floor) {
  if (!win.length) return null;
  const med = median(win);
  const mad = median(win.map((v) => Math.abs(v - med)));
  return { med, scale: Math.max(MAD_K * mad, floor) };
}

function pushBounded(win, x, cap) {
  win.push(x);
  if (win.length > cap) win.shift();
}

function str(v) {
  return typeof v === 'string' && v.length ? v.slice(0, MAX_ID_LEN) : '';
}

function payloadSize(p) {
  try {
    const s = JSON.stringify(p);
    return typeof s === 'string' ? Buffer.byteLength(s) : 0;
  } catch {
    return 0;
  }
}

function num(v, d) {
  return typeof v === 'number' && Number.isFinite(v) ? v : d;
}

function newActor() {
  return { n: 0, lastTs: null, intervals: [], sizes: [], burstCounts: [], recent: [], hist: new Array(24).fill(0), types: new Map() };
}

class AnomalyDetector {
  constructor(opts = {}) {
    const o = opts || {};
    this.windowSize = Math.max(8, o.windowSize | 0 || 64);
    this.zThreshold = num(o.zThreshold, 3.5);
    this.minSamples = Math.max(3, Math.min(this.windowSize, o.minSamples | 0 || 20));
    this.now = typeof o.now === 'function' ? o.now : Date.now;
    this.maxActors = Math.max(1, o.maxActors | 0 || 10000);
    this.maxTypesPerActor = Math.max(1, o.maxTypesPerActor | 0 || 32);
    this.burstWindowMs = Math.max(1, o.burstWindowMs | 0 || 1000);
    this.maxBurstTracked = 1024; // cap on timestamps kept per actor for the sliding window
    this.offHoursMinSamples = Math.max(this.minSamples, o.offHoursMinSamples | 0 || this.minSamples * 2);
    this.offHoursFraction = num(o.offHoursFraction, 0.02);
    this.actors = new Map(); // insertion order == LRU order (oldest first)
  }

  get size() { return this.actors.size; }

  _z(win, x, floor) {
    const r = win.length >= this.minSamples ? robust(win, floor) : null;
    return r ? { z: (x - r.med) / r.scale, r } : { z: 0, r: null };
  }

  _push(win, x, r) {
    let v = x;
    if (r) { const lim = this.zThreshold * r.scale; v = Math.min(r.med + lim, Math.max(r.med - lim, x)); }
    pushBounded(win, v, this.windowSize);
  }

  observe(entry) {
    try {
      return this._observe(entry);
    } catch {
      return { score: 0.5, flags: ['invalid_entry'] };
    }
  }

  _observe(entry) {
    const actor = entry && typeof entry === 'object' ? str(entry.actor) : '';
    if (!actor) return { score: WEIGHTS_INVALID, flags: ['invalid_entry'] };
    let ts = typeof entry.ts === 'string' || typeof entry.ts === 'number' ? new Date(entry.ts).getTime() : NaN;
    if (!Number.isFinite(ts)) ts = num(this.now(), 0);
    const type = str(entry.type) || 'unknown';
    const size = payloadSize(entry.payload);
    const thr = this.zThreshold;

    let a = this.actors.get(actor);
    const flags = [];
    const sev = {};
    const fresh = !a;
    if (fresh) {
      a = newActor();
      flags.push('new_actor');
    } else {
      this.actors.delete(actor); // refresh LRU position
    }
    this.actors.set(actor, a);
    while (this.actors.size > this.maxActors) this.actors.delete(this.actors.keys().next().value);

    let t = a.types.get(type);
    if (!fresh && !t) flags.push('new_type');
    const warm = a.n >= this.minSamples;

    // (1) timing
    let tim = null;
    const li = a.lastTs === null ? null : Math.log1p(Math.max(0, ts - a.lastTs));
    if (li !== null) {
      tim = this._z(a.intervals, li, 0.5);
      if (warm && tim.r && Math.abs(tim.z) > thr) { flags.push('timing_outlier'); sev.timing_outlier = Math.abs(tim.z); }
    }
    // (2) size, per actor and per type
    const ls = Math.log1p(size);
    const sa = this._z(a.sizes, ls, 0.2);
    const st = t ? this._z(t.sizes, ls, 0.2) : { z: 0, r: null };
    const zs = Math.max(sa.r ? Math.abs(sa.z) : 0, st.r ? Math.abs(st.z) : 0);
    if (warm && zs > thr) { flags.push('size_outlier'); sev.size_outlier = zs; }
    // (3) burst: entries within the sliding window, including this one
    const cutoff = ts - this.burstWindowMs;
    while (a.recent.length && a.recent[0] < cutoff) a.recent.shift();
    a.recent.push(ts);
    if (a.recent.length > this.maxBurstTracked) a.recent.shift();
    const cnt = a.recent.length;
    const bu = this._z(a.burstCounts, cnt, 1);
    if (warm && bu.r && bu.z > thr) { flags.push('burst'); sev.burst = bu.z; }
    // (6) off-hours (UTC hour-of-day), only with enough history
    const hour = new Date(ts).getUTCHours();
    if (a.n >= this.offHoursMinSamples && a.hist[hour] / a.n < this.offHoursFraction) flags.push('off_hours');

    // update state (after scoring)
    if (li !== null) this._push(a.intervals, li, tim && tim.r);
    this._push(a.sizes, ls, sa.r);
    if (!flags.includes('burst')) this._push(a.burstCounts, cnt, bu.r); // bursts never enter the baseline
    if (!t) {
      t = { n: 0, sizes: [] };
      a.types.set(type, t);
      while (a.types.size > this.maxTypesPerActor) a.types.delete(a.types.keys().next().value);
    } else { a.types.delete(type); a.types.set(type, t); }
    t.n++;
    this._push(t.sizes, ls, st.r);
    a.hist[hour]++;
    a.n++;
    if (a.lastTs === null || ts > a.lastTs) a.lastTs = ts;

    // score
    let keep = 1;
    for (const f of flags) {
      const s = sev[f] === undefined ? 1 : Math.min(1, sev[f] / (2 * thr));
      keep *= 1 - WEIGHTS[f] * s;
    }
    return { score: Math.round((1 - keep) * 1e6) / 1e6, flags };
  }

  // Plain JSON, no payloads. Actors are listed oldest-first so restore preserves LRU order.
  snapshot() {
    const actors = [];
    for (const [id, a] of this.actors) {
      actors.push({ id, n: a.n, lastTs: a.lastTs, intervals: a.intervals.slice(), sizes: a.sizes.slice(),
        burstCounts: a.burstCounts.slice(), recent: a.recent.slice(), hist: a.hist.slice(),
        types: [...a.types].map(([k, v]) => [k, { n: v.n, sizes: v.sizes.slice() }]) });
    }
    return { v: 1, actors };
  }

  restore(state) {
    if (!state || typeof state !== 'object' || state.v !== 1 || !Array.isArray(state.actors)) throw new TypeError('invalid anomaly snapshot');
    const w = this.windowSize;
    const arr = (x, cap) => (Array.isArray(x) ? x.filter((v) => typeof v === 'number' && Number.isFinite(v)).slice(-cap) : []);
    const actors = new Map();
    for (const s of state.actors.slice(-this.maxActors)) {
      if (!s || typeof s.id !== 'string') continue;
      const a = newActor();
      a.n = Math.max(0, num(s.n, 0) | 0);
      a.lastTs = s.lastTs === null ? null : num(s.lastTs, null);
      a.intervals = arr(s.intervals, w); a.sizes = arr(s.sizes, w); a.burstCounts = arr(s.burstCounts, w);
      a.recent = arr(s.recent, this.maxBurstTracked);
      const h = arr(s.hist, 24);
      if (h.length === 24) a.hist = h.map((v) => Math.max(0, v | 0));
      for (const [k, v] of Array.isArray(s.types) ? s.types.slice(-this.maxTypesPerActor) : []) {
        if (typeof k === 'string' && v && typeof v === 'object') a.types.set(k, { n: Math.max(0, num(v.n, 0) | 0), sizes: arr(v.sizes, w) });
      }
      actors.set(s.id, a);
    }
    this.actors = actors;
  }
}
const WEIGHTS_INVALID = 0.5;

// Ring buffer of the last `capacity` flagged results; list() returns newest first.
class AnomalyLog {
  constructor(capacity = 1000) {
    this.capacity = Math.max(1, capacity | 0 || 1000);
    this._buf = new Array(this.capacity);
    this._next = 0;
    this._count = 0;
  }

  // Records only results that carry flags. Returns true if recorded.
  record(entry, result) {
    if (!result || !Array.isArray(result.flags) || !result.flags.length) return false;
    const e = entry && typeof entry === 'object' ? entry : {};
    this._buf[this._next] = { entryId: e.id === undefined ? null : e.id, actor: e.actor === undefined ? null : e.actor,
      ts: e.ts === undefined ? null : e.ts, score: result.score, flags: result.flags.slice() };
    this._next = (this._next + 1) % this.capacity;
    if (this._count < this.capacity) this._count++;
    return true;
  }

  get size() { return this._count; }

  list(limit = 100) {
    const n = Math.min(this._count, Math.max(0, limit | 0));
    const out = [];
    for (let i = 1; i <= n; i++) out.push({ ...this._buf[(this._next - i + this.capacity * 2) % this.capacity] });
    return out;
  }

  clear() { this._buf = new Array(this.capacity); this._next = 0; this._count = 0; }
}

module.exports = { AnomalyDetector, AnomalyLog, WEIGHTS };
