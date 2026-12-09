'use strict';
// Durable file storage for the ledger. Zero dependencies.
//   dir/blocks.jsonl     one sealed block per line (append-only)
//   dir/pending.wal      one pending entry per line (write-ahead log)
//   dir/pending.rejected quarantined pending entries (never applied), one JSON record per line
//   dir/anomaly.json     detector snapshot (atomic temp + rename; not security critical)
//   dir/lock             single-writer lock: JSON { pid, nonce, startedAt, host, pidStart? } (see FileStore#open)
// Files are created 0600 and the directory 0700; data files are opened with O_NOFOLLOW, so a symlink planted in the
// data dir is refused (ELOOP) instead of followed. Everything fails closed: a line that does not
// parse is an error, never skipped. The only tolerated artifact is ONE truncated final line of
// pending.wal (a crash in the middle of an append), which is reported and dropped.
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');

const C = fs.constants;
const NOFOLLOW = C.O_NOFOLLOW || 0; // 0 on platforms without O_NOFOLLOW (Windows)
const activeNonces = new Set(); // nonces of FileStore instances in THIS process that currently hold a lock

function storeError(code, message, extra) {
  const e = new Error(message);
  e.code = code;
  return Object.assign(e, extra);
}

/**
 * Reads /proc/<pid>/stat on Linux. Returns { state, start } (state: one letter, start: process start time in clock ticks since
 * boot, as a string) or null if /proc is unavailable or the pid is not visible there. The command name may contain spaces and
 * parentheses, so parsing starts after the LAST ')'.
 */
function procStat(pid) {
  try {
    const raw = fs.readFileSync(`/proc/${pid}/stat`, 'utf8');
    const rest = raw.slice(raw.lastIndexOf(')') + 2).split(' ');
    if (rest.length < 20 || !/^[A-Za-z]$/.test(rest[0]) || !/^\d+$/.test(rest[19])) return null;
    return { state: rest[0], start: rest[19] };
  } catch {
    return null;
  }
}

/**
 * Is the pid a running process? process.kill(pid, 0) succeeds for a ZOMBIE (killed, not yet reaped by its parent), which made a
 * just-SIGKILLed server look alive. Where /proc is readable a zombie (Z) or dead (X) state counts as dead. Elsewhere (macOS,
 * Windows, hidepid mounts) the kill(0) answer stands.
 */
function pidAlive(pid) {
  try {
    process.kill(pid, 0);
  } catch (e) {
    return e.code === 'EPERM';
  }
  const ps = procStat(pid);
  return !(ps && (ps.state === 'Z' || ps.state === 'X' || ps.state === 'x'));
}

/** The start time token of a pid (Linux only), or undefined. Recorded in the lock to defeat pid reuse. */
function pidStartToken(pid) {
  const ps = procStat(pid);
  return ps ? ps.start : undefined;
}

function fsyncDir(dir) {
  let fd;
  try {
    fd = fs.openSync(dir, 'r');
    fs.fsyncSync(fd);
  } catch (e) {
    if (!['EISDIR', 'EPERM', 'EINVAL', 'EACCES'].includes(e.code)) throw e; // some platforms cannot fsync a dir
  } finally {
    if (fd !== undefined) fs.closeSync(fd);
  }
}

function readFileNoFollow(file) {
  const fd = fs.openSync(file, C.O_RDONLY | NOFOLLOW);
  try {
    return fs.readFileSync(fd, 'utf8');
  } finally {
    fs.closeSync(fd);
  }
}

/** JSON.stringify that reports an unserialisable record as RECORD_UNSERIALIZABLE (a bad record, not a storage failure). */
function serializeRecord(obj) {
  try {
    const s = JSON.stringify(obj);
    if (typeof s !== 'string') throw new TypeError('record is not JSON serialisable');
    return s;
  } catch (e) {
    throw storeError('RECORD_UNSERIALIZABLE', `record cannot be serialised: ${e.message}`);
  }
}

function writeFileDurable(file, data) {
  try { fs.unlinkSync(file); } catch (e) { if (e.code !== 'ENOENT') throw e; } // stale temp from a crash (or a planted symlink: unlinked, not followed)
  const fd = fs.openSync(file, C.O_WRONLY | C.O_CREAT | C.O_EXCL | NOFOLLOW, 0o600);
  try {
    fs.writeFileSync(fd, data);
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
}

/** Returns { pid, nonce, host, pidStart? } or null if unreadable. A legacy lock (plain pid) has no nonce and no host. */
function parseLock(raw) {
  const t = String(raw).trim();
  if (/^\d+$/.test(t)) { const pid = Number(t); return pid > 0 ? { pid, nonce: undefined, host: undefined } : null; }
  try {
    const o = JSON.parse(t);
    if (o && typeof o === 'object' && Number.isInteger(o.pid) && o.pid > 0 && typeof o.nonce === 'string' && typeof o.host === 'string') return o;
  } catch { /* fall through */ }
  return null;
}

function lockIsLive(info) {
  if (info.host !== undefined && info.host !== os.hostname()) return false; // another host / a previous container
  if (!pidAlive(info.pid)) return false;
  if (typeof info.pidStart === 'string') {
    const now = pidStartToken(info.pid);
    if (now !== undefined && now !== info.pidStart) return false; // the pid was reused by a different process
  }
  if (info.pid === process.pid) return info.nonce !== undefined && activeNonces.has(info.nonce);
  return true;
}

const GUARD_STALE_MS = 10000;
const sleepBuf = new Int32Array(new SharedArrayBuffer(4));
/** Sleeps without spinning the CPU (Atomics.wait on a private SharedArrayBuffer always times out). */
function sleepMs(ms) { Atomics.wait(sleepBuf, 0, 0, ms); }
const backoff = () => sleepMs(1 + Math.floor(Math.random() * 5));

/** Writes a complete file (mode 0600, fsync) under a unique temp name in dir and returns its path. */
function writeTemp(dir, label, content) {
  const p = path.join(dir, `.${label}-tmp-${process.pid}-${crypto.randomBytes(6).toString('hex')}`);
  const fd = fs.openSync(p, C.O_WRONLY | C.O_CREAT | C.O_EXCL | NOFOLLOW, 0o600);
  try {
    fs.writeFileSync(fd, content);
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  return p;
}

/** Atomic publish: hard-links the fully written temp file to target. true if we created it, false on EEXIST. */
function linkInto(tmp, target) {
  try { fs.linkSync(tmp, target); return true; } catch (e) { if (e.code === 'EEXIST') return false; throw e; }
}

function readOrNull(file) {
  try { return readFileNoFollow(file); } catch (e) { if (e.code === 'ENOENT') return null; throw e; }
}

/** A reclaim guard is stale if its holder is dead on this host (or is this process, which never holds one between calls) or it is older than 10 s. */
function guardIsStale(raw, file) {
  let g = null;
  try { g = JSON.parse(raw); } catch { /* unparsable */ }
  if (g && typeof g === 'object' && Number.isInteger(g.pid) && typeof g.host === 'string' && typeof g.t === 'number') {
    if (Date.now() - g.t > GUARD_STALE_MS) return true;
    return g.host === os.hostname() && (g.pid === process.pid || !pidAlive(g.pid));
  }
  try { return Date.now() - fs.lstatSync(file).mtimeMs > GUARD_STALE_MS; } catch { return false; } // cannot happen for an atomically published guard; age decides
}

class FileStore {
  constructor(dir) {
    if (typeof dir !== 'string' || dir.length === 0) throw new TypeError('FileStore: dir must be a non-empty string');
    this.dir = path.resolve(dir);
    this.blocksPath = path.join(this.dir, 'blocks.jsonl');
    this.pendingPath = path.join(this.dir, 'pending.wal');
    this.rejectedPath = path.join(this.dir, 'pending.rejected');
    this.anomalyPath = path.join(this.dir, 'anomaly.json');
    this.lockPath = path.join(this.dir, 'lock');
    this._locked = false;
    this.reclaimed = null; // set by open() when it took over a stale lock: { pid, host, startedAt } of the dead holder
    this.nonce = crypto.randomBytes(16).toString('hex'); // identifies this instance (and incarnation) in the lock file
  }

  /**
   * Creates the directory (0700) and takes the single-writer lock. Throws STORE_LOCKED if another live holder owns it.
   * The lock file is JSON { pid, nonce, startedAt, host, pidStart }. pidStart (additive; Linux only, older locks lack it) is the
   * process start time from /proc/<pid>/stat. A lock is LIVE only if its pid is alive (a zombie is dead) AND, when both are
   * known, the pid's start time still equals pidStart (a reused pid is a different process) AND the host matches
   * os.hostname() AND (pid !== process.pid OR its nonce belongs to a FileStore instance of this process that still holds it).
   * So a lock naming our own pid with an unknown nonce (a previous incarnation, e.g. node is PID 1 in every container) is stale.
   *
   * Acquisition: the lock content is written in full to a unique temp file (0600, fsync) and published with
   * fs.linkSync(tmp, lock), which is atomic and fails with EEXIST if the lock exists; readers therefore never see an empty or
   * partial lock. A lock file that could be live is never renamed or deleted.
   *
   * Reclaiming a STALE lock is serialised through a guard file `lock.reclaim`, acquired the same way (full-content temp +
   * linkSync, content { pid, nonce, host, t }). Holding the guard we re-read the lock: absent -> just try to link; changed or
   * live -> back off / STORE_LOCKED; byte-identical to what we judged stale -> unlink it and immediately link our own. If that
   * link hits EEXIST a non-reclaiming opener took the absent name first; we release the guard and loop, and the next pass
   * sees a live lock. The guard is released in a finally, only if it still carries our nonce. A guard is stale if its holder is
   * dead on this host or it is older than 10 s; it is removed with the same re-read-then-unlink discipline.
   *
   * RESIDUAL LIMITS (honest): (1) If a process crashes while holding the guard AND two others race to reclaim that stale guard
   * AND a third races on the lock, guard exclusion can be violated for that instant: one remover can unlink the guard the other
   * just re-created (unlink cannot be made conditional on content). Even then the final linkSync of the lock is still atomic,
   * so acquisition by link never yields two holders of an EXISTING live lock; the only exposure is two reclaimers both
   * unlinking a stale lock around one another's fresh link in that window. (2) Pid reuse is detected via the recorded start
   * time on Linux; on other platforms, and for locks written before pidStart existed, a reused pid on the same host still looks
   * live (remove the lock by hand). (3) A crash between creating and unlinking a temp file can leave a `.lock-tmp-*` file; harmless.
   */
  open() {
    if (this._locked) return this;
    fs.mkdirSync(this.dir, { recursive: true, mode: 0o700 });
    const host = os.hostname();
    const lockBody = { pid: process.pid, nonce: this.nonce, startedAt: new Date().toISOString(), host };
    const pidStart = pidStartToken(process.pid);
    if (pidStart !== undefined) lockBody.pidStart = pidStart;
    const tmp = writeTemp(this.dir, 'lock', JSON.stringify(lockBody));
    let got = false;
    try {
      for (let attempt = 0; attempt < 200 && !got; attempt++) {
        if (attempt > 0) backoff();
        if (linkInto(tmp, this.lockPath)) { got = true; break; }
        const raw = readOrNull(this.lockPath);
        if (raw === null) continue; // released meanwhile
        const info = parseLock(raw);
        if (info === null) {
          throw storeError('STORE_LOCKED', `store lock file ${this.lockPath} is unreadable; remove it manually once you are sure no other process is using ${this.dir}`);
        }
        if (lockIsLive(info)) throw storeError('STORE_LOCKED', `store ${this.dir} is locked by live process ${info.pid}; stop that process, or if you are certain no server is running delete ${this.lockPath}`, { pid: info.pid });
        got = this._reclaim(tmp, raw, host);
        if (got) this.reclaimed = { pid: info.pid, host: info.host === undefined ? null : info.host, startedAt: typeof info.startedAt === 'string' ? info.startedAt : null };
      }
    } finally {
      try { fs.unlinkSync(tmp); } catch { /* best effort */ }
    }
    if (!got) throw storeError('STORE_LOCKED', `could not acquire store lock in ${this.dir}`);
    this._locked = true;
    activeNonces.add(this.nonce);
    fsyncDir(this.dir);
    return this;
  }

  /** Under the reclaim guard: takes the lock if it is absent or still byte-identical to the stale `judged` content. true if acquired. */
  _reclaim(tmp, judged, host) {
    const guardPath = `${this.lockPath}.reclaim`;
    const gnonce = crypto.randomBytes(16).toString('hex');
    const gtmp = writeTemp(this.dir, 'guard', JSON.stringify({ pid: process.pid, nonce: gnonce, host, t: Date.now() }));
    let held = false;
    try {
      const deadline = Date.now() + 3000;
      while (!held) {
        if (linkInto(gtmp, guardPath)) { held = true; break; }
        const graw = readOrNull(guardPath);
        if (graw !== null && guardIsStale(graw, guardPath)) {
          if (readOrNull(guardPath) === graw) { try { fs.unlinkSync(guardPath); } catch (e) { if (e.code !== 'ENOENT') throw e; } }
          continue; // retry the link at once
        }
        if (Date.now() > deadline) return false; // outer loop retries / gives up
        backoff();
      }
      const cur = readOrNull(this.lockPath);
      if (cur !== null) {
        const info = parseLock(cur);
        if (info === null) throw storeError('STORE_LOCKED', `store lock file ${this.lockPath} is unreadable; remove it manually once you are sure no other process is using ${this.dir}`);
        if (lockIsLive(info)) throw storeError('STORE_LOCKED', `store ${this.dir} is locked by live process ${info.pid}; stop that process, or if you are certain no server is running delete ${this.lockPath}`, { pid: info.pid });
        if (cur !== judged) return false; // changed under us (and is stale again): re-judge on the next pass
        try { fs.unlinkSync(this.lockPath); } catch (e) { if (e.code !== 'ENOENT') throw e; }
      }
      return linkInto(tmp, this.lockPath); // false: someone took the absent name; next pass sees it live
    } finally {
      try { fs.unlinkSync(gtmp); } catch { /* best effort */ }
      if (held) {
        try {
          const g = JSON.parse(readFileNoFollow(guardPath));
          if (g && g.nonce === gnonce) fs.unlinkSync(guardPath);
        } catch { /* already gone */ }
      }
    }
  }

  _requireOpen() {
    if (!this._locked) throw storeError('STORE_CLOSED', 'store is not open');
  }

  /** Releases the lock (only if the file still carries OUR nonce). Idempotent. */
  close() {
    if (!this._locked) return;
    this._locked = false;
    activeNonces.delete(this.nonce);
    try {
      const info = parseLock(readFileNoFollow(this.lockPath));
      if (info && info.nonce === this.nonce) fs.unlinkSync(this.lockPath);
    } catch { /* already gone */ }
  }

  /** Total bytes of the data files (blocks, WAL, quarantine, anomaly snapshot). Used for the disk-fill cap. */
  usedBytes() {
    let n = 0;
    for (const f of [this.blocksPath, this.pendingPath, this.rejectedPath, this.anomalyPath]) {
      try { n += fs.lstatSync(f).size; } catch (e) { if (e.code !== 'ENOENT') throw e; }
    }
    return n;
  }

  _appendLine(file, obj) {
    this._requireOpen();
    const line = serializeRecord(obj) + '\n'; // BEFORE touching the file: a bad record never counts as a storage failure
    let created = false;
    try { fs.lstatSync(file); } catch (e) { if (e.code === 'ENOENT') created = true; else throw e; }
    const fd = fs.openSync(file, C.O_WRONLY | C.O_APPEND | C.O_CREAT | NOFOLLOW, 0o600);
    try {
      fs.writeFileSync(fd, line);
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    if (created) fsyncDir(this.dir);
  }

  /** Parses a JSONL file strictly. Returns { items, truncatedTail }. allowTruncatedTail only forgives an unterminated, unparsable last line. */
  _readJsonl(file, label, allowTruncatedTail) {
    let text;
    try {
      text = readFileNoFollow(file);
    } catch (e) {
      if (e.code === 'ENOENT') return { items: [], truncatedTail: false };
      throw e;
    }
    if (text.length === 0) return { items: [], truncatedTail: false };
    const lines = text.split('\n');
    const last = lines.pop(); // '' when the file ends with a newline
    const items = [];
    const parse = (s, n, tail) => {
      let v;
      try {
        v = JSON.parse(s);
      } catch (e) {
        if (tail) return undefined;
        throw storeError('STORE_CORRUPT', `${label} line ${n}: unparsable JSON (${e.message})`, { file, line: n });
      }
      if (v === null || typeof v !== 'object' || Array.isArray(v)) {
        throw storeError('STORE_CORRUPT', `${label} line ${n}: not a JSON object`, { file, line: n });
      }
      return v;
    };
    lines.forEach((s, i) => items.push(parse(s, i + 1, false)));
    let truncatedTail = false;
    if (last !== '') {
      const n = lines.length + 1;
      const v = parse(last, n, allowTruncatedTail);
      if (v === undefined) {
        truncatedTail = true;
      } else if (allowTruncatedTail) {
        items.push(v); // complete JSON object that only lacks its newline
      } else {
        throw storeError('STORE_CORRUPT', `${label} line ${n}: trailing partial line (missing newline); file was truncated or not written completely`, { file, line: n });
      }
    }
    return { items, truncatedTail };
  }

  /** Every line must parse. Any bad or partial line throws STORE_CORRUPT naming the line number. */
  loadBlocks() {
    return this._readJsonl(this.blocksPath, 'blocks.jsonl', false).items;
  }

  appendBlock(block) {
    this._appendLine(this.blocksPath, block);
  }

  appendPending(entry) {
    this._appendLine(this.pendingPath, entry);
  }

  /**
   * Returns { entries, truncatedTail }. Corruption anywhere except a single truncated final line throws.
   * A truncated final line is dropped from the file too, so later appends do not glue onto it.
   */
  loadPending() {
    const { items, truncatedTail } = this._readJsonl(this.pendingPath, 'pending.wal', true);
    if (truncatedTail) {
      this._requireOpen();
      this.rewritePending(items);
    }
    return { entries: items, truncatedTail };
  }

  /** Atomically replaces pending.wal with exactly these entries (temp file + fsync + rename + dir fsync). */
  rewritePending(entries) {
    this._requireOpen();
    const tmp = `${this.pendingPath}.tmp-${process.pid}`;
    writeFileDurable(tmp, entries.map((e) => serializeRecord(e) + '\n').join(''));
    fs.renameSync(tmp, this.pendingPath);
    fsyncDir(this.dir);
  }

  clearPending() {
    this.rewritePending([]);
  }

  /** Drops the sealed entries from the WAL, keeping any that arrived since. */
  rewritePendingAfterSeal(sealedEntryIds) {
    const sealed = new Set(sealedEntryIds);
    const { items } = this._readJsonl(this.pendingPath, 'pending.wal', true);
    this.rewritePending(items.filter((e) => !sealed.has(e.id)));
  }

  /** Appends a record of a pending entry that was refused on replay. */
  quarantine(entry, reason) {
    const rejectedAt = new Date().toISOString();
    try {
      this._appendLine(this.rejectedPath, { rejectedAt, reason: String(reason), entry });
    } catch (e) {
      if (e.code !== 'RECORD_UNSERIALIZABLE') throw e;
      // e.g. an entry nested so deeply that JSON.stringify overflows: keep a stub so nothing vanishes silently
      this._appendLine(this.rejectedPath, { rejectedAt, reason: String(reason), entry: null, note: 'original entry could not be serialised', id: entry && typeof entry.id === 'string' ? entry.id.slice(0, 128) : null });
    }
  }

  saveAnomalyState(state) {
    this._requireOpen();
    const tmp = `${this.anomalyPath}.tmp-${process.pid}`;
    writeFileDurable(tmp, JSON.stringify(state));
    fs.renameSync(tmp, this.anomalyPath);
    fsyncDir(this.dir);
  }

  /** Returns the parsed snapshot or null if absent. Throws if the file is corrupt (callers may start fresh). */
  loadAnomalyState() {
    let text;
    try {
      text = readFileNoFollow(this.anomalyPath);
    } catch (e) {
      if (e.code === 'ENOENT') return null;
      throw e;
    }
    return JSON.parse(text);
  }
}

module.exports = { FileStore, serializeRecord, pidAlive, pidStartToken };
