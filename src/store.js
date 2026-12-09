'use strict';
// Durable file storage for the ledger. Zero dependencies.
//   dir/blocks.jsonl     one sealed block per line (append-only)
//   dir/pending.wal      one pending entry per line (write-ahead log)
//   dir/pending.rejected quarantined pending entries (never applied), one JSON record per line
//   dir/anomaly.json     detector snapshot (atomic temp + rename; not security critical)
//   dir/lock             single-writer lock: JSON { pid, nonce, startedAt, host } (see FileStore#open)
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

function pidAlive(pid) {
  try {
    process.kill(pid, 0);
    return true;
  } catch (e) {
    return e.code === 'EPERM';
  }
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

/** Returns { pid, nonce, host } or null if unreadable. A legacy lock (plain pid) has no nonce and no host. */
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
  if (info.pid === process.pid) return info.nonce !== undefined && activeNonces.has(info.nonce);
  return true;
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
    this.nonce = crypto.randomBytes(16).toString('hex'); // identifies this instance (and incarnation) in the lock file
  }

  /**
   * Creates the directory (0700) and takes the single-writer lock. Throws STORE_LOCKED if another live holder owns it.
   * The lock file is JSON { pid, nonce, startedAt, host }. A lock is LIVE only if its pid is alive AND the host matches
   * os.hostname() AND (pid !== process.pid OR its nonce belongs to a FileStore instance of this process that still holds it).
   * So a lock naming our own pid with an unknown nonce (a previous incarnation, e.g. node is PID 1 in every container) is stale.
   * Stale locks are reclaimed atomically: rename to a unique tombstone (only one racer's rename succeeds), then create the new
   * lock with O_EXCL; whoever loses re-reads. If a rename displaced a FRESH lock (it appeared between our read and our rename)
   * it is linked back and we re-check. Limits: a reused pid on the same host looks live (remove the lock by hand).
   */
  open() {
    if (this._locked) return this;
    fs.mkdirSync(this.dir, { recursive: true, mode: 0o700 });
    const host = os.hostname();
    for (let attempt = 0; attempt < 10; attempt++) {
      let fd;
      try {
        fd = fs.openSync(this.lockPath, C.O_WRONLY | C.O_CREAT | C.O_EXCL | NOFOLLOW, 0o600);
      } catch (e) {
        if (e.code !== 'EEXIST') throw e;
        let raw;
        try { raw = readFileNoFollow(this.lockPath); } catch (e2) { if (e2.code === 'ENOENT') continue; throw e2; }
        const info = parseLock(raw);
        if (info === null) {
          throw storeError('STORE_LOCKED', `store lock file ${this.lockPath} is unreadable; remove it manually once you are sure no other process is using ${this.dir}`);
        }
        if (lockIsLive(info)) throw storeError('STORE_LOCKED', `store ${this.dir} is locked by live process ${info.pid}`, { pid: info.pid });
        const tomb = `${this.lockPath}.stale-${process.pid}-${this.nonce.slice(0, 8)}-${crypto.randomBytes(4).toString('hex')}`;
        try {
          fs.renameSync(this.lockPath, tomb);
        } catch (e3) {
          if (e3.code === 'ENOENT') continue; // another racer reclaimed it first
          throw e3;
        }
        let moved = null;
        try { moved = readFileNoFollow(tomb); } catch { /* unreadable tombstone: treat as displaced */ }
        if (moved !== raw) { try { fs.linkSync(tomb, this.lockPath); } catch { /* someone else took the name; the loop re-checks */ } }
        try { fs.unlinkSync(tomb); } catch { /* best effort */ }
        continue;
      }
      try {
        fs.writeFileSync(fd, JSON.stringify({ pid: process.pid, nonce: this.nonce, startedAt: new Date().toISOString(), host }));
        fs.fsyncSync(fd);
      } catch (e) {
        try { fs.closeSync(fd); } catch { /* ignore */ }
        try { fs.unlinkSync(this.lockPath); } catch { /* ignore */ }
        throw e;
      }
      fs.closeSync(fd);
      this._locked = true;
      activeNonces.add(this.nonce);
      fsyncDir(this.dir);
      return this;
    }
    throw storeError('STORE_LOCKED', `could not acquire store lock in ${this.dir}`);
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

module.exports = { FileStore, serializeRecord };
