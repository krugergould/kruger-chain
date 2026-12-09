'use strict';
// Durable file storage for the ledger. Zero dependencies.
//   dir/blocks.jsonl     one sealed block per line (append-only)
//   dir/pending.wal      one pending entry per line (write-ahead log)
//   dir/pending.rejected quarantined pending entries (never applied), one JSON record per line
//   dir/anomaly.json     detector snapshot (atomic temp + rename; not security critical)
//   dir/lock             single-writer lock holding the owner pid
// Files are created 0600 and the directory 0700. Everything fails closed: a line that does not
// parse is an error, never skipped. The only tolerated artifact is ONE truncated final line of
// pending.wal (a crash in the middle of an append), which is reported and dropped.
const fs = require('node:fs');
const path = require('node:path');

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

function writeFileDurable(file, data) {
  const fd = fs.openSync(file, 'w', 0o600);
  try {
    fs.writeFileSync(fd, data);
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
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
  }

  /** Creates the directory (0700) and takes the single-writer lock. Throws if another live process holds it. */
  open() {
    if (this._locked) return this;
    fs.mkdirSync(this.dir, { recursive: true, mode: 0o700 });
    for (let attempt = 0; attempt < 3; attempt++) {
      let fd;
      try {
        fd = fs.openSync(this.lockPath, 'wx', 0o600);
      } catch (e) {
        if (e.code !== 'EEXIST') throw e;
        let raw = '';
        try { raw = fs.readFileSync(this.lockPath, 'utf8').trim(); } catch (e2) { if (e2.code === 'ENOENT') continue; throw e2; }
        const pid = /^\d+$/.test(raw) ? Number(raw) : NaN;
        if (!Number.isInteger(pid) || pid <= 0) {
          throw storeError('STORE_LOCKED', `store lock file ${this.lockPath} is unreadable; remove it manually once you are sure no other process is using ${this.dir}`);
        }
        if (pidAlive(pid)) throw storeError('STORE_LOCKED', `store ${this.dir} is locked by live process ${pid}`, { pid });
        try { fs.unlinkSync(this.lockPath); } catch (e3) { if (e3.code !== 'ENOENT') throw e3; } // stale lock: owner is dead
        continue;
      }
      try {
        fs.writeFileSync(fd, String(process.pid));
        fs.fsyncSync(fd);
      } finally {
        fs.closeSync(fd);
      }
      this._locked = true;
      fsyncDir(this.dir);
      return this;
    }
    throw storeError('STORE_LOCKED', `could not acquire store lock in ${this.dir}`);
  }

  _requireOpen() {
    if (!this._locked) throw storeError('STORE_CLOSED', 'store is not open');
  }

  /** Releases the lock. Idempotent. */
  close() {
    if (!this._locked) return;
    this._locked = false;
    try {
      if (fs.readFileSync(this.lockPath, 'utf8').trim() === String(process.pid)) fs.unlinkSync(this.lockPath);
    } catch { /* already gone */ }
  }

  _appendLine(file, obj) {
    this._requireOpen();
    const created = !fs.existsSync(file);
    const fd = fs.openSync(file, 'a', 0o600);
    try {
      fs.writeFileSync(fd, JSON.stringify(obj) + '\n');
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
      text = fs.readFileSync(file, 'utf8');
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
    writeFileDurable(tmp, entries.map((e) => JSON.stringify(e) + '\n').join(''));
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
    this._appendLine(this.rejectedPath, { rejectedAt: new Date().toISOString(), reason: String(reason), entry });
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
      text = fs.readFileSync(this.anomalyPath, 'utf8');
    } catch (e) {
      if (e.code === 'ENOENT') return null;
      throw e;
    }
    return JSON.parse(text);
  }
}

module.exports = { FileStore };
