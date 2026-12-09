'use strict';
// Consistent backups of a data directory that a server may be appending to, plus backup verification and a data-dir inspector.
//
// Why the copy order matters (the server seals like this: append block line -> fsync -> rewrite pending.wal without the sealed
// entries): we copy pending.wal FIRST and blocks.jsonl SECOND. An entry sealed in between then appears in both copies, which
// startup recovery handles (it drops WAL entries that are already in a block). The opposite order could copy a chain without the
// new block and a WAL without its entries, losing them. Both files are cut at the last complete newline, so a block or WAL line
// that is half written at that instant is never copied. The `lock` file, lock guards and `.*-tmp-*` temp files are never copied.
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { Ledger } = require('./ledger');

const C = fs.constants;
const NOFOLLOW = C.O_NOFOLLOW || 0;
const MANIFEST = 'MANIFEST.json';
// copy order is significant (see above)
const DATA_FILES = ['pending.wal', 'blocks.jsonl', 'pending.rejected', 'anomaly.json'];
const LINE_FILES = new Set(['pending.wal', 'blocks.jsonl', 'pending.rejected']);

class BackupError extends Error {
  constructor(message, code = 'BACKUP_ERROR') { super(message); this.code = code; }
}

const sha256 = (buf) => crypto.createHash('sha256').update(buf).digest('hex');

function readNoFollow(file) {
  let fd;
  try {
    fd = fs.openSync(file, C.O_RDONLY | NOFOLLOW);
  } catch (e) {
    if (e.code === 'ENOENT') return null;
    throw new BackupError(`cannot read ${file}: ${e.code || e.message}`);
  }
  try {
    if (!fs.fstatSync(fd).isFile()) throw new BackupError(`${file} is not a regular file`);
    return fs.readFileSync(fd);
  } finally {
    fs.closeSync(fd);
  }
}

/** Bytes up to and including the last newline (empty buffer if there is none). */
function completeLines(buf) {
  const i = buf.lastIndexOf(0x0a);
  return i === -1 ? buf.subarray(0, 0) : buf.subarray(0, i + 1);
}

function fsyncDir(dir) {
  let fd;
  try { fd = fs.openSync(dir, 'r'); fs.fsyncSync(fd); } catch { /* some platforms cannot fsync a directory */ } finally { if (fd !== undefined) fs.closeSync(fd); }
}

function writeDurable(file, data) {
  const fd = fs.openSync(file, C.O_WRONLY | C.O_CREAT | C.O_EXCL | NOFOLLOW, 0o600);
  try { fs.writeFileSync(fd, data); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
}

function parseLines(buf) {
  const text = buf.toString('utf8');
  const lines = text.split('\n');
  if (lines[lines.length - 1] === '') lines.pop();
  const items = [];
  const errors = [];
  lines.forEach((l, i) => { try { items.push(JSON.parse(l)); } catch { errors.push({ blockIndex: i, code: 'PARSE', message: `line ${i + 1} of blocks.jsonl is not valid JSON` }); } });
  return { items, errors };
}

/** Validates a blocks.jsonl buffer. Returns { valid, errors, blocks, head, ledger }. */
function checkChainBuffer(buf) {
  const { items, errors } = parseLines(buf);
  if (errors.length) return { valid: false, errors, blocks: items.length, head: null, ledger: null };
  const r = Ledger.validate(items);
  const h = items.length ? items[items.length - 1] : null;
  return { valid: r.valid, errors: r.errors, blocks: items.length, head: h && r.valid ? { index: h.index, hash: h.hash, ts: h.ts } : null, ledger: items[0] ? items[0].hash : null };
}

/**
 * Backs up dataDir into outDir (must not exist or be an empty directory). Safe while a server is running.
 * Returns { outDir, files: {name:{bytes,sha256}}, head, ledger, blocks, chainValid, errors, manifest }.
 */
function createBackup({ dataDir, outDir, now = () => new Date() }) {
  if (!dataDir || !outDir) throw new BackupError('backup needs a data directory and an output directory');
  const src = path.resolve(dataDir);
  const dst = path.resolve(outDir);
  if (dst === src || dst.startsWith(src + path.sep)) throw new BackupError('refusing to back up into the data directory itself');
  if (!fs.existsSync(path.join(src, 'blocks.jsonl'))) throw new BackupError(`no ledger found in ${dataDir} (no blocks.jsonl)`, 'NO_LEDGER');
  const st = fs.lstatSync(dst, { throwIfNoEntry: false });
  if (st) {
    if (!st.isDirectory() || st.isSymbolicLink()) throw new BackupError(`refusing to use ${outDir}: not a plain directory`, 'DEST_NOT_EMPTY');
    if (fs.readdirSync(dst).length > 0) throw new BackupError(`refusing to overwrite ${outDir}: it is not empty`, 'DEST_NOT_EMPTY');
    fs.chmodSync(dst, 0o700);
  } else {
    fs.mkdirSync(dst, { recursive: true, mode: 0o700 });
  }
  const files = {};
  let chainBuf = null;
  for (const name of DATA_FILES) {
    let buf = readNoFollow(path.join(src, name));
    if (buf === null) continue;
    if (LINE_FILES.has(name)) buf = completeLines(buf);
    if (name === 'blocks.jsonl') chainBuf = buf;
    if (buf.length === 0 && name !== 'blocks.jsonl') continue;
    writeDurable(path.join(dst, name), buf);
    files[name] = { bytes: buf.length, sha256: sha256(buf) };
  }
  if (chainBuf === null || chainBuf.length === 0) {
    throw new BackupError(`blocks.jsonl in ${dataDir} holds no complete block; nothing to back up`, 'NO_LEDGER');
  }
  const chain = checkChainBuffer(chainBuf);
  const manifest = {
    v: 1,
    createdAt: now().toISOString(),
    ledger: chain.ledger,
    blocks: chain.blocks,
    head: chain.head,
    checkpoint: chain.head && chain.ledger ? { index: chain.head.index, hash: chain.head.hash, ts: chain.head.ts, ledger: chain.ledger } : null,
    chainValid: chain.valid,
    files,
    note: 'pending.wal is copied before blocks.jsonl on purpose; restore by copying the files into an empty data dir and running `kruger verify`. Never copy a lock file.',
  };
  writeDurable(path.join(dst, MANIFEST), `${JSON.stringify(manifest, null, 2)}\n`);
  fsyncDir(dst);
  return { outDir: dst, files, head: chain.head, ledger: chain.ledger, blocks: chain.blocks, chainValid: chain.valid, errors: chain.errors, manifest };
}

/** Re-hashes every file named in MANIFEST.json, rejects extra files (lock, temp), and re-validates the chain. */
function verifyBackup(dir) {
  const errors = [];
  const err = (code, message) => errors.push({ code, message });
  const res = { ok: false, dir: path.resolve(dir), head: null, ledger: null, blocks: 0, errors, files: {} };
  const mbuf = (() => { try { return readNoFollow(path.join(dir, MANIFEST)); } catch (e) { err('MANIFEST_UNREADABLE', e.message); return null; } })();
  if (mbuf === null) { if (!errors.length) err('MANIFEST_MISSING', `${MANIFEST} not found in ${dir}: this is not a kruger backup`); return res; }
  let m;
  try { m = JSON.parse(mbuf.toString('utf8')); } catch { err('MANIFEST_INVALID', `${MANIFEST} is not valid JSON`); return res; }
  if (!m || typeof m !== 'object' || m.v !== 1 || !m.files || typeof m.files !== 'object') { err('MANIFEST_INVALID', `${MANIFEST} is not a version 1 manifest`); return res; }
  const present = new Set(fs.readdirSync(dir));
  present.delete(MANIFEST);
  for (const [name, meta] of Object.entries(m.files)) {
    if (!DATA_FILES.includes(name)) { err('MANIFEST_INVALID', `manifest lists unexpected file ${JSON.stringify(name)}`); continue; }
    present.delete(name);
    let buf;
    try { buf = readNoFollow(path.join(dir, name)); } catch (e) { err('FILE_UNREADABLE', e.message); continue; }
    if (buf === null) { err('FILE_MISSING', `${name} is listed in the manifest but missing`); continue; }
    const h = sha256(buf);
    res.files[name] = { bytes: buf.length, sha256: h, ok: h === meta.sha256 && buf.length === meta.bytes };
    if (h !== meta.sha256 || buf.length !== meta.bytes) err('FILE_HASH', `${name} does not match the manifest (modified or truncated since the backup was made)`);
    if (LINE_FILES.has(name) && buf.length && buf[buf.length - 1] !== 0x0a) err('FILE_TORN', `${name} does not end with a newline`);
    if (name === 'blocks.jsonl') {
      const c = checkChainBuffer(buf);
      res.head = c.head; res.ledger = c.ledger; res.blocks = c.blocks;
      if (!c.valid) for (const e of c.errors) errors.push({ ...e, file: name });
      if (c.valid && m.head && (m.head.hash !== c.head.hash || m.head.index !== c.head.index)) err('HEAD_MISMATCH', 'the chain head does not match the head recorded in the manifest');
    }
  }
  if (!m.files['blocks.jsonl']) err('FILE_MISSING', 'blocks.jsonl is not in the manifest');
  for (const extra of present) err('UNEXPECTED_FILE', `unexpected file ${JSON.stringify(extra)} in the backup (lock files and temp files must never be backed up)`);
  res.ok = errors.length === 0;
  return res;
}

/**
 * Read-only look at a data directory (works while a server runs). Never modifies anything.
 * Returns { ledger, blocks, head, chainValid, errors, pending, pendingTornTail, diskBytes, files, lock, consistent, problems }.
 */
function inspectDataDir(dataDir) {
  const dir = path.resolve(dataDir);
  const problems = [];
  const out = { dir, ledger: null, blocks: 0, head: null, chainValid: false, errors: [], pending: 0, pendingTornTail: false, diskBytes: 0, files: {}, lock: null, consistent: false, problems };
  let entries;
  try { entries = fs.readdirSync(dir); } catch (e) { throw new BackupError(`cannot read data directory ${dataDir}: ${e.code || e.message}`); }
  for (const name of entries) {
    const st = fs.lstatSync(path.join(dir, name), { throwIfNoEntry: false });
    if (st && st.isFile()) { out.files[name] = st.size; out.diskBytes += st.size; }
  }
  if (entries.some((n) => /^\..*-tmp-/.test(n))) problems.push('leftover temp files from an interrupted write (harmless, safe to delete when no server runs)');
  const blocksBuf = readNoFollow(path.join(dir, 'blocks.jsonl'));
  if (blocksBuf === null || blocksBuf.length === 0) {
    problems.push('no ledger: blocks.jsonl is missing or empty');
    return out;
  }
  if (blocksBuf[blocksBuf.length - 1] !== 0x0a) problems.push('blocks.jsonl ends in a partial line (a write in progress, or a torn write after a crash)');
  const c = checkChainBuffer(completeLines(blocksBuf));
  out.ledger = c.ledger; out.blocks = c.blocks; out.head = c.head; out.chainValid = c.valid; out.errors = c.errors;
  if (!c.valid) problems.push(`chain does not validate (${c.errors.length} error(s)); run: kruger verify --data-dir ${dataDir}`);
  const wal = readNoFollow(path.join(dir, 'pending.wal'));
  if (wal !== null && wal.length) {
    const good = completeLines(wal);
    out.pending = good.length ? good.toString('utf8').split('\n').length - 1 : 0;
    out.pendingTornTail = good.length !== wal.length;
    for (const l of good.toString('utf8').split('\n').filter(Boolean)) { try { JSON.parse(l); } catch { problems.push('pending.wal has a line that is not valid JSON'); break; } }
  }
  const lockBuf = readNoFollow(path.join(dir, 'lock'));
  if (lockBuf !== null) {
    let pid = null;
    try { const j = JSON.parse(lockBuf.toString('utf8')); pid = Number.isInteger(j.pid) ? j.pid : null; } catch { const t = lockBuf.toString('utf8').trim(); if (/^\d+$/.test(t)) pid = Number(t); }
    let alive = null;
    if (pid) { try { process.kill(pid, 0); alive = true; } catch (e) { alive = e.code === 'EPERM'; } }
    out.lock = { pid, alive };
  }
  out.consistent = out.chainValid && !problems.some((p) => !p.startsWith('leftover temp') && !p.startsWith('blocks.jsonl ends in a partial'));
  return out;
}

module.exports = { createBackup, verifyBackup, inspectDataDir, completeLines, checkChainBuffer, BackupError, MANIFEST, DATA_FILES };
