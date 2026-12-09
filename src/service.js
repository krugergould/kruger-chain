'use strict';
// Wires Ledger + FileStore + AnomalyDetector + HTTP server, with fail-closed startup.
const { Ledger, assertEntryLimits } = require('./ledger');
const { FileStore } = require('./store');
const { AnomalyDetector, AnomalyLog } = require('./anomaly');
const { createServer, sealAndPersist, attachLogger, createLogger, FLAG_DESCRIPTIONS } = require('./server');
const { entryHash } = require('./crypto');
const fs = require('node:fs');

function fail(code, message, errors) {
  const e = new Error(message);
  e.code = code;
  if (errors) e.errors = errors;
  return e;
}

const SAFE_FLAGS = new Set(Object.keys(FLAG_DESCRIPTIONS));
const clip = (v, n) => (typeof v === 'string' ? v.slice(0, n) : null);

/** A persisted anomaly record reduced to known fields. Nothing but ids, ts, score and flag names is ever kept: no payload. */
function sanitizeAnomalyRecord(r) {
  if (!r || typeof r !== 'object' || !Array.isArray(r.flags)) return null;
  const flags = r.flags.filter((f) => typeof f === 'string' && SAFE_FLAGS.has(f));
  if (!flags.length || typeof r.score !== 'number' || !Number.isFinite(r.score)) return null;
  return { entryId: clip(r.entryId, 128), actor: clip(r.actor, 128), ts: clip(r.ts, 64), score: r.score, flags };
}

/**
 * openService({ dataDir, config }) -> { ledger, store, detector, anomalyLog, server, recovery, seal(), effectiveConfig(), close() }
 * Throws (and releases the lock) if the stored chain is corrupt, tampered with, or contradicts config.pinnedCheckpoint.
 * The returned server is NOT listening.
 * Extra config: requireExisting (default false; true => STORE_MISSING instead of creating a genesis block when blocks.jsonl is
 * absent or empty), logLevel ('silent' default | 'warn' | 'info'), logSink (function(line) | { write(line) }; default stderr),
 * flagFirstSeenAllowlisted (default false). With logLevel 'info' a `server_start` line is written when the server begins listening.
 */
function openService({ dataDir, config = {} } = {}) {
  const cfg = config || {};
  if (cfg.requireAllowlist === true && !(Array.isArray(cfg.allowedActors) && cfg.allowedActors.length > 0)) {
    throw fail('ALLOWLIST_REQUIRED', 'refusing to start: requireAllowlist is set but allowedActors is empty');
  }
  const logger = createLogger({ sink: cfg.logSink, level: cfg.logLevel === undefined ? 'silent' : cfg.logLevel }); // throws on a bad level
  // Notices: to config.log if given; otherwise to the structured log, or (library default, silent) to console.warn as before.
  const log = (msg) => {
    logger.warn('notice', { message: String(msg).slice(0, 300) });
    if (typeof cfg.log === 'function') cfg.log(msg);
    else if (logger.level === 'silent') console.warn(msg); // eslint-disable-line no-console
  };
  const baseClock = typeof cfg.clock === 'function' ? cfg.clock : Date.now;
  let replayTs = null; // while replaying the WAL, entries are judged against their own ts (the skew window has passed)
  const clock = () => (replayTs === null ? baseClock() : replayTs);
  const ledgerOpts = { clock };
  if (cfg.skewMs !== undefined) ledgerOpts.skewMs = cfg.skewMs;

  const store = new FileStore(dataDir);
  if (cfg.requireExisting === true && !fs.existsSync(store.blocksPath)) {
    // before store.open(): nothing is created (no directory, no genesis, no lock)
    throw fail('STORE_MISSING', `no ledger found in ${store.dir} (blocks.jsonl does not exist); refusing to create a new one. Check --data-dir, or run \`kruger serve\` without requireExisting to initialise a fresh ledger`);
  }
  store.open();
  if (store.reclaimed) logger.warn('lock_reclaimed', { pid: store.reclaimed.pid, startedAt: store.reclaimed.startedAt });
  let timers = [];
  let server = null;
  try {
    const blocks = store.loadBlocks();

    if (cfg.pinnedCheckpoint) {
      const r = Ledger.verifyAgainstCheckpoint(blocks, cfg.pinnedCheckpoint);
      if (!r.valid) throw fail('CHECKPOINT_FAILED', `refusing to start: pinned checkpoint check failed: ${r.errors[0].code}: ${r.errors[0].message}`, r.errors);
    }

    let ledger;
    if (blocks.length === 0) {
      if (cfg.requireExisting === true) throw fail('STORE_MISSING', `no ledger found in ${store.dir} (blocks.jsonl is empty); refusing to create a new one`);
      ledger = new Ledger(ledgerOpts); // creates genesis
      store.appendBlock(ledger.blocks[0]);
      logger.info('ledger_created', { ledger: ledger.id });
    } else {
      try {
        ledger = new Ledger({ ...ledgerOpts, blocks });
      } catch (e) {
        const errs = Array.isArray(e.errors) ? e.errors : [];
        const shown = errs.slice(0, 3).map((x) => `block ${x.blockIndex === null || x.blockIndex === undefined ? '?' : x.blockIndex} ${x.code} (${x.message})`).join('; ');
        const more = errs.length > 3 ? `; and ${errs.length - 3} more` : '';
        throw fail('CHAIN_INVALID', `refusing to start: stored chain failed validation: ${errs.length || 1} error(s): ${shown || e.message}${more}. Inspect ${store.blocksPath} (run \`kruger verify --data-dir ${store.dir}\` on a COPY for the full list); recovery steps: SECURITY.md#recovering-from-a-corrupt-chain`, e.errors);
      }
    }

    // Replay the write-ahead log. Nothing is applied without validation; nothing refused is dropped silently.
    const recovery = { replayed: 0, alreadySealed: 0, quarantined: [], truncatedTail: false, anomalyStateReset: false };
    const pending = store.loadPending();
    recovery.truncatedTail = pending.truncatedTail;
    if (pending.truncatedTail) log('kruger: pending.wal ended in a truncated line (crash during append); the partial entry was dropped');
    const sealed = new Map();
    for (const b of ledger.blocks) for (const en of b.entries) sealed.set(en.id, entryHash(en));
    let dropped = false;
    for (const en of pending.entries) {
      let reason = null;
      try {
        assertEntryLimits(en); // FIRST: nothing below may hash, recurse into or re-serialise an entry that violates the limits
        if (sealed.has(en.id) && sealed.get(en.id) === entryHash(en)) {
          // crash between writing the block and rewriting the WAL: already committed, not an error
          recovery.alreadySealed++;
          dropped = true;
          continue;
        }
        const t = Date.parse(en.ts);
        replayTs = Number.isNaN(t) ? null : t;
        ledger.append(en);
        recovery.replayed++;
      } catch (e) {
        reason = e && e.code ? `${e.code}: ${e.message}` : String(e && e.message);
      } finally {
        replayTs = null;
      }
      if (reason !== null) {
        store.quarantine(en, reason);
        const shownId = typeof en.id === 'string' ? en.id.slice(0, 128) : null;
        recovery.quarantined.push({ id: shownId, reason });
        dropped = true;
        log(`kruger: quarantined pending entry ${shownId}: ${reason} (see pending.rejected)`);
      }
    }
    if (dropped) store.rewritePending(ledger.pending.map((e) => structuredClone(e)));
    logger[recovery.quarantined.length || recovery.truncatedTail ? 'warn' : 'info']('wal_recovery', {
      replayed: recovery.replayed, alreadySealed: recovery.alreadySealed, quarantined: recovery.quarantined.length, truncatedTail: recovery.truncatedTail });

    const detector = new AnomalyDetector(cfg.anomaly);
    try {
      const snap = store.loadAnomalyState();
      if (snap) detector.restore(snap);
    } catch (e) {
      recovery.anomalyStateReset = true;
      log(`kruger: anomaly.json unusable (${e.message}); starting the detector fresh`);
      detector.restore({ v: 1, actors: [] });
    }
    const anomalyLog = new AnomalyLog(cfg.anomalyLogSize);
    try { // the recent flagged-entry list survives restarts (additive field of anomaly.json; older snapshots simply lack it)
      const saved = (store.loadAnomalyState() || {}).anomalyLog;
      if (Array.isArray(saved)) {
        for (const r of saved.slice(0, anomalyLog.capacity).reverse().map(sanitizeAnomalyRecord)) {
          if (r) anomalyLog.record({ id: r.entryId, actor: r.actor, ts: r.ts }, { score: r.score, flags: r.flags });
        }
      }
    } catch { /* already reported above when the snapshot was unusable */ }

    attachLogger(ledger, store, logger);
    let saveSoon = null;
    server = createServer({
      ledger, store, detector, anomalyLog, config: cfg, logger,
      onAnomaly: () => { if (!saveSoon) { saveSoon = setTimeout(() => { saveSoon = null; saveDetector(); }, 1000); saveSoon.unref(); } },
    });
    const effectiveConfig = () => server.effectiveConfig();
    server.on('listening', () => {
      const a = server.address();
      logger.info('server_start', { ledger: ledger.id, head: { index: ledger.blocks.length - 1, hash: ledger.head.hash }, port: a && typeof a === 'object' ? a.port : null, config: effectiveConfig() });
    });

    function saveDetector() {
      try { store.saveAnomalyState({ ...detector.snapshot(), anomalyLog: anomalyLog.list(anomalyLog.capacity) }); } catch (e) { log(`kruger: could not save anomaly state: ${e.message}`); }
    }
    const every = (ms, fn) => { const t = setInterval(fn, ms); t.unref(); timers.push(t); };
    if (cfg.autoSealMs > 0) {
      every(cfg.autoSealMs, () => {
        try { sealAndPersist(ledger, store); } catch (e) { logger.error('auto_seal_failed', { code: e.code || null }); if (typeof cfg.log === 'function') cfg.log(`kruger: auto-seal failed: ${e.message}`); else if (logger.level === 'silent') console.warn(`kruger: auto-seal failed: ${e.message}`); } // eslint-disable-line no-console
      });
    }
    every(cfg.anomalySaveMs > 0 ? cfg.anomalySaveMs : 30000, saveDetector);

    let closed = null;
    const close = () => {
      if (closed) return closed;
      timers.forEach(clearInterval);
      timers = [];
      if (saveSoon) { clearTimeout(saveSoon); saveSoon = null; }
      closed = new Promise((resolve) => {
        const finish = () => { saveDetector(); store.close(); resolve(); };
        if (server.listening) { server.close(finish); server.closeAllConnections(); } else finish();
      });
      return closed;
    };

    return { ledger, store, detector, anomalyLog, server, recovery, seal: (now) => sealAndPersist(ledger, store, now), effectiveConfig, close };
  } catch (e) {
    timers.forEach(clearInterval);
    store.close();
    throw e;
  }
}

module.exports = { openService };
