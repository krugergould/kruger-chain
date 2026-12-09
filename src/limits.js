'use strict';

/** Structural limits every untrusted entry must satisfy BEFORE it is hashed, verified, stored or serialised. */
const LIMITS = Object.freeze({
  MAX_DEPTH: 32, // nesting depth of containers; the entry object itself is depth 1
  MAX_NODES: 10000, // count of ALL values (containers and primitives)
  MAX_STRING: 65536, // bytes (UTF-8) per string, object keys included
  MAX_KEYS_PER_OBJECT: 1000,
  MAX_ARRAY_LEN: 10000,
});

function reject(msg) {
  const e = new RangeError(`entry limits: ${msg}`);
  e.code = 'ENTRY_LIMITS';
  return e;
}

/**
 * Iterative (no recursion, so no input can overflow the stack, whatever its depth or shape, cycles included:
 * a cycle trips MAX_DEPTH or MAX_NODES). Throws RangeError{code:'ENTRY_LIMITS'} on violation, TypeError for a non-object.
 */
function assertEntryLimits(entry, limits = LIMITS) {
  const L = { ...LIMITS, ...limits };
  if (entry === null || typeof entry !== 'object' || Array.isArray(entry)) throw new TypeError('entry must be an object');
  let nodes = 0;
  const stack = [entry, 1]; // flat [value, depth, value, depth, ...]
  while (stack.length) {
    const depth = stack.pop();
    const v = stack.pop();
    if (typeof v === 'string') {
      if (Buffer.byteLength(v, 'utf8') > L.MAX_STRING) throw reject(`string longer than ${L.MAX_STRING} bytes`);
      continue;
    }
    if (v === null || typeof v !== 'object') continue;
    if (depth > L.MAX_DEPTH) throw reject(`nesting deeper than ${L.MAX_DEPTH}`);
    if (Array.isArray(v)) {
      if (v.length > L.MAX_ARRAY_LEN) throw reject(`array longer than ${L.MAX_ARRAY_LEN}`);
      nodes += v.length;
      if (nodes > L.MAX_NODES) throw reject(`more than ${L.MAX_NODES} values`);
      for (let i = 0; i < v.length; i++) stack.push(v[i], depth + 1);
    } else {
      const keys = Object.keys(v);
      if (keys.length > L.MAX_KEYS_PER_OBJECT) throw reject(`object with more than ${L.MAX_KEYS_PER_OBJECT} keys`);
      nodes += keys.length;
      if (nodes > L.MAX_NODES) throw reject(`more than ${L.MAX_NODES} values`);
      for (const k of keys) {
        if (Buffer.byteLength(k, 'utf8') > L.MAX_STRING) throw reject(`key longer than ${L.MAX_STRING} bytes`);
        stack.push(v[k], depth + 1);
      }
    }
  }
}

module.exports = { LIMITS, assertEntryLimits };
