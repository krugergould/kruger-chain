'use strict';
const { createHash } = require('node:crypto');

function fail(path, msg) {
  throw new TypeError(`canonicalize: ${msg} at ${path || '<root>'}`);
}

function isPlainObject(v) {
  const p = Object.getPrototypeOf(v);
  return p === Object.prototype || p === null;
}

function walk(value, path, stack) {
  if (value === null) return 'null';
  switch (typeof value) {
    case 'string': return JSON.stringify(value);
    case 'boolean': return value ? 'true' : 'false';
    case 'number':
      if (!Number.isFinite(value)) fail(path, `non-finite number (${value})`);
      return Object.is(value, -0) ? '0' : JSON.stringify(value);
    case 'undefined': return fail(path, 'undefined is not allowed');
    case 'function': return fail(path, 'function is not allowed');
    case 'symbol': return fail(path, 'symbol is not allowed');
    case 'bigint': return fail(path, 'bigint is not allowed (use a string)');
  }
  if (stack.has(value)) fail(path, 'cyclic reference');
  stack.add(value);
  let out;
  if (Array.isArray(value)) {
    const parts = [];
    for (let i = 0; i < value.length; i++) {
      if (!(i in value)) fail(`${path}[${i}]`, 'sparse array hole');
      parts.push(walk(value[i], `${path}[${i}]`, stack));
    }
    out = '[' + parts.join(',') + ']';
  } else if (isPlainObject(value)) {
    const keys = Object.keys(value).sort();
    out = '{' + keys.map((k) => JSON.stringify(k) + ':' + walk(value[k], `${path}.${k}`, stack)).join(',') + '}';
  } else {
    fail(path, `unsupported object type (${value.constructor && value.constructor.name})`);
  }
  stack.delete(value);
  return out;
}

/** Deterministic JSON: keys sorted (code-unit order), no whitespace. Throws TypeError on unsupported input. */
function canonicalize(value) {
  return walk(value, '', new Set());
}

function sha256Hex(data) {
  return createHash('sha256').update(data).digest('hex');
}

module.exports = { canonicalize, sha256Hex };
