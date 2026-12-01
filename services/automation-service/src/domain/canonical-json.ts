import { createHash } from 'node:crypto';
import { CANONICAL_JSON_MAX_DEPTH } from '../models/automation-constants.js';

export class CanonicalJsonError extends Error {
  override readonly name = 'CanonicalJsonError';
}

const KEY_PATTERN = /^[A-Za-z][A-Za-z0-9_]{0,63}$/;

export function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return false;
  const prototype = Object.getPrototypeOf(value) as unknown;
  return prototype === Object.prototype || prototype === null;
}

function encode(value: unknown, depth: number): string {
  if (depth > CANONICAL_JSON_MAX_DEPTH) throw new CanonicalJsonError('Value nesting is too deep');
  if (value === null) return 'null';
  switch (typeof value) {
    case 'boolean':
      return value ? 'true' : 'false';
    case 'string':
      return JSON.stringify(value);
    case 'number':
      if (!Number.isFinite(value) || Object.is(value, -0)) {
        throw new CanonicalJsonError('Numbers must be finite and must not be negative zero');
      }
      return JSON.stringify(value);
    case 'object':
      break;
    default:
      throw new CanonicalJsonError('Only JSON values are allowed');
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => encode(item, depth + 1)).join(',')}]`;
  }
  if (!isPlainObject(value)) throw new CanonicalJsonError('Only plain JSON objects are allowed');
  if (Object.getOwnPropertySymbols(value).length > 0) {
    throw new CanonicalJsonError('Symbol keys are not allowed');
  }
  const keys = Object.keys(value).sort();
  return `{${keys
    .map((key) => {
      if (!KEY_PATTERN.test(key)) throw new CanonicalJsonError('Object key is not allowed');
      return `${JSON.stringify(key)}:${encode(value[key], depth + 1)}`;
    })
    .join(',')}}`;
}

/**
 * Deterministic JSON: sorted keys, no whitespace, plain objects and finite numbers only. Keys are
 * restricted so MongoDB operators (`$...`) and dotted paths can never be smuggled into storage.
 */
export function canonicalJson(value: unknown): string {
  return encode(value, 0);
}

export function canonicalJsonByteLength(value: unknown): number {
  return Buffer.byteLength(canonicalJson(value), 'utf8');
}

/** Versioned, domain-separated digest; changing any part of the tuple changes the hash. */
export function domainHash(domain: string, parts: readonly (string | number)[]): string {
  const digest = createHash('sha256')
    .update(JSON.stringify([domain, ...parts]), 'utf8')
    .digest('hex');
  return `sha256:${digest}`;
}

export const SHA256_DIGEST_PATTERN = /^sha256:[0-9a-f]{64}$/;
