import { createHash } from 'node:crypto';
import { OfflineProtocolError } from './errors.js';
import { OFFLINE_PROTOCOL_LIMITS } from './limits.js';

const OBJECT_ID_PATTERN = /^[a-f0-9]{24}$/;
const OPAQUE_ID_PATTERN = /^[A-Za-z0-9_-]{1,128}$/;
const FINGERPRINT_PATTERN = /^sha256:[a-f0-9]{64}$/;
const CAPABILITY_KEY_PATTERN = /^[a-z][a-z0-9._-]{0,63}$/;
/** Unpadded base64url for exactly 32 bytes (43 chars, zero tail padding bits). */
export const BASE64URL_32_PATTERN = /^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/;
/** Unpadded base64url for exactly 64 bytes (86 chars, zero tail padding bits). */
export const BASE64URL_64_PATTERN = /^[A-Za-z0-9_-]{85}[AQgw]$/;

export function assertNoControlCharacters(value: string, label: string): void {
  for (const character of value) {
    const code = character.codePointAt(0) ?? 0;
    if (code <= 0x1f || code === 0x7f) {
      throw new OfflineProtocolError(
        'VALIDATION_ERROR',
        `${label} must not contain control characters`,
      );
    }
  }
}

export function assertObjectId(value: string, label: string): string {
  if (!OBJECT_ID_PATTERN.test(value)) {
    throw new OfflineProtocolError('VALIDATION_ERROR', `Invalid ${label}`);
  }
  return value;
}

export function assertOpaqueId(value: string, label: string): string {
  if (
    value.length < OFFLINE_PROTOCOL_LIMITS.opaqueIdMin ||
    value.length > OFFLINE_PROTOCOL_LIMITS.opaqueIdMax ||
    !OPAQUE_ID_PATTERN.test(value)
  ) {
    throw new OfflineProtocolError('VALIDATION_ERROR', `Invalid ${label}`);
  }
  assertNoControlCharacters(value, label);
  return value;
}

export function assertFingerprint(value: string, label: string): string {
  if (!FINGERPRINT_PATTERN.test(value)) {
    throw new OfflineProtocolError('VALIDATION_ERROR', `Invalid ${label}`);
  }
  return value;
}

export function assertCapabilityKey(value: string): string {
  if (!CAPABILITY_KEY_PATTERN.test(value)) {
    throw new OfflineProtocolError('VALIDATION_ERROR', 'Invalid capabilityKey');
  }
  return value;
}

export function assertSafeNonNegativeInteger(value: number, label: string): number {
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new OfflineProtocolError('VALIDATION_ERROR', `Invalid ${label}`);
  }
  return value;
}

export function assertSafePositiveInteger(value: number, label: string): number {
  if (!Number.isSafeInteger(value) || value < 1) {
    throw new OfflineProtocolError('VALIDATION_ERROR', `Invalid ${label}`);
  }
  return value;
}

export function assertUnixSeconds(value: number, label: string): number {
  return assertSafeNonNegativeInteger(value, label);
}

export function encodeBase64Url(bytes: Buffer): string {
  return bytes.toString('base64url');
}

export function decodeBase64UrlExact(value: string, expectedLength: number, label: string): Buffer {
  if (value.includes('=') || value.includes('+') || value.includes('/')) {
    throw new OfflineProtocolError('VALIDATION_ERROR', `${label} must be unpadded base64url`);
  }
  let decoded: Buffer;
  try {
    decoded = Buffer.from(value, 'base64url');
  } catch {
    throw new OfflineProtocolError('VALIDATION_ERROR', `Invalid ${label}`);
  }
  if (decoded.length !== expectedLength || encodeBase64Url(decoded) !== value) {
    throw new OfflineProtocolError('VALIDATION_ERROR', `Invalid ${label} encoding`);
  }
  return decoded;
}

export function decodeBase64Url32(value: string, label: string): Buffer {
  if (!BASE64URL_32_PATTERN.test(value)) {
    throw new OfflineProtocolError('VALIDATION_ERROR', `Invalid ${label}`);
  }
  return decodeBase64UrlExact(value, 32, label);
}

export function decodeBase64Url64(value: string, label: string): Buffer {
  if (!BASE64URL_64_PATTERN.test(value)) {
    throw new OfflineProtocolError('VALIDATION_ERROR', `Invalid ${label}`);
  }
  return decodeBase64UrlExact(value, 64, label);
}

/**
 * Builds a domain-separated UTF-8 message: lines joined with LF, no trailing LF.
 * Rejects any field that would inject a line separator or control character.
 */
export function buildCanonicalMessage(lines: readonly string[]): Buffer {
  for (const [index, line] of lines.entries()) {
    if (line.includes('\n') || line.includes('\r')) {
      throw new OfflineProtocolError(
        'CANONICALIZATION_ERROR',
        `Canonical line ${index} contains a line separator`,
      );
    }
    assertNoControlCharacters(line, `Canonical line ${index}`);
  }
  const message = Buffer.from(lines.join('\n'), 'utf8');
  if (message.length > OFFLINE_PROTOCOL_LIMITS.canonicalMessageBytes) {
    throw new OfflineProtocolError('SIZE_LIMIT_EXCEEDED', 'Canonical message exceeds 8 KiB');
  }
  return message;
}

export function sha256FingerprintHex(bytes: Buffer): string {
  return `sha256:${createHash('sha256').update(bytes).digest('hex')}`;
}

export function sha256DigestLine(bytes: Buffer): string {
  return sha256FingerprintHex(bytes);
}
