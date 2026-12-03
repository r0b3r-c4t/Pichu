import { createPrivateKey, sign, verify, type KeyObject } from 'node:crypto';
import { decodeBase64Url64, encodeBase64Url } from './encoding.js';
import { OfflineProtocolError } from './errors.js';
import { OFFLINE_PROTOCOL_LIMITS } from './limits.js';

/**
 * secp256r1 / P-256 curve order `n`.
 * Low-S means `1 <= s <= n/2`.
 */
export const P256_CURVE_ORDER = Buffer.from(
  'FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551',
  'hex',
);
export const P256_HALF_ORDER = Buffer.from(
  '7FFFFFFF800000007FFFFFFFFFFFFFFFDE737D567B8BEBD3A79CE5757E31D2A8',
  'hex',
);

function compareBytes(left: Buffer, right: Buffer): number {
  if (left.length !== right.length) {
    throw new OfflineProtocolError('INVALID_SIGNATURE', 'Integer length mismatch');
  }
  return left.compare(right);
}

function isZero(value: Buffer): boolean {
  return value.every((byte) => byte === 0);
}

function subtractModOrder(value: Buffer): Buffer {
  // n - s for 32-byte big-endian s where s > n/2 and s < n.
  const n = BigInt(`0x${P256_CURVE_ORDER.toString('hex')}`);
  const s = BigInt(`0x${value.toString('hex')}`);
  const low = n - s;
  return Buffer.from(low.toString(16).padStart(64, '0'), 'hex');
}

/** Returns true when `1 <= value < n`. */
function isValidScalar(value: Buffer): boolean {
  if (value.length !== 32 || isZero(value)) return false;
  return compareBytes(value, P256_CURVE_ORDER) < 0;
}

export function isLowS(signatureRs: Buffer): boolean {
  if (signatureRs.length !== 64) return false;
  const s = signatureRs.subarray(32, 64);
  if (!isValidScalar(s)) return false;
  return compareBytes(s, P256_HALF_ORDER) <= 0;
}

export function assertIeeeP1363LowS(signatureRs: Buffer): void {
  if (signatureRs.length !== OFFLINE_PROTOCOL_LIMITS.p256SignatureBytes) {
    throw new OfflineProtocolError('INVALID_SIGNATURE', 'P-256 signature must be 64 bytes r||s');
  }
  const r = signatureRs.subarray(0, 32);
  const s = signatureRs.subarray(32, 64);
  if (!isValidScalar(r) || !isValidScalar(s)) {
    throw new OfflineProtocolError('INVALID_SIGNATURE', 'P-256 r or s is out of range');
  }
  if (compareBytes(s, P256_HALF_ORDER) > 0) {
    throw new OfflineProtocolError('INVALID_SIGNATURE', 'P-256 signature must use low-S form');
  }
}

/**
 * Normalizes a Node/OpenSSL P-256 signature to IEEE P1363 low-S wire form.
 * Accepts IEEE P1363 (64 bytes) or DER ECDSA; always returns 64-byte low-S r||s.
 * Documented for TKT-023 phone-side adapters that receive platform DER signatures.
 */
export function normalizeP256SignatureToLowSIeeeP1363(signature: Buffer): Buffer {
  let ieee: Buffer;
  if (signature.length === 64) {
    ieee = Buffer.from(signature);
  } else {
    // Convert DER -> IEEE via Node by re-signing verification roundtrip is not available;
    // parse DER SEQUENCE { INTEGER r, INTEGER s }.
    ieee = derEcdsaToIeeeP1363(signature);
  }
  const r = ieee.subarray(0, 32);
  let s = ieee.subarray(32, 64);
  if (!isValidScalar(r) || !isValidScalar(s)) {
    throw new OfflineProtocolError('INVALID_SIGNATURE', 'P-256 r or s is out of range');
  }
  if (compareBytes(s, P256_HALF_ORDER) > 0) {
    s = subtractModOrder(s);
  }
  return Buffer.concat([r, s]);
}

function derEcdsaToIeeeP1363(der: Buffer): Buffer {
  // Minimal DER parser: 30 len 02 rlen r 02 slen s
  try {
    let offset = 0;
    if (der[offset++] !== 0x30) throw new Error('not seq');
    const seqLen = readDerLength(der, offset);
    offset = seqLen.next;
    if (der[offset++] !== 0x02) throw new Error('not int r');
    const rLen = readDerLength(der, offset);
    offset = rLen.next;
    const rRaw = der.subarray(offset, offset + rLen.length);
    offset += rLen.length;
    if (der[offset++] !== 0x02) throw new Error('not int s');
    const sLen = readDerLength(der, offset);
    offset = sLen.next;
    const sRaw = der.subarray(offset, offset + sLen.length);
    offset += sLen.length;
    if (offset !== der.length) throw new Error('trailing');
    return Buffer.concat([leftPad32(rRaw), leftPad32(sRaw)]);
  } catch {
    throw new OfflineProtocolError('INVALID_SIGNATURE', 'P-256 DER signature is malformed');
  }
}

function readDerLength(buffer: Buffer, offset: number): { length: number; next: number } {
  const first = buffer[offset];
  if (first === undefined) throw new Error('short');
  if ((first & 0x80) === 0) return { length: first, next: offset + 1 };
  const count = first & 0x7f;
  if (count === 0 || count > 2) throw new Error('len');
  let length = 0;
  for (let i = 0; i < count; i += 1) {
    const byte = buffer[offset + 1 + i];
    if (byte === undefined) throw new Error('short');
    length = (length << 8) | byte;
  }
  return { length, next: offset + 1 + count };
}

function leftPad32(value: Buffer): Buffer {
  let bytes = value;
  while (bytes.length > 0 && bytes[0] === 0x00) bytes = bytes.subarray(1);
  if (bytes.length > 32) {
    throw new OfflineProtocolError('INVALID_SIGNATURE', 'P-256 integer too large');
  }
  if (bytes.length === 32) return Buffer.from(bytes);
  return Buffer.concat([Buffer.alloc(32 - bytes.length, 0), bytes]);
}

/**
 * ECDSA P-256 with SHA-256 over the message bytes exactly once (Node applies the hash).
 * Wire encoding is IEEE P1363 low-S, never DER.
 */
export function signP256Sha256IeeeP1363LowS(message: Buffer, privateKey: KeyObject): string {
  if (privateKey.type !== 'private' || privateKey.asymmetricKeyType !== 'ec') {
    throw new OfflineProtocolError('INVALID_KEY', 'P-256 private key required for signing');
  }
  const details = privateKey.asymmetricKeyDetails;
  if (details?.namedCurve !== 'prime256v1') {
    throw new OfflineProtocolError('INVALID_KEY', 'EC curve must be prime256v1 (P-256)');
  }
  if (message.length > OFFLINE_PROTOCOL_LIMITS.canonicalMessageBytes) {
    throw new OfflineProtocolError('SIZE_LIMIT_EXCEEDED', 'Message exceeds canonical size limit');
  }
  const raw = sign('sha256', message, { key: privateKey, dsaEncoding: 'ieee-p1363' });
  const lowS = normalizeP256SignatureToLowSIeeeP1363(raw);
  assertIeeeP1363LowS(lowS);
  return encodeBase64Url(lowS);
}

export function verifyP256Sha256IeeeP1363LowS(
  message: Buffer,
  signatureBase64Url: string,
  publicKey: KeyObject,
): void {
  if (publicKey.type !== 'public' || publicKey.asymmetricKeyType !== 'ec') {
    throw new OfflineProtocolError('INVALID_KEY', 'P-256 public key required for verification');
  }
  if (publicKey.asymmetricKeyDetails?.namedCurve !== 'prime256v1') {
    throw new OfflineProtocolError('INVALID_KEY', 'EC curve must be prime256v1 (P-256)');
  }
  if (message.length > OFFLINE_PROTOCOL_LIMITS.canonicalMessageBytes) {
    throw new OfflineProtocolError('SIZE_LIMIT_EXCEEDED', 'Message exceeds canonical size limit');
  }
  // Reject DER-looking signatures on the wire (start with 0x30) by requiring base64url of 64 bytes.
  const signature = decodeBase64Url64(signatureBase64Url, 'P-256 signature');
  assertIeeeP1363LowS(signature);
  try {
    if (!verify('sha256', message, { key: publicKey, dsaEncoding: 'ieee-p1363' }, signature)) {
      throw new OfflineProtocolError('INVALID_SIGNATURE', 'P-256 signature verification failed');
    }
  } catch (error) {
    if (error instanceof OfflineProtocolError) throw error;
    throw new OfflineProtocolError('INVALID_SIGNATURE', 'P-256 signature verification failed');
  }
}

/** Test/helper: load a PKCS#8 PEM private key (never for production key management). */
export function loadPkcs8PrivateKeyPem(pem: string): KeyObject {
  try {
    return createPrivateKey(pem);
  } catch {
    throw new OfflineProtocolError('INVALID_KEY', 'Invalid PKCS#8 private key PEM');
  }
}
