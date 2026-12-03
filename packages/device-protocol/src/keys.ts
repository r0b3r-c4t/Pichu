import { createHash, createPublicKey, type KeyObject } from 'node:crypto';
import { OfflineProtocolError } from './errors.js';
import { decodeBase64UrlExact, encodeBase64Url } from './encoding.js';
import { OFFLINE_PROTOCOL_LIMITS } from './limits.js';

/** DER prefix of an Ed25519 SubjectPublicKeyInfo (RFC 8410). */
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

/**
 * Canonical uncompressed P-256 SubjectPublicKeyInfo (RFC 5480 / SEC1):
 * SEQUENCE { AlgorithmIdentifier { ecPublicKey, prime256v1 }, BIT STRING (0x04 || X || Y) }.
 */
const P256_SPKI_PREFIX = Buffer.from('3059301306072a8648ce3d020106082a8648ce3d030107034200', 'hex');

export type TrustedPublicKeyAlgorithm = 'Ed25519' | 'ECDSA_P256_SHA256';

export interface CanonicalPublicKey {
  readonly algorithm: TrustedPublicKeyAlgorithm;
  readonly spkiDer: Buffer;
  readonly spkiDerBase64Url: string;
  readonly fingerprint: string;
  readonly keyObject: KeyObject;
}

export function fingerprintSpkiDer(spkiDer: Buffer): string {
  return `sha256:${createHash('sha256').update(spkiDer).digest('hex')}`;
}

function assertExactPrefix(der: Buffer, prefix: Buffer, label: string): void {
  if (der.length < prefix.length || !der.subarray(0, prefix.length).equals(prefix)) {
    throw new OfflineProtocolError('INVALID_KEY', `${label} SPKI DER is not canonical`);
  }
}

export function parseEd25519PublicKeySpkiDer(spkiDer: Buffer): CanonicalPublicKey {
  if (spkiDer.length !== OFFLINE_PROTOCOL_LIMITS.ed25519SpkiDerBytes) {
    throw new OfflineProtocolError('INVALID_KEY', 'Ed25519 SPKI DER must be exactly 44 bytes');
  }
  assertExactPrefix(spkiDer, ED25519_SPKI_PREFIX, 'Ed25519');
  let keyObject: KeyObject;
  try {
    keyObject = createPublicKey({ key: spkiDer, format: 'der', type: 'spki' });
  } catch {
    throw new OfflineProtocolError('INVALID_KEY', 'Ed25519 public key is malformed');
  }
  if (keyObject.asymmetricKeyType !== 'ed25519') {
    throw new OfflineProtocolError('INVALID_KEY', 'Key type is not Ed25519');
  }
  const exported = keyObject.export({ type: 'spki', format: 'der' });
  if (!Buffer.isBuffer(exported) || !exported.equals(spkiDer)) {
    throw new OfflineProtocolError('INVALID_KEY', 'Ed25519 SPKI DER is not canonical');
  }
  return {
    algorithm: 'Ed25519',
    spkiDer: Buffer.from(spkiDer),
    spkiDerBase64Url: encodeBase64Url(spkiDer),
    fingerprint: fingerprintSpkiDer(spkiDer),
    keyObject,
  };
}

export function parseP256PublicKeySpkiDer(spkiDer: Buffer): CanonicalPublicKey {
  if (spkiDer.length !== OFFLINE_PROTOCOL_LIMITS.p256SpkiDerBytes) {
    throw new OfflineProtocolError('INVALID_KEY', 'P-256 SPKI DER must be exactly 91 bytes');
  }
  assertExactPrefix(spkiDer, P256_SPKI_PREFIX, 'P-256');
  if (spkiDer[P256_SPKI_PREFIX.length] !== 0x04) {
    throw new OfflineProtocolError('INVALID_KEY', 'P-256 public point must be uncompressed');
  }
  let keyObject: KeyObject;
  try {
    keyObject = createPublicKey({ key: spkiDer, format: 'der', type: 'spki' });
  } catch {
    throw new OfflineProtocolError('INVALID_KEY', 'P-256 public key is malformed');
  }
  if (keyObject.asymmetricKeyType !== 'ec') {
    throw new OfflineProtocolError('INVALID_KEY', 'Key type is not EC');
  }
  const details = keyObject.asymmetricKeyDetails;
  if (details?.namedCurve !== 'prime256v1') {
    throw new OfflineProtocolError('INVALID_KEY', 'EC curve must be prime256v1 (P-256)');
  }
  const exported = keyObject.export({ type: 'spki', format: 'der' });
  if (!Buffer.isBuffer(exported) || !exported.equals(spkiDer)) {
    throw new OfflineProtocolError('INVALID_KEY', 'P-256 SPKI DER is not canonical');
  }
  return {
    algorithm: 'ECDSA_P256_SHA256',
    spkiDer: Buffer.from(spkiDer),
    spkiDerBase64Url: encodeBase64Url(spkiDer),
    fingerprint: fingerprintSpkiDer(spkiDer),
    keyObject,
  };
}

export function parseEd25519PublicKeyBase64Url(value: string): CanonicalPublicKey {
  return parseEd25519PublicKeySpkiDer(
    decodeBase64UrlExact(value, OFFLINE_PROTOCOL_LIMITS.ed25519SpkiDerBytes, 'Ed25519 public key'),
  );
}

export function parseP256PublicKeyBase64Url(value: string): CanonicalPublicKey {
  return parseP256PublicKeySpkiDer(
    decodeBase64UrlExact(value, OFFLINE_PROTOCOL_LIMITS.p256SpkiDerBytes, 'P-256 public key'),
  );
}

export function assertFingerprintMatches(key: CanonicalPublicKey, fingerprint: string): void {
  if (key.fingerprint !== fingerprint) {
    throw new OfflineProtocolError(
      'FINGERPRINT_MISMATCH',
      'Public key fingerprint does not match the declared fingerprint',
    );
  }
}
