import { createHash, randomBytes, type KeyObject } from 'node:crypto';
import {
  MOBILE_REGISTER_PROTOCOL_VERSION,
  MOBILE_ROTATE_PROTOCOL_VERSION,
  type MobileRotationProofRole,
} from '@pichu/contracts';
import {
  BASE64URL_32_PATTERN,
  OfflineProtocolError,
  buildCanonicalMessage,
  parseP256PublicKeyBase64Url,
  verifyP256Sha256IeeeP1363LowS,
} from '@pichu/device-protocol';
import { MobileIdentityError } from '../services/mobile-errors.js';

const OBJECT_ID_PATTERN = /^[a-f0-9]{24}$/;
const KEY_ID_PATTERN = /^mk_[A-Za-z0-9_-]{22}$/;
const FINGERPRINT_PATTERN = /^sha256:[a-f0-9]{64}$/;

const KEY_ID_RANDOM_BYTES = 16;
const CHALLENGE_NONCE_BYTES = 32;

/** A validated, canonical P-256 phone public key. */
export interface MobilePublicKeyInfo {
  /** Canonical unpadded base64url SPKI DER (91 bytes). Safe to persist. */
  readonly publicKey: string;
  /** `sha256:` + lowercase hex over the SPKI DER. */
  readonly fingerprint: string;
  readonly keyObject: KeyObject;
}

/**
 * Parses and canonicalizes an untrusted phone public key. Only canonical uncompressed P-256 SPKI
 * DER is accepted. Parser detail is deliberately not propagated to callers.
 */
export function parseMobilePublicKey(publicKeyBase64Url: string): MobilePublicKeyInfo {
  try {
    const parsed = parseP256PublicKeyBase64Url(publicKeyBase64Url);
    return {
      publicKey: parsed.spkiDerBase64Url,
      fingerprint: parsed.fingerprint,
      keyObject: parsed.keyObject,
    };
  } catch (error) {
    if (error instanceof OfflineProtocolError) {
      throw new MobileIdentityError('INVALID_PUBLIC_KEY', 'Invalid mobile public key', {
        cause: error,
      });
    }
    throw error;
  }
}

export function fingerprintMobilePublicKey(publicKeyBase64Url: string): string {
  return parseMobilePublicKey(publicKeyBase64Url).fingerprint;
}

/** `mk_` + 16 CSPRNG bytes as unpadded base64url (22 characters). */
export function generateMobileKeyId(): string {
  return `mk_${randomBytes(KEY_ID_RANDOM_BYTES).toString('base64url')}`;
}

/** 32 CSPRNG bytes as unpadded base64url (43 characters). Returned to the caller once. */
export function generateChallengeNonce(): string {
  return randomBytes(CHALLENGE_NONCE_BYTES).toString('base64url');
}

/** SHA-256 (lowercase hex) of the nonce text; the only form of the challenge that is persisted. */
export function hashChallenge(nonce: string): string {
  if (!BASE64URL_32_PATTERN.test(nonce)) {
    throw new MobileIdentityError('INVALID_CHALLENGE', 'Invalid challenge');
  }
  return createHash('sha256').update(nonce, 'utf8').digest('hex');
}

type IdLike = string | { toString(): string };

function objectIdLine(value: IdLike, label: string): string {
  const text = String(value);
  if (!OBJECT_ID_PATTERN.test(text)) {
    throw new MobileIdentityError('INVALID_CHALLENGE', `Invalid ${label}`);
  }
  return text;
}

function keyIdLine(value: string, label: string): string {
  if (!KEY_ID_PATTERN.test(value)) {
    throw new MobileIdentityError('INVALID_CHALLENGE', `Invalid ${label}`);
  }
  return value;
}

function fingerprintLine(value: string, label: string): string {
  if (!FINGERPRINT_PATTERN.test(value)) {
    throw new MobileIdentityError('INVALID_CHALLENGE', `Invalid ${label}`);
  }
  return value;
}

function nonceLine(value: string): string {
  if (!BASE64URL_32_PATTERN.test(value)) {
    throw new MobileIdentityError('INVALID_CHALLENGE', 'Invalid challenge');
  }
  return value;
}

function unixSecondsLine(value: Date, label: string): string {
  const millis = value.getTime();
  if (!Number.isFinite(millis) || millis < 0) {
    throw new MobileIdentityError('INVALID_CHALLENGE', `Invalid ${label}`);
  }
  return String(Math.floor(millis / 1000));
}

export interface MobileRegisterMessageInput {
  readonly userId: IdLike;
  readonly sessionId: IdLike;
  readonly challengeId: IdLike;
  readonly challenge: string;
  readonly keyId: string;
  readonly phonePublicKey: string;
  readonly phoneKeyFingerprint: string;
  readonly issuedAt: Date;
  readonly notAfter: Date;
}

/**
 * Normative register PoP message (TKT-023 §8). UTF-8, LF-joined, no trailing LF:
 *
 *     pichu-mobile-register-v1
 *     REGISTER
 *     userId
 *     sessionId
 *     challengeId
 *     challenge
 *     keyId
 *     phonePublicKey
 *     phoneKeyFingerprint
 *     issuedAtUnix
 *     notAfterUnix
 */
export function buildMobileRegisterMessage(input: MobileRegisterMessageInput): Buffer {
  // Ensure public key is the canonical SPKI form before binding into the signed message.
  const canonicalKey = parseMobilePublicKey(input.phonePublicKey);
  if (canonicalKey.fingerprint !== input.phoneKeyFingerprint) {
    throw new MobileIdentityError('INVALID_PUBLIC_KEY', 'Fingerprint does not match public key');
  }
  return wrapProtocolError(() =>
    buildCanonicalMessage([
      MOBILE_REGISTER_PROTOCOL_VERSION,
      'REGISTER',
      objectIdLine(input.userId, 'userId'),
      objectIdLine(input.sessionId, 'sessionId'),
      objectIdLine(input.challengeId, 'challengeId'),
      nonceLine(input.challenge),
      keyIdLine(input.keyId, 'keyId'),
      canonicalKey.publicKey,
      fingerprintLine(input.phoneKeyFingerprint, 'phoneKeyFingerprint'),
      unixSecondsLine(input.issuedAt, 'issuedAt'),
      unixSecondsLine(input.notAfter, 'notAfter'),
    ]),
  );
}

export interface MobileRotateMessageInput {
  readonly userId: IdLike;
  readonly sessionId: IdLike;
  readonly mobileDeviceId: IdLike;
  readonly previousCredentialId: IdLike;
  readonly previousFingerprint: string;
  readonly newKeyId: string;
  readonly newPublicKey: string;
  readonly newFingerprint: string;
  readonly challengeId: IdLike;
  readonly challenge: string;
  readonly issuedAt: Date;
  readonly notAfter: Date;
}

/**
 * Normative rotation PoP message (TKT-023 §8). Two signatures over messages that differ only by
 * `proofRole`: continuity-previous-credential | possession-new-credential.
 */
export function buildMobileRotateMessage(
  input: MobileRotateMessageInput,
  role: MobileRotationProofRole,
): Buffer {
  const canonicalNewKey = parseMobilePublicKey(input.newPublicKey);
  if (canonicalNewKey.fingerprint !== input.newFingerprint) {
    throw new MobileIdentityError('INVALID_PUBLIC_KEY', 'Fingerprint does not match public key');
  }
  return wrapProtocolError(() =>
    buildCanonicalMessage([
      MOBILE_ROTATE_PROTOCOL_VERSION,
      role,
      objectIdLine(input.userId, 'userId'),
      objectIdLine(input.sessionId, 'sessionId'),
      objectIdLine(input.mobileDeviceId, 'mobileDeviceId'),
      objectIdLine(input.previousCredentialId, 'previousCredentialId'),
      fingerprintLine(input.previousFingerprint, 'previousFingerprint'),
      keyIdLine(input.newKeyId, 'newKeyId'),
      canonicalNewKey.publicKey,
      fingerprintLine(input.newFingerprint, 'newFingerprint'),
      objectIdLine(input.challengeId, 'challengeId'),
      nonceLine(input.challenge),
      unixSecondsLine(input.issuedAt, 'issuedAt'),
      unixSecondsLine(input.notAfter, 'notAfter'),
    ]),
  );
}

/**
 * Verifies an IEEE P1363 low-S ECDSA P-256 / SHA-256 signature. Any failure (malformed, DER,
 * high-S, wrong key, wrong message) surfaces as the same opaque `INVALID_PROOF`.
 */
export function verifyMobileSignature(
  message: Buffer,
  signatureBase64Url: string,
  publicKey: KeyObject,
): void {
  try {
    verifyP256Sha256IeeeP1363LowS(message, signatureBase64Url, publicKey);
  } catch (error) {
    if (error instanceof OfflineProtocolError) {
      throw new MobileIdentityError('INVALID_PROOF', 'Invalid proof of possession', {
        cause: error,
      });
    }
    throw error;
  }
}

function wrapProtocolError<T>(build: () => T): T {
  try {
    return build();
  } catch (error) {
    if (error instanceof OfflineProtocolError) {
      throw new MobileIdentityError('INVALID_CHALLENGE', 'Invalid canonical message', {
        cause: error,
      });
    }
    throw error;
  }
}
