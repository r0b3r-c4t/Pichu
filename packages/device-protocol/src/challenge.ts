import { randomBytes, type KeyObject } from 'node:crypto';
import { hashOfflineAuthorization } from './authz.js';
import {
  assertFingerprint,
  assertObjectId,
  assertOpaqueId,
  assertSafeNonNegativeInteger,
  assertUnixSeconds,
  buildCanonicalMessage,
  decodeBase64Url32,
  encodeBase64Url,
  sha256DigestLine,
} from './encoding.js';
import { signEd25519, verifyEd25519 } from './ed25519.js';
import { OfflineProtocolError } from './errors.js';
import { parseEd25519PublicKeyBase64Url } from './keys.js';
import { OFFLINE_DEVICE_CHALLENGE_PROTOCOL_VERSION, OFFLINE_PROTOCOL_LIMITS } from './limits.js';
import { deviceChallengePayloadSchema } from './schemas.js';
import {
  assertChallengeTemporallyValid,
  assertSessionNotAfterBound,
  normalizeTemporalEvidence,
} from './time.js';
import type {
  DeviceChallengePayload,
  LocalDeviceIdentity,
  OfflineAuthorizationPayload,
  SignedDeviceChallenge,
  TemporalEvidence,
  TrustedPhoneIdentity,
} from './types.js';

export function generateCsprngBase64Url32(): string {
  return encodeBase64Url(randomBytes(OFFLINE_PROTOCOL_LIMITS.challengeBytes));
}

export function generateSessionId(): string {
  return encodeBase64Url(randomBytes(OFFLINE_PROTOCOL_LIMITS.sessionIdBytes));
}

export function normalizeDeviceChallengePayload(
  input: DeviceChallengePayload,
): DeviceChallengePayload {
  const parsed = deviceChallengePayloadSchema.parse(input);
  decodeBase64Url32(parsed.phoneNonce, 'phoneNonce');
  decodeBase64Url32(parsed.challenge, 'challenge');
  if (parsed.protocolVersion !== OFFLINE_DEVICE_CHALLENGE_PROTOCOL_VERSION) {
    throw new OfflineProtocolError('VALIDATION_ERROR', 'Unsupported challenge protocolVersion');
  }
  const challengeIssuedAt = assertUnixSeconds(parsed.challengeIssuedAt, 'challengeIssuedAt');
  const challengeNotAfter = assertUnixSeconds(parsed.challengeNotAfter, 'challengeNotAfter');
  const sessionNotAfter = assertUnixSeconds(parsed.sessionNotAfter, 'sessionNotAfter');
  if (challengeNotAfter <= challengeIssuedAt) {
    throw new OfflineProtocolError('VALIDATION_ERROR', 'Invalid challenge window');
  }
  if (challengeNotAfter - challengeIssuedAt > OFFLINE_PROTOCOL_LIMITS.challengeTtlSeconds) {
    throw new OfflineProtocolError('VALIDATION_ERROR', 'Challenge TTL exceeds 30 seconds');
  }
  if (sessionNotAfter - challengeIssuedAt > OFFLINE_PROTOCOL_LIMITS.sessionTtlSeconds) {
    throw new OfflineProtocolError('VALIDATION_ERROR', 'Session TTL exceeds 300 seconds');
  }
  if (sessionNotAfter < challengeNotAfter) {
    throw new OfflineProtocolError(
      'VALIDATION_ERROR',
      'sessionNotAfter must be at least challengeNotAfter',
    );
  }
  return {
    protocolVersion: OFFLINE_DEVICE_CHALLENGE_PROTOCOL_VERSION,
    authorizationHash: assertFingerprint(parsed.authorizationHash, 'authorizationHash'),
    authorizationId: assertOpaqueId(parsed.authorizationId, 'authorizationId'),
    vehicleId: assertObjectId(parsed.vehicleId, 'vehicleId'),
    deviceId: assertObjectId(parsed.deviceId, 'deviceId'),
    deviceCredentialId: assertObjectId(parsed.deviceCredentialId, 'deviceCredentialId'),
    deviceCredentialFingerprint: assertFingerprint(
      parsed.deviceCredentialFingerprint,
      'deviceCredentialFingerprint',
    ),
    phoneKeyId: assertOpaqueId(parsed.phoneKeyId, 'phoneKeyId'),
    phoneKeyFingerprint: assertFingerprint(parsed.phoneKeyFingerprint, 'phoneKeyFingerprint'),
    phoneNonce: parsed.phoneNonce,
    challenge: parsed.challenge,
    sessionId: parsed.sessionId,
    securityEpoch: assertSafeNonNegativeInteger(parsed.securityEpoch, 'securityEpoch'),
    challengeIssuedAt,
    challengeNotAfter,
    sessionNotAfter,
  };
}

export function buildDeviceChallengeCanonicalMessage(payload: DeviceChallengePayload): Buffer {
  const normalized = normalizeDeviceChallengePayload(payload);
  return buildCanonicalMessage([
    normalized.protocolVersion,
    normalized.authorizationHash,
    normalized.authorizationId,
    normalized.vehicleId,
    normalized.deviceId,
    normalized.deviceCredentialId,
    normalized.deviceCredentialFingerprint,
    normalized.phoneKeyId,
    normalized.phoneKeyFingerprint,
    normalized.phoneNonce,
    normalized.challenge,
    normalized.sessionId,
    String(normalized.securityEpoch),
    String(normalized.challengeIssuedAt),
    String(normalized.challengeNotAfter),
    String(normalized.sessionNotAfter),
  ]);
}

export interface CreateDeviceChallengeInput {
  readonly authorization: OfflineAuthorizationPayload;
  readonly localDevice: LocalDeviceIdentity;
  readonly phone: TrustedPhoneIdentity;
  readonly phoneNonce: string;
  readonly challengeIssuedAt: number;
  readonly devicePrivateKey: KeyObject;
  readonly challenge?: string;
  readonly sessionId?: string;
}

export function createSignedDeviceChallenge(
  input: CreateDeviceChallengeInput,
): SignedDeviceChallenge {
  decodeBase64Url32(input.phoneNonce, 'phoneNonce');
  if (
    input.authorization.vehicleId !== input.localDevice.vehicleId ||
    input.authorization.deviceId !== input.localDevice.deviceId ||
    input.authorization.deviceCredentialId !== input.localDevice.deviceCredentialId ||
    input.authorization.deviceCredentialFingerprint !==
      input.localDevice.deviceCredentialFingerprint ||
    input.authorization.securityEpoch !== input.localDevice.securityEpoch
  ) {
    throw new OfflineProtocolError('TRUST_CONTEXT_MISMATCH', 'Authorization/device mismatch');
  }
  if (
    input.authorization.phoneKeyId !== input.phone.phoneKeyId ||
    input.authorization.phoneKeyFingerprint !== input.phone.phoneKeyFingerprint ||
    input.authorization.phonePublicKey !== input.phone.phonePublicKeySpkiDerBase64Url ||
    input.authorization.mobileDeviceId !== input.phone.mobileDeviceId
  ) {
    throw new OfflineProtocolError('TRUST_CONTEXT_MISMATCH', 'Authorization/phone mismatch');
  }
  const challengeIssuedAt = assertUnixSeconds(input.challengeIssuedAt, 'challengeIssuedAt');
  const challengeNotAfter = Math.min(
    challengeIssuedAt + OFFLINE_PROTOCOL_LIMITS.challengeTtlSeconds,
    input.authorization.expiresAt,
  );
  const sessionNotAfter = Math.min(
    challengeIssuedAt + OFFLINE_PROTOCOL_LIMITS.sessionTtlSeconds,
    input.authorization.expiresAt,
  );
  assertSessionNotAfterBound(sessionNotAfter, input.authorization.expiresAt);
  if (sessionNotAfter <= challengeIssuedAt || challengeNotAfter <= challengeIssuedAt) {
    throw new OfflineProtocolError(
      'AUTHORIZATION_EXPIRED',
      'Authorization does not leave room for a challenge/session',
    );
  }
  const payload = normalizeDeviceChallengePayload({
    protocolVersion: OFFLINE_DEVICE_CHALLENGE_PROTOCOL_VERSION,
    authorizationHash: hashOfflineAuthorization(input.authorization),
    authorizationId: input.authorization.authorizationId,
    vehicleId: input.localDevice.vehicleId,
    deviceId: input.localDevice.deviceId,
    deviceCredentialId: input.localDevice.deviceCredentialId,
    deviceCredentialFingerprint: input.localDevice.deviceCredentialFingerprint,
    phoneKeyId: input.phone.phoneKeyId,
    phoneKeyFingerprint: input.phone.phoneKeyFingerprint,
    phoneNonce: input.phoneNonce,
    challenge: input.challenge ?? generateCsprngBase64Url32(),
    sessionId: input.sessionId ?? generateSessionId(),
    securityEpoch: input.localDevice.securityEpoch,
    challengeIssuedAt,
    challengeNotAfter,
    sessionNotAfter,
  });
  const message = buildDeviceChallengeCanonicalMessage(payload);
  return { payload, signature: signEd25519(message, input.devicePrivateKey) };
}

export interface VerifyDeviceChallengeInput {
  readonly signed: SignedDeviceChallenge;
  readonly expectedAuthorizationHash: string;
  readonly expectedAuthorizationId: string;
  readonly localDevice: LocalDeviceIdentity;
  readonly phone: TrustedPhoneIdentity;
  readonly authorizationExpiresAt: number;
  readonly temporal: TemporalEvidence;
}

export function verifyDeviceChallenge(input: VerifyDeviceChallengeInput): DeviceChallengePayload {
  const payload = normalizeDeviceChallengePayload(input.signed.payload);
  normalizeTemporalEvidence(input.temporal);
  if (payload.authorizationHash !== input.expectedAuthorizationHash) {
    throw new OfflineProtocolError('TRUST_CONTEXT_MISMATCH', 'authorizationHash mismatch');
  }
  if (payload.authorizationId !== input.expectedAuthorizationId) {
    throw new OfflineProtocolError('TRUST_CONTEXT_MISMATCH', 'authorizationId mismatch');
  }
  if (
    payload.vehicleId !== input.localDevice.vehicleId ||
    payload.deviceId !== input.localDevice.deviceId ||
    payload.deviceCredentialId !== input.localDevice.deviceCredentialId ||
    payload.deviceCredentialFingerprint !== input.localDevice.deviceCredentialFingerprint ||
    payload.securityEpoch !== input.localDevice.securityEpoch
  ) {
    throw new OfflineProtocolError('TRUST_CONTEXT_MISMATCH', 'Challenge device binding mismatch');
  }
  if (
    payload.phoneKeyId !== input.phone.phoneKeyId ||
    payload.phoneKeyFingerprint !== input.phone.phoneKeyFingerprint
  ) {
    throw new OfflineProtocolError('TRUST_CONTEXT_MISMATCH', 'Challenge phone binding mismatch');
  }
  assertSessionNotAfterBound(payload.sessionNotAfter, input.authorizationExpiresAt);
  assertChallengeTemporallyValid(payload, input.temporal);

  const deviceKey = parseEd25519PublicKeyBase64Url(
    input.localDevice.devicePublicKeySpkiDerBase64Url,
  );
  if (deviceKey.fingerprint !== input.localDevice.deviceCredentialFingerprint) {
    throw new OfflineProtocolError(
      'FINGERPRINT_MISMATCH',
      'Local device public key fingerprint does not match deviceCredentialFingerprint',
    );
  }
  const message = buildDeviceChallengeCanonicalMessage(payload);
  verifyEd25519(message, input.signed.signature, deviceKey.keyObject);
  return payload;
}

export function buildSessionTranscriptCanonicalMessage(input: {
  readonly authorizationHash: string;
  readonly authorizationId: string;
  readonly vehicleId: string;
  readonly deviceId: string;
  readonly deviceCredentialId: string;
  readonly deviceCredentialFingerprint: string;
  readonly phoneKeyId: string;
  readonly phoneKeyFingerprint: string;
  readonly phoneNonce: string;
  readonly challenge: string;
  readonly sessionId: string;
  readonly securityEpoch: number;
  readonly sessionNotAfter: number;
}): Buffer {
  const phoneNonce = input.phoneNonce;
  const challenge = input.challenge;
  decodeBase64Url32(phoneNonce, 'phoneNonce');
  decodeBase64Url32(challenge, 'challenge');
  return buildCanonicalMessage([
    'pichu-offline-session-transcript-v1',
    assertFingerprint(input.authorizationHash, 'authorizationHash'),
    assertOpaqueId(input.authorizationId, 'authorizationId'),
    assertObjectId(input.vehicleId, 'vehicleId'),
    assertObjectId(input.deviceId, 'deviceId'),
    assertObjectId(input.deviceCredentialId, 'deviceCredentialId'),
    assertFingerprint(input.deviceCredentialFingerprint, 'deviceCredentialFingerprint'),
    assertOpaqueId(input.phoneKeyId, 'phoneKeyId'),
    assertFingerprint(input.phoneKeyFingerprint, 'phoneKeyFingerprint'),
    phoneNonce,
    challenge,
    input.sessionId,
    String(assertSafeNonNegativeInteger(input.securityEpoch, 'securityEpoch')),
    String(assertUnixSeconds(input.sessionNotAfter, 'sessionNotAfter')),
  ]);
}

export function hashSessionTranscript(challenge: DeviceChallengePayload): {
  readonly transcriptMessage: Buffer;
  readonly transcriptHash: string;
} {
  const transcriptMessage = buildSessionTranscriptCanonicalMessage(challenge);
  return { transcriptMessage, transcriptHash: sha256DigestLine(transcriptMessage) };
}
