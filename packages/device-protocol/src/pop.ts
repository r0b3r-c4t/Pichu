import type { KeyObject } from 'node:crypto';
import { hashSessionTranscript } from './challenge.js';
import {
  assertFingerprint,
  assertObjectId,
  assertOpaqueId,
  assertSafeNonNegativeInteger,
  assertUnixSeconds,
  buildCanonicalMessage,
  decodeBase64Url32,
} from './encoding.js';
import { OfflineProtocolError } from './errors.js';
import { parseP256PublicKeyBase64Url } from './keys.js';
import { OFFLINE_POP_PROTOCOL_VERSION } from './limits.js';
import { signP256Sha256IeeeP1363LowS, verifyP256Sha256IeeeP1363LowS } from './p256.js';
import { proofOfPossessionPayloadSchema } from './schemas.js';
import { assertIntervalWithinValidity } from './time.js';
import type {
  DeviceChallengePayload,
  ProofOfPossessionPayload,
  SignedProofOfPossession,
  TemporalEvidence,
  TrustedPhoneIdentity,
} from './types.js';

export function normalizeProofOfPossessionPayload(
  input: ProofOfPossessionPayload,
): ProofOfPossessionPayload {
  const parsed = proofOfPossessionPayloadSchema.parse(input);
  if (parsed.protocolVersion !== OFFLINE_POP_PROTOCOL_VERSION) {
    throw new OfflineProtocolError('VALIDATION_ERROR', 'Unsupported PoP protocolVersion');
  }
  decodeBase64Url32(parsed.phoneNonce, 'phoneNonce');
  decodeBase64Url32(parsed.challenge, 'challenge');
  return {
    protocolVersion: OFFLINE_POP_PROTOCOL_VERSION,
    transcriptHash: assertFingerprint(parsed.transcriptHash, 'transcriptHash'),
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
    sessionNotAfter: assertUnixSeconds(parsed.sessionNotAfter, 'sessionNotAfter'),
  };
}

export function buildProofOfPossessionCanonicalMessage(payload: ProofOfPossessionPayload): Buffer {
  const normalized = normalizeProofOfPossessionPayload(payload);
  return buildCanonicalMessage([
    normalized.protocolVersion,
    normalized.transcriptHash,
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
    String(normalized.sessionNotAfter),
  ]);
}

export function createSignedProofOfPossession(input: {
  readonly challenge: DeviceChallengePayload;
  readonly phonePrivateKey: KeyObject;
}): SignedProofOfPossession {
  const { transcriptHash } = hashSessionTranscript(input.challenge);
  const payload = normalizeProofOfPossessionPayload({
    protocolVersion: OFFLINE_POP_PROTOCOL_VERSION,
    transcriptHash,
    authorizationHash: input.challenge.authorizationHash,
    authorizationId: input.challenge.authorizationId,
    vehicleId: input.challenge.vehicleId,
    deviceId: input.challenge.deviceId,
    deviceCredentialId: input.challenge.deviceCredentialId,
    deviceCredentialFingerprint: input.challenge.deviceCredentialFingerprint,
    phoneKeyId: input.challenge.phoneKeyId,
    phoneKeyFingerprint: input.challenge.phoneKeyFingerprint,
    phoneNonce: input.challenge.phoneNonce,
    challenge: input.challenge.challenge,
    sessionId: input.challenge.sessionId,
    securityEpoch: input.challenge.securityEpoch,
    sessionNotAfter: input.challenge.sessionNotAfter,
  });
  const message = buildProofOfPossessionCanonicalMessage(payload);
  return { payload, signature: signP256Sha256IeeeP1363LowS(message, input.phonePrivateKey) };
}

export function verifyProofOfPossession(input: {
  readonly signed: SignedProofOfPossession;
  readonly challenge: DeviceChallengePayload;
  readonly phone: TrustedPhoneIdentity;
  readonly temporal: TemporalEvidence;
}): ProofOfPossessionPayload {
  const payload = normalizeProofOfPossessionPayload(input.signed.payload);
  const { transcriptHash } = hashSessionTranscript(input.challenge);
  if (payload.transcriptHash !== transcriptHash) {
    throw new OfflineProtocolError('TRUST_CONTEXT_MISMATCH', 'transcriptHash mismatch');
  }
  const fields: Array<[keyof DeviceChallengePayload & keyof ProofOfPossessionPayload, string]> = [
    ['authorizationHash', 'authorizationHash'],
    ['authorizationId', 'authorizationId'],
    ['vehicleId', 'vehicleId'],
    ['deviceId', 'deviceId'],
    ['deviceCredentialId', 'deviceCredentialId'],
    ['deviceCredentialFingerprint', 'deviceCredentialFingerprint'],
    ['phoneKeyId', 'phoneKeyId'],
    ['phoneKeyFingerprint', 'phoneKeyFingerprint'],
    ['phoneNonce', 'phoneNonce'],
    ['challenge', 'challenge'],
    ['sessionId', 'sessionId'],
  ];
  for (const [key] of fields) {
    if (payload[key] !== input.challenge[key]) {
      throw new OfflineProtocolError('TRUST_CONTEXT_MISMATCH', `PoP field mismatch: ${key}`);
    }
  }
  if (
    payload.securityEpoch !== input.challenge.securityEpoch ||
    payload.sessionNotAfter !== input.challenge.sessionNotAfter
  ) {
    throw new OfflineProtocolError('TRUST_CONTEXT_MISMATCH', 'PoP session/epoch mismatch');
  }
  if (
    payload.phoneKeyId !== input.phone.phoneKeyId ||
    payload.phoneKeyFingerprint !== input.phone.phoneKeyFingerprint
  ) {
    throw new OfflineProtocolError('TRUST_CONTEXT_MISMATCH', 'PoP phone identity mismatch');
  }
  assertIntervalWithinValidity(
    {
      notBefore: input.challenge.challengeIssuedAt,
      expiresAt: input.challenge.sessionNotAfter,
    },
    input.temporal,
  );

  const phoneKey = parseP256PublicKeyBase64Url(input.phone.phonePublicKeySpkiDerBase64Url);
  if (phoneKey.fingerprint !== input.phone.phoneKeyFingerprint) {
    throw new OfflineProtocolError(
      'FINGERPRINT_MISMATCH',
      'Trusted phone key fingerprint mismatch',
    );
  }
  const message = buildProofOfPossessionCanonicalMessage(payload);
  verifyP256Sha256IeeeP1363LowS(message, input.signed.signature, phoneKey.keyObject);
  return payload;
}
