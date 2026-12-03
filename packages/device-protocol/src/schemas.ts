import { z } from 'zod';
import { BASE64URL_32_PATTERN, BASE64URL_64_PATTERN } from './encoding.js';
import { OFFLINE_PROTOCOL_LIMITS, SUNROOF_ACTIONS } from './limits.js';

/**
 * Schemas for already-parsed JavaScript objects.
 *
 * These do NOT parse JSON wire text and do NOT detect duplicate JSON keys. Untrusted JSON must
 * not be admitted through `JSON.parse` alone; see `parseUntrustedJsonWire` which fails closed.
 */
export const objectIdSchema = z.string().regex(/^[a-f0-9]{24}$/);
export const opaqueIdSchema = z.string().regex(/^[A-Za-z0-9_-]{1,128}$/);
export const fingerprintSchema = z.string().regex(/^sha256:[a-f0-9]{64}$/);
export const capabilityKeySchema = z.string().regex(/^[a-z][a-z0-9._-]{0,63}$/);
export const unixSecondsSchema = z.number().int().nonnegative().max(Number.MAX_SAFE_INTEGER);
export const positiveIntSchema = z.number().int().positive().max(Number.MAX_SAFE_INTEGER);
export const ed25519SignatureSchema = z.string().regex(BASE64URL_64_PATTERN);
export const p256SignatureSchema = z.string().regex(BASE64URL_64_PATTERN);
export const challengeNonceSchema = z.string().regex(BASE64URL_32_PATTERN);
export const sessionIdSchema = z
  .string()
  .regex(/^[A-Za-z0-9_-]{22}$/, 'sessionId must be 16-byte unpadded base64url');

export const sunroofActionSchema = z.enum(SUNROOF_ACTIONS);

export const offlineGrantSchema = z.strictObject({
  moduleId: objectIdSchema,
  moduleKind: z.literal('SUNROOF'),
  capabilityKey: capabilityKeySchema,
  capabilityVersion: positiveIntSchema,
  configurationVersion: positiveIntSchema,
  actions: z.array(sunroofActionSchema).min(1).max(OFFLINE_PROTOCOL_LIMITS.maxActionsPerGrant),
});

export const offlineAuthorizationPayloadSchema = z.strictObject({
  protocolVersion: z.literal('pichu-offline-authz-v1'),
  authorizationId: opaqueIdSchema,
  issuerId: opaqueIdSchema,
  issuerKeyId: opaqueIdSchema,
  authorizationMode: z.literal('OFFLINE'),
  userId: objectIdSchema,
  membershipId: objectIdSchema,
  mobileDeviceId: opaqueIdSchema,
  phoneKeyId: opaqueIdSchema,
  phonePublicKey: z.string().min(1).max(200),
  phoneKeyFingerprint: fingerprintSchema,
  vehicleId: objectIdSchema,
  deviceId: objectIdSchema,
  deviceCredentialId: objectIdSchema,
  deviceCredentialFingerprint: fingerprintSchema,
  securityEpoch: z.number().int().nonnegative().max(Number.MAX_SAFE_INTEGER),
  grants: z
    .array(offlineGrantSchema)
    .min(1)
    .max(OFFLINE_PROTOCOL_LIMITS.maxModulesPerAuthorization),
  issuedAt: unixSecondsSchema,
  notBefore: unixSecondsSchema,
  expiresAt: unixSecondsSchema,
});

export const signedOfflineAuthorizationSchema = z.strictObject({
  payload: offlineAuthorizationPayloadSchema,
  signature: ed25519SignatureSchema,
});

export const deviceChallengePayloadSchema = z.strictObject({
  protocolVersion: z.literal('pichu-offline-device-challenge-v1'),
  authorizationHash: fingerprintSchema,
  authorizationId: opaqueIdSchema,
  vehicleId: objectIdSchema,
  deviceId: objectIdSchema,
  deviceCredentialId: objectIdSchema,
  deviceCredentialFingerprint: fingerprintSchema,
  phoneKeyId: opaqueIdSchema,
  phoneKeyFingerprint: fingerprintSchema,
  phoneNonce: challengeNonceSchema,
  challenge: challengeNonceSchema,
  sessionId: sessionIdSchema,
  securityEpoch: z.number().int().nonnegative().max(Number.MAX_SAFE_INTEGER),
  challengeIssuedAt: unixSecondsSchema,
  challengeNotAfter: unixSecondsSchema,
  sessionNotAfter: unixSecondsSchema,
});

export const signedDeviceChallengeSchema = z.strictObject({
  payload: deviceChallengePayloadSchema,
  signature: ed25519SignatureSchema,
});

export const proofOfPossessionPayloadSchema = z.strictObject({
  protocolVersion: z.literal('pichu-offline-pop-v1'),
  transcriptHash: fingerprintSchema,
  authorizationHash: fingerprintSchema,
  authorizationId: opaqueIdSchema,
  vehicleId: objectIdSchema,
  deviceId: objectIdSchema,
  deviceCredentialId: objectIdSchema,
  deviceCredentialFingerprint: fingerprintSchema,
  phoneKeyId: opaqueIdSchema,
  phoneKeyFingerprint: fingerprintSchema,
  phoneNonce: challengeNonceSchema,
  challenge: challengeNonceSchema,
  sessionId: sessionIdSchema,
  securityEpoch: z.number().int().nonnegative().max(Number.MAX_SAFE_INTEGER),
  sessionNotAfter: unixSecondsSchema,
});

export const signedProofOfPossessionSchema = z.strictObject({
  payload: proofOfPossessionPayloadSchema,
  signature: p256SignatureSchema,
});

export const offlineCommandPayloadSchema = z.strictObject({
  protocolVersion: z.literal('pichu-offline-command-v1'),
  transcriptHash: fingerprintSchema,
  authorizationHash: fingerprintSchema,
  authorizationId: opaqueIdSchema,
  sessionId: sessionIdSchema,
  vehicleId: objectIdSchema,
  deviceId: objectIdSchema,
  phoneKeyId: opaqueIdSchema,
  commandId: opaqueIdSchema,
  sequence: z.number().int().nonnegative().max(Number.MAX_SAFE_INTEGER),
  moduleId: objectIdSchema,
  action: sunroofActionSchema,
  capabilityKey: capabilityKeySchema,
  capabilityVersion: positiveIntSchema,
  configurationVersion: positiveIntSchema,
});

export const signedOfflineCommandSchema = z.strictObject({
  payload: offlineCommandPayloadSchema,
  signature: p256SignatureSchema,
});
