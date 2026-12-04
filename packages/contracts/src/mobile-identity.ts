import { z } from 'zod';
import { objectIdSchema, pageInfoSchema, paginationQuerySchema } from './common.js';
import { loginPasswordSchema } from './identity.js';
import { internalBytes32Schema, internalIdentifierV2Schema } from './internal.js';

/**
 * Transport contracts for mobile device identity (TKT-023).
 *
 * These schemas validate wire formats only. Cryptographic validation (SPKI parsing, signature
 * verification, fingerprint derivation, replay protection, password checks) is service-side.
 */

function containsControlCharacter(value: string): boolean {
  return [...value].some((character) => {
    const codePoint = character.codePointAt(0) ?? 0;
    return codePoint <= 0x1f || codePoint === 0x7f;
  });
}

/* ------------------------------------------------------------------ */
/* Protocol constants                                                  */
/* ------------------------------------------------------------------ */

export const MOBILE_REGISTER_PROTOCOL_VERSION = 'pichu-mobile-register-v1' as const;
export const MOBILE_ROTATE_PROTOCOL_VERSION = 'pichu-mobile-credential-rotate-v1' as const;
export const MOBILE_IDEMPOTENCY_HASH_VERSION = 'pichu-mobile-idempotency-v1' as const;

export const MOBILE_ROTATION_PROOF_ROLES = [
  'continuity-previous-credential',
  'possession-new-credential',
] as const;
export type MobileRotationProofRole = (typeof MOBILE_ROTATION_PROOF_ROLES)[number];
export const mobileRotationProofRoleSchema = z.enum(MOBILE_ROTATION_PROOF_ROLES);

/* ------------------------------------------------------------------ */
/* Enumerations                                                        */
/* ------------------------------------------------------------------ */

export const MOBILE_DEVICE_STATUSES = ['ACTIVE', 'COMPROMISED', 'REVOKED'] as const;
export type MobileDeviceStatus = (typeof MOBILE_DEVICE_STATUSES)[number];
export const mobileDeviceStatusSchema = z.enum(MOBILE_DEVICE_STATUSES);

export const MOBILE_CREDENTIAL_STATUSES = ['ACTIVE', 'REVOKED'] as const;
export type MobileCredentialStatus = (typeof MOBILE_CREDENTIAL_STATUSES)[number];
export const mobileCredentialStatusSchema = z.enum(MOBILE_CREDENTIAL_STATUSES);

export const MOBILE_PLATFORMS = ['ANDROID', 'IOS', 'OTHER'] as const;
export type MobilePlatform = (typeof MOBILE_PLATFORMS)[number];
export const mobilePlatformSchema = z.enum(MOBILE_PLATFORMS);

/** Reasons a user may submit on public revoke/compromise requests. */
export const MOBILE_REVOKE_REASONS = [
  'LOST',
  'STOLEN',
  'SECURITY_COMPROMISE',
  'REPLACED',
  'USER_REQUESTED',
] as const;
export type MobileRevokeReason = (typeof MOBILE_REVOKE_REASONS)[number];
export const mobileRevokeReasonSchema = z.enum(MOBILE_REVOKE_REASONS);

/** Reasons that only the system may record; never accepted in a public request. */
export const MOBILE_SYSTEM_REVOKE_REASONS = ['ACCOUNT_RECOVERY', 'CREDENTIAL_ROTATION'] as const;
export type MobileSystemRevokeReason = (typeof MOBILE_SYSTEM_REVOKE_REASONS)[number];
export const mobileSystemRevokeReasonSchema = z.enum(MOBILE_SYSTEM_REVOKE_REASONS);

/** Any reason that may be persisted or returned (public + system-only). */
export const MOBILE_RECORDED_REVOKE_REASONS = [
  ...MOBILE_REVOKE_REASONS,
  ...MOBILE_SYSTEM_REVOKE_REASONS,
] as const;
export type MobileRecordedRevokeReason = (typeof MOBILE_RECORDED_REVOKE_REASONS)[number];
export const mobileRecordedRevokeReasonSchema = z.enum(MOBILE_RECORDED_REVOKE_REASONS);

export const MOBILE_SECURITY_EVENT_TYPES = [
  'REGISTERED',
  'ROTATED',
  'REVOKED',
  'COMPROMISED',
] as const;
export type MobileSecurityEventType = (typeof MOBILE_SECURITY_EVENT_TYPES)[number];
export const mobileSecurityEventTypeSchema = z.enum(MOBILE_SECURITY_EVENT_TYPES);

export const MOBILE_SECURITY_EVENT_ACTOR_TYPES = ['USER', 'SYSTEM'] as const;
export type MobileSecurityEventActorType = (typeof MOBILE_SECURITY_EVENT_ACTOR_TYPES)[number];
export const mobileSecurityEventActorTypeSchema = z.enum(MOBILE_SECURITY_EVENT_ACTOR_TYPES);

/* ------------------------------------------------------------------ */
/* Primitive formats                                                   */
/* ------------------------------------------------------------------ */

export const MOBILE_PUBLIC_KEY_MAX_LENGTH = 1024;
export const MOBILE_SIGNATURE_MAX_LENGTH = 1024;
export const MOBILE_DISPLAY_NAME_MAX_LENGTH = 64;

export const mobileKeyIdSchema = z
  .string()
  .regex(/^mk_[A-Za-z0-9_-]{22}(?![\s\S])/, 'Invalid mobile key identifier');
export type MobileKeyId = z.infer<typeof mobileKeyIdSchema>;

export const mobileFingerprintSchema = z
  .string()
  .regex(/^sha256:[a-f0-9]{64}(?![\s\S])/, 'Invalid public key fingerprint');
export type MobileFingerprint = z.infer<typeof mobileFingerprintSchema>;

/** Opaque unpadded base64url public key. SPKI structure is validated by the service. */
export const mobilePublicKeySchema = z
  .string()
  .min(32)
  .max(MOBILE_PUBLIC_KEY_MAX_LENGTH)
  .regex(/^[A-Za-z0-9_-]+(?![\s\S])/, 'Invalid base64url public key');
export type MobilePublicKey = z.infer<typeof mobilePublicKeySchema>;

/** Opaque unpadded base64url signature; algorithm-specific checks are service-side. */
export const mobileSignatureSchema = z
  .string()
  .min(16)
  .max(MOBILE_SIGNATURE_MAX_LENGTH)
  .regex(/^[A-Za-z0-9_-]+(?![\s\S])/, 'Invalid base64url signature');
export type MobileSignature = z.infer<typeof mobileSignatureSchema>;

/** 32-byte CSPRNG challenge nonce encoded as unpadded base64url (43 chars). */
export const mobileChallengeNonceSchema = internalBytes32Schema;

/** Mandatory `Idempotency-Key` header value for mobile security mutations (`1..128` URL-safe). */
export const mobileIdempotencyKeySchema = internalIdentifierV2Schema;
export type MobileIdempotencyKey = z.infer<typeof mobileIdempotencyKeySchema>;

export const mobileDisplayNameSchema = z
  .string()
  .refine((value) => !containsControlCharacter(value), {
    message: 'Display name must not contain control characters',
  })
  .trim()
  .min(1)
  .max(MOBILE_DISPLAY_NAME_MAX_LENGTH);
export type MobileDisplayName = z.infer<typeof mobileDisplayNameSchema>;

export const mobileRevisionSchema = z.number().int().min(0).max(Number.MAX_SAFE_INTEGER);
export const mobileSecurityGenerationSchema = z.number().int().min(0).max(Number.MAX_SAFE_INTEGER);

const mobileTimestampSchema = z.string().datetime({ offset: true });

/* ------------------------------------------------------------------ */
/* Params and headers                                                  */
/* ------------------------------------------------------------------ */

export const mobileDeviceParamsSchema = z.strictObject({ mobileDeviceId: objectIdSchema });
export type MobileDeviceParams = z.infer<typeof mobileDeviceParamsSchema>;

export const mobileIdempotencyHeadersSchema = z.strictObject({
  'idempotency-key': mobileIdempotencyKeySchema,
});
export type MobileIdempotencyHeaders = z.infer<typeof mobileIdempotencyHeadersSchema>;

/* ------------------------------------------------------------------ */
/* Registration                                                        */
/* ------------------------------------------------------------------ */

/** `POST /api/me/mobile-devices/registration/challenge` */
export const mobileRegistrationChallengeRequestSchema = z.strictObject({
  publicKey: mobilePublicKeySchema,
  currentPassword: loginPasswordSchema,
  platform: mobilePlatformSchema,
  displayName: mobileDisplayNameSchema.nullable().optional(),
});
export type MobileRegistrationChallengeRequest = z.infer<
  typeof mobileRegistrationChallengeRequestSchema
>;

export const mobileRegistrationChallengeResponseSchema = z.strictObject({
  protocol: z.literal(MOBILE_REGISTER_PROTOCOL_VERSION),
  challengeId: objectIdSchema,
  challenge: mobileChallengeNonceSchema,
  keyId: mobileKeyIdSchema,
  fingerprint: mobileFingerprintSchema,
  expiresAt: mobileTimestampSchema,
});
export type MobileRegistrationChallengeResponse = z.infer<
  typeof mobileRegistrationChallengeResponseSchema
>;

/**
 * `POST /api/me/mobile-devices/registration`
 * Platform/displayName are bound at challenge time and must not change on confirm.
 */
export const mobileRegistrationConfirmRequestSchema = z.strictObject({
  challengeId: objectIdSchema,
  challenge: mobileChallengeNonceSchema,
  signature: mobileSignatureSchema,
});
export type MobileRegistrationConfirmRequest = z.infer<
  typeof mobileRegistrationConfirmRequestSchema
>;

/* ------------------------------------------------------------------ */
/* Credential rotation                                                 */
/* ------------------------------------------------------------------ */

/** `POST /api/identity/mobile-devices/:mobileDeviceId/credentials/rotate/challenge` */
export const mobileRotationChallengeRequestSchema = z.strictObject({
  newPublicKey: mobilePublicKeySchema,
  currentPassword: loginPasswordSchema,
});
export type MobileRotationChallengeRequest = z.infer<typeof mobileRotationChallengeRequestSchema>;

export const mobileRotationChallengeResponseSchema = z.strictObject({
  protocol: z.literal(MOBILE_ROTATE_PROTOCOL_VERSION),
  challengeId: objectIdSchema,
  challenge: mobileChallengeNonceSchema,
  mobileDeviceId: objectIdSchema,
  previousKeyId: mobileKeyIdSchema,
  previousFingerprint: mobileFingerprintSchema,
  newKeyId: mobileKeyIdSchema,
  newFingerprint: mobileFingerprintSchema,
  expiresAt: mobileTimestampSchema,
});
export type MobileRotationChallengeResponse = z.infer<typeof mobileRotationChallengeResponseSchema>;

/** `POST /api/identity/mobile-devices/:mobileDeviceId/credentials/rotate/confirm` */
export const mobileRotationConfirmRequestSchema = z.strictObject({
  challengeId: objectIdSchema,
  challenge: mobileChallengeNonceSchema,
  previousSignature: mobileSignatureSchema,
  newSignature: mobileSignatureSchema,
});
export type MobileRotationConfirmRequest = z.infer<typeof mobileRotationConfirmRequestSchema>;

/* ------------------------------------------------------------------ */
/* Revoke / compromise / patch                                         */
/* ------------------------------------------------------------------ */

/** `POST /api/identity/mobile-devices/:mobileDeviceId/revoke` */
export const mobileRevokeRequestSchema = z.strictObject({
  reason: mobileRevokeReasonSchema,
  currentPassword: loginPasswordSchema,
});
export type MobileRevokeRequest = z.infer<typeof mobileRevokeRequestSchema>;

/** `POST /api/identity/mobile-devices/:mobileDeviceId/compromise` */
export const mobileCompromiseRequestSchema = z.strictObject({
  reason: mobileRevokeReasonSchema,
  currentPassword: loginPasswordSchema,
});
export type MobileCompromiseRequest = z.infer<typeof mobileCompromiseRequestSchema>;

/** `PATCH /api/identity/mobile-devices/:mobileDeviceId` */
export const mobileDevicePatchRequestSchema = z.strictObject({
  displayName: mobileDisplayNameSchema,
  expectedRevision: mobileRevisionSchema,
});
export type MobileDevicePatchRequest = z.infer<typeof mobileDevicePatchRequestSchema>;

/* ------------------------------------------------------------------ */
/* Public representations                                              */
/* ------------------------------------------------------------------ */

/** Public summary; never contains the public key. */
export const mobileDeviceSummarySchema = z.strictObject({
  mobileDeviceId: objectIdSchema,
  displayName: mobileDisplayNameSchema.nullable(),
  platform: mobilePlatformSchema,
  status: mobileDeviceStatusSchema,
  keyId: mobileKeyIdSchema,
  fingerprint: mobileFingerprintSchema,
  revision: mobileRevisionSchema,
  createdAt: mobileTimestampSchema,
  updatedAt: mobileTimestampSchema,
  revokedAt: mobileTimestampSchema.nullable(),
  revokedReason: mobileRecordedRevokeReasonSchema.nullable(),
});
export type MobileDeviceSummary = z.infer<typeof mobileDeviceSummarySchema>;

/** Detail may include the active public key (never private material). */
export const mobileDeviceDetailSchema = mobileDeviceSummarySchema.extend({
  credentialId: objectIdSchema,
  credentialStatus: mobileCredentialStatusSchema,
  publicKey: mobilePublicKeySchema,
  securityGeneration: mobileSecurityGenerationSchema,
});
export type MobileDeviceDetail = z.infer<typeof mobileDeviceDetailSchema>;

/**
 * Live authorization view of a mobile device. Clients must use `usable` (and this object) for
 * present trust decisions; never treat a historical `device` snapshot alone as current authz.
 */
export const mobileDeviceCurrentSchema = z.strictObject({
  usable: z.boolean(),
  status: mobileDeviceStatusSchema,
  credentialStatus: mobileCredentialStatusSchema.nullable(),
  credentialId: objectIdSchema.nullable(),
  keyId: mobileKeyIdSchema.nullable(),
  fingerprint: mobileFingerprintSchema.nullable(),
  securityGeneration: mobileSecurityGenerationSchema,
  revision: mobileRevisionSchema,
});
export type MobileDeviceCurrent = z.infer<typeof mobileDeviceCurrentSchema>;

/**
 * Mutating mobile responses. `device` is the committed operation outcome (historical on
 * idempotent replay). `current` is always the live authorization state of that device.
 */
export const mobileDeviceResponseSchema = z.strictObject({
  device: mobileDeviceDetailSchema,
  current: mobileDeviceCurrentSchema,
});
export type MobileDeviceResponse = z.infer<typeof mobileDeviceResponseSchema>;

/** Keyset-based listing; `nextCursor` is an opaque encoding of the last (createdAt, id) pair. */
export const mobileDeviceListQuerySchema = paginationQuerySchema.extend({
  status: mobileDeviceStatusSchema.optional(),
});
export type MobileDeviceListQuery = z.infer<typeof mobileDeviceListQuerySchema>;

export const mobileDeviceListResponseSchema = z.strictObject({
  devices: z.array(mobileDeviceSummarySchema),
  page: pageInfoSchema,
});
export type MobileDeviceListResponse = z.infer<typeof mobileDeviceListResponseSchema>;

/* ------------------------------------------------------------------ */
/* Security events                                                     */
/* ------------------------------------------------------------------ */

export const mobileSecurityEventSchema = z.strictObject({
  eventId: objectIdSchema,
  mobileDeviceId: objectIdSchema,
  type: mobileSecurityEventTypeSchema,
  actorType: mobileSecurityEventActorTypeSchema,
  reason: mobileRecordedRevokeReasonSchema.nullable(),
  keyId: mobileKeyIdSchema.nullable(),
  createdAt: mobileTimestampSchema,
});
export type MobileSecurityEvent = z.infer<typeof mobileSecurityEventSchema>;

export const mobileSecurityEventListQuerySchema = paginationQuerySchema.extend({
  type: mobileSecurityEventTypeSchema.optional(),
});
export type MobileSecurityEventListQuery = z.infer<typeof mobileSecurityEventListQuerySchema>;

export const mobileSecurityEventListResponseSchema = z.strictObject({
  events: z.array(mobileSecurityEventSchema),
  page: pageInfoSchema,
});
export type MobileSecurityEventListResponse = z.infer<typeof mobileSecurityEventListResponseSchema>;

/* ------------------------------------------------------------------ */
/* Internal usable-credential lookup                                   */
/* ------------------------------------------------------------------ */

const internalMobileCredentialBaseShape = {
  userId: objectIdSchema,
  mobileDeviceId: objectIdSchema,
  securityGeneration: mobileSecurityGenerationSchema,
} as const;

export const internalMobileUsableCredentialSchema = z.strictObject({
  ...internalMobileCredentialBaseShape,
  usable: z.literal(true),
  status: z.literal('ACTIVE'),
  credentialId: objectIdSchema,
  keyId: mobileKeyIdSchema,
  fingerprint: mobileFingerprintSchema,
  publicKey: mobilePublicKeySchema,
});
export type InternalMobileUsableCredential = z.infer<typeof internalMobileUsableCredentialSchema>;

export const internalMobileUnusableCredentialSchema = z.strictObject({
  ...internalMobileCredentialBaseShape,
  usable: z.literal(false),
  status: mobileDeviceStatusSchema,
  credentialId: z.null(),
  keyId: z.null(),
  fingerprint: z.null(),
  publicKey: z.null(),
});
export type InternalMobileUnusableCredential = z.infer<
  typeof internalMobileUnusableCredentialSchema
>;

/** Discriminated on `usable`; always carries userId, mobileDeviceId, status and generation. */
export const internalMobileUsableCredentialResponseSchema = z.discriminatedUnion('usable', [
  internalMobileUsableCredentialSchema,
  internalMobileUnusableCredentialSchema,
]);
export type InternalMobileUsableCredentialResponse = z.infer<
  typeof internalMobileUsableCredentialResponseSchema
>;
