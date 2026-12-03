import { z } from 'zod';
import {
  objectIdSchema,
  pageInfoSchema,
  paginationQuerySchema,
  requestIdSchema,
} from './common.js';
import { internalBytes32Schema, internalIdentifierV2Schema } from './internal.js';

function containsControlCharacter(value: string): boolean {
  return [...value].some((character) => {
    const codePoint = character.codePointAt(0) ?? 0;
    return codePoint <= 0x1f || codePoint === 0x7f;
  });
}

function boundedDeviceTextSchema(maxLength: number, pattern?: RegExp, patternMessage?: string) {
  const base = z
    .string()
    .refine((value) => !containsControlCharacter(value), {
      message: 'Device text must not contain control characters',
    })
    .trim()
    .min(1)
    .max(maxLength);
  return pattern ? base.regex(pattern, patternMessage) : base;
}

export const DEVICE_LINK_PROTOCOL_VERSION = 'pichu-device-link-v1' as const;
export const DEVICE_CREDENTIAL_ROTATION_PROTOCOL_VERSION = 'pichu-device-cred-rotate-v1' as const;

export const DEVICE_CREDENTIAL_ROTATION_PROOF_ROLES = [
  'continuity-previous-credential',
  'possession-new-credential',
] as const;
export type DeviceCredentialRotationProofRole =
  (typeof DEVICE_CREDENTIAL_ROTATION_PROOF_ROLES)[number];
export const deviceCredentialRotationProofRoleSchema = z.enum(
  DEVICE_CREDENTIAL_ROTATION_PROOF_ROLES,
);

export const deviceStatusSchema = z.enum(['PENDING', 'ACTIVE', 'COMPROMISED', 'REVOKED']);
export type DeviceStatus = z.infer<typeof deviceStatusSchema>;

export const deviceCredentialEffectiveStatusSchema = z.enum(['ACTIVE', 'REVOKED', 'EXPIRED']);
export type DeviceCredentialEffectiveStatus = z.infer<typeof deviceCredentialEffectiveStatusSchema>;

export const DEVICE_REVOCATION_REASONS = [
  'SECURITY_COMPROMISE',
  'LOST',
  'REPLACED',
  'REGISTRATION_CANCELLED',
  'ADMINISTRATIVE',
  'CREDENTIAL_ROTATED',
] as const;
export type DeviceRevocationReason = (typeof DEVICE_REVOCATION_REASONS)[number];
export const deviceRevocationReasonSchema = z.enum(DEVICE_REVOCATION_REASONS);

/** Administrative reasons allowed on device-level revocation (`CREDENTIAL_ROTATED` excluded). */
export const DEVICE_ADMINISTRATIVE_REVOCATION_REASONS = [
  'SECURITY_COMPROMISE',
  'LOST',
  'REPLACED',
  'REGISTRATION_CANCELLED',
  'ADMINISTRATIVE',
] as const;
export type DeviceAdministrativeRevocationReason =
  (typeof DEVICE_ADMINISTRATIVE_REVOCATION_REASONS)[number];
export const deviceAdministrativeRevocationReasonSchema = z.enum(
  DEVICE_ADMINISTRATIVE_REVOCATION_REASONS,
);

/** Administrative reasons allowed on individual credential revocation. */
export const DEVICE_CREDENTIAL_REVOCATION_REASONS = [
  'SECURITY_COMPROMISE',
  'LOST',
  'REPLACED',
  'ADMINISTRATIVE',
] as const;
export type DeviceCredentialRevocationReason =
  (typeof DEVICE_CREDENTIAL_REVOCATION_REASONS)[number];
export const deviceCredentialRevocationReasonSchema = z.enum(DEVICE_CREDENTIAL_REVOCATION_REASONS);

export const deviceRevocationTargetTypeSchema = z.enum(['DEVICE', 'CREDENTIAL']);
export type DeviceRevocationTargetType = z.infer<typeof deviceRevocationTargetTypeSchema>;

export const deviceRevocationActorTypeSchema = z.enum(['USER', 'SERVICE', 'SYSTEM']);
export type DeviceRevocationActorType = z.infer<typeof deviceRevocationActorTypeSchema>;

/** Mandatory Idempotency-Key format for credential/security mutations (`1..128` URL-safe chars). */
export const deviceIdempotencyKeySchema = internalIdentifierV2Schema;
export type DeviceIdempotencyKey = z.infer<typeof deviceIdempotencyKeySchema>;

export const deviceIdentifierSchema = boundedDeviceTextSchema(128);
export const devicePublicKeySchema = z.string().trim().min(32).max(4096);
export const deviceKeyIdSchema = z
  .string()
  .regex(/^dk_[A-Za-z0-9_-]{22}$/, 'Invalid device key identifier');
export const deviceFingerprintSchema = z
  .string()
  .regex(/^sha256:[a-f0-9]{64}$/, 'Invalid public key fingerprint');

/** Canonical 32-byte CSPRNG challenge nonce encoded as unpadded base64url (43 chars). */
export const deviceChallengeNonceSchema = internalBytes32Schema;

/** Canonical 64-byte Ed25519 signature encoded as unpadded base64url (86 chars, zero tail bits). */
export const deviceEd25519SignatureSchema = z
  .string()
  .regex(/^[A-Za-z0-9_-]{85}[AQgw]$/, 'Invalid canonical 64-byte base64url Ed25519 signature');

export const DEVICE_METADATA_LIMITS = {
  name: 80,
  manufacturer: 64,
  hardwareModel: 64,
  hardwareRevision: 32,
  firmwareVersion: 64,
  serialNumber: 64,
} as const;

export const DEVICE_METADATA_PATTERNS = {
  hardwareRevision: /^[A-Za-z0-9._+/ -]{1,32}$/,
  firmwareVersion: /^[A-Za-z0-9._+-]{1,64}$/,
  serialNumber: /^[A-Za-z0-9._:-]{1,64}$/,
} as const;

/** Closed list of descriptive, non-authoritative device metadata fields. */
export const DEVICE_METADATA_FIELDS = [
  'name',
  'manufacturer',
  'hardwareModel',
  'hardwareRevision',
  'firmwareVersion',
  'serialNumber',
] as const;
export type DeviceMetadataField = (typeof DEVICE_METADATA_FIELDS)[number];

const deviceMetadataFieldSchemas = {
  name: boundedDeviceTextSchema(DEVICE_METADATA_LIMITS.name).nullable(),
  manufacturer: boundedDeviceTextSchema(DEVICE_METADATA_LIMITS.manufacturer).nullable(),
  hardwareModel: boundedDeviceTextSchema(DEVICE_METADATA_LIMITS.hardwareModel).nullable(),
  hardwareRevision: boundedDeviceTextSchema(
    DEVICE_METADATA_LIMITS.hardwareRevision,
    DEVICE_METADATA_PATTERNS.hardwareRevision,
    'Invalid hardware revision format',
  ).nullable(),
  firmwareVersion: boundedDeviceTextSchema(
    DEVICE_METADATA_LIMITS.firmwareVersion,
    DEVICE_METADATA_PATTERNS.firmwareVersion,
    'Invalid firmware version format',
  ).nullable(),
  serialNumber: boundedDeviceTextSchema(
    DEVICE_METADATA_LIMITS.serialNumber,
    DEVICE_METADATA_PATTERNS.serialNumber,
    'Invalid serial number format',
  ).nullable(),
};

/** Normalized device metadata persisted and returned in responses. Never used for trust or auth. */
export const deviceMetadataSchema = z.strictObject(deviceMetadataFieldSchemas);
export type DeviceMetadata = z.infer<typeof deviceMetadataSchema>;

const deviceMetadataOptionalFields = {
  name: deviceMetadataFieldSchemas.name.optional(),
  manufacturer: deviceMetadataFieldSchemas.manufacturer.optional(),
  hardwareModel: deviceMetadataFieldSchemas.hardwareModel.optional(),
  hardwareRevision: deviceMetadataFieldSchemas.hardwareRevision.optional(),
  firmwareVersion: deviceMetadataFieldSchemas.firmwareVersion.optional(),
  serialNumber: deviceMetadataFieldSchemas.serialNumber.optional(),
};

/** Optional metadata supplied at registration time; omitted fields default to `null`. */
export const deviceMetadataInputSchema = z.strictObject(deviceMetadataOptionalFields);
export type DeviceMetadataInput = z.infer<typeof deviceMetadataInputSchema>;

function hasDeviceMetadataField(value: Partial<Record<DeviceMetadataField, unknown>>): boolean {
  return DEVICE_METADATA_FIELDS.some((field) => value[field] !== undefined);
}

const atLeastOneDeviceMetadataField = {
  message: 'At least one device metadata field must be provided',
};

/**
 * Public partial metadata update (`PATCH`). `null` clears a field, omitted preserves its value,
 * and an empty object `{}` is rejected.
 */
export const deviceMetadataUpdateRequestSchema = z
  .strictObject(deviceMetadataOptionalFields)
  .refine(hasDeviceMetadataField, atLeastOneDeviceMetadataField);
export type DeviceMetadataUpdateRequest = z.infer<typeof deviceMetadataUpdateRequestSchema>;

/** Gateway -> Vehicle metadata update DTO; `userId` never counts as a metadata field. */
export const internalVehicleDeviceMetadataUpdateRequestSchema = z
  .strictObject({ ...deviceMetadataOptionalFields, userId: objectIdSchema })
  .refine(hasDeviceMetadataField, atLeastOneDeviceMetadataField);
export type InternalVehicleDeviceMetadataUpdateRequest = z.infer<
  typeof internalVehicleDeviceMetadataUpdateRequestSchema
>;

/** Vehicle -> Device metadata update DTO after Vehicle has verified ownership/permissions. */
export const internalDeviceMetadataUpdateRequestSchema = z.strictObject({
  vehicleId: objectIdSchema,
  userId: objectIdSchema,
  metadata: deviceMetadataUpdateRequestSchema,
});
export type InternalDeviceMetadataUpdateRequest = z.infer<
  typeof internalDeviceMetadataUpdateRequestSchema
>;

const deviceIdentitySchema = z.strictObject({
  deviceId: objectIdSchema,
  vehicleId: objectIdSchema.nullable(),
  identifier: deviceIdentifierSchema,
  status: deviceStatusSchema,
});

/** Minimal public device identity shape. It contains no key material. */
export const deviceIdentityResponseSchema = deviceIdentitySchema;
export type DeviceIdentityResponse = z.infer<typeof deviceIdentityResponseSchema>;

export const deviceSummarySchema = deviceIdentitySchema.extend({
  lastSeenAt: z.string().datetime({ offset: true }).nullable(),
});
export type DeviceSummary = z.infer<typeof deviceSummarySchema>;

/** Public representation of the selected credential. Never exposes `publicKey`. */
export const deviceCredentialSummarySchema = z.strictObject({
  credentialId: objectIdSchema,
  keyId: deviceKeyIdSchema,
  algorithm: z.literal('Ed25519'),
  fingerprint: deviceFingerprintSchema,
  status: deviceCredentialEffectiveStatusSchema,
  usable: z.boolean(),
  activatedAt: z.string().datetime({ offset: true }),
  expiresAt: z.string().datetime({ offset: true }).nullable(),
  revokedAt: z.string().datetime({ offset: true }).nullable(),
});
export type DeviceCredentialSummary = z.infer<typeof deviceCredentialSummarySchema>;

/** Observational telemetry only; never inferred from `ACTIVE` or `operational`. */
export const deviceConnectivitySchema = z.strictObject({
  lastSeenAt: z.string().datetime({ offset: true }).nullable(),
});
export type DeviceConnectivity = z.infer<typeof deviceConnectivitySchema>;

/**
 * Public device detail view separating lifecycle status, effective credential state,
 * operational usability, observational connectivity, descriptive metadata, and revocation.
 */
export const deviceDetailSchema = z.strictObject({
  deviceId: objectIdSchema,
  vehicleId: objectIdSchema,
  identifier: deviceIdentifierSchema,
  status: deviceStatusSchema,
  operational: z.boolean(),
  credential: deviceCredentialSummarySchema,
  connectivity: deviceConnectivitySchema,
  metadata: deviceMetadataSchema,
  createdAt: z.string().datetime({ offset: true }),
  updatedAt: z.string().datetime({ offset: true }),
  linkedAt: z.string().datetime({ offset: true }).nullable(),
  compromisedAt: z.string().datetime({ offset: true }).nullable(),
  revokedAt: z.string().datetime({ offset: true }).nullable(),
  revocationReason: deviceAdministrativeRevocationReasonSchema.nullable(),
});
export type DeviceDetail = z.infer<typeof deviceDetailSchema>;

export const deviceDetailResponseSchema = deviceDetailSchema.extend({
  requestId: requestIdSchema.optional(),
});
export type DeviceDetailResponse = z.infer<typeof deviceDetailResponseSchema>;

/**
 * Internal Device -> Vehicle record. Includes enrollment requester/membership context so Vehicle
 * can enforce membership-bound authorization without Device deciding user permissions.
 * Vehicle MUST strip these internal fields before returning public responses.
 */
export const internalDeviceRecordSchema = deviceDetailSchema.extend({
  requestedByUserId: objectIdSchema.nullable(),
  requestedByMembershipId: objectIdSchema.nullable(),
  compromisedByUserId: objectIdSchema.nullable(),
  revokedByUserId: objectIdSchema.nullable(),
});
export type InternalDeviceRecord = z.infer<typeof internalDeviceRecordSchema>;

export const internalDeviceDetailResponseSchema = z.strictObject({
  data: internalDeviceRecordSchema,
});
export type InternalDeviceDetailResponse = z.infer<typeof internalDeviceDetailResponseSchema>;

/** Public registration payload (`POST /api/vehicles/:vehicleId/devices`). */
export const publicDeviceRegistrationRequestSchema = z.strictObject({
  identifier: deviceIdentifierSchema,
  publicKey: devicePublicKeySchema,
  metadata: deviceMetadataInputSchema.optional(),
});
export type PublicDeviceRegistrationRequest = z.infer<typeof publicDeviceRegistrationRequestSchema>;

/** Gateway -> Vehicle registration payload with derived caller identity. */
export const internalVehicleDeviceRegistrationRequestSchema =
  publicDeviceRegistrationRequestSchema.extend({
    userId: objectIdSchema,
  });
export type InternalVehicleDeviceRegistrationRequest = z.infer<
  typeof internalVehicleDeviceRegistrationRequestSchema
>;

/**
 * Vehicle -> Device provisioning payload (`POST /internal/devices/register`).
 * `userId`, `membershipId`, and `vehicleId` are verified context assertions from `vehicle-service`.
 */
export const deviceRegistrationRequestSchema = z.strictObject({
  identifier: deviceIdentifierSchema,
  publicKey: devicePublicKeySchema,
  metadata: deviceMetadataInputSchema.optional(),
  vehicleId: objectIdSchema,
  userId: objectIdSchema,
  membershipId: objectIdSchema,
});
export type DeviceRegistrationRequest = z.infer<typeof deviceRegistrationRequestSchema>;

export const deviceRegistrationResponseSchema = z.strictObject({
  deviceId: objectIdSchema,
  status: z.literal('PENDING'),
  data: internalDeviceRecordSchema,
});
export type DeviceRegistrationResponse = z.infer<typeof deviceRegistrationResponseSchema>;

export const deviceReferenceParamsSchema = z.strictObject({
  deviceId: objectIdSchema,
});
export type DeviceReferenceParams = z.infer<typeof deviceReferenceParamsSchema>;

export const vehicleDeviceParamsSchema = z.strictObject({
  vehicleId: objectIdSchema,
  deviceId: objectIdSchema,
});
export type VehicleDeviceParams = z.infer<typeof vehicleDeviceParamsSchema>;

/** Public challenge request (`POST /api/vehicles/:vehicleId/devices/:deviceId/challenge`). */
export const publicDeviceChallengeRequestSchema = z.strictObject({});
export type PublicDeviceChallengeRequest = z.infer<typeof publicDeviceChallengeRequestSchema>;

/** Gateway -> Vehicle challenge request. */
export const internalVehicleDeviceChallengeRequestSchema = z.strictObject({
  userId: objectIdSchema,
});
export type InternalVehicleDeviceChallengeRequest = z.infer<
  typeof internalVehicleDeviceChallengeRequestSchema
>;

/** Vehicle -> Device challenge creation request. */
export const internalDeviceChallengeCreateRequestSchema = z.strictObject({
  vehicleId: objectIdSchema,
  userId: objectIdSchema,
  membershipId: objectIdSchema,
});
export type InternalDeviceChallengeCreateRequest = z.infer<
  typeof internalDeviceChallengeCreateRequestSchema
>;

/**
 * Authoritative challenge payload returned to the client so the device can sign the exact
 * canonical `pichu-device-link-v1` message without guessing any field.
 */
export const deviceLinkChallengeSchema = z.strictObject({
  protocol: z.literal(DEVICE_LINK_PROTOCOL_VERSION),
  challengeId: objectIdSchema,
  deviceId: objectIdSchema,
  vehicleId: objectIdSchema,
  credentialId: objectIdSchema,
  requestedByUserId: objectIdSchema,
  challenge: deviceChallengeNonceSchema,
  expiresAt: z.string().datetime({ offset: true }),
});
export type DeviceLinkChallenge = z.infer<typeof deviceLinkChallengeSchema>;

export const internalDeviceChallengeResponseSchema = z.strictObject({
  data: deviceLinkChallengeSchema,
});
export type InternalDeviceChallengeResponse = z.infer<typeof internalDeviceChallengeResponseSchema>;

/** Public link completion payload (`POST /api/vehicles/:vehicleId/devices/:deviceId/link`). */
export const deviceLinkCompletionSchema = z.strictObject({
  challengeId: objectIdSchema,
  challenge: deviceChallengeNonceSchema,
  signature: deviceEd25519SignatureSchema,
});
export type DeviceLinkCompletion = z.infer<typeof deviceLinkCompletionSchema>;

/** Gateway -> Vehicle link completion payload. */
export const internalVehicleDeviceLinkCompletionRequestSchema = deviceLinkCompletionSchema.extend({
  userId: objectIdSchema,
});
export type InternalVehicleDeviceLinkCompletionRequest = z.infer<
  typeof internalVehicleDeviceLinkCompletionRequestSchema
>;

/** Vehicle -> Device link completion payload. */
export const internalDeviceLinkCompleteRequestSchema = deviceLinkCompletionSchema.extend({
  vehicleId: objectIdSchema,
  userId: objectIdSchema,
  membershipId: objectIdSchema,
});
export type InternalDeviceLinkCompleteRequest = z.infer<
  typeof internalDeviceLinkCompleteRequestSchema
>;

export const deviceLinkResultSchema = z.strictObject({
  deviceId: objectIdSchema,
  vehicleId: objectIdSchema,
  status: z.literal('ACTIVE'),
});
export type DeviceLinkResult = z.infer<typeof deviceLinkResultSchema>;

/** Public revocation payload (`POST /api/vehicles/:vehicleId/devices/:deviceId/revoke`). */
export const deviceRevocationRequestSchema = z.strictObject({
  reason: deviceAdministrativeRevocationReasonSchema,
});
export type DeviceRevocationRequest = z.infer<typeof deviceRevocationRequestSchema>;

/** Gateway -> Vehicle revocation payload. */
export const internalVehicleDeviceRevokeRequestSchema = deviceRevocationRequestSchema.extend({
  userId: objectIdSchema,
});
export type InternalVehicleDeviceRevokeRequest = z.infer<
  typeof internalVehicleDeviceRevokeRequestSchema
>;

/** Vehicle -> Device revocation payload. */
export const internalDeviceRevokeRequestSchema = deviceRevocationRequestSchema.extend({
  vehicleId: objectIdSchema,
  userId: objectIdSchema,
});
export type InternalDeviceRevokeRequest = z.infer<typeof internalDeviceRevokeRequestSchema>;

export const deviceRevocationResponseSchema = z.strictObject({
  revoked: z.literal(true),
});
export type DeviceRevocationResponse = z.infer<typeof deviceRevocationResponseSchema>;

export const deviceRevocationSchema = z.strictObject({
  deviceId: objectIdSchema,
  revokedAt: z.string().datetime({ offset: true }),
  reason: deviceRevocationReasonSchema,
});
export type DeviceRevocation = z.infer<typeof deviceRevocationSchema>;

export const deviceListCursorSchema = z
  .string()
  .min(1)
  .max(256)
  .regex(/^[A-Za-z0-9_-]+$/, 'Invalid pagination cursor');

export const vehicleDeviceListQuerySchema = paginationQuerySchema.extend({
  cursor: deviceListCursorSchema.optional(),
  status: deviceStatusSchema.optional(),
});
export type VehicleDeviceListQuery = z.infer<typeof vehicleDeviceListQuerySchema>;

export const internalVehicleDeviceListQuerySchema = vehicleDeviceListQuerySchema.extend({
  userId: objectIdSchema,
});
export type InternalVehicleDeviceListQuery = z.infer<typeof internalVehicleDeviceListQuerySchema>;

export const vehicleDeviceListPageSchema = pageInfoSchema.extend({
  nextCursor: deviceListCursorSchema.nullable(),
});

export const vehicleDeviceListResponseSchema = z.strictObject({
  devices: z.array(deviceDetailSchema),
  page: vehicleDeviceListPageSchema,
  requestId: requestIdSchema.optional(),
});
export type VehicleDeviceListResponse = z.infer<typeof vehicleDeviceListResponseSchema>;

/** Vehicle -> Device keyset batch query (`GET /internal/vehicles/:vehicleId/devices`). */
export const internalDeviceCollectionQuerySchema = z
  .strictObject({
    limit: z.coerce.number().int().min(1).max(100).default(20),
    status: deviceStatusSchema.optional(),
    afterCreatedAt: z.string().datetime({ offset: true }).optional(),
    afterId: objectIdSchema.optional(),
  })
  .refine((query) => (query.afterCreatedAt === undefined) === (query.afterId === undefined), {
    message: 'afterCreatedAt and afterId must be provided together',
  });
export type InternalDeviceCollectionQuery = z.infer<typeof internalDeviceCollectionQuerySchema>;

export const internalDeviceCollectionResponseSchema = z.strictObject({
  devices: z.array(internalDeviceRecordSchema),
  hasMore: z.boolean(),
});
export type InternalDeviceCollectionResponse = z.infer<
  typeof internalDeviceCollectionResponseSchema
>;

export const deviceCredentialParamsSchema = z.strictObject({
  deviceId: objectIdSchema,
  credentialId: objectIdSchema,
});
export type DeviceCredentialParams = z.infer<typeof deviceCredentialParamsSchema>;

export const vehicleDeviceCredentialParamsSchema = z.strictObject({
  vehicleId: objectIdSchema,
  deviceId: objectIdSchema,
  credentialId: objectIdSchema,
});
export type VehicleDeviceCredentialParams = z.infer<typeof vehicleDeviceCredentialParamsSchema>;

/**
 * Public individual credential revocation payload
 * (`POST /api/vehicles/:vehicleId/devices/:deviceId/credentials/:credentialId/revoke`).
 */
export const deviceCredentialRevocationRequestSchema = z.strictObject({
  reason: deviceCredentialRevocationReasonSchema,
});
export type DeviceCredentialRevocationRequest = z.infer<
  typeof deviceCredentialRevocationRequestSchema
>;

/** Gateway -> Vehicle individual credential revocation payload. */
export const internalVehicleDeviceCredentialRevokeRequestSchema =
  deviceCredentialRevocationRequestSchema.extend({
    userId: objectIdSchema,
  });
export type InternalVehicleDeviceCredentialRevokeRequest = z.infer<
  typeof internalVehicleDeviceCredentialRevokeRequestSchema
>;

/** Vehicle -> Device individual credential revocation payload. */
export const internalDeviceCredentialRevokeRequestSchema =
  deviceCredentialRevocationRequestSchema.extend({
    vehicleId: objectIdSchema,
    userId: objectIdSchema,
    membershipId: objectIdSchema,
  });
export type InternalDeviceCredentialRevokeRequest = z.infer<
  typeof internalDeviceCredentialRevokeRequestSchema
>;

/**
 * Immutable historical receipt of an individual credential revocation.
 * Note: `reason` accepts the full `deviceRevocationReasonSchema` because repeating revocation on
 * a historical credential previously retired by rotation (`CREDENTIAL_ROTATED`) or device-level
 * cancellation (`REGISTRATION_CANCELLED`) preserves its original revocation audit (`created: false`).
 */
export const deviceCredentialRevocationReceiptSchema = z.strictObject({
  operation: z.literal('CREDENTIAL_REVOCATION'),
  deviceId: objectIdSchema,
  vehicleId: objectIdSchema,
  credentialId: objectIdSchema,
  keyId: deviceKeyIdSchema,
  fingerprint: deviceFingerprintSchema,
  status: z.literal('REVOKED'),
  revocationId: objectIdSchema,
  revocationTargetType: deviceRevocationTargetTypeSchema,
  reason: deviceRevocationReasonSchema,
  actorType: deviceRevocationActorTypeSchema,
  revokedAt: z.string().datetime({ offset: true }),
  created: z.boolean(),
});
export type DeviceCredentialRevocationReceipt = z.infer<
  typeof deviceCredentialRevocationReceiptSchema
>;

export const internalDeviceCredentialRevokeResponseSchema = z.strictObject({
  replayed: z.boolean(),
  receipt: deviceCredentialRevocationReceiptSchema,
  currentDevice: internalDeviceRecordSchema,
});
export type InternalDeviceCredentialRevokeResponse = z.infer<
  typeof internalDeviceCredentialRevokeResponseSchema
>;

/**
 * Public credential rotation challenge request
 * (`POST /api/vehicles/:vehicleId/devices/:deviceId/credentials/rotate/challenge`).
 */
export const publicDeviceCredentialRotateChallengeRequestSchema = z.strictObject({
  newPublicKey: devicePublicKeySchema,
});
export type PublicDeviceCredentialRotateChallengeRequest = z.infer<
  typeof publicDeviceCredentialRotateChallengeRequestSchema
>;

/** Gateway -> Vehicle credential rotation challenge request. */
export const internalVehicleDeviceCredentialRotateChallengeRequestSchema =
  publicDeviceCredentialRotateChallengeRequestSchema.extend({
    userId: objectIdSchema,
  });
export type InternalVehicleDeviceCredentialRotateChallengeRequest = z.infer<
  typeof internalVehicleDeviceCredentialRotateChallengeRequestSchema
>;

/** Vehicle -> Device credential rotation challenge creation request. */
export const internalDeviceCredentialRotateChallengeCreateRequestSchema =
  publicDeviceCredentialRotateChallengeRequestSchema.extend({
    vehicleId: objectIdSchema,
    userId: objectIdSchema,
    membershipId: objectIdSchema,
    expectedPreviousCredentialId: objectIdSchema,
  });
export type InternalDeviceCredentialRotateChallengeCreateRequest = z.infer<
  typeof internalDeviceCredentialRotateChallengeCreateRequestSchema
>;

/**
 * Authoritative rotation challenge payload returned so the ESP32 can construct both canonical
 * 11-line `pichu-device-cred-rotate-v1` messages without guessing any field.
 */
export const deviceCredentialRotationChallengeSchema = z.strictObject({
  protocol: z.literal(DEVICE_CREDENTIAL_ROTATION_PROTOCOL_VERSION),
  challengeId: objectIdSchema,
  deviceId: objectIdSchema,
  vehicleId: objectIdSchema,
  actorUserId: objectIdSchema,
  actorMembershipId: objectIdSchema,
  previousCredentialId: objectIdSchema,
  previousFingerprint: deviceFingerprintSchema,
  newFingerprint: deviceFingerprintSchema,
  challenge: deviceChallengeNonceSchema,
  expiresAt: z.string().datetime({ offset: true }),
});
export type DeviceCredentialRotationChallenge = z.infer<
  typeof deviceCredentialRotationChallengeSchema
>;

export const internalDeviceCredentialRotateChallengeResponseSchema = z.strictObject({
  data: deviceCredentialRotationChallengeSchema,
});
export type InternalDeviceCredentialRotateChallengeResponse = z.infer<
  typeof internalDeviceCredentialRotateChallengeResponseSchema
>;

/**
 * Public credential rotation completion request
 * (`POST /api/vehicles/:vehicleId/devices/:deviceId/credentials/rotate`).
 */
export const publicDeviceCredentialRotateRequestSchema = z.strictObject({
  challengeId: objectIdSchema,
  challenge: deviceChallengeNonceSchema,
  newPublicKey: devicePublicKeySchema,
  previousSignature: deviceEd25519SignatureSchema,
  newSignature: deviceEd25519SignatureSchema,
});
export type PublicDeviceCredentialRotateRequest = z.infer<
  typeof publicDeviceCredentialRotateRequestSchema
>;

/** Gateway -> Vehicle credential rotation completion request. */
export const internalVehicleDeviceCredentialRotateRequestSchema =
  publicDeviceCredentialRotateRequestSchema.extend({
    userId: objectIdSchema,
  });
export type InternalVehicleDeviceCredentialRotateRequest = z.infer<
  typeof internalVehicleDeviceCredentialRotateRequestSchema
>;

/** Vehicle -> Device credential rotation completion request. */
export const internalDeviceCredentialRotateCompleteRequestSchema =
  publicDeviceCredentialRotateRequestSchema.extend({
    vehicleId: objectIdSchema,
    userId: objectIdSchema,
    membershipId: objectIdSchema,
  });
export type InternalDeviceCredentialRotateCompleteRequest = z.infer<
  typeof internalDeviceCredentialRotateCompleteRequestSchema
>;

/**
 * Immutable historical receipt of a confirmed credential rotation.
 * Never used as current device security evidence (`VerifiedExternalResourceBinding`).
 */
export const deviceCredentialRotationReceiptSchema = z.strictObject({
  operation: z.literal('CREDENTIAL_ROTATION'),
  deviceId: objectIdSchema,
  vehicleId: objectIdSchema,
  previousCredentialId: objectIdSchema,
  previousKeyId: deviceKeyIdSchema,
  previousFingerprint: deviceFingerprintSchema,
  revocationId: objectIdSchema,
  revocationReason: z.literal('CREDENTIAL_ROTATED'),
  newCredentialId: objectIdSchema,
  newKeyId: deviceKeyIdSchema,
  newFingerprint: deviceFingerprintSchema,
  rotatedAt: z.string().datetime({ offset: true }),
});
export type DeviceCredentialRotationReceipt = z.infer<typeof deviceCredentialRotationReceiptSchema>;

export const internalDeviceCredentialRotateResponseSchema = z.strictObject({
  replayed: z.boolean(),
  receipt: deviceCredentialRotationReceiptSchema,
  currentDevice: internalDeviceRecordSchema,
});
export type InternalDeviceCredentialRotateResponse = z.infer<
  typeof internalDeviceCredentialRotateResponseSchema
>;

/** Public device compromise declaration (`POST /api/vehicles/:vehicleId/devices/:deviceId/compromise`). */
export const publicDeviceCompromiseRequestSchema = z.strictObject({});
export type PublicDeviceCompromiseRequest = z.infer<typeof publicDeviceCompromiseRequestSchema>;

/** Gateway -> Vehicle compromise declaration payload. */
export const internalVehicleDeviceCompromiseRequestSchema = z.strictObject({
  userId: objectIdSchema,
});
export type InternalVehicleDeviceCompromiseRequest = z.infer<
  typeof internalVehicleDeviceCompromiseRequestSchema
>;

/** Vehicle -> Device compromise declaration payload. */
export const internalDeviceCompromiseRequestSchema = z.strictObject({
  vehicleId: objectIdSchema,
  userId: objectIdSchema,
  membershipId: objectIdSchema,
});
export type InternalDeviceCompromiseRequest = z.infer<typeof internalDeviceCompromiseRequestSchema>;

/** Immutable historical receipt of a device compromise declaration. */
export const deviceCompromiseReceiptSchema = z.strictObject({
  operation: z.literal('DEVICE_COMPROMISE'),
  deviceId: objectIdSchema,
  vehicleId: objectIdSchema,
  compromisedAt: z.string().datetime({ offset: true }),
  credentialRevocationId: objectIdSchema.nullable(),
  revokedCredentialId: objectIdSchema.nullable(),
  created: z.boolean(),
});
export type DeviceCompromiseReceipt = z.infer<typeof deviceCompromiseReceiptSchema>;

export const internalDeviceCompromiseResponseSchema = z.strictObject({
  replayed: z.boolean(),
  receipt: deviceCompromiseReceiptSchema,
  currentDevice: internalDeviceRecordSchema,
});
export type InternalDeviceCompromiseResponse = z.infer<
  typeof internalDeviceCompromiseResponseSchema
>;

function isStructurallyValidRevocationHistoryEntry(value: {
  targetType: DeviceRevocationTargetType;
  credentialId: string | null;
  fingerprint: string | null;
  reason: DeviceRevocationReason;
}): boolean {
  if (value.targetType === 'CREDENTIAL') {
    return value.credentialId !== null && value.fingerprint !== null;
  }
  return value.credentialId === null && value.reason !== 'CREDENTIAL_ROTATED';
}

const revocationHistoryEntryRefine = {
  message: 'Inconsistent revocation targetType, credentialId, fingerprint, or reason',
};

const baseDeviceRevocationHistoryItemSchema = z.strictObject({
  revocationId: objectIdSchema,
  targetType: deviceRevocationTargetTypeSchema,
  deviceId: objectIdSchema,
  vehicleId: objectIdSchema.nullable(),
  credentialId: objectIdSchema.nullable(),
  fingerprint: deviceFingerprintSchema.nullable(),
  reason: deviceRevocationReasonSchema,
  actorType: deviceRevocationActorTypeSchema,
  revokedAt: z.string().datetime({ offset: true }),
  createdAt: z.string().datetime({ offset: true }),
});

/** Public OWNER-only revocation history item (`GET /api/vehicles/:vehicleId/devices/:deviceId/revocations`). */
export const deviceRevocationHistoryItemSchema = baseDeviceRevocationHistoryItemSchema.refine(
  isStructurallyValidRevocationHistoryEntry,
  revocationHistoryEntryRefine,
);
export type DeviceRevocationHistoryItem = z.infer<typeof deviceRevocationHistoryItemSchema>;

/** Internal Device -> Vehicle revocation record before public projection. */
export const internalDeviceRevocationRecordSchema = baseDeviceRevocationHistoryItemSchema
  .extend({
    actorUserId: objectIdSchema.nullable(),
    actorService: z.string().min(1).max(64).nullable(),
    requestId: z.string().min(1).max(128).nullable(),
  })
  .refine(isStructurallyValidRevocationHistoryEntry, revocationHistoryEntryRefine);
export type InternalDeviceRevocationRecord = z.infer<typeof internalDeviceRevocationRecordSchema>;

export const vehicleDeviceRevocationListQuerySchema = paginationQuerySchema.extend({
  cursor: deviceListCursorSchema.optional(),
});
export type VehicleDeviceRevocationListQuery = z.infer<
  typeof vehicleDeviceRevocationListQuerySchema
>;

export const internalVehicleDeviceRevocationListQuerySchema =
  vehicleDeviceRevocationListQuerySchema.extend({
    userId: objectIdSchema,
  });
export type InternalVehicleDeviceRevocationListQuery = z.infer<
  typeof internalVehicleDeviceRevocationListQuerySchema
>;

/** Vehicle -> Device keyset query (`GET /internal/devices/:deviceId/revocations`). */
export const internalDeviceRevocationCollectionQuerySchema = z
  .strictObject({
    vehicleId: objectIdSchema,
    limit: z.coerce.number().int().min(1).max(100).default(20),
    afterRevokedAt: z.string().datetime({ offset: true }).optional(),
    afterId: objectIdSchema.optional(),
  })
  .refine((query) => (query.afterRevokedAt === undefined) === (query.afterId === undefined), {
    message: 'afterRevokedAt and afterId must be provided together',
  });
export type InternalDeviceRevocationCollectionQuery = z.infer<
  typeof internalDeviceRevocationCollectionQuerySchema
>;

export const internalDeviceRevocationCollectionResponseSchema = z.strictObject({
  revocations: z.array(internalDeviceRevocationRecordSchema),
  hasMore: z.boolean(),
});
export type InternalDeviceRevocationCollectionResponse = z.infer<
  typeof internalDeviceRevocationCollectionResponseSchema
>;

export const vehicleDeviceRevocationListResponseSchema = z.strictObject({
  revocations: z.array(deviceRevocationHistoryItemSchema),
  page: vehicleDeviceListPageSchema,
  requestId: requestIdSchema.optional(),
});
export type VehicleDeviceRevocationListResponse = z.infer<
  typeof vehicleDeviceRevocationListResponseSchema
>;

/**
 * `pichu-device-capabilities-v1`: capability manifests are authenticated declarations signed by
 * the device's current Ed25519 credential. They are not physical hardware certification.
 */
export const DEVICE_CAPABILITIES_PROTOCOL_VERSION = 'pichu-device-capabilities-v1' as const;

export const DEVICE_CAPABILITY_KINDS = ['SUNROOF'] as const;
export type DeviceCapabilityKind = (typeof DEVICE_CAPABILITY_KINDS)[number];
export const deviceCapabilityKindSchema = z.enum(DEVICE_CAPABILITY_KINDS);

/** Union of every action known to any capability kind, in ASCII order. */
export const DEVICE_CAPABILITY_ACTIONS = ['CLOSE', 'OPEN', 'STOP'] as const;
export type DeviceCapabilityAction = (typeof DEVICE_CAPABILITY_ACTIONS)[number];
export const deviceCapabilityActionSchema = z.enum(DEVICE_CAPABILITY_ACTIONS);

/** Closed per-kind action catalogue; actions outside it are rejected, absent ones are never inferred. */
export const DEVICE_CAPABILITY_ACTIONS_BY_KIND: Readonly<
  Record<DeviceCapabilityKind, readonly DeviceCapabilityAction[]>
> = Object.freeze({ SUNROOF: Object.freeze(['CLOSE', 'OPEN', 'STOP'] as const) });

export const DEVICE_CAPABILITY_LIMITS = {
  capabilities: 16,
  configSchemaVersions: 16,
  actions: DEVICE_CAPABILITY_ACTIONS.length,
  version: 65535,
  canonicalMessageBytes: 8192,
  batchDevices: 50,
} as const;

export const DEVICE_CAPABILITY_CHALLENGE_TTL_MS = 5 * 60 * 1000;
export const DEVICE_CAPABILITY_EVIDENCE_VALIDITY_MS = 30 * 24 * 60 * 60 * 1000;

export const DEVICE_CAPABILITY_EVIDENCE_ASSURANCE = 'AUTHENTICATED_DEVICE_DECLARATION' as const;

export const deviceCapabilityKeySchema = z
  .string()
  .regex(/^[a-z][a-z0-9_.-]{0,63}$/, 'Invalid capability key');
export const deviceCapabilityFirmwareVersionSchema = z
  .string()
  .regex(/^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$/, 'Invalid capability firmware version');
export const deviceCapabilityVersionSchema = z
  .number()
  .int()
  .min(1)
  .max(DEVICE_CAPABILITY_LIMITS.version);
export const deviceCapabilityManifestSequenceSchema = z
  .number()
  .int()
  .min(1)
  .max(Number.MAX_SAFE_INTEGER);

function isStrictlyAscending<T extends string | number>(values: readonly T[]): boolean {
  for (let index = 1; index < values.length; index += 1) {
    if (!((values[index - 1] as T) < (values[index] as T))) return false;
  }
  return true;
}

export const deviceCapabilityDeclarationSchema = z
  .strictObject({
    capabilityKey: deviceCapabilityKeySchema,
    kind: deviceCapabilityKindSchema,
    capabilityVersion: deviceCapabilityVersionSchema,
    supportedConfigSchemaVersions: z
      .array(deviceCapabilityVersionSchema)
      .min(1)
      .max(DEVICE_CAPABILITY_LIMITS.configSchemaVersions),
    supportedActions: z
      .array(deviceCapabilityActionSchema)
      .min(1)
      .max(DEVICE_CAPABILITY_LIMITS.actions),
  })
  .superRefine((value, context) => {
    if (!isStrictlyAscending(value.supportedConfigSchemaVersions)) {
      context.addIssue({
        code: 'custom',
        path: ['supportedConfigSchemaVersions'],
        message: 'supportedConfigSchemaVersions must be unique and strictly ascending',
      });
    }
    if (!isStrictlyAscending(value.supportedActions)) {
      context.addIssue({
        code: 'custom',
        path: ['supportedActions'],
        message: 'supportedActions must be unique and in strictly ascending ASCII order',
      });
    }
    const allowed: readonly string[] = DEVICE_CAPABILITY_ACTIONS_BY_KIND[value.kind] ?? [];
    if (value.supportedActions.some((action) => !allowed.includes(action))) {
      context.addIssue({
        code: 'custom',
        path: ['supportedActions'],
        message: 'supportedActions contains an action not supported by this capability kind',
      });
    }
  });
export type DeviceCapabilityDeclaration = z.infer<typeof deviceCapabilityDeclarationSchema>;

/** Capability list in strictly ascending ASCII `capabilityKey` order; empty means explicit withdrawal. */
export const deviceCapabilityListSchema = z
  .array(deviceCapabilityDeclarationSchema)
  .max(DEVICE_CAPABILITY_LIMITS.capabilities)
  .refine((capabilities) => isStrictlyAscending(capabilities.map((item) => item.capabilityKey)), {
    message: 'capabilities must have unique capabilityKey values in strictly ascending ASCII order',
  });

/** Device-signed manifest body. `manifestSequence` is the exact value issued by the server. */
export const deviceCapabilityManifestSchema = z.strictObject({
  manifestSequence: deviceCapabilityManifestSequenceSchema,
  protocolVersion: deviceCapabilityVersionSchema,
  firmwareVersion: deviceCapabilityFirmwareVersionSchema,
  capabilities: deviceCapabilityListSchema,
});
export type DeviceCapabilityManifest = z.infer<typeof deviceCapabilityManifestSchema>;

/** Public capability challenge request (`POST .../devices/:deviceId/capabilities/challenge`). */
export const publicDeviceCapabilityChallengeRequestSchema = z.strictObject({});
export type PublicDeviceCapabilityChallengeRequest = z.infer<
  typeof publicDeviceCapabilityChallengeRequestSchema
>;

/** Gateway -> Vehicle capability challenge request. */
export const internalVehicleDeviceCapabilityChallengeRequestSchema = z.strictObject({
  userId: objectIdSchema,
});
export type InternalVehicleDeviceCapabilityChallengeRequest = z.infer<
  typeof internalVehicleDeviceCapabilityChallengeRequestSchema
>;

/** Vehicle -> Device capability challenge creation request. */
export const internalDeviceCapabilityChallengeCreateRequestSchema = z.strictObject({
  vehicleId: objectIdSchema,
  userId: objectIdSchema,
  membershipId: objectIdSchema,
  expectedCredentialId: objectIdSchema,
});
export type InternalDeviceCapabilityChallengeCreateRequest = z.infer<
  typeof internalDeviceCapabilityChallengeCreateRequestSchema
>;

/**
 * Authoritative capability challenge payload so the ESP32 can build the exact canonical
 * `pichu-device-capabilities-v1` message, including the server-assigned `manifestSequence`.
 */
export const deviceCapabilityChallengeSchema = z.strictObject({
  protocol: z.literal(DEVICE_CAPABILITIES_PROTOCOL_VERSION),
  challengeId: objectIdSchema,
  deviceId: objectIdSchema,
  vehicleId: objectIdSchema,
  actorUserId: objectIdSchema,
  actorMembershipId: objectIdSchema,
  credentialId: objectIdSchema,
  credentialFingerprint: deviceFingerprintSchema,
  manifestSequence: deviceCapabilityManifestSequenceSchema,
  challenge: deviceChallengeNonceSchema,
  expiresAt: z.string().datetime({ offset: true }),
});
export type DeviceCapabilityChallenge = z.infer<typeof deviceCapabilityChallengeSchema>;

export const internalDeviceCapabilityChallengeResponseSchema = z.strictObject({
  data: deviceCapabilityChallengeSchema,
});
export type InternalDeviceCapabilityChallengeResponse = z.infer<
  typeof internalDeviceCapabilityChallengeResponseSchema
>;

/** Public signed manifest confirmation (`POST .../devices/:deviceId/capabilities`). */
export const publicDeviceCapabilityManifestConfirmRequestSchema = z.strictObject({
  challengeId: objectIdSchema,
  challenge: deviceChallengeNonceSchema,
  manifest: deviceCapabilityManifestSchema,
  signature: deviceEd25519SignatureSchema,
});
export type PublicDeviceCapabilityManifestConfirmRequest = z.infer<
  typeof publicDeviceCapabilityManifestConfirmRequestSchema
>;

/** Gateway -> Vehicle signed manifest confirmation. */
export const internalVehicleDeviceCapabilityManifestConfirmRequestSchema =
  publicDeviceCapabilityManifestConfirmRequestSchema.extend({
    userId: objectIdSchema,
  });
export type InternalVehicleDeviceCapabilityManifestConfirmRequest = z.infer<
  typeof internalVehicleDeviceCapabilityManifestConfirmRequestSchema
>;

/** Vehicle -> Device signed manifest confirmation. */
export const internalDeviceCapabilityManifestConfirmRequestSchema =
  publicDeviceCapabilityManifestConfirmRequestSchema.extend({
    vehicleId: objectIdSchema,
    userId: objectIdSchema,
    membershipId: objectIdSchema,
  });
export type InternalDeviceCapabilityManifestConfirmRequest = z.infer<
  typeof internalDeviceCapabilityManifestConfirmRequestSchema
>;

export const DEVICE_CAPABILITY_EVIDENCE_STATUSES = [
  'UNATTESTED',
  'VERIFIED',
  'EXPIRED',
  'UNVERIFIABLE',
  'INVALIDATED',
] as const;
export type DeviceCapabilityEvidenceStatus = (typeof DEVICE_CAPABILITY_EVIDENCE_STATUSES)[number];
export const deviceCapabilityEvidenceStatusSchema = z.enum(DEVICE_CAPABILITY_EVIDENCE_STATUSES);

export const DEVICE_CAPABILITY_INVALIDATION_REASONS = [
  'DEVICE_REVOKED',
  'DEVICE_COMPROMISED',
  'CREDENTIAL_REVOKED',
  'CREDENTIAL_ROTATED',
] as const;
export type DeviceCapabilityInvalidationReason =
  (typeof DEVICE_CAPABILITY_INVALIDATION_REASONS)[number];
export const deviceCapabilityInvalidationReasonSchema = z.enum(
  DEVICE_CAPABILITY_INVALIDATION_REASONS,
);

/** Verified manifest as persisted; never contains actor identifiers, challenge or signature. */
export const deviceCapabilityManifestRecordSchema = z.strictObject({
  manifestId: objectIdSchema,
  manifestSequence: deviceCapabilityManifestSequenceSchema,
  protocolVersion: deviceCapabilityVersionSchema,
  firmwareVersion: deviceCapabilityFirmwareVersionSchema,
  capabilities: deviceCapabilityListSchema,
  credentialId: objectIdSchema,
  credentialFingerprint: deviceFingerprintSchema,
  verifiedAt: z.string().datetime({ offset: true }),
  expiresAt: z.string().datetime({ offset: true }),
});
export type DeviceCapabilityManifestRecord = z.infer<typeof deviceCapabilityManifestRecordSchema>;

/**
 * Live capability evidence. Only `VERIFIED` (`operational: true`) is current operational
 * evidence; `manifest` on any other status is historical context only.
 */
export const deviceCapabilityEvidenceSchema = z
  .strictObject({
    assurance: z.literal(DEVICE_CAPABILITY_EVIDENCE_ASSURANCE),
    status: deviceCapabilityEvidenceStatusSchema,
    operational: z.boolean(),
    manifest: deviceCapabilityManifestRecordSchema.nullable(),
    invalidationReason: deviceCapabilityInvalidationReasonSchema.nullable(),
    invalidatedAt: z.string().datetime({ offset: true }).nullable(),
    evaluatedAt: z.string().datetime({ offset: true }),
  })
  .refine(
    (value) => {
      const invalidated = value.status === 'INVALIDATED';
      if (value.operational !== (value.status === 'VERIFIED')) return false;
      if ((value.status === 'UNATTESTED') !== (value.manifest === null)) return false;
      if (invalidated !== (value.invalidationReason !== null)) return false;
      if (invalidated !== (value.invalidatedAt !== null)) return false;
      if (value.manifest === null) return true;
      const expired = Date.parse(value.evaluatedAt) >= Date.parse(value.manifest.expiresAt);
      if (value.status === 'VERIFIED' && expired) return false;
      if (value.status === 'EXPIRED' && !expired) return false;
      return true;
    },
    { message: 'Inconsistent capability evidence status, manifest, invalidation, or expiry' },
  );
export type DeviceCapabilityEvidence = z.infer<typeof deviceCapabilityEvidenceSchema>;

/** Current selected credential of the device, as relevant to capability evidence. */
export const deviceCapabilityCredentialStateSchema = z.strictObject({
  credentialId: objectIdSchema,
  fingerprint: deviceFingerprintSchema,
  status: deviceCredentialEffectiveStatusSchema,
  usable: z.boolean(),
});
export type DeviceCapabilityCredentialState = z.infer<typeof deviceCapabilityCredentialStateSchema>;

/**
 * Device capability state combining live device lifecycle, the current credential and evidence.
 * Shared by Device internal reads, Vehicle public responses and future internal consumers.
 */
export const deviceCapabilitiesRecordSchema = z
  .strictObject({
    deviceId: objectIdSchema,
    vehicleId: objectIdSchema,
    deviceStatus: deviceStatusSchema,
    deviceOperational: z.boolean(),
    credential: deviceCapabilityCredentialStateSchema,
    evidence: deviceCapabilityEvidenceSchema,
  })
  .refine(
    (value) => {
      const { evidence, credential } = value;
      if (evidence.status === 'UNATTESTED' || evidence.status === 'INVALIDATED') return true;
      const manifest = evidence.manifest;
      if (manifest === null || value.deviceStatus !== 'ACTIVE') return false;
      if (
        manifest.credentialId !== credential.credentialId ||
        manifest.credentialFingerprint !== credential.fingerprint
      ) {
        return false;
      }
      const usable = value.deviceOperational && credential.usable;
      if (evidence.status === 'UNVERIFIABLE') return !usable;
      return usable;
    },
    { message: 'Capability evidence is inconsistent with device or credential state' },
  );
export type DeviceCapabilitiesRecord = z.infer<typeof deviceCapabilitiesRecordSchema>;

export const internalDeviceCapabilitiesResponseSchema = z.strictObject({
  data: deviceCapabilitiesRecordSchema,
});
export type InternalDeviceCapabilitiesResponse = z.infer<
  typeof internalDeviceCapabilitiesResponseSchema
>;

/** Bounded batch read (`POST /internal/vehicles/:vehicleId/devices/capabilities-batch`). */
export const internalDeviceCapabilitiesBatchRequestSchema = z.strictObject({
  deviceIds: z
    .array(objectIdSchema)
    .min(1)
    .max(DEVICE_CAPABILITY_LIMITS.batchDevices)
    .refine((ids) => new Set(ids).size === ids.length, {
      message: 'deviceIds must be unique',
    }),
});
export type InternalDeviceCapabilitiesBatchRequest = z.infer<
  typeof internalDeviceCapabilitiesBatchRequestSchema
>;

/** One entry per requested id, in request order; foreign-vehicle devices are `found: false`. */
export const internalDeviceCapabilitiesBatchItemSchema = z.discriminatedUnion('found', [
  z.strictObject({
    deviceId: objectIdSchema,
    found: z.literal(true),
    data: deviceCapabilitiesRecordSchema,
  }),
  z.strictObject({ deviceId: objectIdSchema, found: z.literal(false) }),
]);
export type InternalDeviceCapabilitiesBatchItem = z.infer<
  typeof internalDeviceCapabilitiesBatchItemSchema
>;

export const internalDeviceCapabilitiesBatchResponseSchema = z.strictObject({
  results: z
    .array(internalDeviceCapabilitiesBatchItemSchema)
    .max(DEVICE_CAPABILITY_LIMITS.batchDevices),
});
export type InternalDeviceCapabilitiesBatchResponse = z.infer<
  typeof internalDeviceCapabilitiesBatchResponseSchema
>;

/**
 * Immutable historical receipt of an accepted capability manifest. It records what was verified
 * at that time and is never current evidence; consult `currentCapabilities` for live state.
 */
export const deviceCapabilityManifestReceiptSchema = z.strictObject({
  operation: z.literal('CAPABILITY_MANIFEST_ATTESTATION'),
  deviceId: objectIdSchema,
  vehicleId: objectIdSchema,
  manifestId: objectIdSchema,
  challengeId: objectIdSchema,
  manifestSequence: deviceCapabilityManifestSequenceSchema,
  protocolVersion: deviceCapabilityVersionSchema,
  firmwareVersion: deviceCapabilityFirmwareVersionSchema,
  capabilities: deviceCapabilityListSchema,
  credentialId: objectIdSchema,
  credentialFingerprint: deviceFingerprintSchema,
  supersededManifestId: objectIdSchema.nullable(),
  verifiedAt: z.string().datetime({ offset: true }),
  expiresAt: z.string().datetime({ offset: true }),
});
export type DeviceCapabilityManifestReceipt = z.infer<typeof deviceCapabilityManifestReceiptSchema>;

export const internalDeviceCapabilityManifestConfirmResponseSchema = z.strictObject({
  replayed: z.boolean(),
  receipt: deviceCapabilityManifestReceiptSchema,
  currentDevice: internalDeviceRecordSchema,
  currentCapabilities: deviceCapabilitiesRecordSchema,
});
export type InternalDeviceCapabilityManifestConfirmResponse = z.infer<
  typeof internalDeviceCapabilityManifestConfirmResponseSchema
>;

/**
 * `pichu-device-state-report-v1`: a reported operational state is an authenticated declaration
 * signed by the device's current Ed25519 credential and merely relayed by a phone. The signed
 * envelope below is the only input of the canonical message; the transport channel and the
 * relaying user are NOT signed and never describe the source of the observation.
 */
export const DEVICE_STATE_REPORT_PROTOCOL_VERSION = 'pichu-device-state-report-v1' as const;

export const DEVICE_STATE_REPORT_LIMITS = {
  valueCanonicalJsonBytes: 2048,
  canonicalMessageBytes: 8192,
  valueMaxDepth: 8,
} as const;

/** Literal written in the signed message when `observedAt` is absent (`UNAVAILABLE` time trust). */
export const DEVICE_STATE_REPORT_OBSERVED_AT_UNAVAILABLE = 'UNAVAILABLE' as const;
/** Literal written in the signed message for an absent `commandId` / `appliedConfigurationVersion`. */
export const DEVICE_STATE_REPORT_ABSENT = 'NONE' as const;
/** Literal written in the signed message for an `UNKNOWN` quality (no value). */
export const DEVICE_STATE_REPORT_NULL_VALUE = 'null' as const;

export const DEVICE_STATE_REPORT_QUALITIES = ['MEASURED', 'ESTIMATED', 'UNKNOWN'] as const;
export const deviceStateReportQualitySchema = z.enum(DEVICE_STATE_REPORT_QUALITIES);
export type DeviceStateReportQuality = z.infer<typeof deviceStateReportQualitySchema>;

export const DEVICE_STATE_REPORT_OBSERVATION_SOURCES = [
  'DEVICE_SENSOR',
  'DEVICE_INFERENCE',
  'NONE',
] as const;
export const deviceStateReportObservationSourceSchema = z.enum(
  DEVICE_STATE_REPORT_OBSERVATION_SOURCES,
);
export type DeviceStateReportObservationSource = z.infer<
  typeof deviceStateReportObservationSourceSchema
>;

export const DEVICE_STATE_REPORT_OBSERVATION_TIME_TRUST = [
  'TRUSTED',
  'UNTRUSTED',
  'UNAVAILABLE',
] as const;
export const deviceStateReportObservationTimeTrustSchema = z.enum(
  DEVICE_STATE_REPORT_OBSERVATION_TIME_TRUST,
);
export type DeviceStateReportObservationTimeTrust = z.infer<
  typeof deviceStateReportObservationTimeTrustSchema
>;

/** The phone only relays; it is never the source of a physical observation. */
export const DEVICE_STATE_REPORT_TRANSPORT_CHANNELS = [
  'PHONE_RELAY_BLE',
  'PHONE_RELAY_LOCAL_WIFI',
] as const;
export const deviceStateReportTransportChannelSchema = z.enum(
  DEVICE_STATE_REPORT_TRANSPORT_CHANNELS,
);
export type DeviceStateReportTransportChannel = z.infer<
  typeof deviceStateReportTransportChannelSchema
>;

const stateReportPositiveSafeIntegerSchema = z.number().int().min(1).max(Number.MAX_SAFE_INTEGER);
const stateReportNonNegativeSafeIntegerSchema = z
  .number()
  .int()
  .min(0)
  .max(Number.MAX_SAFE_INTEGER);

/** Opaque device/client identifier: never parsed, ordered or interpreted. */
export const DEVICE_STATE_REPORT_OPAQUE_ID_PATTERN = /^[A-Za-z0-9_-]{1,128}$/;
export const deviceStateReportOpaqueIdSchema = z
  .string()
  .regex(DEVICE_STATE_REPORT_OPAQUE_ID_PATTERN, 'Invalid opaque identifier');
/** `NONE` is reserved for "no command"; it can never be a real command identifier. */
export const deviceStateReportCommandIdSchema = deviceStateReportOpaqueIdSchema.refine(
  (value) => value !== DEVICE_STATE_REPORT_ABSENT,
  { message: 'commandId NONE is reserved' },
);

/** State schema selector (closed catalogue owned by Automation); never interpreted by Device. */
export const deviceStateReportSchemaKindSchema = z
  .string()
  .regex(/^[A-Z][A-Z0-9_]{0,63}$/, 'Invalid state schema kind');

/** Canonical UTC instant with fixed millisecond precision (`YYYY-MM-DDTHH:mm:ss.sssZ`). */
export const deviceStateReportInstantSchema = z
  .string()
  .regex(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/, 'Invalid canonical UTC instant')
  .refine(
    (value) => {
      const parsed = new Date(value);
      return !Number.isNaN(parsed.getTime()) && parsed.toISOString() === value;
    },
    { message: 'Invalid canonical UTC instant' },
  );

const STATE_VALUE_KEY_PATTERN = /^[A-Za-z][A-Za-z0-9_]{0,63}$/;
/** Printable ASCII except `"` and `\`, so JSON escaping can never differ between implementations. */
const STATE_VALUE_STRING_PATTERN = /^[\x20\x21\x23-\x5b\x5d-\x7e]*$/;

function encodeStateValue(value: unknown, depth: number): string | null {
  if (depth > DEVICE_STATE_REPORT_LIMITS.valueMaxDepth) return null;
  if (value === null) return 'null';
  switch (typeof value) {
    case 'boolean':
      return value ? 'true' : 'false';
    case 'number':
      return Number.isSafeInteger(value) && !Object.is(value, -0) ? String(value) : null;
    case 'string':
      return STATE_VALUE_STRING_PATTERN.test(value) ? `"${value}"` : null;
    case 'object':
      break;
    default:
      return null;
  }
  if (Array.isArray(value)) {
    const items: string[] = [];
    for (const item of value) {
      const encoded = encodeStateValue(item, depth + 1);
      if (encoded === null) return null;
      items.push(encoded);
    }
    return `[${items.join(',')}]`;
  }
  const prototype = Object.getPrototypeOf(value) as unknown;
  if (prototype !== Object.prototype && prototype !== null) return null;
  if (Object.getOwnPropertySymbols(value).length > 0) return null;
  const record = value as Record<string, unknown>;
  const members: string[] = [];
  for (const key of Object.keys(record).sort()) {
    if (!STATE_VALUE_KEY_PATTERN.test(key)) return null;
    const encoded = encodeStateValue(record[key], depth + 1);
    if (encoded === null) return null;
    members.push(`"${key}":${encoded}`);
  }
  return `{${members.join(',')}}`;
}

/**
 * Deterministic JSON of a reported state value, or `null` when the value is not representable.
 * The root must be a plain object. Only ASCII-restricted, easily reproducible content is allowed:
 * keys `[A-Za-z][A-Za-z0-9_]{0,63}` sorted by code unit, no whitespace, `null`, booleans, safe
 * integers (no fractions, exponents or `-0`), printable-ASCII strings without `"`/`\`, arrays and
 * nested objects up to depth 8. The result is also bounded to 2048 bytes (ASCII, 1 char = 1 byte).
 */
export function canonicalDeviceStateReportValue(value: unknown): string | null {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return null;
  const canonical = encodeStateValue(value, 0);
  if (canonical === null || canonical.length > DEVICE_STATE_REPORT_LIMITS.valueCanonicalJsonBytes) {
    return null;
  }
  return canonical;
}

/**
 * Validates the raw input (not a zod-cloned copy): zod's record parsing silently drops
 * `__proto__`, which would let the verified value differ from what the device signed.
 */
export const deviceStateReportValueSchema = z.custom<Record<string, unknown>>(
  (value) => canonicalDeviceStateReportValue(value) !== null,
  {
    message: 'Reported state value must be a canonical JSON object (ASCII, bounded size and depth)',
  },
);
export type DeviceStateReportValue = z.infer<typeof deviceStateReportValueSchema>;

const DEVICE_STATE_REPORT_SOURCE_BY_QUALITY: Readonly<
  Record<DeviceStateReportQuality, DeviceStateReportObservationSource>
> = Object.freeze({
  MEASURED: 'DEVICE_SENSOR',
  ESTIMATED: 'DEVICE_INFERENCE',
  UNKNOWN: 'NONE',
});

/**
 * Cross-field observation invariants shared by the signed envelope and the stored projection:
 * `UNKNOWN` carries no value and source `NONE`; `ESTIMATED` is always `DEVICE_INFERENCE`;
 * `MEASURED` is always `DEVICE_SENSOR`; `observedAt` is absent exactly when the time is
 * `UNAVAILABLE`.
 */
export function addDeviceStateReportObservationIssues(
  observation: {
    quality: DeviceStateReportQuality;
    observationSource: DeviceStateReportObservationSource;
    observationTimeTrust: DeviceStateReportObservationTimeTrust;
    observedAt: string | null;
    value: unknown;
  },
  context: z.RefinementCtx,
): void {
  if (
    observation.observationSource !== DEVICE_STATE_REPORT_SOURCE_BY_QUALITY[observation.quality]
  ) {
    context.addIssue({
      code: 'custom',
      path: ['observationSource'],
      message: 'observationSource does not match the report quality',
    });
  }
  if (observation.quality === 'UNKNOWN') {
    if (observation.value !== null) {
      context.addIssue({
        code: 'custom',
        path: ['value'],
        message: 'UNKNOWN reports carry no value',
      });
    }
  } else if (observation.value === null) {
    context.addIssue({
      code: 'custom',
      path: ['value'],
      message: 'MEASURED and ESTIMATED reports require a value',
    });
  }
  if ((observation.observedAt === null) !== (observation.observationTimeTrust === 'UNAVAILABLE')) {
    context.addIssue({
      code: 'custom',
      path: ['observedAt'],
      message: 'observedAt must be present exactly when observation time is available',
    });
  }
}

const deviceStateReportSignedFieldsShape = {
  deviceId: objectIdSchema,
  vehicleId: objectIdSchema,
  moduleId: objectIdSchema,
  credentialId: objectIdSchema,
  credentialFingerprint: deviceFingerprintSchema,
  reportId: deviceStateReportOpaqueIdSchema,
  bootId: deviceStateReportOpaqueIdSchema,
  bootCounter: stateReportPositiveSafeIntegerSchema,
  sequence: stateReportNonNegativeSafeIntegerSchema,
  schemaKind: deviceStateReportSchemaKindSchema,
  schemaVersion: stateReportPositiveSafeIntegerSchema,
  quality: deviceStateReportQualitySchema,
  observationSource: deviceStateReportObservationSourceSchema,
  observationTimeTrust: deviceStateReportObservationTimeTrustSchema,
  observedAt: deviceStateReportInstantSchema.nullable(),
  appliedConfigurationVersion: stateReportPositiveSafeIntegerSchema.nullable(),
  commandId: deviceStateReportCommandIdSchema.nullable(),
  value: deviceStateReportValueSchema.nullable(),
};

/** Exactly the fields covered by the Ed25519 signature, in canonical message order. */
export const deviceStateReportSignedFieldsSchema = z
  .strictObject(deviceStateReportSignedFieldsShape)
  .superRefine(addDeviceStateReportObservationIssues);
export type DeviceStateReportSignedFields = z.infer<typeof deviceStateReportSignedFieldsSchema>;

/** Signed fields plus the canonical 64-byte Ed25519 signature. */
export const deviceStateReportEnvelopeSchema = z
  .strictObject({
    ...deviceStateReportSignedFieldsShape,
    signature: deviceEd25519SignatureSchema,
  })
  .superRefine(addDeviceStateReportObservationIssues);
export type DeviceStateReportEnvelope = z.infer<typeof deviceStateReportEnvelopeSchema>;

/**
 * Automation -> Device verification request
 * (`POST /internal/vehicles/:vehicleId/devices/:deviceId/state-reports/verify`).
 * Device reconstructs the canonical message from these fields; no client-supplied message bytes
 * are ever accepted. `expectedCapability` is the module's capability as known by Automation.
 */
export const internalDeviceStateReportVerifyRequestSchema = z.strictObject({
  envelope: deviceStateReportEnvelopeSchema,
  expectedCapability: z.strictObject({
    capabilityKey: deviceCapabilityKeySchema,
    kind: deviceCapabilityKindSchema,
  }),
});
export type InternalDeviceStateReportVerifyRequest = z.infer<
  typeof internalDeviceStateReportVerifyRequestSchema
>;

/**
 * Point-in-time verification result. Failures are never `verified: false`: Device answers with an
 * error status instead. The response proves what Device checked at `evaluatedAt` (it is not a
 * standing authorization) and contains no key material, signature or PEM.
 */
export const internalDeviceStateReportVerifyResponseSchema = z.strictObject({
  verified: z.literal(true),
  protocol: z.literal(DEVICE_STATE_REPORT_PROTOCOL_VERSION),
  /** `sha256:` digest of the exact canonical message reconstructed by Device. */
  messageHash: z.string().regex(/^sha256:[0-9a-f]{64}$/, 'Invalid message hash'),
  deviceId: objectIdSchema,
  vehicleId: objectIdSchema,
  moduleId: objectIdSchema,
  credentialId: objectIdSchema,
  fingerprint: deviceFingerprintSchema,
  credentialStatus: z.literal('ACTIVE'),
  deviceStatus: z.literal('ACTIVE'),
  capabilityEvidenceStatus: z.literal('VERIFIED'),
  capabilityKey: deviceCapabilityKeySchema,
  capabilityKind: deviceCapabilityKindSchema,
  capabilityVersion: deviceCapabilityVersionSchema,
  capabilityManifestId: objectIdSchema,
  evaluatedAt: z.string().datetime({ offset: true }),
});
export type InternalDeviceStateReportVerifyResponse = z.infer<
  typeof internalDeviceStateReportVerifyResponseSchema
>;
