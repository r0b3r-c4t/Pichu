import { createHash } from 'node:crypto';
import type { FastifyRequest } from 'fastify';
import { Types } from 'mongoose';
import { z } from 'zod';
import {
  deviceDetailSchema,
  deviceRegistrationResponseSchema,
  deviceRevocationHistoryItemSchema,
  internalDeviceCapabilitiesResponseSchema,
  internalDeviceCapabilityChallengeResponseSchema,
  internalDeviceCapabilityManifestConfirmResponseSchema,
  internalDeviceChallengeResponseSchema,
  internalDeviceCollectionResponseSchema,
  internalDeviceCompromiseResponseSchema,
  internalDeviceCredentialRevokeResponseSchema,
  internalDeviceCredentialRotateChallengeResponseSchema,
  internalDeviceCredentialRotateResponseSchema,
  internalDeviceDetailResponseSchema,
  internalDeviceRevocationCollectionResponseSchema,
  type DeviceAdministrativeRevocationReason,
  type DeviceCapabilitiesRecord,
  type DeviceCapabilityChallenge,
  type DeviceCapabilityManifest,
  type DeviceCapabilityManifestReceipt,
  type DeviceCompromiseReceipt,
  type DeviceCredentialRevocationReason,
  type DeviceCredentialRevocationReceipt,
  type DeviceCredentialRotationChallenge,
  type DeviceCredentialRotationReceipt,
  type DeviceDetail,
  type DeviceLinkChallenge,
  type DeviceMetadata,
  type DeviceMetadataInput,
  type DeviceMetadataUpdateRequest,
  type DeviceRevocationHistoryItem,
  type DeviceStatus,
  type InternalDeviceRecord,
} from '@pichu/contracts';
import type { HttpsJsonResponse } from '@pichu/internal-auth-adapters/tls';
import {
  executeSignedInternalRequest,
  OutboundDeadlineExceededError,
  type InternalClientConfig,
} from '../security/internal-v2.js';
import {
  createVerifiedExternalResourceBinding,
  type VerifiedExternalResourceBinding,
} from './resource-authorization.service.js';

export type UpstreamDeviceErrorCode =
  | 'VALIDATION_ERROR'
  | 'INVALID_DEVICE_KEY'
  | 'INVALID_PROOF'
  | 'INVALID_REVOCATION_REQUEST'
  | 'ACTOR_MISMATCH'
  | 'UNTRUSTED_REVOCATION_ACTOR'
  | 'DEVICE_NOT_FOUND'
  | 'CREDENTIAL_NOT_FOUND'
  | 'DEVICE_ALREADY_REGISTERED'
  | 'CREDENTIAL_ALREADY_REGISTERED'
  | 'DEVICE_REVOKED'
  | 'DEVICE_COMPROMISED'
  | 'DEVICE_NOT_LINKABLE'
  | 'DEVICE_NOT_ROTATABLE'
  | 'DEVICE_NOT_ATTESTABLE'
  | 'INVALID_CAPABILITY_MANIFEST'
  | 'INVALID_MANIFEST_SEQUENCE'
  | 'UNVERIFIABLE_ENROLLMENT_CONTEXT'
  | 'INVALID_CHALLENGE'
  | 'CREDENTIAL_UNAVAILABLE'
  | 'INVALID_REVOCATION_STATE'
  | 'IDEMPOTENCY_KEY_CONFLICT'
  | 'INCONSISTENT_DEVICE_STATE';

const upstreamErrorEnvelopeSchema = z.object({
  error: z.enum([
    'VALIDATION_ERROR',
    'INVALID_DEVICE_KEY',
    'INVALID_PROOF',
    'INVALID_REVOCATION_REQUEST',
    'ACTOR_MISMATCH',
    'UNTRUSTED_REVOCATION_ACTOR',
    'DEVICE_NOT_FOUND',
    'CREDENTIAL_NOT_FOUND',
    'DEVICE_ALREADY_REGISTERED',
    'CREDENTIAL_ALREADY_REGISTERED',
    'DEVICE_REVOKED',
    'DEVICE_COMPROMISED',
    'DEVICE_NOT_LINKABLE',
    'DEVICE_NOT_ROTATABLE',
    'DEVICE_NOT_ATTESTABLE',
    'INVALID_CAPABILITY_MANIFEST',
    'INVALID_MANIFEST_SEQUENCE',
    'UNVERIFIABLE_ENROLLMENT_CONTEXT',
    'INVALID_CHALLENGE',
    'CREDENTIAL_UNAVAILABLE',
    'INVALID_REVOCATION_STATE',
    'IDEMPOTENCY_KEY_CONFLICT',
    'INCONSISTENT_DEVICE_STATE',
    'DEVICE_DATABASE_UNAVAILABLE',
  ]),
});

export class DeviceUpstreamTimeoutError extends Error {
  constructor() {
    super('Device service timed out');
    this.name = 'DeviceUpstreamTimeoutError';
  }
}

export class DeviceUpstreamUnavailableError extends Error {
  readonly reason: 'UNAVAILABLE' | 'PROTOCOL_ERROR';
  constructor(
    message = 'Device service unavailable',
    reason: 'UNAVAILABLE' | 'PROTOCOL_ERROR' = 'UNAVAILABLE',
  ) {
    super(message);
    this.name = 'DeviceUpstreamUnavailableError';
    this.reason = reason;
  }
}

export class DeviceUpstreamDomainError extends Error {
  constructor(
    readonly status: 400 | 403 | 404 | 409,
    readonly code: UpstreamDeviceErrorCode,
  ) {
    super(`Device domain error: ${code}`);
    this.name = 'DeviceUpstreamDomainError';
  }
}

export interface VerifiedDeviceSnapshot {
  readonly record: InternalDeviceRecord;
  readonly publicDetail: DeviceDetail;
  /**
   * Point-in-time authoritative evidence issued ONLY when the device is ACTIVE, consistent, and
   * holds a usable ACTIVE credential. Never a permanent authorization guarantee across services.
   */
  readonly activeBinding: VerifiedExternalResourceBinding | null;
}

export interface VerifiedIdempotentMutationOutcome<TReceipt> {
  readonly replayed: boolean;
  /**
   * Immutable audit receipt of the original confirmed mutation. NEVER represents live security
   * state and NEVER produces a `VerifiedExternalResourceBinding`.
   */
  readonly receipt: TReceipt;
  /** Independently fetched and coherence-validated live snapshot of the device. */
  readonly currentSnapshot: VerifiedDeviceSnapshot;
}

/** Strips internal enrollment/audit context and validates the public `DeviceDetail` contract. */
export function toPublicDeviceDetail(record: InternalDeviceRecord): DeviceDetail {
  const publicCandidate: DeviceDetail = {
    deviceId: record.deviceId,
    vehicleId: record.vehicleId,
    identifier: record.identifier,
    status: record.status,
    operational: record.operational,
    credential: record.credential,
    connectivity: record.connectivity,
    metadata: record.metadata,
    linkedAt: record.linkedAt,
    compromisedAt: record.compromisedAt,
    revokedAt: record.revokedAt,
    revocationReason: record.revocationReason,
    createdAt: record.createdAt,
    updatedAt: record.updatedAt,
  };
  const parsed = deviceDetailSchema.safeParse(publicCandidate);
  if (!parsed.success) {
    throw new DeviceUpstreamUnavailableError('Invalid public device projection', 'PROTOCOL_ERROR');
  }
  return parsed.data;
}

function protocolError(message: string): DeviceUpstreamUnavailableError {
  return new DeviceUpstreamUnavailableError(message, 'PROTOCOL_ERROR');
}

/**
 * Structural coherence of an upstream record (D-02 extended for `COMPROMISED`). Credential expiry
 * and usability are Device's observation at its own clock and are never recomputed with Vehicle's
 * clock; only combinations that no consistent Device state can produce are rejected. Historical
 * records stay valid: ACTIVE without `linkedAt`, requester-less records, and USER-less
 * (SERVICE/SYSTEM) revocations or compromises.
 */
function assertCoherentDeviceRecord(record: InternalDeviceRecord): void {
  const { credential } = record;
  if ((credential.status === 'REVOKED') !== (credential.revokedAt !== null)) {
    throw protocolError('Inconsistent credential revocation from upstream Device');
  }
  if (credential.status === 'EXPIRED' && credential.expiresAt === null) {
    throw protocolError('Expired upstream credential lacks expiresAt');
  }
  if (credential.usable && credential.status !== 'ACTIVE') {
    throw protocolError('Unusable credential state reported as usable by upstream Device');
  }
  if (record.operational !== (record.status === 'ACTIVE' && credential.usable)) {
    throw protocolError('Inconsistent operational flag from upstream Device');
  }
  if (record.requestedByMembershipId !== null && record.requestedByUserId === null) {
    throw protocolError('Upstream enrollment membership lacks its requester');
  }
  if (
    (record.status === 'PENDING' || record.status === 'ACTIVE') &&
    (record.compromisedAt !== null || record.compromisedByUserId !== null)
  ) {
    throw protocolError('Compromise audit on a non-compromised upstream device');
  }
  if (record.compromisedAt === null && record.compromisedByUserId !== null) {
    throw protocolError('Upstream compromise actor without compromisedAt');
  }
  if (
    record.status === 'COMPROMISED' &&
    (record.compromisedAt === null || record.operational || credential.status !== 'REVOKED')
  ) {
    throw protocolError('Incomplete compromise state from upstream Device');
  }
  if (
    record.status !== 'REVOKED' &&
    (record.revokedAt !== null ||
      record.revocationReason !== null ||
      record.revokedByUserId !== null)
  ) {
    throw protocolError('Revocation audit on a non-revoked upstream device');
  }
  if (record.status === 'PENDING' && record.linkedAt !== null) {
    throw protocolError('Link audit on a PENDING upstream device');
  }
  if (
    record.status === 'REVOKED' &&
    (record.revokedAt === null ||
      record.revocationReason === null ||
      credential.status !== 'REVOKED')
  ) {
    throw protocolError('Incomplete revocation state from upstream Device');
  }
}

interface RecordExpectations {
  expectedDeviceId?: string;
  expectedVehicleId?: string;
  expectedStatuses?: readonly DeviceStatus[];
  expectedRequester?: { userId: string; membershipId: string };
}

/**
 * Sole issuer of VerifiedExternalResourceBinding for devices. Every upstream record is validated
 * for identity, operation context and structural coherence before any evidence is minted, so a
 * contradictory response fails closed even when it would not produce evidence.
 */
function buildVerifiedSnapshot(
  record: InternalDeviceRecord,
  expectations: RecordExpectations,
): VerifiedDeviceSnapshot {
  if (
    expectations.expectedDeviceId !== undefined &&
    record.deviceId !== expectations.expectedDeviceId
  ) {
    throw protocolError('Upstream deviceId mismatch');
  }
  if (
    expectations.expectedVehicleId !== undefined &&
    record.vehicleId !== expectations.expectedVehicleId
  ) {
    throw protocolError('Upstream vehicleId mismatch');
  }
  if (
    expectations.expectedStatuses !== undefined &&
    !expectations.expectedStatuses.includes(record.status)
  ) {
    throw protocolError('Unexpected upstream device status for the operation');
  }
  if (
    expectations.expectedRequester !== undefined &&
    (record.requestedByUserId !== expectations.expectedRequester.userId ||
      record.requestedByMembershipId !== expectations.expectedRequester.membershipId)
  ) {
    throw protocolError('Upstream enrollment context mismatch');
  }
  assertCoherentDeviceRecord(record);

  const eligibleForActiveEvidence = record.status === 'ACTIVE' && record.operational;
  const activeBinding = eligibleForActiveEvidence
    ? createVerifiedExternalResourceBinding({
        scopeType: 'DEVICE',
        resourceId: Types.ObjectId.createFromHexString(record.deviceId),
        vehicleId: Types.ObjectId.createFromHexString(record.vehicleId),
        isActive: true,
      })
    : null;

  return Object.freeze({
    record,
    publicDetail: toPublicDeviceDetail(record),
    activeBinding,
  });
}

const SPKI_PEM_ARMOR =
  /^-----BEGIN PUBLIC KEY-----\s+([A-Za-z0-9+/=\s]+?)\s+-----END PUBLIC KEY-----$/;

/** Device fingerprints are `sha256:` over the SPKI DER carried by the submitted PEM. */
function submittedKeyFingerprint(publicKey: string): string | null {
  const body = SPKI_PEM_ARMOR.exec(publicKey.trim())?.[1];
  if (body === undefined) return null;
  const der = Buffer.from(body.replace(/\s+/g, ''), 'base64');
  return `sha256:${createHash('sha256').update(der).digest('hex')}`;
}

function throwForNon2xx(response: HttpsJsonResponse): never {
  if (response.status === 504) {
    throw new DeviceUpstreamTimeoutError();
  }
  if (response.status === 502 || response.status === 503) {
    throw new DeviceUpstreamUnavailableError();
  }
  if (
    response.status === 400 ||
    response.status === 403 ||
    response.status === 404 ||
    response.status === 409
  ) {
    const parsed = upstreamErrorEnvelopeSchema.safeParse(response.body);
    if (parsed.success && parsed.data.error !== 'DEVICE_DATABASE_UNAVAILABLE') {
      throw new DeviceUpstreamDomainError(response.status, parsed.data.error);
    }
    if (parsed.success && parsed.data.error === 'DEVICE_DATABASE_UNAVAILABLE') {
      throw new DeviceUpstreamUnavailableError();
    }
    // Closed fallback by HTTP status without leaking upstream raw messages
    const defaultCodeByStatus: Record<400 | 403 | 404 | 409, UpstreamDeviceErrorCode> = {
      400: 'VALIDATION_ERROR',
      403: 'ACTOR_MISMATCH',
      404: 'DEVICE_NOT_FOUND',
      409: 'DEVICE_NOT_LINKABLE',
    };
    throw new DeviceUpstreamDomainError(response.status, defaultCodeByStatus[response.status]);
  }
  throw new DeviceUpstreamUnavailableError(
    'Unexpected upstream status from Device',
    'PROTOCOL_ERROR',
  );
}

export interface DeviceServiceClient {
  registerDevice(input: {
    identifier: string;
    publicKey: string;
    metadata?: DeviceMetadataInput;
    vehicleId: string;
    userId: string;
    membershipId: string;
  }): Promise<VerifiedDeviceSnapshot>;
  getDeviceById(deviceId: string): Promise<VerifiedDeviceSnapshot | null>;
  listVehicleDevicesBatch(input: {
    vehicleId: string;
    limit: number;
    status?: DeviceStatus;
    afterCreatedAt?: string;
    afterId?: string;
  }): Promise<{ items: VerifiedDeviceSnapshot[]; hasMore: boolean }>;
  updateDeviceMetadata(input: {
    deviceId: string;
    vehicleId: string;
    userId: string;
    metadata: DeviceMetadataUpdateRequest;
  }): Promise<VerifiedDeviceSnapshot>;
  createChallenge(input: {
    deviceId: string;
    vehicleId: string;
    userId: string;
    membershipId: string;
    expectedCredentialId: string;
  }): Promise<DeviceLinkChallenge>;
  completeLink(input: {
    deviceId: string;
    vehicleId: string;
    userId: string;
    membershipId: string;
    challengeId: string;
    challenge: string;
    signature: string;
  }): Promise<VerifiedDeviceSnapshot>;
  revokeDevice(input: {
    deviceId: string;
    vehicleId: string;
    userId: string;
    reason: DeviceAdministrativeRevocationReason;
  }): Promise<VerifiedDeviceSnapshot>;
  revokeDeviceCredential(input: {
    deviceId: string;
    credentialId: string;
    vehicleId: string;
    userId: string;
    membershipId: string;
    reason: DeviceCredentialRevocationReason;
    idempotencyKey: string;
  }): Promise<VerifiedIdempotentMutationOutcome<DeviceCredentialRevocationReceipt>>;
  createRotationChallenge(input: {
    deviceId: string;
    vehicleId: string;
    userId: string;
    membershipId: string;
    expectedPreviousCredentialId: string;
    expectedPreviousFingerprint: string;
    newPublicKey: string;
  }): Promise<DeviceCredentialRotationChallenge>;
  completeCredentialRotation(input: {
    deviceId: string;
    vehicleId: string;
    userId: string;
    membershipId: string;
    challengeId: string;
    challenge: string;
    newPublicKey: string;
    previousSignature: string;
    newSignature: string;
    idempotencyKey: string;
  }): Promise<VerifiedIdempotentMutationOutcome<DeviceCredentialRotationReceipt>>;
  compromiseDevice(input: {
    deviceId: string;
    vehicleId: string;
    userId: string;
    membershipId: string;
    idempotencyKey: string;
  }): Promise<VerifiedIdempotentMutationOutcome<DeviceCompromiseReceipt>>;
  listDeviceRevocationsBatch(input: {
    deviceId: string;
    vehicleId: string;
    limit: number;
    afterRevokedAt?: string;
    afterId?: string;
  }): Promise<{ items: DeviceRevocationHistoryItem[]; hasMore: boolean }>;
  createCapabilityChallenge(input: {
    deviceId: string;
    vehicleId: string;
    userId: string;
    membershipId: string;
    expectedCredentialId: string;
    expectedFingerprint: string;
  }): Promise<DeviceCapabilityChallenge>;
  confirmCapabilityManifest(input: {
    deviceId: string;
    vehicleId: string;
    userId: string;
    membershipId: string;
    challengeId: string;
    challenge: string;
    manifest: DeviceCapabilityManifest;
    signature: string;
    idempotencyKey: string;
  }): Promise<VerifiedCapabilityManifestOutcome>;
  getDeviceCapabilities(input: {
    deviceId: string;
    vehicleId: string;
  }): Promise<DeviceCapabilitiesRecord | null>;
}

export interface VerifiedCapabilityManifestOutcome extends VerifiedIdempotentMutationOutcome<DeviceCapabilityManifestReceipt> {
  /** Live capability evidence read in the same Device transaction as `currentSnapshot`. */
  readonly currentCapabilities: DeviceCapabilitiesRecord;
}

function sameCapabilities(left: unknown, right: unknown): boolean {
  return JSON.stringify(left) === JSON.stringify(right);
}

function assertCapabilitiesMatchSnapshot(
  capabilities: DeviceCapabilitiesRecord,
  snapshot: VerifiedDeviceSnapshot,
): void {
  const { record } = snapshot;
  if (
    capabilities.deviceId !== record.deviceId ||
    capabilities.vehicleId !== record.vehicleId ||
    capabilities.deviceStatus !== record.status ||
    capabilities.deviceOperational !== record.operational ||
    capabilities.credential.credentialId !== record.credential.credentialId ||
    capabilities.credential.fingerprint !== record.credential.fingerprint ||
    capabilities.credential.status !== record.credential.status ||
    capabilities.credential.usable !== record.credential.usable
  ) {
    throw protocolError('Capability evidence does not match the live device snapshot');
  }
}

export function createDeviceServiceClient(
  request: FastifyRequest,
  clientConfig: InternalClientConfig,
  deviceBaseUrl: string,
): DeviceServiceClient {
  async function callDevice(
    method: 'GET' | 'POST' | 'PATCH',
    path: string,
    payload?: unknown,
    idempotencyKey?: string,
  ): Promise<HttpsJsonResponse> {
    const body = payload === undefined ? undefined : Buffer.from(JSON.stringify(payload));
    try {
      return await executeSignedInternalRequest(request, clientConfig, {
        audience: 'device-service',
        baseUrl: deviceBaseUrl,
        method,
        path,
        ...(body ? { body } : {}),
        ...(idempotencyKey !== undefined ? { idempotencyKey } : {}),
      });
    } catch (error) {
      if (error instanceof OutboundDeadlineExceededError) {
        throw new DeviceUpstreamTimeoutError();
      }
      throw new DeviceUpstreamUnavailableError();
    }
  }

  return {
    async registerDevice(input) {
      const response = await callDevice('POST', '/internal/devices/register', input);
      if (response.status !== 201) throwForNon2xx(response);
      const parsed = deviceRegistrationResponseSchema.safeParse(response.body);
      if (
        !parsed.success ||
        parsed.data.deviceId !== parsed.data.data.deviceId ||
        parsed.data.data.identifier !== input.identifier.trim() ||
        parsed.data.data.credential.status !== 'ACTIVE' ||
        parsed.data.data.credential.fingerprint !== submittedKeyFingerprint(input.publicKey)
      ) {
        throw new DeviceUpstreamUnavailableError(
          'Invalid registration response from Device',
          'PROTOCOL_ERROR',
        );
      }
      return buildVerifiedSnapshot(parsed.data.data, {
        expectedDeviceId: parsed.data.deviceId,
        expectedVehicleId: input.vehicleId,
        expectedStatuses: ['PENDING'],
        expectedRequester: { userId: input.userId, membershipId: input.membershipId },
      });
    },

    async getDeviceById(deviceId) {
      const response = await callDevice('GET', `/internal/devices/${deviceId}`);
      if (response.status === 404) return null;
      if (response.status !== 200) throwForNon2xx(response);
      const parsed = internalDeviceDetailResponseSchema.safeParse(response.body);
      if (!parsed.success) {
        throw new DeviceUpstreamUnavailableError(
          'Invalid device detail response from Device',
          'PROTOCOL_ERROR',
        );
      }
      return buildVerifiedSnapshot(parsed.data.data, { expectedDeviceId: deviceId });
    },

    async listVehicleDevicesBatch(input) {
      const search = new URLSearchParams({ limit: String(input.limit) });
      if (input.status !== undefined) search.set('status', input.status);
      if (input.afterCreatedAt !== undefined && input.afterId !== undefined) {
        search.set('afterCreatedAt', input.afterCreatedAt);
        search.set('afterId', input.afterId);
      }
      const response = await callDevice(
        'GET',
        `/internal/vehicles/${input.vehicleId}/devices?${search.toString()}`,
      );
      if (response.status !== 200) throwForNon2xx(response);
      const parsed = internalDeviceCollectionResponseSchema.safeParse(response.body);
      if (
        !parsed.success ||
        parsed.data.devices.length > input.limit ||
        (parsed.data.devices.length === 0 && parsed.data.hasMore) ||
        new Set(parsed.data.devices.map((record) => record.deviceId)).size !==
          parsed.data.devices.length
      ) {
        throw new DeviceUpstreamUnavailableError(
          'Invalid device list response from Device',
          'PROTOCOL_ERROR',
        );
      }
      const items = parsed.data.devices.map((record) =>
        buildVerifiedSnapshot(record, {
          expectedVehicleId: input.vehicleId,
          ...(input.status !== undefined ? { expectedStatuses: [input.status] } : {}),
        }),
      );
      return { items, hasMore: parsed.data.hasMore };
    },

    async updateDeviceMetadata(input) {
      const response = await callDevice('PATCH', `/internal/devices/${input.deviceId}`, {
        vehicleId: input.vehicleId,
        userId: input.userId,
        metadata: input.metadata,
      });
      if (response.status !== 200) throwForNon2xx(response);
      const parsed = internalDeviceDetailResponseSchema.safeParse(response.body);
      if (
        !parsed.success ||
        Object.entries(input.metadata).some(
          ([field, value]) =>
            value !== undefined &&
            parsed.data.data.metadata[field as keyof DeviceMetadata] !==
              (typeof value === 'string' ? value.trim() : value),
        )
      ) {
        throw new DeviceUpstreamUnavailableError(
          'Invalid metadata update response from Device',
          'PROTOCOL_ERROR',
        );
      }
      return buildVerifiedSnapshot(parsed.data.data, {
        expectedDeviceId: input.deviceId,
        expectedVehicleId: input.vehicleId,
        expectedStatuses: ['PENDING', 'ACTIVE'],
      });
    },

    async createChallenge(input) {
      const response = await callDevice('POST', `/internal/devices/${input.deviceId}/challenge`, {
        vehicleId: input.vehicleId,
        userId: input.userId,
        membershipId: input.membershipId,
      });
      if (response.status !== 201) throwForNon2xx(response);
      const parsed = internalDeviceChallengeResponseSchema.safeParse(response.body);
      if (
        !parsed.success ||
        parsed.data.data.deviceId !== input.deviceId ||
        parsed.data.data.vehicleId !== input.vehicleId ||
        parsed.data.data.requestedByUserId !== input.userId ||
        parsed.data.data.credentialId !== input.expectedCredentialId
      ) {
        throw new DeviceUpstreamUnavailableError(
          'Invalid challenge response from Device',
          'PROTOCOL_ERROR',
        );
      }
      return parsed.data.data;
    },

    async completeLink(input) {
      const response = await callDevice('POST', `/internal/devices/${input.deviceId}/link`, {
        vehicleId: input.vehicleId,
        userId: input.userId,
        membershipId: input.membershipId,
        challengeId: input.challengeId,
        challenge: input.challenge,
        signature: input.signature,
      });
      if (response.status !== 200) throwForNon2xx(response);
      const parsed = internalDeviceDetailResponseSchema.safeParse(response.body);
      if (
        !parsed.success ||
        parsed.data.data.status !== 'ACTIVE' ||
        !parsed.data.data.operational ||
        parsed.data.data.linkedAt === null
      ) {
        throw new DeviceUpstreamUnavailableError(
          'Invalid link completion response from Device',
          'PROTOCOL_ERROR',
        );
      }
      return buildVerifiedSnapshot(parsed.data.data, {
        expectedDeviceId: input.deviceId,
        expectedVehicleId: input.vehicleId,
        expectedStatuses: ['ACTIVE'],
        expectedRequester: { userId: input.userId, membershipId: input.membershipId },
      });
    },

    async revokeDevice(input) {
      const response = await callDevice('POST', `/internal/devices/${input.deviceId}/revoke`, {
        vehicleId: input.vehicleId,
        userId: input.userId,
        reason: input.reason,
      });
      if (response.status !== 200) throwForNon2xx(response);
      const parsed = internalDeviceDetailResponseSchema.safeParse(response.body);
      if (!parsed.success || parsed.data.data.status !== 'REVOKED') {
        throw new DeviceUpstreamUnavailableError(
          'Invalid revocation response from Device',
          'PROTOCOL_ERROR',
        );
      }
      return buildVerifiedSnapshot(parsed.data.data, {
        expectedDeviceId: input.deviceId,
        expectedVehicleId: input.vehicleId,
        expectedStatuses: ['REVOKED'],
      });
    },

    async revokeDeviceCredential(input) {
      const response = await callDevice(
        'POST',
        `/internal/devices/${input.deviceId}/credentials/${input.credentialId}/revoke`,
        {
          vehicleId: input.vehicleId,
          userId: input.userId,
          membershipId: input.membershipId,
          reason: input.reason,
        },
        input.idempotencyKey,
      );
      if (response.status !== 200) throwForNon2xx(response);
      const parsed = internalDeviceCredentialRevokeResponseSchema.safeParse(response.body);
      if (!parsed.success) {
        throw protocolError('Invalid credential revocation response from Device');
      }
      const { replayed, receipt, currentDevice } = parsed.data;
      if (
        receipt.operation !== 'CREDENTIAL_REVOCATION' ||
        receipt.deviceId !== input.deviceId ||
        receipt.vehicleId !== input.vehicleId ||
        receipt.credentialId !== input.credentialId ||
        receipt.status !== 'REVOKED' ||
        (!replayed &&
          receipt.created &&
          (receipt.reason !== input.reason || receipt.revocationTargetType !== 'CREDENTIAL'))
      ) {
        throw protocolError('Upstream credential revocation receipt mismatch');
      }
      const currentSnapshot = buildVerifiedSnapshot(currentDevice, {
        expectedDeviceId: input.deviceId,
        expectedVehicleId: input.vehicleId,
      });
      if (
        currentSnapshot.record.credential.credentialId === receipt.credentialId &&
        (currentSnapshot.record.credential.status !== 'REVOKED' ||
          currentSnapshot.record.operational ||
          currentSnapshot.activeBinding !== null)
      ) {
        throw protocolError('Revoked target credential still reported as active upstream');
      }
      return Object.freeze({
        replayed,
        receipt: Object.freeze({ ...receipt }),
        currentSnapshot,
      });
    },

    async createRotationChallenge(input) {
      const response = await callDevice(
        'POST',
        `/internal/devices/${input.deviceId}/credentials/rotate/challenge`,
        {
          vehicleId: input.vehicleId,
          userId: input.userId,
          membershipId: input.membershipId,
          expectedPreviousCredentialId: input.expectedPreviousCredentialId,
          newPublicKey: input.newPublicKey,
        },
      );
      if (response.status !== 201) throwForNon2xx(response);
      const parsed = internalDeviceCredentialRotateChallengeResponseSchema.safeParse(response.body);
      const expectedNewFingerprint = submittedKeyFingerprint(input.newPublicKey);
      if (
        !parsed.success ||
        expectedNewFingerprint === null ||
        parsed.data.data.deviceId !== input.deviceId ||
        parsed.data.data.vehicleId !== input.vehicleId ||
        parsed.data.data.actorUserId !== input.userId ||
        parsed.data.data.actorMembershipId !== input.membershipId ||
        parsed.data.data.previousCredentialId !== input.expectedPreviousCredentialId ||
        parsed.data.data.previousFingerprint !== input.expectedPreviousFingerprint ||
        parsed.data.data.newFingerprint !== expectedNewFingerprint ||
        parsed.data.data.previousFingerprint === parsed.data.data.newFingerprint
      ) {
        throw protocolError('Invalid credential rotation challenge response from Device');
      }
      return parsed.data.data;
    },

    async completeCredentialRotation(input) {
      const response = await callDevice(
        'POST',
        `/internal/devices/${input.deviceId}/credentials/rotate`,
        {
          vehicleId: input.vehicleId,
          userId: input.userId,
          membershipId: input.membershipId,
          challengeId: input.challengeId,
          challenge: input.challenge,
          newPublicKey: input.newPublicKey,
          previousSignature: input.previousSignature,
          newSignature: input.newSignature,
        },
        input.idempotencyKey,
      );
      if (response.status !== 200) throwForNon2xx(response);
      const parsed = internalDeviceCredentialRotateResponseSchema.safeParse(response.body);
      const expectedNewFingerprint = submittedKeyFingerprint(input.newPublicKey);
      if (!parsed.success || expectedNewFingerprint === null) {
        throw protocolError('Invalid credential rotation response from Device');
      }
      const { replayed, receipt, currentDevice } = parsed.data;
      if (
        receipt.operation !== 'CREDENTIAL_ROTATION' ||
        receipt.deviceId !== input.deviceId ||
        receipt.vehicleId !== input.vehicleId ||
        receipt.revocationReason !== 'CREDENTIAL_ROTATED' ||
        receipt.previousCredentialId === receipt.newCredentialId ||
        receipt.previousFingerprint === receipt.newFingerprint ||
        receipt.newFingerprint !== expectedNewFingerprint
      ) {
        throw protocolError('Upstream credential rotation receipt mismatch');
      }
      const currentSnapshot = buildVerifiedSnapshot(currentDevice, {
        expectedDeviceId: input.deviceId,
        expectedVehicleId: input.vehicleId,
        expectedStatuses: replayed ? ['ACTIVE', 'COMPROMISED', 'REVOKED'] : ['ACTIVE'],
      });
      if (
        !replayed &&
        (currentSnapshot.record.status !== 'ACTIVE' ||
          currentSnapshot.record.credential.credentialId !== receipt.newCredentialId ||
          currentSnapshot.record.credential.keyId !== receipt.newKeyId ||
          currentSnapshot.record.credential.fingerprint !== receipt.newFingerprint ||
          currentSnapshot.record.credential.status !== 'ACTIVE' ||
          currentSnapshot.record.credential.expiresAt !== null)
      ) {
        throw protocolError('Fresh rotation response does not match live active credential');
      }
      return Object.freeze({
        replayed,
        receipt: Object.freeze({ ...receipt }),
        currentSnapshot,
      });
    },

    async compromiseDevice(input) {
      const response = await callDevice(
        'POST',
        `/internal/devices/${input.deviceId}/compromise`,
        {
          vehicleId: input.vehicleId,
          userId: input.userId,
          membershipId: input.membershipId,
        },
        input.idempotencyKey,
      );
      if (response.status !== 200) throwForNon2xx(response);
      const parsed = internalDeviceCompromiseResponseSchema.safeParse(response.body);
      if (!parsed.success) {
        throw protocolError('Invalid device compromise response from Device');
      }
      const { replayed, receipt, currentDevice } = parsed.data;
      if (
        receipt.operation !== 'DEVICE_COMPROMISE' ||
        receipt.deviceId !== input.deviceId ||
        receipt.vehicleId !== input.vehicleId ||
        (receipt.credentialRevocationId === null) !== (receipt.revokedCredentialId === null)
      ) {
        throw protocolError('Upstream device compromise receipt mismatch');
      }
      const currentSnapshot = buildVerifiedSnapshot(currentDevice, {
        expectedDeviceId: input.deviceId,
        expectedVehicleId: input.vehicleId,
        expectedStatuses: replayed ? ['COMPROMISED', 'REVOKED'] : ['COMPROMISED'],
      });
      if (
        currentSnapshot.record.compromisedAt === null ||
        currentSnapshot.record.operational ||
        currentSnapshot.activeBinding !== null
      ) {
        throw protocolError('Compromised device snapshot lacks compromise invariants');
      }
      return Object.freeze({
        replayed,
        receipt: Object.freeze({ ...receipt }),
        currentSnapshot,
      });
    },

    async listDeviceRevocationsBatch(input) {
      const search = new URLSearchParams({
        vehicleId: input.vehicleId,
        limit: String(input.limit),
      });
      if (input.afterRevokedAt !== undefined && input.afterId !== undefined) {
        search.set('afterRevokedAt', input.afterRevokedAt);
        search.set('afterId', input.afterId);
      }
      const response = await callDevice(
        'GET',
        `/internal/devices/${input.deviceId}/revocations?${search.toString()}`,
      );
      if (response.status !== 200) throwForNon2xx(response);
      const parsed = internalDeviceRevocationCollectionResponseSchema.safeParse(response.body);
      if (
        !parsed.success ||
        parsed.data.revocations.length > input.limit ||
        (parsed.data.revocations.length === 0 && parsed.data.hasMore) ||
        new Set(parsed.data.revocations.map((item) => item.revocationId)).size !==
          parsed.data.revocations.length
      ) {
        throw protocolError('Invalid revocation history response from Device');
      }
      const items: DeviceRevocationHistoryItem[] = parsed.data.revocations.map((record) => {
        if (
          record.deviceId !== input.deviceId ||
          (record.vehicleId !== null && record.vehicleId !== input.vehicleId) ||
          (record.targetType === 'CREDENTIAL') !==
            (record.credentialId !== null && record.fingerprint !== null)
        ) {
          throw protocolError('Inconsistent revocation history item from Device');
        }
        const publicItem = deviceRevocationHistoryItemSchema.safeParse({
          revocationId: record.revocationId,
          targetType: record.targetType,
          deviceId: record.deviceId,
          vehicleId: record.vehicleId,
          credentialId: record.credentialId,
          fingerprint: record.fingerprint,
          reason: record.reason,
          actorType: record.actorType,
          revokedAt: record.revokedAt,
          createdAt: record.createdAt,
        });
        if (!publicItem.success) {
          throw protocolError('Invalid public revocation history projection');
        }
        return publicItem.data;
      });
      return { items, hasMore: parsed.data.hasMore };
    },

    async createCapabilityChallenge(input) {
      const response = await callDevice(
        'POST',
        `/internal/devices/${input.deviceId}/capabilities/challenge`,
        {
          vehicleId: input.vehicleId,
          userId: input.userId,
          membershipId: input.membershipId,
          expectedCredentialId: input.expectedCredentialId,
        },
      );
      if (response.status !== 201) throwForNon2xx(response);
      const parsed = internalDeviceCapabilityChallengeResponseSchema.safeParse(response.body);
      if (
        !parsed.success ||
        parsed.data.data.deviceId !== input.deviceId ||
        parsed.data.data.vehicleId !== input.vehicleId ||
        parsed.data.data.actorUserId !== input.userId ||
        parsed.data.data.actorMembershipId !== input.membershipId ||
        parsed.data.data.credentialId !== input.expectedCredentialId ||
        parsed.data.data.credentialFingerprint !== input.expectedFingerprint
      ) {
        throw protocolError('Invalid capability challenge response from Device');
      }
      return parsed.data.data;
    },

    async confirmCapabilityManifest(input) {
      const response = await callDevice(
        'POST',
        `/internal/devices/${input.deviceId}/capabilities`,
        {
          vehicleId: input.vehicleId,
          userId: input.userId,
          membershipId: input.membershipId,
          challengeId: input.challengeId,
          challenge: input.challenge,
          manifest: input.manifest,
          signature: input.signature,
        },
        input.idempotencyKey,
      );
      if (response.status !== 200) throwForNon2xx(response);
      const parsed = internalDeviceCapabilityManifestConfirmResponseSchema.safeParse(response.body);
      if (!parsed.success) {
        throw protocolError('Invalid capability manifest response from Device');
      }
      const { replayed, receipt, currentDevice, currentCapabilities } = parsed.data;
      if (
        receipt.operation !== 'CAPABILITY_MANIFEST_ATTESTATION' ||
        receipt.deviceId !== input.deviceId ||
        receipt.vehicleId !== input.vehicleId ||
        receipt.challengeId !== input.challengeId ||
        receipt.manifestSequence !== input.manifest.manifestSequence ||
        receipt.protocolVersion !== input.manifest.protocolVersion ||
        receipt.firmwareVersion !== input.manifest.firmwareVersion ||
        !sameCapabilities(receipt.capabilities, input.manifest.capabilities)
      ) {
        throw protocolError('Upstream capability manifest receipt mismatch');
      }
      const currentSnapshot = buildVerifiedSnapshot(currentDevice, {
        expectedDeviceId: input.deviceId,
        expectedVehicleId: input.vehicleId,
        expectedStatuses: replayed ? ['ACTIVE', 'COMPROMISED', 'REVOKED'] : ['ACTIVE'],
      });
      assertCapabilitiesMatchSnapshot(currentCapabilities, currentSnapshot);
      const evidenceManifest = currentCapabilities.evidence.manifest;
      if (
        !replayed &&
        (currentCapabilities.evidence.status !== 'VERIFIED' ||
          evidenceManifest === null ||
          evidenceManifest.manifestId !== receipt.manifestId ||
          evidenceManifest.manifestSequence !== receipt.manifestSequence ||
          evidenceManifest.protocolVersion !== receipt.protocolVersion ||
          evidenceManifest.firmwareVersion !== receipt.firmwareVersion ||
          !sameCapabilities(evidenceManifest.capabilities, receipt.capabilities) ||
          evidenceManifest.credentialId !== receipt.credentialId ||
          evidenceManifest.credentialFingerprint !== receipt.credentialFingerprint ||
          evidenceManifest.verifiedAt !== receipt.verifiedAt ||
          evidenceManifest.expiresAt !== receipt.expiresAt ||
          receipt.credentialId !== currentSnapshot.record.credential.credentialId ||
          receipt.credentialFingerprint !== currentSnapshot.record.credential.fingerprint)
      ) {
        throw protocolError('Fresh capability manifest does not match live evidence');
      }
      return Object.freeze({
        replayed,
        receipt: Object.freeze({ ...receipt }),
        currentSnapshot,
        currentCapabilities,
      });
    },

    async getDeviceCapabilities(input) {
      const response = await callDevice(
        'GET',
        `/internal/vehicles/${input.vehicleId}/devices/${input.deviceId}/capabilities`,
      );
      if (response.status === 404) return null;
      if (response.status !== 200) throwForNon2xx(response);
      const parsed = internalDeviceCapabilitiesResponseSchema.safeParse(response.body);
      if (
        !parsed.success ||
        parsed.data.data.deviceId !== input.deviceId ||
        parsed.data.data.vehicleId !== input.vehicleId
      ) {
        throw protocolError('Invalid capability evidence response from Device');
      }
      return parsed.data.data;
    },
  };
}
