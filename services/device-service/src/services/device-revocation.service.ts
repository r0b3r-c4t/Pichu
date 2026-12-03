import { Types, type ClientSession } from 'mongoose';
import {
  DEVICE_ADMINISTRATIVE_REVOCATION_REASONS,
  DEVICE_CREDENTIAL_REVOCATION_REASONS,
  deviceCompromiseReceiptSchema,
  deviceCredentialRevocationReceiptSchema,
  internalDeviceRevocationRecordSchema,
  type DeviceAdministrativeRevocationReason,
  type DeviceCompromiseReceipt,
  type DeviceCredentialRevocationReason,
  type DeviceCredentialRevocationReceipt,
  type InternalDeviceRecord,
  type InternalDeviceRevocationRecord,
} from '@pichu/contracts';
import type { InternalPrincipal } from '@pichu/internal-auth-adapters/types';
import { runInDeviceTransaction } from '../database/transaction.js';
import { DeviceCredentialModel, type DeviceCredential } from '../models/device-credential.model.js';
import { DeviceLinkChallengeModel } from '../models/device-link-challenge.model.js';
import {
  DEVICE_REVOCATION_REQUEST_ID_PATTERN,
  DeviceRevocationModel,
  TRUSTED_REVOCATION_SERVICES,
  type DeviceRevocation,
  type DeviceRevocationReason,
  type TrustedRevocationService,
} from '../models/device-revocation.model.js';
import { DeviceRotationChallengeModel } from '../models/device-rotation-challenge.model.js';
import { DeviceModel } from '../models/device.model.js';
import {
  DeviceServiceError,
  duplicateKeyIndexName,
  isDuplicateKeyError,
  resolveAttemptNow,
  type DeviceClockOptions,
} from './device-errors.js';
import {
  computeCanonicalIdempotencyRequestHash,
  executeIdempotentDeviceMutation,
  type IdempotentMutationResult,
} from './device-idempotency.service.js';
import { invalidateDeviceCapabilityEvidenceInSession } from './device-capability-invalidation.service.js';
import { loadInternalDeviceInSession } from './device-query.service.js';

const OBJECT_ID_PATTERN = /^[a-f0-9]{24}$/;

export type RevocationActor = Readonly<
  | { type: 'USER'; userId: Types.ObjectId; service: TrustedRevocationService }
  | { type: 'SERVICE'; userId: null; service: TrustedRevocationService }
  | { type: 'SYSTEM'; userId: null; service: null }
>;

/** Actors can only be minted by the constructors below; client-declared objects are rejected. */
const trustedActors = new WeakSet<object>();

function mint(actor: RevocationActor): RevocationActor {
  const frozen = Object.freeze({ ...actor });
  trustedActors.add(frozen);
  return frozen;
}

function isTrustedService(sender: string): sender is TrustedRevocationService {
  return (TRUSTED_REVOCATION_SERVICES as readonly string[]).includes(sender);
}

/**
 * Builds an actor from an HMAC-verified internal principal. The service is authenticated; the
 * optional user is an assertion made by that service after its own authorization decision.
 */
export function revocationActorFromInternalPrincipal(
  principal: InternalPrincipal,
  assertedUserId?: string,
): RevocationActor {
  if (!isTrustedService(principal.sender)) {
    throw new DeviceServiceError('UNTRUSTED_REVOCATION_ACTOR', 'Untrusted revocation actor');
  }
  if (assertedUserId === undefined) {
    return mint({ type: 'SERVICE', userId: null, service: principal.sender });
  }
  if (!OBJECT_ID_PATTERN.test(assertedUserId)) {
    throw new DeviceServiceError('UNTRUSTED_REVOCATION_ACTOR', 'Untrusted revocation actor');
  }
  return mint({
    type: 'USER',
    userId: new Types.ObjectId(assertedUserId),
    service: principal.sender,
  });
}

/** For in-process maintenance (e.g. operator-run scripts), never for request handling. */
export function systemRevocationActor(): RevocationActor {
  return mint({ type: 'SYSTEM', userId: null, service: null });
}

export interface DeviceRevocationOutcome {
  revocation: DeviceRevocation & { _id: Types.ObjectId };
  /** false when an earlier revocation already covered the target; its audit is preserved. */
  created: boolean;
  record?: InternalDeviceRecord;
}

interface RevocationCommon {
  reason: DeviceRevocationReason;
  actor: RevocationActor;
  requestId: string;
}

function parseObjectId(
  value: string,
  code: 'DEVICE_NOT_FOUND' | 'CREDENTIAL_NOT_FOUND' | 'ACTOR_MISMATCH',
) {
  if (!OBJECT_ID_PATTERN.test(value)) {
    throw new DeviceServiceError(
      code,
      code === 'DEVICE_NOT_FOUND'
        ? 'Device not found'
        : code === 'CREDENTIAL_NOT_FOUND'
          ? 'Credential not found'
          : 'Invalid actor context',
    );
  }
  return new Types.ObjectId(value);
}

function validateAdministrativeDeviceRevocation(input: RevocationCommon): void {
  if (!trustedActors.has(input.actor)) {
    throw new DeviceServiceError('UNTRUSTED_REVOCATION_ACTOR', 'Untrusted revocation actor');
  }
  if (
    !(DEVICE_ADMINISTRATIVE_REVOCATION_REASONS as readonly string[]).includes(input.reason) ||
    !DEVICE_REVOCATION_REQUEST_ID_PATTERN.test(input.requestId)
  ) {
    throw new DeviceServiceError('INVALID_REVOCATION_REQUEST', 'Invalid revocation request');
  }
}

function validateAdministrativeCredentialRevocation(input: RevocationCommon): void {
  if (!trustedActors.has(input.actor)) {
    throw new DeviceServiceError('UNTRUSTED_REVOCATION_ACTOR', 'Untrusted revocation actor');
  }
  if (
    !(DEVICE_CREDENTIAL_REVOCATION_REASONS as readonly string[]).includes(input.reason) ||
    !DEVICE_REVOCATION_REQUEST_ID_PATTERN.test(input.requestId)
  ) {
    throw new DeviceServiceError('INVALID_REVOCATION_REQUEST', 'Invalid revocation request');
  }
}

export function revocationActorRecord(actor: RevocationActor) {
  if (!trustedActors.has(actor)) {
    throw new DeviceServiceError('UNTRUSTED_REVOCATION_ACTOR', 'Untrusted revocation actor');
  }
  return { type: actor.type, userId: actor.userId, service: actor.service };
}

function inconsistent(message = 'Inconsistent device state'): DeviceServiceError {
  return new DeviceServiceError('INCONSISTENT_DEVICE_STATE', message);
}

async function findRevocation(filter: Record<string, unknown>, session?: ClientSession) {
  return DeviceRevocationModel.findOne(filter, null, session ? { session } : {}).lean<
    DeviceRevocation & { _id: Types.ObjectId }
  >();
}

/**
 * Revokes the device (from PENDING, ACTIVE or COMPROMISED) and any persisted ACTIVE credential
 * atomically. REVOKED is terminal; repeating the call returns the original record unchanged.
 * Compromise audit (`compromisedAt`, `compromisedByUserId`) is preserved when transitioning
 * `COMPROMISED -> REVOKED`. `CREDENTIAL_ROTATED` is rejected as an administrative reason.
 */
export async function revokeDevice(
  input: {
    reason: DeviceAdministrativeRevocationReason | DeviceRevocationReason;
    actor: RevocationActor;
    requestId: string;
    deviceId: string;
    expectedVehicleId?: string;
  },
  options: DeviceClockOptions = {},
): Promise<DeviceRevocationOutcome> {
  validateAdministrativeDeviceRevocation(input);
  const deviceId = parseObjectId(input.deviceId, 'DEVICE_NOT_FOUND');
  const expectedVehicleId =
    input.expectedVehicleId === undefined
      ? null
      : parseObjectId(input.expectedVehicleId, 'DEVICE_NOT_FOUND');

  try {
    return await runInDeviceTransaction(async (session) => {
      const now = resolveAttemptNow(options);
      const existing = await findRevocation({ targetType: 'DEVICE', deviceId }, session);
      if (existing) {
        const record = await loadInternalDeviceInSession(deviceId, session, now);
        if (!record || (expectedVehicleId && record.vehicleId !== String(expectedVehicleId))) {
          throw new DeviceServiceError('DEVICE_NOT_FOUND', 'Device not found');
        }
        if (existing.vehicleId && record.vehicleId !== String(existing.vehicleId)) {
          throw inconsistent();
        }
        return { revocation: existing, created: false, record };
      }

      const device = await DeviceModel.findById(deviceId).session(session);
      if (!device || (expectedVehicleId && !device.vehicleId?.equals(expectedVehicleId))) {
        throw new DeviceServiceError('DEVICE_NOT_FOUND', 'Device not found');
      }
      if (device.status === 'REVOKED') throw inconsistent();
      if (input.reason === 'REGISTRATION_CANCELLED' && device.status !== 'PENDING') {
        throw new DeviceServiceError(
          'INVALID_REVOCATION_STATE',
          'REGISTRATION_CANCELLED is only valid for PENDING devices',
        );
      }

      const activeCredentials = await DeviceCredentialModel.find({ deviceId, status: 'ACTIVE' })
        .limit(2)
        .session(session);
      if (activeCredentials.length > 1) throw inconsistent('Multiple ACTIVE credentials found');
      const active = activeCredentials[0] ?? null;

      const revocationId = new Types.ObjectId();
      const [record] = await DeviceRevocationModel.create(
        [
          {
            _id: revocationId,
            targetType: 'DEVICE',
            deviceId,
            credentialId: null,
            fingerprint: active?.fingerprint ?? null,
            vehicleId: device.vehicleId,
            reason: input.reason,
            actor: revocationActorRecord(input.actor),
            requestId: input.requestId,
            revokedAt: now,
          },
        ],
        { session },
      );

      const updated = await DeviceModel.updateOne(
        {
          _id: deviceId,
          ...(expectedVehicleId ? { vehicleId: expectedVehicleId } : {}),
          status: { $in: ['PENDING', 'ACTIVE', 'COMPROMISED'] },
          revocationId: null,
        },
        { $set: { status: 'REVOKED', revokedAt: now, revocationId } },
        { session },
      );
      if (updated.modifiedCount !== 1) throw inconsistent();

      if (active) {
        const credUpdated = await DeviceCredentialModel.updateOne(
          { _id: active._id, deviceId, status: 'ACTIVE' },
          { $set: { status: 'REVOKED', revokedAt: now, revocationId } },
          { session },
        );
        if (credUpdated.modifiedCount !== 1) throw inconsistent();
      }

      await Promise.all([
        DeviceLinkChallengeModel.updateMany(
          { deviceId, usedAt: null },
          { $set: { usedAt: now } },
          { session },
        ),
        DeviceRotationChallengeModel.updateMany(
          { deviceId, usedAt: null },
          { $set: { usedAt: now } },
          { session },
        ),
        invalidateDeviceCapabilityEvidenceInSession(
          { deviceId, reason: 'DEVICE_REVOKED' },
          session,
          now,
        ),
      ]);

      const internalRecord = await loadInternalDeviceInSession(deviceId, session, now);
      if (!internalRecord) throw inconsistent();
      return { revocation: record!.toObject(), created: true, record: internalRecord };
    });
  } catch (error) {
    if (
      isDuplicateKeyError(error) &&
      duplicateKeyIndexName(error) === 'device_revocation_device_target_unique'
    ) {
      return runInDeviceTransaction(async (session) => {
        const now = resolveAttemptNow(options);
        const existing = await findRevocation({ targetType: 'DEVICE', deviceId }, session);
        if (!existing) throw error;
        const record = await loadInternalDeviceInSession(deviceId, session, now);
        if (!record || (expectedVehicleId && record.vehicleId !== String(expectedVehicleId))) {
          throw new DeviceServiceError('DEVICE_NOT_FOUND', 'Device not found');
        }
        if (existing.vehicleId && record.vehicleId !== String(existing.vehicleId)) {
          throw inconsistent();
        }
        return { revocation: existing, created: false, record };
      });
    }
    throw error;
  }
}

interface ResolvedCredentialRevocation {
  credential: DeviceCredential & { _id: Types.ObjectId };
  vehicleId: Types.ObjectId;
  revocation: DeviceRevocation & { _id: Types.ObjectId };
  created: boolean;
}

async function revokeSingleCredentialInSession(
  params: {
    deviceId: Types.ObjectId;
    expectedVehicleId: Types.ObjectId | null;
    credentialId: Types.ObjectId;
    reason: DeviceCredentialRevocationReason;
    actor: RevocationActor;
    requestId: string;
  },
  session: ClientSession,
  now: Date,
): Promise<ResolvedCredentialRevocation> {
  const device = await DeviceModel.findById(params.deviceId).session(session);
  if (
    !device ||
    !device.vehicleId ||
    (params.expectedVehicleId && !device.vehicleId.equals(params.expectedVehicleId))
  ) {
    throw new DeviceServiceError('DEVICE_NOT_FOUND', 'Device not found');
  }

  const credential = await DeviceCredentialModel.findOne({
    _id: params.credentialId,
    deviceId: params.deviceId,
  })
    .session(session)
    .lean<DeviceCredential & { _id: Types.ObjectId }>();
  if (!credential) {
    throw new DeviceServiceError('CREDENTIAL_NOT_FOUND', 'Credential not found');
  }

  // Historical / already-revoked credential: verify exact referential integrity of `revocationId`
  // against `(deviceId, credentialId)` without relying solely on unique indexes, preserve original
  // audit, and never touch active B or its challenges!
  if (credential.status === 'REVOKED') {
    if (credential.revocationId === null || credential.revokedAt === null) {
      throw inconsistent('Revoked credential lacks revocation reference');
    }
    const linkedRev = await findRevocation({ _id: credential.revocationId }, session);
    if (!linkedRev || !linkedRev.deviceId.equals(params.deviceId)) {
      throw inconsistent('Revoked credential references missing or foreign revocation record');
    }
    if (linkedRev.targetType === 'CREDENTIAL') {
      if (linkedRev.credentialId === null || !linkedRev.credentialId.equals(params.credentialId)) {
        throw inconsistent('Revoked credential references mismatched credentialId');
      }
    } else if (linkedRev.targetType === 'DEVICE') {
      if (
        linkedRev.credentialId !== null ||
        device.status !== 'REVOKED' ||
        device.revocationId === null ||
        !device.revocationId.equals(linkedRev._id)
      ) {
        throw inconsistent('Revoked credential references unlinked DEVICE revocation');
      }
      const conflictingCredRev = await findRevocation(
        { targetType: 'CREDENTIAL', credentialId: params.credentialId },
        session,
      );
      if (conflictingCredRev) {
        throw inconsistent(
          'Conflicting CREDENTIAL revocation record found for cascaded credential',
        );
      }
    } else {
      throw inconsistent('Revoked credential references unknown revocation targetType');
    }
    return {
      credential,
      vehicleId: device.vehicleId,
      revocation: linkedRev,
      created: false,
    };
  }

  const orphanCredRev = await findRevocation(
    { targetType: 'CREDENTIAL', credentialId: params.credentialId },
    session,
  );
  if (orphanCredRev) {
    throw inconsistent('ACTIVE credential already has a CREDENTIAL revocation record');
  }

  const revocationId = new Types.ObjectId();
  const [createdRevocation] = await DeviceRevocationModel.create(
    [
      {
        _id: revocationId,
        targetType: 'CREDENTIAL',
        deviceId: params.deviceId,
        credentialId: params.credentialId,
        fingerprint: credential.fingerprint,
        vehicleId: device.vehicleId,
        reason: params.reason,
        actor: revocationActorRecord(params.actor),
        requestId: params.requestId,
        revokedAt: now,
      },
    ],
    { session },
  );

  const updated = await DeviceCredentialModel.updateOne(
    { _id: params.credentialId, deviceId: params.deviceId, status: 'ACTIVE' },
    { $set: { status: 'REVOKED', revokedAt: now, revocationId } },
    { session },
  );
  if (updated.modifiedCount !== 1) throw inconsistent();

  // Only invalidate challenges associated with this previously active credential.
  await Promise.all([
    DeviceLinkChallengeModel.updateMany(
      { deviceId: params.deviceId, credentialId: params.credentialId, usedAt: null },
      { $set: { usedAt: now } },
      { session },
    ),
    DeviceRotationChallengeModel.updateMany(
      { deviceId: params.deviceId, previousCredentialId: params.credentialId, usedAt: null },
      { $set: { usedAt: now } },
      { session },
    ),
    invalidateDeviceCapabilityEvidenceInSession(
      {
        deviceId: params.deviceId,
        reason: 'CREDENTIAL_REVOKED',
        signingCredentialId: params.credentialId,
      },
      session,
      now,
    ),
  ]);

  return {
    credential: {
      ...credential,
      status: 'REVOKED',
      revokedAt: now,
      revocationId,
    },
    vehicleId: device.vehicleId,
    revocation: createdRevocation!.toObject(),
    created: true,
  };
}

/**
 * Programmatic individual credential revocation (retaining TKT-014 signature compatibility while
 * enforcing TKT-017 reason separation, optional `expectedVehicleId`, and selective challenge
 * invalidation so repeating revocation on historical A never disturbs active B).
 */
export async function revokeDeviceCredential(
  input: {
    reason: DeviceCredentialRevocationReason | DeviceRevocationReason;
    actor: RevocationActor;
    requestId: string;
    deviceId: string;
    credentialId: string;
    expectedVehicleId?: string;
  },
  options: DeviceClockOptions = {},
): Promise<DeviceRevocationOutcome> {
  validateAdministrativeCredentialRevocation(input);
  const deviceId = parseObjectId(input.deviceId, 'DEVICE_NOT_FOUND');
  const credentialId = parseObjectId(input.credentialId, 'CREDENTIAL_NOT_FOUND');
  const expectedVehicleId =
    input.expectedVehicleId === undefined
      ? null
      : parseObjectId(input.expectedVehicleId, 'DEVICE_NOT_FOUND');
  const reason = input.reason as DeviceCredentialRevocationReason;

  try {
    return await runInDeviceTransaction(async (session) => {
      const now = resolveAttemptNow(options);
      const outcome = await revokeSingleCredentialInSession(
        {
          deviceId,
          expectedVehicleId,
          credentialId,
          reason,
          actor: input.actor,
          requestId: input.requestId,
        },
        session,
        now,
      );
      return { revocation: outcome.revocation, created: outcome.created };
    });
  } catch (error) {
    if (
      isDuplicateKeyError(error) &&
      duplicateKeyIndexName(error) === 'device_revocation_credential_target_unique'
    ) {
      return runInDeviceTransaction(async (session) => {
        const device = await DeviceModel.findById(deviceId).session(session);
        if (!device || (expectedVehicleId && !device.vehicleId?.equals(expectedVehicleId))) {
          throw new DeviceServiceError('DEVICE_NOT_FOUND', 'Device not found');
        }
        const [existing, credential] = await Promise.all([
          findRevocation({ targetType: 'CREDENTIAL', credentialId }, session),
          DeviceCredentialModel.findOne({ _id: credentialId, deviceId })
            .session(session)
            .lean<DeviceCredential & { _id: Types.ObjectId }>(),
        ]);
        if (
          existing &&
          credential &&
          credential.status === 'REVOKED' &&
          credential.revocationId !== null &&
          credential.revocationId.equals(existing._id) &&
          existing.deviceId.equals(deviceId) &&
          existing.credentialId !== null &&
          existing.credentialId.equals(credentialId)
        ) {
          return { revocation: existing, created: false };
        }
        throw inconsistent('Conflicting or mismatched credential revocation state');
      });
    }
    throw error;
  }
}

/**
 * Authenticated, idempotent individual credential revocation for HTTP (`deviceCredentialRevoke`).
 * Returns an explicit immutable receipt of the target credential alongside live `currentDevice`.
 */
export async function revokeDeviceCredentialWithIdempotency(
  input: {
    principal: InternalPrincipal;
    deviceId: string;
    credentialId: string;
    vehicleId: string;
    actorUserId: string;
    actorMembershipId: string;
    reason: DeviceCredentialRevocationReason;
  },
  options: DeviceClockOptions = {},
): Promise<IdempotentMutationResult<DeviceCredentialRevocationReceipt>> {
  const actor = revocationActorFromInternalPrincipal(input.principal, input.actorUserId);
  validateAdministrativeCredentialRevocation({
    reason: input.reason,
    actor,
    requestId: input.principal.requestId,
  });
  const deviceId = parseObjectId(input.deviceId, 'DEVICE_NOT_FOUND');
  const vehicleId = parseObjectId(input.vehicleId, 'DEVICE_NOT_FOUND');
  const credentialId = parseObjectId(input.credentialId, 'CREDENTIAL_NOT_FOUND');
  const actorUserId = parseObjectId(input.actorUserId, 'ACTOR_MISMATCH');
  const actorMembershipId = parseObjectId(input.actorMembershipId, 'ACTOR_MISMATCH');

  const requestHash = computeCanonicalIdempotencyRequestHash({
    operationId: 'deviceCredentialRevoke',
    vehicleId: String(vehicleId),
    deviceId: String(deviceId),
    credentialId: String(credentialId),
    actorUserId: String(actorUserId),
    actorMembershipId: String(actorMembershipId),
    reason: input.reason,
  });

  return executeIdempotentDeviceMutation(
    {
      principal: input.principal,
      operationId: 'deviceCredentialRevoke',
      actorUserId,
      actorMembershipId,
      vehicleId,
      deviceId,
      targetCredentialId: credentialId,
      requestHash,
      receiptSchema: deviceCredentialRevocationReceiptSchema,
    },
    async (session, now) => {
      const outcome = await revokeSingleCredentialInSession(
        {
          deviceId,
          expectedVehicleId: vehicleId,
          credentialId,
          reason: input.reason,
          actor,
          requestId: input.principal.requestId,
        },
        session,
        now,
      );
      return {
        operation: 'CREDENTIAL_REVOCATION',
        deviceId: String(deviceId),
        vehicleId: String(outcome.vehicleId),
        credentialId: String(credentialId),
        keyId: outcome.credential.keyId,
        fingerprint: outcome.credential.fingerprint,
        status: 'REVOKED',
        revocationId: String(outcome.revocation._id),
        revocationTargetType: outcome.revocation.targetType,
        reason: outcome.revocation.reason,
        actorType: outcome.revocation.actor.type,
        revokedAt: outcome.revocation.revokedAt.toISOString(),
        created: outcome.created,
      };
    },
    options,
  );
}

/**
 * Authenticated, idempotent device compromise declaration (`deviceCompromise`).
 *
 * - Transitions `PENDING` or `ACTIVE` -> `COMPROMISED` atomically, freezing metadata, invalidating
 *   every pending challenge, and revoking any persisted `ACTIVE` credential (even if expired) with
 *   `reason: 'SECURITY_COMPROMISE'` without consuming the terminal `DEVICE` revocation slot.
 * - Preserves original `compromisedAt` and `compromisedByUserId` even if no `ACTIVE` credential
 *   existed at incident time or if repeated with a distinct `Idempotency-Key`.
 * - Rejects `REVOKED -> COMPROMISED` (`409 DEVICE_REVOKED`) unless replaying an earlier confirmed
 *   compromise receipt by its original `Idempotency-Key`.
 */
export async function compromiseDeviceWithIdempotency(
  input: {
    principal: InternalPrincipal;
    deviceId: string;
    vehicleId: string;
    actorUserId: string;
    actorMembershipId: string;
  },
  options: DeviceClockOptions = {},
): Promise<IdempotentMutationResult<DeviceCompromiseReceipt>> {
  const actor = revocationActorFromInternalPrincipal(input.principal, input.actorUserId);
  const deviceId = parseObjectId(input.deviceId, 'DEVICE_NOT_FOUND');
  const vehicleId = parseObjectId(input.vehicleId, 'DEVICE_NOT_FOUND');
  const actorUserId = parseObjectId(input.actorUserId, 'ACTOR_MISMATCH');
  const actorMembershipId = parseObjectId(input.actorMembershipId, 'ACTOR_MISMATCH');

  const requestHash = computeCanonicalIdempotencyRequestHash({
    operationId: 'deviceCompromise',
    vehicleId: String(vehicleId),
    deviceId: String(deviceId),
    actorUserId: String(actorUserId),
    actorMembershipId: String(actorMembershipId),
  });

  return executeIdempotentDeviceMutation(
    {
      principal: input.principal,
      operationId: 'deviceCompromise',
      actorUserId,
      actorMembershipId,
      vehicleId,
      deviceId,
      targetCredentialId: null,
      requestHash,
      receiptSchema: deviceCompromiseReceiptSchema,
    },
    async (session, now) => {
      const device = await DeviceModel.findById(deviceId).session(session);
      if (!device || !device.vehicleId?.equals(vehicleId)) {
        throw new DeviceServiceError('DEVICE_NOT_FOUND', 'Device not found');
      }

      if (
        device.status === 'REVOKED' ||
        device.revokedAt !== null ||
        device.revocationId !== null
      ) {
        throw new DeviceServiceError(
          'DEVICE_REVOKED',
          'Revoked devices cannot transition to COMPROMISED',
        );
      }

      if (device.status === 'COMPROMISED') {
        if (!(device.compromisedAt instanceof Date)) {
          throw inconsistent('COMPROMISED device lacks compromisedAt');
        }
        const activeCount = await DeviceCredentialModel.countDocuments({
          deviceId,
          status: 'ACTIVE',
        }).session(session);
        if (activeCount > 0) {
          throw inconsistent('COMPROMISED device still holds an ACTIVE credential');
        }
        const priorCredRev = await DeviceRevocationModel.findOne({
          targetType: 'CREDENTIAL',
          deviceId,
          reason: 'SECURITY_COMPROMISE',
          revokedAt: device.compromisedAt,
        })
          .session(session)
          .lean<DeviceRevocation & { _id: Types.ObjectId }>();

        return {
          operation: 'DEVICE_COMPROMISE',
          deviceId: String(deviceId),
          vehicleId: String(vehicleId),
          compromisedAt: device.compromisedAt.toISOString(),
          credentialRevocationId: priorCredRev ? String(priorCredRev._id) : null,
          revokedCredentialId: priorCredRev?.credentialId
            ? String(priorCredRev.credentialId)
            : null,
          created: false,
        };
      }

      // PENDING or ACTIVE -> COMPROMISED
      const activeCredentials = await DeviceCredentialModel.find({
        deviceId,
        status: 'ACTIVE',
      })
        .limit(2)
        .session(session);
      if (activeCredentials.length > 1) {
        throw inconsistent('Device holds multiple ACTIVE credentials');
      }
      const active = activeCredentials[0] ?? null;

      let credentialRevocationId: Types.ObjectId | null = null;
      let revokedCredentialId: Types.ObjectId | null = null;

      if (active) {
        credentialRevocationId = new Types.ObjectId();
        revokedCredentialId = active._id;
        await DeviceRevocationModel.create(
          [
            {
              _id: credentialRevocationId,
              targetType: 'CREDENTIAL',
              deviceId,
              credentialId: active._id,
              fingerprint: active.fingerprint,
              vehicleId: device.vehicleId,
              reason: 'SECURITY_COMPROMISE',
              actor: revocationActorRecord(actor),
              requestId: input.principal.requestId,
              revokedAt: now,
            },
          ],
          { session },
        );
        const credUpdated = await DeviceCredentialModel.updateOne(
          { _id: active._id, deviceId, status: 'ACTIVE' },
          { $set: { status: 'REVOKED', revokedAt: now, revocationId: credentialRevocationId } },
          { session },
        );
        if (credUpdated.modifiedCount !== 1) throw inconsistent();
      }

      const deviceUpdated = await DeviceModel.updateOne(
        {
          _id: deviceId,
          vehicleId,
          status: { $in: ['PENDING', 'ACTIVE'] },
          compromisedAt: null,
          compromisedByUserId: null,
          revokedAt: null,
          revocationId: null,
        },
        {
          $set: {
            status: 'COMPROMISED',
            compromisedAt: now,
            compromisedByUserId: actorUserId,
          },
        },
        { session },
      );
      if (deviceUpdated.modifiedCount !== 1) throw inconsistent();

      await Promise.all([
        DeviceLinkChallengeModel.updateMany(
          { deviceId, usedAt: null },
          { $set: { usedAt: now } },
          { session },
        ),
        DeviceRotationChallengeModel.updateMany(
          { deviceId, usedAt: null },
          { $set: { usedAt: now } },
          { session },
        ),
        invalidateDeviceCapabilityEvidenceInSession(
          { deviceId, reason: 'DEVICE_COMPROMISED' },
          session,
          now,
        ),
      ]);

      return {
        operation: 'DEVICE_COMPROMISE',
        deviceId: String(deviceId),
        vehicleId: String(vehicleId),
        compromisedAt: now.toISOString(),
        credentialRevocationId: credentialRevocationId ? String(credentialRevocationId) : null,
        revokedCredentialId: revokedCredentialId ? String(revokedCredentialId) : null,
        created: true,
      };
    },
    options,
  );
}

export interface ListInternalDeviceRevocationsInput {
  deviceId: string;
  vehicleId: string;
  limit: number;
  afterRevokedAt?: string;
  afterId?: string;
}

/**
 * Keyset revocation history read ordered by `(revokedAt DESC, _id DESC)` inside one snapshot
 * transaction backed by `device_revocation_device_history_cursor_idx`.
 */
export async function listInternalDeviceRevocations(
  input: ListInternalDeviceRevocationsInput,
): Promise<{ revocations: InternalDeviceRevocationRecord[]; hasMore: boolean }> {
  const deviceId = parseObjectId(input.deviceId, 'DEVICE_NOT_FOUND');
  const vehicleId = parseObjectId(input.vehicleId, 'DEVICE_NOT_FOUND');
  const limit = Math.min(Math.max(Math.trunc(input.limit), 1), 100);

  const filter: Record<string, unknown> = { deviceId };
  if (input.afterRevokedAt !== undefined && input.afterId !== undefined) {
    const afterDate = new Date(input.afterRevokedAt);
    const afterObjectId = parseObjectId(input.afterId, 'DEVICE_NOT_FOUND');
    filter.$or = [
      { revokedAt: { $lt: afterDate } },
      { revokedAt: afterDate, _id: { $lt: afterObjectId } },
    ];
  }

  return runInDeviceTransaction(async (session) => {
    const device = await DeviceModel.findById(deviceId)
      .select({ _id: 1, vehicleId: 1 })
      .session(session)
      .lean<{ _id: Types.ObjectId; vehicleId: Types.ObjectId | null }>();
    if (!device || !device.vehicleId?.equals(vehicleId)) {
      throw new DeviceServiceError('DEVICE_NOT_FOUND', 'Device not found');
    }

    const rows = await DeviceRevocationModel.find(filter)
      .sort({ revokedAt: -1, _id: -1 })
      .limit(limit + 1)
      .session(session)
      .lean<Array<DeviceRevocation & { _id: Types.ObjectId }>>();

    const hasMore = rows.length > limit;
    const pageRows = rows.slice(0, limit);

    const revocations = pageRows.map((row) => {
      const candidate: InternalDeviceRevocationRecord = {
        revocationId: String(row._id),
        targetType: row.targetType,
        deviceId: String(row.deviceId),
        vehicleId: row.vehicleId ? String(row.vehicleId) : null,
        credentialId: row.credentialId ? String(row.credentialId) : null,
        fingerprint: row.fingerprint ?? null,
        reason: row.reason,
        actorType: row.actor.type,
        actorUserId: row.actor.userId ? String(row.actor.userId) : null,
        actorService: row.actor.service ?? null,
        requestId: row.requestId ?? null,
        revokedAt: row.revokedAt.toISOString(),
        createdAt: row.createdAt.toISOString(),
      };
      const parsed = internalDeviceRevocationRecordSchema.safeParse(candidate);
      if (!parsed.success) {
        throw inconsistent('Persisted revocation record failed canonical output validation');
      }
      return parsed.data;
    });

    return { revocations, hasMore };
  });
}
