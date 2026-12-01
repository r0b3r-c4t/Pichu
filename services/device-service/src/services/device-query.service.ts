import { Types, type ClientSession } from 'mongoose';
import {
  DEVICE_ADMINISTRATIVE_REVOCATION_REASONS,
  DEVICE_METADATA_FIELDS,
  internalDeviceRecordSchema,
  type DeviceAdministrativeRevocationReason,
  type DeviceCredentialEffectiveStatus,
  type DeviceMetadata,
  type InternalDeviceRecord,
} from '@pichu/contracts';
import { runInDeviceTransaction } from '../database/transaction.js';
import {
  DeviceCredentialModel,
  isCredentialUsable,
  type DeviceCredential,
} from '../models/device-credential.model.js';
import { DeviceRevocationModel, type DeviceRevocation } from '../models/device-revocation.model.js';
import {
  DEVICE_STATUSES,
  DeviceModel,
  type Device,
  type DeviceStatus,
} from '../models/device.model.js';
import { DeviceServiceError, resolveAttemptNow, type DeviceClockOptions } from './device-errors.js';

const OBJECT_ID_PATTERN = /^[a-f0-9]{24}$/;

export type PersistedDeviceDoc = Omit<
  Device,
  'metadata' | 'requestedByMembershipId' | 'compromisedAt' | 'compromisedByUserId'
> & {
  _id: Types.ObjectId;
  requestedByMembershipId?: Types.ObjectId | null;
  compromisedAt?: Date | null;
  compromisedByUserId?: Types.ObjectId | null;
  metadata?: Partial<Record<keyof DeviceMetadata, string | null>> | null;
};

export type PersistedCredentialDoc = DeviceCredential & { _id: Types.ObjectId };
export type PersistedRevocationDoc = DeviceRevocation & { _id: Types.ObjectId };

function inconsistent(detail: string): DeviceServiceError {
  return new DeviceServiceError('INCONSISTENT_DEVICE_STATE', detail);
}

/** Normalizes persisted metadata, backfilling `null` on historical documents lacking `metadata`. */
export function normalizePersistedMetadata(
  raw: PersistedDeviceDoc['metadata'] | undefined,
): DeviceMetadata {
  const result: Record<string, string | null> = {};
  for (const field of DEVICE_METADATA_FIELDS) {
    const value = raw?.[field];
    result[field] = typeof value === 'string' ? value : null;
  }
  return result as DeviceMetadata;
}

function isKnownAdministrativeRevocationReason(
  value: unknown,
): value is DeviceAdministrativeRevocationReason {
  return (
    typeof value === 'string' &&
    (DEVICE_ADMINISTRATIVE_REVOCATION_REASONS as readonly string[]).includes(value)
  );
}

function compareRevokedCredentialsDeterministically(
  left: PersistedCredentialDoc,
  right: PersistedCredentialDoc,
): number {
  const leftRevoked = left.revokedAt ? left.revokedAt.getTime() : 0;
  const rightRevoked = right.revokedAt ? right.revokedAt.getTime() : 0;
  if (rightRevoked !== leftRevoked) return rightRevoked - leftRevoked;

  const leftActivated = left.activatedAt.getTime();
  const rightActivated = right.activatedAt.getTime();
  if (rightActivated !== leftActivated) return rightActivated - leftActivated;

  return String(right._id).localeCompare(String(left._id));
}

/**
 * Deterministically selects the single credential represented in `deviceDetailSchema` and validates
 * structural invariants across Device, DeviceCredential[], and DeviceRevocation. Any corrupted or
 * contradictory state fails closed (`INCONSISTENT_DEVICE_STATE`).
 */
export function assembleInternalDeviceRecord(
  device: PersistedDeviceDoc,
  credentials: readonly PersistedCredentialDoc[],
  deviceRevocation: PersistedRevocationDoc | null,
  now: Date,
  allDeviceRevocations?: readonly PersistedRevocationDoc[],
): InternalDeviceRecord {
  if (!(DEVICE_STATUSES as readonly string[]).includes(device.status)) {
    throw inconsistent('Unknown device status');
  }
  if (!device.vehicleId) {
    throw inconsistent('Device lacks vehicleId');
  }
  if (!(device.createdAt instanceof Date) || !(device.updatedAt instanceof Date)) {
    throw inconsistent('Device lacks valid timestamps');
  }

  const compromisedAt = device.compromisedAt ?? null;
  const compromisedByUserId = device.compromisedByUserId ?? null;

  if (device.status === 'PENDING') {
    if (
      device.linkedByUserId !== null ||
      device.linkedAt !== null ||
      compromisedAt !== null ||
      compromisedByUserId !== null ||
      device.revokedAt !== null ||
      device.revocationId !== null ||
      deviceRevocation !== null
    ) {
      throw inconsistent('PENDING device carries link, compromise or revocation state');
    }
  } else if (device.status === 'ACTIVE') {
    if (
      device.linkedByUserId === null ||
      compromisedAt !== null ||
      compromisedByUserId !== null ||
      device.revokedAt !== null ||
      device.revocationId !== null ||
      deviceRevocation !== null
    ) {
      throw inconsistent('ACTIVE device lacks link actor or carries compromise/revocation state');
    }
  } else if (device.status === 'COMPROMISED') {
    if (
      !(compromisedAt instanceof Date) ||
      Number.isNaN(compromisedAt.getTime()) ||
      device.revokedAt !== null ||
      device.revocationId !== null ||
      deviceRevocation !== null
    ) {
      throw inconsistent('COMPROMISED device lacks compromisedAt or carries terminal revocation');
    }
  } else if (device.status === 'REVOKED') {
    if (
      device.revokedAt === null ||
      device.revocationId === null ||
      !deviceRevocation ||
      !deviceRevocation._id.equals(device.revocationId) ||
      deviceRevocation.targetType !== 'DEVICE' ||
      !deviceRevocation.deviceId.equals(device._id) ||
      !isKnownAdministrativeRevocationReason(deviceRevocation.reason) ||
      (compromisedByUserId !== null && !(compromisedAt instanceof Date))
    ) {
      throw inconsistent('REVOKED device lacks coherent DeviceRevocation record');
    }
  }

  if (credentials.length === 0) {
    throw inconsistent('Device has no credentials');
  }

  const seenRevocationIds = new Set<string>();
  const credIds = new Set(credentials.map((cred) => String(cred._id)));
  const activeCredIds = new Set(
    credentials.filter((cred) => cred.status === 'ACTIVE').map((cred) => String(cred._id)),
  );
  const revocationById =
    allDeviceRevocations !== undefined
      ? new Map(allDeviceRevocations.map((rev) => [String(rev._id), rev]))
      : null;

  if (allDeviceRevocations !== undefined) {
    let deviceTargetCount = 0;
    const seenCredentialRevTargets = new Set<string>();
    for (const rev of allDeviceRevocations) {
      if (!rev.deviceId.equals(device._id)) {
        throw inconsistent('Revocation record references a different deviceId');
      }
      if (rev.targetType === 'DEVICE') {
        deviceTargetCount += 1;
        if (
          rev.credentialId !== null ||
          device.status !== 'REVOKED' ||
          device.revocationId === null ||
          !device.revocationId.equals(rev._id)
        ) {
          throw inconsistent('DEVICE revocation record is orphaned or mismatched');
        }
      } else if (rev.targetType === 'CREDENTIAL') {
        if (rev.credentialId === null) {
          throw inconsistent('CREDENTIAL revocation record lacks credentialId');
        }
        const targetKey = String(rev.credentialId);
        if (
          seenCredentialRevTargets.has(targetKey) ||
          !credIds.has(targetKey) ||
          activeCredIds.has(targetKey)
        ) {
          throw inconsistent(
            'CREDENTIAL revocation record is duplicated, orphaned, or targets an ACTIVE credential',
          );
        }
        seenCredentialRevTargets.add(targetKey);
      } else {
        throw inconsistent('Unknown revocation targetType');
      }
    }
    if (deviceTargetCount > 1) {
      throw inconsistent('Multiple DEVICE revocation records found for device');
    }
  }

  for (const cred of credentials) {
    if (!cred.deviceId.equals(device._id) || cred.algorithm !== 'Ed25519') {
      throw inconsistent('Credential invariant mismatch');
    }
    if (cred.status === 'ACTIVE' && (cred.revokedAt !== null || cred.revocationId !== null)) {
      throw inconsistent('ACTIVE credential carries revocation fields');
    }
    if (cred.status === 'REVOKED' && (cred.revokedAt === null || cred.revocationId === null)) {
      throw inconsistent('REVOKED credential lacks revocation fields');
    }
    if (cred.revocationId !== null) {
      const revKey = String(cred.revocationId);
      if (seenRevocationIds.has(revKey)) {
        throw inconsistent('Multiple credentials share the same revocationId');
      }
      seenRevocationIds.add(revKey);

      if (revocationById !== null) {
        const linkedRev = revocationById.get(revKey);
        if (!linkedRev || !linkedRev.deviceId.equals(device._id)) {
          throw inconsistent('REVOKED credential references missing or foreign revocation record');
        }
        if (linkedRev.targetType === 'CREDENTIAL') {
          if (linkedRev.credentialId === null || !linkedRev.credentialId.equals(cred._id)) {
            throw inconsistent('REVOKED credential references mismatched credentialId');
          }
        } else if (linkedRev.targetType === 'DEVICE') {
          if (
            linkedRev.credentialId !== null ||
            device.status !== 'REVOKED' ||
            device.revocationId === null ||
            !device.revocationId.equals(linkedRev._id)
          ) {
            throw inconsistent('REVOKED credential references unlinked DEVICE revocation');
          }
        } else {
          throw inconsistent('REVOKED credential references unknown revocation targetType');
        }
      }
    }
  }

  const activeCredentials = credentials.filter((cred) => cred.status === 'ACTIVE');
  if (activeCredentials.length > 1) {
    throw inconsistent('Device has multiple ACTIVE credentials');
  }
  if (
    (device.status === 'COMPROMISED' || device.status === 'REVOKED') &&
    activeCredentials.length > 0
  ) {
    throw inconsistent(`${device.status} device still holds an ACTIVE credential`);
  }

  let selected: PersistedCredentialDoc;
  if (activeCredentials.length === 1) {
    selected = activeCredentials[0]!;
  } else {
    const revokedCredentials = [...credentials].sort(compareRevokedCredentialsDeterministically);
    if (device.status === 'REVOKED' && device.revocationId) {
      const revokedWithDevice = revokedCredentials.find(
        (cred) => cred.revocationId !== null && cred.revocationId.equals(device.revocationId!),
      );
      selected = revokedWithDevice ?? revokedCredentials[0]!;
    } else {
      selected = revokedCredentials[0]!;
    }
  }

  const usable = isCredentialUsable(selected, now);
  let effectiveCredStatus: DeviceCredentialEffectiveStatus;
  if (selected.status === 'REVOKED') {
    effectiveCredStatus = 'REVOKED';
  } else if (selected.expiresAt !== null && selected.expiresAt.getTime() <= now.getTime()) {
    effectiveCredStatus = 'EXPIRED';
  } else {
    effectiveCredStatus = 'ACTIVE';
  }

  const operational = device.status === 'ACTIVE' && usable;
  const revokedByUserId =
    deviceRevocation?.actor.type === 'USER' && deviceRevocation.actor.userId
      ? String(deviceRevocation.actor.userId)
      : null;

  const candidate: InternalDeviceRecord = {
    deviceId: String(device._id),
    vehicleId: String(device.vehicleId),
    identifier: device.identifier,
    status: device.status,
    operational,
    credential: {
      credentialId: String(selected._id),
      keyId: selected.keyId,
      algorithm: 'Ed25519',
      fingerprint: selected.fingerprint,
      status: effectiveCredStatus,
      usable,
      activatedAt: selected.activatedAt.toISOString(),
      expiresAt: selected.expiresAt ? selected.expiresAt.toISOString() : null,
      revokedAt: selected.revokedAt ? selected.revokedAt.toISOString() : null,
    },
    connectivity: {
      lastSeenAt: device.lastSeenAt ? device.lastSeenAt.toISOString() : null,
    },
    metadata: normalizePersistedMetadata(device.metadata),
    createdAt: device.createdAt.toISOString(),
    updatedAt: device.updatedAt.toISOString(),
    linkedAt: device.linkedAt ? device.linkedAt.toISOString() : null,
    compromisedAt: compromisedAt ? compromisedAt.toISOString() : null,
    revokedAt: device.revokedAt ? device.revokedAt.toISOString() : null,
    revocationReason:
      device.status === 'REVOKED' && deviceRevocation
        ? (deviceRevocation.reason as DeviceAdministrativeRevocationReason)
        : null,
    requestedByUserId: device.requestedByUserId ? String(device.requestedByUserId) : null,
    requestedByMembershipId: device.requestedByMembershipId
      ? String(device.requestedByMembershipId)
      : null,
    compromisedByUserId: compromisedByUserId ? String(compromisedByUserId) : null,
    revokedByUserId,
  };

  const parsed = internalDeviceRecordSchema.safeParse(candidate);
  if (!parsed.success) {
    throw inconsistent('Persisted device failed canonical output validation');
  }
  return parsed.data;
}

export async function loadInternalDeviceInSession(
  deviceId: Types.ObjectId,
  session: ClientSession,
  now: Date,
): Promise<InternalDeviceRecord | null> {
  const device = await DeviceModel.findById(deviceId).session(session).lean<PersistedDeviceDoc>();
  if (!device) return null;
  const [credentials, revocations] = await Promise.all([
    DeviceCredentialModel.find({ deviceId }).session(session).lean<PersistedCredentialDoc[]>(),
    DeviceRevocationModel.find({ deviceId }).session(session).lean<PersistedRevocationDoc[]>(),
  ]);
  const deviceRevocation = revocations.find((rev) => rev.targetType === 'DEVICE') ?? null;
  return assembleInternalDeviceRecord(device, credentials, deviceRevocation, now, revocations);
}

export async function getInternalDeviceById(
  deviceId: string,
  options: DeviceClockOptions = {},
): Promise<InternalDeviceRecord | null> {
  if (!OBJECT_ID_PATTERN.test(deviceId)) return null;
  const id = new Types.ObjectId(deviceId);
  return runInDeviceTransaction((session) => {
    const now = resolveAttemptNow(options);
    return loadInternalDeviceInSession(id, session, now);
  });
}

export interface ListInternalVehicleDevicesInput {
  vehicleId: string;
  limit: number;
  status?: DeviceStatus;
  afterCreatedAt?: string;
  afterId?: string;
}

/**
 * Keyset batch read ordered by `(createdAt ASC, _id ASC)` inside one snapshot transaction.
 * Performs exactly 3 bounded collection reads regardless of `limit` (zero N+1).
 */
export async function listInternalVehicleDevices(
  input: ListInternalVehicleDevicesInput,
  options: DeviceClockOptions = {},
): Promise<{ devices: InternalDeviceRecord[]; hasMore: boolean }> {
  if (!OBJECT_ID_PATTERN.test(input.vehicleId)) {
    return { devices: [], hasMore: false };
  }
  const vehicleId = new Types.ObjectId(input.vehicleId);
  const limit = Math.min(Math.max(Math.trunc(input.limit), 1), 100);

  const filter: Record<string, unknown> = { vehicleId };
  if (input.status !== undefined) {
    filter.status = input.status;
  }
  if (input.afterCreatedAt !== undefined && input.afterId !== undefined) {
    const afterDate = new Date(input.afterCreatedAt);
    const afterObjectId = new Types.ObjectId(input.afterId);
    filter.$or = [
      { createdAt: { $gt: afterDate } },
      { createdAt: afterDate, _id: { $gt: afterObjectId } },
    ];
  }

  return runInDeviceTransaction(async (session) => {
    const now = resolveAttemptNow(options);
    const rows = await DeviceModel.find(filter)
      .sort({ createdAt: 1, _id: 1 })
      .limit(limit + 1)
      .session(session)
      .lean<PersistedDeviceDoc[]>();

    const hasMore = rows.length > limit;
    const pageRows = rows.slice(0, limit);
    if (pageRows.length === 0) {
      return { devices: [], hasMore: false };
    }

    const ids = pageRows.map((row) => row._id);
    const [allCredentials, allRevocations] = await Promise.all([
      DeviceCredentialModel.find({ deviceId: { $in: ids } })
        .session(session)
        .lean<PersistedCredentialDoc[]>(),
      DeviceRevocationModel.find({ deviceId: { $in: ids } })
        .session(session)
        .lean<PersistedRevocationDoc[]>(),
    ]);

    const credsByDevice = new Map<string, PersistedCredentialDoc[]>();
    for (const cred of allCredentials) {
      const key = String(cred.deviceId);
      const list = credsByDevice.get(key);
      if (list) list.push(cred);
      else credsByDevice.set(key, [cred]);
    }
    const revsByDevice = new Map<string, PersistedRevocationDoc[]>();
    for (const rev of allRevocations) {
      const key = String(rev.deviceId);
      const list = revsByDevice.get(key);
      if (list) list.push(rev);
      else revsByDevice.set(key, [rev]);
    }

    const devices = pageRows.map((row) => {
      const key = String(row._id);
      const deviceRevs = revsByDevice.get(key) ?? [];
      const deviceRev = deviceRevs.find((rev) => rev.targetType === 'DEVICE') ?? null;
      return assembleInternalDeviceRecord(
        row,
        credsByDevice.get(key) ?? [],
        deviceRev,
        now,
        deviceRevs,
      );
    });
    return { devices, hasMore };
  });
}
