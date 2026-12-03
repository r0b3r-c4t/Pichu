import { createHash, randomBytes } from 'node:crypto';
import { Types, type ClientSession } from 'mongoose';
import {
  DEVICE_CAPABILITIES_PROTOCOL_VERSION,
  DEVICE_CAPABILITY_CHALLENGE_TTL_MS,
  DEVICE_CAPABILITY_EVIDENCE_ASSURANCE,
  DEVICE_CAPABILITY_EVIDENCE_VALIDITY_MS,
  DEVICE_CAPABILITY_LIMITS,
  deviceCapabilitiesRecordSchema,
  deviceCapabilityListSchema,
  deviceCapabilityManifestReceiptSchema,
  deviceCapabilityManifestSchema,
  type DeviceCapabilitiesRecord,
  type DeviceCapabilityChallenge,
  type DeviceCapabilityEvidence,
  type DeviceCapabilityManifestReceipt,
  type DeviceCapabilityManifestRecord as DeviceCapabilityManifestView,
  type InternalDeviceCapabilitiesBatchItem,
  type InternalDeviceRecord,
} from '@pichu/contracts';
import type { InternalPrincipal } from '@pichu/internal-auth-adapters/types';
import { runInDeviceTransaction } from '../database/transaction.js';
import { DeviceCapabilityChallengeModel } from '../models/device-capability-challenge.model.js';
import {
  DeviceCapabilityManifestModel,
  type DeviceCapabilityManifestRecord,
} from '../models/device-capability-manifest.model.js';
import { DeviceCredentialModel, isCredentialUsable } from '../models/device-credential.model.js';
import { DeviceRevocationModel } from '../models/device-revocation.model.js';
import { DeviceModel } from '../models/device.model.js';
import {
  buildDeviceCapabilityAttestationMessage,
  buildDeviceCapabilityManifestLines,
  CANONICAL_CHALLENGE_NONCE_PATTERN,
  DeviceCapabilityManifestError,
  verifyDeviceSignature,
} from '../security/device-public-key.js';
import { DeviceServiceError, resolveAttemptNow, type DeviceClockOptions } from './device-errors.js';
import {
  computeCanonicalIdempotencyRequestHash,
  executeIdempotentDeviceMutationWithState,
  type IdempotentMutationResultWithState,
} from './device-idempotency.service.js';
import {
  assembleInternalDeviceRecord,
  loadInternalDeviceInSession,
  type PersistedCredentialDoc,
  type PersistedDeviceDoc,
  type PersistedRevocationDoc,
} from './device-query.service.js';

const OBJECT_ID_PATTERN = /^[a-f0-9]{24}$/;
const CANONICAL_SIGNATURE_PATTERN = /^[A-Za-z0-9_-]{85}[AQgw]$/;

type PersistedManifestDoc = DeviceCapabilityManifestRecord & { _id: Types.ObjectId };

function sha256Hex(value: string | Buffer): string {
  return createHash('sha256').update(value).digest('hex');
}

function parseObjectId(
  value: string,
  code: 'DEVICE_NOT_FOUND' | 'INVALID_CHALLENGE' | 'ACTOR_MISMATCH' | 'CREDENTIAL_UNAVAILABLE',
): Types.ObjectId {
  if (!OBJECT_ID_PATTERN.test(value)) {
    throw new DeviceServiceError(code, 'Invalid identifier');
  }
  return new Types.ObjectId(value);
}

function inconsistent(detail: string): DeviceServiceError {
  return new DeviceServiceError('INCONSISTENT_DEVICE_STATE', detail);
}

interface AttestableDevice {
  readonly deviceId: Types.ObjectId;
  readonly vehicleId: Types.ObjectId;
}

async function requireAttestableDevice(
  target: AttestableDevice,
  session: ClientSession,
): Promise<void> {
  const device = await DeviceModel.findById(target.deviceId).session(session);
  if (!device || !device.vehicleId?.equals(target.vehicleId)) {
    throw new DeviceServiceError('DEVICE_NOT_FOUND', 'Device not found');
  }
  if (device.status === 'REVOKED' || device.revokedAt !== null || device.revocationId !== null) {
    throw new DeviceServiceError('DEVICE_REVOKED', 'Revoked devices cannot attest capabilities');
  }
  if (device.status === 'COMPROMISED' || device.compromisedAt !== null) {
    throw new DeviceServiceError(
      'DEVICE_COMPROMISED',
      'Compromised devices cannot attest capabilities',
    );
  }
  if (device.status !== 'ACTIVE' || !device.linkedByUserId) {
    throw new DeviceServiceError(
      'DEVICE_NOT_ATTESTABLE',
      'Only linked ACTIVE devices can attest capabilities',
    );
  }
}

/** Write barrier on the parent Device so lifecycle transitions conflict with attestation. */
async function writeDeviceBarrier(target: AttestableDevice, session: ClientSession): Promise<void> {
  const barrier = await DeviceModel.updateOne(
    {
      _id: target.deviceId,
      vehicleId: target.vehicleId,
      status: 'ACTIVE',
      compromisedAt: null,
      compromisedByUserId: null,
      revokedAt: null,
      revocationId: null,
    },
    { $currentDate: { updatedAt: true } },
    { session, timestamps: false },
  );
  if (barrier.matchedCount !== 1) {
    throw new DeviceServiceError(
      'DEVICE_NOT_ATTESTABLE',
      'Device state changed during capability attestation',
    );
  }
}

/** Write barrier on the signing credential so credential revocation/rotation conflicts too. */
async function writeCredentialBarrier(
  deviceId: Types.ObjectId,
  credentialId: Types.ObjectId,
  session: ClientSession,
): Promise<void> {
  const barrier = await DeviceCredentialModel.updateOne(
    { _id: credentialId, deviceId, status: 'ACTIVE', revokedAt: null, revocationId: null },
    { $currentDate: { updatedAt: true } },
    { session, timestamps: false },
  );
  if (barrier.matchedCount !== 1) {
    throw new DeviceServiceError(
      'CREDENTIAL_UNAVAILABLE',
      'Signing credential changed during capability attestation',
    );
  }
}

async function nextManifestSequence(
  deviceId: Types.ObjectId,
  session: ClientSession,
): Promise<number> {
  const latest = await DeviceCapabilityManifestModel.findOne({ deviceId })
    .sort({ manifestSequence: -1 })
    .select({ manifestSequence: 1 })
    .session(session)
    .lean<{ manifestSequence: number }>();
  const next = (latest?.manifestSequence ?? 0) + 1;
  if (!Number.isSafeInteger(next)) {
    throw new DeviceServiceError('INVALID_MANIFEST_SEQUENCE', 'Manifest sequence exhausted');
  }
  return next;
}

/**
 * Issues a single-use `pichu-device-capabilities-v1` challenge bound to a linked ACTIVE device,
 * its single usable credential (`expectedCredentialId`), the canonical OWNER actor/membership and
 * the exact next `manifestSequence` determined by the server. Earlier pending capability
 * challenges of the device are invalidated in the same transaction.
 */
export async function createDeviceCapabilityChallenge(
  input: {
    deviceId: string;
    vehicleId: string;
    actorUserId: string;
    actorMembershipId: string;
    expectedCredentialId: string;
  },
  options: DeviceClockOptions = {},
): Promise<DeviceCapabilityChallenge> {
  const deviceId = parseObjectId(input.deviceId, 'DEVICE_NOT_FOUND');
  const vehicleId = parseObjectId(input.vehicleId, 'DEVICE_NOT_FOUND');
  const actorUserId = parseObjectId(input.actorUserId, 'ACTOR_MISMATCH');
  const actorMembershipId = parseObjectId(input.actorMembershipId, 'ACTOR_MISMATCH');
  const expectedCredentialId = parseObjectId(input.expectedCredentialId, 'CREDENTIAL_UNAVAILABLE');

  return runInDeviceTransaction(async (session) => {
    const now = resolveAttemptNow(options);
    const target = { deviceId, vehicleId };
    await requireAttestableDevice(target, session);

    const activeCredentials = await DeviceCredentialModel.find({ deviceId, status: 'ACTIVE' })
      .limit(2)
      .session(session);
    if (activeCredentials.length > 1) throw inconsistent('Device has multiple ACTIVE credentials');
    const credential = activeCredentials[0];
    if (
      !credential ||
      !isCredentialUsable(credential, now) ||
      !credential._id.equals(expectedCredentialId)
    ) {
      throw new DeviceServiceError(
        'CREDENTIAL_UNAVAILABLE',
        'Current device credential is not usable for capability attestation',
      );
    }

    await writeDeviceBarrier(target, session);
    const manifestSequence = await nextManifestSequence(deviceId, session);

    await DeviceCapabilityChallengeModel.updateMany(
      { deviceId, usedAt: null },
      { $set: { usedAt: now } },
      { session },
    );

    const challenge = randomBytes(32).toString('base64url');
    const expiresAt = new Date(now.getTime() + DEVICE_CAPABILITY_CHALLENGE_TTL_MS);
    const [created] = await DeviceCapabilityChallengeModel.create(
      [
        {
          challengeHash: sha256Hex(challenge),
          deviceId,
          vehicleId,
          actorUserId,
          actorMembershipId,
          credentialId: credential._id,
          credentialFingerprint: credential.fingerprint,
          manifestSequence,
          expiresAt,
        },
      ],
      { session },
    );

    return {
      protocol: DEVICE_CAPABILITIES_PROTOCOL_VERSION,
      challengeId: String(created!._id),
      deviceId: String(deviceId),
      vehicleId: String(vehicleId),
      actorUserId: String(actorUserId),
      actorMembershipId: String(actorMembershipId),
      credentialId: String(credential._id),
      credentialFingerprint: credential.fingerprint,
      manifestSequence,
      challenge,
      expiresAt: expiresAt.toISOString(),
    };
  });
}

function toManifestView(doc: PersistedManifestDoc): DeviceCapabilityManifestView {
  const capabilities = deviceCapabilityListSchema.safeParse(doc.capabilities);
  if (!capabilities.success) throw inconsistent('Persisted capability list failed validation');
  return {
    manifestId: String(doc._id),
    manifestSequence: doc.manifestSequence,
    protocolVersion: doc.protocolVersion,
    firmwareVersion: doc.firmwareVersion,
    capabilities: capabilities.data,
    credentialId: String(doc.credentialId),
    credentialFingerprint: doc.credentialFingerprint,
    verifiedAt: doc.verifiedAt.toISOString(),
    expiresAt: doc.expiresAt.toISOString(),
  };
}

/**
 * Evaluates live capability evidence from the latest manifest (highest sequence) and the unique
 * CURRENT manifest. Re-checks device lifecycle, binding, the current credential, signer identity,
 * manifest status and logical expiry on every read; contradictory state fails closed.
 */
export function assembleDeviceCapabilitiesRecord(
  device: InternalDeviceRecord,
  latest: PersistedManifestDoc | null,
  current: PersistedManifestDoc | null,
  now: Date,
): DeviceCapabilitiesRecord {
  if (current !== null && (latest === null || !current._id.equals(latest._id))) {
    throw inconsistent('CURRENT capability manifest is not the latest manifest');
  }
  for (const doc of [latest, current]) {
    if (
      doc !== null &&
      (String(doc.deviceId) !== device.deviceId || String(doc.vehicleId) !== device.vehicleId)
    ) {
      throw inconsistent('Capability manifest bound to a different device or vehicle');
    }
  }

  const base = {
    assurance: DEVICE_CAPABILITY_EVIDENCE_ASSURANCE,
    evaluatedAt: now.toISOString(),
  } as const;
  let evidence: DeviceCapabilityEvidence;
  if (latest === null) {
    evidence = {
      ...base,
      status: 'UNATTESTED',
      operational: false,
      manifest: null,
      invalidationReason: null,
      invalidatedAt: null,
    };
  } else if (latest.status === 'INVALIDATED') {
    if (!(latest.invalidatedAt instanceof Date) || latest.invalidationReason === null) {
      throw inconsistent('INVALIDATED capability manifest lacks invalidation audit');
    }
    evidence = {
      ...base,
      status: 'INVALIDATED',
      operational: false,
      manifest: toManifestView(latest),
      invalidationReason: latest.invalidationReason,
      invalidatedAt: latest.invalidatedAt.toISOString(),
    };
  } else if (latest.status === 'CURRENT') {
    if (
      device.status !== 'ACTIVE' ||
      device.credential.credentialId !== String(latest.credentialId) ||
      device.credential.fingerprint !== latest.credentialFingerprint
    ) {
      throw inconsistent('CURRENT capability manifest not backed by the current credential');
    }
    const usable = device.operational && device.credential.usable;
    const expired = now.getTime() >= latest.expiresAt.getTime();
    const status = !usable ? 'UNVERIFIABLE' : expired ? 'EXPIRED' : 'VERIFIED';
    evidence = {
      ...base,
      status,
      operational: status === 'VERIFIED',
      manifest: toManifestView(latest),
      invalidationReason: null,
      invalidatedAt: null,
    };
  } else {
    throw inconsistent('Latest capability manifest is SUPERSEDED');
  }

  const parsed = deviceCapabilitiesRecordSchema.safeParse({
    deviceId: device.deviceId,
    vehicleId: device.vehicleId,
    deviceStatus: device.status,
    deviceOperational: device.operational,
    credential: {
      credentialId: device.credential.credentialId,
      fingerprint: device.credential.fingerprint,
      status: device.credential.status,
      usable: device.credential.usable,
    },
    evidence,
  });
  if (!parsed.success) throw inconsistent('Capability record failed canonical output validation');
  return parsed.data;
}

export async function loadCapabilitiesForDeviceInSession(
  device: InternalDeviceRecord,
  session: ClientSession,
  now: Date,
): Promise<DeviceCapabilitiesRecord> {
  const deviceId = new Types.ObjectId(device.deviceId);
  const [latest, current] = await Promise.all([
    DeviceCapabilityManifestModel.findOne({ deviceId })
      .sort({ manifestSequence: -1 })
      .session(session)
      .lean<PersistedManifestDoc>(),
    DeviceCapabilityManifestModel.find({ deviceId, status: 'CURRENT' })
      .limit(2)
      .session(session)
      .lean<PersistedManifestDoc[]>(),
  ]);
  if (current.length > 1) throw inconsistent('Device has multiple CURRENT capability manifests');
  return assembleDeviceCapabilitiesRecord(device, latest ?? null, current[0] ?? null, now);
}

export interface ConfirmDeviceCapabilityManifestOptions extends DeviceClockOptions {
  /** Test-only fault injection after superseding the previous manifest and before inserting. */
  readonly afterSupersededInTransaction?: (session: ClientSession) => Promise<void> | void;
}

/**
 * Confirms a signed `pichu-device-capabilities-v1` manifest idempotently in one `snapshot`
 * transaction: verifies challenge, actor, credential, exact sequence and Ed25519 signature,
 * consumes the challenge, supersedes the previous CURRENT manifest, inserts the new CURRENT one
 * and persists the immutable receipt. Never touches `lastSeenAt` or connectivity fields.
 */
export async function confirmDeviceCapabilityManifest(
  input: {
    principal: InternalPrincipal;
    deviceId: string;
    vehicleId: string;
    actorUserId: string;
    actorMembershipId: string;
    challengeId: string;
    challenge: string;
    manifest: unknown;
    signature: string;
  },
  options: ConfirmDeviceCapabilityManifestOptions = {},
): Promise<
  IdempotentMutationResultWithState<DeviceCapabilityManifestReceipt, DeviceCapabilitiesRecord>
> {
  const deviceId = parseObjectId(input.deviceId, 'DEVICE_NOT_FOUND');
  const vehicleId = parseObjectId(input.vehicleId, 'DEVICE_NOT_FOUND');
  const actorUserId = parseObjectId(input.actorUserId, 'ACTOR_MISMATCH');
  const actorMembershipId = parseObjectId(input.actorMembershipId, 'ACTOR_MISMATCH');
  const challengeId = parseObjectId(input.challengeId, 'INVALID_CHALLENGE');
  if (!CANONICAL_CHALLENGE_NONCE_PATTERN.test(input.challenge)) {
    throw new DeviceServiceError('INVALID_CHALLENGE', 'Invalid capability challenge nonce');
  }
  if (!CANONICAL_SIGNATURE_PATTERN.test(input.signature)) {
    throw new DeviceServiceError('INVALID_PROOF', 'Invalid capability signature format');
  }
  let manifestLines: string[];
  try {
    manifestLines = buildDeviceCapabilityManifestLines(input.manifest);
  } catch (error) {
    if (error instanceof DeviceCapabilityManifestError) {
      throw new DeviceServiceError('INVALID_CAPABILITY_MANIFEST', 'Invalid capability manifest');
    }
    throw error;
  }
  const manifest = deviceCapabilityManifestSchema.parse(input.manifest);

  const requestHash = computeCanonicalIdempotencyRequestHash({
    operationId: 'deviceCapabilityManifestConfirm',
    vehicleId: String(vehicleId),
    deviceId: String(deviceId),
    actorUserId: String(actorUserId),
    actorMembershipId: String(actorMembershipId),
    challengeId: String(challengeId),
    challenge: input.challenge,
    manifestLines,
    signature: input.signature,
  });

  return executeIdempotentDeviceMutationWithState(
    {
      principal: input.principal,
      operationId: 'deviceCapabilityManifestConfirm',
      actorUserId,
      actorMembershipId,
      vehicleId,
      deviceId,
      targetCredentialId: null,
      requestHash,
      receiptSchema: deviceCapabilityManifestReceiptSchema,
    },
    async (session, now) => {
      const target = { deviceId, vehicleId };
      await requireAttestableDevice(target, session);

      const challengeDoc = await DeviceCapabilityChallengeModel.findOne({
        _id: challengeId,
        deviceId,
        vehicleId,
        challengeHash: sha256Hex(input.challenge),
        usedAt: null,
        expiresAt: { $gt: now },
      }).session(session);
      if (!challengeDoc) {
        throw new DeviceServiceError(
          'INVALID_CHALLENGE',
          'Capability challenge is invalid, expired or already used',
        );
      }
      if (
        !challengeDoc.actorUserId.equals(actorUserId) ||
        !challengeDoc.actorMembershipId.equals(actorMembershipId)
      ) {
        throw new DeviceServiceError('ACTOR_MISMATCH', 'Capability challenge actor mismatch');
      }

      const activeCredentials = await DeviceCredentialModel.find({ deviceId, status: 'ACTIVE' })
        .select('+publicKey')
        .limit(2)
        .session(session);
      if (activeCredentials.length > 1) {
        throw inconsistent('Device has multiple ACTIVE credentials');
      }
      const credential = activeCredentials[0];
      if (
        !credential ||
        !isCredentialUsable(credential, now) ||
        !credential._id.equals(challengeDoc.credentialId) ||
        credential.fingerprint !== challengeDoc.credentialFingerprint
      ) {
        throw new DeviceServiceError(
          'CREDENTIAL_UNAVAILABLE',
          'Challenge credential is no longer the usable current credential',
        );
      }

      const expectedSequence = await nextManifestSequence(deviceId, session);
      if (
        manifest.manifestSequence !== challengeDoc.manifestSequence ||
        challengeDoc.manifestSequence !== expectedSequence
      ) {
        throw new DeviceServiceError(
          'INVALID_MANIFEST_SEQUENCE',
          'manifestSequence does not match the server-assigned sequence',
        );
      }

      let message: Buffer;
      try {
        message = buildDeviceCapabilityAttestationMessage({
          deviceId: String(challengeDoc.deviceId),
          vehicleId: String(challengeDoc.vehicleId),
          actorUserId: String(challengeDoc.actorUserId),
          actorMembershipId: String(challengeDoc.actorMembershipId),
          credentialId: String(challengeDoc.credentialId),
          credentialFingerprint: challengeDoc.credentialFingerprint,
          challengeId: String(challengeDoc._id),
          challenge: input.challenge,
          manifest,
        });
      } catch (error) {
        if (error instanceof DeviceCapabilityManifestError) {
          throw new DeviceServiceError(
            'INVALID_CAPABILITY_MANIFEST',
            'Invalid capability manifest',
          );
        }
        throw error;
      }
      if (!verifyDeviceSignature(credential.publicKey, message, input.signature)) {
        throw new DeviceServiceError('INVALID_PROOF', 'Invalid capability attestation signature');
      }

      const consumed = await DeviceCapabilityChallengeModel.updateOne(
        { _id: challengeDoc._id, usedAt: null, expiresAt: { $gt: now } },
        { $set: { usedAt: now } },
        { session },
      );
      if (consumed.modifiedCount !== 1) {
        throw new DeviceServiceError('INVALID_CHALLENGE', 'Capability challenge already consumed');
      }
      await DeviceCapabilityChallengeModel.updateMany(
        { deviceId, usedAt: null },
        { $set: { usedAt: now } },
        { session },
      );

      await writeDeviceBarrier(target, session);
      await writeCredentialBarrier(deviceId, credential._id, session);

      const manifestId = new Types.ObjectId();
      const currentManifests = await DeviceCapabilityManifestModel.find({
        deviceId,
        status: 'CURRENT',
      })
        .limit(2)
        .session(session)
        .lean<PersistedManifestDoc[]>();
      if (currentManifests.length > 1) {
        throw inconsistent('Device has multiple CURRENT capability manifests');
      }
      const previous = currentManifests[0] ?? null;
      if (previous) {
        if (previous.manifestSequence !== expectedSequence - 1) {
          throw inconsistent('CURRENT capability manifest is not the latest manifest');
        }
        const superseded = await DeviceCapabilityManifestModel.updateOne(
          { _id: previous._id, deviceId, status: 'CURRENT' },
          {
            $set: {
              status: 'SUPERSEDED',
              supersededAt: now,
              supersededByManifestId: manifestId,
            },
          },
          { session },
        );
        if (superseded.modifiedCount !== 1) {
          throw inconsistent('Previous capability manifest could not be superseded atomically');
        }
      }

      await options.afterSupersededInTransaction?.(session);

      const expiresAt = new Date(now.getTime() + DEVICE_CAPABILITY_EVIDENCE_VALIDITY_MS);
      await DeviceCapabilityManifestModel.create(
        [
          {
            _id: manifestId,
            deviceId,
            vehicleId,
            credentialId: credential._id,
            credentialFingerprint: credential.fingerprint,
            challengeId: challengeDoc._id,
            actorUserId,
            actorMembershipId,
            manifestSequence: manifest.manifestSequence,
            protocolVersion: manifest.protocolVersion,
            firmwareVersion: manifest.firmwareVersion,
            capabilities: manifest.capabilities,
            signedMessageHash: `sha256:${sha256Hex(message)}`,
            verifiedAt: now,
            expiresAt,
            status: 'CURRENT',
            supersededAt: null,
            supersededByManifestId: null,
            invalidatedAt: null,
            invalidationReason: null,
          },
        ],
        { session },
      );

      return {
        operation: 'CAPABILITY_MANIFEST_ATTESTATION',
        deviceId: String(deviceId),
        vehicleId: String(vehicleId),
        manifestId: String(manifestId),
        challengeId: String(challengeDoc._id),
        manifestSequence: manifest.manifestSequence,
        protocolVersion: manifest.protocolVersion,
        firmwareVersion: manifest.firmwareVersion,
        capabilities: manifest.capabilities,
        credentialId: String(credential._id),
        credentialFingerprint: credential.fingerprint,
        supersededManifestId: previous ? String(previous._id) : null,
        verifiedAt: now.toISOString(),
        expiresAt: expiresAt.toISOString(),
      };
    },
    (session, now, currentDevice) =>
      loadCapabilitiesForDeviceInSession(currentDevice, session, now),
    options,
  );
}

/** Live capability evidence for one device bound to `vehicleId`; `null` hides foreign devices. */
export async function getDeviceCapabilities(
  input: { vehicleId: string; deviceId: string },
  options: DeviceClockOptions = {},
): Promise<DeviceCapabilitiesRecord | null> {
  if (!OBJECT_ID_PATTERN.test(input.vehicleId) || !OBJECT_ID_PATTERN.test(input.deviceId)) {
    return null;
  }
  const deviceId = new Types.ObjectId(input.deviceId);
  return runInDeviceTransaction(async (session) => {
    const now = resolveAttemptNow(options);
    const device = await loadInternalDeviceInSession(deviceId, session, now);
    if (!device || device.vehicleId !== input.vehicleId) return null;
    return loadCapabilitiesForDeviceInSession(device, session, now);
  });
}

function groupByDevice<T extends { deviceId: Types.ObjectId }>(
  rows: readonly T[],
): Map<string, T[]> {
  const grouped = new Map<string, T[]>();
  for (const row of rows) {
    const key = String(row.deviceId);
    const list = grouped.get(key);
    if (list) list.push(row);
    else grouped.set(key, [row]);
  }
  return grouped;
}

/**
 * Bounded batch read in one snapshot transaction with a fixed number of collection reads
 * (no N+1). Returns exactly one entry per requested id in request order; devices bound to other
 * vehicles are indistinguishable from missing ones (`found: false`).
 */
export async function getDeviceCapabilitiesBatch(
  input: { vehicleId: string; deviceIds: readonly string[] },
  options: DeviceClockOptions = {},
): Promise<InternalDeviceCapabilitiesBatchItem[]> {
  if (
    !OBJECT_ID_PATTERN.test(input.vehicleId) ||
    input.deviceIds.length < 1 ||
    input.deviceIds.length > DEVICE_CAPABILITY_LIMITS.batchDevices ||
    new Set(input.deviceIds).size !== input.deviceIds.length ||
    input.deviceIds.some((id) => !OBJECT_ID_PATTERN.test(id))
  ) {
    throw new TypeError('Invalid capability batch request');
  }
  const vehicleId = new Types.ObjectId(input.vehicleId);
  const ids = input.deviceIds.map((id) => new Types.ObjectId(id));

  return runInDeviceTransaction(async (session) => {
    const now = resolveAttemptNow(options);
    const devices = await DeviceModel.find({ _id: { $in: ids }, vehicleId })
      .session(session)
      .lean<PersistedDeviceDoc[]>();
    const foundIds = devices.map((device) => device._id);
    const [credentials, revocations, latestRows, currentRows] =
      foundIds.length === 0
        ? [[], [], [], []]
        : await Promise.all([
            DeviceCredentialModel.find({ deviceId: { $in: foundIds } })
              .session(session)
              .lean<PersistedCredentialDoc[]>(),
            DeviceRevocationModel.find({ deviceId: { $in: foundIds } })
              .session(session)
              .lean<PersistedRevocationDoc[]>(),
            DeviceCapabilityManifestModel.aggregate<{ latest: PersistedManifestDoc }>([
              { $match: { deviceId: { $in: foundIds } } },
              { $sort: { deviceId: 1, manifestSequence: -1 } },
              { $group: { _id: '$deviceId', latest: { $first: '$$ROOT' } } },
            ]).session(session),
            DeviceCapabilityManifestModel.find({ deviceId: { $in: foundIds }, status: 'CURRENT' })
              .session(session)
              .lean<PersistedManifestDoc[]>(),
          ]);

    const credentialsByDevice = groupByDevice(credentials);
    const revocationsByDevice = groupByDevice(revocations);
    const latestByDevice = groupByDevice(latestRows.map((row) => row.latest));
    const currentByDevice = groupByDevice(currentRows);
    const recordsById = new Map<string, DeviceCapabilitiesRecord>();
    for (const device of devices) {
      const key = String(device._id);
      const deviceRevocations = revocationsByDevice.get(key) ?? [];
      const record = assembleInternalDeviceRecord(
        device,
        credentialsByDevice.get(key) ?? [],
        deviceRevocations.find((rev) => rev.targetType === 'DEVICE') ?? null,
        now,
        deviceRevocations,
      );
      const current = currentByDevice.get(key) ?? [];
      if (current.length > 1) {
        throw inconsistent('Device has multiple CURRENT capability manifests');
      }
      recordsById.set(
        key,
        assembleDeviceCapabilitiesRecord(
          record,
          latestByDevice.get(key)?.[0] ?? null,
          current[0] ?? null,
          now,
        ),
      );
    }

    return input.deviceIds.map((deviceId): InternalDeviceCapabilitiesBatchItem => {
      const data = recordsById.get(deviceId);
      return data ? { deviceId, found: true, data } : { deviceId, found: false };
    });
  });
}
