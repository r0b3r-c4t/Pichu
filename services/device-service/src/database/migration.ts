import { Types } from 'mongoose';
import {
  assertCriticalDeviceIndexes,
  CAPABILITY_CRITICAL_INDEXES,
  DEVICE_CAPABILITIES_MIGRATION_ID,
  DEVICE_CAPABILITY_MODELS,
  DEVICE_DOMAIN_MODELS,
  DEVICE_FOUNDATION_MIGRATION_ID,
  DEVICE_MIGRATION_COLLECTION,
  findCriticalDeviceIndexIssues,
  isDeviceCapabilitiesMigrationRecorded,
  isDeviceFoundationMigrationRecorded,
  listCollectionIndexes,
  matchesExactly,
  type MongoDb,
} from './bootstrap.js';
import { DeviceCapabilityChallengeModel } from '../models/device-capability-challenge.model.js';
import { DeviceCapabilityManifestModel } from '../models/device-capability-manifest.model.js';
import { DeviceCredentialModel } from '../models/device-credential.model.js';
import { DeviceRevocationModel } from '../models/device-revocation.model.js';
import { DEVICE_STATUSES, DeviceModel } from '../models/device.model.js';
import { parseDevicePublicKey } from '../security/device-public-key.js';
import { generateDeviceKeyId } from '../services/device-registration.service.js';
import { duplicateKeyIndexName, isDuplicateKeyError } from '../services/device-errors.js';

/**
 * Raw legacy view of a device. `publicKey`/`algorithm` are pre-TKT-014 paths that the Mongoose
 * schema no longer declares; they are read here only to migrate them into DeviceCredential.
 */
interface RawDevice {
  _id: Types.ObjectId;
  status?: unknown;
  vehicleId?: Types.ObjectId | null;
  publicKey?: unknown;
  requestedByUserId?: Types.ObjectId | null;
  linkedByUserId?: Types.ObjectId | null;
  linkedAt?: Date | null;
  compromisedAt?: Date | null;
  compromisedByUserId?: Types.ObjectId | null;
  revokedAt?: Date | null;
  revocationId?: Types.ObjectId | null;
  createdAt?: unknown;
}

interface RawCredential {
  _id: Types.ObjectId;
  deviceId: Types.ObjectId;
  fingerprint: string;
  status: string;
  revokedAt?: Date | null;
  revocationId?: Types.ObjectId | null;
}

interface RawRevocation {
  _id: Types.ObjectId;
  targetType: string;
  deviceId: Types.ObjectId;
  credentialId?: Types.ObjectId | null;
  revokedAt?: Date | null;
}

interface PlannedCredential {
  deviceId: Types.ObjectId;
  publicKeyPem: string;
  fingerprint: string;
  status: 'ACTIVE' | 'REVOKED';
  activatedAt: Date;
  revokedAt: Date | null;
  revocationId: Types.ObjectId | null;
}

/** Contains identifiers and counts only; never key material. */
export interface DeviceMigrationReport {
  totalDevices: number;
  legacyDevicesPendingCredential: string[];
  legacyDevicesAlreadyMigrated: string[];
  suspectedPrivateKeyDeviceIds: string[];
  invalidLegacyKeyDeviceIds: string[];
  duplicateLegacyFingerprintDeviceIds: string[];
  legacyFingerprintConflictDeviceIds: string[];
  partiallyMigratedMismatchDeviceIds: string[];
  orphanCredentialIds: string[];
  devicesWithoutCredentialIds: string[];
  inconsistentStateDeviceIds: string[];
  inconsistentRevocationIds: string[];
  legacyDevicesMissingCreatedAtIds: string[];
  /** Non-blocking: history that cannot be reconstructed and is left null, never invented. */
  insufficientLinkHistoryDeviceIds: string[];
  missingOrInvalidIndexIssues: string[];
  migrationRecorded: boolean;
  canMigrateSafely: boolean;
  blockingReasons: string[];
}

export class DeviceMigrationBlockedError extends Error {
  constructor(
    message: string,
    readonly report: DeviceMigrationReport,
  ) {
    super(message);
    this.name = 'DeviceMigrationBlockedError';
  }
}

const KNOWN_STATUSES = new Set<unknown>(DEVICE_STATUSES);

async function analyze(db: MongoDb): Promise<{
  report: DeviceMigrationReport;
  plan: PlannedCredential[];
}> {
  const [devices, credentials, revocations, indexIssues, migrationRecorded] = await Promise.all([
    db
      .collection<RawDevice>(DeviceModel.collection.name)
      .find(
        {},
        {
          projection: {
            _id: 1,
            status: 1,
            vehicleId: 1,
            publicKey: 1,
            requestedByUserId: 1,
            linkedByUserId: 1,
            linkedAt: 1,
            compromisedAt: 1,
            compromisedByUserId: 1,
            revokedAt: 1,
            revocationId: 1,
            createdAt: 1,
          },
        },
      )
      .toArray(),
    db
      .collection<RawCredential>(DeviceCredentialModel.collection.name)
      .find(
        {},
        {
          projection: {
            _id: 1,
            deviceId: 1,
            fingerprint: 1,
            status: 1,
            revokedAt: 1,
            revocationId: 1,
          },
        },
      )
      .toArray(),
    db
      .collection<RawRevocation>(DeviceRevocationModel.collection.name)
      .find(
        {},
        { projection: { _id: 1, targetType: 1, deviceId: 1, credentialId: 1, revokedAt: 1 } },
      )
      .toArray(),
    findCriticalDeviceIndexIssues(db),
    isDeviceFoundationMigrationRecorded(db),
  ]);

  const report: DeviceMigrationReport = {
    totalDevices: devices.length,
    legacyDevicesPendingCredential: [],
    legacyDevicesAlreadyMigrated: [],
    suspectedPrivateKeyDeviceIds: [],
    invalidLegacyKeyDeviceIds: [],
    duplicateLegacyFingerprintDeviceIds: [],
    legacyFingerprintConflictDeviceIds: [],
    partiallyMigratedMismatchDeviceIds: [],
    orphanCredentialIds: [],
    devicesWithoutCredentialIds: [],
    inconsistentStateDeviceIds: [],
    inconsistentRevocationIds: [],
    legacyDevicesMissingCreatedAtIds: [],
    insufficientLinkHistoryDeviceIds: [],
    missingOrInvalidIndexIssues: indexIssues,
    migrationRecorded,
    canMigrateSafely: false,
    blockingReasons: [],
  };

  const deviceById = new Map(devices.map((device) => [String(device._id), device]));
  const deviceIds = new Set(deviceById.keys());
  const credentialById = new Map(
    credentials.map((credential) => [String(credential._id), credential]),
  );
  const revocationById = new Map(
    revocations.map((revocation) => [String(revocation._id), revocation]),
  );

  const credentialsByDevice = new Map<string, RawCredential[]>();
  const credentialOwnerByFingerprint = new Map<string, string>();
  const credentialOwnersByRevocationId = new Map<string, Set<string>>();
  const inconsistentDeviceSet = new Set<string>();
  const inconsistentRevocationSet = new Set<string>();

  for (const credential of credentials) {
    const owner = String(credential.deviceId);
    if (!deviceIds.has(owner)) report.orphanCredentialIds.push(String(credential._id));
    credentialsByDevice.set(owner, [...(credentialsByDevice.get(owner) ?? []), credential]);
    credentialOwnerByFingerprint.set(credential.fingerprint, owner);
    if (credential.revocationId instanceof Types.ObjectId) {
      const revKey = String(credential.revocationId);
      const set = credentialOwnersByRevocationId.get(revKey) ?? new Set<string>();
      set.add(`${owner}:${String(credential._id)}`);
      credentialOwnersByRevocationId.set(revKey, set);
    }
  }

  for (const [revKey, entries] of credentialOwnersByRevocationId.entries()) {
    if (entries.size > 1) {
      inconsistentRevocationSet.add(revKey);
      for (const entry of entries) {
        const ownerId = entry.split(':')[0]!;
        if (deviceIds.has(ownerId)) inconsistentDeviceSet.add(ownerId);
      }
    }
  }

  const deviceRevocationByDevice = new Map<string, RawRevocation>();
  const seenDeviceRevocationTargets = new Set<string>();
  const seenCredentialRevocationTargets = new Set<string>();

  for (const revocation of revocations) {
    const revId = String(revocation._id);
    const revDeviceId =
      revocation.deviceId instanceof Types.ObjectId ? String(revocation.deviceId) : '';
    const ownerDevice = deviceById.get(revDeviceId);
    if (!ownerDevice || !(revocation.revokedAt instanceof Date)) {
      inconsistentRevocationSet.add(revId);
      if (ownerDevice) inconsistentDeviceSet.add(revDeviceId);
      continue;
    }

    if (revocation.targetType === 'DEVICE') {
      if (
        (revocation.credentialId !== undefined && revocation.credentialId !== null) ||
        seenDeviceRevocationTargets.has(revDeviceId) ||
        ownerDevice.status !== 'REVOKED' ||
        !(ownerDevice.revocationId instanceof Types.ObjectId) ||
        !ownerDevice.revocationId.equals(revocation._id)
      ) {
        inconsistentRevocationSet.add(revId);
        inconsistentDeviceSet.add(revDeviceId);
      } else {
        seenDeviceRevocationTargets.add(revDeviceId);
        deviceRevocationByDevice.set(revDeviceId, revocation);
      }
    } else if (revocation.targetType === 'CREDENTIAL') {
      if (!(revocation.credentialId instanceof Types.ObjectId)) {
        inconsistentRevocationSet.add(revId);
        inconsistentDeviceSet.add(revDeviceId);
        continue;
      }
      const credKey = String(revocation.credentialId);
      const targetCred = credentialById.get(credKey);
      if (
        seenCredentialRevocationTargets.has(credKey) ||
        !targetCred ||
        !targetCred.deviceId.equals(revocation.deviceId) ||
        targetCred.status !== 'REVOKED' ||
        !(targetCred.revocationId instanceof Types.ObjectId) ||
        !targetCred.revocationId.equals(revocation._id)
      ) {
        inconsistentRevocationSet.add(revId);
        inconsistentDeviceSet.add(revDeviceId);
        if (targetCred && deviceIds.has(String(targetCred.deviceId))) {
          inconsistentDeviceSet.add(String(targetCred.deviceId));
        }
      } else {
        seenCredentialRevocationTargets.add(credKey);
      }
    } else {
      inconsistentRevocationSet.add(revId);
      inconsistentDeviceSet.add(revDeviceId);
    }
  }

  for (const credential of credentials) {
    const ownerId = String(credential.deviceId);
    const ownerDevice = deviceById.get(ownerId);
    const hasRevokedAt = credential.revokedAt !== undefined && credential.revokedAt !== null;
    const hasRevocationId =
      credential.revocationId !== undefined && credential.revocationId !== null;

    if (credential.status === 'ACTIVE') {
      if (hasRevokedAt || hasRevocationId) {
        if (ownerDevice) inconsistentDeviceSet.add(ownerId);
        if (credential.revocationId instanceof Types.ObjectId) {
          inconsistentRevocationSet.add(String(credential.revocationId));
        }
      }
      continue;
    }

    if (credential.status !== 'REVOKED') {
      if (ownerDevice) inconsistentDeviceSet.add(ownerId);
      continue;
    }

    if (
      !(credential.revokedAt instanceof Date) ||
      !(credential.revocationId instanceof Types.ObjectId)
    ) {
      if (ownerDevice) inconsistentDeviceSet.add(ownerId);
      continue;
    }

    const linkedRev = revocationById.get(String(credential.revocationId));
    if (
      !linkedRev ||
      !(linkedRev.deviceId instanceof Types.ObjectId) ||
      !linkedRev.deviceId.equals(credential.deviceId)
    ) {
      if (ownerDevice) inconsistentDeviceSet.add(ownerId);
      inconsistentRevocationSet.add(String(credential.revocationId));
      continue;
    }

    if (linkedRev.targetType === 'CREDENTIAL') {
      if (
        !(linkedRev.credentialId instanceof Types.ObjectId) ||
        !linkedRev.credentialId.equals(credential._id)
      ) {
        if (ownerDevice) inconsistentDeviceSet.add(ownerId);
        inconsistentRevocationSet.add(String(credential.revocationId));
      }
    } else if (linkedRev.targetType === 'DEVICE') {
      if (
        (linkedRev.credentialId !== undefined && linkedRev.credentialId !== null) ||
        !ownerDevice ||
        ownerDevice.status !== 'REVOKED' ||
        !(ownerDevice.revocationId instanceof Types.ObjectId) ||
        !ownerDevice.revocationId.equals(linkedRev._id)
      ) {
        if (ownerDevice) inconsistentDeviceSet.add(ownerId);
        inconsistentRevocationSet.add(String(credential.revocationId));
      }
    } else {
      if (ownerDevice) inconsistentDeviceSet.add(ownerId);
      inconsistentRevocationSet.add(String(credential.revocationId));
    }
  }

  const candidates: PlannedCredential[] = [];
  const legacyFingerprintOwners = new Map<string, string[]>();
  for (const device of devices) {
    const id = String(device._id);
    const owned = credentialsByDevice.get(id) ?? [];
    const activeCount = owned.filter((credential) => credential.status === 'ACTIVE').length;
    const revocation = deviceRevocationByDevice.get(id);
    const revokedWithEvidence =
      device.status === 'REVOKED' &&
      !!revocation &&
      !!device.revocationId &&
      revocation._id.equals(device.revocationId) &&
      device.revokedAt instanceof Date;

    const hasCompromiseFields = device.compromisedAt !== undefined && device.compromisedAt !== null;
    const hasCompromiseActor =
      device.compromisedByUserId !== undefined && device.compromisedByUserId !== null;

    const inconsistent =
      !KNOWN_STATUSES.has(device.status) ||
      activeCount > 1 ||
      inconsistentDeviceSet.has(id) ||
      (device.status === 'PENDING' &&
        (!device.vehicleId || hasCompromiseFields || hasCompromiseActor)) ||
      (device.status === 'ACTIVE' &&
        (!device.vehicleId ||
          !device.linkedByUserId ||
          hasCompromiseFields ||
          hasCompromiseActor)) ||
      (device.status === 'COMPROMISED' &&
        (!device.vehicleId ||
          !(device.compromisedAt instanceof Date) ||
          activeCount > 0 ||
          !!device.revokedAt ||
          !!device.revocationId ||
          !!revocation)) ||
      (device.status === 'REVOKED' &&
        (!revokedWithEvidence ||
          activeCount > 0 ||
          (hasCompromiseActor && !(device.compromisedAt instanceof Date))));
    if (inconsistent) inconsistentDeviceSet.add(id);
    if (
      (device.status === 'PENDING' && !device.requestedByUserId) ||
      (device.status === 'ACTIVE' && !(device.linkedAt instanceof Date))
    ) {
      report.insufficientLinkHistoryDeviceIds.push(id);
    }

    if (typeof device.publicKey !== 'string') {
      if (device.publicKey !== undefined && device.publicKey !== null) {
        report.invalidLegacyKeyDeviceIds.push(id);
      } else if (owned.length === 0) {
        report.devicesWithoutCredentialIds.push(id);
      }
      continue;
    }
    if (/PRIVATE KEY/i.test(device.publicKey)) {
      report.suspectedPrivateKeyDeviceIds.push(id);
      continue;
    }
    let key: ReturnType<typeof parseDevicePublicKey>;
    try {
      key = parseDevicePublicKey(device.publicKey);
    } catch {
      report.invalidLegacyKeyDeviceIds.push(id);
      continue;
    }
    if (owned.some((credential) => credential.fingerprint === key.fingerprint)) {
      report.legacyDevicesAlreadyMigrated.push(id);
      continue;
    }
    if (owned.length > 0) {
      report.partiallyMigratedMismatchDeviceIds.push(id);
      continue;
    }
    const otherOwner = credentialOwnerByFingerprint.get(key.fingerprint);
    if (otherOwner !== undefined && otherOwner !== id) {
      report.legacyFingerprintConflictDeviceIds.push(id);
      continue;
    }
    if (!(device.createdAt instanceof Date)) {
      report.legacyDevicesMissingCreatedAtIds.push(id);
      continue;
    }
    if (inconsistent) continue;
    legacyFingerprintOwners.set(key.fingerprint, [
      ...(legacyFingerprintOwners.get(key.fingerprint) ?? []),
      id,
    ]);
    candidates.push({
      deviceId: device._id,
      publicKeyPem: key.publicKeyPem,
      fingerprint: key.fingerprint,
      status: device.status === 'REVOKED' ? 'REVOKED' : 'ACTIVE',
      activatedAt: device.createdAt,
      revokedAt: device.status === 'REVOKED' ? (device.revokedAt ?? null) : null,
      revocationId: device.status === 'REVOKED' ? (device.revocationId ?? null) : null,
    });
  }

  const plan: PlannedCredential[] = [];
  for (const candidate of candidates) {
    const owners = legacyFingerprintOwners.get(candidate.fingerprint) ?? [];
    if (owners.length > 1) {
      report.duplicateLegacyFingerprintDeviceIds.push(String(candidate.deviceId));
    } else {
      plan.push(candidate);
      report.legacyDevicesPendingCredential.push(String(candidate.deviceId));
    }
  }

  report.inconsistentStateDeviceIds = [...inconsistentDeviceSet];
  report.inconsistentRevocationIds = [...inconsistentRevocationSet];

  const blocking: Array<[string[], string]> = [
    [report.suspectedPrivateKeyDeviceIds, 'legacy device(s) store suspected private key material'],
    [report.invalidLegacyKeyDeviceIds, 'legacy device(s) with an invalid public key'],
    [report.duplicateLegacyFingerprintDeviceIds, 'legacy device(s) sharing a public key'],
    [
      report.legacyFingerprintConflictDeviceIds,
      'legacy device(s) whose key belongs to another device credential',
    ],
    [
      report.partiallyMigratedMismatchDeviceIds,
      'device(s) whose credential does not match the legacy key',
    ],
    [report.orphanCredentialIds, 'orphan credential(s) without a device'],
    [report.devicesWithoutCredentialIds, 'device(s) without any credential or legacy key'],
    [report.inconsistentStateDeviceIds, 'device(s) with inconsistent state or revocation evidence'],
    [
      report.inconsistentRevocationIds,
      'revocation reference(s) or record(s) that are missing, duplicated, orphaned, or mismatched',
    ],
    [
      report.legacyDevicesMissingCreatedAtIds,
      'legacy device(s) without createdAt; activation dates cannot be invented',
    ],
  ];
  for (const [ids, label] of blocking) {
    if (ids.length > 0) report.blockingReasons.push(`Found ${ids.length} ${label}`);
  }
  report.canMigrateSafely = report.blockingReasons.length === 0;
  return { report, plan };
}

/** Read-only preflight. Never mutates documents or indexes and never prints key material. */
export async function inspectDeviceMigrationPreflight(db: MongoDb): Promise<DeviceMigrationReport> {
  return (await analyze(db)).report;
}

export async function ensureDeclaredDeviceIndexesOnDb(
  db: MongoDb,
  models: ReadonlyArray<(typeof DEVICE_DOMAIN_MODELS)[number]> = DEVICE_DOMAIN_MODELS,
): Promise<void> {
  for (const model of models) {
    const collectionName = model.collection.name;
    try {
      await db.createCollection(collectionName);
    } catch (error) {
      if (!(error instanceof Error) || !/already exists|NamespaceExists/i.test(error.message)) {
        throw error;
      }
    }
    for (const [fields, indexOptions] of model.schema.indexes()) {
      await db.collection(collectionName).createIndex(fields as Record<string, 1 | -1>, {
        ...(typeof indexOptions.name === 'string' ? { name: indexOptions.name } : {}),
        ...(indexOptions.unique === true ? { unique: true } : {}),
        ...(indexOptions.partialFilterExpression
          ? { partialFilterExpression: indexOptions.partialFilterExpression }
          : {}),
        ...(typeof indexOptions.expireAfterSeconds === 'number'
          ? { expireAfterSeconds: indexOptions.expireAfterSeconds }
          : {}),
      });
    }
  }
}

async function insertPlannedCredential(
  db: MongoDb,
  planned: PlannedCredential,
  now: Date,
  generateKeyId: () => string,
): Promise<void> {
  const collection = db.collection(DeviceCredentialModel.collection.name);
  for (let attempt = 1; ; attempt += 1) {
    try {
      // $setOnInsert only: an existing credential is never overwritten or resurrected.
      await collection.updateOne(
        { fingerprint: planned.fingerprint },
        {
          $setOnInsert: {
            deviceId: planned.deviceId,
            keyId: generateKeyId(),
            algorithm: 'Ed25519',
            publicKey: planned.publicKeyPem,
            fingerprint: planned.fingerprint,
            status: planned.status,
            activatedAt: planned.activatedAt,
            expiresAt: null,
            revokedAt: planned.revokedAt,
            revocationId: planned.revocationId,
            createdAt: now,
            updatedAt: now,
          },
        },
        { upsert: true },
      );
      return;
    } catch (error) {
      if (
        isDuplicateKeyError(error) &&
        duplicateKeyIndexName(error) === 'device_credential_key_id_unique' &&
        attempt < 3
      ) {
        continue;
      }
      throw error;
    }
  }
}

async function recordMigration(db: MongoDb, now: Date): Promise<void> {
  await db
    .collection<{ _id: string }>(DEVICE_MIGRATION_COLLECTION)
    .updateOne(
      { _id: DEVICE_FOUNDATION_MIGRATION_ID },
      { $setOnInsert: { completedAt: now, version: 1 } },
      { upsert: true },
    );
}

/**
 * Explicit, idempotent Device schema & credential migration:
 * 1. Aborts without mutations when the preflight finds anything not verifiably resolvable.
 * 2. Creates missing collections and declared indexes (never drops or syncs indexes).
 * 3. Creates one credential per legacy key with $setOnInsert without touching historical documents.
 * 4. Postflight: re-inspects, asserts all critical indexes and records the migration marker.
 */
export async function applyDeviceFoundationMigration(
  db: MongoDb,
  options: {
    now?: Date;
    log?: (message: string) => void;
    generateKeyId?: () => string;
    onStep?: (step: string) => Promise<void> | void;
  } = {},
): Promise<DeviceMigrationReport> {
  const now = options.now ?? new Date();
  const log = options.log ?? (() => undefined);
  const { report, plan } = await analyze(db);
  if (!report.canMigrateSafely) {
    throw new DeviceMigrationBlockedError(
      `Device migration aborted: ${report.blockingReasons.join('; ')}`,
      report,
    );
  }

  await ensureDeclaredDeviceIndexesOnDb(db);
  await options.onStep?.('after_indexes');

  if (plan.length > 0) log(`Creating ${plan.length} credential(s) from legacy device keys`);
  for (const planned of plan) {
    await insertPlannedCredential(db, planned, now, options.generateKeyId ?? generateDeviceKeyId);
    await options.onStep?.('after_credential');
  }

  const postflight = await inspectDeviceMigrationPostflight(db, { requireMarker: false });
  await recordMigration(db, now);
  await applyDeviceCapabilitiesMigration(db, { now, log });
  return { ...postflight, migrationRecorded: true };
}

/**
 * Explicit read-only postflight verification: re-runs structural analysis and asserts every
 * critical index (including TKT-017 partial/keyset/TTL indexes and destructive-TTL prohibition)
 * without mutating any document. Throws fail-closed if any requirement is not satisfied.
 */
export async function inspectDeviceMigrationPostflight(
  db: MongoDb,
  options: { requireMarker?: boolean } = {},
): Promise<DeviceMigrationReport> {
  const requireMarker = options.requireMarker ?? true;
  const postflight = (await analyze(db)).report;
  if (
    !postflight.canMigrateSafely ||
    postflight.legacyDevicesPendingCredential.length > 0 ||
    (requireMarker && !postflight.migrationRecorded)
  ) {
    throw new DeviceMigrationBlockedError('Device migration postflight failed', postflight);
  }
  await assertCriticalDeviceIndexes(db);
  return postflight;
}

/**
 * Non-production bootstrap helper: records the marker only when there is nothing to migrate.
 * Legacy data always requires the explicit migration.
 */
export async function recordDeviceMigrationIfNothingToMigrate(db: MongoDb): Promise<boolean> {
  const { report, plan } = await analyze(db);
  if (!report.migrationRecorded) {
    if (!report.canMigrateSafely || plan.length > 0) return false;
    await assertCriticalDeviceIndexes(db);
    await recordMigration(db, new Date());
  }
  const capabilities = await analyzeCapabilities(db);
  if (capabilities.capabilitiesMigrationRecorded) return true;
  if (!capabilities.canMigrateSafely || capabilities.missingIndexIssues.length > 0) return false;
  await assertCriticalDeviceIndexes(db);
  await recordCapabilitiesMigration(db, new Date());
  return true;
}

/** Contains counts and index issues only; never manifests, challenges or key material. */
export interface DeviceCapabilitiesMigrationReport {
  foundationMigrationRecorded: boolean;
  capabilitiesMigrationRecorded: boolean;
  capabilityManifestCount: number;
  capabilityChallengeCount: number;
  /** Informational: ACTIVE devices stay UNATTESTED; capabilities are never invented. */
  activeDevicesWithoutManifest: number;
  missingIndexIssues: string[];
  conflictingIndexIssues: string[];
  canMigrateSafely: boolean;
  blockingReasons: string[];
}

export class DeviceCapabilitiesMigrationBlockedError extends Error {
  constructor(
    message: string,
    readonly report: DeviceCapabilitiesMigrationReport,
  ) {
    super(message);
    this.name = 'DeviceCapabilitiesMigrationBlockedError';
  }
}

async function analyzeCapabilities(db: MongoDb): Promise<DeviceCapabilitiesMigrationReport> {
  const manifests = db.collection(DeviceCapabilityManifestModel.collection.name);
  const [
    foundationMigrationRecorded,
    capabilitiesMigrationRecorded,
    capabilityManifestCount,
    capabilityChallengeCount,
    attestedDeviceIds,
    activeDeviceIds,
  ] = await Promise.all([
    isDeviceFoundationMigrationRecorded(db),
    isDeviceCapabilitiesMigrationRecorded(db),
    manifests.countDocuments({}),
    db.collection(DeviceCapabilityChallengeModel.collection.name).countDocuments({}),
    manifests.distinct('deviceId'),
    db.collection(DeviceModel.collection.name).distinct('_id', { status: 'ACTIVE' }),
  ]);
  const attested = new Set(attestedDeviceIds.map(String));

  const missingIndexIssues: string[] = [];
  const conflictingIndexIssues: string[] = [];
  for (const { collection, indexes } of CAPABILITY_CRITICAL_INDEXES) {
    const actual = await listCollectionIndexes(db, collection);
    for (const expected of indexes) {
      if (!actual.some((index) => matchesExactly(index, expected))) {
        missingIndexIssues.push(`Missing or invalid index ${collection}.${expected.name}`);
      }
    }
    for (const index of actual) {
      if (index.name === '_id_') continue;
      if (!indexes.some((expected) => matchesExactly(index, expected))) {
        conflictingIndexIssues.push(
          `Unexpected or mismatched index ${collection}.${index.name ?? '<unnamed>'}`,
        );
      }
    }
  }

  const blockingReasons: string[] = [];
  if (!foundationMigrationRecorded) {
    blockingReasons.push('Device foundation migration (TKT-014) must be recorded first');
  }
  if (conflictingIndexIssues.length > 0) {
    blockingReasons.push(
      `Found ${conflictingIndexIssues.length} conflicting capability index(es); never auto-dropped`,
    );
  }
  if (
    !capabilitiesMigrationRecorded &&
    (capabilityManifestCount > 0 || capabilityChallengeCount > 0)
  ) {
    blockingReasons.push('Capability documents exist before the capability migration marker');
  }
  return {
    foundationMigrationRecorded,
    capabilitiesMigrationRecorded,
    capabilityManifestCount,
    capabilityChallengeCount,
    activeDevicesWithoutManifest: activeDeviceIds.filter((id) => !attested.has(String(id))).length,
    missingIndexIssues,
    conflictingIndexIssues,
    canMigrateSafely: blockingReasons.length === 0,
    blockingReasons,
  };
}

async function recordCapabilitiesMigration(db: MongoDb, now: Date): Promise<void> {
  await db
    .collection<{ _id: string }>(DEVICE_MIGRATION_COLLECTION)
    .updateOne(
      { _id: DEVICE_CAPABILITIES_MIGRATION_ID },
      { $setOnInsert: { completedAt: now, version: 1 } },
      { upsert: true },
    );
}

/** Read-only TKT-019.1 preflight. Never mutates documents or indexes. */
export async function inspectDeviceCapabilitiesMigrationPreflight(
  db: MongoDb,
): Promise<DeviceCapabilitiesMigrationReport> {
  return analyzeCapabilities(db);
}

/**
 * Explicit, additive and idempotent TKT-019.1 migration: requires the TKT-014 marker, creates only
 * the capability collections and their declared indexes (TTL on challenges only, never on
 * manifests), never drops or rewrites existing indexes or documents, never invents manifests for
 * enrolled devices, verifies every critical index and then records its own marker.
 */
export async function applyDeviceCapabilitiesMigration(
  db: MongoDb,
  options: { now?: Date; log?: (message: string) => void } = {},
): Promise<DeviceCapabilitiesMigrationReport> {
  const now = options.now ?? new Date();
  const report = await analyzeCapabilities(db);
  if (!report.canMigrateSafely) {
    throw new DeviceCapabilitiesMigrationBlockedError(
      `Device capabilities migration aborted: ${report.blockingReasons.join('; ')}`,
      report,
    );
  }
  if (report.missingIndexIssues.length > 0) {
    options.log?.(`Creating ${report.missingIndexIssues.length} capability index(es)`);
  }
  await ensureDeclaredDeviceIndexesOnDb(db, DEVICE_CAPABILITY_MODELS);
  await inspectDeviceCapabilitiesMigrationPostflight(db, { requireMarker: false });
  await recordCapabilitiesMigration(db, now);
  return { ...(await analyzeCapabilities(db)), capabilitiesMigrationRecorded: true };
}

/** Read-only TKT-019.1 postflight; fails closed on any missing requirement. */
export async function inspectDeviceCapabilitiesMigrationPostflight(
  db: MongoDb,
  options: { requireMarker?: boolean } = {},
): Promise<DeviceCapabilitiesMigrationReport> {
  const requireMarker = options.requireMarker ?? true;
  const report = await analyzeCapabilities(db);
  if (
    !report.canMigrateSafely ||
    report.missingIndexIssues.length > 0 ||
    (requireMarker && !report.capabilitiesMigrationRecorded)
  ) {
    throw new DeviceCapabilitiesMigrationBlockedError(
      'Device capabilities migration postflight failed',
      report,
    );
  }
  await assertCriticalDeviceIndexes(db);
  return report;
}
