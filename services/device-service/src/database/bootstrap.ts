import mongoose from 'mongoose';
import { DeviceCapabilityChallengeModel } from '../models/device-capability-challenge.model.js';
import { DeviceCapabilityManifestModel } from '../models/device-capability-manifest.model.js';
import { DeviceCredentialModel } from '../models/device-credential.model.js';
import { DeviceIdempotencyRecordModel } from '../models/device-idempotency.model.js';
import { DeviceLinkChallengeModel } from '../models/device-link-challenge.model.js';
import { DeviceRevocationModel } from '../models/device-revocation.model.js';
import { DeviceRotationChallengeModel } from '../models/device-rotation-challenge.model.js';
import { DeviceModel } from '../models/device.model.js';

export type MongoDb = NonNullable<typeof mongoose.connection.db>;

export const DEVICE_DOMAIN_MODELS = [
  DeviceModel,
  DeviceCredentialModel,
  DeviceRevocationModel,
  DeviceLinkChallengeModel,
  DeviceRotationChallengeModel,
  DeviceIdempotencyRecordModel,
  DeviceCapabilityChallengeModel,
  DeviceCapabilityManifestModel,
] as const;

/** Models introduced by the additive TKT-019.1 capability migration. */
export const DEVICE_CAPABILITY_MODELS = [
  DeviceCapabilityChallengeModel,
  DeviceCapabilityManifestModel,
] as const;

export const DEVICE_MIGRATION_COLLECTION = 'device_migrations';
export const DEVICE_FOUNDATION_MIGRATION_ID = 'tkt-014-device-credentials';
export const DEVICE_CAPABILITIES_MIGRATION_ID = 'tkt-019-1-device-capabilities';

export class DeviceSchemaNotReadyError extends Error {
  constructor(
    message: string,
    readonly reasons: readonly string[] = [message],
  ) {
    super(message);
    this.name = 'DeviceSchemaNotReadyError';
  }
}

export interface RawIndexInfo {
  name?: string;
  key?: Record<string, unknown>;
  unique?: boolean;
  sparse?: boolean;
  expireAfterSeconds?: number;
  partialFilterExpression?: Record<string, unknown>;
  collation?: { locale?: string };
}

export interface ExpectedIndex {
  name: string;
  key: Record<string, number>;
  unique?: boolean;
  partialFilterExpression?: Record<string, unknown>;
  expireAfterSeconds?: number;
}

const CRITICAL_INDEXES: ReadonlyArray<{ collection: string; indexes: readonly ExpectedIndex[] }> = [
  {
    collection: DeviceModel.collection.name,
    indexes: [
      { name: 'identifier_1', key: { identifier: 1 }, unique: true },
      { name: 'device_vehicle_status_idx', key: { vehicleId: 1, status: 1 } },
      { name: 'device_vehicle_created_id_idx', key: { vehicleId: 1, createdAt: 1, _id: 1 } },
    ],
  },
  {
    collection: DeviceCredentialModel.collection.name,
    indexes: [
      { name: 'device_credential_fingerprint_unique', key: { fingerprint: 1 }, unique: true },
      { name: 'device_credential_key_id_unique', key: { keyId: 1 }, unique: true },
      {
        name: 'device_credential_active_device_unique',
        key: { deviceId: 1 },
        unique: true,
        partialFilterExpression: { status: 'ACTIVE' },
      },
      {
        name: 'device_credential_revocation_id_unique',
        key: { revocationId: 1 },
        unique: true,
        partialFilterExpression: { revocationId: { $type: 'objectId' } },
      },
      { name: 'device_credential_device_status_idx', key: { deviceId: 1, status: 1 } },
    ],
  },
  {
    collection: DeviceRevocationModel.collection.name,
    indexes: [
      {
        name: 'device_revocation_device_target_unique',
        key: { deviceId: 1 },
        unique: true,
        partialFilterExpression: { targetType: 'DEVICE' },
      },
      {
        name: 'device_revocation_credential_target_unique',
        key: { credentialId: 1 },
        unique: true,
        partialFilterExpression: { targetType: 'CREDENTIAL' },
      },
      { name: 'device_revocation_device_history_idx', key: { deviceId: 1, revokedAt: -1 } },
      {
        name: 'device_revocation_device_history_cursor_idx',
        key: { deviceId: 1, revokedAt: -1, _id: -1 },
      },
      { name: 'device_revocation_vehicle_history_idx', key: { vehicleId: 1, revokedAt: -1 } },
    ],
  },
  {
    collection: DeviceLinkChallengeModel.collection.name,
    indexes: [{ name: 'challengeHash_1', key: { challengeHash: 1 }, unique: true }],
  },
  {
    collection: DeviceRotationChallengeModel.collection.name,
    indexes: [
      { name: 'rotation_challenge_hash_unique', key: { challengeHash: 1 }, unique: true },
      { name: 'rotation_challenge_device_idx', key: { deviceId: 1 } },
      { name: 'rotation_challenge_expires_ttl', key: { expiresAt: 1 }, expireAfterSeconds: 0 },
    ],
  },
  {
    collection: DeviceIdempotencyRecordModel.collection.name,
    indexes: [
      {
        name: 'device_idempotency_key_unique',
        key: { environment: 1, sender: 1, actorUserId: 1, idempotencyKey: 1 },
        unique: true,
      },
      { name: 'device_idempotency_expires_ttl', key: { expiresAt: 1 }, expireAfterSeconds: 0 },
    ],
  },
  {
    collection: DeviceCapabilityChallengeModel.collection.name,
    indexes: [
      { name: 'capability_challenge_hash_unique', key: { challengeHash: 1 }, unique: true },
      { name: 'capability_challenge_device_idx', key: { deviceId: 1 } },
      { name: 'capability_challenge_expires_ttl', key: { expiresAt: 1 }, expireAfterSeconds: 0 },
    ],
  },
  {
    collection: DeviceCapabilityManifestModel.collection.name,
    indexes: [
      {
        name: 'capability_manifest_current_device_unique',
        key: { deviceId: 1 },
        unique: true,
        partialFilterExpression: { status: 'CURRENT' },
      },
      {
        name: 'capability_manifest_device_sequence_unique',
        key: { deviceId: 1, manifestSequence: 1 },
        unique: true,
      },
      { name: 'capability_manifest_challenge_unique', key: { challengeId: 1 }, unique: true },
    ],
  },
];

/** Exact expected indexes of the collections owned by the TKT-019.1 capability migration. */
export const CAPABILITY_CRITICAL_INDEXES = CRITICAL_INDEXES.filter(({ collection }) =>
  DEVICE_CAPABILITY_MODELS.some((model) => model.collection.name === collection),
);

/** Durable collections whose records must never be purged automatically. */
const NO_TTL_COLLECTIONS = [
  DeviceModel.collection.name,
  DeviceCredentialModel.collection.name,
  DeviceRevocationModel.collection.name,
  DeviceCapabilityManifestModel.collection.name,
];

function sameOrderedKeys(actual: Record<string, unknown> | undefined, expected: object): boolean {
  return (
    !!actual && JSON.stringify(Object.entries(actual)) === JSON.stringify(Object.entries(expected))
  );
}

function sameDocumentShape(actual: unknown, expected: Record<string, unknown>): boolean {
  if (typeof actual !== 'object' || actual === null) return false;
  const record = actual as Record<string, unknown>;
  const keys = Object.keys(expected);
  return (
    Object.keys(record).length === keys.length &&
    keys.every((key) => JSON.stringify(record[key]) === JSON.stringify(expected[key]))
  );
}

export function matchesExactly(index: RawIndexInfo, expected: ExpectedIndex): boolean {
  return (
    index.name === expected.name &&
    sameOrderedKeys(index.key, expected.key) &&
    (index.unique === true) === (expected.unique === true) &&
    (expected.partialFilterExpression
      ? sameDocumentShape(index.partialFilterExpression, expected.partialFilterExpression)
      : !index.partialFilterExpression) &&
    !index.sparse &&
    index.expireAfterSeconds === expected.expireAfterSeconds &&
    (!index.collation || index.collation.locale === 'simple')
  );
}

export async function listCollectionIndexes(
  db: MongoDb,
  collection: string,
): Promise<RawIndexInfo[]> {
  try {
    return (await db
      .collection(collection)
      .listIndexes({ maxTimeMS: 500 })
      .toArray()) as RawIndexInfo[];
  } catch (error) {
    if (error instanceof Error && /NamespaceNotFound|ns does not exist/i.test(error.message)) {
      return [];
    }
    throw error;
  }
}

/** Read-only, exact verification of names, ordered keys, uniqueness, partial filters and options. */
export async function findCriticalDeviceIndexIssues(db: MongoDb): Promise<string[]> {
  const issues: string[] = [];
  const listed = new Map<string, RawIndexInfo[]>();
  for (const { collection } of CRITICAL_INDEXES) {
    listed.set(collection, await listCollectionIndexes(db, collection));
  }
  for (const { collection, indexes } of CRITICAL_INDEXES) {
    const actual = listed.get(collection) ?? [];
    for (const expected of indexes) {
      if (!actual.some((index) => matchesExactly(index, expected))) {
        issues.push(`Missing or invalid index ${collection}.${expected.name}`);
      }
    }
  }
  for (const collection of NO_TTL_COLLECTIONS) {
    if ((listed.get(collection) ?? []).some((index) => index.expireAfterSeconds !== undefined)) {
      issues.push(`Illegal TTL index on ${collection}`);
    }
  }
  const allowedDeviceUnique = new Set(['_id_', 'identifier_1']);
  if (
    (listed.get(DeviceModel.collection.name) ?? []).some(
      (index) => index.unique === true && !allowedDeviceUnique.has(index.name ?? ''),
    )
  ) {
    issues.push('Illegal unique index on devices restricts devices per vehicle');
  }
  const allowedManifestUnique = new Set([
    '_id_',
    'capability_manifest_current_device_unique',
    'capability_manifest_device_sequence_unique',
    'capability_manifest_challenge_unique',
  ]);
  if (
    (listed.get(DeviceCapabilityManifestModel.collection.name) ?? []).some(
      (index) => index.unique === true && !allowedManifestUnique.has(index.name ?? ''),
    )
  ) {
    issues.push('Illegal unique index on device_capability_manifests');
  }
  return issues;
}

export async function assertCriticalDeviceIndexes(db: MongoDb): Promise<void> {
  let issues: string[];
  try {
    issues = await findCriticalDeviceIndexIssues(db);
  } catch {
    throw new DeviceSchemaNotReadyError('Unable to verify critical Device database indexes');
  }
  if (issues.length > 0) {
    throw new DeviceSchemaNotReadyError(
      `Critical Device database indexes are not ready: ${issues.join('; ')}`,
      issues,
    );
  }
}

async function isDeviceMigrationRecorded(db: MongoDb, migrationId: string): Promise<boolean> {
  const marker = await db
    .collection<{ _id: string }>(DEVICE_MIGRATION_COLLECTION)
    .findOne({ _id: migrationId }, { maxTimeMS: 500 });
  return marker !== null;
}

export async function isDeviceFoundationMigrationRecorded(db: MongoDb): Promise<boolean> {
  return isDeviceMigrationRecorded(db, DEVICE_FOUNDATION_MIGRATION_ID);
}

export async function isDeviceCapabilitiesMigrationRecorded(db: MongoDb): Promise<boolean> {
  return isDeviceMigrationRecorded(db, DEVICE_CAPABILITIES_MIGRATION_ID);
}

export async function assertDeviceCapabilitiesMigrationRecorded(db: MongoDb): Promise<void> {
  let recorded: boolean;
  try {
    recorded = await isDeviceCapabilitiesMigrationRecorded(db);
  } catch {
    throw new DeviceSchemaNotReadyError('Unable to verify Device migration state');
  }
  if (!recorded) {
    throw new DeviceSchemaNotReadyError('Device capabilities migration has not been applied');
  }
}

export async function assertDeviceFoundationMigrationRecorded(db: MongoDb): Promise<void> {
  let recorded: boolean;
  try {
    recorded = await isDeviceFoundationMigrationRecorded(db);
  } catch {
    throw new DeviceSchemaNotReadyError('Unable to verify Device migration state');
  }
  if (!recorded) {
    throw new DeviceSchemaNotReadyError('Device foundation migration has not been applied');
  }
}

/**
 * Readiness: connected client, writable replica-set primary, exact critical indexes and the
 * recorded TKT-014 and TKT-019.1 migrations. Liveness must never call this.
 */
export async function assertDeviceDatabaseReady(client: typeof mongoose = mongoose): Promise<void> {
  const db = client.connection.db;
  if (client.connection.readyState !== 1 || !db) {
    throw new DeviceSchemaNotReadyError('Device database connection is unavailable');
  }
  let hello: { setName?: unknown; isWritablePrimary?: unknown };
  try {
    hello = await db.admin().command({ hello: 1 }, { timeoutMS: 500 });
  } catch {
    throw new DeviceSchemaNotReadyError('Device database is unreachable');
  }
  if (typeof hello.setName !== 'string' || hello.isWritablePrimary !== true) {
    throw new DeviceSchemaNotReadyError('Device database is not a writable replica-set primary');
  }
  await assertCriticalDeviceIndexes(db);
  await assertDeviceFoundationMigrationRecorded(db);
  await assertDeviceCapabilitiesMigrationRecorded(db);
}

/**
 * Creates missing collections and declared indexes outside production. Never runs destructive
 * syncIndexes() or drops existing indexes.
 */
export async function ensureDevelopmentDatabaseSchema(
  log: (message: string) => void = console.info,
): Promise<void> {
  for (const model of DEVICE_DOMAIN_MODELS) {
    log(`Verifying collection: ${model.collection.name}`);
    try {
      await model.createCollection();
    } catch (error) {
      if (!(error instanceof Error) || !/already exists|NamespaceExists/i.test(error.message)) {
        throw error;
      }
    }
    log(`Verifying indexes: ${model.collection.name}`);
    await model.createIndexes();
    log(`Database schema ready: ${model.collection.name}`);
  }
}
