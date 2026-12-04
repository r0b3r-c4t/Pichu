import mongoose from 'mongoose';
import { MobileCredentialChallengeModel } from '../models/mobile-credential-challenge.model.js';
import { MobileCredentialEventModel } from '../models/mobile-credential-event.model.js';
import { MobileCredentialModel } from '../models/mobile-credential.model.js';
import { MobileDeviceModel } from '../models/mobile-device.model.js';
import { MobileIdempotencyRecordModel } from '../models/mobile-idempotency.model.js';
import { MobileIdentityError } from '../services/mobile-errors.js';

export type MongoDb = NonNullable<typeof mongoose.connection.db>;

export const IDENTITY_MIGRATION_COLLECTION = 'identity_migrations';
export const MOBILE_IDENTITY_MIGRATION_ID = 'tkt-023-mobile-identity';

export const MOBILE_IDENTITY_MODELS = [
  MobileDeviceModel,
  MobileCredentialModel,
  MobileCredentialChallengeModel,
  MobileCredentialEventModel,
  MobileIdempotencyRecordModel,
] as const;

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

export const MOBILE_CRITICAL_INDEXES: ReadonlyArray<{
  collection: string;
  indexes: readonly ExpectedIndex[];
}> = [
  {
    collection: MobileDeviceModel.collection.name,
    indexes: [
      {
        name: 'mobile_device_user_created_idx',
        key: { userId: 1, createdAt: -1, _id: -1 },
      },
      { name: 'mobile_device_user_status_idx', key: { userId: 1, status: 1 } },
    ],
  },
  {
    collection: MobileCredentialModel.collection.name,
    indexes: [
      { name: 'mobile_credential_key_id_unique', key: { keyId: 1 }, unique: true },
      { name: 'mobile_credential_fingerprint_unique', key: { fingerprint: 1 }, unique: true },
      {
        name: 'mobile_credential_active_device_unique',
        key: { mobileDeviceId: 1 },
        unique: true,
        partialFilterExpression: { status: 'ACTIVE' },
      },
    ],
  },
  {
    collection: MobileCredentialChallengeModel.collection.name,
    indexes: [
      { name: 'mobile_challenge_hash_unique', key: { challengeHash: 1 }, unique: true },
      { name: 'mobile_challenge_expires_ttl', key: { expiresAt: 1 }, expireAfterSeconds: 0 },
      { name: 'mobile_challenge_user_purpose_idx', key: { userId: 1, purpose: 1 } },
    ],
  },
  {
    collection: MobileCredentialEventModel.collection.name,
    indexes: [
      { name: 'mobile_event_user_created_idx', key: { userId: 1, createdAt: -1, _id: -1 } },
      {
        name: 'mobile_event_device_created_idx',
        key: { mobileDeviceId: 1, createdAt: -1, _id: -1 },
      },
    ],
  },
  {
    collection: MobileIdempotencyRecordModel.collection.name,
    indexes: [
      {
        name: 'mobile_idempotency_key_unique',
        key: { environment: 1, actorUserId: 1, idempotencyKey: 1 },
        unique: true,
      },
      { name: 'mobile_idempotency_expires_ttl', key: { expiresAt: 1 }, expireAfterSeconds: 0 },
    ],
  },
];

/** Durable collections whose records must never be purged automatically. */
const NO_TTL_COLLECTIONS = [
  MobileDeviceModel.collection.name,
  MobileCredentialModel.collection.name,
  MobileCredentialEventModel.collection.name,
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

/** Read-only, exact verification of names, ordered keys, uniqueness, partial filters and TTLs. */
export async function findMobileIdentityIndexIssues(db: MongoDb): Promise<string[]> {
  const issues: string[] = [];
  const listed = new Map<string, RawIndexInfo[]>();
  for (const { collection } of MOBILE_CRITICAL_INDEXES) {
    listed.set(collection, await listCollectionIndexes(db, collection));
  }
  for (const { collection, indexes } of MOBILE_CRITICAL_INDEXES) {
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
  return issues;
}

export async function isMobileIdentityMigrationRecorded(db: MongoDb): Promise<boolean> {
  const marker = await db
    .collection<{ _id: string }>(IDENTITY_MIGRATION_COLLECTION)
    .findOne({ _id: MOBILE_IDENTITY_MIGRATION_ID }, { maxTimeMS: 500 });
  return marker !== null;
}

/**
 * Readiness gate for mobile identity features: the TKT-023 migration marker must be recorded and
 * every critical index must exist exactly as declared. Fails closed (SCHEMA_NOT_READY) when the
 * state cannot be verified. Liveness must never call this.
 */
export async function assertMobileIdentityReady(db: MongoDb): Promise<void> {
  let recorded: boolean;
  try {
    recorded = await isMobileIdentityMigrationRecorded(db);
  } catch (error) {
    throw new MobileIdentityError(
      'SCHEMA_NOT_READY',
      'Unable to verify mobile identity migration',
      {
        cause: error,
      },
    );
  }
  if (!recorded) {
    throw new MobileIdentityError(
      'SCHEMA_NOT_READY',
      `Migration ${MOBILE_IDENTITY_MIGRATION_ID} has not been applied`,
    );
  }
  let issues: string[];
  try {
    issues = await findMobileIdentityIndexIssues(db);
  } catch (error) {
    throw new MobileIdentityError('SCHEMA_NOT_READY', 'Unable to verify mobile identity indexes', {
      cause: error,
    });
  }
  if (issues.length > 0) {
    throw new MobileIdentityError(
      'SCHEMA_NOT_READY',
      `Critical mobile identity indexes are not ready: ${issues.join('; ')}`,
    );
  }
}
