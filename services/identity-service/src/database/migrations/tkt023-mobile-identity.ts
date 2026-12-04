import type { Types } from 'mongoose';
import { MobileCredentialModel } from '../../models/mobile-credential.model.js';
import { MobileDeviceModel } from '../../models/mobile-device.model.js';
import { UserModel } from '../../models/user.model.js';
import {
  IDENTITY_MIGRATION_COLLECTION,
  MOBILE_CRITICAL_INDEXES,
  MOBILE_IDENTITY_MIGRATION_ID,
  MOBILE_IDENTITY_MODELS,
  findMobileIdentityIndexIssues,
  isMobileIdentityMigrationRecorded,
  listCollectionIndexes,
  matchesExactly,
  type MongoDb,
} from '../mobile-readiness.js';

/** Contains identifiers and counts only; never keys, challenges or credentials. */
export interface MobileIdentityMigrationReport {
  totalUsers: number;
  usersMissingAccountSecurityGeneration: number;
  usersMissingMobileOpsRevision: number;
  invalidAccountSecurityGenerationUserIds: string[];
  invalidMobileOpsRevisionUserIds: string[];
  orphanCredentialIds: string[];
  credentialsMismatchingDeviceOwnerIds: string[];
  devicesWithMultipleActiveCredentialIds: string[];
  activeDevicesWithoutMatchingCredentialIds: string[];
  nonActiveDevicesWithActiveCredentialIds: string[];
  /** Resolved by the migration (additive); non-blocking. */
  missingIndexIssues: string[];
  /** Same name, different definition. Never auto-dropped; blocking. */
  conflictingIndexIssues: string[];
  migrationRecorded: boolean;
  canMigrateSafely: boolean;
  blockingReasons: string[];
}

export class MobileIdentityMigrationBlockedError extends Error {
  constructor(
    message: string,
    readonly report: MobileIdentityMigrationReport,
  ) {
    super(message);
    this.name = 'MobileIdentityMigrationBlockedError';
  }
}

interface RawUser {
  _id: Types.ObjectId;
  accountSecurityGeneration?: unknown;
  mobileOpsRevision?: unknown;
}

interface RawDevice {
  _id: Types.ObjectId;
  userId: Types.ObjectId;
  status?: unknown;
  currentCredentialId?: Types.ObjectId | null;
}

interface RawCredential {
  _id: Types.ObjectId;
  userId: Types.ObjectId;
  mobileDeviceId: Types.ObjectId;
  status?: unknown;
}

const isSafeInt = (value: unknown, min: number): boolean =>
  typeof value === 'number' && Number.isSafeInteger(value) && value >= min;

async function findConflictingIndexIssues(db: MongoDb): Promise<string[]> {
  const issues: string[] = [];
  for (const { collection, indexes } of MOBILE_CRITICAL_INDEXES) {
    const actual = await listCollectionIndexes(db, collection);
    for (const expected of indexes) {
      const sameName = actual.find((index) => index.name === expected.name);
      if (sameName && !matchesExactly(sameName, expected)) {
        issues.push(`Conflicting index ${collection}.${expected.name}`);
      }
    }
  }
  return issues;
}

async function analyze(db: MongoDb): Promise<MobileIdentityMigrationReport> {
  const users = db.collection<RawUser>(UserModel.collection.name);
  const devices = db.collection<RawDevice>(MobileDeviceModel.collection.name);
  const credentials = db.collection<RawCredential>(MobileCredentialModel.collection.name);

  const report: MobileIdentityMigrationReport = {
    totalUsers: 0,
    usersMissingAccountSecurityGeneration: 0,
    usersMissingMobileOpsRevision: 0,
    invalidAccountSecurityGenerationUserIds: [],
    invalidMobileOpsRevisionUserIds: [],
    orphanCredentialIds: [],
    credentialsMismatchingDeviceOwnerIds: [],
    devicesWithMultipleActiveCredentialIds: [],
    activeDevicesWithoutMatchingCredentialIds: [],
    nonActiveDevicesWithActiveCredentialIds: [],
    missingIndexIssues: [],
    conflictingIndexIssues: [],
    migrationRecorded: false,
    canMigrateSafely: false,
    blockingReasons: [],
  };

  const userCursor = users.find(
    {},
    { projection: { _id: 1, accountSecurityGeneration: 1, mobileOpsRevision: 1 } },
  );
  for await (const user of userCursor) {
    report.totalUsers += 1;
    if (user.accountSecurityGeneration === undefined) {
      report.usersMissingAccountSecurityGeneration += 1;
    } else if (!isSafeInt(user.accountSecurityGeneration, 1)) {
      report.invalidAccountSecurityGenerationUserIds.push(String(user._id));
    }
    if (user.mobileOpsRevision === undefined) {
      report.usersMissingMobileOpsRevision += 1;
    } else if (!isSafeInt(user.mobileOpsRevision, 0)) {
      report.invalidMobileOpsRevisionUserIds.push(String(user._id));
    }
  }

  const deviceById = new Map<string, RawDevice>();
  for await (const device of devices.find(
    {},
    { projection: { _id: 1, userId: 1, status: 1, currentCredentialId: 1 } },
  )) {
    deviceById.set(String(device._id), device);
  }

  const activeByDevice = new Map<string, RawCredential[]>();
  const credentialById = new Map<string, RawCredential>();
  for await (const credential of credentials.find(
    {},
    { projection: { _id: 1, userId: 1, mobileDeviceId: 1, status: 1 } },
  )) {
    credentialById.set(String(credential._id), credential);
    const device = deviceById.get(String(credential.mobileDeviceId));
    if (!device) {
      report.orphanCredentialIds.push(String(credential._id));
      continue;
    }
    if (String(device.userId) !== String(credential.userId)) {
      report.credentialsMismatchingDeviceOwnerIds.push(String(credential._id));
    }
    if (credential.status === 'ACTIVE') {
      const key = String(credential.mobileDeviceId);
      activeByDevice.set(key, [...(activeByDevice.get(key) ?? []), credential]);
    }
  }

  for (const [deviceId, device] of deviceById) {
    const active = activeByDevice.get(deviceId) ?? [];
    if (active.length > 1) report.devicesWithMultipleActiveCredentialIds.push(deviceId);
    if (device.status === 'ACTIVE') {
      const current = device.currentCredentialId
        ? credentialById.get(String(device.currentCredentialId))
        : undefined;
      if (
        active.length !== 1 ||
        !current ||
        current.status !== 'ACTIVE' ||
        String(current.mobileDeviceId) !== deviceId
      ) {
        report.activeDevicesWithoutMatchingCredentialIds.push(deviceId);
      }
    } else if (active.length > 0) {
      report.nonActiveDevicesWithActiveCredentialIds.push(deviceId);
    }
  }

  report.missingIndexIssues = await findMobileIdentityIndexIssues(db);
  report.conflictingIndexIssues = await findConflictingIndexIssues(db);
  report.migrationRecorded = await isMobileIdentityMigrationRecorded(db);

  const blocking: Array<[number, string]> = [
    [
      report.invalidAccountSecurityGenerationUserIds.length,
      'user(s) with an invalid accountSecurityGeneration',
    ],
    [report.invalidMobileOpsRevisionUserIds.length, 'user(s) with an invalid mobileOpsRevision'],
    [report.orphanCredentialIds.length, 'orphan mobile credential(s) without a device'],
    [
      report.credentialsMismatchingDeviceOwnerIds.length,
      'mobile credential(s) whose owner differs from their device owner',
    ],
    [
      report.devicesWithMultipleActiveCredentialIds.length,
      'mobile device(s) with more than one ACTIVE credential',
    ],
    [
      report.activeDevicesWithoutMatchingCredentialIds.length,
      'ACTIVE mobile device(s) without exactly one matching ACTIVE credential',
    ],
    [
      report.nonActiveDevicesWithActiveCredentialIds.length,
      'non-ACTIVE mobile device(s) that still have an ACTIVE credential',
    ],
    [report.conflictingIndexIssues.length, 'conflicting index(es); never auto-dropped'],
  ];
  for (const [count, label] of blocking) {
    if (count > 0) report.blockingReasons.push(`Found ${count} ${label}`);
  }
  report.canMigrateSafely = report.blockingReasons.length === 0;
  return report;
}

/** Read-only preflight. Never mutates documents or indexes. */
export async function inspectMobileIdentityMigrationPreflight(
  db: MongoDb,
): Promise<MobileIdentityMigrationReport> {
  return analyze(db);
}

export async function ensureDeclaredMobileIdentityIndexesOnDb(db: MongoDb): Promise<void> {
  for (const model of MOBILE_IDENTITY_MODELS) {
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

async function recordMigration(db: MongoDb, now: Date): Promise<void> {
  await db
    .collection<{ _id: string }>(IDENTITY_MIGRATION_COLLECTION)
    .updateOne(
      { _id: MOBILE_IDENTITY_MIGRATION_ID },
      { $setOnInsert: { completedAt: now, version: 1 } },
      { upsert: true },
    );
}

/**
 * Explicit, additive, idempotent TKT-023 migration:
 * 1. Aborts without mutations when preflight finds inconsistent data or conflicting indexes.
 * 2. Creates missing collections and declared indexes (never drops or rewrites indexes).
 * 3. Backfills only missing user fields (`accountSecurityGeneration = 1`, `mobileOpsRevision = 0`);
 *    existing values are never overwritten.
 * 4. Postflight: re-verifies everything, then records the marker with `$setOnInsert`.
 */
export async function applyMobileIdentityMigration(
  db: MongoDb,
  options: {
    now?: Date;
    log?: (message: string) => void;
    onStep?: (step: string) => Promise<void> | void;
  } = {},
): Promise<MobileIdentityMigrationReport> {
  const now = options.now ?? new Date();
  const log = options.log ?? (() => undefined);
  const report = await analyze(db);
  if (!report.canMigrateSafely) {
    throw new MobileIdentityMigrationBlockedError(
      `Mobile identity migration aborted: ${report.blockingReasons.join('; ')}`,
      report,
    );
  }

  await ensureDeclaredMobileIdentityIndexesOnDb(db);
  await options.onStep?.('after_indexes');

  const users = db.collection(UserModel.collection.name);
  if (report.usersMissingAccountSecurityGeneration > 0) {
    log(
      `Backfilling accountSecurityGeneration on ${report.usersMissingAccountSecurityGeneration} user(s)`,
    );
  }
  await users.updateMany(
    { accountSecurityGeneration: { $exists: false } },
    { $set: { accountSecurityGeneration: 1 } },
  );
  await options.onStep?.('after_account_security_generation');
  if (report.usersMissingMobileOpsRevision > 0) {
    log(`Backfilling mobileOpsRevision on ${report.usersMissingMobileOpsRevision} user(s)`);
  }
  await users.updateMany(
    { mobileOpsRevision: { $exists: false } },
    { $set: { mobileOpsRevision: 0 } },
  );
  await options.onStep?.('after_mobile_ops_revision');

  await inspectMobileIdentityMigrationPostflight(db, { requireMarker: false });
  await recordMigration(db, now);
  return { ...(await analyze(db)), migrationRecorded: true };
}

/** Read-only postflight; throws fail-closed on any unmet requirement. */
export async function inspectMobileIdentityMigrationPostflight(
  db: MongoDb,
  options: { requireMarker?: boolean } = {},
): Promise<MobileIdentityMigrationReport> {
  const requireMarker = options.requireMarker ?? true;
  const report = await analyze(db);
  if (
    !report.canMigrateSafely ||
    report.usersMissingAccountSecurityGeneration > 0 ||
    report.usersMissingMobileOpsRevision > 0 ||
    report.missingIndexIssues.length > 0 ||
    (requireMarker && !report.migrationRecorded)
  ) {
    throw new MobileIdentityMigrationBlockedError(
      'Mobile identity migration postflight failed',
      report,
    );
  }
  return report;
}
