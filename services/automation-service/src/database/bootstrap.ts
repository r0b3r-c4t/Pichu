import mongoose from 'mongoose';
import {
  AUTOMATION_CONCURRENCY_BARRIER_COLLECTION,
  AutomationConcurrencyBarrierModel,
} from '../models/automation-concurrency-barrier.model.js';
import { AutomationRuleModel } from '../models/automation-rule.model.js';
import { ModuleConfigurationModel } from '../models/module-configuration.model.js';
import { ReportedStateModel } from '../models/reported-state.model.js';
import {
  AutomationReportDedupeModel,
  REPORT_DEDUPE_INDEXES,
} from '../models/automation-report-dedupe.model.js';
import { VehicleModuleModel } from '../models/vehicle-module.model.js';
import { AutomationIdempotencyRecordModel } from '../models/automation-idempotency.model.js';

export type MongoDb = NonNullable<typeof mongoose.connection.db>;

export const AUTOMATION_DOMAIN_MODELS = [
  VehicleModuleModel,
  ModuleConfigurationModel,
  AutomationRuleModel,
  ReportedStateModel,
  AutomationReportDedupeModel,
] as const;

export const AUTOMATION_MIGRATION_COLLECTION = 'automation_migrations';
export const AUTOMATION_FOUNDATION_MIGRATION_ID = 'tkt-018-automation-foundation';
export const AUTOMATION_HTTP_MIGRATION_ID = 'tkt-019.2-automation-http-idempotency';
export const AUTOMATION_RULES_MIGRATION_ID = 'tkt-020-automation-rules';
export const AUTOMATION_REPORTED_STATE_MIGRATION_ID = 'tkt-021-reported-state-ingestion';

export class AutomationSchemaNotReadyError extends Error {
  override readonly name = 'AutomationSchemaNotReadyError';

  constructor(
    message: string,
    readonly reasons: readonly string[] = [message],
  ) {
    super(message);
  }
}

interface RawIndexInfo {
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

export interface CollectionIndexSpec {
  collection: string;
  indexes: readonly ExpectedIndex[];
}

export const CRITICAL_INDEXES: readonly CollectionIndexSpec[] = [
  {
    collection: VehicleModuleModel.collection.name,
    indexes: [
      {
        name: 'vehicle_module_current_device_capability_unique',
        key: { deviceId: 1, capabilityKey: 1 },
        unique: true,
        partialFilterExpression: { status: { $in: ['DRAFT', 'ENABLED', 'DISABLED'] } },
      },
      { name: 'vehicle_module_vehicle_status_idx', key: { vehicleId: 1, status: 1 } },
      {
        name: 'vehicle_module_vehicle_created_id_idx',
        key: { vehicleId: 1, createdAt: 1, _id: 1 },
      },
      { name: 'vehicle_module_device_status_idx', key: { deviceId: 1, status: 1 } },
    ],
  },
  {
    collection: ModuleConfigurationModel.collection.name,
    indexes: [
      {
        name: 'module_configuration_module_version_unique',
        key: { moduleId: 1, version: 1 },
        unique: true,
      },
    ],
  },
  {
    collection: AutomationRuleModel.collection.name,
    indexes: [
      {
        name: 'automation_rule_successor_unique',
        key: { supersedesRuleId: 1 },
        unique: true,
        partialFilterExpression: { supersedesRuleId: { $type: 'objectId' } },
      },
      {
        name: 'automation_rule_current_family_unique',
        key: { ruleFamilyId: 1 },
        unique: true,
        partialFilterExpression: { status: { $in: ['DRAFT', 'ENABLED', 'DISABLED'] } },
      },
      {
        name: 'automation_rule_family_definition_version_unique',
        key: { ruleFamilyId: 1, definitionVersion: 1 },
        unique: true,
      },
      {
        name: 'automation_rule_current_module_definition_unique',
        key: { moduleId: 1, definitionHash: 1 },
        unique: true,
        partialFilterExpression: {
          status: { $in: ['DRAFT', 'ENABLED', 'DISABLED'] },
          moduleId: { $type: 'objectId' },
        },
      },
      { name: 'automation_rule_vehicle_status_idx', key: { vehicleId: 1, status: 1 } },
      { name: 'automation_rule_module_status_idx', key: { moduleId: 1, status: 1 } },
      {
        name: 'automation_rule_module_created_id_idx',
        key: { moduleId: 1, createdAt: 1, _id: 1 },
      },
    ],
  },
  {
    collection: ReportedStateModel.collection.name,
    indexes: [
      { name: 'reported_state_module_unique', key: { moduleId: 1 }, unique: true },
      { name: 'reported_state_vehicle_idx', key: { vehicleId: 1 } },
      { name: 'reported_state_device_idx', key: { deviceId: 1 } },
    ],
  },
  {
    collection: AutomationReportDedupeModel.collection.name,
    // Device-scoped uniqueness for report identity, report position and boot binding; see
    // `REPORT_DEDUPE_INDEXES` for the exact definitions.
    indexes: REPORT_DEDUPE_INDEXES.map((index) => ({ ...index })),
  },
  {
    collection: AutomationIdempotencyRecordModel.collection.name,
    indexes: [
      {
        name: 'automation_idempotency_key_unique',
        key: { environment: 1, sender: 1, actorUserId: 1, key: 1 },
        unique: true,
      },
      {
        name: 'automation_idempotency_expires_ttl',
        key: { expiresAt: 1 },
        expireAfterSeconds: 0,
      },
    ],
  },
];

/** Durable collections whose records must never be purged automatically. */
export const NO_TTL_COLLECTIONS = [
  ...AUTOMATION_DOMAIN_MODELS.map((model) => model.collection.name),
  AUTOMATION_CONCURRENCY_BARRIER_COLLECTION,
  AUTOMATION_MIGRATION_COLLECTION,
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

function matchesExactly(index: RawIndexInfo, expected: ExpectedIndex): boolean {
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
export async function findCriticalAutomationIndexIssues(db: MongoDb): Promise<string[]> {
  const issues: string[] = [];
  const listed = new Map<string, RawIndexInfo[]>();
  const collectionsToList = new Set([
    ...NO_TTL_COLLECTIONS,
    ...CRITICAL_INDEXES.map(({ collection }) => collection),
  ]);
  for (const collection of collectionsToList) {
    listed.set(collection, await listCollectionIndexes(db, collection));
  }
  for (const { collection, indexes } of CRITICAL_INDEXES) {
    const actual = listed.get(collection) ?? [];
    for (const expected of indexes) {
      if (!actual.some((index) => matchesExactly(index, expected))) {
        issues.push(`Missing or invalid index ${collection}.${expected.name}`);
      }
    }
    const allowedUnique = new Set([
      '_id_',
      ...indexes.filter((index) => index.unique).map((index) => index.name),
    ]);
    if (actual.some((index) => index.unique === true && !allowedUnique.has(index.name ?? ''))) {
      issues.push(`Unexpected unique index on ${collection}`);
    }
  }
  for (const collection of NO_TTL_COLLECTIONS) {
    if ((listed.get(collection) ?? []).some((index) => index.expireAfterSeconds !== undefined)) {
      issues.push(`Illegal TTL index on ${collection}`);
    }
  }
  return issues;
}

export async function assertCriticalAutomationIndexes(db: MongoDb): Promise<void> {
  let issues: string[];
  try {
    issues = await findCriticalAutomationIndexIssues(db);
  } catch {
    throw new AutomationSchemaNotReadyError(
      'Unable to verify critical Automation database indexes',
    );
  }
  if (issues.length > 0) {
    throw new AutomationSchemaNotReadyError(
      `Critical Automation database indexes are not ready: ${issues.join('; ')}`,
      issues,
    );
  }
}

export async function isAutomationFoundationMigrationRecorded(db: MongoDb): Promise<boolean> {
  const marker = await db
    .collection<{ _id: string }>(AUTOMATION_MIGRATION_COLLECTION)
    .findOne({ _id: AUTOMATION_FOUNDATION_MIGRATION_ID }, { maxTimeMS: 500 });
  return marker !== null;
}

export async function assertAutomationFoundationMigrationRecorded(db: MongoDb): Promise<void> {
  let recorded: boolean;
  try {
    recorded = await isAutomationFoundationMigrationRecorded(db);
  } catch {
    throw new AutomationSchemaNotReadyError('Unable to verify Automation migration state');
  }
  if (!recorded) {
    throw new AutomationSchemaNotReadyError('Automation foundation migration has not been applied');
  }
}

export async function isAutomationHttpMigrationRecorded(db: MongoDb): Promise<boolean> {
  return (
    (await db
      .collection<{ _id: string }>(AUTOMATION_MIGRATION_COLLECTION)
      .findOne({ _id: AUTOMATION_HTTP_MIGRATION_ID }, { maxTimeMS: 500 })) !== null
  );
}

export async function assertAutomationHttpMigrationRecorded(db: MongoDb): Promise<void> {
  if (!(await isAutomationHttpMigrationRecorded(db))) {
    throw new AutomationSchemaNotReadyError('Automation HTTP migration has not been applied');
  }
}

export async function isAutomationRulesMigrationRecorded(db: MongoDb): Promise<boolean> {
  return (
    (await db
      .collection<{ _id: string }>(AUTOMATION_MIGRATION_COLLECTION)
      .findOne({ _id: AUTOMATION_RULES_MIGRATION_ID }, { maxTimeMS: 500 })) !== null
  );
}

export async function assertAutomationRulesMigrationRecorded(db: MongoDb): Promise<void> {
  if (!(await isAutomationRulesMigrationRecorded(db))) {
    throw new AutomationSchemaNotReadyError('Automation rules migration has not been applied');
  }
}

export async function isAutomationReportedStateMigrationRecorded(db: MongoDb): Promise<boolean> {
  return (
    (await db
      .collection<{ _id: string }>(AUTOMATION_MIGRATION_COLLECTION)
      .findOne({ _id: AUTOMATION_REPORTED_STATE_MIGRATION_ID }, { maxTimeMS: 500 })) !== null
  );
}

export async function assertAutomationReportedStateMigrationRecorded(db: MongoDb): Promise<void> {
  if (!(await isAutomationReportedStateMigrationRecorded(db))) {
    throw new AutomationSchemaNotReadyError(
      'Automation reported state migration has not been applied',
    );
  }
}

/** Transactions (snapshot, majority) require a writable replica-set primary. */
export async function assertWritableReplicaSetPrimary(db: MongoDb): Promise<void> {
  let hello: { setName?: unknown; isWritablePrimary?: unknown };
  try {
    hello = await db.admin().command({ hello: 1 }, { timeoutMS: 500 });
  } catch {
    throw new AutomationSchemaNotReadyError('Automation database is unreachable');
  }
  if (typeof hello.setName !== 'string' || hello.isWritablePrimary !== true) {
    throw new AutomationSchemaNotReadyError(
      'Automation database is not a writable replica-set primary',
    );
  }
}

/**
 * Readiness: connected client, writable replica-set primary, exact critical indexes and the
 * recorded TKT-018 migration. Liveness must never call this.
 */
export async function assertAutomationDatabaseReady(
  client: typeof mongoose = mongoose,
): Promise<void> {
  const db = client.connection.db;
  if (client.connection.readyState !== 1 || !db) {
    throw new AutomationSchemaNotReadyError('Automation database connection is unavailable');
  }
  await assertWritableReplicaSetPrimary(db);
  await assertCriticalAutomationIndexes(db);
  await assertAutomationFoundationMigrationRecorded(db);
  await assertAutomationHttpMigrationRecorded(db);
  await assertAutomationRulesMigrationRecorded(db);
  await assertAutomationReportedStateMigrationRecorded(db);
}

/**
 * Creates missing collections and declared indexes outside production. Never runs destructive
 * syncIndexes() or drops existing indexes.
 */
export async function ensureDevelopmentDatabaseSchema(
  log: (message: string) => void = console.info,
): Promise<void> {
  for (const model of AUTOMATION_DOMAIN_MODELS) {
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
  try {
    await AutomationIdempotencyRecordModel.createCollection();
  } catch (error) {
    if (!(error instanceof Error) || !/already exists|NamespaceExists/i.test(error.message)) {
      throw error;
    }
  }
  await AutomationIdempotencyRecordModel.createIndexes();
  await ensureConcurrencyBarrierCollection();
}

/**
 * Runtime-lock collection for vehicle-wide write barriers. It has no secondary index and the
 * first barrier upsert would create it implicitly inside the transaction; creating it eagerly
 * is idempotent and keeps that first transaction from paying for DDL.
 */
export async function ensureConcurrencyBarrierCollection(): Promise<void> {
  try {
    await AutomationConcurrencyBarrierModel.createCollection();
  } catch (error) {
    if (!(error instanceof Error) || !/already exists|NamespaceExists/i.test(error.message)) {
      throw error;
    }
  }
}
