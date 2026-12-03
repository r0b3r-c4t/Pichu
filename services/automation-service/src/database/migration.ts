import {
  AUTOMATION_DOMAIN_MODELS,
  AUTOMATION_FOUNDATION_MIGRATION_ID,
  AUTOMATION_HTTP_MIGRATION_ID,
  AUTOMATION_MIGRATION_COLLECTION,
  CRITICAL_INDEXES,
  findCriticalAutomationIndexIssues,
  isAutomationFoundationMigrationRecorded,
  isAutomationHttpMigrationRecorded,
  listCollectionIndexes,
  NO_TTL_COLLECTIONS,
  type ExpectedIndex,
  type MongoDb,
} from './bootstrap.js';

export class AutomationMigrationBlockedError extends Error {
  override readonly name = 'AutomationMigrationBlockedError';

  constructor(readonly conflicts: readonly string[]) {
    super(`Automation migration is blocked: ${conflicts.join('; ')}`);
  }
}

export interface AutomationMigrationReport {
  migrationRecorded: boolean;
  collections: { name: string; exists: boolean; documents: number }[];
  missingIndexes: string[];
  conflicts: string[];
  canMigrateSafely: boolean;
}

interface PlannedIndex {
  collection: string;
  index: ExpectedIndex;
}

function sameKeys(left: Record<string, unknown> | undefined, right: object): boolean {
  return !!left && JSON.stringify(Object.entries(left)) === JSON.stringify(Object.entries(right));
}

async function collectionExists(db: MongoDb, name: string): Promise<boolean> {
  const found = await db.listCollections({ name }, { nameOnly: true }).toArray();
  return found.length > 0;
}

/**
 * Read-only analysis. Existing indexes are never dropped or rewritten: an index with an expected
 * name but a different definition, an expected key under another name, an unexpected unique
 * index or any TTL index blocks the migration for manual review. Documents found in domain
 * collections before the migration is recorded also block it, because this foundation cannot
 * vouch for data it did not write.
 */
async function analyze(
  db: MongoDb,
): Promise<{ report: AutomationMigrationReport; plan: PlannedIndex[] }> {
  const migrationRecorded = await isAutomationFoundationMigrationRecorded(db);
  const domainCollections = new Set<string>(
    AUTOMATION_DOMAIN_MODELS.map((model) => model.collection.name),
  );
  const collections: AutomationMigrationReport['collections'] = [];
  const conflicts: string[] = [];
  for (const name of NO_TTL_COLLECTIONS) {
    const exists = await collectionExists(db, name);
    const documents = exists
      ? await db.collection(name).countDocuments({}, { maxTimeMS: 2_000 })
      : 0;
    collections.push({ name, exists, documents });
    if (!migrationRecorded && domainCollections.has(name) && documents > 0) {
      conflicts.push(`Unverified existing documents in ${name}`);
    }
  }

  const plan: PlannedIndex[] = [];
  for (const { collection, indexes } of CRITICAL_INDEXES) {
    const actual = await listCollectionIndexes(db, collection);
    for (const expected of indexes) {
      const byName = actual.find((index) => index.name === expected.name);
      const byKey = actual.find(
        (index) => index.name !== expected.name && sameKeys(index.key, expected.key),
      );
      if (byKey) {
        conflicts.push(`Index ${collection}.${byKey.name ?? '?'} uses the key of ${expected.name}`);
      }
      if (!byName) plan.push({ collection, index: expected });
    }
  }
  const issues = await findCriticalAutomationIndexIssues(db);
  const planned = new Set(plan.map(({ collection, index }) => `${collection}.${index.name}`));
  for (const issue of issues) {
    const missing = /^Missing or invalid index (.+)$/.exec(issue)?.[1];
    if (missing === undefined || !planned.has(missing)) conflicts.push(issue);
  }

  return {
    report: {
      migrationRecorded,
      collections,
      missingIndexes: [...planned],
      conflicts,
      canMigrateSafely: conflicts.length === 0,
    },
    plan,
  };
}

export async function preflightAutomationMigration(
  db: MongoDb,
): Promise<AutomationMigrationReport> {
  return (await analyze(db)).report;
}

async function recordMigration(db: MongoDb, appliedAt: Date): Promise<void> {
  await db
    .collection<{ _id: string; appliedAt: Date; ticket: string }>(AUTOMATION_MIGRATION_COLLECTION)
    .updateOne(
      { _id: AUTOMATION_FOUNDATION_MIGRATION_ID },
      { $setOnInsert: { appliedAt, ticket: 'TKT-018' } },
      { upsert: true },
    );
}

export interface AutomationPostflightReport {
  ready: boolean;
  migrationRecorded: boolean;
  issues: string[];
}

export async function postflightAutomationMigration(
  db: MongoDb,
): Promise<AutomationPostflightReport> {
  const issues = await findCriticalAutomationIndexIssues(db);
  const migrationRecorded = await isAutomationFoundationMigrationRecorded(db);
  return { ready: issues.length === 0 && migrationRecorded, migrationRecorded, issues };
}

/**
 * Idempotent and additive: creates missing collections and indexes, verifies the result exactly,
 * and only then records the marker. A failure leaves the marker absent so readiness stays unready.
 */
export async function applyAutomationMigration(
  db: MongoDb,
  now: Date = new Date(),
): Promise<{ applied: boolean; report: AutomationMigrationReport }> {
  const { report, plan } = await analyze(db);
  if (!report.canMigrateSafely) throw new AutomationMigrationBlockedError(report.conflicts);
  for (const { name, exists } of report.collections) {
    if (exists) continue;
    try {
      await db.createCollection(name);
    } catch (error) {
      if (!(error instanceof Error) || !/already exists|NamespaceExists/i.test(error.message)) {
        throw error;
      }
    }
  }
  for (const { collection, index } of plan) {
    await db.collection(collection).createIndex(index.key, {
      name: index.name,
      ...(index.unique ? { unique: true } : {}),
      ...(index.partialFilterExpression
        ? { partialFilterExpression: index.partialFilterExpression }
        : {}),
      ...(index.expireAfterSeconds !== undefined
        ? { expireAfterSeconds: index.expireAfterSeconds }
        : {}),
    });
  }
  const issues = await findCriticalAutomationIndexIssues(db);
  if (issues.length > 0) throw new AutomationMigrationBlockedError(issues);
  if (report.migrationRecorded) return { applied: false, report };
  await recordMigration(db, now);
  return { applied: true, report };
}

/**
 * Additive TKT-019.2 migration. It never rewrites TKT-018 or drops an existing index.
 * The marker is recorded only after exact critical-index verification succeeds.
 */
export async function applyAutomationHttpMigration(
  db: MongoDb,
  now = new Date(),
): Promise<boolean> {
  if (await isAutomationHttpMigrationRecorded(db)) return false;
  const idempotency = CRITICAL_INDEXES.find(
    ({ collection }) => collection === 'automation_idempotency_records',
  );
  if (!idempotency) throw new AutomationMigrationBlockedError(['Missing idempotency index plan']);
  for (const index of idempotency.indexes) {
    const actual = await listCollectionIndexes(db, idempotency.collection);
    const byName = actual.find((candidate) => candidate.name === index.name);
    if (!byName) {
      await db.collection(idempotency.collection).createIndex(index.key, {
        name: index.name,
        ...(index.unique ? { unique: true } : {}),
        ...(index.expireAfterSeconds !== undefined
          ? { expireAfterSeconds: index.expireAfterSeconds }
          : {}),
      });
    }
  }
  const issues = (await findCriticalAutomationIndexIssues(db)).filter((issue) =>
    issue.includes('automation_idempotency_records'),
  );
  if (issues.length) throw new AutomationMigrationBlockedError(issues);
  await db
    .collection<{ _id: string; appliedAt: Date; ticket: string }>(AUTOMATION_MIGRATION_COLLECTION)
    .insertOne({ _id: AUTOMATION_HTTP_MIGRATION_ID, appliedAt: now, ticket: 'TKT-019.2' });
  return true;
}

/** Development bootstrap helper: records the marker only when nothing remains to migrate. */
export async function recordAutomationMigrationIfNothingToMigrate(db: MongoDb): Promise<boolean> {
  const { report, plan } = await analyze(db);
  if (report.migrationRecorded) return true;
  if (!report.canMigrateSafely || plan.length > 0) return false;
  if ((await findCriticalAutomationIndexIssues(db)).length > 0) return false;
  await recordMigration(db, new Date());
  return true;
}
