import {
  AUTOMATION_MIGRATION_COLLECTION,
  AUTOMATION_REPORTED_STATE_MIGRATION_ID,
  CRITICAL_INDEXES,
  findCriticalAutomationIndexIssues,
  isAutomationReportedStateMigrationRecorded,
  listCollectionIndexes,
  type ExpectedIndex,
  type MongoDb,
} from './bootstrap.js';
import { AutomationMigrationBlockedError } from './migration.js';
import {
  AUTOMATION_REPORT_DEDUPE_COLLECTION,
  BOOT_BINDING_RECORD_KIND,
  LEGACY_REPORT_DEDUPE_INDEXES,
} from '../models/automation-report-dedupe.model.js';

type Document = Record<string, unknown>;

const REPORTED_STATES_COLLECTION = 'reported_states';
const TOUCHED_COLLECTIONS = [REPORTED_STATES_COLLECTION, AUTOMATION_REPORT_DEDUPE_COLLECTION];
const AGGREGATE_OPTIONS = { maxTimeMS: 30_000, allowDiskUse: true } as const;

export interface AutomationReportedStateMigrationReport {
  migrationRecorded: boolean;
  /** Documents in `reported_states` (TKT-018 forbade every write path, so 0 is expected). */
  reportedStates: number;
  /** Reported states that predate the TKT-021 shape and cannot be vouched for. */
  legacyReportedStates: number;
  /** Report documents in the dedupe ledger (boot bindings excluded). */
  dedupeDocuments: number;
  missingIndexes: string[];
  /** Module-scoped unique/auxiliary indexes of the first TKT-021 iteration, dropped by apply. */
  legacyIndexes: string[];
  /** Distinct `(deviceId, bootCounter, bootId)` of the ledger without a boot binding yet. */
  missingBootBindings: number;
  conflicts: string[];
  canMigrateSafely: boolean;
}

interface PlannedIndex {
  collection: string;
  index: ExpectedIndex;
}

async function collectionExists(db: MongoDb, name: string): Promise<boolean> {
  return (await db.listCollections({ name }, { nameOnly: true }).toArray()).length > 0;
}

function sameKey(left: object | undefined, right: object): boolean {
  return !!left && JSON.stringify(Object.entries(left)) === JSON.stringify(Object.entries(right));
}

const REPORT_DOCUMENTS = { reportId: { $type: 'string' } } as const;

/** Number of groups produced by `groupId` over report documents that satisfy `having`. */
async function countGroups(
  db: MongoDb,
  groupId: Document,
  having: Document,
  accumulators: Document = { n: { $sum: 1 } },
): Promise<number> {
  const rows = await db
    .collection(AUTOMATION_REPORT_DEDUPE_COLLECTION)
    .aggregate(
      [
        { $match: REPORT_DOCUMENTS },
        { $group: { _id: groupId, ...accumulators } },
        { $match: having },
        { $count: 'groups' },
      ],
      AGGREGATE_OPTIONS,
    )
    .toArray();
  return typeof rows[0]?.groups === 'number' ? rows[0].groups : 0;
}

/**
 * Data that would violate the device-scoped unique indexes. These are never repaired: two
 * modules of one device that disagree about a report, a position or a boot cannot be reconciled
 * by a script, so the migration blocks for manual review.
 */
async function findLedgerDataConflicts(db: MongoDb): Promise<string[]> {
  const conflicts: string[] = [];
  const checks: Array<[string, Promise<number>]> = [
    [
      'reportId used more than once by the same device',
      countGroups(db, { d: '$deviceId', r: '$reportId' }, { n: { $gt: 1 } }),
    ],
    [
      'report position (bootCounter, sequence) used more than once by the same device',
      countGroups(db, { d: '$deviceId', c: '$bootCounter', s: '$sequence' }, { n: { $gt: 1 } }),
    ],
    [
      'bootCounter bound to more than one bootId within a device',
      countGroups(
        db,
        { d: '$deviceId', c: '$bootCounter' },
        { 'ids.1': { $exists: true } },
        { ids: { $addToSet: '$bootId' } },
      ),
    ],
    [
      'bootId bound to more than one bootCounter within a device',
      countGroups(
        db,
        { d: '$deviceId', b: '$bootId' },
        { 'counters.1': { $exists: true } },
        { counters: { $addToSet: '$bootCounter' } },
      ),
    ],
  ];
  for (const [label, pending] of checks) {
    const groups = await pending;
    if (groups > 0) conflicts.push(`${groups} ledger groups: ${label}`);
  }
  return conflicts;
}

interface PendingBootBinding {
  deviceId: unknown;
  vehicleId: unknown;
  bootId: string;
  bootCounter: number;
  recordedAt: Date;
}

/** Boots seen by ledger reports that have no binding document yet. */
async function findMissingBootBindings(db: MongoDb): Promise<PendingBootBinding[]> {
  const collection = db.collection(AUTOMATION_REPORT_DEDUPE_COLLECTION);
  const boots = await collection
    .aggregate(
      [
        { $match: REPORT_DOCUMENTS },
        { $sort: { recordedAt: 1 } },
        {
          $group: {
            _id: { d: '$deviceId', c: '$bootCounter', b: '$bootId' },
            vehicleId: { $first: '$vehicleId' },
            recordedAt: { $first: '$recordedAt' },
          },
        },
      ],
      AGGREGATE_OPTIONS,
    )
    .toArray();
  const missing: PendingBootBinding[] = [];
  for (const boot of boots) {
    const bound = await collection.findOne(
      {
        recordKind: BOOT_BINDING_RECORD_KIND,
        deviceId: boot._id.d,
        bootCounter: boot._id.c,
      },
      { projection: { _id: 1 }, maxTimeMS: 5_000 },
    );
    if (bound === null) {
      missing.push({
        deviceId: boot._id.d,
        vehicleId: boot.vehicleId,
        bootId: boot._id.b,
        bootCounter: boot._id.c,
        recordedAt: boot.recordedAt,
      });
    }
  }
  return missing;
}

/**
 * Read-only analysis. The migration is additive and never rewrites a report: it creates the
 * durable dedupe collection and its exact device-scoped indexes, backfills one boot binding per
 * boot already present in the ledger, drops the module-scoped indexes of the first TKT-021
 * iteration (only after the stronger device-scoped ones exist and only when they still have the
 * exact legacy shape) and records the marker. It never converts documents: a `reported_states`
 * document in the TKT-018 shape has no verified credential, boot counter or schema, and ledger
 * data that contradicts the device-wide uniqueness cannot be reconciled automatically; both block
 * the migration for manual review.
 */
async function analyze(db: MongoDb): Promise<{
  report: AutomationReportedStateMigrationReport;
  plan: PlannedIndex[];
  legacy: string[];
}> {
  const migrationRecorded = await isAutomationReportedStateMigrationRecorded(db);
  const conflicts: string[] = [];

  const statesExist = await collectionExists(db, REPORTED_STATES_COLLECTION);
  const states = db.collection(REPORTED_STATES_COLLECTION);
  const reportedStates = statesExist ? await states.countDocuments({}, { maxTimeMS: 2_000 }) : 0;
  const legacyReportedStates = statesExist
    ? await states.countDocuments(
        {
          $or: [
            { schemaKind: { $not: { $type: 'string' } } },
            { schemaVersion: { $not: { $type: 'number' } } },
            { bootCounter: { $not: { $type: 'number' } } },
            { 'emitter.credentialId': { $not: { $type: 'objectId' } } },
            { 'emitter.credentialFingerprint': { $not: { $type: 'string' } } },
          ],
        },
        { maxTimeMS: 2_000 },
      )
    : 0;
  if (legacyReportedStates > 0) {
    conflicts.push(
      `${legacyReportedStates} reported_states documents predate the TKT-021 shape and require manual review`,
    );
  }

  const dedupeExists = await collectionExists(db, AUTOMATION_REPORT_DEDUPE_COLLECTION);
  const dedupe = db.collection(AUTOMATION_REPORT_DEDUPE_COLLECTION);
  const dedupeDocuments = dedupeExists
    ? await dedupe.countDocuments(REPORT_DOCUMENTS, { maxTimeMS: 2_000 })
    : 0;
  let missingBootBindings = 0;
  if (dedupeDocuments > 0) {
    const dataConflicts = await findLedgerDataConflicts(db);
    conflicts.push(...dataConflicts);
    if (dataConflicts.length === 0) {
      missingBootBindings = (await findMissingBootBindings(db)).length;
    }
  }

  const expectedDedupe = CRITICAL_INDEXES.find(
    ({ collection }) => collection === AUTOMATION_REPORT_DEDUPE_COLLECTION,
  );
  const expectedNames = new Set((expectedDedupe?.indexes ?? []).map((index) => index.name));
  const dedupeIndexes = await listCollectionIndexes(db, AUTOMATION_REPORT_DEDUPE_COLLECTION);
  const legacy: string[] = [];
  for (const old of LEGACY_REPORT_DEDUPE_INDEXES) {
    const found = dedupeIndexes.find((index) => index.name === old.name);
    if (!found) continue;
    if (sameKey(found.key, old.key) && found.partialFilterExpression === undefined) {
      legacy.push(old.name);
    } else {
      conflicts.push(
        `Index ${AUTOMATION_REPORT_DEDUPE_COLLECTION}.${old.name} has an unknown shape`,
      );
    }
  }
  const unexpectedUnique = dedupeIndexes.filter(
    (index) =>
      index.unique === true && !['_id_', ...expectedNames, ...legacy].includes(index.name ?? ''),
  );

  const plan: PlannedIndex[] = [];
  for (const { collection, indexes } of CRITICAL_INDEXES) {
    if (!TOUCHED_COLLECTIONS.includes(collection)) continue;
    const actual = await listCollectionIndexes(db, collection);
    for (const expected of indexes) {
      const byKey = actual.find(
        (index) =>
          index.name !== expected.name &&
          !(
            collection === AUTOMATION_REPORT_DEDUPE_COLLECTION && legacy.includes(index.name ?? '')
          ) &&
          sameKey(index.key, expected.key) &&
          (index.partialFilterExpression === undefined) ===
            (expected.partialFilterExpression === undefined),
      );
      if (byKey) {
        conflicts.push(`Index ${collection}.${byKey.name ?? '?'} uses the key of ${expected.name}`);
      }
      if (!actual.some((index) => index.name === expected.name)) {
        plan.push({ collection, index: expected });
      }
    }
  }

  const planned = new Set(plan.map(({ collection, index }) => `${collection}.${index.name}`));
  for (const issue of await findCriticalAutomationIndexIssues(db)) {
    if (!TOUCHED_COLLECTIONS.some((collection) => issue.includes(collection))) continue;
    if (
      issue === `Unexpected unique index on ${AUTOMATION_REPORT_DEDUPE_COLLECTION}` &&
      unexpectedUnique.length === 0
    ) {
      continue; // only the legacy unique indexes, which this migration drops
    }
    const missing = /^Missing or invalid index (.+)$/.exec(issue)?.[1];
    if (missing === undefined || !planned.has(missing)) conflicts.push(issue);
  }

  return {
    report: {
      migrationRecorded,
      reportedStates,
      legacyReportedStates,
      dedupeDocuments,
      missingIndexes: [...planned],
      legacyIndexes: legacy.map((name) => `${AUTOMATION_REPORT_DEDUPE_COLLECTION}.${name}`),
      missingBootBindings,
      conflicts: [...new Set(conflicts)],
      canMigrateSafely: conflicts.length === 0,
    },
    plan,
    legacy,
  };
}

export async function preflightAutomationReportedStateMigration(
  db: MongoDb,
): Promise<AutomationReportedStateMigrationReport> {
  return (await analyze(db)).report;
}

async function createPlannedIndex(db: MongoDb, { collection, index }: PlannedIndex): Promise<void> {
  await db.collection(collection).createIndex(index.key, {
    name: index.name,
    ...(index.unique ? { unique: true } : {}),
    ...(index.partialFilterExpression
      ? { partialFilterExpression: index.partialFilterExpression }
      : {}),
  });
}

/**
 * Idempotent TKT-021 migration. Order: create the device-scoped indexes that cannot clash with a
 * legacy index, drop the legacy module-scoped indexes, backfill the boot bindings, create the
 * indexes that reused a legacy key, and verify the exact indexes of both touched collections. The
 * marker is recorded only after that verification succeeds; a failure leaves readiness unready and
 * a re-run completes the remaining steps (every step is idempotent).
 */
export async function applyAutomationReportedStateMigration(
  db: MongoDb,
  now = new Date(),
): Promise<{ applied: boolean; report: AutomationReportedStateMigrationReport }> {
  const { report, plan, legacy } = await analyze(db);
  if (!report.canMigrateSafely) throw new AutomationMigrationBlockedError(report.conflicts);

  for (const collection of TOUCHED_COLLECTIONS) {
    if (await collectionExists(db, collection)) continue;
    try {
      await db.createCollection(collection);
    } catch (error) {
      if (!(error instanceof Error) || !/already exists|NamespaceExists/i.test(error.message)) {
        throw error;
      }
    }
  }

  const legacyKeys = LEGACY_REPORT_DEDUPE_INDEXES.filter(({ name }) => legacy.includes(name)).map(
    ({ key }) => key,
  );
  const reusesLegacyKey = ({ collection, index }: PlannedIndex) =>
    collection === AUTOMATION_REPORT_DEDUPE_COLLECTION &&
    legacyKeys.some((key) => sameKey(key, index.key));
  for (const planned of plan.filter((item) => !reusesLegacyKey(item))) {
    await createPlannedIndex(db, planned);
  }

  // The legacy unique indexes are not partial: a binding document has no `moduleId`/`reportId`, so
  // two of them would collide on `{ moduleId: null, reportId: null }`. They must go before the
  // backfill. This is safe because the device-scoped unique indexes above already guard every
  // report, and Automation is not ready (readiness fails) until this migration completes.
  const dedupe = db.collection(AUTOMATION_REPORT_DEDUPE_COLLECTION);
  for (const name of legacy) await dedupe.dropIndex(name);

  const bindings = await findMissingBootBindings(db);
  for (const binding of bindings) {
    await dedupe.updateOne(
      {
        recordKind: BOOT_BINDING_RECORD_KIND,
        deviceId: binding.deviceId,
        bootCounter: binding.bootCounter,
      },
      {
        $setOnInsert: {
          recordKind: BOOT_BINDING_RECORD_KIND,
          deviceId: binding.deviceId,
          vehicleId: binding.vehicleId,
          bootId: binding.bootId,
          bootCounter: binding.bootCounter,
          recordedAt: binding.recordedAt,
        },
      },
      { upsert: true },
    );
  }

  for (const planned of plan.filter(reusesLegacyKey)) await createPlannedIndex(db, planned);

  const issues = (await findCriticalAutomationIndexIssues(db)).filter((issue) =>
    TOUCHED_COLLECTIONS.some((collection) => issue.includes(collection)),
  );
  if (issues.length > 0) throw new AutomationMigrationBlockedError(issues);
  const changed = plan.length > 0 || legacy.length > 0 || bindings.length > 0;
  if (report.migrationRecorded) return { applied: changed, report };

  const recorded = await db
    .collection<{ _id: string; appliedAt: Date; ticket: string }>(AUTOMATION_MIGRATION_COLLECTION)
    .updateOne(
      { _id: AUTOMATION_REPORTED_STATE_MIGRATION_ID },
      { $setOnInsert: { appliedAt: now, ticket: 'TKT-021' } },
      { upsert: true },
    );
  return { applied: recorded.upsertedCount === 1 || changed, report };
}

export async function postflightAutomationReportedStateMigration(
  db: MongoDb,
): Promise<{ ready: boolean; migrationRecorded: boolean; issues: string[] }> {
  const { report } = await analyze(db);
  const issues = [
    ...report.conflicts,
    ...report.missingIndexes.map((name) => `Missing or invalid index ${name}`),
    ...report.legacyIndexes.map((name) => `Legacy module-scoped index ${name} still present`),
    ...(report.missingBootBindings > 0
      ? [`${report.missingBootBindings} ledger boots have no boot binding`]
      : []),
  ];
  return {
    ready: report.migrationRecorded && issues.length === 0,
    migrationRecorded: report.migrationRecorded,
    issues,
  };
}
