import { Types } from 'mongoose';
import {
  AUTOMATION_MIGRATION_COLLECTION,
  AUTOMATION_RULES_MIGRATION_ID,
  CRITICAL_INDEXES,
  findCriticalAutomationIndexIssues,
  isAutomationRulesMigrationRecorded,
  listCollectionIndexes,
  type MongoDb,
} from './bootstrap.js';
import { AUTOMATION_CONCURRENCY_BARRIER_COLLECTION } from '../models/automation-concurrency-barrier.model.js';
import { AutomationMigrationBlockedError } from './migration.js';

interface LegacyRule {
  _id: Types.ObjectId;
  vehicleId?: Types.ObjectId;
  moduleId?: Types.ObjectId | null;
  supersedesRuleId?: Types.ObjectId | null;
  ruleFamilyId?: Types.ObjectId;
  definitionVersion?: number;
  definitionHash?: string;
  status?: string;
}

interface Backfill {
  _id: Types.ObjectId;
  ruleFamilyId: Types.ObjectId;
  definitionVersion: number;
}

export interface AutomationRuleMigrationReport {
  migrationRecorded: boolean;
  documents: number;
  backfills: number;
  missingIndexes: string[];
  conflicts: string[];
  canMigrateSafely: boolean;
}

const key = (value: Types.ObjectId | null | undefined): string | null =>
  value == null ? null : String(value);

function sameId(
  left: Types.ObjectId | null | undefined,
  right: Types.ObjectId | null | undefined,
): boolean {
  return key(left) === key(right);
}

async function analyzeAutomationRules(
  db: MongoDb,
): Promise<{ report: AutomationRuleMigrationReport; backfills: Backfill[] }> {
  const migrationRecorded = await isAutomationRulesMigrationRecorded(db);
  const rules = (await db
    .collection<LegacyRule>('automation_rules')
    .find({})
    .toArray()) as LegacyRule[];
  const byId = new Map(rules.map((rule) => [String(rule._id), rule]));
  const successors = new Map<string, LegacyRule[]>();
  const conflicts: string[] = [];

  for (const rule of rules) {
    const predecessorId = key(rule.supersedesRuleId);
    if (!predecessorId) continue;
    const predecessor = byId.get(predecessorId);
    if (!predecessor) {
      conflicts.push(`Orphan successor ${rule._id} references ${predecessorId}`);
      continue;
    }
    const list = successors.get(predecessorId) ?? [];
    list.push(rule);
    successors.set(predecessorId, list);
    if (
      !sameId(rule.vehicleId, predecessor.vehicleId) ||
      !sameId(rule.moduleId, predecessor.moduleId)
    ) {
      conflicts.push(`Cross vehicle/module successor reference ${rule._id}`);
    }
  }
  for (const [predecessorId, list] of successors) {
    if (list.length > 1) conflicts.push(`Multiple successors for rule ${predecessorId}`);
  }

  const backfills: Backfill[] = [];
  const families = new Map<string, LegacyRule[]>();
  for (const rule of rules) {
    const path = new Set<string>();
    let cursor = rule;
    let version = 1;
    while (cursor.supersedesRuleId) {
      const cursorId = String(cursor._id);
      if (path.has(cursorId)) {
        conflicts.push(`Successor cycle includes rule ${cursorId}`);
        cursor = rule;
        version = 0;
        break;
      }
      path.add(cursorId);
      const predecessor = byId.get(String(cursor.supersedesRuleId));
      if (!predecessor) {
        version = 0;
        break;
      }
      cursor = predecessor;
      version += 1;
    }
    if (version === 0) continue;
    const familyId = cursor._id;
    if (rule.ruleFamilyId && !rule.ruleFamilyId.equals(familyId)) {
      conflicts.push(`Rule ${rule._id} has inconsistent ruleFamilyId`);
    }
    if (rule.definitionVersion !== undefined && rule.definitionVersion !== version) {
      conflicts.push(`Rule ${rule._id} has inconsistent definitionVersion`);
    }
    backfills.push({ _id: rule._id, ruleFamilyId: familyId, definitionVersion: version });
    const family = families.get(String(familyId)) ?? [];
    family.push(rule);
    families.set(String(familyId), family);
  }

  for (const [familyId, family] of families) {
    const current = family.filter((rule) =>
      ['DRAFT', 'ENABLED', 'DISABLED'].includes(rule.status ?? ''),
    );
    if (current.length > 1) conflicts.push(`Multiple current rules in family ${familyId}`);
  }

  const semanticCurrent = new Map<string, Types.ObjectId>();
  for (const rule of rules) {
    if (
      !['DRAFT', 'ENABLED', 'DISABLED'].includes(rule.status ?? '') ||
      !(rule.moduleId instanceof Types.ObjectId) ||
      typeof rule.definitionHash !== 'string'
    ) {
      continue;
    }
    const semanticKey = `${rule.moduleId}:${rule.definitionHash}`;
    const existing = semanticCurrent.get(semanticKey);
    if (existing) {
      conflicts.push(`Semantic duplicate current rules ${existing} and ${rule._id}`);
    } else {
      semanticCurrent.set(semanticKey, rule._id);
    }
  }

  const ruleIndexes =
    CRITICAL_INDEXES.find(({ collection }) => collection === 'automation_rules')?.indexes ?? [];
  const actual = await listCollectionIndexes(db, 'automation_rules');
  const newIndexNames = new Set([
    'automation_rule_current_family_unique',
    'automation_rule_family_definition_version_unique',
    'automation_rule_current_module_definition_unique',
    'automation_rule_module_created_id_idx',
  ]);
  const missingIndexes: string[] = [];
  for (const expected of ruleIndexes.filter((index) => newIndexNames.has(index.name))) {
    const existing = actual.find((index) => index.name === expected.name);
    if (!existing) {
      missingIndexes.push(`automation_rules.${expected.name}`);
      continue;
    }
    const exact =
      JSON.stringify(existing.key) === JSON.stringify(expected.key) &&
      (existing.unique === true) === (expected.unique === true) &&
      JSON.stringify(existing.partialFilterExpression) ===
        JSON.stringify(expected.partialFilterExpression);
    if (!exact) conflicts.push(`Invalid existing index automation_rules.${expected.name}`);
  }
  const criticalIssues = (await findCriticalAutomationIndexIssues(db)).filter((issue) =>
    issue.includes('automation_rules'),
  );
  for (const issue of criticalIssues) {
    const missing = /^Missing or invalid index (automation_rules\.[^\s]+)$/.exec(issue)?.[1];
    if (
      !missing ||
      (!missingIndexes.includes(missing) && !newIndexNames.has(missing.split('.')[1]))
    ) {
      conflicts.push(issue);
    }
  }

  const pendingBackfills = backfills.filter((item) => {
    const rule = byId.get(String(item._id));
    return (
      !sameId(rule?.ruleFamilyId, item.ruleFamilyId) ||
      rule?.definitionVersion !== item.definitionVersion
    );
  });
  return {
    report: {
      migrationRecorded,
      documents: rules.length,
      backfills: pendingBackfills.length,
      missingIndexes,
      conflicts: [...new Set(conflicts)],
      canMigrateSafely: conflicts.length === 0,
    },
    backfills: pendingBackfills,
  };
}

export async function preflightAutomationRuleMigration(
  db: MongoDb,
): Promise<AutomationRuleMigrationReport> {
  return (await analyzeAutomationRules(db)).report;
}

export async function applyAutomationRuleMigration(
  db: MongoDb,
  now = new Date(),
): Promise<{ applied: boolean; report: AutomationRuleMigrationReport }> {
  const { report, backfills } = await analyzeAutomationRules(db);
  if (!report.canMigrateSafely) throw new AutomationMigrationBlockedError(report.conflicts);
  if (backfills.length > 0) {
    await db.collection('automation_rules').bulkWrite(
      backfills.map((item) => ({
        updateOne: {
          filter: { _id: item._id },
          update: {
            $set: {
              ruleFamilyId: item.ruleFamilyId,
              definitionVersion: item.definitionVersion,
            },
          },
        },
      })),
    );
  }
  // Infrastructure lock collection for vehicle-wide write barriers: no domain data, no secondary
  // index and no TTL. Creation is idempotent; the first barrier upsert would also create it.
  try {
    await db.createCollection(AUTOMATION_CONCURRENCY_BARRIER_COLLECTION);
  } catch (error) {
    if (!(error instanceof Error) || !/already exists|NamespaceExists/i.test(error.message)) {
      throw error;
    }
  }
  const indexPlan =
    CRITICAL_INDEXES.find(({ collection }) => collection === 'automation_rules')?.indexes ?? [];
  for (const name of report.missingIndexes.map((value) => value.split('.')[1])) {
    const index = indexPlan.find((candidate) => candidate.name === name);
    if (!index) continue;
    await db.collection('automation_rules').createIndex(index.key, {
      name: index.name,
      ...(index.unique ? { unique: true } : {}),
      ...(index.partialFilterExpression
        ? { partialFilterExpression: index.partialFilterExpression }
        : {}),
    });
  }
  const ruleIssues = (await findCriticalAutomationIndexIssues(db)).filter((issue) =>
    issue.includes('automation_rules'),
  );
  if (ruleIssues.length > 0) throw new AutomationMigrationBlockedError(ruleIssues);
  if (report.migrationRecorded) return { applied: false, report };
  await db
    .collection<{ _id: string; appliedAt: Date; ticket: string }>(AUTOMATION_MIGRATION_COLLECTION)
    .insertOne({ _id: AUTOMATION_RULES_MIGRATION_ID, appliedAt: now, ticket: 'TKT-020' });
  return { applied: true, report };
}

export async function postflightAutomationRuleMigration(
  db: MongoDb,
): Promise<{ ready: boolean; migrationRecorded: boolean; issues: string[] }> {
  const report = await analyzeAutomationRules(db);
  const issues = [
    ...report.report.conflicts,
    ...report.report.missingIndexes.map((name) => `Missing or invalid index ${name}`),
    ...(report.report.backfills > 0 ? [`${report.report.backfills} rules require backfill`] : []),
  ];
  return {
    ready: report.report.migrationRecorded && issues.length === 0,
    migrationRecorded: report.report.migrationRecorded,
    issues,
  };
}
