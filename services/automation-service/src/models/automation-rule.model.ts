import mongoose, { Schema, type InferSchemaType, type Model } from 'mongoose';
import {
  automationRuleHash,
  isRuleCatalog,
  PRODUCTION_RULE_CATALOG,
  validateRuleDefinition,
  type RuleCatalog,
} from '../domain/catalogs.js';
import { SHA256_DIGEST_PATTERN } from '../domain/canonical-json.js';
import { AutomationServiceError } from '../services/automation-errors.js';
import {
  AUTOMATION_RULE_STATUSES,
  CURRENT_VEHICLE_MODULE_STATUSES,
  RULE_ARCHIVE_REASONS,
  RULE_KIND_PATTERN,
} from './automation-constants.js';
import { VehicleModuleModel } from './vehicle-module.model.js';
import {
  assertCompareAndSwapFilter,
  assertGuardableUpdate,
  AutomationWriteProtectionError,
  exactRevisionedSet,
  isNonNegativeSafeInteger,
  isObjectId,
  isPositiveSafeInteger,
  isValidDate,
  type GuardedUpdateQuery,
} from './write-guards.js';

/** `$locals` key through which the rule store hands its branded catalog to the guard. */
export const RULE_CATALOG_LOCAL = 'ruleCatalog';

/** Discriminated by `kind` + `schemaVersion`; the spec shape is owned by the closed catalog. */
const ruleDefinitionSchema = new Schema(
  {
    kind: { type: String, required: true, immutable: true, match: RULE_KIND_PATTERN },
    schemaVersion: { type: Number, required: true, immutable: true },
    spec: { type: Schema.Types.Mixed, required: true, immutable: true },
  },
  { _id: false, minimize: false },
);

const automationRuleSchema = new Schema(
  {
    vehicleId: { type: Schema.Types.ObjectId, required: true, immutable: true },
    moduleId: { type: Schema.Types.ObjectId, default: null, immutable: true },
    definition: { type: ruleDefinitionSchema, required: true, immutable: true },
    definitionHash: {
      type: String,
      required: true,
      immutable: true,
      match: SHA256_DIGEST_PATTERN,
    },
    supersedesRuleId: { type: Schema.Types.ObjectId, default: null, immutable: true },
    status: { type: String, enum: AUTOMATION_RULE_STATUSES, required: true, default: 'DRAFT' },
    revision: { type: Number, required: true, default: 0 },
    createdByUserId: { type: Schema.Types.ObjectId, required: true, immutable: true },
    archivedAt: { type: Date, default: null },
    archivedByUserId: { type: Schema.Types.ObjectId, default: null },
    archiveReason: { type: String, default: null },
  },
  { timestamps: true, versionKey: false, minimize: false },
);

/** A rule is superseded by at most one successor. */
automationRuleSchema.index(
  { supersedesRuleId: 1 },
  {
    name: 'automation_rule_successor_unique',
    unique: true,
    partialFilterExpression: { supersedesRuleId: { $type: 'objectId' } },
  },
);
automationRuleSchema.index(
  { vehicleId: 1, status: 1 },
  { name: 'automation_rule_vehicle_status_idx' },
);
automationRuleSchema.index(
  { moduleId: 1, status: 1 },
  { name: 'automation_rule_module_status_idx' },
);

interface AutomationRuleSnapshot {
  definition?: { kind?: unknown; schemaVersion?: unknown; spec?: unknown } | null;
  definitionHash?: unknown;
  status?: unknown;
  revision?: unknown;
  archivedAt?: unknown;
  archivedByUserId?: unknown;
  archiveReason?: unknown;
}

export function automationRuleInvariantIssue(rule: AutomationRuleSnapshot): string | null {
  const definition = rule.definition;
  if (
    !definition ||
    typeof definition.kind !== 'string' ||
    !RULE_KIND_PATTERN.test(definition.kind) ||
    !isPositiveSafeInteger(definition.schemaVersion)
  ) {
    return 'Rule definition requires a valid kind and schemaVersion';
  }
  let expectedHash: string;
  try {
    expectedHash = automationRuleHash(definition.kind, definition.schemaVersion, definition.spec);
  } catch {
    return 'Rule spec is not canonical JSON';
  }
  if (rule.definitionHash !== expectedHash) return 'definitionHash does not match the definition';
  if (!(AUTOMATION_RULE_STATUSES as readonly unknown[]).includes(rule.status)) {
    return 'Unknown rule status';
  }
  if (!isNonNegativeSafeInteger(rule.revision)) return 'revision must be a non-negative integer';
  const archived = rule.status === 'ARCHIVED';
  const auditComplete =
    isValidDate(rule.archivedAt) &&
    isObjectId(rule.archivedByUserId) &&
    (RULE_ARCHIVE_REASONS as readonly unknown[]).includes(rule.archiveReason);
  const auditEmpty =
    rule.archivedAt === null && rule.archivedByUserId === null && rule.archiveReason === null;
  if (archived ? !auditComplete : !auditEmpty) {
    return 'Archive audit must be complete exactly when the rule is ARCHIVED';
  }
  return null;
}

automationRuleSchema.pre('validate', function validateRuleInvariants() {
  const issue = automationRuleInvariantIssue(this);
  if (issue) this.invalidate('definition', issue);
});

/**
 * Creation only: DRAFT at revision 0, validated against the closed catalog (empty in production
 * unless the store attached a branded one). Module and predecessor references are checked inside
 * the caller's session; a successor requires a predecessor ARCHIVED as SUPERSEDED with the same
 * vehicle and module. Runs even with `validateBeforeSave: false`.
 */
automationRuleSchema.pre('save', async function guardRuleSave() {
  if (!this.isNew) {
    if (this.modifiedPaths().length > 0) {
      throw new AutomationWriteProtectionError(
        'Persisted automation rules change only through compare-and-swap transitions',
      );
    }
    return;
  }
  const issue = automationRuleInvariantIssue(this);
  if (issue) throw new AutomationWriteProtectionError(issue);
  if (this.status !== 'DRAFT' || this.revision !== 0) {
    throw new AutomationWriteProtectionError('New automation rules must be DRAFT at revision 0');
  }
  const candidate: unknown = this.$locals[RULE_CATALOG_LOCAL];
  const catalog: RuleCatalog = isRuleCatalog(candidate) ? candidate : PRODUCTION_RULE_CATALOG;
  try {
    validateRuleDefinition(catalog, {
      kind: this.definition.kind,
      schemaVersion: this.definition.schemaVersion,
      spec: this.definition.spec,
    });
  } catch (error) {
    if (error instanceof AutomationServiceError) {
      throw new AutomationWriteProtectionError(error.message, { cause: error });
    }
    throw error;
  }
  const session = this.$session() ?? null;
  if (this.moduleId) {
    const module = await VehicleModuleModel.findById(this.moduleId)
      .select({ vehicleId: 1, status: 1 })
      .session(session)
      .lean();
    if (
      !module ||
      !(CURRENT_VEHICLE_MODULE_STATUSES as readonly string[]).includes(module.status) ||
      !module.vehicleId.equals(this.vehicleId)
    ) {
      throw new AutomationWriteProtectionError(
        'Rule must reference a current module of the same vehicle',
      );
    }
  }
  if (this.supersedesRuleId) {
    const predecessor = await AutomationRuleModel.findById(this.supersedesRuleId)
      .select({ vehicleId: 1, moduleId: 1, status: 1, archiveReason: 1 })
      .session(session)
      .lean();
    const predecessorModuleId = predecessor?.moduleId ?? null;
    const currentModuleId = this.moduleId ?? null;
    const sameModule =
      predecessorModuleId === null
        ? currentModuleId === null
        : currentModuleId !== null && predecessorModuleId.equals(currentModuleId);
    if (
      !predecessor ||
      !predecessor.vehicleId.equals(this.vehicleId) ||
      !sameModule ||
      predecessor.status !== 'ARCHIVED' ||
      predecessor.archiveReason !== 'SUPERSEDED'
    ) {
      throw new AutomationWriteProtectionError(
        'A successor requires a predecessor archived as SUPERSEDED for the same vehicle and module',
      );
    }
  }
});

const DISABLE_PATHS = ['status'] as const;
const ARCHIVE_PATHS = ['status', 'archivedAt', 'archivedByUserId', 'archiveReason'] as const;

/**
 * Mongoose write guard. Definitions are immutable; persisted rules change only through CAS
 * transitions on one document selected by `_id` and revision, with `$inc: { revision: 1 }`:
 * DRAFT → DISABLED (`$set` of exactly `status`), and DRAFT | DISABLED → ARCHIVED (`$set` of
 * exactly `status` plus complete archive audit). ARCHIVED is terminal. No transition activates or
 * executes a rule. Same ODM-only limits as the other models.
 */
function guardAutomationRuleUpdate(query: GuardedUpdateQuery): void {
  const update = assertGuardableUpdate(query, 'automation rule');
  assertCompareAndSwapFilter(query, 'Automation rule');

  const disable = exactRevisionedSet(update, DISABLE_PATHS);
  if (disable?.status === 'DISABLED') {
    query.and([{ status: 'DRAFT' }]);
    return;
  }
  const archive = exactRevisionedSet(update, ARCHIVE_PATHS);
  if (
    archive?.status === 'ARCHIVED' &&
    isValidDate(archive.archivedAt) &&
    isObjectId(archive.archivedByUserId) &&
    (RULE_ARCHIVE_REASONS as readonly unknown[]).includes(archive.archiveReason)
  ) {
    query.and([
      {
        status: { $in: ['DRAFT', 'DISABLED'] },
        archivedAt: null,
        archivedByUserId: null,
        archiveReason: null,
      },
    ]);
    return;
  }
  throw new AutomationWriteProtectionError(
    'Automation rules change only through CAS disable or archive transitions',
  );
}

automationRuleSchema.pre(['updateOne', 'findOneAndUpdate'], function guardSingleRuleUpdate() {
  guardAutomationRuleUpdate(this);
});

function rejectBulkRuleWrite(): never {
  throw new AutomationWriteProtectionError(
    'Automation rules cannot be bulk-updated, replaced or bulk-written',
  );
}

automationRuleSchema.pre('updateMany', rejectBulkRuleWrite);
automationRuleSchema.pre(['replaceOne', 'findOneAndReplace'], rejectBulkRuleWrite);
automationRuleSchema.pre('bulkWrite', rejectBulkRuleWrite);
automationRuleSchema.pre('insertMany', rejectBulkRuleWrite);

function rejectRuleDeletion(): never {
  throw new AutomationWriteProtectionError(
    'Automation rules are never deleted; archive is terminal',
  );
}

automationRuleSchema.pre(
  ['deleteOne', 'deleteMany', 'findOneAndDelete'],
  { document: false, query: true },
  rejectRuleDeletion,
);
automationRuleSchema.pre('deleteOne', { document: true, query: false }, rejectRuleDeletion);

export type AutomationRule = InferSchemaType<typeof automationRuleSchema>;

export const AutomationRuleModel: Model<AutomationRule> =
  (mongoose.models.AutomationRule as Model<AutomationRule> | undefined) ??
  mongoose.model<AutomationRule>('AutomationRule', automationRuleSchema, 'automation_rules');
