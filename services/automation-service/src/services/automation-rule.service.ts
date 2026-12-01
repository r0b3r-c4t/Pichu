import type { ClientSession, Types } from 'mongoose';
import { runInAutomationTransaction } from '../database/transaction.js';
import {
  isRuleCatalog,
  PRODUCTION_RULE_CATALOG,
  validateRuleDefinition,
  type RuleCatalog,
} from '../domain/catalogs.js';
import type { RuleArchiveReason } from '../models/automation-constants.js';
import {
  AutomationRuleModel,
  RULE_CATALOG_LOCAL,
  type AutomationRule,
} from '../models/automation-rule.model.js';
import { VehicleModuleModel } from '../models/vehicle-module.model.js';
import { AutomationServiceError, isDuplicateKeyError } from './automation-errors.js';
import { moduleCompareAndSwapFailure } from './vehicle-module.service.js';

type ObjectIdLike = Types.ObjectId | string;
export type AutomationRuleRecord = AutomationRule & { _id: Types.ObjectId };

export interface RuleDefinitionInput {
  kind: string;
  schemaVersion: number;
  spec: Record<string, unknown>;
}

interface CreateRuleInput {
  vehicleId: ObjectIdLike;
  moduleId: ObjectIdLike | null;
  definition: RuleDefinitionInput;
  actorUserId: ObjectIdLike;
  supersedesRuleId?: ObjectIdLike | null;
}

async function insertDraftRule(
  input: CreateRuleInput,
  catalog: RuleCatalog,
  session: ClientSession,
): Promise<AutomationRuleRecord> {
  const { definitionHash } = validateRuleDefinition(catalog, input.definition);
  if (input.moduleId !== null) {
    // Touching the module makes a concurrent retirement conflict instead of missing this rule.
    const module = await VehicleModuleModel.findById(input.moduleId)
      .select({ revision: 1 })
      .session(session)
      .lean();
    if (!module) throw new AutomationServiceError('MODULE_NOT_FOUND', 'Module not found');
    const touched = await VehicleModuleModel.updateOne(
      { _id: module._id, revision: module.revision },
      { $inc: { revision: 1 } },
      { session },
    );
    if (touched.modifiedCount !== 1) throw await moduleCompareAndSwapFailure(module._id, session);
  }
  const rule = new AutomationRuleModel({
    vehicleId: input.vehicleId,
    moduleId: input.moduleId,
    definition: input.definition,
    definitionHash,
    supersedesRuleId: input.supersedesRuleId ?? null,
    createdByUserId: input.actorUserId,
  });
  rule.$locals[RULE_CATALOG_LOCAL] = catalog;
  try {
    await rule.save({ session });
  } catch (error) {
    if (isDuplicateKeyError(error)) {
      throw new AutomationServiceError('RULE_ALREADY_SUPERSEDED', 'Rule already has a successor', {
        cause: error,
      });
    }
    throw error;
  }
  return rule.toObject();
}

function resolveCatalog(catalog: RuleCatalog | undefined): RuleCatalog {
  const resolved = catalog ?? PRODUCTION_RULE_CATALOG;
  if (!isRuleCatalog(resolved)) throw new TypeError('Unrecognized rule catalog');
  return resolved;
}

/**
 * Foundation primitives with no route: rule administration and activation are TKT-020, and no
 * transition here executes or activates a rule. Callers are responsible for authorization.
 */
export async function createDraftAutomationRule(
  input: Omit<CreateRuleInput, 'supersedesRuleId'> & { catalog?: RuleCatalog },
): Promise<AutomationRuleRecord> {
  const catalog = resolveCatalog(input.catalog);
  return runInAutomationTransaction((session) => insertDraftRule(input, catalog, session));
}

/** Explains a failed rule CAS from a fresh read inside the same transaction. */
async function ruleCompareAndSwapFailure(
  ruleId: ObjectIdLike,
  expectedRevision: number,
  session: ClientSession,
): Promise<AutomationServiceError> {
  const current = await AutomationRuleModel.findById(ruleId)
    .select({ status: 1, revision: 1 })
    .session(session)
    .lean();
  if (!current) return new AutomationServiceError('RULE_NOT_FOUND', 'Rule not found');
  if (current.status === 'ARCHIVED') {
    return new AutomationServiceError('RULE_ARCHIVED', 'Rule is archived');
  }
  if (current.revision !== expectedRevision) {
    return new AutomationServiceError('REVISION_CONFLICT', 'Rule revision has changed');
  }
  return new AutomationServiceError('INVALID_TRANSITION', 'Rule cannot make this transition');
}

export async function disableAutomationRule(input: {
  ruleId: ObjectIdLike;
  expectedRevision: number;
}): Promise<AutomationRuleRecord> {
  return runInAutomationTransaction(async (session) => {
    const rule = await AutomationRuleModel.findOneAndUpdate(
      { _id: input.ruleId, revision: input.expectedRevision },
      { $set: { status: 'DISABLED' }, $inc: { revision: 1 } },
      { session, returnDocument: 'after' },
    ).lean();
    if (!rule) throw await ruleCompareAndSwapFailure(input.ruleId, input.expectedRevision, session);
    return rule;
  });
}

async function archiveRule(
  input: {
    ruleId: ObjectIdLike;
    expectedRevision: number;
    actorUserId: ObjectIdLike;
    reason: RuleArchiveReason;
    now: Date;
  },
  session: ClientSession,
): Promise<AutomationRuleRecord> {
  const rule = await AutomationRuleModel.findOneAndUpdate(
    { _id: input.ruleId, revision: input.expectedRevision },
    {
      $set: {
        status: 'ARCHIVED',
        archivedAt: input.now,
        archivedByUserId: input.actorUserId,
        archiveReason: input.reason,
      },
      $inc: { revision: 1 },
    },
    { session, returnDocument: 'after' },
  ).lean();
  if (!rule) throw await ruleCompareAndSwapFailure(input.ruleId, input.expectedRevision, session);
  return rule;
}

export async function archiveAutomationRule(input: {
  ruleId: ObjectIdLike;
  expectedRevision: number;
  actorUserId: ObjectIdLike;
  now?: Date;
}): Promise<AutomationRuleRecord> {
  const now = input.now ?? new Date();
  return runInAutomationTransaction((session) =>
    archiveRule({ ...input, reason: 'ADMINISTRATIVE', now }, session),
  );
}

/** Archives the predecessor as SUPERSEDED and creates its single successor atomically. */
export async function supersedeAutomationRule(input: {
  ruleId: ObjectIdLike;
  expectedRevision: number;
  definition: RuleDefinitionInput;
  actorUserId: ObjectIdLike;
  catalog?: RuleCatalog;
  now?: Date;
}): Promise<{ predecessor: AutomationRuleRecord; successor: AutomationRuleRecord }> {
  const catalog = resolveCatalog(input.catalog);
  const now = input.now ?? new Date();
  return runInAutomationTransaction(async (session) => {
    validateRuleDefinition(catalog, input.definition);
    const predecessor = await archiveRule(
      {
        ruleId: input.ruleId,
        expectedRevision: input.expectedRevision,
        actorUserId: input.actorUserId,
        reason: 'SUPERSEDED',
        now,
      },
      session,
    );
    const successor = await insertDraftRule(
      {
        vehicleId: predecessor.vehicleId,
        moduleId: predecessor.moduleId ?? null,
        definition: input.definition,
        actorUserId: input.actorUserId,
        supersedesRuleId: predecessor._id,
      },
      catalog,
      session,
    );
    return { predecessor, successor };
  });
}
