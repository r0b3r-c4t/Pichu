import { Types, type ClientSession } from 'mongoose';
import { runInAutomationTransaction } from '../database/transaction.js';
import {
  isRuleCatalog,
  PRODUCTION_RULE_CATALOG,
  validateRuleDefinition,
  type RuleCatalog,
} from '../domain/catalogs.js';
import {
  CURRENT_AUTOMATION_RULE_STATUSES,
  type RuleArchiveReason,
} from '../models/automation-constants.js';
import {
  AutomationRuleModel,
  RULE_CATALOG_LOCAL,
  type AutomationRule,
} from '../models/automation-rule.model.js';
import { VehicleModuleModel } from '../models/vehicle-module.model.js';
import {
  touchConcurrencyBarrier,
  vehicleOpenRulesBarrierId,
} from '../models/automation-concurrency-barrier.model.js';
import { AutomationServiceError, isDuplicateKeyError } from './automation-errors.js';
import { moduleCompareAndSwapFailure } from './vehicle-module.service.js';

type ObjectIdLike = Types.ObjectId | string;
export type AutomationRuleRecord = AutomationRule & { _id: Types.ObjectId };
export const MAX_OPEN_RULES_PER_MODULE = 20;
export const MAX_OPEN_RULES_PER_VEHICLE = 100;

export interface RuleDefinitionInput {
  kind: string;
  schemaVersion: number;
  spec: Record<string, unknown>;
}

interface CreateRuleInput {
  vehicleId: ObjectIdLike;
  moduleId: ObjectIdLike;
  definition: RuleDefinitionInput;
  actorUserId: ObjectIdLike;
  supersedesRuleId?: ObjectIdLike | null;
  ruleFamilyId?: Types.ObjectId;
  definitionVersion?: number;
}

const DEFINITION_INDEX = 'automation_rule_current_module_definition_unique';
const SUCCESSOR_INDEXES = [
  'automation_rule_successor_unique',
  'automation_rule_current_family_unique',
  'automation_rule_family_definition_version_unique',
] as const;

/**
 * Maps an E11000 on `automation_rules` to its meaning. The index name in the server message is
 * authoritative; `keyPattern` is the fallback. Anything unrecognized is NOT disguised.
 */
export function classifyRuleDuplicateKey(error: {
  message?: string;
  keyPattern?: Record<string, unknown>;
}): 'DEFINITION' | 'SUCCESSOR' | 'UNKNOWN' {
  const message = typeof error.message === 'string' ? error.message : '';
  if (message.includes(DEFINITION_INDEX)) return 'DEFINITION';
  if (SUCCESSOR_INDEXES.some((name) => message.includes(name))) return 'SUCCESSOR';
  const keys = Object.keys(error.keyPattern ?? {}).sort();
  if (keys.length === 2 && keys[0] === 'definitionHash' && keys[1] === 'moduleId') {
    return 'DEFINITION';
  }
  if (keys.length === 1 && (keys[0] === 'supersedesRuleId' || keys[0] === 'ruleFamilyId')) {
    return 'SUCCESSOR';
  }
  if (keys.length === 2 && keys[0] === 'definitionVersion' && keys[1] === 'ruleFamilyId') {
    return 'SUCCESSOR';
  }
  return 'UNKNOWN';
}

async function insertDraftRule(
  input: CreateRuleInput,
  catalog: RuleCatalog,
  session: ClientSession,
): Promise<AutomationRuleRecord> {
  const { definitionHash } = validateRuleDefinition(catalog, input.definition);
  // This write barrier serializes rule creation with module retirement and sibling rule creates.
  const module = await VehicleModuleModel.findById(input.moduleId)
    .select({ revision: 1, status: 1, vehicleId: 1 })
    .session(session)
    .lean();
  if (!module) throw new AutomationServiceError('MODULE_NOT_FOUND', 'Module not found');
  if (module.status === 'RETIRED') {
    throw new AutomationServiceError('MODULE_RETIRED', 'Module is retired');
  }
  if (!module.vehicleId.equals(input.vehicleId)) {
    throw new AutomationServiceError('MODULE_NOT_FOUND', 'Module does not belong to the vehicle');
  }
  const touched = await VehicleModuleModel.updateOne(
    { _id: module._id, revision: module.revision },
    { $inc: { revision: 1 } },
    { session },
  );
  if (touched.modifiedCount !== 1) throw await moduleCompareAndSwapFailure(module._id, session);

  // Vehicle-wide write barrier, taken BEFORE any count. Creates on different modules of the same
  // vehicle only conflict here, so the loser is retried against a fresh snapshot and observes the
  // winner's committed rule. Together with the module barrier above, both ceilings are exact.
  await touchConcurrencyBarrier(vehicleOpenRulesBarrierId(module.vehicleId), session);

  const current = { status: { $in: [...CURRENT_AUTOMATION_RULE_STATUSES] } };
  const [moduleRules, vehicleRules] = await Promise.all([
    AutomationRuleModel.countDocuments({ moduleId: module._id, ...current }).session(session),
    AutomationRuleModel.countDocuments({ vehicleId: module.vehicleId, ...current }).session(
      session,
    ),
  ]);
  if (moduleRules >= MAX_OPEN_RULES_PER_MODULE) {
    throw new AutomationServiceError('LIMIT_EXCEEDED', 'Module open-rule limit exceeded');
  }
  if (vehicleRules >= MAX_OPEN_RULES_PER_VEHICLE) {
    throw new AutomationServiceError('LIMIT_EXCEEDED', 'Vehicle open-rule limit exceeded');
  }
  const rule = new AutomationRuleModel({
    vehicleId: input.vehicleId,
    moduleId: input.moduleId,
    ruleFamilyId: input.ruleFamilyId ?? new Types.ObjectId(),
    definitionVersion: input.definitionVersion ?? 1,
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
      const kind = classifyRuleDuplicateKey(error);
      if (kind === 'DEFINITION') {
        throw new AutomationServiceError(
          'DUPLICATE_RULE_DEFINITION',
          'An open rule with the same definition already exists in this module',
          { cause: error },
        );
      }
      if (kind === 'SUCCESSOR') {
        throw new AutomationServiceError(
          'RULE_ALREADY_SUPERSEDED',
          'Rule already has a successor',
          { cause: error },
        );
      }
    }
    throw error;
  }
  return rule.toObject();
}

/**
 * Joins the caller's transaction when one is supplied (idempotent HTTP mutations must commit the
 * rule write and the replay receipt together) and opens a dedicated one otherwise.
 */
function withRuleSession<T>(
  session: ClientSession | undefined,
  work: (activeSession: ClientSession) => Promise<T>,
): Promise<T> {
  return session ? work(session) : runInAutomationTransaction(work);
}

function resolveCatalog(catalog: RuleCatalog | undefined): RuleCatalog {
  const resolved = catalog ?? PRODUCTION_RULE_CATALOG;
  if (!isRuleCatalog(resolved)) throw new TypeError('Unrecognized rule catalog');
  return resolved;
}

/**
 * Domain primitive. The caller supplies authorization and live technical-compatibility approval;
 * this boundary revalidates the closed definition catalog and never executes a physical action.
 */
export async function createDraftAutomationRule(
  input: Omit<CreateRuleInput, 'supersedesRuleId'> & { catalog?: RuleCatalog },
  session?: ClientSession,
): Promise<AutomationRuleRecord> {
  const catalog = resolveCatalog(input.catalog);
  return withRuleSession(session, (activeSession) =>
    insertDraftRule(input, catalog, activeSession),
  );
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

export async function disableAutomationRule(
  input: {
    ruleId: ObjectIdLike;
    expectedRevision: number;
  },
  externalSession?: ClientSession,
): Promise<AutomationRuleRecord> {
  return withRuleSession(externalSession, async (session) => {
    const rule = await AutomationRuleModel.findOneAndUpdate(
      { _id: input.ruleId, revision: input.expectedRevision },
      { $set: { status: 'DISABLED' }, $inc: { revision: 1 } },
      { session, returnDocument: 'after' },
    ).lean();
    if (!rule) throw await ruleCompareAndSwapFailure(input.ruleId, input.expectedRevision, session);
    return rule;
  });
}

export async function enableAutomationRule(
  input: {
    ruleId: ObjectIdLike;
    expectedRevision: number;
    catalog?: RuleCatalog;
  },
  externalSession?: ClientSession,
): Promise<AutomationRuleRecord> {
  const catalog = resolveCatalog(input.catalog);
  return withRuleSession(externalSession, async (session) => {
    const current = await AutomationRuleModel.findById(input.ruleId)
      .select({ definition: 1, status: 1, revision: 1 })
      .session(session)
      .lean();
    if (!current) throw new AutomationServiceError('RULE_NOT_FOUND', 'Rule not found');
    if (current.revision !== input.expectedRevision) {
      throw new AutomationServiceError('REVISION_CONFLICT', 'Rule revision has changed');
    }
    if (current.status === 'ARCHIVED') {
      throw new AutomationServiceError('RULE_ARCHIVED', 'Rule is archived');
    }
    const entry = catalog.find(current.definition.kind, current.definition.schemaVersion);
    const isolatedTestExecution =
      process.env.NODE_ENV === 'test' &&
      catalog !== PRODUCTION_RULE_CATALOG &&
      entry?.executionSupported === true;
    if (!isolatedTestExecution) {
      throw new AutomationServiceError(
        'EXECUTION_UNAVAILABLE',
        'Execution is unavailable for this rule definition',
      );
    }
    const rule = await AutomationRuleModel.findOneAndUpdate(
      { _id: input.ruleId, revision: input.expectedRevision },
      { $set: { status: 'ENABLED' }, $inc: { revision: 1 } },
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

export async function archiveAutomationRule(
  input: {
    ruleId: ObjectIdLike;
    expectedRevision: number;
    actorUserId: ObjectIdLike;
    now?: Date;
  },
  externalSession?: ClientSession,
): Promise<AutomationRuleRecord> {
  const now = input.now ?? new Date();
  return withRuleSession(externalSession, (session) =>
    archiveRule({ ...input, reason: 'ADMINISTRATIVE', now }, session),
  );
}

/** Archives the predecessor as SUPERSEDED and creates its single successor atomically. */
export async function supersedeAutomationRule(
  input: {
    ruleId: ObjectIdLike;
    expectedRevision: number;
    definition: RuleDefinitionInput;
    actorUserId: ObjectIdLike;
    catalog?: RuleCatalog;
    now?: Date;
  },
  externalSession?: ClientSession,
): Promise<
  | { outcome: 'NO_CHANGE'; predecessor: AutomationRuleRecord }
  | {
      outcome: 'SUPERSEDED';
      predecessor: AutomationRuleRecord;
      successor: AutomationRuleRecord;
    }
> {
  const catalog = resolveCatalog(input.catalog);
  const now = input.now ?? new Date();
  return withRuleSession(externalSession, async (session) => {
    const { definitionHash } = validateRuleDefinition(catalog, input.definition);
    const current = await AutomationRuleModel.findById(input.ruleId).session(session).lean();
    if (!current) throw new AutomationServiceError('RULE_NOT_FOUND', 'Rule not found');
    if (current.status === 'ARCHIVED') {
      throw new AutomationServiceError('RULE_ARCHIVED', 'Rule is archived');
    }
    if (current.revision !== input.expectedRevision) {
      throw new AutomationServiceError('REVISION_CONFLICT', 'Rule revision has changed');
    }
    if (current.definitionHash === definitionHash) {
      return { outcome: 'NO_CHANGE', predecessor: current };
    }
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
        moduleId: predecessor.moduleId,
        ruleFamilyId: predecessor.ruleFamilyId,
        definitionVersion: predecessor.definitionVersion + 1,
        definition: input.definition,
        actorUserId: input.actorUserId,
        supersedesRuleId: predecessor._id,
      },
      catalog,
      session,
    );
    return { outcome: 'SUPERSEDED', predecessor, successor };
  });
}
