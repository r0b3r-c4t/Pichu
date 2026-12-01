import type { ClientSession, Types } from 'mongoose';
import { runInAutomationTransaction } from '../database/transaction.js';
import {
  MODULE_RETIREMENT_REASONS,
  type ModuleRetirementReason,
} from '../models/automation-constants.js';
import { AutomationRuleModel } from '../models/automation-rule.model.js';
import { VehicleModuleModel, type VehicleModule } from '../models/vehicle-module.model.js';
import { AutomationServiceError } from './automation-errors.js';

type ObjectIdLike = Types.ObjectId | string;

/** Explains a failed module CAS from a fresh read inside the same transaction. */
export async function moduleCompareAndSwapFailure(
  moduleId: ObjectIdLike,
  session: ClientSession,
): Promise<AutomationServiceError> {
  const current = await VehicleModuleModel.findById(moduleId)
    .select({ status: 1 })
    .session(session)
    .lean();
  if (!current) return new AutomationServiceError('MODULE_NOT_FOUND', 'Module not found');
  if (current.status === 'RETIRED') {
    return new AutomationServiceError('MODULE_RETIRED', 'Module is retired');
  }
  return new AutomationServiceError('REVISION_CONFLICT', 'Module revision has changed');
}

export interface RetireVehicleModuleInput {
  moduleId: ObjectIdLike;
  expectedRevision: number;
  actorUserId: ObjectIdLike;
  reason: ModuleRetirementReason;
  now?: Date;
}

/**
 * Foundation primitive with no route: authorization of the actor belongs to the future caller
 * (TKT-019+). Retirement is terminal and archives the module's open rules in the same
 * transaction, with the same actor and timestamp.
 */
export async function retireVehicleModule(
  input: RetireVehicleModuleInput,
): Promise<{ module: VehicleModule & { _id: Types.ObjectId }; archivedRuleIds: Types.ObjectId[] }> {
  if (!(MODULE_RETIREMENT_REASONS as readonly string[]).includes(input.reason)) {
    throw new AutomationServiceError('INVALID_TRANSITION', 'Unsupported retirement reason');
  }
  const now = input.now ?? new Date();
  return runInAutomationTransaction(async (session) => {
    const module = await VehicleModuleModel.findOneAndUpdate(
      { _id: input.moduleId, revision: input.expectedRevision },
      {
        $set: {
          status: 'RETIRED',
          retiredAt: now,
          retiredByUserId: input.actorUserId,
          retirementReason: input.reason,
        },
        $inc: { revision: 1 },
      },
      { session, returnDocument: 'after' },
    ).lean();
    if (!module) throw await moduleCompareAndSwapFailure(input.moduleId, session);

    const openRules = await AutomationRuleModel.find({
      moduleId: module._id,
      status: { $in: ['DRAFT', 'DISABLED'] },
    })
      .select({ _id: 1, revision: 1 })
      .session(session)
      .lean();
    for (const rule of openRules) {
      const result = await AutomationRuleModel.updateOne(
        { _id: rule._id, revision: rule.revision },
        {
          $set: {
            status: 'ARCHIVED',
            archivedAt: now,
            archivedByUserId: input.actorUserId,
            archiveReason: 'MODULE_RETIRED',
          },
          $inc: { revision: 1 },
        },
        { session },
      );
      if (result.modifiedCount !== 1) {
        throw new AutomationServiceError('REVISION_CONFLICT', 'Rule revision has changed');
      }
    }
    return { module, archivedRuleIds: openRules.map((rule) => rule._id) };
  });
}
