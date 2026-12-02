import type { ClientSession, Types } from 'mongoose';
import { runInAutomationTransaction } from '../database/transaction.js';
import {
  assertModuleDisableAllowed,
  assertModuleEnablementAllowed,
  assertModuleRetireAllowed,
} from '../domain/vehicle-module-lifecycle.js';
import {
  DISPLAY_NAME_MAX_LENGTH,
  MODULE_RETIREMENT_REASONS,
  VEHICLE_MODULE_KINDS,
  type ModuleRetirementReason,
  type VehicleModuleKind,
} from '../models/automation-constants.js';
import { AutomationRuleModel } from '../models/automation-rule.model.js';
import {
  authorizeVehicleModuleEnableQuery,
  VehicleModuleModel,
  type VehicleModule,
} from '../models/vehicle-module.model.js';
import { AutomationServiceError, isDuplicateKeyError } from './automation-errors.js';

type ObjectIdLike = Types.ObjectId | string;
type PersistedVehicleModule = VehicleModule & { _id: Types.ObjectId };

function withAutomationSession<T>(
  session: ClientSession | undefined,
  work: (activeSession: ClientSession) => Promise<T>,
): Promise<T> {
  return session ? work(session) : runInAutomationTransaction(work);
}

export interface VehicleModuleMetadataInput {
  displayName: string | null;
}

function validatedMetadata(metadata?: VehicleModuleMetadataInput): VehicleModuleMetadataInput {
  const candidate = metadata ?? { displayName: null };
  if (
    Object.keys(candidate).length !== 1 ||
    !Object.hasOwn(candidate, 'displayName') ||
    !(
      candidate.displayName === null ||
      (typeof candidate.displayName === 'string' &&
        candidate.displayName.trim() === candidate.displayName &&
        candidate.displayName.length >= 1 &&
        candidate.displayName.length <= DISPLAY_NAME_MAX_LENGTH)
    )
  ) {
    throw new AutomationServiceError(
      'INVALID_METADATA',
      'metadata.displayName must be null or a non-empty trimmed display name',
    );
  }
  return candidate;
}

export interface CreateVehicleModuleInput {
  vehicleId: ObjectIdLike;
  deviceId: ObjectIdLike;
  kind: VehicleModuleKind;
  capabilityKey: string;
  actorUserId: ObjectIdLike;
  metadata?: VehicleModuleMetadataInput;
}

export async function createVehicleModule(
  input: CreateVehicleModuleInput,
  session?: ClientSession,
): Promise<PersistedVehicleModule> {
  if (!(VEHICLE_MODULE_KINDS as readonly string[]).includes(input.kind)) {
    throw new AutomationServiceError('CAPABILITY_INCOMPATIBLE', 'Unsupported module kind');
  }
  try {
    const module = new VehicleModuleModel({
      vehicleId: input.vehicleId,
      deviceId: input.deviceId,
      kind: input.kind,
      capabilityKey: input.capabilityKey,
      metadata: validatedMetadata(input.metadata),
      createdByUserId: input.actorUserId,
    });
    await module.save({ session });
    return module.toObject();
  } catch (error) {
    if (isDuplicateKeyError(error)) {
      throw new AutomationServiceError(
        'DUPLICATE_MODULE',
        'A current module already exists for this device and capability',
        { cause: error },
      );
    }
    throw error;
  }
}

export interface UpdateVehicleModuleMetadataInput {
  moduleId: ObjectIdLike;
  expectedRevision: number;
  metadata: VehicleModuleMetadataInput;
  actorUserId: ObjectIdLike;
}

export async function updateVehicleModuleMetadata(
  input: UpdateVehicleModuleMetadataInput,
  session?: ClientSession,
): Promise<PersistedVehicleModule> {
  const metadata = validatedMetadata(input.metadata);
  return withAutomationSession(session, async (activeSession) => {
    const module = await VehicleModuleModel.findOneAndUpdate(
      { _id: input.moduleId, revision: input.expectedRevision },
      { $set: { metadata }, $inc: { revision: 1 } },
      { session: activeSession, returnDocument: 'after' },
    ).lean();
    if (!module) throw await moduleCompareAndSwapFailure(input.moduleId, activeSession);
    return module;
  });
}

export interface VerifiedCapabilityEvidenceInput {
  capabilityVersion: number;
  firmwareVersion: string;
  verifiedAt: Date;
  expiresAt: Date;
  source: 'device-service';
}

export interface EnableVehicleModuleInput {
  moduleId: ObjectIdLike;
  expectedRevision: number;
  evidence: VerifiedCapabilityEvidenceInput;
  actorUserId: ObjectIdLike;
  now?: Date;
}

export async function enableVehicleModule(
  input: EnableVehicleModuleInput,
  session?: ClientSession,
): Promise<PersistedVehicleModule> {
  const now = input.now ?? new Date();
  return withAutomationSession(session, async (activeSession) => {
    const current = await VehicleModuleModel.findById(input.moduleId).session(activeSession).lean();
    if (!current) throw new AutomationServiceError('MODULE_NOT_FOUND', 'Module not found');
    if (current.revision !== input.expectedRevision) {
      throw new AutomationServiceError('REVISION_CONFLICT', 'Module revision has changed');
    }
    if (current.status === 'ENABLED') return current;
    if (current.status === 'RETIRED') {
      throw new AutomationServiceError('MODULE_RETIRED', 'Module is retired');
    }
    const capabilityVerification = { status: 'VERIFIED' as const, ...input.evidence };
    assertModuleEnablementAllowed(
      {
        status: current.status,
        capabilityVerification,
        desiredConfigurationVersion: current.desiredConfigurationVersion ?? null,
      },
      now,
    );
    const module = await authorizeVehicleModuleEnableQuery(
      VehicleModuleModel.findOneAndUpdate(
        {
          _id: current._id,
          revision: input.expectedRevision,
          desiredConfigurationVersion: current.desiredConfigurationVersion as number,
        },
        {
          $set: { status: 'ENABLED', capabilityVerification },
          $inc: { revision: 1 },
        },
        { session: activeSession, returnDocument: 'after' },
      ),
    ).lean();
    if (!module) throw await moduleCompareAndSwapFailure(current._id, activeSession);
    return module;
  });
}

export interface DisableVehicleModuleInput {
  moduleId: ObjectIdLike;
  expectedRevision: number;
  actorUserId: ObjectIdLike;
}

export async function disableVehicleModule(
  input: DisableVehicleModuleInput,
  session?: ClientSession,
): Promise<PersistedVehicleModule> {
  return withAutomationSession(session, async (activeSession) => {
    const current = await VehicleModuleModel.findById(input.moduleId).session(activeSession).lean();
    if (!current) throw new AutomationServiceError('MODULE_NOT_FOUND', 'Module not found');
    if (current.revision !== input.expectedRevision) {
      throw new AutomationServiceError('REVISION_CONFLICT', 'Module revision has changed');
    }
    if (current.status === 'DISABLED') return current;
    if (current.status === 'RETIRED') {
      throw new AutomationServiceError('MODULE_RETIRED', 'Module is retired');
    }
    assertModuleDisableAllowed(current);
    const module = await VehicleModuleModel.findOneAndUpdate(
      { _id: current._id, revision: input.expectedRevision },
      { $set: { status: 'DISABLED' }, $inc: { revision: 1 } },
      { session: activeSession, returnDocument: 'after' },
    ).lean();
    if (!module) throw await moduleCompareAndSwapFailure(current._id, activeSession);
    return module;
  });
}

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
  session?: ClientSession,
): Promise<{ module: VehicleModule & { _id: Types.ObjectId }; archivedRuleIds: Types.ObjectId[] }> {
  if (!(MODULE_RETIREMENT_REASONS as readonly string[]).includes(input.reason)) {
    throw new AutomationServiceError('INVALID_TRANSITION', 'Unsupported retirement reason');
  }
  const now = input.now ?? new Date();
  return withAutomationSession(session, async (activeSession) => {
    const current = await VehicleModuleModel.findById(input.moduleId).session(activeSession).lean();
    if (!current) throw new AutomationServiceError('MODULE_NOT_FOUND', 'Module not found');
    if (current.revision !== input.expectedRevision) {
      throw new AutomationServiceError('REVISION_CONFLICT', 'Module revision has changed');
    }
    if (current.status === 'RETIRED') {
      return { module: current, archivedRuleIds: [] };
    }
    assertModuleRetireAllowed(current);
    const module = await VehicleModuleModel.findOneAndUpdate(
      { _id: current._id, revision: input.expectedRevision },
      {
        $set: {
          status: 'RETIRED',
          retiredAt: now,
          retiredByUserId: input.actorUserId,
          retirementReason: input.reason,
        },
        $inc: { revision: 1 },
      },
      { session: activeSession, returnDocument: 'after' },
    ).lean();
    if (!module) throw await moduleCompareAndSwapFailure(input.moduleId, activeSession);

    const openRules = await AutomationRuleModel.find({
      moduleId: module._id,
      status: { $in: ['DRAFT', 'DISABLED'] },
    })
      .select({ _id: 1, revision: 1 })
      .session(activeSession)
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
        { session: activeSession },
      );
      if (result.modifiedCount !== 1) {
        throw new AutomationServiceError('REVISION_CONFLICT', 'Rule revision has changed');
      }
    }
    return { module, archivedRuleIds: openRules.map((rule) => rule._id) };
  });
}
