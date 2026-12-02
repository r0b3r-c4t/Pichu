import type { ClientSession, Types } from 'mongoose';
import { runInAutomationTransaction } from '../database/transaction.js';
import {
  isConfigurationCatalog,
  PRODUCTION_CONFIGURATION_CATALOG,
  validateModuleConfiguration,
  type ConfigurationCatalog,
} from '../domain/catalogs.js';
import {
  CONFIGURATION_CATALOG_LOCAL,
  ModuleConfigurationModel,
  type ModuleConfiguration,
} from '../models/module-configuration.model.js';
import { VehicleModuleModel } from '../models/vehicle-module.model.js';
import { AutomationServiceError, isDuplicateKeyError } from './automation-errors.js';
import { moduleCompareAndSwapFailure } from './vehicle-module.service.js';

type ObjectIdLike = Types.ObjectId | string;

export interface AppendModuleConfigurationInput {
  moduleId: ObjectIdLike;
  expectedRevision: number;
  schemaVersion: number;
  parameters: Record<string, unknown>;
  actorUserId: ObjectIdLike;
  /** Defaults to the approved production catalog; only branded catalogs are accepted. */
  catalog?: ConfigurationCatalog;
}

/**
 * Inserts version N+1 and moves the desired pointer in one transaction. If the validated hash is
 * identical to the current desired version, this is a NO_CHANGE: the existing immutable version is
 * returned and neither a new version nor a module revision is created.
 */
export async function appendModuleConfigurationVersion(
  input: AppendModuleConfigurationInput,
  session?: ClientSession,
): Promise<{
  configuration: ModuleConfiguration & { _id: Types.ObjectId };
  moduleRevision: number;
  outcome: 'CREATED' | 'NO_CHANGE';
}> {
  const catalog = input.catalog ?? PRODUCTION_CONFIGURATION_CATALOG;
  if (!isConfigurationCatalog(catalog)) throw new TypeError('Unrecognized configuration catalog');
  const work = async (activeSession: ClientSession) => {
    const module = await VehicleModuleModel.findById(input.moduleId)
      .select({
        vehicleId: 1,
        kind: 1,
        capabilityKey: 1,
        status: 1,
        revision: 1,
        desiredConfigurationVersion: 1,
      })
      .session(activeSession)
      .lean();
    if (!module) throw new AutomationServiceError('MODULE_NOT_FOUND', 'Module not found');
    if (module.status === 'RETIRED') {
      throw new AutomationServiceError('MODULE_RETIRED', 'Module is retired');
    }
    if (module.revision !== input.expectedRevision) {
      throw new AutomationServiceError('REVISION_CONFLICT', 'Module revision has changed');
    }
    const { parametersHash } = validateModuleConfiguration(catalog, {
      kind: module.kind,
      capabilityKey: module.capabilityKey,
      schemaVersion: input.schemaVersion,
      parameters: input.parameters,
    });
    if (module.desiredConfigurationVersion !== null) {
      const desired = await ModuleConfigurationModel.findOne({
        moduleId: module._id,
        version: module.desiredConfigurationVersion,
      })
        .session(activeSession)
        .lean();
      if (!desired) {
        throw new AutomationServiceError(
          'CONFIGURATION_REQUIRED',
          'Desired configuration pointer is inconsistent',
        );
      }
      if (desired.parametersHash === parametersHash) {
        return {
          configuration: desired,
          moduleRevision: module.revision,
          outcome: 'NO_CHANGE' as const,
        };
      }
    }
    const latest = await ModuleConfigurationModel.findOne({ moduleId: module._id })
      .sort({ version: -1 })
      .select({ version: 1 })
      .session(activeSession)
      .lean();
    const version = (latest?.version ?? 0) + 1;
    const configuration = new ModuleConfigurationModel({
      moduleId: module._id,
      vehicleId: module.vehicleId,
      version,
      capabilityKey: module.capabilityKey,
      schemaVersion: input.schemaVersion,
      parameters: input.parameters,
      parametersHash,
      supersedesVersion: module.desiredConfigurationVersion ?? null,
      createdByUserId: input.actorUserId,
    });
    configuration.$locals[CONFIGURATION_CATALOG_LOCAL] = catalog;
    try {
      await configuration.save({ session: activeSession });
    } catch (error) {
      if (isDuplicateKeyError(error)) {
        throw new AutomationServiceError(
          'REVISION_CONFLICT',
          'Configuration version already exists',
          {
            cause: error,
          },
        );
      }
      throw error;
    }
    const pointer = await VehicleModuleModel.updateOne(
      { _id: module._id, revision: input.expectedRevision },
      { $set: { desiredConfigurationVersion: version }, $inc: { revision: 1 } },
      { session: activeSession },
    );
    if (pointer.modifiedCount !== 1)
      throw await moduleCompareAndSwapFailure(module._id, activeSession);
    return {
      configuration: configuration.toObject(),
      moduleRevision: input.expectedRevision + 1,
      outcome: 'CREATED' as const,
    };
  };
  return session ? work(session) : runInAutomationTransaction(work);
}
