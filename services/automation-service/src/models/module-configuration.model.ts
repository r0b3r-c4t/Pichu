import mongoose, { Schema, type InferSchemaType, type Model } from 'mongoose';
import {
  isConfigurationCatalog,
  moduleConfigurationHash,
  PRODUCTION_CONFIGURATION_CATALOG,
  validateModuleConfiguration,
  type ConfigurationCatalog,
} from '../domain/catalogs.js';
import { SHA256_DIGEST_PATTERN } from '../domain/canonical-json.js';
import { AutomationServiceError } from '../services/automation-errors.js';
import {
  CAPABILITY_KEY_PATTERN,
  CURRENT_VEHICLE_MODULE_STATUSES,
  VEHICLE_MODULE_KINDS,
} from './automation-constants.js';
import { VehicleModuleModel } from './vehicle-module.model.js';
import { AutomationWriteProtectionError, isPositiveSafeInteger } from './write-guards.js';

/** `$locals` key through which the configuration store hands its branded catalog to the guard. */
export const CONFIGURATION_CATALOG_LOCAL = 'configurationCatalog';

/**
 * Append-only, fully immutable configuration versions. A module's desired configuration is a
 * pointer (`VehicleModule.desiredConfigurationVersion`) to one of these documents.
 */
const moduleConfigurationSchema = new Schema(
  {
    moduleId: { type: Schema.Types.ObjectId, required: true, immutable: true },
    vehicleId: { type: Schema.Types.ObjectId, required: true, immutable: true },
    version: { type: Number, required: true, immutable: true },
    capabilityKey: {
      type: String,
      required: true,
      immutable: true,
      match: CAPABILITY_KEY_PATTERN,
    },
    schemaVersion: { type: Number, required: true, immutable: true },
    parameters: { type: Schema.Types.Mixed, required: true, immutable: true },
    parametersHash: {
      type: String,
      required: true,
      immutable: true,
      match: SHA256_DIGEST_PATTERN,
    },
    supersedesVersion: { type: Number, default: null, immutable: true },
    createdByUserId: { type: Schema.Types.ObjectId, required: true, immutable: true },
  },
  { timestamps: { createdAt: true, updatedAt: false }, versionKey: false, minimize: false },
);

/** Serves (moduleId, version) lookups and both ascending and descending version scans. */
moduleConfigurationSchema.index(
  { moduleId: 1, version: 1 },
  { name: 'module_configuration_module_version_unique', unique: true },
);

interface ModuleConfigurationSnapshot {
  version?: unknown;
  capabilityKey?: unknown;
  schemaVersion?: unknown;
  parameters?: unknown;
  parametersHash?: unknown;
  supersedesVersion?: unknown;
}

export function moduleConfigurationInvariantIssue(
  configuration: ModuleConfigurationSnapshot,
): string | null {
  const { version, capabilityKey, schemaVersion, parameters, parametersHash, supersedesVersion } =
    configuration;
  if (!isPositiveSafeInteger(version)) return 'version must be a positive safe integer';
  if (!isPositiveSafeInteger(schemaVersion)) return 'schemaVersion must be a positive safe integer';
  if (typeof capabilityKey !== 'string' || !CAPABILITY_KEY_PATTERN.test(capabilityKey)) {
    return 'Invalid capability key';
  }
  if (
    supersedesVersion !== null &&
    !(isPositiveSafeInteger(supersedesVersion) && supersedesVersion < version)
  ) {
    return 'supersedesVersion must be null or an earlier version';
  }
  let expectedHash: string;
  try {
    expectedHash = moduleConfigurationHash(capabilityKey, schemaVersion, parameters);
  } catch {
    return 'Configuration parameters are not canonical JSON';
  }
  return parametersHash === expectedHash ? null : 'parametersHash does not match the parameters';
}

moduleConfigurationSchema.pre('validate', function validateConfigurationInvariants() {
  const issue = moduleConfigurationInvariantIssue(this);
  if (issue) this.invalidate('parameters', issue);
});

/**
 * Creation only. Re-validates structure, hash, size, firmware-safety denylist and the closed
 * schema catalog (the approved production catalog unless the store attached a branded one), then
 * checks inside the caller's session that the module exists, is current and matches the copied
 * vehicle and capability. Runs even with `validateBeforeSave: false`.
 */
moduleConfigurationSchema.pre('save', async function guardConfigurationSave() {
  if (!this.isNew) {
    throw new AutomationWriteProtectionError('Module configuration versions are immutable');
  }
  const issue = moduleConfigurationInvariantIssue(this);
  if (issue) throw new AutomationWriteProtectionError(issue);
  const candidate: unknown = this.$locals[CONFIGURATION_CATALOG_LOCAL];
  const catalog: ConfigurationCatalog = isConfigurationCatalog(candidate)
    ? candidate
    : PRODUCTION_CONFIGURATION_CATALOG;
  let approvedForAConfiguredKind = false;
  let catalogError: AutomationServiceError | undefined;
  for (const kind of VEHICLE_MODULE_KINDS) {
    try {
      validateModuleConfiguration(catalog, {
        kind,
        capabilityKey: this.capabilityKey,
        schemaVersion: this.schemaVersion,
        parameters: this.parameters,
      });
      approvedForAConfiguredKind = true;
      break;
    } catch (error) {
      if (error instanceof AutomationServiceError) catalogError = error;
      else throw error;
    }
  }
  if (!approvedForAConfiguredKind) {
    throw new AutomationWriteProtectionError(
      catalogError?.message ?? 'No approved configuration schema for this module',
      catalogError ? { cause: catalogError } : undefined,
    );
  }
  const module = await VehicleModuleModel.findById(this.moduleId)
    .select({ vehicleId: 1, kind: 1, capabilityKey: 1, status: 1 })
    .session(this.$session() ?? null)
    .lean();
  if (
    !module ||
    !(CURRENT_VEHICLE_MODULE_STATUSES as readonly string[]).includes(module.status) ||
    !module.vehicleId.equals(this.vehicleId) ||
    module.capabilityKey !== this.capabilityKey
  ) {
    throw new AutomationWriteProtectionError(
      'Configuration must reference a current module with the same vehicle and capability',
    );
  }
  try {
    validateModuleConfiguration(catalog, {
      kind: module.kind,
      capabilityKey: this.capabilityKey,
      schemaVersion: this.schemaVersion,
      parameters: this.parameters,
    });
  } catch (error) {
    if (error instanceof AutomationServiceError) {
      throw new AutomationWriteProtectionError(error.message, { cause: error });
    }
    throw error;
  }
});

function rejectConfigurationWrite(): never {
  throw new AutomationWriteProtectionError(
    'Module configuration versions are append-only and cannot be updated, replaced or bulk-written',
  );
}

moduleConfigurationSchema.pre(
  ['updateOne', 'findOneAndUpdate', 'updateMany'],
  rejectConfigurationWrite,
);
moduleConfigurationSchema.pre(['replaceOne', 'findOneAndReplace'], rejectConfigurationWrite);
moduleConfigurationSchema.pre('bulkWrite', rejectConfigurationWrite);
moduleConfigurationSchema.pre('insertMany', rejectConfigurationWrite);
moduleConfigurationSchema.pre(
  'updateOne',
  { document: true, query: false },
  rejectConfigurationWrite,
);

function rejectConfigurationDeletion(): never {
  throw new AutomationWriteProtectionError('Module configuration history is never deleted');
}

moduleConfigurationSchema.pre(
  ['deleteOne', 'deleteMany', 'findOneAndDelete'],
  { document: false, query: true },
  rejectConfigurationDeletion,
);
moduleConfigurationSchema.pre(
  'deleteOne',
  { document: true, query: false },
  rejectConfigurationDeletion,
);

export type ModuleConfiguration = InferSchemaType<typeof moduleConfigurationSchema>;

export const ModuleConfigurationModel: Model<ModuleConfiguration> =
  (mongoose.models.ModuleConfiguration as Model<ModuleConfiguration> | undefined) ??
  mongoose.model<ModuleConfiguration>(
    'ModuleConfiguration',
    moduleConfigurationSchema,
    'module_configurations',
  );
