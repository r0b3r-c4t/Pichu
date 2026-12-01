import mongoose, { Schema, type InferSchemaType, type Model } from 'mongoose';
import {
  CAPABILITY_EVIDENCE_SOURCES,
  CAPABILITY_KEY_PATTERN,
  CAPABILITY_VERIFICATION_STATUSES,
  CURRENT_VEHICLE_MODULE_STATUSES,
  FIRMWARE_VERSION_PATTERN,
  MODULE_RETIREMENT_REASONS,
  VEHICLE_MODULE_KINDS,
  VEHICLE_MODULE_STATUSES,
} from './automation-constants.js';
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

/**
 * Technical capability evidence, kept apart from the immutable capability identity so that a
 * compatible firmware update refreshes the evidence instead of forcing the module to be retired.
 * TKT-018 has no verification flow: every Mongoose write path keeps it UNVERIFIED.
 */
const capabilityVerificationSchema = new Schema(
  {
    status: {
      type: String,
      enum: CAPABILITY_VERIFICATION_STATUSES,
      required: true,
      default: 'UNVERIFIED',
    },
    capabilityVersion: { type: Number, default: null },
    firmwareVersion: { type: String, default: null },
    verifiedAt: { type: Date, default: null },
    expiresAt: { type: Date, default: null },
    source: { type: String, default: null },
  },
  { _id: false },
);

const vehicleModuleSchema = new Schema(
  {
    vehicleId: { type: Schema.Types.ObjectId, required: true, immutable: true },
    deviceId: { type: Schema.Types.ObjectId, required: true, immutable: true },
    kind: { type: String, enum: VEHICLE_MODULE_KINDS, required: true, immutable: true },
    capabilityKey: {
      type: String,
      required: true,
      immutable: true,
      match: CAPABILITY_KEY_PATTERN,
    },
    capabilityVerification: {
      type: capabilityVerificationSchema,
      required: true,
      default: () => ({}),
    },
    status: { type: String, enum: VEHICLE_MODULE_STATUSES, required: true, default: 'DRAFT' },
    /** Desired configuration: pointer to an immutable ModuleConfiguration version. */
    desiredConfigurationVersion: { type: Number, default: null },
    /** Applied configuration: only a verified device acknowledgement may set it (not in TKT-018). */
    appliedConfiguration: { type: Schema.Types.Mixed, default: null },
    /** Desired operational state: null means no operational intent exists. */
    desiredOperationalState: { type: Schema.Types.Mixed, default: null },
    revision: { type: Number, required: true, default: 0 },
    createdByUserId: { type: Schema.Types.ObjectId, required: true, immutable: true },
    retiredAt: { type: Date, default: null },
    retiredByUserId: { type: Schema.Types.ObjectId, default: null },
    retirementReason: { type: String, default: null },
  },
  { timestamps: true, versionKey: false },
);

vehicleModuleSchema.index(
  { deviceId: 1, capabilityKey: 1 },
  {
    name: 'vehicle_module_current_device_capability_unique',
    unique: true,
    partialFilterExpression: { status: { $in: [...CURRENT_VEHICLE_MODULE_STATUSES] } },
  },
);
vehicleModuleSchema.index(
  { vehicleId: 1, status: 1 },
  { name: 'vehicle_module_vehicle_status_idx' },
);
vehicleModuleSchema.index(
  { vehicleId: 1, createdAt: 1, _id: 1 },
  { name: 'vehicle_module_vehicle_created_id_idx' },
);
vehicleModuleSchema.index({ deviceId: 1, status: 1 }, { name: 'vehicle_module_device_status_idx' });

interface VehicleModuleSnapshot {
  kind?: unknown;
  capabilityKey?: unknown;
  capabilityVerification?: {
    status?: unknown;
    capabilityVersion?: unknown;
    firmwareVersion?: unknown;
    verifiedAt?: unknown;
    expiresAt?: unknown;
    source?: unknown;
  } | null;
  status?: unknown;
  desiredConfigurationVersion?: unknown;
  appliedConfiguration?: unknown;
  desiredOperationalState?: unknown;
  revision?: unknown;
  retiredAt?: unknown;
  retiredByUserId?: unknown;
  retirementReason?: unknown;
}

function capabilityVerificationIssue(
  verification: VehicleModuleSnapshot['capabilityVerification'],
): string | null {
  if (!verification) return 'capabilityVerification is required';
  const { status, capabilityVersion, firmwareVersion, verifiedAt, expiresAt, source } =
    verification;
  if (status === 'UNVERIFIED') {
    return capabilityVersion === null &&
      firmwareVersion === null &&
      verifiedAt === null &&
      expiresAt === null &&
      source === null
      ? null
      : 'UNVERIFIED capabilities carry no evidence';
  }
  const fromAuthority = (CAPABILITY_EVIDENCE_SOURCES as readonly unknown[]).includes(source);
  if (status === 'VERIFIED') {
    return isPositiveSafeInteger(capabilityVersion) &&
      typeof firmwareVersion === 'string' &&
      FIRMWARE_VERSION_PATTERN.test(firmwareVersion) &&
      isValidDate(verifiedAt) &&
      isValidDate(expiresAt) &&
      expiresAt.getTime() > verifiedAt.getTime() &&
      fromAuthority
      ? null
      : 'VERIFIED capabilities require complete, bounded evidence from an authorized source';
  }
  if (status === 'REJECTED') {
    return capabilityVersion === null &&
      expiresAt === null &&
      isValidDate(verifiedAt) &&
      fromAuthority
      ? null
      : 'REJECTED capabilities require a dated decision from an authorized source';
  }
  return 'Unknown capability verification status';
}

/** Structural invariants that must hold for any persisted module, whatever the write path. */
export function vehicleModuleInvariantIssue(module: VehicleModuleSnapshot): string | null {
  if (!(VEHICLE_MODULE_KINDS as readonly unknown[]).includes(module.kind)) {
    return 'Unsupported module kind';
  }
  if (
    typeof module.capabilityKey !== 'string' ||
    !CAPABILITY_KEY_PATTERN.test(module.capabilityKey)
  ) {
    return 'Invalid capability key';
  }
  if (!(VEHICLE_MODULE_STATUSES as readonly unknown[]).includes(module.status)) {
    return 'Unknown module status';
  }
  const verificationIssue = capabilityVerificationIssue(module.capabilityVerification);
  if (verificationIssue) return verificationIssue;
  if (module.status === 'ENABLED' && module.capabilityVerification?.status !== 'VERIFIED') {
    return 'ENABLED modules require verified capability evidence';
  }
  if (
    module.desiredConfigurationVersion !== null &&
    !isPositiveSafeInteger(module.desiredConfigurationVersion)
  ) {
    return 'desiredConfigurationVersion must be null or a positive safe integer';
  }
  if (module.appliedConfiguration !== null) {
    return 'appliedConfiguration requires a verified device acknowledgement';
  }
  if (module.desiredOperationalState !== null) {
    return 'Operational intents are not supported';
  }
  if (!isNonNegativeSafeInteger(module.revision)) return 'revision must be a non-negative integer';
  const retired = module.status === 'RETIRED';
  const auditComplete =
    isValidDate(module.retiredAt) &&
    isObjectId(module.retiredByUserId) &&
    (MODULE_RETIREMENT_REASONS as readonly unknown[]).includes(module.retirementReason);
  const auditEmpty =
    module.retiredAt === null &&
    module.retiredByUserId === null &&
    module.retirementReason === null;
  if (retired ? !auditComplete : !auditEmpty) {
    return 'Retirement audit must be complete exactly when the module is RETIRED';
  }
  return null;
}

vehicleModuleSchema.pre('validate', function validateVehicleModuleInvariants() {
  const issue = vehicleModuleInvariantIssue(this);
  if (issue) this.invalidate('status', issue);
});

/**
 * Saves only create DRAFT, UNVERIFIED modules without configuration, intent or retirement audit;
 * the checks run here as well so `validateBeforeSave: false` cannot bypass them. Persisted modules
 * change only through the CAS updates below, never through document saves.
 */
vehicleModuleSchema.pre('save', function guardVehicleModuleSave() {
  if (!this.isNew) {
    if (this.modifiedPaths().length > 0) {
      throw new AutomationWriteProtectionError(
        'Persisted vehicle modules change only through compare-and-swap updates',
      );
    }
    return;
  }
  const issue = vehicleModuleInvariantIssue(this);
  if (issue) throw new AutomationWriteProtectionError(issue);
  if (
    this.status !== 'DRAFT' ||
    this.capabilityVerification.status !== 'UNVERIFIED' ||
    this.desiredConfigurationVersion !== null ||
    this.revision !== 0
  ) {
    throw new AutomationWriteProtectionError(
      'New vehicle modules must be DRAFT, UNVERIFIED, unconfigured and at revision 0',
    );
  }
});

const RETIREMENT_PATHS = ['status', 'retiredAt', 'retiredByUserId', 'retirementReason'] as const;
const DESIRED_CONFIGURATION_PATHS = ['desiredConfigurationVersion'] as const;

/**
 * Mongoose write guard. Through the ODM a persisted module changes only through:
 *
 * - Retirement: `$set` of exactly `status: 'RETIRED'` plus complete audit, with
 *   `$inc: { revision: 1 }`, on one current (non-RETIRED) module selected by `_id` and revision.
 * - Desired configuration pointer: `$set` of exactly `desiredConfigurationVersion`, with
 *   `$inc: { revision: 1 }`, on one current module, only when that configuration version exists
 *   for the module (checked inside the caller's session).
 * - Revision touch: only `$inc: { revision: 1 }` on one current module, so transactions that
 *   create dependent documents (rules) conflict with a concurrent retirement instead of racing it.
 *
 * Status changes to ENABLED or DISABLED, capability evidence, applied configuration and operational
 * intent have no write path in TKT-018. Pipelines, upserts, `overwriteImmutable`, `updateMany`,
 * replacements, `bulkWrite` (and therefore `bulkSave`), `insertMany` and deletions are rejected.
 * None of this protects against the raw MongoDB driver, `middleware: false` style bypasses, or
 * database administrators.
 */
async function guardVehicleModuleUpdate(query: GuardedUpdateQuery): Promise<void> {
  const update = assertGuardableUpdate(query, 'vehicle module');
  assertCompareAndSwapFilter(query, 'Vehicle module');

  const retirement = exactRevisionedSet(update, RETIREMENT_PATHS);
  if (
    retirement?.status === 'RETIRED' &&
    isValidDate(retirement.retiredAt) &&
    isObjectId(retirement.retiredByUserId) &&
    (MODULE_RETIREMENT_REASONS as readonly unknown[]).includes(retirement.retirementReason)
  ) {
    query.and([
      {
        status: { $in: [...CURRENT_VEHICLE_MODULE_STATUSES] },
        retiredAt: null,
        retiredByUserId: null,
        retirementReason: null,
      },
    ]);
    return;
  }

  const pointer = exactRevisionedSet(update, DESIRED_CONFIGURATION_PATHS);
  if (pointer && isPositiveSafeInteger(pointer.desiredConfigurationVersion)) {
    const configurations = mongoose.model('ModuleConfiguration');
    const exists = await configurations
      .exists({ moduleId: query.getFilter()._id, version: pointer.desiredConfigurationVersion })
      .session(query.getOptions().session ?? null);
    if (!exists) {
      throw new AutomationWriteProtectionError(
        'Desired configuration must reference an existing version of the same module',
      );
    }
    query.and([{ status: { $in: [...CURRENT_VEHICLE_MODULE_STATUSES] } }]);
    return;
  }

  if (exactRevisionedSet(update, [])) {
    query.and([{ status: { $in: [...CURRENT_VEHICLE_MODULE_STATUSES] } }]);
    return;
  }

  throw new AutomationWriteProtectionError(
    'Vehicle modules change only through CAS retirement or desired configuration updates',
  );
}

vehicleModuleSchema.pre(['updateOne', 'findOneAndUpdate'], async function guardSingleUpdate() {
  await guardVehicleModuleUpdate(this);
});

function rejectBulkModuleWrite(): never {
  throw new AutomationWriteProtectionError(
    'Vehicle modules cannot be bulk-updated, replaced or bulk-written',
  );
}

vehicleModuleSchema.pre('updateMany', rejectBulkModuleWrite);
vehicleModuleSchema.pre(['replaceOne', 'findOneAndReplace'], rejectBulkModuleWrite);
vehicleModuleSchema.pre('bulkWrite', rejectBulkModuleWrite);
vehicleModuleSchema.pre('insertMany', rejectBulkModuleWrite);

function rejectModuleDeletion(): never {
  throw new AutomationWriteProtectionError(
    'Vehicle modules are never deleted; retirement is terminal',
  );
}

vehicleModuleSchema.pre(
  ['deleteOne', 'deleteMany', 'findOneAndDelete'],
  { document: false, query: true },
  rejectModuleDeletion,
);
vehicleModuleSchema.pre('deleteOne', { document: true, query: false }, rejectModuleDeletion);

export type VehicleModule = InferSchemaType<typeof vehicleModuleSchema>;

export const VehicleModuleModel: Model<VehicleModule> =
  (mongoose.models.VehicleModule as Model<VehicleModule> | undefined) ??
  mongoose.model<VehicleModule>('VehicleModule', vehicleModuleSchema, 'vehicle_modules');
