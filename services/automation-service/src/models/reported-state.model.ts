import mongoose, { Schema, type InferSchemaType, type Model } from 'mongoose';
import { canonicalJsonByteLength, isPlainObject } from '../domain/canonical-json.js';
import {
  CREDENTIAL_FINGERPRINT_PATTERN,
  OBSERVATION_SOURCES,
  OBSERVATION_TIME_TRUST,
  OPAQUE_IDENTIFIER_PATTERN,
  REPORT_EMITTER_TYPES,
  REPORT_TRANSPORT_CHANNELS,
  REPORTED_STATE_QUALITIES,
  REPORTED_STATE_SCHEMA_KIND_PATTERN,
  REPORTED_STATE_VALUE_MAX_BYTES,
} from './automation-constants.js';
import { isAuthorizedReportedStateIngestionWrite } from './reported-state-write-authority.js';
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

/** Who signed the report, as verified by Device when the report was accepted. */
const emitterSchema = new Schema(
  {
    type: { type: String, enum: REPORT_EMITTER_TYPES, required: true },
    deviceId: { type: Schema.Types.ObjectId, required: true },
    credentialId: { type: Schema.Types.ObjectId, required: true },
    credentialFingerprint: {
      type: String,
      required: true,
      match: CREDENTIAL_FINGERPRINT_PATTERN,
    },
  },
  { _id: false },
);

/**
 * How the report travelled. The relaying phone is never the source of the observation; the relaying
 * user is kept for audit only and is never part of the public projection.
 */
const transportSchema = new Schema(
  {
    channel: { type: String, enum: REPORT_TRANSPORT_CHANNELS, required: true },
    relayUserId: { type: Schema.Types.ObjectId, required: true },
  },
  { _id: false },
);

/**
 * Last accepted reported operational state per module. Freshness is always derived at read time
 * (see `assessReportedStateFreshness`); STALE is never persisted.
 */
const reportedStateSchema = new Schema(
  {
    moduleId: { type: Schema.Types.ObjectId, required: true, immutable: true },
    vehicleId: { type: Schema.Types.ObjectId, required: true, immutable: true },
    deviceId: { type: Schema.Types.ObjectId, required: true, immutable: true },
    schemaKind: { type: String, required: true, match: REPORTED_STATE_SCHEMA_KIND_PATTERN },
    schemaVersion: { type: Number, required: true },
    quality: { type: String, enum: REPORTED_STATE_QUALITIES, required: true },
    /** Observed value; null when the device reports that it does not know. */
    value: { type: Schema.Types.Mixed, default: null },
    observationSource: { type: String, enum: OBSERVATION_SOURCES, required: true },
    observedAt: { type: Date, default: null },
    observationTimeTrust: { type: String, enum: OBSERVATION_TIME_TRUST, required: true },
    receivedAt: { type: Date, required: true },
    emitter: { type: emitterSchema, required: true },
    transport: { type: transportSchema, required: true },
    reportId: { type: String, required: true, match: OPAQUE_IDENTIFIER_PATTERN },
    /** Opaque boot identifier: compared only for equality, never ordered. */
    bootId: { type: String, required: true, match: OPAQUE_IDENTIFIER_PATTERN },
    /** Reports are ordered by (bootCounter, sequence), never by time. */
    bootCounter: { type: Number, required: true },
    sequence: { type: Number, required: true },
    commandId: { type: String, default: null },
    appliedConfigurationVersion: { type: Number, default: null },
    revision: { type: Number, required: true, default: 0 },
  },
  { timestamps: true, versionKey: false, minimize: false },
);

reportedStateSchema.index({ moduleId: 1 }, { name: 'reported_state_module_unique', unique: true });
reportedStateSchema.index({ vehicleId: 1 }, { name: 'reported_state_vehicle_idx' });
reportedStateSchema.index({ deviceId: 1 }, { name: 'reported_state_device_idx' });

interface ReportedStateSnapshot {
  deviceId?: unknown;
  schemaKind?: unknown;
  schemaVersion?: unknown;
  quality?: unknown;
  value?: unknown;
  observationSource?: unknown;
  observedAt?: unknown;
  observationTimeTrust?: unknown;
  receivedAt?: unknown;
  emitter?: {
    type?: unknown;
    deviceId?: unknown;
    credentialId?: unknown;
    credentialFingerprint?: unknown;
  } | null;
  transport?: { channel?: unknown; relayUserId?: unknown } | null;
  reportId?: unknown;
  bootId?: unknown;
  bootCounter?: unknown;
  sequence?: unknown;
  commandId?: unknown;
  appliedConfigurationVersion?: unknown;
  revision?: unknown;
}

const QUALITY_SOURCE = {
  MEASURED: 'DEVICE_SENSOR',
  ESTIMATED: 'DEVICE_INFERENCE',
  UNKNOWN: 'NONE',
} as const;

function sameObjectId(left: unknown, right: unknown): boolean {
  return isObjectId(left) && isObjectId(right) && String(left) === String(right);
}

export function reportedStateInvariantIssue(state: ReportedStateSnapshot): string | null {
  if (
    typeof state.schemaKind !== 'string' ||
    !REPORTED_STATE_SCHEMA_KIND_PATTERN.test(state.schemaKind) ||
    !isPositiveSafeInteger(state.schemaVersion)
  ) {
    return 'schemaKind and schemaVersion must identify a state schema';
  }
  const quality = state.quality;
  if (quality !== 'MEASURED' && quality !== 'ESTIMATED' && quality !== 'UNKNOWN') {
    return 'Unknown report quality';
  }
  if (state.observationSource !== QUALITY_SOURCE[quality]) {
    return 'Observation source does not match the report quality';
  }
  if (quality === 'UNKNOWN') {
    if (state.value !== null) return 'UNKNOWN reports carry no value';
  } else {
    if (!isPlainObject(state.value)) return 'MEASURED and ESTIMATED reports require a value';
    try {
      if (canonicalJsonByteLength(state.value) > REPORTED_STATE_VALUE_MAX_BYTES) {
        return 'Reported value exceeds the maximum size';
      }
    } catch {
      return 'Reported value is not canonical JSON';
    }
  }
  const trust = state.observationTimeTrust;
  if (!(OBSERVATION_TIME_TRUST as readonly unknown[]).includes(trust)) {
    return 'Unknown observation time trust';
  }
  // Defense in depth behind the closed catalog: MEASURED observations and a TRUSTED device clock
  // need a hardware-attested firmware that does not exist yet, so production never persists them.
  if (process.env.NODE_ENV === 'production' && (quality === 'MEASURED' || trust === 'TRUSTED')) {
    return 'MEASURED reports and TRUSTED observation time are blocked in production';
  }
  if (
    state.observedAt === null
      ? trust !== 'UNAVAILABLE'
      : !isValidDate(state.observedAt) || trust === 'UNAVAILABLE'
  ) {
    return 'observedAt must be present exactly when observation time is available';
  }
  if (!isValidDate(state.receivedAt)) return 'receivedAt is required';
  const emitter = state.emitter;
  if (!emitter || emitter.type !== 'DEVICE' || !sameObjectId(emitter.deviceId, state.deviceId)) {
    return 'The emitter must be the module device';
  }
  if (!isObjectId(emitter.credentialId)) return 'Invalid emitter credential';
  if (
    typeof emitter.credentialFingerprint !== 'string' ||
    !CREDENTIAL_FINGERPRINT_PATTERN.test(emitter.credentialFingerprint)
  ) {
    return 'Invalid emitter credential fingerprint';
  }
  const transport = state.transport;
  if (
    !transport ||
    !(REPORT_TRANSPORT_CHANNELS as readonly unknown[]).includes(transport.channel) ||
    !isObjectId(transport.relayUserId)
  ) {
    return 'Transport requires a relay channel and relaying user';
  }
  for (const identifier of [state.reportId, state.bootId]) {
    if (typeof identifier !== 'string' || !OPAQUE_IDENTIFIER_PATTERN.test(identifier)) {
      return 'reportId and bootId must be opaque identifiers';
    }
  }
  if (
    state.commandId !== null &&
    (typeof state.commandId !== 'string' ||
      state.commandId === 'NONE' ||
      !OPAQUE_IDENTIFIER_PATTERN.test(state.commandId))
  ) {
    return 'commandId must be null or an opaque identifier';
  }
  if (!isPositiveSafeInteger(state.bootCounter)) return 'bootCounter must be a positive integer';
  if (!isNonNegativeSafeInteger(state.sequence)) return 'sequence must be a non-negative integer';
  if (
    state.appliedConfigurationVersion !== null &&
    !isPositiveSafeInteger(state.appliedConfigurationVersion)
  ) {
    return 'appliedConfigurationVersion must be null or a positive safe integer';
  }
  if (!isNonNegativeSafeInteger(state.revision)) return 'revision must be a non-negative integer';
  return null;
}

reportedStateSchema.pre('validate', function validateReportedStateInvariants() {
  const issue = reportedStateInvariantIssue(this);
  if (issue) this.invalidate('quality', issue);
});

/**
 * Reported states are written only by the ingestion service (TKT-021), which brands the single
 * document it creates (first accepted report of a module) and the single compare-and-swap update
 * of the projection. The invariants run here as well, so `validateBeforeSave: false` cannot bypass
 * them. Creation must also run inside a transaction session, because ingestion serializes every
 * accepted report against module retirement through a module revision CAS in that same
 * transaction; a read-only status check is not enough under snapshot isolation.
 */
reportedStateSchema.pre('save', function guardReportedStateSave() {
  if (!this.isNew) {
    if (this.modifiedPaths().length > 0) {
      throw new AutomationWriteProtectionError(
        'Persisted reported states change only through the ingestion compare-and-swap update',
      );
    }
    return;
  }
  if (!isAuthorizedReportedStateIngestionWrite(this) || !this.$session()) {
    throw new AutomationWriteProtectionError(
      'Reported states are created only by the ingestion service inside its transaction',
    );
  }
  const issue = reportedStateInvariantIssue(this);
  if (issue) throw new AutomationWriteProtectionError(issue);
  if (this.revision !== 0) {
    throw new AutomationWriteProtectionError('New reported states must start at revision 0');
  }
});

/** Everything an accepted newer report replaces; ids stay immutable. */
export const REPORTED_STATE_PROJECTION_PATHS = [
  'schemaKind',
  'schemaVersion',
  'quality',
  'value',
  'observationSource',
  'observedAt',
  'observationTimeTrust',
  'receivedAt',
  'emitter',
  'transport',
  'reportId',
  'bootId',
  'bootCounter',
  'sequence',
  'commandId',
  'appliedConfigurationVersion',
] as const;

/**
 * Update guard. The only accepted shape is the branded ingestion CAS: `$set` of exactly the
 * projection paths plus `$inc: { revision: 1 }`, selected by `_id`, `moduleId`, `vehicleId`,
 * `deviceId` and the exact `revision` the caller observed, and forward-only in the report order.
 * Upserts, pipelines, replacements and bulk writes are rejected.
 */
function guardReportedStateUpdate(query: GuardedUpdateQuery): void {
  if (!isAuthorizedReportedStateIngestionWrite(query)) {
    throw new AutomationWriteProtectionError(
      'Reported states are updated only by the ingestion compare-and-swap',
    );
  }
  const update = assertGuardableUpdate(query, 'reported state');
  assertCompareAndSwapFilter(query, 'Reported state');
  const filter = query.getFilter();
  if (
    !isObjectId(filter.moduleId) ||
    !isObjectId(filter.vehicleId) ||
    !isObjectId(filter.deviceId)
  ) {
    throw new AutomationWriteProtectionError(
      'Reported state updates must pin the module, vehicle and device',
    );
  }
  const set = exactRevisionedSet(update, REPORTED_STATE_PROJECTION_PATHS);
  if (!set || !isPlainObject(set)) {
    throw new AutomationWriteProtectionError('Unsupported reported state update');
  }
  const issue = reportedStateInvariantIssue({
    ...(set as ReportedStateSnapshot),
    deviceId: filter.deviceId,
    revision: (filter.revision as number) + 1,
  });
  if (issue) throw new AutomationWriteProtectionError(issue);
}

reportedStateSchema.pre(['updateOne', 'findOneAndUpdate'], function guardSingleUpdate() {
  guardReportedStateUpdate(this);
});

function rejectReportedStateWrite(): never {
  throw new AutomationWriteProtectionError(
    'Reported states cannot be bulk-updated, replaced or bulk-written',
  );
}

reportedStateSchema.pre('updateMany', rejectReportedStateWrite);
reportedStateSchema.pre(['replaceOne', 'findOneAndReplace'], rejectReportedStateWrite);
reportedStateSchema.pre('bulkWrite', rejectReportedStateWrite);
reportedStateSchema.pre('insertMany', rejectReportedStateWrite);
reportedStateSchema.pre('updateOne', { document: true, query: false }, rejectReportedStateWrite);

function rejectReportedStateDeletion(): never {
  throw new AutomationWriteProtectionError('Reported states are not deleted through Mongoose');
}

reportedStateSchema.pre(
  ['deleteOne', 'deleteMany', 'findOneAndDelete'],
  { document: false, query: true },
  rejectReportedStateDeletion,
);
reportedStateSchema.pre('deleteOne', { document: true, query: false }, rejectReportedStateDeletion);

export type ReportedState = InferSchemaType<typeof reportedStateSchema>;

export const ReportedStateModel: Model<ReportedState> =
  (mongoose.models.ReportedState as Model<ReportedState> | undefined) ??
  mongoose.model<ReportedState>('ReportedState', reportedStateSchema, 'reported_states');
