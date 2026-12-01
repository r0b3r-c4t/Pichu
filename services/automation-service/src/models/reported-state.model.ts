import mongoose, { Schema, type InferSchemaType, type Model } from 'mongoose';
import { canonicalJsonByteLength, isPlainObject } from '../domain/canonical-json.js';
import {
  OBSERVATION_SOURCES,
  OBSERVATION_TIME_TRUST,
  OPAQUE_IDENTIFIER_PATTERN,
  REPORT_EMITTER_TYPES,
  REPORT_TRANSPORT_CHANNELS,
  REPORTED_STATE_QUALITIES,
  REPORTED_STATE_VALUE_MAX_BYTES,
} from './automation-constants.js';
import {
  AutomationWriteProtectionError,
  isNonNegativeSafeInteger,
  isObjectId,
  isPositiveSafeInteger,
  isValidDate,
} from './write-guards.js';

/** Who signed the report. Credential identity is null until a verified report protocol exists. */
const emitterSchema = new Schema(
  {
    type: { type: String, enum: REPORT_EMITTER_TYPES, required: true },
    deviceId: { type: Schema.Types.ObjectId, required: true },
    credentialId: { type: Schema.Types.ObjectId, default: null },
    keyId: { type: String, default: null },
  },
  { _id: false },
);

/** How the report travelled. The relaying phone is never the source of the observation. */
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
  quality?: unknown;
  value?: unknown;
  observationSource?: unknown;
  observedAt?: unknown;
  observationTimeTrust?: unknown;
  receivedAt?: unknown;
  emitter?: { type?: unknown; deviceId?: unknown; credentialId?: unknown; keyId?: unknown } | null;
  transport?: { channel?: unknown; relayUserId?: unknown } | null;
  reportId?: unknown;
  bootId?: unknown;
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
  if (emitter.credentialId !== null && !isObjectId(emitter.credentialId)) {
    return 'Invalid emitter credential';
  }
  if (
    emitter.keyId !== null &&
    (typeof emitter.keyId !== 'string' || !OPAQUE_IDENTIFIER_PATTERN.test(emitter.keyId))
  ) {
    return 'Invalid emitter key identifier';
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
    (typeof state.commandId !== 'string' || !OPAQUE_IDENTIFIER_PATTERN.test(state.commandId))
  ) {
    return 'commandId must be null or an opaque identifier';
  }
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
 * TKT-018 defines the shape only; every Mongoose write path is rejected, including creation, even
 * inside a transaction and with `validateBeforeSave: false`. Ingestion (TKT-021) must check module,
 * vehicle and device coherence and serialize each accepted report against module retirement
 * through a transactional barrier on the module (a revision CAS or equivalent write); a read-only
 * status check is not enough under snapshot isolation.
 */
reportedStateSchema.pre('save', function guardReportedStateSave() {
  throw new AutomationWriteProtectionError(
    'Reported states cannot be created or modified through Mongoose in TKT-018',
  );
});

function rejectReportedStateWrite(): never {
  throw new AutomationWriteProtectionError(
    'Reported states cannot be updated, replaced or bulk-written in TKT-018',
  );
}

reportedStateSchema.pre(['updateOne', 'findOneAndUpdate', 'updateMany'], rejectReportedStateWrite);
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
