import mongoose, { Schema, type InferSchemaType, type Model } from 'mongoose';
import { SHA256_DIGEST_PATTERN } from '../domain/canonical-json.js';
import { OPAQUE_IDENTIFIER_PATTERN } from './automation-constants.js';
import { isAuthorizedReportedStateIngestionWrite } from './reported-state-write-authority.js';
import {
  AutomationWriteProtectionError,
  isNonNegativeSafeInteger,
  isPositiveSafeInteger,
} from './write-guards.js';

export const AUTOMATION_REPORT_DEDUPE_COLLECTION = 'automation_report_dedupe';

/**
 * Outcomes recorded in the ledger. `ACCEPTED` and `NO_CHANGE` advance the module's order cursor;
 * `STALE_REPORT` records the identity and the global position of an authenticated report that was
 * not applied (older than the device's current boot or than the module's position in it) and never
 * advances any cursor or projection.
 */
export const REPORT_DEDUPE_OUTCOMES = ['ACCEPTED', 'NO_CHANGE', 'STALE_REPORT'] as const;
export type ReportDedupeOutcome = (typeof REPORT_DEDUPE_OUTCOMES)[number];
/** Outcomes that consume a position in the module's report order. */
export const CURSOR_DEDUPE_OUTCOMES = ['ACCEPTED', 'NO_CHANGE'] as const;

export const REPORT_RECORD_KIND = 'REPORT';
export const BOOT_BINDING_RECORD_KIND = 'BOOT_BINDING';

/**
 * Exact index set of the collection (TKT-021). The collection holds two kinds of append-only
 * documents, told apart by which fields they carry (the partial filters):
 *
 * - report documents (this model): `deviceId`, `moduleId`, `reportId`, `bootId`, `bootCounter`,
 *   `sequence`, ... They carry `reportId` and `sequence`, so they are the only documents covered by
 *   the report and position unique indexes;
 * - boot-binding documents (`AutomationBootBindingModel`, `recordKind: 'BOOT_BINDING'`): one per
 *   boot of a device, binding `bootCounter` and `bootId` one-to-one. They are the only documents
 *   covered by the two binding unique indexes.
 *
 * Every unique index is scoped to the device, never to the module: report identity, boot identity
 * and report position are facts of the physical device, shared by all of its modules.
 */
export const REPORT_DEDUPE_INDEXES = [
  {
    name: 'automation_report_dedupe_device_report_unique',
    key: { deviceId: 1, reportId: 1 },
    unique: true,
    partialFilterExpression: { reportId: { $type: 'string' } },
  },
  {
    name: 'automation_report_dedupe_device_position_unique',
    key: { deviceId: 1, bootCounter: 1, sequence: 1 },
    unique: true,
    partialFilterExpression: { sequence: { $type: 'number' } },
  },
  {
    name: 'automation_report_dedupe_boot_counter_unique',
    key: { deviceId: 1, bootCounter: 1 },
    unique: true,
    partialFilterExpression: { recordKind: BOOT_BINDING_RECORD_KIND },
  },
  {
    name: 'automation_report_dedupe_boot_id_unique',
    key: { deviceId: 1, bootId: 1 },
    unique: true,
    partialFilterExpression: { recordKind: BOOT_BINDING_RECORD_KIND },
  },
  {
    name: 'automation_report_dedupe_module_cursor_idx',
    key: { moduleId: 1, bootCounter: 1, sequence: 1 },
  },
] as const;

/**
 * Index names of the module-scoped first iteration of TKT-021. They only guaranteed uniqueness per
 * module, which let two modules of one device disagree about a boot; the migration replaces them.
 */
export const LEGACY_REPORT_DEDUPE_INDEXES = [
  { name: 'automation_report_dedupe_report_unique', key: { moduleId: 1, reportId: 1 } },
  {
    name: 'automation_report_dedupe_position_unique',
    key: { moduleId: 1, bootCounter: 1, sequence: 1 },
  },
  { name: 'automation_report_dedupe_boot_idx', key: { moduleId: 1, bootId: 1 } },
] as const;

/**
 * Durable, append-only ledger of every authenticated report. It is the source of truth for report
 * identity (`reportId`, device-wide) and, with the boot bindings, for the order cursor
 * `(bootCounter, sequence)`, so a heartbeat that stores nothing still advances the order and can
 * never be replayed or reordered. It has NO TTL: dedupe must outlive the 24 h HTTP idempotency
 * receipts. Rejected reports (conflicts) are never recorded: their transaction rolls back.
 */
const automationReportDedupeSchema = new Schema(
  {
    recordKind: {
      type: String,
      enum: [REPORT_RECORD_KIND],
      default: REPORT_RECORD_KIND,
      immutable: true,
    },
    moduleId: { type: Schema.Types.ObjectId, required: true, immutable: true },
    vehicleId: { type: Schema.Types.ObjectId, required: true, immutable: true },
    deviceId: { type: Schema.Types.ObjectId, required: true, immutable: true },
    reportId: { type: String, required: true, immutable: true, match: OPAQUE_IDENTIFIER_PATTERN },
    /** Digest of the exact canonical message Device verified; identifies the signed content. */
    messageHash: {
      type: String,
      required: true,
      immutable: true,
      match: SHA256_DIGEST_PATTERN,
    },
    bootId: { type: String, required: true, immutable: true, match: OPAQUE_IDENTIFIER_PATTERN },
    bootCounter: { type: Number, required: true, immutable: true },
    sequence: { type: Number, required: true, immutable: true },
    outcome: { type: String, enum: REPORT_DEDUPE_OUTCOMES, required: true, immutable: true },
    recordedAt: { type: Date, required: true, immutable: true },
  },
  {
    collection: AUTOMATION_REPORT_DEDUPE_COLLECTION,
    timestamps: false,
    versionKey: false,
  },
);

for (const { name, key, ...options } of REPORT_DEDUPE_INDEXES) {
  automationReportDedupeSchema.index(key, { name, ...options });
}

function rejectDedupeMutation(): never {
  throw new AutomationWriteProtectionError('Report dedupe records are append-only');
}

/** Closes every write path of an append-only ledger schema except the branded, in-transaction save. */
export function applyAppendOnlyLedgerGuards(schema: Schema): void {
  schema.pre(
    ['updateOne', 'updateMany', 'findOneAndUpdate', 'replaceOne', 'findOneAndReplace'],
    rejectDedupeMutation,
  );
  schema.pre('bulkWrite', rejectDedupeMutation);
  schema.pre('insertMany', rejectDedupeMutation);
  schema.pre('updateOne', { document: true, query: false }, rejectDedupeMutation);
  schema.pre(
    ['deleteOne', 'deleteMany', 'findOneAndDelete'],
    { document: false, query: true },
    rejectDedupeMutation,
  );
  schema.pre('deleteOne', { document: true, query: false }, rejectDedupeMutation);
}

automationReportDedupeSchema.pre('save', function guardDedupeCreation() {
  if (
    !this.isNew ||
    !isAuthorizedReportedStateIngestionWrite(this) ||
    !this.$session() ||
    !isPositiveSafeInteger(this.bootCounter) ||
    !isNonNegativeSafeInteger(this.sequence)
  ) {
    throw new AutomationWriteProtectionError(
      'Report dedupe records are appended only by the ingestion service inside its transaction',
    );
  }
});
applyAppendOnlyLedgerGuards(automationReportDedupeSchema);

export type AutomationReportDedupe = InferSchemaType<typeof automationReportDedupeSchema>;

export const AutomationReportDedupeModel: Model<AutomationReportDedupe> =
  (mongoose.models.AutomationReportDedupe as Model<AutomationReportDedupe> | undefined) ??
  mongoose.model<AutomationReportDedupe>('AutomationReportDedupe', automationReportDedupeSchema);
