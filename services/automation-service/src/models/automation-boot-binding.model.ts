import mongoose, { Schema, type InferSchemaType, type Model } from 'mongoose';
import { OPAQUE_IDENTIFIER_PATTERN } from './automation-constants.js';
import {
  applyAppendOnlyLedgerGuards,
  AUTOMATION_REPORT_DEDUPE_COLLECTION,
  BOOT_BINDING_RECORD_KIND,
} from './automation-report-dedupe.model.js';
import { isAuthorizedReportedStateIngestionWrite } from './reported-state-write-authority.js';
import { AutomationWriteProtectionError, isPositiveSafeInteger } from './write-guards.js';

/**
 * Boot binding (TKT-021): the durable, device-wide one-to-one pairing of a `bootCounter` with its
 * `bootId`. It lives in the SAME collection as the report ledger (`automation_report_dedupe`) and
 * is told apart by `recordKind: 'BOOT_BINDING'`; its two partial unique indexes
 * (`{deviceId, bootCounter}` and `{deviceId, bootId}`) make it impossible, at the database level,
 * for one counter to name two boots or one boot to carry two counters, whatever module reports.
 * The index declarations belong to `AutomationReportDedupeModel`, which owns the collection.
 *
 * A binding is created by the first recorded report of a boot (accepted, unchanged or stale) and
 * is never updated or deleted. The highest `bootCounter` of a device's bindings is the device's
 * current boot: reports of a lower boot are `STALE_REPORT` in every module.
 */
const automationBootBindingSchema = new Schema(
  {
    recordKind: {
      type: String,
      enum: [BOOT_BINDING_RECORD_KIND],
      default: BOOT_BINDING_RECORD_KIND,
      required: true,
      immutable: true,
    },
    deviceId: { type: Schema.Types.ObjectId, required: true, immutable: true },
    vehicleId: { type: Schema.Types.ObjectId, required: true, immutable: true },
    bootId: { type: String, required: true, immutable: true, match: OPAQUE_IDENTIFIER_PATTERN },
    bootCounter: { type: Number, required: true, immutable: true },
    recordedAt: { type: Date, required: true, immutable: true },
  },
  {
    collection: AUTOMATION_REPORT_DEDUPE_COLLECTION,
    timestamps: false,
    versionKey: false,
  },
);

automationBootBindingSchema.pre('save', function guardBootBindingCreation() {
  if (
    !this.isNew ||
    !isAuthorizedReportedStateIngestionWrite(this) ||
    !this.$session() ||
    !isPositiveSafeInteger(this.bootCounter)
  ) {
    throw new AutomationWriteProtectionError(
      'Boot bindings are appended only by the ingestion service inside its transaction',
    );
  }
});
applyAppendOnlyLedgerGuards(automationBootBindingSchema);

export type AutomationBootBinding = InferSchemaType<typeof automationBootBindingSchema>;

export const AutomationBootBindingModel: Model<AutomationBootBinding> =
  (mongoose.models.AutomationBootBinding as Model<AutomationBootBinding> | undefined) ??
  mongoose.model<AutomationBootBinding>('AutomationBootBinding', automationBootBindingSchema);
