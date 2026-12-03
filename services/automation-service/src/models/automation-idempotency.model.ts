import mongoose, { Schema, type InferSchemaType, type Model } from 'mongoose';

export const AUTOMATION_IDEMPOTENCY_OPERATIONS = [
  'moduleCreate',
  'moduleEnable',
  'moduleDisable',
  'moduleRetire',
  'moduleMetadataUpdate',
  'moduleConfigurationCreate',
  'ruleCreate',
  'ruleSupersede',
  'ruleEnable',
  'ruleDisable',
  'ruleArchive',
  'reportedStateAccept',
] as const;
export type AutomationIdempotencyOperation = (typeof AUTOMATION_IDEMPOTENCY_OPERATIONS)[number];
export const AUTOMATION_IDEMPOTENCY_TTL_MS = 24 * 60 * 60 * 1000;
export const AUTOMATION_IDEMPOTENCY_HASH_VERSION = 'pichu-automation-idempotency-v1';

const automationIdempotencySchema = new Schema(
  {
    environment: {
      type: String,
      enum: ['development', 'test', 'staging', 'production'],
      required: true,
      immutable: true,
    },
    sender: { type: String, enum: ['api-gateway'], required: true, immutable: true },
    actorUserId: { type: Schema.Types.ObjectId, required: true, immutable: true },
    key: { type: String, required: true, immutable: true, match: /^[A-Za-z0-9_-]{1,128}$/ },
    operationId: {
      type: String,
      enum: AUTOMATION_IDEMPOTENCY_OPERATIONS,
      required: true,
      immutable: true,
    },
    requestHashVersion: {
      type: String,
      enum: [AUTOMATION_IDEMPOTENCY_HASH_VERSION],
      required: true,
      immutable: true,
    },
    requestHash: {
      type: String,
      required: true,
      immutable: true,
      match: /^sha256:[a-f0-9]{64}$/,
    },
    receipt: { type: Schema.Types.Mixed, required: true, immutable: true },
    createdAt: { type: Date, required: true, immutable: true },
    expiresAt: { type: Date, required: true, immutable: true },
  },
  { collection: 'automation_idempotency_records', timestamps: false },
);

function rejectMutation(): never {
  throw new Error('Automation idempotency records are append-only');
}
automationIdempotencySchema.pre(
  ['updateOne', 'updateMany', 'findOneAndUpdate', 'replaceOne', 'deleteOne', 'deleteMany'],
  rejectMutation,
);
automationIdempotencySchema.pre('save', function validateRecord() {
  if (!this.isNew || this.expiresAt.getTime() <= this.createdAt.getTime()) rejectMutation();
});
automationIdempotencySchema.index(
  { environment: 1, sender: 1, actorUserId: 1, key: 1 },
  { name: 'automation_idempotency_key_unique', unique: true },
);
automationIdempotencySchema.index(
  { expiresAt: 1 },
  { name: 'automation_idempotency_expires_ttl', expireAfterSeconds: 0 },
);

export type AutomationIdempotencyRecord = InferSchemaType<typeof automationIdempotencySchema>;
export const AutomationIdempotencyRecordModel: Model<AutomationIdempotencyRecord> =
  (mongoose.models.AutomationIdempotencyRecord as Model<AutomationIdempotencyRecord> | undefined) ??
  mongoose.model<AutomationIdempotencyRecord>(
    'AutomationIdempotencyRecord',
    automationIdempotencySchema,
  );
