import mongoose, { type HydratedDocument, type Model, Schema, Types, model } from 'mongoose';
import { MOBILE_IDEMPOTENCY_HASH_VERSION, type InternalEnvironment } from '@pichu/contracts';
import {
  MobileWriteProtectionError,
  isPlainObject,
  isValidDate,
  rejectWrite,
} from './mobile-write-guard.js';

/** Version mixed into every request hash so the hashing scheme can evolve safely. */
export { MOBILE_IDEMPOTENCY_HASH_VERSION };

export const MOBILE_IDEMPOTENCY_OPERATIONS = [
  'mobileRegistrationConfirm',
  'mobileCredentialRotateConfirm',
  'mobileDeviceRevoke',
  'mobileDeviceCompromise',
  'mobileDevicePatch',
] as const;
export type MobileIdempotencyOperation = (typeof MOBILE_IDEMPOTENCY_OPERATIONS)[number];

export const MOBILE_IDEMPOTENCY_TTL_MS = 24 * 60 * 60 * 1000;
export const MOBILE_IDEMPOTENCY_RECEIPT_MAX_BYTES = 16 * 1024;

const IDEMPOTENCY_KEY_PATTERN = /^[A-Za-z0-9_-]{1,128}$/;
const REQUEST_HASH_PATTERN = /^sha256:[0-9a-f]{64}$/;
const ENVIRONMENTS: readonly InternalEnvironment[] = [
  'development',
  'test',
  'staging',
  'production',
];

/**
 * Append-only idempotency record persisted inside the same MongoDB transaction as the mutation it
 * confirms. Scoped per `(environment, actorUserId, idempotencyKey)`. The receipt must never contain
 * secrets, passwords, challenges, signatures or tokens. Retained 24 hours (`expiresAt` TTL).
 */
export interface MobileIdempotencyRecord {
  environment: InternalEnvironment;
  actorUserId: Types.ObjectId;
  idempotencyKey: string;
  operationId: MobileIdempotencyOperation;
  requestHash: string;
  receipt: Record<string, unknown>;
  expiresAt: Date;
  createdAt: Date;
}

export type MobileIdempotencyRecordDocument = HydratedDocument<MobileIdempotencyRecord>;

const idempotencySchema = new Schema<MobileIdempotencyRecord>(
  {
    environment: { type: String, enum: ENVIRONMENTS, required: true, immutable: true },
    actorUserId: { type: Schema.Types.ObjectId, required: true, immutable: true },
    idempotencyKey: {
      type: String,
      required: true,
      immutable: true,
      match: IDEMPOTENCY_KEY_PATTERN,
    },
    operationId: {
      type: String,
      enum: MOBILE_IDEMPOTENCY_OPERATIONS,
      required: true,
      immutable: true,
    },
    requestHash: { type: String, required: true, immutable: true, match: REQUEST_HASH_PATTERN },
    receipt: { type: Schema.Types.Mixed, required: true, immutable: true },
    expiresAt: { type: Date, required: true, immutable: true },
    createdAt: { type: Date, required: true, immutable: true },
  },
  { timestamps: false, collection: 'mobile_idempotency_records' },
);

export class MobileIdempotencyWriteProtectionError extends MobileWriteProtectionError {
  constructor(message = 'Mobile idempotency records are append-only') {
    super(message);
    this.name = 'MobileIdempotencyWriteProtectionError';
  }
}

const rejectIdempotencyMutation = rejectWrite('Mobile idempotency records are append-only');

idempotencySchema.pre(
  [
    'updateOne',
    'updateMany',
    'findOneAndUpdate',
    'replaceOne',
    'findOneAndReplace',
    'deleteOne',
    'deleteMany',
    'findOneAndDelete',
  ],
  { document: false, query: true },
  rejectIdempotencyMutation,
);
idempotencySchema.pre(
  ['deleteOne', 'updateOne'],
  { document: true, query: false },
  rejectIdempotencyMutation,
);
idempotencySchema.pre('bulkWrite', rejectIdempotencyMutation);
idempotencySchema.pre('insertMany', rejectIdempotencyMutation);

idempotencySchema.pre('save', function guardIdempotencySave() {
  if (!this.isNew) throw new MobileIdempotencyWriteProtectionError();
  if (
    !ENVIRONMENTS.includes(this.environment) ||
    !this.actorUserId ||
    !IDEMPOTENCY_KEY_PATTERN.test(this.idempotencyKey ?? '') ||
    !(MOBILE_IDEMPOTENCY_OPERATIONS as readonly string[]).includes(this.operationId) ||
    !REQUEST_HASH_PATTERN.test(this.requestHash ?? '') ||
    !isPlainObject(this.receipt) ||
    !isValidDate(this.createdAt) ||
    !isValidDate(this.expiresAt) ||
    this.expiresAt.getTime() <= this.createdAt.getTime()
  ) {
    throw new MobileIdempotencyWriteProtectionError('Invalid mobile idempotency record invariant');
  }
  let receiptBytes: number;
  try {
    receiptBytes = Buffer.byteLength(JSON.stringify(this.receipt), 'utf8');
  } catch {
    throw new MobileIdempotencyWriteProtectionError(
      'Mobile idempotency receipt is not serializable',
    );
  }
  if (receiptBytes > MOBILE_IDEMPOTENCY_RECEIPT_MAX_BYTES) {
    throw new MobileIdempotencyWriteProtectionError('Mobile idempotency receipt is too large');
  }
});

idempotencySchema.index(
  { environment: 1, actorUserId: 1, idempotencyKey: 1 },
  { name: 'mobile_idempotency_key_unique', unique: true },
);
idempotencySchema.index(
  { expiresAt: 1 },
  { name: 'mobile_idempotency_expires_ttl', expireAfterSeconds: 0 },
);

export const MobileIdempotencyRecordModel: Model<MobileIdempotencyRecord> =
  (mongoose.models.MobileIdempotencyRecord as Model<MobileIdempotencyRecord> | undefined) ??
  model<MobileIdempotencyRecord>('MobileIdempotencyRecord', idempotencySchema);
