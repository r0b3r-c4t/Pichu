import mongoose, { type HydratedDocument, type Model, Schema, Types, model } from 'mongoose';
import { z } from 'zod';
import {
  deviceCapabilityManifestReceiptSchema,
  deviceCompromiseReceiptSchema,
  deviceCredentialRevocationReceiptSchema,
  deviceCredentialRotationReceiptSchema,
  type DeviceCapabilityManifestReceipt,
  type DeviceCompromiseReceipt,
  type DeviceCredentialRevocationReceipt,
  type DeviceCredentialRotationReceipt,
  type InternalEnvironment,
} from '@pichu/contracts';

export const DEVICE_IDEMPOTENCY_OPERATIONS = [
  'deviceCredentialRevoke',
  'deviceCredentialRotate',
  'deviceCompromise',
  'deviceCapabilityManifestConfirm',
] as const;
export type DeviceIdempotencyOperation = (typeof DEVICE_IDEMPOTENCY_OPERATIONS)[number];

const RECEIPT_OPERATION_BY_IDEMPOTENCY_OPERATION: Readonly<
  Record<DeviceIdempotencyOperation, DeviceIdempotencyReceipt['operation']>
> = Object.freeze({
  deviceCredentialRevoke: 'CREDENTIAL_REVOCATION',
  deviceCredentialRotate: 'CREDENTIAL_ROTATION',
  deviceCompromise: 'DEVICE_COMPROMISE',
  deviceCapabilityManifestConfirm: 'CAPABILITY_MANIFEST_ATTESTATION',
});

export const DEVICE_IDEMPOTENCY_HASH_VERSION = 'pichu-device-idempotency-v1' as const;
export const DEVICE_IDEMPOTENCY_TTL_MS = 24 * 60 * 60 * 1000;
const IDEMPOTENCY_KEY_PATTERN = /^[A-Za-z0-9_-]{1,128}$/;
const REQUEST_HASH_PATTERN = /^sha256:[0-9a-f]{64}$/;
const ENVIRONMENTS = ['development', 'test', 'staging', 'production'] as const;

export const deviceIdempotencyReceiptSchema = z.discriminatedUnion('operation', [
  deviceCredentialRevocationReceiptSchema,
  deviceCredentialRotationReceiptSchema,
  deviceCompromiseReceiptSchema,
  deviceCapabilityManifestReceiptSchema,
]);

export type DeviceIdempotencyReceipt =
  | DeviceCredentialRevocationReceipt
  | DeviceCredentialRotationReceipt
  | DeviceCompromiseReceipt
  | DeviceCapabilityManifestReceipt;

/**
 * Append-only idempotency receipt record persisted inside the same MongoDB transaction as the
 * domain mutation it confirms.
 *
 * Security & retention invariants:
 * - Never stores JWTs, private keys, public-key PEMs, raw signatures, or plaintext challenges.
 * - Never stores a historical `InternalDeviceRecord` that could be mistaken for live device state.
 * - Scoped per `(environment, sender, actorUserId, idempotencyKey)` so users have isolated key
 *   spaces while conflicting reuse by the same user yields `409 IDEMPOTENCY_KEY_CONFLICT`.
 * - Retained for 24 hours (`expiresAt` TTL). Replay recovery of the exact historical receipt is
 *   guaranteed within that 24-hour window; permanent domain invariants (challenge consumption,
 *   global key/fingerprint uniqueness, terminal revocation) prevent repeating the original
 *   mutation after purge, though purged idempotency keys are not reserved forever.
 */
export interface DeviceIdempotencyRecord {
  environment: InternalEnvironment;
  sender: 'vehicle-service';
  actorUserId: Types.ObjectId;
  idempotencyKey: string;
  operationId: DeviceIdempotencyOperation;
  actorMembershipId: Types.ObjectId;
  vehicleId: Types.ObjectId;
  deviceId: Types.ObjectId;
  targetCredentialId: Types.ObjectId | null;
  requestHashVersion: typeof DEVICE_IDEMPOTENCY_HASH_VERSION;
  requestHash: string;
  receipt: DeviceIdempotencyReceipt;
  createdAt: Date;
  expiresAt: Date;
}

export type DeviceIdempotencyRecordDocument = HydratedDocument<DeviceIdempotencyRecord>;

const deviceIdempotencySchema = new Schema<DeviceIdempotencyRecord>(
  {
    environment: { type: String, enum: ENVIRONMENTS, required: true, immutable: true },
    sender: { type: String, enum: ['vehicle-service'], required: true, immutable: true },
    actorUserId: { type: Schema.Types.ObjectId, required: true, immutable: true },
    idempotencyKey: {
      type: String,
      required: true,
      immutable: true,
      match: IDEMPOTENCY_KEY_PATTERN,
    },
    operationId: {
      type: String,
      enum: DEVICE_IDEMPOTENCY_OPERATIONS,
      required: true,
      immutable: true,
    },
    actorMembershipId: { type: Schema.Types.ObjectId, required: true, immutable: true },
    vehicleId: { type: Schema.Types.ObjectId, required: true, immutable: true },
    deviceId: { type: Schema.Types.ObjectId, required: true, immutable: true },
    targetCredentialId: { type: Schema.Types.ObjectId, default: null, immutable: true },
    requestHashVersion: {
      type: String,
      enum: [DEVICE_IDEMPOTENCY_HASH_VERSION],
      required: true,
      immutable: true,
    },
    requestHash: {
      type: String,
      required: true,
      immutable: true,
      match: REQUEST_HASH_PATTERN,
    },
    receipt: { type: Schema.Types.Mixed, required: true, immutable: true },
    createdAt: { type: Date, required: true, immutable: true },
    expiresAt: { type: Date, required: true, immutable: true },
  },
  {
    timestamps: false,
    collection: 'device_idempotency_records',
  },
);

export class AppendOnlyIdempotencyRecordError extends Error {
  constructor(message = 'Device idempotency records are append-only') {
    super(message);
    this.name = 'AppendOnlyIdempotencyRecordError';
  }
}

function rejectIdempotencyMutation(): never {
  throw new AppendOnlyIdempotencyRecordError();
}

deviceIdempotencySchema.pre(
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
deviceIdempotencySchema.pre(
  ['deleteOne', 'updateOne'],
  { document: true, query: false },
  rejectIdempotencyMutation,
);
deviceIdempotencySchema.pre('bulkWrite', rejectIdempotencyMutation);
deviceIdempotencySchema.pre('insertMany', rejectIdempotencyMutation);

deviceIdempotencySchema.pre('save', function guardIdempotencySave() {
  if (!this.isNew) rejectIdempotencyMutation();
  const parsedReceipt = deviceIdempotencyReceiptSchema.safeParse(this.receipt);
  if (
    !parsedReceipt.success ||
    !(ENVIRONMENTS as readonly string[]).includes(this.environment) ||
    this.sender !== 'vehicle-service' ||
    !this.actorUserId ||
    !IDEMPOTENCY_KEY_PATTERN.test(this.idempotencyKey ?? '') ||
    !(DEVICE_IDEMPOTENCY_OPERATIONS as readonly string[]).includes(this.operationId) ||
    !this.actorMembershipId ||
    !this.vehicleId ||
    !this.deviceId ||
    this.requestHashVersion !== DEVICE_IDEMPOTENCY_HASH_VERSION ||
    !REQUEST_HASH_PATTERN.test(this.requestHash ?? '') ||
    !(this.createdAt instanceof Date) ||
    !(this.expiresAt instanceof Date) ||
    this.expiresAt.getTime() <= this.createdAt.getTime() ||
    RECEIPT_OPERATION_BY_IDEMPOTENCY_OPERATION[this.operationId] !== parsedReceipt.data.operation
  ) {
    throw new AppendOnlyIdempotencyRecordError('Invalid idempotency record invariant');
  }
  if (
    (this.operationId === 'deviceCredentialRevoke' && !this.targetCredentialId) ||
    (this.operationId !== 'deviceCredentialRevoke' && this.targetCredentialId !== null)
  ) {
    throw new AppendOnlyIdempotencyRecordError(
      'targetCredentialId must match the idempotent operation kind',
    );
  }
  this.receipt = parsedReceipt.data;
});

deviceIdempotencySchema.index(
  { environment: 1, sender: 1, actorUserId: 1, idempotencyKey: 1 },
  { name: 'device_idempotency_key_unique', unique: true },
);
deviceIdempotencySchema.index(
  { expiresAt: 1 },
  { name: 'device_idempotency_expires_ttl', expireAfterSeconds: 0 },
);

export const DeviceIdempotencyRecordModel: Model<DeviceIdempotencyRecord> =
  (mongoose.models.DeviceIdempotencyRecord as Model<DeviceIdempotencyRecord> | undefined) ??
  model<DeviceIdempotencyRecord>('DeviceIdempotencyRecord', deviceIdempotencySchema);
