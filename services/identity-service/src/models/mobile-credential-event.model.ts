import mongoose, { type HydratedDocument, type Model, Schema, Types, model } from 'mongoose';
import {
  MOBILE_RECORDED_REVOKE_REASONS,
  MOBILE_SECURITY_EVENT_ACTOR_TYPES,
  type MobileRecordedRevokeReason,
  type MobileSecurityEventActorType,
} from '@pichu/contracts';
import { deepFreeze } from '@pichu/device-protocol';
import { MOBILE_KEY_ID_PATTERN } from './mobile-credential.model.js';
import {
  MobileWriteProtectionError,
  isPlainObject,
  isPositiveSafeInteger,
  rejectWrite,
} from './mobile-write-guard.js';

export const MOBILE_CREDENTIAL_EVENT_TYPES = [
  'REGISTERED',
  'ROTATED',
  'REVOKED',
  'COMPROMISED',
] as const;
export type MobileCredentialEventType = (typeof MOBILE_CREDENTIAL_EVENT_TYPES)[number];

export const MOBILE_EVENT_METADATA_MAX_KEYS = 8;
export const MOBILE_EVENT_METADATA_MAX_BYTES = 1024;

export type MobileEventMetadataValue = string | number | boolean | null;
export type MobileEventMetadata = Readonly<Record<string, MobileEventMetadataValue>>;

/**
 * Append-only security audit trail for phone credentials. Never contains public keys, signatures,
 * challenges or other secrets; `metadata` is a tiny, frozen map of scalar values. Retained
 * indefinitely: there is intentionally no TTL index.
 */
export interface MobileCredentialEvent {
  type: MobileCredentialEventType;
  userId: Types.ObjectId;
  mobileDeviceId: Types.ObjectId;
  credentialId: Types.ObjectId | null;
  keyId: string | null;
  reason: MobileRecordedRevokeReason | null;
  actorSessionId: Types.ObjectId | null;
  actorType: MobileSecurityEventActorType;
  securityGeneration: number;
  metadata: MobileEventMetadata;
  createdAt: Date;
}

export type MobileCredentialEventDocument = HydratedDocument<MobileCredentialEvent>;

export function isValidEventMetadata(value: unknown): value is MobileEventMetadata {
  if (!isPlainObject(value)) return false;
  const entries = Object.entries(value);
  if (entries.length > MOBILE_EVENT_METADATA_MAX_KEYS) return false;
  for (const [key, entry] of entries) {
    if (!/^[A-Za-z][A-Za-z0-9_]{0,31}$/.test(key)) return false;
    const scalar =
      entry === null ||
      typeof entry === 'string' ||
      typeof entry === 'boolean' ||
      (typeof entry === 'number' && Number.isFinite(entry));
    if (!scalar) return false;
  }
  return Buffer.byteLength(JSON.stringify(value), 'utf8') <= MOBILE_EVENT_METADATA_MAX_BYTES;
}

const eventSchema = new Schema<MobileCredentialEvent>(
  {
    type: { type: String, enum: MOBILE_CREDENTIAL_EVENT_TYPES, required: true, immutable: true },
    userId: { type: Schema.Types.ObjectId, required: true, immutable: true },
    mobileDeviceId: { type: Schema.Types.ObjectId, required: true, immutable: true },
    credentialId: { type: Schema.Types.ObjectId, default: null, immutable: true },
    keyId: { type: String, default: null, immutable: true, match: MOBILE_KEY_ID_PATTERN },
    reason: {
      type: String,
      enum: [...MOBILE_RECORDED_REVOKE_REASONS, null],
      default: null,
      immutable: true,
    },
    actorSessionId: { type: Schema.Types.ObjectId, default: null, immutable: true },
    actorType: {
      type: String,
      enum: MOBILE_SECURITY_EVENT_ACTOR_TYPES,
      required: true,
      immutable: true,
    },
    securityGeneration: {
      type: Number,
      required: true,
      immutable: true,
      min: 1,
      validate: { validator: Number.isInteger, message: 'securityGeneration must be an integer' },
    },
    metadata: { type: Schema.Types.Mixed, required: true, default: () => ({}), immutable: true },
  },
  {
    timestamps: { createdAt: true, updatedAt: false },
    collection: 'mobile_credential_events',
    minimize: false,
  },
);

export class MobileEventWriteProtectionError extends MobileWriteProtectionError {
  constructor(message: string) {
    super(message);
    this.name = 'MobileEventWriteProtectionError';
  }
}

const rejectEventMutation = rejectWrite(
  'Mobile credential events are append-only and are never updated or deleted',
);

eventSchema.pre(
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
  rejectEventMutation,
);
eventSchema.pre(['deleteOne', 'updateOne'], { document: true, query: false }, rejectEventMutation);
eventSchema.pre('bulkWrite', rejectEventMutation);
eventSchema.pre('insertMany', rejectEventMutation);

eventSchema.pre('validate', function validateEventInvariants() {
  if (!isValidEventMetadata(this.metadata)) {
    this.invalidate('metadata', 'metadata must be a small map of scalar values');
  } else if (this.isNew && !Object.isFrozen(this.metadata)) {
    this.metadata = deepFreeze({ ...this.metadata });
  }
  if (this.actorType === 'USER' && !this.actorSessionId) {
    this.invalidate('actorSessionId', 'USER events require the acting session');
  }
  if (this.actorType === 'SYSTEM' && this.actorSessionId) {
    this.invalidate('actorSessionId', 'SYSTEM events cannot reference a user session');
  }
  if (!isPositiveSafeInteger(this.securityGeneration)) {
    this.invalidate('securityGeneration', 'securityGeneration must be positive');
  }
  if ((this.type === 'REVOKED' || this.type === 'COMPROMISED') && this.reason === null) {
    this.invalidate('reason', 'REVOKED and COMPROMISED events require a reason');
  }
});

eventSchema.pre('save', function guardEventSave() {
  if (!this.isNew) {
    throw new MobileEventWriteProtectionError('Mobile credential events are append-only');
  }
});

eventSchema.index({ userId: 1, createdAt: -1, _id: -1 }, { name: 'mobile_event_user_created_idx' });
eventSchema.index(
  { mobileDeviceId: 1, createdAt: -1, _id: -1 },
  { name: 'mobile_event_device_created_idx' },
);

export const MobileCredentialEventModel: Model<MobileCredentialEvent> =
  (mongoose.models.MobileCredentialEvent as Model<MobileCredentialEvent> | undefined) ??
  model<MobileCredentialEvent>('MobileCredentialEvent', eventSchema);
