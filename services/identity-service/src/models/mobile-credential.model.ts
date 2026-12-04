import mongoose, { type HydratedDocument, type Model, Schema, Types, model } from 'mongoose';
import { MOBILE_CREDENTIAL_STATUSES, type MobileCredentialStatus } from '@pichu/contracts';
import {
  type GuardedUpdateQuery,
  MobileWriteProtectionError,
  assertNoUpsertOrImmutableOverride,
  hasExactKeys,
  isObjectId,
  isValidDate,
  parseSetIncUpdate,
  rejectWrite,
} from './mobile-write-guard.js';

export { MOBILE_CREDENTIAL_STATUSES };
export type { MobileCredentialStatus };

export const MOBILE_CREDENTIAL_ALGORITHM = 'ECDSA_P256_SHA256' as const;
export const MOBILE_KEY_ID_PATTERN = /^mk_[A-Za-z0-9_-]{22}$/;
export const MOBILE_KEY_FINGERPRINT_PATTERN = /^sha256:[a-f0-9]{64}$/;

/**
 * Public key of a user's phone. The private key never leaves the phone. Stores only the canonical
 * unpadded base64url SPKI DER public key. Once REVOKED a credential is permanently blocked and
 * preserved for history and global uniqueness of `keyId` and `fingerprint`.
 */
export interface MobileCredential {
  userId: Types.ObjectId;
  mobileDeviceId: Types.ObjectId;
  keyId: string;
  algorithm: typeof MOBILE_CREDENTIAL_ALGORITHM;
  publicKey: string;
  fingerprint: string;
  status: MobileCredentialStatus;
  activatedAt: Date;
  revokedAt: Date | null;
  revocationEventId: Types.ObjectId | null;
  createdAt: Date;
  updatedAt: Date;
}

export type MobileCredentialDocument = HydratedDocument<MobileCredential>;

const mobileCredentialSchema = new Schema<MobileCredential>(
  {
    userId: { type: Schema.Types.ObjectId, required: true, immutable: true },
    mobileDeviceId: { type: Schema.Types.ObjectId, required: true, immutable: true },
    keyId: { type: String, required: true, immutable: true, match: MOBILE_KEY_ID_PATTERN },
    algorithm: {
      type: String,
      enum: [MOBILE_CREDENTIAL_ALGORITHM],
      required: true,
      immutable: true,
    },
    publicKey: { type: String, required: true, immutable: true, select: false },
    fingerprint: {
      type: String,
      required: true,
      immutable: true,
      match: MOBILE_KEY_FINGERPRINT_PATTERN,
    },
    status: { type: String, enum: MOBILE_CREDENTIAL_STATUSES, required: true },
    activatedAt: { type: Date, required: true, immutable: true },
    revokedAt: { type: Date, default: null },
    revocationEventId: { type: Schema.Types.ObjectId, default: null },
  },
  { timestamps: true, collection: 'mobile_credentials' },
);

export class MobileCredentialWriteProtectionError extends MobileWriteProtectionError {
  constructor(message: string) {
    super(message);
    this.name = 'MobileCredentialWriteProtectionError';
  }
}

function refuse(message: string): never {
  throw new MobileCredentialWriteProtectionError(message);
}

/**
 * Only transition permitted: `$set { status: 'REVOKED', revokedAt, revocationEventId }`, applied
 * to a single document and conditioned on it still being ACTIVE and unrevoked. Any other update
 * (including to cryptographic fields) is refused.
 */
function guardCredentialUpdate(query: GuardedUpdateQuery): void {
  assertNoUpsertOrImmutableOverride(query, 'Mobile credential');
  const { set, inc } = parseSetIncUpdate(query.getUpdate(), 'mobile credential');
  if (
    Object.keys(inc).length > 0 ||
    !hasExactKeys(set, ['status', 'revokedAt', 'revocationEventId']) ||
    set.status !== 'REVOKED' ||
    !isValidDate(set.revokedAt) ||
    !isObjectId(set.revocationEventId)
  ) {
    refuse(
      'Mobile credential cryptographic identity and association are immutable; status changes only through atomic revocation',
    );
  }
  query.and([{ status: 'ACTIVE', revokedAt: null, revocationEventId: null }]);
}

mobileCredentialSchema.pre(['updateOne', 'findOneAndUpdate'], function guardSingleUpdate() {
  guardCredentialUpdate(this);
});
mobileCredentialSchema.pre(
  'updateMany',
  rejectWrite('Mobile credential revocations apply to a single document'),
);
mobileCredentialSchema.pre(
  ['replaceOne', 'findOneAndReplace'],
  rejectWrite('Mobile credentials cannot be replaced'),
);
mobileCredentialSchema.pre('bulkWrite', rejectWrite('Mobile credentials cannot be bulk-written'));
mobileCredentialSchema.pre(
  'insertMany',
  rejectWrite('Mobile credentials cannot be batch-inserted without guards'),
);

const rejectCredentialDeletion = rejectWrite(
  'Mobile credentials are never deleted; revocation is terminal',
);
mobileCredentialSchema.pre(
  ['deleteOne', 'deleteMany', 'findOneAndDelete'],
  { document: false, query: true },
  rejectCredentialDeletion,
);
mobileCredentialSchema.pre('deleteOne', { document: true, query: false }, rejectCredentialDeletion);

mobileCredentialSchema.pre('save', function guardCredentialSave() {
  if (!this.isNew) {
    refuse(
      'Existing mobile credentials cannot be modified through save; use the atomic revocation transition',
    );
  }
  if (
    !isObjectId(this.userId) ||
    !isObjectId(this.mobileDeviceId) ||
    !MOBILE_KEY_ID_PATTERN.test(this.keyId ?? '') ||
    this.algorithm !== MOBILE_CREDENTIAL_ALGORITHM ||
    typeof this.publicKey !== 'string' ||
    this.publicKey.length === 0 ||
    !MOBILE_KEY_FINGERPRINT_PATTERN.test(this.fingerprint ?? '') ||
    this.status !== 'ACTIVE' ||
    !isValidDate(this.activatedAt) ||
    this.revokedAt !== null ||
    this.revocationEventId !== null
  ) {
    refuse('New mobile credentials must be persisted as valid ACTIVE records without revocation');
  }
});

mobileCredentialSchema.pre('validate', function validateCredentialInvariants() {
  if (this.status === 'ACTIVE' && (this.revokedAt !== null || this.revocationEventId !== null)) {
    this.invalidate('status', 'ACTIVE credentials cannot carry revocation fields');
  }
  if (this.status === 'REVOKED' && (!this.revokedAt || !this.revocationEventId)) {
    this.invalidate('status', 'REVOKED credentials require revokedAt and revocationEventId');
  }
});

/** Global, including REVOKED credentials: a key can never be reused or re-registered. */
mobileCredentialSchema.index(
  { keyId: 1 },
  { name: 'mobile_credential_key_id_unique', unique: true },
);
mobileCredentialSchema.index(
  { fingerprint: 1 },
  { name: 'mobile_credential_fingerprint_unique', unique: true },
);
/** At most one ACTIVE credential per mobile device. */
mobileCredentialSchema.index(
  { mobileDeviceId: 1 },
  {
    name: 'mobile_credential_active_device_unique',
    unique: true,
    partialFilterExpression: { status: 'ACTIVE' },
  },
);

export const MobileCredentialModel: Model<MobileCredential> =
  (mongoose.models.MobileCredential as Model<MobileCredential> | undefined) ??
  model<MobileCredential>('MobileCredential', mobileCredentialSchema);
