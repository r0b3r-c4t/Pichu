import mongoose, { type HydratedDocument, type Model, Schema, Types, model } from 'mongoose';
import { MOBILE_PLATFORMS, type MobilePlatform } from '@pichu/contracts';
import { MOBILE_DEVICE_DISPLAY_NAME_MAX_LENGTH } from './mobile-device.model.js';
import {
  MOBILE_KEY_FINGERPRINT_PATTERN,
  MOBILE_KEY_ID_PATTERN,
} from './mobile-credential.model.js';
import {
  type GuardedUpdateQuery,
  MobileWriteProtectionError,
  assertNoUpsertOrImmutableOverride,
  hasControlCharacter,
  hasExactKeys,
  isPositiveSafeInteger,
  isValidDate,
  parseSetIncUpdate,
  rejectWrite,
} from './mobile-write-guard.js';

export const MOBILE_CHALLENGE_PURPOSES = ['REGISTER', 'ROTATE'] as const;
export type MobileChallengePurpose = (typeof MOBILE_CHALLENGE_PURPOSES)[number];

export const MOBILE_CHALLENGE_HASH_PATTERN = /^[a-f0-9]{64}$/;

/**
 * Single-use proof-of-possession challenge for phone key registration or rotation. Only the
 * SHA-256 hash of the nonce is stored (`select: false`); the plaintext is returned to the caller
 * once and never persisted. Binds the step-up verification (`stepUpVerifiedAt`) to the session
 * and `accountSecurityGeneration` that obtained it.
 */
export interface MobileCredentialChallenge {
  challengeHash: string;
  userId: Types.ObjectId;
  sessionId: Types.ObjectId;
  purpose: MobileChallengePurpose;
  proposedPublicKey: string;
  proposedFingerprint: string;
  proposedKeyId: string;
  platform: MobilePlatform | null;
  displayName: string | null;
  mobileDeviceId: Types.ObjectId | null;
  previousCredentialId: Types.ObjectId | null;
  previousFingerprint: string | null;
  accountSecurityGeneration: number;
  stepUpVerifiedAt: Date;
  issuedAt: Date;
  expiresAt: Date;
  consumedAt: Date | null;
  invalidatedAt: Date | null;
}

export type MobileCredentialChallengeDocument = HydratedDocument<MobileCredentialChallenge>;

const challengeSchema = new Schema<MobileCredentialChallenge>(
  {
    challengeHash: {
      type: String,
      required: true,
      immutable: true,
      select: false,
      match: MOBILE_CHALLENGE_HASH_PATTERN,
    },
    userId: { type: Schema.Types.ObjectId, required: true, immutable: true },
    sessionId: { type: Schema.Types.ObjectId, required: true, immutable: true },
    purpose: { type: String, enum: MOBILE_CHALLENGE_PURPOSES, required: true, immutable: true },
    proposedPublicKey: { type: String, required: true, immutable: true, minlength: 1 },
    proposedFingerprint: {
      type: String,
      required: true,
      immutable: true,
      match: MOBILE_KEY_FINGERPRINT_PATTERN,
    },
    proposedKeyId: { type: String, required: true, immutable: true, match: MOBILE_KEY_ID_PATTERN },
    platform: { type: String, enum: [...MOBILE_PLATFORMS, null], default: null, immutable: true },
    displayName: {
      type: String,
      default: null,
      immutable: true,
      trim: true,
      minlength: 1,
      maxlength: MOBILE_DEVICE_DISPLAY_NAME_MAX_LENGTH,
      validate: {
        validator: (value: string | null): boolean => value === null || !hasControlCharacter(value),
        message: 'displayName must not contain control characters',
      },
    },
    mobileDeviceId: { type: Schema.Types.ObjectId, default: null, immutable: true },
    previousCredentialId: { type: Schema.Types.ObjectId, default: null, immutable: true },
    previousFingerprint: {
      type: String,
      default: null,
      immutable: true,
      match: MOBILE_KEY_FINGERPRINT_PATTERN,
    },
    accountSecurityGeneration: {
      type: Number,
      required: true,
      immutable: true,
      min: 1,
      validate: {
        validator: Number.isInteger,
        message: 'accountSecurityGeneration must be an integer',
      },
    },
    stepUpVerifiedAt: { type: Date, required: true, immutable: true },
    issuedAt: { type: Date, required: true, immutable: true },
    expiresAt: { type: Date, required: true, immutable: true },
    consumedAt: { type: Date, default: null },
    invalidatedAt: { type: Date, default: null },
  },
  { timestamps: false, collection: 'mobile_credential_challenges' },
);

export class MobileChallengeWriteProtectionError extends MobileWriteProtectionError {
  constructor(message: string) {
    super(message);
    this.name = 'MobileChallengeWriteProtectionError';
  }
}

function refuse(message: string): never {
  throw new MobileChallengeWriteProtectionError(message);
}

/**
 * Challenges are immutable except for exactly one terminal marker: `$set { consumedAt }` or
 * `$set { invalidatedAt }`, conditioned on the challenge still being pending. Consumption is
 * therefore atomic and single-use; a consumed or invalidated challenge can never be revived.
 */
function guardChallengeUpdate(query: GuardedUpdateQuery, singleDocument: boolean): void {
  assertNoUpsertOrImmutableOverride(query, 'Mobile credential challenge');
  const { set, inc } = parseSetIncUpdate(query.getUpdate(), 'mobile credential challenge');
  const consuming = hasExactKeys(set, ['consumedAt']) && isValidDate(set.consumedAt);
  const invalidating = hasExactKeys(set, ['invalidatedAt']) && isValidDate(set.invalidatedAt);
  if (Object.keys(inc).length > 0 || (!consuming && !invalidating)) {
    refuse('Mobile credential challenges only accept an atomic consume or invalidate marker');
  }
  if (consuming && !singleDocument) {
    refuse('Challenges are consumed one document at a time');
  }
  query.and([{ consumedAt: null, invalidatedAt: null }]);
}

challengeSchema.pre(['updateOne', 'findOneAndUpdate'], function guardSingleChallengeUpdate() {
  guardChallengeUpdate(this, true);
});
challengeSchema.pre('updateMany', function guardChallengeUpdateMany() {
  guardChallengeUpdate(this, false);
});
challengeSchema.pre(
  ['replaceOne', 'findOneAndReplace'],
  rejectWrite('Mobile credential challenges cannot be replaced'),
);
challengeSchema.pre(
  'bulkWrite',
  rejectWrite('Mobile credential challenges cannot be bulk-written'),
);
challengeSchema.pre(
  'insertMany',
  rejectWrite('Mobile credential challenges cannot be batch-inserted'),
);

// Expired documents are removed only by the server-side TTL index, never by the application.
const rejectChallengeDeletion = rejectWrite(
  'Mobile credential challenges are removed only by TTL expiry',
);
challengeSchema.pre(
  ['deleteOne', 'deleteMany', 'findOneAndDelete'],
  { document: false, query: true },
  rejectChallengeDeletion,
);
challengeSchema.pre('deleteOne', { document: true, query: false }, rejectChallengeDeletion);

challengeSchema.pre('save', function guardChallengeSave() {
  if (!this.isNew) {
    refuse('Existing mobile credential challenges cannot be modified through save');
  }
  if (this.consumedAt !== null || this.invalidatedAt !== null) {
    refuse('New mobile credential challenges must be pending');
  }
});

challengeSchema.pre('validate', function validateChallengeInvariants() {
  if (!isPositiveSafeInteger(this.accountSecurityGeneration)) {
    this.invalidate('accountSecurityGeneration', 'accountSecurityGeneration must be positive');
  }
  if (
    isValidDate(this.issuedAt) &&
    isValidDate(this.expiresAt) &&
    this.expiresAt.getTime() <= this.issuedAt.getTime()
  ) {
    this.invalidate('expiresAt', 'expiresAt must be after issuedAt');
  }
  if (
    isValidDate(this.stepUpVerifiedAt) &&
    isValidDate(this.issuedAt) &&
    this.stepUpVerifiedAt.getTime() > this.issuedAt.getTime()
  ) {
    this.invalidate('stepUpVerifiedAt', 'stepUpVerifiedAt cannot be after issuedAt');
  }
  if (this.purpose === 'REGISTER') {
    if (
      this.mobileDeviceId !== null ||
      this.previousCredentialId !== null ||
      this.previousFingerprint !== null
    ) {
      this.invalidate('purpose', 'REGISTER challenges cannot reference an existing device');
    }
  } else if (this.purpose === 'ROTATE') {
    if (!this.mobileDeviceId || !this.previousCredentialId || this.previousFingerprint === null) {
      this.invalidate('purpose', 'ROTATE challenges require the device and previous credential');
    }
  }
});

challengeSchema.index({ challengeHash: 1 }, { name: 'mobile_challenge_hash_unique', unique: true });
challengeSchema.index(
  { expiresAt: 1 },
  { name: 'mobile_challenge_expires_ttl', expireAfterSeconds: 0 },
);
challengeSchema.index({ userId: 1, purpose: 1 }, { name: 'mobile_challenge_user_purpose_idx' });

export const MobileCredentialChallengeModel: Model<MobileCredentialChallenge> =
  (mongoose.models.MobileCredentialChallenge as Model<MobileCredentialChallenge> | undefined) ??
  model<MobileCredentialChallenge>('MobileCredentialChallenge', challengeSchema);
