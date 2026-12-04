import mongoose, { type HydratedDocument, type Model, Schema, Types, model } from 'mongoose';
import {
  MOBILE_DEVICE_STATUSES,
  MOBILE_PLATFORMS,
  MOBILE_RECORDED_REVOKE_REASONS,
  type MobileDeviceStatus,
  type MobilePlatform,
  type MobileRecordedRevokeReason,
} from '@pichu/contracts';
import {
  type GuardedUpdateQuery,
  MobileWriteProtectionError,
  assertNoUpsertOrImmutableOverride,
  hasControlCharacter,
  hasExactKeys,
  isNonNegativeSafeInteger,
  isObjectId,
  isPositiveSafeInteger,
  isValidDate,
  parseSetIncUpdate,
  rejectWrite,
} from './mobile-write-guard.js';

export { MOBILE_DEVICE_STATUSES, MOBILE_PLATFORMS };
export type { MobileDeviceStatus, MobilePlatform };

/** Database-level bound for the user-visible name (the transport contract may be looser). */
export const MOBILE_DEVICE_DISPLAY_NAME_MAX_LENGTH = 64;

/** Allowed status transitions. REVOKED is terminal; nothing is ever reactivated. */
export const MOBILE_DEVICE_STATUS_TRANSITIONS: Readonly<
  Record<MobileDeviceStatus, readonly MobileDeviceStatus[]>
> = Object.freeze({
  ACTIVE: Object.freeze(['COMPROMISED', 'REVOKED'] as const),
  COMPROMISED: Object.freeze(['REVOKED'] as const),
  REVOKED: Object.freeze([] as const),
});

/**
 * A user's mobile device (phone). Cryptographic material lives only in `MobileCredential`;
 * `currentCredentialId` points at the credential that is (or was last) in force.
 *
 * - `securityGeneration` increases whenever the device's trusted key set changes (rotation,
 *   compromise, revocation) so offline authorizations can be invalidated.
 * - `revision` is a compare-and-swap counter incremented by every mutation.
 */
export interface MobileDevice {
  userId: Types.ObjectId;
  platform: MobilePlatform;
  displayName: string | null;
  status: MobileDeviceStatus;
  currentCredentialId: Types.ObjectId | null;
  securityGeneration: number;
  revision: number;
  createdFromSessionId: Types.ObjectId;
  createdAt: Date;
  updatedAt: Date;
  compromisedAt: Date | null;
  compromisedBySessionId: Types.ObjectId | null;
  revokedAt: Date | null;
  revokedBySessionId: Types.ObjectId | null;
  revokeReason: MobileRecordedRevokeReason | null;
}

export type MobileDeviceDocument = HydratedDocument<MobileDevice>;

/** Statuses from which `target` is a permitted transition. */
export function statusesAllowedBefore(target: MobileDeviceStatus): MobileDeviceStatus[] {
  return MOBILE_DEVICE_STATUSES.filter((status) =>
    MOBILE_DEVICE_STATUS_TRANSITIONS[status].includes(target),
  );
}

export function isValidMobileDisplayName(value: unknown): value is string {
  return (
    typeof value === 'string' &&
    value.trim() === value &&
    value.length >= 1 &&
    value.length <= MOBILE_DEVICE_DISPLAY_NAME_MAX_LENGTH &&
    !hasControlCharacter(value)
  );
}

const mobileDeviceSchema = new Schema<MobileDevice>(
  {
    userId: { type: Schema.Types.ObjectId, required: true, immutable: true },
    platform: { type: String, enum: MOBILE_PLATFORMS, required: true, immutable: true },
    displayName: {
      type: String,
      default: null,
      trim: true,
      minlength: 1,
      maxlength: MOBILE_DEVICE_DISPLAY_NAME_MAX_LENGTH,
      validate: {
        validator: (value: string | null): boolean => value === null || !hasControlCharacter(value),
        message: 'displayName must not contain control characters',
      },
    },
    status: { type: String, enum: MOBILE_DEVICE_STATUSES, required: true, default: 'ACTIVE' },
    currentCredentialId: { type: Schema.Types.ObjectId, default: null },
    securityGeneration: {
      type: Number,
      required: true,
      default: 1,
      min: 1,
      validate: { validator: Number.isInteger, message: 'securityGeneration must be an integer' },
    },
    revision: {
      type: Number,
      required: true,
      default: 0,
      min: 0,
      validate: { validator: Number.isInteger, message: 'revision must be an integer' },
    },
    createdFromSessionId: { type: Schema.Types.ObjectId, required: true, immutable: true },
    compromisedAt: { type: Date, default: null },
    compromisedBySessionId: { type: Schema.Types.ObjectId, default: null },
    revokedAt: { type: Date, default: null },
    revokedBySessionId: { type: Schema.Types.ObjectId, default: null },
    revokeReason: { type: String, enum: [...MOBILE_RECORDED_REVOKE_REASONS, null], default: null },
  },
  { timestamps: true, collection: 'mobile_devices' },
);

/** Thrown for any write the device guard refuses. */
export class MobileDeviceWriteProtectionError extends MobileWriteProtectionError {
  constructor(message: string) {
    super(message);
    this.name = 'MobileDeviceWriteProtectionError';
  }
}

function refuse(message: string): never {
  throw new MobileDeviceWriteProtectionError(message);
}

function isRecordedReason(value: unknown): boolean {
  return (
    typeof value === 'string' &&
    (MOBILE_RECORDED_REVOKE_REASONS as readonly string[]).includes(value)
  );
}

function isObjectIdOrNull(value: unknown): boolean {
  return value === null || isObjectId(value);
}

/** Exactly `{ revision: 1 }` plus optionally `{ securityGeneration: 1 }`. */
function incIsValid(inc: Record<string, unknown>, securityGeneration: 'REQUIRED' | 'OPTIONAL') {
  const keys = Object.keys(inc);
  if (inc.revision !== 1) return false;
  const allowed = keys.every((key) => key === 'revision' || key === 'securityGeneration');
  if (!allowed) return false;
  if (Object.hasOwn(inc, 'securityGeneration') && inc.securityGeneration !== 1) return false;
  return securityGeneration === 'OPTIONAL' || Object.hasOwn(inc, 'securityGeneration');
}

/**
 * Classifies and constrains a device update to exactly one of:
 * - METADATA: `$set { displayName }` + `$inc { revision: 1 }`, only while ACTIVE.
 * - COMPROMISE: ACTIVE -> COMPROMISED with timestamp, actor session and recorded reason.
 * - REVOCATION: ACTIVE|COMPROMISED -> REVOKED with timestamp, actor session and recorded reason.
 * - ROTATION: `$set { currentCredentialId }` + `$inc { revision: 1, securityGeneration: 1 }`,
 *   only while ACTIVE and conditioned on the previous credential.
 *
 * Every update must be conditioned on `revision` (compare-and-swap).
 */
function guardDeviceUpdate(query: GuardedUpdateQuery): void {
  assertNoUpsertOrImmutableOverride(query, 'Mobile device');
  const filter = query.getFilter();
  if (!Object.hasOwn(filter, 'revision')) {
    refuse('Mobile device updates must be conditioned on the expected revision');
  }
  const { set, inc } = parseSetIncUpdate(query.getUpdate(), 'mobile device');
  const setKeys = Object.keys(set);

  if (hasExactKeys(set, ['displayName'])) {
    if (!incIsValid(inc, 'OPTIONAL') || Object.hasOwn(inc, 'securityGeneration')) {
      refuse('Metadata patches increment only the revision');
    }
    if (set.displayName !== null && !isValidMobileDisplayName(set.displayName)) {
      refuse('Invalid mobile device displayName');
    }
    query.and([{ status: 'ACTIVE' }]);
    return;
  }

  if (hasExactKeys(set, ['currentCredentialId'])) {
    if (!isObjectId(set.currentCredentialId) || !incIsValid(inc, 'REQUIRED')) {
      refuse('Credential rotation requires a new credential and revision/generation increments');
    }
    if (!mongoose.isObjectIdOrHexString(filter.currentCredentialId)) {
      refuse('Credential rotation must be conditioned on the previous credential');
    }
    query.and([{ status: 'ACTIVE' }]);
    return;
  }

  if (setKeys.includes('status')) {
    const target = set.status;
    if (target === 'COMPROMISED') {
      if (
        !hasExactKeys(set, ['status', 'compromisedAt', 'compromisedBySessionId', 'revokeReason']) ||
        !isValidDate(set.compromisedAt) ||
        !isObjectIdOrNull(set.compromisedBySessionId) ||
        !isRecordedReason(set.revokeReason) ||
        !incIsValid(inc, 'OPTIONAL')
      ) {
        refuse('Invalid mobile device compromise transition');
      }
      query.and([{ status: { $in: statusesAllowedBefore('COMPROMISED') }, revokedAt: null }]);
      return;
    }
    if (target === 'REVOKED') {
      if (
        !hasExactKeys(set, ['status', 'revokedAt', 'revokedBySessionId', 'revokeReason']) ||
        !isValidDate(set.revokedAt) ||
        !isObjectIdOrNull(set.revokedBySessionId) ||
        !isRecordedReason(set.revokeReason) ||
        !incIsValid(inc, 'OPTIONAL')
      ) {
        refuse('Invalid mobile device revocation transition');
      }
      query.and([{ status: { $in: statusesAllowedBefore('REVOKED') }, revokedAt: null }]);
      return;
    }
    refuse('Mobile devices are never reactivated and cannot move to this status');
  }

  refuse('Mobile device identity fields are immutable; use an approved transition');
}

mobileDeviceSchema.pre(['updateOne', 'findOneAndUpdate'], function guardSingleDeviceUpdate() {
  guardDeviceUpdate(this);
});
mobileDeviceSchema.pre('updateMany', rejectWrite('Mobile devices cannot be updated in bulk'));
mobileDeviceSchema.pre(
  ['replaceOne', 'findOneAndReplace'],
  rejectWrite('Mobile devices cannot be replaced'),
);
mobileDeviceSchema.pre('bulkWrite', rejectWrite('Mobile devices cannot be bulk-written'));
mobileDeviceSchema.pre('insertMany', rejectWrite('Mobile devices cannot be batch-inserted'));

const rejectDeviceDeletion = rejectWrite(
  'Mobile devices are never deleted; revocation is terminal',
);
mobileDeviceSchema.pre(
  ['deleteOne', 'deleteMany', 'findOneAndDelete'],
  { document: false, query: true },
  rejectDeviceDeletion,
);
mobileDeviceSchema.pre('deleteOne', { document: true, query: false }, rejectDeviceDeletion);

mobileDeviceSchema.pre('save', function guardDeviceSave() {
  if (!this.isNew) {
    refuse('Existing mobile devices cannot be modified through save; use an approved transition');
  }
  if (
    !isObjectId(this.userId) ||
    !(MOBILE_PLATFORMS as readonly string[]).includes(this.platform) ||
    this.status !== 'ACTIVE' ||
    !isObjectId(this.currentCredentialId) ||
    !isPositiveSafeInteger(this.securityGeneration) ||
    this.securityGeneration !== 1 ||
    !isNonNegativeSafeInteger(this.revision) ||
    this.revision !== 0 ||
    !isObjectId(this.createdFromSessionId) ||
    this.compromisedAt !== null ||
    this.compromisedBySessionId !== null ||
    this.revokedAt !== null ||
    this.revokedBySessionId !== null ||
    this.revokeReason !== null ||
    (this.displayName !== null && !isValidMobileDisplayName(this.displayName))
  ) {
    refuse(
      'New mobile devices must be persisted ACTIVE with a credential, generation 1, revision 0 and no revocation or compromise data',
    );
  }
});

mobileDeviceSchema.pre('validate', function validateDeviceInvariants() {
  if (this.status === 'ACTIVE') {
    if (this.compromisedAt || this.revokedAt || this.revokeReason !== null) {
      this.invalidate('status', 'ACTIVE devices cannot carry compromise or revocation data');
    }
  }
  if (this.status === 'COMPROMISED' && (!this.compromisedAt || this.revokeReason === null)) {
    this.invalidate('status', 'COMPROMISED devices require compromisedAt and a reason');
  }
  if (this.status === 'REVOKED' && (!this.revokedAt || this.revokeReason === null)) {
    this.invalidate('status', 'REVOKED devices require revokedAt and a reason');
  }
  if (this.status !== 'REVOKED' && this.revokedAt) {
    this.invalidate('revokedAt', 'Only REVOKED devices carry revokedAt');
  }
});

/** Cursor-paginated listing per user, newest first. */
mobileDeviceSchema.index(
  { userId: 1, createdAt: -1, _id: -1 },
  { name: 'mobile_device_user_created_idx' },
);
mobileDeviceSchema.index({ userId: 1, status: 1 }, { name: 'mobile_device_user_status_idx' });

export const MobileDeviceModel: Model<MobileDevice> =
  (mongoose.models.MobileDevice as Model<MobileDevice> | undefined) ??
  model<MobileDevice>('MobileDevice', mobileDeviceSchema);
