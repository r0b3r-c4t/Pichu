import mongoose, { type HydratedDocument, type Model, Schema, Types, model } from 'mongoose';
import { DEVICE_KEY_FINGERPRINT_PATTERN } from '../security/device-public-key.js';

export const DEVICE_CREDENTIAL_STATUSES = ['ACTIVE', 'REVOKED'] as const;
export type DeviceCredentialStatus = (typeof DEVICE_CREDENTIAL_STATUSES)[number];
export const DEVICE_KEY_ID_PATTERN = /^dk_[A-Za-z0-9_-]{22}$/;

/**
 * Sole source of truth for an ESP32 cryptographic identity. Stores only the canonical public key;
 * the private key is generated and kept on the device. An ACTIVE credential whose `expiresAt` has
 * elapsed authorizes nothing. Once REVOKED, a credential is permanently blocked and preserved for
 * history and global uniqueness (`fingerprint` and `keyId`).
 */
export interface DeviceCredential {
  deviceId: Types.ObjectId;
  keyId: string;
  algorithm: 'Ed25519';
  publicKey: string;
  fingerprint: string;
  status: DeviceCredentialStatus;
  activatedAt: Date;
  expiresAt: Date | null;
  revokedAt: Date | null;
  revocationId: Types.ObjectId | null;
  createdAt: Date;
  updatedAt: Date;
}

export type DeviceCredentialDocument = HydratedDocument<DeviceCredential>;

const deviceCredentialSchema = new Schema<DeviceCredential>(
  {
    deviceId: { type: Schema.Types.ObjectId, required: true, immutable: true },
    keyId: {
      type: String,
      required: true,
      immutable: true,
      match: DEVICE_KEY_ID_PATTERN,
    },
    algorithm: { type: String, enum: ['Ed25519'], required: true, immutable: true },
    publicKey: { type: String, required: true, immutable: true, select: false },
    fingerprint: {
      type: String,
      required: true,
      immutable: true,
      match: DEVICE_KEY_FINGERPRINT_PATTERN,
    },
    status: { type: String, enum: DEVICE_CREDENTIAL_STATUSES, required: true },
    activatedAt: { type: Date, required: true, immutable: true },
    expiresAt: { type: Date, default: null, immutable: true },
    revokedAt: { type: Date, default: null },
    revocationId: { type: Schema.Types.ObjectId, default: null },
  },
  { timestamps: true, collection: 'device_credentials' },
);

const PROTECTED_CREDENTIAL_PATHS = [
  '_id',
  'deviceId',
  'keyId',
  'algorithm',
  'publicKey',
  'fingerprint',
  'status',
  'activatedAt',
  'expiresAt',
  'revokedAt',
  'revocationId',
] as const;

const CREDENTIAL_REVOCATION_TRANSITION_PATHS = ['status', 'revokedAt', 'revocationId'] as const;

export class DeviceCredentialWriteProtectionError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'DeviceCredentialWriteProtectionError';
  }
}

function touchesPath(path: string, root: string): boolean {
  return path === root || path.startsWith(`${root}.`);
}

function isProtectedCredentialPath(path: string): boolean {
  return PROTECTED_CREDENTIAL_PATHS.some((root) => touchesPath(path, root));
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isValidDate(value: unknown): value is Date {
  return value instanceof Date && !Number.isNaN(value.getTime());
}

function updatePaths(update: Record<string, unknown>): string[] {
  const paths: string[] = [];
  for (const [key, value] of Object.entries(update)) {
    if (!key.startsWith('$')) {
      paths.push(key);
      continue;
    }
    if (!isPlainObject(value)) {
      throw new DeviceCredentialWriteProtectionError(
        'Unsupported device credential update operator shape',
      );
    }
    for (const [path, operand] of Object.entries(value)) {
      paths.push(path);
      if (key === '$rename') {
        if (typeof operand !== 'string') {
          throw new DeviceCredentialWriteProtectionError(
            'Unsupported device credential $rename target',
          );
        }
        paths.push(operand);
      }
    }
  }
  return paths;
}

function exactRevocationSet(update: Record<string, unknown>): Record<string, unknown> | null {
  if (Object.keys(update).some((key) => key !== '$set')) return null;
  const set = update.$set;
  if (!isPlainObject(set)) return null;
  const keys = Object.keys(set).filter((key) => key !== 'updatedAt');
  return keys.length === CREDENTIAL_REVOCATION_TRANSITION_PATHS.length &&
    CREDENTIAL_REVOCATION_TRANSITION_PATHS.every((path) => Object.hasOwn(set, path))
    ? set
    : null;
}

type CredentialUpdateKind = 'NEUTRAL' | 'REVOCATION';

function classifyCredentialUpdate(update: unknown): CredentialUpdateKind {
  if (Array.isArray(update)) {
    throw new DeviceCredentialWriteProtectionError(
      'Update pipelines are not allowed on device credentials',
    );
  }
  if (!isPlainObject(update)) return 'NEUTRAL';
  const paths = updatePaths(update);
  if (!paths.some(isProtectedCredentialPath)) {
    return 'NEUTRAL';
  }
  const revocation = exactRevocationSet(update);
  if (
    revocation?.status === 'REVOKED' &&
    isValidDate(revocation.revokedAt) &&
    mongoose.isObjectIdOrHexString(revocation.revocationId)
  ) {
    return 'REVOCATION';
  }
  throw new DeviceCredentialWriteProtectionError(
    'Device credential cryptographic identity and association are immutable; status changes only through atomic revocation',
  );
}

deviceCredentialSchema.post('init', function rememberPersistedStatus() {
  this.$locals.persistedStatus = this.status;
});
deviceCredentialSchema.post('save', function rememberSavedStatus() {
  this.$locals.persistedStatus = this.status;
});

/**
 * Application-level write guard on DeviceCredential:
 *
 * - Inserts (`isNew` via `save()`/`create()`) must be valid ACTIVE Ed25519 credentials without
 *   revocation fields, checked even when `validateBeforeSave: false`.
 * - Existing credentials cannot be modified through `save()`.
 * - Updates touching protected paths are restricted to a single-document atomic revocation
 *   (`$set: { status: 'REVOKED', revokedAt, revocationId }`) conditioned on `{ status: 'ACTIVE',
 *   revokedAt: null, revocationId: null }`. Multi-document updates (`updateMany`) cannot touch
 *   protected paths so two credentials can never be assigned a shared `revocationId`.
 * - Deletions, replacements, pipelines, upserts, `overwriteImmutable`, `bulkWrite`, and
 *   `insertMany` are rejected outright to preserve history and global key/fingerprint uniqueness.
 *
 * Mongoose limit: this guard applies at the ODM layer only and does not prevent writes issued
 * directly through the raw MongoDB driver, database administrators, or calls that explicitly
 * bypass Mongoose hooks.
 */
interface GuardedCredentialUpdateQuery {
  getOptions(): { upsert?: unknown };
  mongooseOptions(): { overwriteImmutable?: unknown };
  getUpdate(): unknown;
  and(conditions: Record<string, unknown>[]): unknown;
}

function guardCredentialUpdate(query: GuardedCredentialUpdateQuery, singleDocument: boolean): void {
  if (query.getOptions().upsert) {
    throw new DeviceCredentialWriteProtectionError('Device credential upserts are not allowed');
  }
  if (query.mongooseOptions().overwriteImmutable) {
    throw new DeviceCredentialWriteProtectionError(
      'Device credential immutable paths cannot be overwritten',
    );
  }
  const kind = classifyCredentialUpdate(query.getUpdate());
  if (kind === 'NEUTRAL') return;
  if (!singleDocument) {
    throw new DeviceCredentialWriteProtectionError(
      'Device credential revocations apply to a single document',
    );
  }
  query.and([{ status: 'ACTIVE', revokedAt: null, revocationId: null }]);
}

deviceCredentialSchema.pre(
  ['updateOne', 'findOneAndUpdate'],
  function guardSingleCredentialUpdate() {
    guardCredentialUpdate(this, true);
  },
);
deviceCredentialSchema.pre('updateMany', function guardCredentialUpdateMany() {
  guardCredentialUpdate(this, false);
});

function rejectCredentialWrite(): never {
  throw new DeviceCredentialWriteProtectionError(
    'Device credentials cannot be replaced, bulk-written or batch-inserted without guards',
  );
}

deviceCredentialSchema.pre(['replaceOne', 'findOneAndReplace'], rejectCredentialWrite);
deviceCredentialSchema.pre('bulkWrite', rejectCredentialWrite);
deviceCredentialSchema.pre('insertMany', rejectCredentialWrite);

function rejectCredentialDeletion(): never {
  throw new DeviceCredentialWriteProtectionError(
    'Device credentials are never deleted; revocation is terminal',
  );
}

deviceCredentialSchema.pre(
  ['deleteOne', 'deleteMany', 'findOneAndDelete'],
  { document: false, query: true },
  rejectCredentialDeletion,
);
deviceCredentialSchema.pre('deleteOne', { document: true, query: false }, rejectCredentialDeletion);

deviceCredentialSchema.pre('save', function guardCredentialSave() {
  if (this.isNew) {
    if (
      !this.deviceId ||
      !DEVICE_KEY_ID_PATTERN.test(this.keyId ?? '') ||
      this.algorithm !== 'Ed25519' ||
      typeof this.publicKey !== 'string' ||
      this.publicKey.length === 0 ||
      !DEVICE_KEY_FINGERPRINT_PATTERN.test(this.fingerprint ?? '') ||
      this.status !== 'ACTIVE' ||
      !isValidDate(this.activatedAt) ||
      (this.expiresAt !== null &&
        (!isValidDate(this.expiresAt) || this.expiresAt.getTime() <= this.activatedAt.getTime())) ||
      this.revokedAt !== null ||
      this.revocationId !== null
    ) {
      throw new DeviceCredentialWriteProtectionError(
        'New device credentials must be persisted as valid ACTIVE Ed25519 records without revocation fields',
      );
    }
    return;
  }

  if (this.$locals.persistedStatus === 'REVOKED') {
    throw new DeviceCredentialWriteProtectionError('REVOKED credentials are terminal');
  }
  throw new DeviceCredentialWriteProtectionError(
    'Existing device credentials cannot be modified through save; use the atomic revocation transition',
  );
});

deviceCredentialSchema.pre('validate', function validateCredentialInvariants() {
  if (
    !this.isNew &&
    this.$locals.persistedStatus === 'REVOKED' &&
    (['status', 'revokedAt', 'revocationId'] as const).some((path) => this.isModified(path))
  ) {
    this.invalidate('status', 'REVOKED credentials are terminal');
  }
  if (this.status === 'ACTIVE' && (this.revokedAt !== null || this.revocationId !== null)) {
    this.invalidate('status', 'ACTIVE credentials cannot carry revocation fields');
  }
  if (this.status === 'REVOKED' && (!this.revokedAt || !this.revocationId)) {
    this.invalidate('status', 'REVOKED credentials require revokedAt and revocationId');
  }
  if (this.expiresAt && this.activatedAt && this.expiresAt <= this.activatedAt) {
    this.invalidate('expiresAt', 'expiresAt must be after activatedAt');
  }
});

/** Global, including REVOKED credentials: a key can never be reused by another device. */
deviceCredentialSchema.index(
  { fingerprint: 1 },
  { name: 'device_credential_fingerprint_unique', unique: true },
);
deviceCredentialSchema.index(
  { keyId: 1 },
  { name: 'device_credential_key_id_unique', unique: true },
);
deviceCredentialSchema.index(
  { deviceId: 1 },
  {
    name: 'device_credential_active_device_unique',
    unique: true,
    partialFilterExpression: { status: 'ACTIVE' },
  },
);
/** Prevents two credentials from ever sharing the same revocation event reference. */
deviceCredentialSchema.index(
  { revocationId: 1 },
  {
    name: 'device_credential_revocation_id_unique',
    unique: true,
    partialFilterExpression: { revocationId: { $type: 'objectId' } },
  },
);
deviceCredentialSchema.index(
  { deviceId: 1, status: 1 },
  { name: 'device_credential_device_status_idx' },
);

/** ACTIVE, consistent (no revocation fields), already activated and not expired. */
export function isCredentialUsable(
  credential: Pick<
    DeviceCredential,
    'status' | 'expiresAt' | 'activatedAt' | 'revokedAt' | 'revocationId'
  >,
  now: Date,
): boolean {
  return (
    credential.status === 'ACTIVE' &&
    credential.revokedAt == null &&
    credential.revocationId == null &&
    credential.activatedAt instanceof Date &&
    credential.activatedAt.getTime() <= now.getTime() &&
    (credential.expiresAt == null || credential.expiresAt.getTime() > now.getTime())
  );
}

export const DeviceCredentialModel: Model<DeviceCredential> =
  (mongoose.models.DeviceCredential as Model<DeviceCredential> | undefined) ??
  model<DeviceCredential>('DeviceCredential', deviceCredentialSchema);
