import mongoose, { type HydratedDocument, type Model, Schema, Types, model } from 'mongoose';
import {
  DEVICE_CAPABILITY_INVALIDATION_REASONS,
  DEVICE_CAPABILITY_LIMITS,
  deviceCapabilityFirmwareVersionSchema,
  deviceCapabilityListSchema,
  type DeviceCapabilityDeclaration,
  type DeviceCapabilityInvalidationReason,
} from '@pichu/contracts';
import { DEVICE_KEY_FINGERPRINT_PATTERN } from '../security/device-public-key.js';

export const DEVICE_CAPABILITY_MANIFEST_STATUSES = [
  'CURRENT',
  'SUPERSEDED',
  'INVALIDATED',
] as const;
export type DeviceCapabilityManifestStatus = (typeof DEVICE_CAPABILITY_MANIFEST_STATUSES)[number];

const SIGNED_MESSAGE_HASH_PATTERN = /^sha256:[0-9a-f]{64}$/;

/**
 * Durable, historical record of a verified `pichu-device-capabilities-v1` manifest. The signed
 * content is immutable; only `CURRENT -> SUPERSEDED | INVALIDATED` transitions are allowed, and
 * both are terminal. At most one `CURRENT` manifest exists per device and `manifestSequence` is
 * unique per device across every status, so sequences are never reused after invalidation.
 * Never stores the plaintext challenge, the signature or any private key; `expiresAt` is logical
 * evidence validity, not a TTL.
 */
export interface DeviceCapabilityManifestRecord {
  deviceId: Types.ObjectId;
  vehicleId: Types.ObjectId;
  credentialId: Types.ObjectId;
  credentialFingerprint: string;
  challengeId: Types.ObjectId;
  actorUserId: Types.ObjectId;
  actorMembershipId: Types.ObjectId;
  manifestSequence: number;
  protocolVersion: number;
  firmwareVersion: string;
  capabilities: DeviceCapabilityDeclaration[];
  signedMessageHash: string;
  verifiedAt: Date;
  expiresAt: Date;
  status: DeviceCapabilityManifestStatus;
  supersededAt: Date | null;
  supersededByManifestId: Types.ObjectId | null;
  invalidatedAt: Date | null;
  invalidationReason: DeviceCapabilityInvalidationReason | null;
  createdAt: Date;
  updatedAt: Date;
}

export type DeviceCapabilityManifestDocument = HydratedDocument<DeviceCapabilityManifestRecord>;

const safeIntegerValidator = {
  validator: Number.isSafeInteger,
  message: 'Value must be an integer',
};

const capabilityManifestSchema = new Schema<DeviceCapabilityManifestRecord>(
  {
    deviceId: { type: Schema.Types.ObjectId, required: true, immutable: true },
    vehicleId: { type: Schema.Types.ObjectId, required: true, immutable: true },
    credentialId: { type: Schema.Types.ObjectId, required: true, immutable: true },
    credentialFingerprint: {
      type: String,
      required: true,
      immutable: true,
      match: DEVICE_KEY_FINGERPRINT_PATTERN,
    },
    challengeId: { type: Schema.Types.ObjectId, required: true, immutable: true },
    actorUserId: { type: Schema.Types.ObjectId, required: true, immutable: true },
    actorMembershipId: { type: Schema.Types.ObjectId, required: true, immutable: true },
    manifestSequence: {
      type: Number,
      required: true,
      immutable: true,
      min: 1,
      max: Number.MAX_SAFE_INTEGER,
      validate: safeIntegerValidator,
    },
    protocolVersion: {
      type: Number,
      required: true,
      immutable: true,
      min: 1,
      max: DEVICE_CAPABILITY_LIMITS.version,
      validate: safeIntegerValidator,
    },
    firmwareVersion: { type: String, required: true, immutable: true },
    capabilities: { type: Schema.Types.Mixed, required: true, immutable: true },
    signedMessageHash: {
      type: String,
      required: true,
      immutable: true,
      match: SIGNED_MESSAGE_HASH_PATTERN,
    },
    verifiedAt: { type: Date, required: true, immutable: true },
    expiresAt: { type: Date, required: true, immutable: true },
    status: { type: String, enum: DEVICE_CAPABILITY_MANIFEST_STATUSES, required: true },
    supersededAt: { type: Date, default: null },
    supersededByManifestId: { type: Schema.Types.ObjectId, default: null },
    invalidatedAt: { type: Date, default: null },
    invalidationReason: {
      type: String,
      enum: [...DEVICE_CAPABILITY_INVALIDATION_REASONS, null],
      default: null,
    },
  },
  { timestamps: true, collection: 'device_capability_manifests', minimize: false },
);

export class DeviceCapabilityManifestWriteProtectionError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'DeviceCapabilityManifestWriteProtectionError';
  }
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isValidDate(value: unknown): value is Date {
  return value instanceof Date && !Number.isNaN(value.getTime());
}

const SUPERSEDE_PATHS = ['status', 'supersededAt', 'supersededByManifestId'] as const;
const INVALIDATE_PATHS = ['status', 'invalidatedAt', 'invalidationReason'] as const;

type ManifestUpdateKind = 'NEUTRAL' | 'SUPERSEDE' | 'INVALIDATE';

function exactSet(
  update: Record<string, unknown>,
  paths: readonly string[],
): Record<string, unknown> | null {
  if (Object.keys(update).some((key) => key !== '$set')) return null;
  const set = update.$set;
  if (!isPlainObject(set)) return null;
  const keys = Object.keys(set).filter((key) => key !== 'updatedAt');
  return keys.length === paths.length && paths.every((path) => Object.hasOwn(set, path))
    ? set
    : null;
}

function touchedPaths(update: Record<string, unknown>): string[] {
  const paths: string[] = [];
  for (const [key, value] of Object.entries(update)) {
    if (!key.startsWith('$')) {
      paths.push(key);
      continue;
    }
    if (!isPlainObject(value)) {
      throw new DeviceCapabilityManifestWriteProtectionError(
        'Unsupported capability manifest update operator shape',
      );
    }
    for (const [path, operand] of Object.entries(value)) {
      paths.push(path);
      if (key === '$rename' && typeof operand === 'string') paths.push(operand);
    }
  }
  return paths;
}

function classifyManifestUpdate(update: unknown): ManifestUpdateKind {
  if (Array.isArray(update)) {
    throw new DeviceCapabilityManifestWriteProtectionError(
      'Update pipelines are not allowed on capability manifests',
    );
  }
  if (!isPlainObject(update)) return 'NEUTRAL';
  if (touchedPaths(update).every((path) => path === 'updatedAt')) return 'NEUTRAL';
  const supersede = exactSet(update, SUPERSEDE_PATHS);
  if (
    supersede?.status === 'SUPERSEDED' &&
    isValidDate(supersede.supersededAt) &&
    mongoose.isObjectIdOrHexString(supersede.supersededByManifestId)
  ) {
    return 'SUPERSEDE';
  }
  const invalidate = exactSet(update, INVALIDATE_PATHS);
  if (
    invalidate?.status === 'INVALIDATED' &&
    isValidDate(invalidate.invalidatedAt) &&
    (DEVICE_CAPABILITY_INVALIDATION_REASONS as readonly unknown[]).includes(
      invalidate.invalidationReason,
    )
  ) {
    return 'INVALIDATE';
  }
  throw new DeviceCapabilityManifestWriteProtectionError(
    'Capability manifest signed content is immutable; only CURRENT -> SUPERSEDED | INVALIDATED transitions are allowed',
  );
}

interface GuardedManifestUpdateQuery {
  getOptions(): { upsert?: unknown };
  mongooseOptions(): { overwriteImmutable?: unknown };
  getUpdate(): unknown;
  and(conditions: Record<string, unknown>[]): unknown;
}

/**
 * Application-level write guard (ODM only; raw driver writes and administrators bypass it):
 *
 * - Inserts via `save()`/`create()` must be valid `CURRENT` manifests without transition fields.
 * - Existing manifests cannot be modified through `save()`.
 * - Updates are restricted to the terminal transitions `CURRENT -> SUPERSEDED` (single document)
 *   and `CURRENT -> INVALIDATED` (single or multi document), always conditioned on
 *   `{ status: 'CURRENT' }` so replays never rewrite an earlier terminal audit.
 * - Deletions, replacements, pipelines, upserts, `overwriteImmutable`, `bulkWrite` and
 *   `insertMany` are rejected to preserve history.
 */
function guardManifestUpdate(query: GuardedManifestUpdateQuery, singleDocument: boolean): void {
  if (query.getOptions().upsert) {
    throw new DeviceCapabilityManifestWriteProtectionError(
      'Capability manifest upserts are not allowed',
    );
  }
  if (query.mongooseOptions().overwriteImmutable) {
    throw new DeviceCapabilityManifestWriteProtectionError(
      'Capability manifest immutable paths cannot be overwritten',
    );
  }
  const kind = classifyManifestUpdate(query.getUpdate());
  if (kind === 'NEUTRAL') return;
  if (kind === 'SUPERSEDE' && !singleDocument) {
    throw new DeviceCapabilityManifestWriteProtectionError(
      'Capability manifest supersession applies to a single document',
    );
  }
  query.and([{ status: 'CURRENT' }]);
}

capabilityManifestSchema.pre(['updateOne', 'findOneAndUpdate'], function guardSingleUpdate() {
  guardManifestUpdate(this, true);
});
capabilityManifestSchema.pre('updateMany', function guardUpdateMany() {
  guardManifestUpdate(this, false);
});

function rejectManifestWrite(): never {
  throw new DeviceCapabilityManifestWriteProtectionError(
    'Capability manifests cannot be replaced, bulk-written or batch-inserted',
  );
}

capabilityManifestSchema.pre(['replaceOne', 'findOneAndReplace'], rejectManifestWrite);
capabilityManifestSchema.pre('bulkWrite', rejectManifestWrite);
capabilityManifestSchema.pre('insertMany', rejectManifestWrite);

function rejectManifestDeletion(): never {
  throw new DeviceCapabilityManifestWriteProtectionError(
    'Capability manifests are historical evidence and are never deleted',
  );
}

capabilityManifestSchema.pre(
  ['deleteOne', 'deleteMany', 'findOneAndDelete'],
  { document: false, query: true },
  rejectManifestDeletion,
);
capabilityManifestSchema.pre(
  ['deleteOne', 'updateOne'],
  { document: true, query: false },
  function rejectDocumentWrite() {
    throw new DeviceCapabilityManifestWriteProtectionError(
      'Capability manifest documents cannot be modified or deleted directly',
    );
  },
);

capabilityManifestSchema.pre('save', function guardManifestSave() {
  if (!this.isNew) {
    throw new DeviceCapabilityManifestWriteProtectionError(
      'Existing capability manifests cannot be modified through save',
    );
  }
  const capabilities = deviceCapabilityListSchema.safeParse(this.capabilities);
  if (
    !capabilities.success ||
    !this.deviceId ||
    !this.vehicleId ||
    !this.credentialId ||
    !DEVICE_KEY_FINGERPRINT_PATTERN.test(this.credentialFingerprint ?? '') ||
    !this.challengeId ||
    !this.actorUserId ||
    !this.actorMembershipId ||
    !Number.isSafeInteger(this.manifestSequence) ||
    this.manifestSequence < 1 ||
    !Number.isSafeInteger(this.protocolVersion) ||
    this.protocolVersion < 1 ||
    this.protocolVersion > DEVICE_CAPABILITY_LIMITS.version ||
    !deviceCapabilityFirmwareVersionSchema.safeParse(this.firmwareVersion).success ||
    !SIGNED_MESSAGE_HASH_PATTERN.test(this.signedMessageHash ?? '') ||
    !isValidDate(this.verifiedAt) ||
    !isValidDate(this.expiresAt) ||
    this.expiresAt.getTime() <= this.verifiedAt.getTime() ||
    this.status !== 'CURRENT' ||
    this.supersededAt !== null ||
    this.supersededByManifestId !== null ||
    this.invalidatedAt !== null ||
    this.invalidationReason !== null
  ) {
    throw new DeviceCapabilityManifestWriteProtectionError(
      'New capability manifests must be valid CURRENT records without transition fields',
    );
  }
  this.capabilities = capabilities.data;
});

/** At most one CURRENT manifest per device; replacement supersedes before inserting. */
capabilityManifestSchema.index(
  { deviceId: 1 },
  {
    name: 'capability_manifest_current_device_unique',
    unique: true,
    partialFilterExpression: { status: 'CURRENT' },
  },
);
/** Sequence is unique per device across all statuses and therefore never reused. */
capabilityManifestSchema.index(
  { deviceId: 1, manifestSequence: 1 },
  { name: 'capability_manifest_device_sequence_unique', unique: true },
);
/** A capability challenge can back at most one manifest. */
capabilityManifestSchema.index(
  { challengeId: 1 },
  { name: 'capability_manifest_challenge_unique', unique: true },
);

export const DeviceCapabilityManifestModel: Model<DeviceCapabilityManifestRecord> =
  (mongoose.models.DeviceCapabilityManifest as Model<DeviceCapabilityManifestRecord> | undefined) ??
  model<DeviceCapabilityManifestRecord>('DeviceCapabilityManifest', capabilityManifestSchema);
