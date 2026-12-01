import mongoose, { type HydratedDocument, type Model, Schema, Types, model } from 'mongoose';
import { DEVICE_KEY_FINGERPRINT_PATTERN } from '../security/device-public-key.js';

/**
 * Ephemeral single-use challenge for `pichu-device-cred-rotate-v1` rotation.
 * Stores only the SHA-256 of the CSPRNG challenge nonce (never the plaintext challenge) plus the
 * authoritative context and canonical SPKI PEM of the proposed new public key.
 * Expired documents are removed by MongoDB TTL; durable history lives in `device_credentials`
 * and `device_revocations`.
 */
export interface DeviceRotationChallenge {
  challengeHash: string;
  deviceId: Types.ObjectId;
  vehicleId: Types.ObjectId;
  actorUserId: Types.ObjectId;
  actorMembershipId: Types.ObjectId;
  previousCredentialId: Types.ObjectId;
  previousFingerprint: string;
  newPublicKey: string;
  newFingerprint: string;
  expiresAt: Date;
  usedAt: Date | null;
  createdAt: Date;
  updatedAt: Date;
}

export type DeviceRotationChallengeDocument = HydratedDocument<DeviceRotationChallenge>;

const rotationChallengeSchema = new Schema<DeviceRotationChallenge>(
  {
    challengeHash: { type: String, required: true, immutable: true, select: false },
    deviceId: { type: Schema.Types.ObjectId, required: true, immutable: true },
    vehicleId: { type: Schema.Types.ObjectId, required: true, immutable: true },
    actorUserId: { type: Schema.Types.ObjectId, required: true, immutable: true },
    actorMembershipId: { type: Schema.Types.ObjectId, required: true, immutable: true },
    previousCredentialId: { type: Schema.Types.ObjectId, required: true, immutable: true },
    previousFingerprint: {
      type: String,
      required: true,
      immutable: true,
      match: DEVICE_KEY_FINGERPRINT_PATTERN,
    },
    newPublicKey: { type: String, required: true, immutable: true, select: false },
    newFingerprint: {
      type: String,
      required: true,
      immutable: true,
      match: DEVICE_KEY_FINGERPRINT_PATTERN,
    },
    expiresAt: { type: Date, required: true, immutable: true },
    usedAt: { type: Date, default: null },
  },
  { timestamps: true, collection: 'device_rotation_challenges' },
);

rotationChallengeSchema.index(
  { challengeHash: 1 },
  { name: 'rotation_challenge_hash_unique', unique: true },
);
rotationChallengeSchema.index({ deviceId: 1 }, { name: 'rotation_challenge_device_idx' });
rotationChallengeSchema.index(
  { expiresAt: 1 },
  { name: 'rotation_challenge_expires_ttl', expireAfterSeconds: 0 },
);

export const DeviceRotationChallengeModel: Model<DeviceRotationChallenge> =
  (mongoose.models.DeviceRotationChallenge as Model<DeviceRotationChallenge> | undefined) ??
  model<DeviceRotationChallenge>('DeviceRotationChallenge', rotationChallengeSchema);
