import mongoose, { type HydratedDocument, type Model, Schema, Types, model } from 'mongoose';
import { DEVICE_KEY_FINGERPRINT_PATTERN } from '../security/device-public-key.js';

/**
 * Ephemeral single-use challenge for `pichu-device-capabilities-v1` attestation.
 * Stores only the SHA-256 of the CSPRNG challenge nonce (never the plaintext) plus the
 * authoritative context the device must sign, including the server-assigned `manifestSequence`.
 * Expired documents are removed by MongoDB TTL; durable evidence lives in
 * `device_capability_manifests`.
 */
export interface DeviceCapabilityChallenge {
  challengeHash: string;
  deviceId: Types.ObjectId;
  vehicleId: Types.ObjectId;
  actorUserId: Types.ObjectId;
  actorMembershipId: Types.ObjectId;
  credentialId: Types.ObjectId;
  credentialFingerprint: string;
  manifestSequence: number;
  expiresAt: Date;
  usedAt: Date | null;
  createdAt: Date;
  updatedAt: Date;
}

export type DeviceCapabilityChallengeDocument = HydratedDocument<DeviceCapabilityChallenge>;

const capabilityChallengeSchema = new Schema<DeviceCapabilityChallenge>(
  {
    challengeHash: { type: String, required: true, immutable: true, select: false },
    deviceId: { type: Schema.Types.ObjectId, required: true, immutable: true },
    vehicleId: { type: Schema.Types.ObjectId, required: true, immutable: true },
    actorUserId: { type: Schema.Types.ObjectId, required: true, immutable: true },
    actorMembershipId: { type: Schema.Types.ObjectId, required: true, immutable: true },
    credentialId: { type: Schema.Types.ObjectId, required: true, immutable: true },
    credentialFingerprint: {
      type: String,
      required: true,
      immutable: true,
      match: DEVICE_KEY_FINGERPRINT_PATTERN,
    },
    manifestSequence: {
      type: Number,
      required: true,
      immutable: true,
      min: 1,
      max: Number.MAX_SAFE_INTEGER,
      validate: { validator: Number.isSafeInteger, message: 'manifestSequence must be an integer' },
    },
    expiresAt: { type: Date, required: true, immutable: true },
    usedAt: { type: Date, default: null },
  },
  { timestamps: true, collection: 'device_capability_challenges' },
);

capabilityChallengeSchema.index(
  { challengeHash: 1 },
  { name: 'capability_challenge_hash_unique', unique: true },
);
capabilityChallengeSchema.index({ deviceId: 1 }, { name: 'capability_challenge_device_idx' });
capabilityChallengeSchema.index(
  { expiresAt: 1 },
  { name: 'capability_challenge_expires_ttl', expireAfterSeconds: 0 },
);

export const DeviceCapabilityChallengeModel: Model<DeviceCapabilityChallenge> =
  (mongoose.models.DeviceCapabilityChallenge as Model<DeviceCapabilityChallenge> | undefined) ??
  model<DeviceCapabilityChallenge>('DeviceCapabilityChallenge', capabilityChallengeSchema);
