import { createHash, randomBytes } from 'node:crypto';
import { Types, type ClientSession } from 'mongoose';
import {
  DEVICE_CREDENTIAL_ROTATION_PROTOCOL_VERSION,
  deviceCredentialRotationReceiptSchema,
  type DeviceCredentialRotationChallenge,
  type DeviceCredentialRotationReceipt,
} from '@pichu/contracts';
import type { InternalPrincipal } from '@pichu/internal-auth-adapters/types';
import { runInDeviceTransaction } from '../database/transaction.js';
import { DeviceCredentialModel, isCredentialUsable } from '../models/device-credential.model.js';
import { DeviceRevocationModel } from '../models/device-revocation.model.js';
import { DeviceRotationChallengeModel } from '../models/device-rotation-challenge.model.js';
import { DeviceModel } from '../models/device.model.js';
import {
  buildDeviceCredentialRotationProofMessage,
  CANONICAL_CHALLENGE_NONCE_PATTERN,
  DevicePublicKeyError,
  parseDevicePublicKey,
  verifyDeviceSignature,
  type CanonicalDevicePublicKey,
} from '../security/device-public-key.js';
import {
  DeviceServiceError,
  duplicateKeyIndexName,
  isDuplicateKeyError,
  resolveAttemptNow,
  type DeviceClockOptions,
} from './device-errors.js';
import { invalidateDeviceCapabilityEvidenceInSession } from './device-capability-invalidation.service.js';
import {
  computeCanonicalIdempotencyRequestHash,
  executeIdempotentDeviceMutation,
  type IdempotentMutationResult,
} from './device-idempotency.service.js';
import { generateDeviceKeyId } from './device-registration.service.js';
import {
  revocationActorFromInternalPrincipal,
  revocationActorRecord,
} from './device-revocation.service.js';

export const DEVICE_ROTATION_CHALLENGE_TTL_MS = 5 * 60_000;
const OBJECT_ID_PATTERN = /^[a-f0-9]{24}$/;
const CANONICAL_SIGNATURE_PATTERN = /^[A-Za-z0-9_-]{85}[AQgw]$/;

function hashChallenge(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex');
}

function parseObjectId(
  value: string,
  code: 'DEVICE_NOT_FOUND' | 'INVALID_CHALLENGE' | 'ACTOR_MISMATCH' | 'CREDENTIAL_UNAVAILABLE',
): Types.ObjectId {
  if (!OBJECT_ID_PATTERN.test(value)) {
    throw new DeviceServiceError(code, 'Invalid identifier');
  }
  return new Types.ObjectId(value);
}

function parseSubmittedPublicKey(rawPublicKey: string): CanonicalDevicePublicKey {
  try {
    return parseDevicePublicKey(rawPublicKey);
  } catch (error) {
    if (error instanceof DevicePublicKeyError) {
      throw new DeviceServiceError('INVALID_DEVICE_KEY', 'Invalid device public key');
    }
    throw error;
  }
}

/**
 * Issues a single-use `pichu-device-cred-rotate-v1` challenge bound to an operational `ACTIVE`
 * device, its usable current credential, the proposed new Ed25519 public key, and the canonical
 * OWNER actor/membership context. Never revokes or activates credentials at challenge time.
 */
export async function createDeviceCredentialRotationChallenge(
  input: {
    deviceId: string;
    vehicleId: string;
    actorUserId: string;
    actorMembershipId: string;
    expectedPreviousCredentialId: string;
    newPublicKey: string;
  },
  options: DeviceClockOptions = {},
): Promise<DeviceCredentialRotationChallenge> {
  const deviceId = parseObjectId(input.deviceId, 'DEVICE_NOT_FOUND');
  const vehicleId = parseObjectId(input.vehicleId, 'DEVICE_NOT_FOUND');
  const actorUserId = parseObjectId(input.actorUserId, 'ACTOR_MISMATCH');
  const actorMembershipId = parseObjectId(input.actorMembershipId, 'ACTOR_MISMATCH');
  const expectedPreviousCredentialId = parseObjectId(
    input.expectedPreviousCredentialId,
    'CREDENTIAL_UNAVAILABLE',
  );
  const parsedNewKey = parseSubmittedPublicKey(input.newPublicKey);

  return runInDeviceTransaction(async (session) => {
    const now = resolveAttemptNow(options);
    const device = await DeviceModel.findById(deviceId).session(session);
    if (!device || !device.vehicleId?.equals(vehicleId)) {
      throw new DeviceServiceError('DEVICE_NOT_FOUND', 'Device not found');
    }
    if (device.status === 'REVOKED' || device.revokedAt !== null || device.revocationId !== null) {
      throw new DeviceServiceError('DEVICE_REVOKED', 'Revoked devices cannot rotate credentials');
    }
    if (device.status === 'COMPROMISED' || device.compromisedAt !== null) {
      throw new DeviceServiceError(
        'DEVICE_COMPROMISED',
        'Compromised devices cannot perform normal credential rotation',
      );
    }
    if (device.status !== 'ACTIVE' || !device.linkedByUserId) {
      throw new DeviceServiceError(
        'DEVICE_NOT_ROTATABLE',
        'Only linked ACTIVE devices can rotate credentials',
      );
    }

    const previousCredential = await DeviceCredentialModel.findOne({
      deviceId,
      status: 'ACTIVE',
    }).session(session);
    if (
      !previousCredential ||
      !isCredentialUsable(previousCredential, now) ||
      !previousCredential._id.equals(expectedPreviousCredentialId)
    ) {
      throw new DeviceServiceError(
        'CREDENTIAL_UNAVAILABLE',
        'Current device credential is not usable for rotation',
      );
    }

    if (parsedNewKey.fingerprint === previousCredential.fingerprint) {
      throw new DeviceServiceError(
        'CREDENTIAL_ALREADY_REGISTERED',
        'New public key must differ from the current credential',
      );
    }
    const existingFingerprint = await DeviceCredentialModel.findOne({
      fingerprint: parsedNewKey.fingerprint,
    })
      .select({ _id: 1 })
      .session(session)
      .lean();
    if (existingFingerprint) {
      throw new DeviceServiceError(
        'CREDENTIAL_ALREADY_REGISTERED',
        'Public key is already registered to a device credential',
      );
    }

    // Write barrier on parent Device to serialize concurrent challenge issuances and lifecycle races.
    const barrier = await DeviceModel.updateOne(
      {
        _id: deviceId,
        vehicleId,
        status: 'ACTIVE',
        compromisedAt: null,
        compromisedByUserId: null,
        revokedAt: null,
        revocationId: null,
      },
      { $currentDate: { updatedAt: true } },
      { session, timestamps: false },
    );
    if (barrier.matchedCount !== 1) {
      throw new DeviceServiceError(
        'DEVICE_NOT_ROTATABLE',
        'Device state changed during rotation challenge issuance',
      );
    }

    await DeviceRotationChallengeModel.updateMany(
      { deviceId, usedAt: null },
      { $set: { usedAt: now } },
      { session },
    );

    const challenge = randomBytes(32).toString('base64url');
    const expiresAt = new Date(now.getTime() + DEVICE_ROTATION_CHALLENGE_TTL_MS);
    const [created] = await DeviceRotationChallengeModel.create(
      [
        {
          challengeHash: hashChallenge(challenge),
          deviceId,
          vehicleId,
          actorUserId,
          actorMembershipId,
          previousCredentialId: previousCredential._id,
          previousFingerprint: previousCredential.fingerprint,
          newPublicKey: parsedNewKey.publicKeyPem,
          newFingerprint: parsedNewKey.fingerprint,
          expiresAt,
        },
      ],
      { session },
    );
    const challengeId = String(created!._id);

    return {
      protocol: DEVICE_CREDENTIAL_ROTATION_PROTOCOL_VERSION,
      challengeId,
      deviceId: String(deviceId),
      vehicleId: String(vehicleId),
      actorUserId: String(actorUserId),
      actorMembershipId: String(actorMembershipId),
      previousCredentialId: String(previousCredential._id),
      previousFingerprint: previousCredential.fingerprint,
      newFingerprint: parsedNewKey.fingerprint,
      challenge,
      expiresAt: expiresAt.toISOString(),
    };
  });
}

export interface CompleteCredentialRotationOptions extends DeviceClockOptions {
  /** Test-only fault injection hook invoked inside the transaction after revoking A and before inserting B. */
  readonly afterPreviousRevokedInTransaction?: (session: ClientSession) => Promise<void> | void;
  readonly generateKeyId?: () => string;
}

/**
 * Confirms `pichu-device-cred-rotate-v1` with dual Ed25519 signatures (`continuity-previous-credential`
 * and `possession-new-credential`), consuming the challenge, revoking the previous credential with
 * `CREDENTIAL_ROTATED`, inserting the new `ACTIVE` credential (`expiresAt: null`), and persisting
 * the immutable rotation receipt inside one `snapshot` transaction.
 */
export async function completeDeviceCredentialRotation(
  input: {
    principal: InternalPrincipal;
    deviceId: string;
    vehicleId: string;
    actorUserId: string;
    actorMembershipId: string;
    challengeId: string;
    challenge: string;
    newPublicKey: string;
    previousSignature: string;
    newSignature: string;
  },
  options: CompleteCredentialRotationOptions = {},
): Promise<IdempotentMutationResult<DeviceCredentialRotationReceipt>> {
  const actor = revocationActorFromInternalPrincipal(input.principal, input.actorUserId);
  const deviceId = parseObjectId(input.deviceId, 'DEVICE_NOT_FOUND');
  const vehicleId = parseObjectId(input.vehicleId, 'DEVICE_NOT_FOUND');
  const actorUserId = parseObjectId(input.actorUserId, 'ACTOR_MISMATCH');
  const actorMembershipId = parseObjectId(input.actorMembershipId, 'ACTOR_MISMATCH');
  const challengeId = parseObjectId(input.challengeId, 'INVALID_CHALLENGE');
  if (!CANONICAL_CHALLENGE_NONCE_PATTERN.test(input.challenge)) {
    throw new DeviceServiceError('INVALID_CHALLENGE', 'Invalid rotation challenge nonce');
  }
  if (
    !CANONICAL_SIGNATURE_PATTERN.test(input.previousSignature) ||
    !CANONICAL_SIGNATURE_PATTERN.test(input.newSignature)
  ) {
    throw new DeviceServiceError('INVALID_PROOF', 'Invalid rotation signature format');
  }
  const parsedNewKey = parseSubmittedPublicKey(input.newPublicKey);

  const requestHash = computeCanonicalIdempotencyRequestHash({
    operationId: 'deviceCredentialRotate',
    vehicleId: String(vehicleId),
    deviceId: String(deviceId),
    actorUserId: String(actorUserId),
    actorMembershipId: String(actorMembershipId),
    challengeId: String(challengeId),
    challenge: input.challenge,
    newFingerprint: parsedNewKey.fingerprint,
    previousSignature: input.previousSignature,
    newSignature: input.newSignature,
  });

  for (let attempt = 1; ; attempt += 1) {
    try {
      return await executeIdempotentDeviceMutation(
        {
          principal: input.principal,
          operationId: 'deviceCredentialRotate',
          actorUserId,
          actorMembershipId,
          vehicleId,
          deviceId,
          targetCredentialId: null,
          requestHash,
          receiptSchema: deviceCredentialRotationReceiptSchema,
        },
        async (session, now) => {
          const device = await DeviceModel.findById(deviceId).session(session);
          if (!device || !device.vehicleId?.equals(vehicleId)) {
            throw new DeviceServiceError('DEVICE_NOT_FOUND', 'Device not found');
          }
          if (
            device.status === 'REVOKED' ||
            device.revokedAt !== null ||
            device.revocationId !== null
          ) {
            throw new DeviceServiceError(
              'DEVICE_REVOKED',
              'Revoked devices cannot rotate credentials',
            );
          }
          if (device.status === 'COMPROMISED' || device.compromisedAt !== null) {
            throw new DeviceServiceError(
              'DEVICE_COMPROMISED',
              'Compromised devices cannot perform normal credential rotation',
            );
          }
          if (device.status !== 'ACTIVE' || !device.linkedByUserId) {
            throw new DeviceServiceError(
              'DEVICE_NOT_ROTATABLE',
              'Only linked ACTIVE devices can rotate credentials',
            );
          }

          const challengeDoc = await DeviceRotationChallengeModel.findOne({
            _id: challengeId,
            deviceId,
            vehicleId,
            challengeHash: hashChallenge(input.challenge),
            usedAt: null,
            expiresAt: { $gt: now },
          })
            .select('+newPublicKey')
            .session(session);
          if (!challengeDoc) {
            throw new DeviceServiceError(
              'INVALID_CHALLENGE',
              'Rotation challenge is invalid, expired or already used',
            );
          }
          if (
            !challengeDoc.actorUserId.equals(actorUserId) ||
            !challengeDoc.actorMembershipId.equals(actorMembershipId)
          ) {
            throw new DeviceServiceError('ACTOR_MISMATCH', 'Rotation challenge actor mismatch');
          }
          if (
            challengeDoc.newFingerprint !== parsedNewKey.fingerprint ||
            challengeDoc.newPublicKey !== parsedNewKey.publicKeyPem
          ) {
            throw new DeviceServiceError(
              'INVALID_PROOF',
              'Submitted new public key does not match the rotation challenge',
            );
          }

          const previousCredential = await DeviceCredentialModel.findOne({
            _id: challengeDoc.previousCredentialId,
            deviceId,
          })
            .select('+publicKey')
            .session(session);
          if (
            !previousCredential ||
            !isCredentialUsable(previousCredential, now) ||
            previousCredential.fingerprint !== challengeDoc.previousFingerprint
          ) {
            throw new DeviceServiceError(
              'CREDENTIAL_UNAVAILABLE',
              'Previous credential is expired, revoked or unavailable for rotation',
            );
          }

          const sharedFields = {
            deviceId: String(challengeDoc.deviceId),
            vehicleId: String(challengeDoc.vehicleId),
            actorUserId: String(challengeDoc.actorUserId),
            actorMembershipId: String(challengeDoc.actorMembershipId),
            previousCredentialId: String(challengeDoc.previousCredentialId),
            previousFingerprint: challengeDoc.previousFingerprint,
            newFingerprint: challengeDoc.newFingerprint,
            challengeId: String(challengeDoc._id),
            challenge: input.challenge,
          } as const;

          const continuityMessage = buildDeviceCredentialRotationProofMessage({
            proofRole: 'continuity-previous-credential',
            ...sharedFields,
          });
          const possessionMessage = buildDeviceCredentialRotationProofMessage({
            proofRole: 'possession-new-credential',
            ...sharedFields,
          });

          const previousValid = verifyDeviceSignature(
            previousCredential.publicKey,
            continuityMessage,
            input.previousSignature,
          );
          const newValid = verifyDeviceSignature(
            challengeDoc.newPublicKey,
            possessionMessage,
            input.newSignature,
          );
          if (!previousValid || !newValid) {
            throw new DeviceServiceError('INVALID_PROOF', 'Invalid rotation cryptographic proof');
          }

          const consumed = await DeviceRotationChallengeModel.updateOne(
            { _id: challengeDoc._id, usedAt: null, expiresAt: { $gt: now } },
            { $set: { usedAt: now } },
            { session },
          );
          if (consumed.modifiedCount !== 1) {
            throw new DeviceServiceError(
              'INVALID_CHALLENGE',
              'Rotation challenge already consumed',
            );
          }

          await DeviceRotationChallengeModel.updateMany(
            { deviceId, usedAt: null },
            { $set: { usedAt: now } },
            { session },
          );

          const deviceBarrier = await DeviceModel.updateOne(
            {
              _id: deviceId,
              vehicleId,
              status: 'ACTIVE',
              compromisedAt: null,
              compromisedByUserId: null,
              revokedAt: null,
              revocationId: null,
            },
            { $currentDate: { updatedAt: true } },
            { session, timestamps: false },
          );
          if (deviceBarrier.matchedCount !== 1) {
            throw new DeviceServiceError(
              'DEVICE_NOT_ROTATABLE',
              'Device state changed concurrently during rotation',
            );
          }

          const revocationId = new Types.ObjectId();
          await DeviceRevocationModel.create(
            [
              {
                _id: revocationId,
                targetType: 'CREDENTIAL',
                deviceId,
                credentialId: previousCredential._id,
                fingerprint: previousCredential.fingerprint,
                vehicleId,
                reason: 'CREDENTIAL_ROTATED',
                actor: revocationActorRecord(actor),
                requestId: input.principal.requestId,
                revokedAt: now,
              },
            ],
            { session },
          );

          const prevRevoked = await DeviceCredentialModel.updateOne(
            { _id: previousCredential._id, deviceId, status: 'ACTIVE' },
            { $set: { status: 'REVOKED', revokedAt: now, revocationId } },
            { session },
          );
          if (prevRevoked.modifiedCount !== 1) {
            throw new DeviceServiceError(
              'CREDENTIAL_UNAVAILABLE',
              'Previous credential could not be revoked atomically',
            );
          }

          await invalidateDeviceCapabilityEvidenceInSession(
            { deviceId, reason: 'CREDENTIAL_ROTATED', signingCredentialId: previousCredential._id },
            session,
            now,
          );

          await options.afterPreviousRevokedInTransaction?.(session);

          const keyIdFactory = options.generateKeyId ?? generateDeviceKeyId;
          const newKeyId = keyIdFactory();
          const [newCredential] = await DeviceCredentialModel.create(
            [
              {
                deviceId,
                keyId: newKeyId,
                algorithm: 'Ed25519',
                publicKey: challengeDoc.newPublicKey,
                fingerprint: challengeDoc.newFingerprint,
                status: 'ACTIVE',
                activatedAt: now,
                expiresAt: null,
                revokedAt: null,
                revocationId: null,
              },
            ],
            { session },
          );

          return {
            operation: 'CREDENTIAL_ROTATION',
            deviceId: String(deviceId),
            vehicleId: String(vehicleId),
            previousCredentialId: String(previousCredential._id),
            previousKeyId: previousCredential.keyId,
            previousFingerprint: previousCredential.fingerprint,
            revocationId: String(revocationId),
            revocationReason: 'CREDENTIAL_ROTATED',
            newCredentialId: String(newCredential!._id),
            newKeyId: newCredential!.keyId,
            newFingerprint: newCredential!.fingerprint,
            rotatedAt: now.toISOString(),
          };
        },
        options,
      );
    } catch (error) {
      if (isDuplicateKeyError(error)) {
        const index = duplicateKeyIndexName(error);
        if (index === 'device_credential_key_id_unique' && attempt < 3) {
          continue;
        }
        if (index === 'device_credential_fingerprint_unique') {
          throw new DeviceServiceError(
            'CREDENTIAL_ALREADY_REGISTERED',
            'Public key is already registered to a device credential',
          );
        }
      }
      throw error;
    }
  }
}
