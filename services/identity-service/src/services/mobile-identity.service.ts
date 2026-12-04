import { Types, type ClientSession } from 'mongoose';
import {
  MOBILE_REGISTER_PROTOCOL_VERSION,
  MOBILE_REVOKE_REASONS,
  MOBILE_ROTATE_PROTOCOL_VERSION,
  mobileDeviceDetailSchema,
  mobileDeviceResponseSchema,
  type InternalEnvironment,
  type InternalMobileUsableCredentialResponse,
  type MobileDeviceDetail,
  type MobileDeviceListQuery,
  type MobileDeviceListResponse,
  type MobileDevicePatchRequest,
  type MobileDeviceResponse,
  type MobileRegistrationChallengeRequest,
  type MobileRegistrationChallengeResponse,
  type MobileRegistrationConfirmRequest,
  type MobileRevokeReason,
  type MobileRotationChallengeRequest,
  type MobileRotationChallengeResponse,
  type MobileRotationConfirmRequest,
  type MobileSecurityEventListQuery,
  type MobileSecurityEventListResponse,
} from '@pichu/contracts';
import { runInIdentityTransaction } from '../database/mobile-transaction.js';
import { MobileCredentialChallengeModel } from '../models/mobile-credential-challenge.model.js';
import { MobileCredentialEventModel } from '../models/mobile-credential-event.model.js';
import { MobileCredentialModel } from '../models/mobile-credential.model.js';
import { MobileDeviceModel } from '../models/mobile-device.model.js';
import {
  MOBILE_IDEMPOTENCY_TTL_MS,
  MobileIdempotencyRecordModel,
  type MobileIdempotencyOperation,
} from '../models/mobile-idempotency.model.js';
import { UserModel } from '../models/user.model.js';
import {
  buildMobileRegisterMessage,
  buildMobileRotateMessage,
  generateChallengeNonce,
  generateMobileKeyId,
  hashChallenge,
  parseMobilePublicKey,
  verifyMobileSignature,
} from '../security/mobile-crypto.js';
import { verifyPassword as defaultVerifyPassword } from '../security/password.js';
import { acquireUserMobileBarrier } from './mobile-barrier.js';
import {
  MobileIdentityError,
  duplicateKeyIndexName,
  isDuplicateKeyError,
} from './mobile-errors.js';
import {
  CHALLENGE_TTL_MS,
  MAX_NON_TERMINAL_DEVICES,
  MAX_PENDING_CHALLENGES,
  hashMobileRequest,
} from './mobile-idempotency.js';
import {
  appendMobileEvent,
  decodeCursor,
  encodeCursor,
  invalidatePendingChallenges,
  keysetFilter,
  revokeActiveCredential,
  toCurrent,
  toDetail,
  toSecurityEvent,
  toSummary,
  type CredentialRecord,
  type DeviceRecord,
  type EventRecord,
} from './mobile-records.js';
import type { SessionService } from './session.service.js';

export {
  CHALLENGE_TTL_MS,
  IDEMPOTENCY_TTL_MS,
  MAX_NON_TERMINAL_DEVICES,
  MAX_PENDING_CHALLENGES,
} from './mobile-idempotency.js';
export { revokeAllMobileIdentitiesForAccountRecovery } from './mobile-recovery.js';

/** Authenticated caller. Derived from the verified access token, never from client input. */
export interface MobileActor {
  readonly userId: string;
  readonly sessionId: string;
}

export interface MobileIdentityServiceDependencies {
  readonly sessionService: Pick<SessionService, 'isSessionActive' | 'claimActiveSession'>;
  /** Scopes idempotency records, matching the internal-auth environment of the deployment. */
  readonly environment: InternalEnvironment;
  readonly now?: () => Date;
  readonly verifyPassword?: (hash: string, password: string) => Promise<boolean>;
}

interface StepUp {
  readonly accountSecurityGeneration: number;
  readonly verifiedAt: Date;
}

interface IdempotentCall {
  readonly actor: Types.ObjectId;
  readonly key: string;
  readonly operationId: MobileIdempotencyOperation;
  readonly requestHash: string;
}

const NON_TERMINAL_STATUSES = ['ACTIVE', 'COMPROMISED'] as const;

function oid(value: string): Types.ObjectId {
  return new Types.ObjectId(value);
}

function assertDeviceActive(device: DeviceRecord): void {
  if (device.status === 'ACTIVE') return;
  if (device.status === 'COMPROMISED') {
    throw new MobileIdentityError('MOBILE_DEVICE_COMPROMISED', 'Mobile device is compromised');
  }
  throw new MobileIdentityError('MOBILE_DEVICE_REVOKED', 'Mobile device is revoked');
}

function inconsistentState(): Error {
  return new Error('Mobile device state is inconsistent');
}

export class MobileIdentityService {
  private readonly now: () => Date;
  private readonly verifyPassword: (hash: string, password: string) => Promise<boolean>;

  constructor(private readonly dependencies: MobileIdentityServiceDependencies) {
    this.now = dependencies.now ?? (() => new Date());
    this.verifyPassword = dependencies.verifyPassword ?? defaultVerifyPassword;
  }

  /* ---------------------------------------------------------------------------------------- */
  /* Registration                                                                              */
  /* ---------------------------------------------------------------------------------------- */

  async createRegistrationChallenge(
    actor: MobileActor,
    input: MobileRegistrationChallengeRequest,
  ): Promise<MobileRegistrationChallengeResponse> {
    const userId = oid(actor.userId);
    const sessionId = oid(actor.sessionId);
    const proposedKey = parseMobilePublicKey(input.publicKey);
    const stepUp = await this.verifyStepUp(userId, input.currentPassword);

    return runInIdentityTransaction(async (session) => {
      await acquireUserMobileBarrier(userId, session, {
        expectedAccountSecurityGeneration: stepUp.accountSecurityGeneration,
      });
      await this.assertSessionActive(actor, session);
      const now = this.now();
      await this.assertDeviceCapacity(userId, session);
      await invalidatePendingChallenges(session, { userId, sessionId, purpose: 'REGISTER' }, now);
      await this.assertPendingCapacity(userId, now, session);
      await this.assertFingerprintUnused(proposedKey.fingerprint, session);

      const keyId = generateMobileKeyId();
      const nonce = generateChallengeNonce();
      const challenge = new MobileCredentialChallengeModel({
        challengeHash: hashChallenge(nonce),
        userId,
        sessionId,
        purpose: 'REGISTER',
        proposedPublicKey: proposedKey.publicKey,
        proposedFingerprint: proposedKey.fingerprint,
        proposedKeyId: keyId,
        platform: input.platform,
        displayName: input.displayName ?? null,
        mobileDeviceId: null,
        previousCredentialId: null,
        previousFingerprint: null,
        accountSecurityGeneration: stepUp.accountSecurityGeneration,
        stepUpVerifiedAt: stepUp.verifiedAt,
        issuedAt: now,
        expiresAt: new Date(now.getTime() + CHALLENGE_TTL_MS),
      });
      await challenge.save({ session });
      return {
        protocol: MOBILE_REGISTER_PROTOCOL_VERSION,
        challengeId: challenge._id.toHexString(),
        challenge: nonce,
        keyId,
        fingerprint: proposedKey.fingerprint,
        expiresAt: challenge.expiresAt.toISOString(),
      };
    });
  }

  async confirmRegistration(
    actor: MobileActor,
    idempotencyKey: string,
    input: MobileRegistrationConfirmRequest,
  ): Promise<MobileDeviceResponse> {
    const userId = oid(actor.userId);
    const sessionId = oid(actor.sessionId);
    const call: IdempotentCall = {
      actor: userId,
      key: idempotencyKey,
      operationId: 'mobileRegistrationConfirm',
      requestHash: hashMobileRequest('mobileRegistrationConfirm', actor.userId, {
        challengeId: input.challengeId,
        challenge: input.challenge,
        signature: input.signature,
      }),
    };
    await this.assertSessionActive(actor);
    const replay = await this.findStoredDevice(call);
    if (replay) return this.presentReceipt(actor, replay);

    const challenge = await this.findPendingChallenge({
      challengeId: input.challengeId,
      nonce: input.challenge,
      userId,
      sessionId,
      purpose: 'REGISTER',
    });
    await this.assertSessionActive(actor);

    const proposedKey = parseMobilePublicKey(challenge.proposedPublicKey);
    verifyMobileSignature(
      buildMobileRegisterMessage({
        userId,
        sessionId,
        challengeId: challenge._id,
        challenge: input.challenge,
        keyId: challenge.proposedKeyId,
        phonePublicKey: proposedKey.publicKey,
        phoneKeyFingerprint: challenge.proposedFingerprint,
        issuedAt: challenge.issuedAt,
        notAfter: challenge.expiresAt,
      }),
      input.signature,
      proposedKey.keyObject,
    );

    return this.commitIdempotent(actor, call, async (session) => {
      await acquireUserMobileBarrier(userId, session, {
        expectedAccountSecurityGeneration: challenge.accountSecurityGeneration,
      });
      await this.claimActiveSession(actor, session);
      const now = this.now();
      await this.consumeChallenge(challenge._id, now, session);
      await this.assertDeviceCapacity(userId, session);
      await this.assertFingerprintUnused(challenge.proposedFingerprint, session);

      const deviceId = new Types.ObjectId();
      const credentialId = new Types.ObjectId();
      const eventId = new Types.ObjectId();
      const device = new MobileDeviceModel({
        _id: deviceId,
        userId,
        platform: challenge.platform ?? 'OTHER',
        displayName: challenge.displayName ?? null,
        status: 'ACTIVE',
        currentCredentialId: credentialId,
        securityGeneration: 1,
        revision: 0,
        createdFromSessionId: sessionId,
      });
      const credential = new MobileCredentialModel({
        _id: credentialId,
        userId,
        mobileDeviceId: deviceId,
        keyId: challenge.proposedKeyId,
        algorithm: 'ECDSA_P256_SHA256',
        publicKey: proposedKey.publicKey,
        fingerprint: challenge.proposedFingerprint,
        status: 'ACTIVE',
        activatedAt: now,
      });
      await device.save({ session });
      await credential.save({ session });
      await appendMobileEvent(session, {
        eventId,
        type: 'REGISTERED',
        userId,
        mobileDeviceId: deviceId,
        credentialId,
        keyId: credential.keyId,
        reason: null,
        actorSessionId: sessionId,
        securityGeneration: 1,
        metadata: { platform: device.platform },
      });
      const detail = toDetail(device.toObject(), credential.toObject());
      return this.responseFromDetail(detail);
    });
  }

  /* ---------------------------------------------------------------------------------------- */
  /* Credential rotation                                                                       */
  /* ---------------------------------------------------------------------------------------- */

  async createRotationChallenge(
    actor: MobileActor,
    mobileDeviceId: string,
    input: MobileRotationChallengeRequest,
  ): Promise<MobileRotationChallengeResponse> {
    const userId = oid(actor.userId);
    const sessionId = oid(actor.sessionId);
    const deviceId = oid(mobileDeviceId);
    const newKey = parseMobilePublicKey(input.newPublicKey);
    const stepUp = await this.verifyStepUp(userId, input.currentPassword);

    return runInIdentityTransaction(async (session) => {
      await acquireUserMobileBarrier(userId, session, {
        expectedAccountSecurityGeneration: stepUp.accountSecurityGeneration,
      });
      await this.assertSessionActive(actor, session);
      const now = this.now();
      const { device, credential } = await this.requireDevice(userId, deviceId, session);
      assertDeviceActive(device);
      if (credential.status !== 'ACTIVE') throw inconsistentState();
      if (credential.fingerprint === newKey.fingerprint) {
        throw new MobileIdentityError(
          'MOBILE_CREDENTIAL_ALREADY_REGISTERED',
          'Public key is already registered',
        );
      }
      await invalidatePendingChallenges(
        session,
        { userId, sessionId, purpose: 'ROTATE', mobileDeviceId: deviceId },
        now,
      );
      await this.assertPendingCapacity(userId, now, session);
      await this.assertFingerprintUnused(newKey.fingerprint, session);

      const newKeyId = generateMobileKeyId();
      const nonce = generateChallengeNonce();
      const challenge = new MobileCredentialChallengeModel({
        challengeHash: hashChallenge(nonce),
        userId,
        sessionId,
        purpose: 'ROTATE',
        proposedPublicKey: newKey.publicKey,
        proposedFingerprint: newKey.fingerprint,
        proposedKeyId: newKeyId,
        platform: null,
        displayName: null,
        mobileDeviceId: deviceId,
        previousCredentialId: credential._id,
        previousFingerprint: credential.fingerprint,
        accountSecurityGeneration: stepUp.accountSecurityGeneration,
        stepUpVerifiedAt: stepUp.verifiedAt,
        issuedAt: now,
        expiresAt: new Date(now.getTime() + CHALLENGE_TTL_MS),
      });
      await challenge.save({ session });
      return {
        protocol: MOBILE_ROTATE_PROTOCOL_VERSION,
        challengeId: challenge._id.toHexString(),
        challenge: nonce,
        mobileDeviceId: deviceId.toHexString(),
        previousKeyId: credential.keyId,
        previousFingerprint: credential.fingerprint,
        newKeyId,
        newFingerprint: newKey.fingerprint,
        expiresAt: challenge.expiresAt.toISOString(),
      };
    });
  }

  async confirmRotation(
    actor: MobileActor,
    mobileDeviceId: string,
    idempotencyKey: string,
    input: MobileRotationConfirmRequest,
  ): Promise<MobileDeviceResponse> {
    const userId = oid(actor.userId);
    const sessionId = oid(actor.sessionId);
    const deviceId = oid(mobileDeviceId);
    const call: IdempotentCall = {
      actor: userId,
      key: idempotencyKey,
      operationId: 'mobileCredentialRotateConfirm',
      requestHash: hashMobileRequest('mobileCredentialRotateConfirm', actor.userId, {
        mobileDeviceId,
        challengeId: input.challengeId,
        challenge: input.challenge,
        previousSignature: input.previousSignature,
        newSignature: input.newSignature,
      }),
    };
    await this.assertSessionActive(actor);
    const replay = await this.findStoredDevice(call);
    if (replay) return this.presentReceipt(actor, replay);

    const challenge = await this.findPendingChallenge({
      challengeId: input.challengeId,
      nonce: input.challenge,
      userId,
      sessionId,
      purpose: 'ROTATE',
    });
    if (
      !challenge.mobileDeviceId?.equals(deviceId) ||
      !challenge.previousCredentialId ||
      challenge.previousFingerprint === null
    ) {
      throw new MobileIdentityError('INVALID_CHALLENGE', 'Invalid challenge');
    }
    await this.assertSessionActive(actor);

    const previous = await MobileCredentialModel.findOne({
      _id: challenge.previousCredentialId,
      userId,
      mobileDeviceId: deviceId,
      status: 'ACTIVE',
    })
      .select('+publicKey')
      .lean<CredentialRecord>();
    if (!previous || previous.fingerprint !== challenge.previousFingerprint) {
      // The credential was rotated or revoked after the challenge was issued.
      throw new MobileIdentityError('INVALID_CHALLENGE', 'Invalid challenge');
    }
    const previousKey = parseMobilePublicKey(previous.publicKey);
    const newKey = parseMobilePublicKey(challenge.proposedPublicKey);
    const messageInput = {
      userId,
      sessionId,
      mobileDeviceId: deviceId,
      previousCredentialId: previous._id,
      previousFingerprint: previous.fingerprint,
      newKeyId: challenge.proposedKeyId,
      newPublicKey: newKey.publicKey,
      newFingerprint: challenge.proposedFingerprint,
      challengeId: challenge._id,
      challenge: input.challenge,
      issuedAt: challenge.issuedAt,
      notAfter: challenge.expiresAt,
    } as const;
    // Dual proof of possession: continuity (old key) and possession (new key). Both must verify.
    verifyMobileSignature(
      buildMobileRotateMessage(messageInput, 'continuity-previous-credential'),
      input.previousSignature,
      previousKey.keyObject,
    );
    verifyMobileSignature(
      buildMobileRotateMessage(messageInput, 'possession-new-credential'),
      input.newSignature,
      newKey.keyObject,
    );

    return this.commitIdempotent(actor, call, async (session) => {
      // 1. barriers and revalidation
      await acquireUserMobileBarrier(userId, session, {
        expectedAccountSecurityGeneration: challenge.accountSecurityGeneration,
      });
      await this.claimActiveSession(actor, session);
      const now = this.now();
      const { device } = await this.requireDevice(userId, deviceId, session);
      assertDeviceActive(device);
      if (!device.currentCredentialId?.equals(previous._id)) {
        throw new MobileIdentityError('INVALID_CHALLENGE', 'Invalid challenge');
      }
      await this.assertFingerprintUnused(challenge.proposedFingerprint, session);

      // 2. single-use challenge
      await this.consumeChallenge(challenge._id, now, session);

      // 3. revoke the previous credential (CAS: must still be ACTIVE)
      const eventId = new Types.ObjectId();
      if (!(await revokeActiveCredential(session, previous._id, now, eventId))) {
        throw new MobileIdentityError(
          'CONCURRENT_MODIFICATION',
          'Concurrent mobile security operation; retry',
        );
      }

      // 4. insert the new credential
      const newCredentialId = new Types.ObjectId();
      await new MobileCredentialModel({
        _id: newCredentialId,
        userId,
        mobileDeviceId: deviceId,
        keyId: challenge.proposedKeyId,
        algorithm: 'ECDSA_P256_SHA256',
        publicKey: newKey.publicKey,
        fingerprint: challenge.proposedFingerprint,
        status: 'ACTIVE',
        activatedAt: now,
      }).save({ session });

      // 5. point the device at it and advance revision + securityGeneration (CAS on revision)
      const updated = await MobileDeviceModel.updateOne(
        {
          _id: deviceId,
          userId,
          revision: device.revision,
          currentCredentialId: previous._id,
        },
        {
          $set: { currentCredentialId: newCredentialId },
          $inc: { revision: 1, securityGeneration: 1 },
        },
        { session },
      );
      if (updated.matchedCount !== 1) {
        throw new MobileIdentityError('REVISION_CONFLICT', 'Mobile device was modified');
      }

      // 6. challenges issued for the previous credential can no longer be completed
      await invalidatePendingChallenges(session, { userId, mobileDeviceId: deviceId }, now);

      // 7. audit
      await appendMobileEvent(session, {
        eventId,
        type: 'ROTATED',
        userId,
        mobileDeviceId: deviceId,
        credentialId: newCredentialId,
        keyId: challenge.proposedKeyId,
        reason: 'CREDENTIAL_ROTATION',
        actorSessionId: sessionId,
        securityGeneration: device.securityGeneration + 1,
        metadata: { previousKeyId: previous.keyId },
      });

      const reloaded = await this.requireDevice(userId, deviceId, session);
      return this.responseFromDetail(toDetail(reloaded.device, reloaded.credential));
    });
  }

  /* ---------------------------------------------------------------------------------------- */
  /* Revocation / compromise / metadata                                                        */
  /* ---------------------------------------------------------------------------------------- */

  revokeDevice(
    actor: MobileActor,
    mobileDeviceId: string,
    idempotencyKey: string,
    input: { reason: MobileRevokeReason; currentPassword: string },
  ): Promise<MobileDeviceResponse> {
    return this.transitionDevice('REVOKED', actor, mobileDeviceId, idempotencyKey, input);
  }

  compromiseDevice(
    actor: MobileActor,
    mobileDeviceId: string,
    idempotencyKey: string,
    input: { reason: MobileRevokeReason; currentPassword: string },
  ): Promise<MobileDeviceResponse> {
    return this.transitionDevice('COMPROMISED', actor, mobileDeviceId, idempotencyKey, input);
  }

  private async transitionDevice(
    target: 'REVOKED' | 'COMPROMISED',
    actor: MobileActor,
    mobileDeviceId: string,
    idempotencyKey: string,
    input: { reason: MobileRevokeReason; currentPassword: string },
  ): Promise<MobileDeviceResponse> {
    // Public callers may only record user-facing reasons; system reasons are never accepted.
    if (!(MOBILE_REVOKE_REASONS as readonly string[]).includes(input.reason)) {
      throw new MobileIdentityError('INVALID_REVOCATION_REQUEST', 'Invalid revocation reason');
    }
    const userId = oid(actor.userId);
    const sessionId = oid(actor.sessionId);
    const deviceId = oid(mobileDeviceId);
    const operationId: MobileIdempotencyOperation =
      target === 'REVOKED' ? 'mobileDeviceRevoke' : 'mobileDeviceCompromise';
    // The password is deliberately excluded from the request hash.
    const call: IdempotentCall = {
      actor: userId,
      key: idempotencyKey,
      operationId,
      requestHash: hashMobileRequest(operationId, actor.userId, {
        mobileDeviceId,
        reason: input.reason,
      }),
    };
    const stepUp = await this.verifyStepUp(userId, input.currentPassword);
    await this.assertSessionActive(actor);
    const replay = await this.findStoredDevice(call);
    if (replay) return this.presentReceipt(actor, replay);

    return this.commitIdempotent(actor, call, async (session) => {
      await acquireUserMobileBarrier(userId, session, {
        expectedAccountSecurityGeneration: stepUp.accountSecurityGeneration,
      });
      await this.claimActiveSession(actor, session);
      const now = this.now();
      const { device, credential } = await this.requireDevice(userId, deviceId, session);
      if (device.status === 'REVOKED') {
        throw new MobileIdentityError('MOBILE_DEVICE_REVOKED', 'Mobile device is revoked');
      }
      if (target === 'COMPROMISED' && device.status === 'COMPROMISED') {
        throw new MobileIdentityError('MOBILE_DEVICE_COMPROMISED', 'Mobile device is compromised');
      }

      const eventId = new Types.ObjectId();
      const securityGeneration = device.securityGeneration + 1;
      const update =
        target === 'REVOKED'
          ? {
              $set: {
                status: 'REVOKED' as const,
                revokedAt: now,
                revokedBySessionId: sessionId,
                revokeReason: input.reason,
              },
              $inc: { revision: 1, securityGeneration: 1 },
            }
          : {
              $set: {
                status: 'COMPROMISED' as const,
                compromisedAt: now,
                compromisedBySessionId: sessionId,
                revokeReason: input.reason,
              },
              $inc: { revision: 1, securityGeneration: 1 },
            };
      const updated = await MobileDeviceModel.updateOne(
        { _id: deviceId, userId, revision: device.revision },
        update,
        { session },
      );
      if (updated.matchedCount !== 1) {
        throw new MobileIdentityError('REVISION_CONFLICT', 'Mobile device was modified');
      }
      // A device that is not ACTIVE never keeps an ACTIVE credential.
      if (credential.status === 'ACTIVE') {
        if (!(await revokeActiveCredential(session, credential._id, now, eventId))) {
          throw new MobileIdentityError(
            'CONCURRENT_MODIFICATION',
            'Concurrent mobile security operation; retry',
          );
        }
      }
      await invalidatePendingChallenges(session, { userId, mobileDeviceId: deviceId }, now);
      await appendMobileEvent(session, {
        eventId,
        type: target === 'REVOKED' ? 'REVOKED' : 'COMPROMISED',
        userId,
        mobileDeviceId: deviceId,
        credentialId: credential._id,
        keyId: credential.keyId,
        reason: input.reason,
        actorSessionId: sessionId,
        securityGeneration,
      });
      const reloaded = await this.requireDevice(userId, deviceId, session);
      return this.responseFromDetail(toDetail(reloaded.device, reloaded.credential));
    });
  }

  async patchDevice(
    actor: MobileActor,
    mobileDeviceId: string,
    idempotencyKey: string,
    input: MobileDevicePatchRequest,
  ): Promise<MobileDeviceResponse> {
    const userId = oid(actor.userId);
    const deviceId = oid(mobileDeviceId);
    const call: IdempotentCall = {
      actor: userId,
      key: idempotencyKey,
      operationId: 'mobileDevicePatch',
      requestHash: hashMobileRequest('mobileDevicePatch', actor.userId, {
        mobileDeviceId,
        displayName: input.displayName,
        expectedRevision: input.expectedRevision,
      }),
    };
    await this.assertSessionActive(actor);
    const replay = await this.findStoredDevice(call);
    if (replay) return this.presentReceipt(actor, replay);

    return this.commitIdempotent(actor, call, async (session) => {
      await acquireUserMobileBarrier(userId, session);
      await this.claimActiveSession(actor, session);
      const { device } = await this.requireDevice(userId, deviceId, session);
      assertDeviceActive(device);
      if (device.revision !== input.expectedRevision) {
        throw new MobileIdentityError('REVISION_CONFLICT', 'Mobile device was modified');
      }
      const updated = await MobileDeviceModel.updateOne(
        { _id: deviceId, userId, revision: input.expectedRevision },
        { $set: { displayName: input.displayName }, $inc: { revision: 1 } },
        { session },
      );
      if (updated.matchedCount !== 1) {
        throw new MobileIdentityError('REVISION_CONFLICT', 'Mobile device was modified');
      }
      const reloaded = await this.requireDevice(userId, deviceId, session);
      return this.responseFromDetail(toDetail(reloaded.device, reloaded.credential));
    });
  }

  /* ---------------------------------------------------------------------------------------- */
  /* Reads                                                                                     */
  /* ---------------------------------------------------------------------------------------- */

  async listDevices(
    actor: MobileActor,
    query: MobileDeviceListQuery,
  ): Promise<MobileDeviceListResponse> {
    const userId = oid(actor.userId);
    const filter: Record<string, unknown> = { userId };
    if (query.status) filter.status = query.status;
    if (query.cursor !== undefined) {
      const cursor = decodeCursor(query.cursor);
      if (!cursor) throw new MobileIdentityError('INVALID_CURSOR', 'Invalid cursor');
      Object.assign(filter, keysetFilter(cursor));
    }
    const rows = await MobileDeviceModel.find(filter)
      .sort({ createdAt: -1, _id: -1 })
      .limit(query.limit + 1)
      .lean<DeviceRecord[]>();
    const page = rows.slice(0, query.limit);
    const credentialIds = page.flatMap((row) =>
      row.currentCredentialId ? [row.currentCredentialId] : [],
    );
    const credentials = await MobileCredentialModel.find({ _id: { $in: credentialIds } }).lean<
      CredentialRecord[]
    >();
    const byId = new Map(
      credentials.map((credential) => [credential._id.toHexString(), credential]),
    );
    const devices = page.map((row) => {
      const credential = row.currentCredentialId
        ? byId.get(row.currentCredentialId.toHexString())
        : undefined;
      if (!credential) throw inconsistentState();
      return toSummary(row, credential);
    });
    const last = page[page.length - 1];
    return {
      devices,
      page: {
        nextCursor:
          rows.length > query.limit && last ? encodeCursor(last.createdAt, last._id) : null,
      },
    };
  }

  async getDevice(actor: MobileActor, mobileDeviceId: string): Promise<MobileDeviceResponse> {
    const { device, credential } = await this.requireDevice(oid(actor.userId), oid(mobileDeviceId));
    return this.responseFromDetail(toDetail(device, credential));
  }

  async listSecurityEvents(
    actor: MobileActor,
    mobileDeviceId: string,
    query: MobileSecurityEventListQuery,
  ): Promise<MobileSecurityEventListResponse> {
    const userId = oid(actor.userId);
    const deviceId = oid(mobileDeviceId);
    // Ownership check: events of devices owned by someone else are indistinguishable from none.
    await this.requireDevice(userId, deviceId);
    const filter: Record<string, unknown> = { userId, mobileDeviceId: deviceId };
    if (query.type) filter.type = query.type;
    if (query.cursor !== undefined) {
      const cursor = decodeCursor(query.cursor);
      if (!cursor) throw new MobileIdentityError('INVALID_CURSOR', 'Invalid cursor');
      Object.assign(filter, keysetFilter(cursor));
    }
    const rows = await MobileCredentialEventModel.find(filter)
      .sort({ createdAt: -1, _id: -1 })
      .limit(query.limit + 1)
      .lean<EventRecord[]>();
    const page = rows.slice(0, query.limit);
    const last = page[page.length - 1];
    return {
      events: page.map(toSecurityEvent),
      page: {
        nextCursor:
          rows.length > query.limit && last ? encodeCursor(last.createdAt, last._id) : null,
      },
    };
  }

  /**
   * Point-in-time answer for the Vehicle service (TKT-024): the credential a phone may currently
   * use. `null` means the device does not exist for this user. Never throws for non-ACTIVE
   * devices; they are reported as `usable: false` so callers fail closed without guessing why.
   */
  async getUsableCredentialForInternal(
    userId: string,
    mobileDeviceId: string,
  ): Promise<InternalMobileUsableCredentialResponse | null> {
    const found = await this.findDevice(oid(userId), oid(mobileDeviceId));
    if (!found) return null;
    const { device, credential } = found;
    const base = {
      userId,
      mobileDeviceId,
      securityGeneration: device.securityGeneration,
    } as const;
    if (
      device.status !== 'ACTIVE' ||
      !credential ||
      credential.status !== 'ACTIVE' ||
      !credential.mobileDeviceId.equals(device._id) ||
      !credential.userId.equals(device.userId)
    ) {
      return {
        ...base,
        usable: false,
        status: device.status,
        credentialId: null,
        keyId: null,
        fingerprint: null,
        publicKey: null,
      };
    }
    return {
      ...base,
      usable: true,
      status: 'ACTIVE',
      credentialId: credential._id.toHexString(),
      keyId: credential.keyId,
      fingerprint: credential.fingerprint,
      publicKey: credential.publicKey,
    };
  }

  /* ---------------------------------------------------------------------------------------- */
  /* Shared building blocks                                                                    */
  /* ---------------------------------------------------------------------------------------- */

  /**
   * Password step-up, performed outside any transaction (argon2 is slow). The returned
   * `accountSecurityGeneration` is later enforced by the barrier so a recovery or other account
   * security change between verification and commit invalidates the proof.
   */
  private async verifyStepUp(userId: Types.ObjectId, password: string): Promise<StepUp> {
    const user = await UserModel.findById(userId)
      .select('+passwordHash emailVerifiedAt accountSecurityGeneration')
      .lean();
    if (!user) throw new MobileIdentityError('USER_NOT_FOUND', 'User not found');
    if (!user.emailVerifiedAt) {
      throw new MobileIdentityError('EMAIL_NOT_VERIFIED', 'Email address is not verified');
    }
    if (typeof user.accountSecurityGeneration !== 'number') {
      throw new MobileIdentityError('SCHEMA_NOT_READY', 'Account security state not initialized');
    }
    const valid = await this.verifyPassword(user.passwordHash, password).then(
      (result) => result,
      () => false,
    );
    if (!valid) {
      throw new MobileIdentityError('STEP_UP_REQUIRED', 'Password verification failed');
    }
    return {
      accountSecurityGeneration: user.accountSecurityGeneration,
      verifiedAt: this.now(),
    };
  }

  private async assertSessionActive(actor: MobileActor, session?: ClientSession): Promise<void> {
    const active = await this.dependencies.sessionService.isSessionActive(
      oid(actor.sessionId),
      oid(actor.userId),
      session,
    );
    if (!active) throw new MobileIdentityError('SESSION_NOT_ACTIVE', 'Session is not active');
  }

  /**
   * Write-set claim on Session inside the caller transaction. Shares a document with logout/
   * revokeSession so concurrent confirm and revoke cannot both commit over incompatible state.
   */
  private async claimActiveSession(actor: MobileActor, session: ClientSession): Promise<void> {
    const claimed = await this.dependencies.sessionService.claimActiveSession(
      oid(actor.sessionId),
      oid(actor.userId),
      session,
      this.now(),
    );
    if (!claimed) throw new MobileIdentityError('SESSION_NOT_ACTIVE', 'Session is not active');
  }

  private responseFromDetail(detail: MobileDeviceDetail): MobileDeviceResponse {
    return {
      device: detail,
      current: {
        usable: detail.status === 'ACTIVE' && detail.credentialStatus === 'ACTIVE',
        status: detail.status,
        credentialStatus: detail.credentialStatus,
        credentialId: detail.credentialId,
        keyId: detail.keyId,
        fingerprint: detail.fingerprint,
        securityGeneration: detail.securityGeneration,
        revision: detail.revision,
      },
    };
  }

  /** Historical operation outcome + live authorization. Session must already be known active. */
  private async presentReceipt(
    actor: MobileActor,
    historical: MobileDeviceDetail,
    session?: ClientSession,
  ): Promise<MobileDeviceResponse> {
    await this.assertSessionActive(actor, session);
    const live = await this.findDevice(oid(actor.userId), oid(historical.mobileDeviceId), session);
    if (!live) {
      return {
        device: historical,
        current: {
          usable: false,
          status: 'REVOKED',
          credentialStatus: null,
          credentialId: null,
          keyId: null,
          fingerprint: null,
          securityGeneration: historical.securityGeneration,
          revision: historical.revision,
        },
      };
    }
    return {
      device: historical,
      current: toCurrent(live.device, live.credential),
    };
  }

  private async assertDeviceCapacity(userId: Types.ObjectId, session: ClientSession) {
    const count = await MobileDeviceModel.countDocuments({
      userId,
      status: { $in: NON_TERMINAL_STATUSES },
    }).session(session);
    if (count >= MAX_NON_TERMINAL_DEVICES) {
      throw new MobileIdentityError('DEVICE_LIMIT_REACHED', 'Mobile device limit reached');
    }
  }

  private async assertPendingCapacity(userId: Types.ObjectId, now: Date, session: ClientSession) {
    const pending = await MobileCredentialChallengeModel.countDocuments({
      userId,
      consumedAt: null,
      invalidatedAt: null,
      expiresAt: { $gt: now },
    }).session(session);
    if (pending >= MAX_PENDING_CHALLENGES) {
      throw new MobileIdentityError('TOO_MANY_PENDING_CHALLENGES', 'Too many pending challenges');
    }
  }

  /** Fingerprints are unique for all time, including revoked credentials. */
  private async assertFingerprintUnused(fingerprint: string, session: ClientSession) {
    const exists = await MobileCredentialModel.exists({ fingerprint }).session(session);
    if (exists) {
      throw new MobileIdentityError(
        'MOBILE_CREDENTIAL_ALREADY_REGISTERED',
        'Public key is already registered',
      );
    }
  }

  /**
   * Loads a challenge the caller may use. Every failure mode (unknown id, wrong nonce, other
   * user or session, wrong purpose, expired, consumed, invalidated) is the same opaque error.
   */
  private async findPendingChallenge(input: {
    challengeId: string;
    nonce: string;
    userId: Types.ObjectId;
    sessionId: Types.ObjectId;
    purpose: 'REGISTER' | 'ROTATE';
  }) {
    const challenge = await MobileCredentialChallengeModel.findOne({
      _id: oid(input.challengeId),
      challengeHash: hashChallenge(input.nonce),
      userId: input.userId,
      sessionId: input.sessionId,
      purpose: input.purpose,
      consumedAt: null,
      invalidatedAt: null,
      expiresAt: { $gt: this.now() },
    }).lean();
    if (!challenge) throw new MobileIdentityError('INVALID_CHALLENGE', 'Invalid challenge');
    return challenge;
  }

  /** Compare-and-swap consumption: exactly one concurrent confirmation can win. */
  private async consumeChallenge(
    challengeId: Types.ObjectId,
    now: Date,
    session: ClientSession,
  ): Promise<void> {
    const result = await MobileCredentialChallengeModel.updateOne(
      { _id: challengeId, expiresAt: { $gt: now } },
      { $set: { consumedAt: now } },
      { session },
    );
    if (result.matchedCount !== 1) {
      throw new MobileIdentityError('INVALID_CHALLENGE', 'Invalid challenge');
    }
  }

  private async findDevice(
    userId: Types.ObjectId,
    deviceId: Types.ObjectId,
    session?: ClientSession,
  ): Promise<{ device: DeviceRecord; credential: CredentialRecord | null } | null> {
    const deviceQuery = MobileDeviceModel.findOne({ _id: deviceId, userId });
    if (session) deviceQuery.session(session);
    const device = await deviceQuery.lean<DeviceRecord>();
    if (!device) return null;
    if (!device.currentCredentialId) return { device, credential: null };
    const credentialQuery = MobileCredentialModel.findById(device.currentCredentialId).select(
      '+publicKey',
    );
    if (session) credentialQuery.session(session);
    return { device, credential: await credentialQuery.lean<CredentialRecord>() };
  }

  private async requireDevice(
    userId: Types.ObjectId,
    deviceId: Types.ObjectId,
    session?: ClientSession,
  ): Promise<{ device: DeviceRecord; credential: CredentialRecord }> {
    const found = await this.findDevice(userId, deviceId, session);
    if (!found) {
      throw new MobileIdentityError('MOBILE_DEVICE_NOT_FOUND', 'Mobile device not found');
    }
    if (!found.credential) throw inconsistentState();
    return { device: found.device, credential: found.credential };
  }

  /* ------------------------------- Idempotency ------------------------------------------- */

  /** Loads the historical `device` snapshot from an idempotency record (no session check). */
  private async findStoredDevice(
    call: IdempotentCall,
    session?: ClientSession,
  ): Promise<MobileDeviceDetail | null> {
    const query = MobileIdempotencyRecordModel.findOne({
      environment: this.dependencies.environment,
      actorUserId: call.actor,
      idempotencyKey: call.key,
    });
    if (session) query.session(session);
    const record = await query.lean();
    if (!record) return null;
    if (record.operationId !== call.operationId || record.requestHash !== call.requestHash) {
      throw new MobileIdentityError(
        'IDEMPOTENCY_KEY_CONFLICT',
        'Idempotency key was used with a different request',
      );
    }
    const full = mobileDeviceResponseSchema.safeParse(record.receipt);
    if (full.success) return full.data.device;
    // Receipts store `{ device }` (historical only); `current` is always rehydrated.
    const raw =
      record.receipt && typeof record.receipt === 'object' && 'device' in record.receipt
        ? (record.receipt as { device: unknown }).device
        : record.receipt;
    const detail = mobileDeviceDetailSchema.safeParse(raw);
    if (!detail.success) {
      throw new MobileIdentityError('CONCURRENT_MODIFICATION', 'Corrupt idempotency receipt');
    }
    return detail.data;
  }

  /**
   * Runs `execute` and the idempotency receipt insert in one transaction. A concurrent request
   * with the same key either loses on the unique index (and then returns the winner's receipt) or
   * is detected by the in-transaction re-check. Session is claimed/checked before any receipt
   * is returned.
   */
  private async commitIdempotent(
    actor: MobileActor,
    call: IdempotentCall,
    execute: (session: ClientSession) => Promise<MobileDeviceResponse>,
  ): Promise<MobileDeviceResponse> {
    try {
      return await runInIdentityTransaction(async (session) => {
        const existing = await this.findStoredDevice(call, session);
        if (existing) return this.presentReceipt(actor, existing, session);
        const response = await execute(session);
        const createdAt = this.now();
        // Persist historical outcome only; `current` is always rehydrated on read.
        await new MobileIdempotencyRecordModel({
          environment: this.dependencies.environment,
          actorUserId: call.actor,
          idempotencyKey: call.key,
          operationId: call.operationId,
          requestHash: call.requestHash,
          receipt: { device: response.device },
          createdAt,
          expiresAt: new Date(createdAt.getTime() + MOBILE_IDEMPOTENCY_TTL_MS),
        }).save({ session });
        return response;
      });
    } catch (error) {
      if (
        isDuplicateKeyError(error) &&
        duplicateKeyIndexName(error) === 'mobile_idempotency_key_unique'
      ) {
        // Lost the race against an identical in-flight request: replay its receipt (or report
        // a conflict when the key was bound to a different request).
        const winner = await this.findStoredDevice(call);
        if (winner) return this.presentReceipt(actor, winner);
        throw new MobileIdentityError(
          'CONCURRENT_MODIFICATION',
          'Concurrent mobile security operation; retry',
        );
      }
      throw this.translateDuplicateKey(error);
    }
  }

  private translateDuplicateKey(error: unknown): unknown {
    if (!isDuplicateKeyError(error)) return error;
    const index = duplicateKeyIndexName(error);
    if (
      index === 'mobile_credential_key_id_unique' ||
      index === 'mobile_credential_fingerprint_unique'
    ) {
      return new MobileIdentityError(
        'MOBILE_CREDENTIAL_ALREADY_REGISTERED',
        'Public key is already registered',
      );
    }
    if (index === 'mobile_credential_active_device_unique') {
      return new MobileIdentityError(
        'CONCURRENT_MODIFICATION',
        'Concurrent mobile security operation; retry',
      );
    }
    return error;
  }
}
