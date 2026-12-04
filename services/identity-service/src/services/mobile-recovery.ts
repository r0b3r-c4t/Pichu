import { Types, type ClientSession } from 'mongoose';
import { MobileDeviceModel, type MobileDevice } from '../models/mobile-device.model.js';
import { MobileCredentialModel } from '../models/mobile-credential.model.js';
import { UserModel } from '../models/user.model.js';
import { acquireUserMobileBarrier } from './mobile-barrier.js';
import {
  appendMobileEvent,
  invalidatePendingChallenges,
  revokeActiveCredential,
} from './mobile-records.js';

export interface AccountRecoveryRevocationOptions {
  readonly now?: Date;
  /**
   * Increments `User.accountSecurityGeneration`. Defaults to true; a caller that already
   * incremented it in the same transaction (password recovery) must pass `false` so it moves
   * exactly once per recovery.
   */
  readonly bumpAccountSecurityGeneration?: boolean;
}

export interface AccountRecoveryRevocationResult {
  readonly revokedDeviceCount: number;
}

/**
 * Revokes every non-terminal mobile identity of the user after a password recovery. Must run
 * inside the recovery transaction so the new password, the session revocation and the loss of
 * every phone credential commit (or roll back) together.
 *
 * - Acquires the user mobile barrier (verified email not required: recovery is the path back in),
 *   which serializes with every concurrent mobile operation on the account.
 * - Revokes ACTIVE credentials, moves ACTIVE/COMPROMISED devices to REVOKED with reason
 *   `ACCOUNT_RECOVERY` and bumps their `securityGeneration` so offline authorizations die.
 * - Records a SYSTEM `REVOKED` event per device.
 * - Invalidates all pending challenges of the user.
 */
export async function revokeAllMobileIdentitiesForAccountRecovery(
  userId: Types.ObjectId,
  session: ClientSession,
  options: AccountRecoveryRevocationOptions = {},
): Promise<AccountRecoveryRevocationResult> {
  const now = options.now ?? new Date();
  await acquireUserMobileBarrier(userId, session, { requireVerifiedEmail: false });
  if (options.bumpAccountSecurityGeneration !== false) {
    await UserModel.updateOne(
      { _id: userId },
      { $inc: { accountSecurityGeneration: 1 } },
      { session, timestamps: false },
    );
  }

  const devices = await MobileDeviceModel.find({
    userId,
    status: { $in: ['ACTIVE', 'COMPROMISED'] },
  })
    .session(session)
    .lean<Array<MobileDevice & { _id: Types.ObjectId }>>();

  for (const device of devices) {
    const eventId = new Types.ObjectId();
    const credentialId = device.currentCredentialId;
    const credential = credentialId
      ? await MobileCredentialModel.findById(credentialId).session(session).lean()
      : null;
    if (credentialId && credential?.status === 'ACTIVE') {
      const revoked = await revokeActiveCredential(session, credentialId, now, eventId);
      if (!revoked) throw new Error('Mobile credential changed during account recovery');
    }
    const updated = await MobileDeviceModel.updateOne(
      { _id: device._id, userId, revision: device.revision },
      {
        $set: {
          status: 'REVOKED',
          revokedAt: now,
          revokedBySessionId: null,
          revokeReason: 'ACCOUNT_RECOVERY',
        },
        $inc: { revision: 1, securityGeneration: 1 },
      },
      { session },
    );
    if (updated.matchedCount !== 1) {
      throw new Error('Mobile device changed during account recovery');
    }
    await appendMobileEvent(session, {
      eventId,
      type: 'REVOKED',
      userId,
      mobileDeviceId: device._id,
      credentialId: credentialId ?? null,
      keyId: credential?.keyId ?? null,
      reason: 'ACCOUNT_RECOVERY',
      actorSessionId: null,
      securityGeneration: device.securityGeneration + 1,
    });
  }

  await invalidatePendingChallenges(session, { userId }, now);
  return { revokedDeviceCount: devices.length };
}
