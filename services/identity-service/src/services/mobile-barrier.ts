import type { ClientSession, Types } from 'mongoose';
import { UserModel } from '../models/user.model.js';
import { MobileIdentityError } from './mobile-errors.js';

export interface UserMobileBarrierOptions {
  /** Fails with ACCOUNT_STATE_CHANGED unless the account security generation still matches. */
  readonly expectedAccountSecurityGeneration?: number;
  /** Fails with CONCURRENT_MODIFICATION unless no other mobile operation committed since. */
  readonly expectedMobileOpsRevision?: number;
  /** Defaults to true: unverified accounts cannot register or manage phones. */
  readonly requireVerifiedEmail?: boolean;
}

export interface UserMobileBarrier {
  readonly userId: Types.ObjectId;
  /** New value after the increment. */
  readonly mobileOpsRevision: number;
  readonly accountSecurityGeneration: number;
}

/**
 * User-level write barrier. Atomically increments `mobileOpsRevision` on the user document inside
 * the caller's transaction, subject to preconditions. Every mobile security mutation must acquire
 * it first: two concurrent transactions touching the same user then conflict on that document,
 * so the loser retries (or fails) instead of interleaving with check-then-write races across
 * devices, credentials and challenges.
 *
 * Must run with a session that is inside a transaction; it refuses to run otherwise.
 */
export async function acquireUserMobileBarrier(
  userId: Types.ObjectId,
  session: ClientSession,
  options: UserMobileBarrierOptions = {},
): Promise<UserMobileBarrier> {
  if (!session.inTransaction()) {
    throw new Error('acquireUserMobileBarrier requires an active transaction');
  }
  const filter: Record<string, unknown> = { _id: userId };
  if (options.requireVerifiedEmail !== false) filter.emailVerifiedAt = { $ne: null };
  if (options.expectedAccountSecurityGeneration !== undefined) {
    filter.accountSecurityGeneration = options.expectedAccountSecurityGeneration;
  }
  if (options.expectedMobileOpsRevision !== undefined) {
    filter.mobileOpsRevision = options.expectedMobileOpsRevision;
  }

  const updated = await UserModel.findOneAndUpdate(
    filter,
    { $inc: { mobileOpsRevision: 1 } },
    {
      returnDocument: 'after',
      session,
      timestamps: false,
      projection: { accountSecurityGeneration: 1, mobileOpsRevision: 1 },
    },
  ).lean();

  if (updated) {
    return {
      userId,
      mobileOpsRevision: updated.mobileOpsRevision,
      accountSecurityGeneration: updated.accountSecurityGeneration,
    };
  }

  // Diagnose inside the same snapshot; nothing was written.
  const current = await UserModel.findById(userId, {
    emailVerifiedAt: 1,
    accountSecurityGeneration: 1,
    mobileOpsRevision: 1,
  })
    .session(session)
    .lean();
  if (!current) throw new MobileIdentityError('USER_NOT_FOUND', 'User not found');
  if (options.requireVerifiedEmail !== false && current.emailVerifiedAt == null) {
    throw new MobileIdentityError('EMAIL_NOT_VERIFIED', 'Email address is not verified');
  }
  if (
    options.expectedAccountSecurityGeneration !== undefined &&
    current.accountSecurityGeneration !== options.expectedAccountSecurityGeneration
  ) {
    throw new MobileIdentityError(
      'ACCOUNT_STATE_CHANGED',
      'Account security state changed; re-verify the password',
    );
  }
  throw new MobileIdentityError(
    'CONCURRENT_MODIFICATION',
    'Concurrent mobile security operation; retry',
  );
}
