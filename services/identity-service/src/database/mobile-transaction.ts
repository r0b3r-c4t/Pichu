import mongoose, { type ClientSession } from 'mongoose';
import { databaseUnavailableError, isDatabaseUnavailableError } from '../services/mobile-errors.js';

const TRANSACTION_OPTIONS = {
  readPreference: 'primary',
  readConcern: { level: 'snapshot' },
  writeConcern: { w: 'majority' },
} as const;

/** Object seam so unit tests can stub connectivity without patching Mongoose internals. */
export const identityDatabaseConnection = {
  isConnected: (): boolean => mongoose.connection.readyState === 1,
};

export function assertIdentityDatabaseConnected(): void {
  if (!identityDatabaseConnection.isConnected()) throw databaseUnavailableError();
}

/**
 * Runs work in a replica-set transaction. Connectivity failures are classified only after
 * `withTransaction` has exhausted its retries; domain and programming errors propagate unchanged.
 * The callback may run more than once and must not perform non-transactional side effects.
 */
export async function runInIdentityTransaction<T>(
  work: (session: ClientSession) => Promise<T>,
): Promise<T> {
  assertIdentityDatabaseConnected();
  let session: ClientSession;
  try {
    session = await mongoose.connection.startSession();
  } catch (error) {
    throw isDatabaseUnavailableError(error) ? databaseUnavailableError(error) : error;
  }
  try {
    let outcome!: T;
    await session.withTransaction(async () => {
      outcome = await work(session);
    }, TRANSACTION_OPTIONS);
    return outcome;
  } catch (error) {
    throw isDatabaseUnavailableError(error) ? databaseUnavailableError(error) : error;
  } finally {
    await session.endSession();
  }
}
