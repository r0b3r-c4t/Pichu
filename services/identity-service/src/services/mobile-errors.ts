import mongoose from 'mongoose';

export const MOBILE_IDENTITY_ERROR_CODES = [
  'INVALID_PUBLIC_KEY',
  'INVALID_CHALLENGE',
  'INVALID_PROOF',
  'STEP_UP_REQUIRED',
  'ACCOUNT_STATE_CHANGED',
  'USER_NOT_FOUND',
  'EMAIL_NOT_VERIFIED',
  'MOBILE_DEVICE_NOT_FOUND',
  'MOBILE_DEVICE_NOT_ACTIVE',
  'MOBILE_DEVICE_COMPROMISED',
  'MOBILE_DEVICE_REVOKED',
  'MOBILE_CREDENTIAL_NOT_FOUND',
  'MOBILE_CREDENTIAL_ALREADY_REGISTERED',
  'REVISION_CONFLICT',
  'CONCURRENT_MODIFICATION',
  'IDEMPOTENCY_KEY_CONFLICT',
  'INVALID_REVOCATION_REQUEST',
  'SESSION_NOT_ACTIVE',
  'DEVICE_LIMIT_REACHED',
  'TOO_MANY_PENDING_CHALLENGES',
  'INVALID_CURSOR',
  'SCHEMA_NOT_READY',
  'DATABASE_UNAVAILABLE',
] as const;

export type MobileIdentityErrorCode = (typeof MOBILE_IDENTITY_ERROR_CODES)[number];

/**
 * Domain error for mobile identity operations. The message is safe to log: it never carries
 * public keys, signatures, challenges, passwords or tokens.
 */
export class MobileIdentityError extends Error {
  constructor(
    readonly code: MobileIdentityErrorCode,
    message: string,
    options?: { cause?: unknown },
  ) {
    super(message, options);
    this.name = 'MobileIdentityError';
  }
}

/**
 * Only confirmed connectivity failures are availability errors. Validation, duplicate-key,
 * write-conflict and programming errors are not.
 */
export function isDatabaseUnavailableError(error: unknown): boolean {
  return (
    error instanceof mongoose.mongo.MongoNetworkError ||
    error instanceof mongoose.mongo.MongoServerSelectionError ||
    error instanceof mongoose.mongo.MongoNotConnectedError ||
    error instanceof mongoose.mongo.MongoTopologyClosedError ||
    error instanceof mongoose.mongo.MongoServerClosedError ||
    error instanceof mongoose.Error.MongooseServerSelectionError
  );
}

export function databaseUnavailableError(cause?: unknown): MobileIdentityError {
  return new MobileIdentityError(
    'DATABASE_UNAVAILABLE',
    'Identity database unavailable',
    cause === undefined ? undefined : { cause },
  );
}

export function isDuplicateKeyError(error: unknown): error is { code: 11000; message?: string } {
  return (
    typeof error === 'object' && error !== null && (error as { code?: unknown }).code === 11000
  );
}

/** Name of the violated unique index when the server reports it, otherwise `null`. */
export function duplicateKeyIndexName(error: unknown): string | null {
  const message = (error as { message?: unknown } | null)?.message;
  if (typeof message !== 'string') return null;
  return /index:\s+([^\s]+)\s+dup key/.exec(message)?.[1] ?? null;
}
