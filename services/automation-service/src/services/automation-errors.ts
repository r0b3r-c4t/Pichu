import mongoose from 'mongoose';

export type AutomationErrorCode =
  | 'DATABASE_UNAVAILABLE'
  | 'DUPLICATE_MODULE'
  | 'FORBIDDEN'
  | 'NOT_FOUND'
  | 'UPSTREAM_UNAVAILABLE'
  | 'MODULE_NOT_FOUND'
  | 'MODULE_RETIRED'
  | 'REVISION_CONFLICT'
  | 'INVALID_TRANSITION'
  | 'CAPABILITY_NOT_VERIFIED'
  | 'CAPABILITY_INCOMPATIBLE'
  | 'CAPABILITY_ACTIONS_MISSING'
  | 'CONFIGURATION_REQUIRED'
  | 'INVALID_METADATA'
  | 'IDEMPOTENCY_KEY_REQUIRED'
  | 'IDEMPOTENCY_KEY_REUSED'
  | 'IDEMPOTENCY_CONFLICT'
  | 'MODULE_ENABLEMENT_UNAVAILABLE'
  | 'UNSUPPORTED_CONFIGURATION_SCHEMA'
  | 'INVALID_CONFIGURATION'
  | 'RULE_NOT_FOUND'
  | 'RULE_ARCHIVED'
  | 'RULE_ALREADY_SUPERSEDED'
  | 'DUPLICATE_RULE_DEFINITION'
  | 'UNSUPPORTED_RULE_DEFINITION'
  | 'INVALID_RULE_DEFINITION'
  | 'EXECUTION_UNAVAILABLE'
  | 'LIMIT_EXCEEDED'
  | 'INVALID_REPORTED_STATE'
  | 'UNSUPPORTED_REPORTED_STATE'
  | 'UNKNOWN_CONFIGURATION_VERSION'
  | 'REPORT_ID_CONFLICT'
  | 'BOOT_CONFLICT'
  | 'SEQUENCE_CONFLICT';

export class AutomationServiceError extends Error {
  override readonly name = 'AutomationServiceError';

  constructor(
    readonly code: AutomationErrorCode,
    message: string,
    options?: ErrorOptions,
  ) {
    super(message, options);
  }
}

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

export function databaseUnavailableError(cause?: unknown): AutomationServiceError {
  return new AutomationServiceError(
    'DATABASE_UNAVAILABLE',
    'Automation database unavailable',
    cause === undefined ? undefined : { cause },
  );
}

export function isDuplicateKeyError(
  error: unknown,
): error is { code: 11000; message?: string; keyPattern?: Record<string, unknown> } {
  return (
    typeof error === 'object' &&
    error !== null &&
    'code' in error &&
    (error as { code?: unknown }).code === 11000
  );
}
