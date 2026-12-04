export const OFFLINE_PROTOCOL_ERROR_CODES = [
  'VALIDATION_ERROR',
  'UNKNOWN_FIELD',
  'CANONICALIZATION_ERROR',
  'SIZE_LIMIT_EXCEEDED',
  'UNSUPPORTED_ALGORITHM',
  'INVALID_KEY',
  'INVALID_SIGNATURE',
  'FINGERPRINT_MISMATCH',
  'TRUST_CONTEXT_MISMATCH',
  'AUTHORIZATION_EXPIRED',
  'AUTHORIZATION_NOT_YET_VALID',
  'TEMPORAL_UNCERTAINTY',
  'CHALLENGE_EXPIRED',
  'SESSION_EXPIRED',
  'EPOCH_REJECTED',
  'REPLAY_REJECTED',
  'SCOPE_DENIED',
  'LOCAL_CONTEXT_INCOMPATIBLE',
  'WIRE_JSON_PARSE_UNSUPPORTED',
] as const;

export type OfflineProtocolErrorCode = (typeof OFFLINE_PROTOCOL_ERROR_CODES)[number];

export class OfflineProtocolError extends Error {
  readonly code: OfflineProtocolErrorCode;

  constructor(code: OfflineProtocolErrorCode, message: string) {
    super(message);
    this.name = 'OfflineProtocolError';
    this.code = code;
  }
}
