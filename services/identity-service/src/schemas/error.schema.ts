import { z } from 'zod';

export const MOBILE_API_ERROR_CODES = [
  'INVALID_PUBLIC_KEY',
  'INVALID_CHALLENGE',
  'INVALID_PROOF',
  'STEP_UP_REQUIRED',
  'ACCOUNT_STATE_CHANGED',
  'MOBILE_DEVICE_NOT_ACTIVE',
  'MOBILE_DEVICE_COMPROMISED',
  'MOBILE_DEVICE_REVOKED',
  'MOBILE_CREDENTIAL_ALREADY_REGISTERED',
  'REVISION_CONFLICT',
  'CONCURRENT_MODIFICATION',
  'IDEMPOTENCY_KEY_CONFLICT',
  'INVALID_REVOCATION_REQUEST',
  'DEVICE_LIMIT_REACHED',
  'TOO_MANY_PENDING_CHALLENGES',
] as const;

export const apiErrorCodeSchema = z.enum([
  'VALIDATION_ERROR',
  'INVALID_CREDENTIALS',
  'INVALID_TOKEN',
  'UNAUTHORIZED',
  'FORBIDDEN',
  'EMAIL_NOT_VERIFIED',
  'RESOURCE_NOT_FOUND',
  'CONFLICT',
  'USER_ALREADY_EXISTS',
  'USERNAME_ALREADY_EXISTS',
  'RATE_LIMIT_EXCEEDED',
  'PAYLOAD_TOO_LARGE',
  'UNSUPPORTED_MEDIA_TYPE',
  'EMAIL_SERVICE_UNAVAILABLE',
  'SERVICE_UNAVAILABLE',
  'INTERNAL_SERVER_ERROR',
  ...MOBILE_API_ERROR_CODES,
]);

export const apiErrorResponseSchema = z.strictObject({
  error: apiErrorCodeSchema.meta({ description: 'Stable application error code' }),
  message: z.string().min(1).meta({ description: 'Safe, user-facing error message' }),
  details: z
    .array(z.strictObject({ field: z.string(), message: z.string() }))
    .optional()
    .meta({ description: 'Invalid fields; present only for input validation errors' }),
  requestId: z.string().optional().meta({ description: 'Matches the x-request-id header' }),
});

export type ApiErrorResponse = z.infer<typeof apiErrorResponseSchema>;
