import type { FastifyPluginAsync, FastifyReply, FastifyRequest } from 'fastify';
import {
  mobileCompromiseRequestSchema,
  mobileDeviceListQuerySchema,
  mobileDeviceParamsSchema,
  mobileDevicePatchRequestSchema,
  mobileIdempotencyKeySchema,
  mobileRegistrationChallengeRequestSchema,
  mobileRegistrationConfirmRequestSchema,
  mobileRevokeRequestSchema,
  mobileRotationChallengeRequestSchema,
  mobileRotationConfirmRequestSchema,
  mobileSecurityEventListQuerySchema,
} from '@pichu/contracts';
import type { ZodType } from 'zod';
import { createAuthenticationGuard } from '../security/authentication.js';
import { JwtService } from '../security/jwt.js';
import { MobileIdentityError, type MobileIdentityErrorCode } from '../services/mobile-errors.js';
import { MobileIdentityService, type MobileActor } from '../services/mobile-identity.service.js';
import { SessionService, SessionServiceError } from '../services/session.service.js';
import type { ApiErrorResponse } from '../schemas/error.schema.js';
import { createIpRateLimiter } from './auth.js';

/**
 * Sensitive operations (password step-up, confirmations, revocation, compromise) are limited to
 * 10 requests per 15 minutes per authenticated user + client IP. The limiter is an in-memory Map
 * like the one used by `auth.ts`: it is per process, resets on restart and is not shared between
 * replicas, so it is a brute-force speed bump rather than a global quota. When the tracking table
 * is full it fails closed (new keys are rejected until an entry expires). Behind the Gateway the
 * IP seen here is the Gateway's, which makes the effective key per user.
 */
export const MOBILE_SENSITIVE_RATE_LIMIT = 10;
export const MOBILE_SENSITIVE_RATE_WINDOW_MS = 15 * 60 * 1000;

interface HttpMapping {
  readonly status: number;
  readonly error: ApiErrorResponse['error'];
  readonly message: string;
}

const ERROR_MAPPINGS: Record<MobileIdentityErrorCode, HttpMapping> = {
  INVALID_PUBLIC_KEY: { status: 400, error: 'INVALID_PUBLIC_KEY', message: 'Invalid public key' },
  INVALID_CHALLENGE: { status: 400, error: 'INVALID_CHALLENGE', message: 'Invalid challenge' },
  INVALID_PROOF: { status: 400, error: 'INVALID_PROOF', message: 'Invalid proof of possession' },
  STEP_UP_REQUIRED: {
    status: 403,
    error: 'STEP_UP_REQUIRED',
    message: 'Password verification failed',
  },
  ACCOUNT_STATE_CHANGED: {
    status: 409,
    error: 'ACCOUNT_STATE_CHANGED',
    message: 'Account security state changed; verify the password again',
  },
  USER_NOT_FOUND: { status: 401, error: 'UNAUTHORIZED', message: 'Authentication required' },
  EMAIL_NOT_VERIFIED: {
    status: 403,
    error: 'EMAIL_NOT_VERIFIED',
    message: 'Email address is not verified',
  },
  MOBILE_DEVICE_NOT_FOUND: {
    status: 404,
    error: 'RESOURCE_NOT_FOUND',
    message: 'Mobile device not found',
  },
  MOBILE_DEVICE_NOT_ACTIVE: {
    status: 409,
    error: 'MOBILE_DEVICE_NOT_ACTIVE',
    message: 'Mobile device is not active',
  },
  MOBILE_DEVICE_COMPROMISED: {
    status: 409,
    error: 'MOBILE_DEVICE_COMPROMISED',
    message: 'Mobile device is compromised',
  },
  MOBILE_DEVICE_REVOKED: {
    status: 409,
    error: 'MOBILE_DEVICE_REVOKED',
    message: 'Mobile device is revoked',
  },
  MOBILE_CREDENTIAL_NOT_FOUND: {
    status: 404,
    error: 'RESOURCE_NOT_FOUND',
    message: 'Mobile credential not found',
  },
  MOBILE_CREDENTIAL_ALREADY_REGISTERED: {
    status: 409,
    error: 'MOBILE_CREDENTIAL_ALREADY_REGISTERED',
    message: 'Public key is already registered',
  },
  REVISION_CONFLICT: {
    status: 409,
    error: 'REVISION_CONFLICT',
    message: 'Mobile device was modified; reload and retry',
  },
  CONCURRENT_MODIFICATION: {
    status: 409,
    error: 'CONCURRENT_MODIFICATION',
    message: 'Concurrent mobile security operation; retry',
  },
  IDEMPOTENCY_KEY_CONFLICT: {
    status: 409,
    error: 'IDEMPOTENCY_KEY_CONFLICT',
    message: 'Idempotency key was used with a different request',
  },
  INVALID_REVOCATION_REQUEST: {
    status: 400,
    error: 'INVALID_REVOCATION_REQUEST',
    message: 'Invalid revocation request',
  },
  SESSION_NOT_ACTIVE: { status: 401, error: 'UNAUTHORIZED', message: 'Authentication required' },
  DEVICE_LIMIT_REACHED: {
    status: 409,
    error: 'DEVICE_LIMIT_REACHED',
    message: 'Mobile device limit reached',
  },
  TOO_MANY_PENDING_CHALLENGES: {
    status: 429,
    error: 'TOO_MANY_PENDING_CHALLENGES',
    message: 'Too many pending challenges',
  },
  INVALID_CURSOR: { status: 400, error: 'VALIDATION_ERROR', message: 'Invalid cursor' },
  SCHEMA_NOT_READY: {
    status: 503,
    error: 'SERVICE_UNAVAILABLE',
    message: 'Request could not be completed',
  },
  DATABASE_UNAVAILABLE: {
    status: 503,
    error: 'SERVICE_UNAVAILABLE',
    message: 'Request could not be completed',
  },
};

export function mobileErrorMapping(code: MobileIdentityErrorCode): HttpMapping {
  return ERROR_MAPPINGS[code];
}

export interface MobileDeviceRoutesDependencies {
  mobileIdentityService: MobileIdentityService;
  jwtService: JwtService;
  sessionService: SessionService;
  /** Overridable for tests. */
  rateLimit?: { limit: number; windowMs: number };
}

function invalid(reply: FastifyReply) {
  return reply.code(400).send({ error: 'VALIDATION_ERROR', message: 'Invalid request' });
}

function parse<T>(schema: ZodType<T>, value: unknown): T | undefined {
  const parsed = schema.safeParse(value);
  return parsed.success ? parsed.data : undefined;
}

function actorOf(request: FastifyRequest): MobileActor {
  const auth = request.auth;
  if (!auth) throw new Error('Authentication guard did not run');
  return { userId: auth.userId, sessionId: auth.sessionId };
}

function sendError(request: FastifyRequest, reply: FastifyReply, error: unknown) {
  if (error instanceof MobileIdentityError) {
    const mapping = ERROR_MAPPINGS[error.code];
    if (mapping.status >= 500) {
      request.log.error({ code: error.code, requestId: request.id }, 'Mobile identity unavailable');
    }
    return reply.code(mapping.status).send({ error: mapping.error, message: mapping.message });
  }
  if (error instanceof SessionServiceError) {
    return reply.code(503).send({ message: 'Authentication service unavailable' });
  }
  throw error;
}

export const createMobileDeviceRoutes =
  ({
    mobileIdentityService: service,
    jwtService,
    sessionService,
    rateLimit,
  }: MobileDeviceRoutesDependencies): FastifyPluginAsync =>
  async (fastify) => {
    const authenticate = createAuthenticationGuard(jwtService, sessionService);
    const limiter = createIpRateLimiter(
      rateLimit?.limit ?? MOBILE_SENSITIVE_RATE_LIMIT,
      rateLimit?.windowMs ?? MOBILE_SENSITIVE_RATE_WINDOW_MS,
    );
    const sensitive = async (request: FastifyRequest, reply: FastifyReply) => {
      const retryAfter = limiter(
        `${request.auth?.userId ?? 'anonymous'}|${request.ip}`,
        Date.now(),
      );
      if (retryAfter !== undefined) {
        reply.header('retry-after', retryAfter);
        return reply.code(429).send({ message: 'Too many requests' });
      }
      return undefined;
    };
    const guarded = { preHandler: [authenticate, sensitive] };
    const authenticated = { preHandler: [authenticate] };

    const run = async <T>(
      request: FastifyRequest,
      reply: FastifyReply,
      status: number,
      operation: () => Promise<T>,
    ) => {
      try {
        const result = await operation();
        return reply.code(status).send(result);
      } catch (error) {
        return sendError(request, reply, error);
      }
    };

    /** Mutations must carry a valid `Idempotency-Key`. */
    const idempotencyKeyOf = (request: FastifyRequest) =>
      parse(mobileIdempotencyKeySchema, request.headers['idempotency-key']);

    fastify.post('/me/mobile-devices/registration/challenge', guarded, async (request, reply) => {
      const body = parse(mobileRegistrationChallengeRequestSchema, request.body);
      if (!body) return invalid(reply);
      return run(request, reply, 200, () =>
        service.createRegistrationChallenge(actorOf(request), body),
      );
    });

    fastify.post('/me/mobile-devices/registration/confirm', guarded, async (request, reply) => {
      const key = idempotencyKeyOf(request);
      const body = parse(mobileRegistrationConfirmRequestSchema, request.body);
      if (!key || !body) return invalid(reply);
      return run(request, reply, 201, () =>
        service.confirmRegistration(actorOf(request), key, body),
      );
    });

    fastify.get('/me/mobile-devices', authenticated, async (request, reply) => {
      const query = parse(mobileDeviceListQuerySchema, request.query);
      if (!query) return invalid(reply);
      return run(request, reply, 200, () => service.listDevices(actorOf(request), query));
    });

    fastify.get('/me/mobile-devices/:mobileDeviceId', authenticated, async (request, reply) => {
      const params = parse(mobileDeviceParamsSchema, request.params);
      if (!params) return reply.code(404).send({ message: 'Mobile device not found' });
      return run(request, reply, 200, () =>
        service.getDevice(actorOf(request), params.mobileDeviceId),
      );
    });

    fastify.patch('/me/mobile-devices/:mobileDeviceId', guarded, async (request, reply) => {
      const params = parse(mobileDeviceParamsSchema, request.params);
      if (!params) return reply.code(404).send({ message: 'Mobile device not found' });
      const key = idempotencyKeyOf(request);
      const body = parse(mobileDevicePatchRequestSchema, request.body);
      if (!key || !body) return invalid(reply);
      return run(request, reply, 200, () =>
        service.patchDevice(actorOf(request), params.mobileDeviceId, key, body),
      );
    });

    fastify.post(
      '/me/mobile-devices/:mobileDeviceId/credentials/rotate/challenge',
      guarded,
      async (request, reply) => {
        const params = parse(mobileDeviceParamsSchema, request.params);
        if (!params) return reply.code(404).send({ message: 'Mobile device not found' });
        const body = parse(mobileRotationChallengeRequestSchema, request.body);
        if (!body) return invalid(reply);
        return run(request, reply, 200, () =>
          service.createRotationChallenge(actorOf(request), params.mobileDeviceId, body),
        );
      },
    );

    fastify.post(
      '/me/mobile-devices/:mobileDeviceId/credentials/rotate/confirm',
      guarded,
      async (request, reply) => {
        const params = parse(mobileDeviceParamsSchema, request.params);
        if (!params) return reply.code(404).send({ message: 'Mobile device not found' });
        const key = idempotencyKeyOf(request);
        const body = parse(mobileRotationConfirmRequestSchema, request.body);
        if (!key || !body) return invalid(reply);
        return run(request, reply, 200, () =>
          service.confirmRotation(actorOf(request), params.mobileDeviceId, key, body),
        );
      },
    );

    fastify.post('/me/mobile-devices/:mobileDeviceId/revoke', guarded, async (request, reply) => {
      const params = parse(mobileDeviceParamsSchema, request.params);
      if (!params) return reply.code(404).send({ message: 'Mobile device not found' });
      const key = idempotencyKeyOf(request);
      const body = parse(mobileRevokeRequestSchema, request.body);
      if (!key || !body) return invalid(reply);
      return run(request, reply, 200, () =>
        service.revokeDevice(actorOf(request), params.mobileDeviceId, key, body),
      );
    });

    fastify.post(
      '/me/mobile-devices/:mobileDeviceId/compromise',
      guarded,
      async (request, reply) => {
        const params = parse(mobileDeviceParamsSchema, request.params);
        if (!params) return reply.code(404).send({ message: 'Mobile device not found' });
        const key = idempotencyKeyOf(request);
        const body = parse(mobileCompromiseRequestSchema, request.body);
        if (!key || !body) return invalid(reply);
        return run(request, reply, 200, () =>
          service.compromiseDevice(actorOf(request), params.mobileDeviceId, key, body),
        );
      },
    );

    fastify.get(
      '/me/mobile-devices/:mobileDeviceId/security-events',
      authenticated,
      async (request, reply) => {
        const params = parse(mobileDeviceParamsSchema, request.params);
        if (!params) return reply.code(404).send({ message: 'Mobile device not found' });
        const query = parse(mobileSecurityEventListQuerySchema, request.query);
        if (!query) return invalid(reply);
        return run(request, reply, 200, () =>
          service.listSecurityEvents(actorOf(request), params.mobileDeviceId, query),
        );
      },
    );
  };
