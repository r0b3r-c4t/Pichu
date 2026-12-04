import Fastify, { type FastifyInstance, type FastifyReply, type FastifyRequest } from 'fastify';
import { randomUUID } from 'node:crypto';
import { randomInt } from 'node:crypto';
import swagger from '@fastify/swagger';
import swaggerUi from '@fastify/swagger-ui';
import { gatewayOpenApiOptions, gatewaySwaggerUiOptions } from './routes/docs.js';
import { installGatewayIdentityResponses } from './routes/identity-errors.js';
import {
  configuredCorsOrigins,
  gatewayEnvSchema,
  loadGatewayEnv,
  type GatewayEnv,
} from './config/env.js';
import {
  bearerAuthorizationSchema,
  deviceBodyJsonSchema,
  deviceCapabilityChallengeBodySchema,
  deviceCapabilityManifestConfirmBodySchema,
  deviceChallengeBodySchema,
  deviceCompromiseBodySchema,
  deviceCredentialRevocationBodySchema,
  deviceCredentialRotateBodySchema,
  deviceCredentialRotateChallengeBodySchema,
  deviceIdParamsInputSchema,
  deviceLinkCompletionBodySchema,
  deviceMetadataUpdateBodySchema,
  deviceRegistrationBodySchema,
  deviceRevocationBodySchema,
  idempotencyKeyInputSchema,
  invitationAcceptBodySchema,
  invitationCreateBodySchema,
  invitationIdParamsInputSchema,
  invitationRevokeBodySchema,
  invitationRevokeParamsInputSchema,
  loginBodySchema,
  memberLeaveBodySchema,
  memberListQueryInputSchema,
  memberParamsInputSchema,
  memberPermissionsUpdateBodySchema,
  memberReactivateBodySchema,
  memberTransitionBodySchema,
  receivedInvitationListQueryInputSchema,
  requiredIdempotencyKeyHeadersJsonSchema,
  vehicleDeviceCredentialParamsInputSchema,
  vehicleDeviceListQueryInputSchema,
  vehicleDeviceParamsInputSchema,
  vehicleDeviceRevocationListQueryInputSchema,
  vehicleInvitationListQueryInputSchema,
  passwordResetConfirmBodySchema,
  passwordResetRequestBodySchema,
  registerBodySchema,
  refreshRequestBodySchema,
  emailVerificationBodySchema,
  verificationResendBodySchema,
  vehicleArchiveBodySchema,
  vehicleBodyJsonSchema,
  vehicleCreateBodySchema,
  vehicleIdParamsInputSchema,
  vehicleListQueryInputSchema,
  vehicleUpdateBodySchema,
  vehicleErrorResponseSchema,
} from './schemas/gateway.schema.js';
import { proxyRequest, ProxyRequestError } from './lib/proxy.js';
import { jsonSchema } from './lib/openapi.js';
import {
  createInternalHeaders as signInternalHeaders,
  parseGatewayKeyring,
} from './security/internal-auth.js';
import { GatewayJwtError, verifyGatewayAccessToken } from './security/jwt.js';
import {
  invitationAcceptResponseSchema,
  invitationCreateResponseSchema,
  invitationRevokeResponseSchema,
  memberLeaveResponseSchema,
  memberListResponseSchema,
  memberMutationResponseSchema,
  automationRuleArchiveRequestSchema,
  automationRuleCreateRequestSchema,
  automationRuleDisableRequestSchema,
  automationRuleEnableRequestSchema,
  automationRuleHistoryParamsSchema,
  automationRuleHistoryQuerySchema,
  automationRuleListQuerySchema,
  automationRuleListResponseSchema,
  automationRuleParamsSchema,
  automationRuleSchema,
  automationRuleSupersedeRequestSchema,
  moduleConfigurationCreateRequestSchema,
  moduleConfigurationParamsSchema,
  moduleConfigurationSchema,
  moduleCreateRequestSchema,
  moduleDisableRequestSchema,
  moduleEnableRequestSchema,
  moduleListQuerySchema,
  moduleListResponseSchema,
  moduleMetadataUpdateRequestSchema,
  moduleParamsSchema,
  moduleRetireRequestSchema,
  reportedStateParamsSchema,
  reportedStateReadQuerySchema,
  reportedStateReadResponseSchema,
  reportedStateSubmitRequestSchema,
  reportedStateSubmitResponseSchema,
  receivedInvitationListResponseSchema,
  vehicleInvitationListResponseSchema,
  vehicleArchiveResponseSchema,
  vehicleCreateResponseSchema,
  vehicleDetailResponseSchema,
  vehicleDeviceCapabilitiesResponseSchema,
  vehicleDeviceCapabilityChallengeResponseSchema,
  vehicleDeviceCapabilityManifestConfirmResponseSchema,
  vehicleDeviceChallengeResponseSchema,
  vehicleDeviceCompromiseResponseSchema,
  vehicleDeviceCredentialRevokeResponseSchema,
  vehicleDeviceCredentialRotateChallengeResponseSchema,
  vehicleDeviceCredentialRotateResponseSchema,
  vehicleDeviceLinkResponseSchema,
  vehicleDeviceListResponseSchema,
  vehicleDeviceMetadataUpdateResponseSchema,
  vehicleDeviceRegistrationResponseSchema,
  vehicleDeviceRevocationListResponseSchema,
  vehicleDeviceRevokeResponseSchema,
  vehicleListResponseSchema,
  vehicleModuleSchema,
  vehicleUpdateResponseSchema,
  authenticatedUserResponseSchema,
  acceptedResponseSchema,
  deviceDetailResponseSchema,
  gatewayErrorResponseSchema,
  healthResponseSchema,
  mobileCompromiseRequestSchema,
  mobileDeviceListQuerySchema,
  mobileDeviceListResponseSchema,
  mobileDeviceParamsSchema,
  mobileDevicePatchRequestSchema,
  mobileDeviceResponseSchema,
  mobileRegistrationChallengeRequestSchema,
  mobileRegistrationChallengeResponseSchema,
  mobileRegistrationConfirmRequestSchema,
  mobileRevokeRequestSchema,
  mobileRotationChallengeRequestSchema,
  mobileRotationChallengeResponseSchema,
  mobileRotationConfirmRequestSchema,
  mobileSecurityEventListQuerySchema,
  mobileSecurityEventListResponseSchema,
} from '@pichu/contracts';
import type { z } from 'zod';
import { InMemoryRateLimiter } from './lib/rate-limiter.js';

const requestIds = new WeakMap<FastifyRequest, string>();
const emailNotVerifiedMessage = 'Debes verificar tu correo electrónico para continuar.';
const vehicleResponseExample = {
  id: '507f1f77bcf86cd799439011',
  name: 'Mazda 3',
  make: 'Mazda',
  model: '3',
  generation: 'BL',
  trim: 's',
  year: 2011,
  bodyStyle: 'sedan',
  engine: '2.0',
  transmission: 'automatic',
  fuelType: 'gasoline',
  ownerUserId: '507f1f77bcf86cd799439012',
  role: 'OWNER',
};
const vehicleErrorResponse = jsonSchema(vehicleErrorResponseSchema);
function vehicleErrorResponseWithExample(error: string, message: string) {
  return {
    ...vehicleErrorResponse,
    example: { error, message, requestId: 'request-1' },
  };
}

const vehicleNotFoundErrorResponse = {
  ...vehicleErrorResponseWithExample('NOT_FOUND', 'Requested resource not found'),
};
const vehicleOwnerOnlyErrorResponse = {
  ...vehicleErrorResponseWithExample(
    'FORBIDDEN',
    'Only the canonical vehicle owner may perform this operation',
  ),
  description:
    'Email not verified (EMAIL_NOT_VERIFIED) or caller can read the vehicle but is not its ' +
    'canonical owner (FORBIDDEN)',
};
const vehicleConflictErrorResponse = {
  ...vehicleErrorResponseWithExample('CONFLICT', 'Archived vehicles cannot be modified'),
};
const vehicleCommonErrors = {
  400: vehicleErrorResponseWithExample('VALIDATION_ERROR', 'Invalid request'),
  401: vehicleErrorResponseWithExample('AUTHENTICATION_REQUIRED', 'Authentication required'),
  403: vehicleErrorResponseWithExample('EMAIL_NOT_VERIFIED', emailNotVerifiedMessage),
  500: vehicleErrorResponseWithExample('OPERATION_FAILED', 'Internal server error'),
  502: vehicleErrorResponseWithExample('BAD_GATEWAY', 'Upstream service unavailable'),
  503: vehicleErrorResponseWithExample('SERVICE_UNAVAILABLE', 'Service unavailable'),
  504: vehicleErrorResponseWithExample('GATEWAY_TIMEOUT', 'Upstream service timed out'),
  429: vehicleErrorResponseWithExample('RATE_LIMITED', 'Too many requests'),
};

const errorCodes: Record<number, string> = {
  400: 'VALIDATION_ERROR',
  401: 'AUTHENTICATION_REQUIRED',
  403: 'FORBIDDEN',
  404: 'NOT_FOUND',
  409: 'CONFLICT',
  413: 'PAYLOAD_TOO_LARGE',
  415: 'UNSUPPORTED_MEDIA_TYPE',
  429: 'RATE_LIMITED',
  500: 'OPERATION_FAILED',
  502: 'BAD_GATEWAY',
  503: 'SERVICE_UNAVAILABLE',
  504: 'GATEWAY_TIMEOUT',
};

const errorMessages: Record<number, string> = {
  400: 'Invalid request',
  401: 'Authentication required',
  403: 'Forbidden',
  404: 'Route not found',
  409: 'Request conflicts with existing data',
  413: 'Payload too large',
  415: 'Unsupported media type',
  429: 'Too many requests',
  500: 'Internal server error',
  502: 'Upstream service unavailable',
  503: 'Service unavailable',
  504: 'Upstream service timed out',
};

function normalizeErrorResponse(
  status: number,
  payload: unknown,
  requestId: string,
): {
  error: string;
  message: string;
  details?: Array<{ field: string; message: string }>;
  requestId: string;
} {
  const body =
    typeof payload === 'object' && payload !== null ? (payload as Record<string, unknown>) : {};
  const nestedError =
    typeof body.error === 'object' && body.error !== null
      ? (body.error as Record<string, unknown>)
      : undefined;
  const errorCandidate =
    typeof body.error === 'string'
      ? body.error
      : typeof nestedError?.code === 'string'
        ? nestedError.code
        : (errorCodes[status] ?? 'OPERATION_FAILED');
  const error =
    status >= 500
      ? (errorCodes[status] ?? 'OPERATION_FAILED')
      : errorCandidate.trim().slice(0, 64) || (errorCodes[status] ?? 'OPERATION_FAILED');
  const messageCandidate =
    status >= 500
      ? (errorMessages[status] ?? 'Request could not be completed')
      : typeof body.message === 'string'
        ? body.message
        : typeof nestedError?.message === 'string'
          ? nestedError.message
          : (errorMessages[status] ?? 'Request could not be completed');
  const message =
    messageCandidate.trim().slice(0, 500) ||
    (errorMessages[status] ?? 'Request could not be completed');
  const details =
    status < 500 && Array.isArray(body.details)
      ? body.details.slice(0, 50).flatMap((detail) => {
          if (typeof detail !== 'object' || detail === null) return [];
          const item = detail as Record<string, unknown>;
          if (typeof item.message !== 'string' || !item.message.trim()) return [];
          return [
            {
              field:
                typeof item.field === 'string' && item.field.trim()
                  ? item.field.trim().slice(0, 128)
                  : 'body',
              message: item.message.trim().slice(0, 200),
            },
          ];
        })
      : undefined;

  return {
    error,
    message,
    ...(details?.length ? { details } : {}),
    requestId,
  };
}

function extractUserId(
  authorization: string | undefined,
  secret: string,
  env: GatewayEnv,
): string | undefined {
  const parsedAuthorization = bearerAuthorizationSchema.safeParse(authorization);
  if (!parsedAuthorization.success) return undefined;
  try {
    return verifyGatewayAccessToken(
      parsedAuthorization.data.slice(7),
      secret,
      env.JWT_ISSUER,
      env.JWT_AUDIENCE,
    ).userId;
  } catch (error) {
    if (!(error instanceof GatewayJwtError)) return undefined;
    return undefined;
  }
}

function getRequestId(request: FastifyRequest): string {
  return requestIds.get(request) ?? randomUUID();
}

function requiresVerifiedEmail(path: string | undefined): boolean {
  if (!path) return false;
  return ['/api/vehicles', '/api/invitations', '/api/devices', '/api/automation'].some(
    (prefix) => path === prefix || path.startsWith(`${prefix}/`),
  );
}

function sendProxyResult(
  reply: FastifyReply,
  requestId: string,
  status: number,
  body: unknown,
  setCookies: string[] = [],
) {
  reply.header('x-request-id', requestId).code(status);
  if (setCookies.length > 0) reply.header('set-cookie', setCookies);
  return body === undefined ? reply.send() : reply.send(body);
}

function sendProxyError(reply: FastifyReply, requestId: string, error: unknown) {
  const status = error instanceof ProxyRequestError && error.kind === 'timeout' ? 504 : 502;
  return sendProxyResult(reply, requestId, status, {
    message: status === 504 ? 'Upstream service timed out' : 'Upstream service unavailable',
    requestId,
  });
}

export interface GatewayAppOptions {
  env?: GatewayEnv;
  fetchImpl?: typeof fetch;
}

export function createApp(options: GatewayAppOptions = {}): FastifyInstance {
  const env = options.env ? gatewayEnvSchema.parse(options.env) : loadGatewayEnv();
  const internalKeyring = parseGatewayKeyring(env);
  const fetchImpl = options.fetchImpl;
  const internalTls = env.TLS_CA_PATH ? { caPath: env.TLS_CA_PATH } : undefined;
  const app = Fastify({
    logger: true,
    bodyLimit: env.MAX_PAYLOAD_BYTES,
    ajv: { customOptions: { removeAdditional: false } },
  });
  const corsOrigins = configuredCorsOrigins(env);
  installGatewayIdentityResponses(app);
  const rateLimiter = new InMemoryRateLimiter();
  app.addHook('onSend', async (_request, reply, payload) => {
    reply
      .header('x-content-type-options', 'nosniff')
      .header('x-frame-options', 'DENY')
      .header('referrer-policy', 'strict-origin-when-cross-origin')
      .header('permissions-policy', 'camera=(), microphone=(), geolocation=()');
    return payload;
  });
  app.addHook('preSerialization', async (request, reply, payload) => {
    if (reply.statusCode < 400) return payload;
    return normalizeErrorResponse(reply.statusCode, payload, getRequestId(request));
  });
  app.addHook('onRoute', (route) => {
    if (route.url.startsWith('/health') || route.url.startsWith('/docs')) return;
    route.schema ??= {};
    const responses: Record<string, unknown> = {
      ...(typeof route.schema.response === 'object' ? route.schema.response : {}),
    };
    responses[429] = jsonSchema(gatewayErrorResponseSchema);
    responses.default ??= jsonSchema(gatewayErrorResponseSchema);
    route.schema.response = responses;
  });
  app.setErrorHandler((error, request, reply) => {
    const requestId = getRequestId(request);
    const code = error instanceof Error && 'code' in error ? String(error.code) : undefined;
    const status =
      code === 'FST_ERR_CTP_BODY_TOO_LARGE'
        ? 413
        : code === 'FST_ERR_CTP_INVALID_MEDIA_TYPE'
          ? 415
          : code === 'FST_ERR_VALIDATION' ||
              code === 'FST_ERR_CTP_INVALID_JSON_BODY' ||
              code === 'FST_ERR_CTP_EMPTY_JSON_BODY'
            ? 400
            : 500;
    if (status >= 500) request.log.error({ code }, 'Gateway request failed');
    reply
      .code(status)
      .header('x-request-id', requestId)
      .send(normalizeErrorResponse(status, { message: errorMessages[status] }, requestId));
  });
  app.setNotFoundHandler((request, reply) => {
    const requestId = getRequestId(request);
    return reply
      .code(404)
      .header('x-request-id', requestId)
      .send(normalizeErrorResponse(404, undefined, requestId));
  });

  app.addHook('onRequest', async (request, reply) => {
    const incoming = request.headers['x-request-id'];
    const candidate =
      typeof incoming === 'string' && /^[A-Za-z0-9_-]{1,128}$/.test(incoming)
        ? incoming
        : randomUUID();
    requestIds.set(request, candidate);
    request.log = request.log.child({ requestId: candidate });
    reply.header('x-request-id', candidate);

    const origin = request.headers.origin;
    if (origin !== undefined) {
      if (!corsOrigins.has(origin)) {
        await reply
          .code(403)
          .send(
            normalizeErrorResponse(
              403,
              { error: 'FORBIDDEN', message: 'Origin not allowed' },
              candidate,
            ),
          );
        return;
      }
      reply.header('access-control-allow-origin', origin);
      reply.header('vary', 'Origin');
      reply.header('access-control-allow-credentials', 'true');
      reply.header('access-control-allow-methods', 'GET,POST,PATCH,DELETE,OPTIONS');
      reply.header(
        'access-control-allow-headers',
        'authorization,content-type,x-request-id,idempotency-key',
      );
      reply.header('access-control-expose-headers', 'x-request-id,retry-after');
    }
    if (request.method === 'OPTIONS') {
      await reply.code(204).send();
      return;
    }

    if (request.url.startsWith('/health') || request.url.startsWith('/docs')) return;
    const sensitiveRoute =
      request.url.startsWith('/api/auth') ||
      (request.method !== 'GET' && request.url.startsWith('/api/me/mobile-devices'));
    const key = `${request.ip}:${sensitiveRoute ? 'sensitive' : 'global'}`;
    const limit = key.endsWith('sensitive') ? env.SENSITIVE_RATE_LIMIT_MAX : env.RATE_LIMIT_MAX;
    const retryAfter = rateLimiter.consume(key, limit, env.RATE_LIMIT_WINDOW_SECONDS * 1000);
    if (retryAfter !== undefined) {
      reply.header('retry-after', retryAfter);
      await reply
        .code(429)
        .send(
          normalizeErrorResponse(
            429,
            { error: 'RATE_LIMITED', message: 'Too many requests' },
            candidate,
          ),
        );
    }
  });
  app.addHook('preHandler', async (request, reply) => {
    if (!requiresVerifiedEmail(request.routeOptions.url)) return;
    const requestId = getRequestId(request);
    const userId = extractUserId(request.headers.authorization, env.JWT_SECRET, env);
    if (!userId) {
      await sendProxyResult(reply, requestId, 401, {
        message: 'Authentication required',
        requestId,
      });
      return;
    }
    try {
      const profileResponse = await proxyRequest({
        url: `${env.IDENTITY_SERVICE_URL}/auth/me`,
        method: 'GET',
        headers: {
          authorization: request.headers.authorization!,
          'x-request-id': requestId,
        },
        timeoutMs: env.PROXY_TIMEOUT_MS,
        fetchImpl,
        tls: internalTls,
      });
      if (profileResponse.status === 401) {
        await sendProxyResult(reply, requestId, 401, {
          message: 'Authentication required',
          requestId,
        });
        return;
      }
      const profile = authenticatedUserResponseSchema.safeParse(profileResponse.body);
      if (profileResponse.status !== 200 || !profile.success || profile.data.id !== userId) {
        await sendProxyResult(reply, requestId, 503, {
          message: 'Authentication service unavailable',
          requestId,
        });
        return;
      }
      if (!profile.data.emailVerified) {
        await sendProxyResult(reply, requestId, 403, {
          error: 'EMAIL_NOT_VERIFIED',
          message: emailNotVerifiedMessage,
          requestId,
        });
      }
    } catch (error) {
      await sendProxyError(reply, requestId, error);
    }
  });
  void app.register(swagger, gatewayOpenApiOptions);
  void app.register(swaggerUi, gatewaySwaggerUiOptions);

  app.decorate(
    'createInternalHeaders',
    (
      method: string,
      url: string,
      body: unknown,
      audience: 'vehicle-service' | 'device-service' = 'vehicle-service',
    ) => {
      const bodyBytes = body === undefined ? Buffer.alloc(0) : Buffer.from(JSON.stringify(body));
      return signInternalHeaders({
        env,
        keyring: internalKeyring,
        audience,
        method,
        target: url,
        body: bodyBytes,
        requestId: randomUUID(),
      });
    },
  );

  app.after(() => {
    const livenessHandler = async (request: FastifyRequest, reply: FastifyReply) => {
      const requestId = getRequestId(request);
      reply.header('x-request-id', requestId);
      return { status: 'ok', service: 'api-gateway', requestId };
    };
    app.get(
      '/health',
      {
        schema: {
          tags: ['Health'],
          summary: 'Gateway liveness (legacy alias)',
          response: { 200: jsonSchema(healthResponseSchema) },
        },
      },
      livenessHandler,
    );
    app.get(
      '/health/live',
      {
        schema: {
          tags: ['Health'],
          summary: 'Gateway liveness',
          response: { 200: jsonSchema(healthResponseSchema) },
        },
      },
      livenessHandler,
    );

    app.get(
      '/health/ready',
      {
        schema: {
          tags: ['Health'],
          summary: 'Gateway readiness',
          response: {
            200: jsonSchema(healthResponseSchema),
            503: jsonSchema(gatewayErrorResponseSchema),
          },
        },
      },
      async (request, reply) => {
        const requestId = getRequestId(request);
        const checks = await Promise.allSettled(
          [
            env.IDENTITY_SERVICE_URL,
            env.VEHICLE_SERVICE_URL,
            env.DEVICE_SERVICE_URL,
            env.AUTOMATION_SERVICE_URL,
          ].map((baseUrl) =>
            proxyRequest({
              url: `${baseUrl}/health/ready`,
              method: 'GET',
              timeoutMs: env.PROXY_TIMEOUT_MS,
              fetchImpl,
              tls: internalTls,
            }),
          ),
        );
        const ready = checks.every(
          (check) =>
            check.status === 'fulfilled' && check.value.status >= 200 && check.value.status < 300,
        );
        if (!ready)
          return reply
            .header('x-request-id', requestId)
            .code(503)
            .send(
              normalizeErrorResponse(
                503,
                { error: 'SERVICE_UNAVAILABLE', message: 'A required service is unavailable' },
                requestId,
              ),
            );
        return sendProxyResult(reply, requestId, 200, {
          status: 'ok',
          service: 'api-gateway',
          requestId,
        });
      },
    );

    const proxyVehicle = async (
      request: FastifyRequest,
      reply: FastifyReply,
      method: string,
      path: string,
      body: unknown = {},
      serviceUrl = env.VEHICLE_SERVICE_URL,
      actorField: 'userId' | 'inviterUserId' = 'userId',
    ) => {
      const requestId = getRequestId(request);
      const userId = extractUserId(request.headers.authorization, env.JWT_SECRET, env);
      if (!userId)
        return sendProxyResult(reply, requestId, 401, { message: 'Authentication required' });

      const payload =
        method === 'GET'
          ? {}
          : { ...(typeof body === 'object' && body !== null ? body : {}), [actorField]: userId };
      const bodyBytes = method === 'GET' ? Buffer.alloc(0) : Buffer.from(JSON.stringify(payload));
      const deadline = Date.now() + 5000;
      const audience =
        serviceUrl === env.DEVICE_SERVICE_URL
          ? 'device-service'
          : serviceUrl === env.AUTOMATION_SERVICE_URL
            ? 'automation-service'
            : 'vehicle-service';
      const authorization =
        typeof request.headers.authorization === 'string'
          ? request.headers.authorization
          : undefined;
      const idempotencyKey =
        typeof request.headers['idempotency-key'] === 'string' &&
        /^[A-Za-z0-9_-]{1,128}$/.test(request.headers['idempotency-key'])
          ? request.headers['idempotency-key']
          : undefined;
      const maxAttempts = method === 'GET' ? 2 : 1;
      try {
        for (let attempt = 0; attempt < maxAttempts; attempt += 1) {
          const remaining = deadline - Date.now();
          if (remaining <= 0) throw new ProxyRequestError('timeout');
          const headers = signInternalHeaders({
            env,
            keyring: internalKeyring,
            audience,
            method,
            target: path,
            body: bodyBytes,
            requestId,
            deadline,
            authorization,
            idempotencyKey,
          });
          // Node's HTTP client does not frame DELETE bodies by default; declare the length.
          if (method !== 'GET') headers['content-length'] = String(bodyBytes.length);
          let response;
          try {
            response = await proxyRequest({
              url: `${serviceUrl}${path}`,
              method,
              body: method === 'GET' ? undefined : payload,
              bodyBytes: method === 'GET' ? undefined : bodyBytes,
              headers,
              timeoutMs: Math.min(env.PROXY_TIMEOUT_MS, remaining),
              fetchImpl,
              tls: internalTls,
            });
          } catch (error) {
            if (attempt + 1 >= maxAttempts || deadline - Date.now() < 1100) throw error;
            const backoff = randomInt(100, 301);
            if (deadline - Date.now() < backoff + 1000) throw error;
            await new Promise((resolve) => setTimeout(resolve, backoff));
            continue;
          }
          const retryableStatus = [502, 503, 504].includes(response.status);
          if (!retryableStatus || attempt + 1 >= maxAttempts) {
            return sendProxyResult(reply, requestId, response.status, response.body);
          }
          const backoff = randomInt(100, 301);
          const retryAfter = response.retryAfter ? Number(response.retryAfter) * 1000 : 0;
          const waitMs = Math.max(backoff, Number.isFinite(retryAfter) ? retryAfter : 0);
          if (deadline - Date.now() < waitMs + 1000) {
            return sendProxyResult(reply, requestId, response.status, response.body);
          }
          await new Promise((resolve) => setTimeout(resolve, waitMs));
        }
        throw new ProxyRequestError('timeout');
      } catch (error) {
        return sendProxyError(reply, requestId, error);
      }
    };

    const proxyAutomation = (
      request: FastifyRequest,
      reply: FastifyReply,
      method: string,
      path: string,
      body: unknown = {},
    ) => proxyVehicle(request, reply, method, path, body, env.AUTOMATION_SERVICE_URL);

    const proxyIdentity = async (
      request: FastifyRequest,
      reply: FastifyReply,
      method: string,
      path: string,
      body?: unknown,
    ) => {
      const requestId = getRequestId(request);
      const headers: Record<string, string> = {
        'x-request-id': requestId,
      };
      if (body !== undefined) headers['content-type'] = 'application/json';
      for (const name of ['authorization', 'cookie', 'origin', 'user-agent']) {
        const value = request.headers[name];
        if (typeof value === 'string') headers[name] = value;
      }
      // Identity validates the key again; the gateway only forwards a well-formed value.
      const idempotency = idempotencyKeyInputSchema.safeParse(request.headers['idempotency-key']);
      if (idempotency.success) headers['idempotency-key'] = idempotency.data;
      try {
        // Identity performs exactly one attempt: mutating operations are never retried here.
        const response = await proxyRequest({
          url: `${env.IDENTITY_SERVICE_URL}${path}`,
          method,
          body,
          headers,
          timeoutMs: env.PROXY_TIMEOUT_MS,
          fetchImpl,
          tls: internalTls,
        });
        if (response.retryAfter) reply.header('retry-after', response.retryAfter);
        return sendProxyResult(
          reply,
          requestId,
          response.status,
          response.body,
          response.setCookies.map((cookie) =>
            cookie.startsWith('pichu_refresh_token=')
              ? cookie.replace(/;\s*Path=\/auth(?=;|$)/i, '; Path=/api/auth')
              : cookie,
          ),
        );
      } catch (error) {
        return sendProxyError(reply, requestId, error);
      }
    };

    app.post(
      '/api/auth/register',
      {
        schema: {
          tags: ['Identity'],
          summary: 'Register user',
          body: jsonSchema(registerBodySchema),
          response: {
            200: {
              type: 'object',
              properties: { accepted: { const: true } },
              required: ['accepted'],
              additionalProperties: false,
            },
          },
        },
      },
      async (request, reply) => {
        const parsed = registerBodySchema.safeParse(request.body);
        if (!parsed.success)
          return sendProxyResult(reply, getRequestId(request), 400, {
            message: 'Invalid registration data',
          });
        return proxyIdentity(request, reply, 'POST', '/auth/register', parsed.data);
      },
    );

    app.post(
      '/api/auth/login',
      {
        schema: {
          tags: ['Identity'],
          summary: 'Login user (email verification is not required)',
          body: jsonSchema(loginBodySchema),
          response: {
            200: {
              type: 'object',
              properties: {
                accessToken: { type: 'string' },
              },
              required: ['accessToken'],
              additionalProperties: false,
            },
          },
        },
      },
      async (request, reply) => {
        const parsed = loginBodySchema.safeParse(request.body);
        if (!parsed.success)
          return sendProxyResult(reply, getRequestId(request), 400, {
            message: 'Invalid login request',
          });
        return proxyIdentity(request, reply, 'POST', '/auth/login', parsed.data);
      },
    );

    app.post(
      '/api/auth/refresh',
      {
        schema: {
          tags: ['Identity'],
          summary: 'Refresh session',
          response: {
            200: {
              type: 'object',
              properties: {
                accessToken: { type: 'string' },
              },
              required: ['accessToken'],
              additionalProperties: false,
            },
          },
        },
      },
      async (request, reply) => {
        const parsed = refreshRequestBodySchema.safeParse(request.body);
        if (!parsed.success)
          return sendProxyResult(reply, getRequestId(request), 400, {
            message: 'Invalid refresh request body',
            details: [
              {
                field: 'body',
                message: 'Refresh does not accept token data in the request body',
              },
            ],
          });
        return proxyIdentity(request, reply, 'POST', '/auth/refresh', parsed.data);
      },
    );

    app.post(
      '/api/auth/verify-email',
      {
        schema: {
          tags: ['Identity'],
          summary: 'Verify email',
          body: jsonSchema(emailVerificationBodySchema),
          response: {
            200: {
              type: 'object',
              properties: { verified: { const: true } },
              required: ['verified'],
              additionalProperties: false,
            },
          },
        },
      },
      async (request, reply) => {
        const parsed = emailVerificationBodySchema.safeParse(request.body);
        if (!parsed.success)
          return sendProxyResult(reply, getRequestId(request), 400, {
            message: 'Invalid verification token',
          });
        return proxyIdentity(request, reply, 'POST', '/auth/verify-email', parsed.data);
      },
    );

    app.post(
      '/api/auth/verification/resend',
      {
        schema: {
          tags: ['Identity'],
          summary: 'Resend verification',
          body: jsonSchema(verificationResendBodySchema),
          response: {
            202: {
              type: 'object',
              properties: { accepted: { const: true } },
              required: ['accepted'],
              additionalProperties: false,
            },
          },
        },
      },
      async (request, reply) => {
        const parsed = verificationResendBodySchema.safeParse(request.body);
        if (!parsed.success)
          return sendProxyResult(reply, getRequestId(request), 400, {
            message: 'Invalid email address',
          });
        return proxyIdentity(request, reply, 'POST', '/auth/verification/resend', parsed.data);
      },
    );

    app.post(
      '/api/auth/password-reset/request',
      {
        schema: {
          tags: ['Identity'],
          summary: 'Request password reset',
          body: jsonSchema(passwordResetRequestBodySchema),
          response: {
            202: {
              type: 'object',
              properties: { accepted: { const: true } },
              required: ['accepted'],
              additionalProperties: false,
            },
          },
        },
      },
      async (request, reply) => {
        const parsed = passwordResetRequestBodySchema.safeParse(request.body);
        if (!parsed.success)
          return sendProxyResult(reply, getRequestId(request), 400, {
            message: 'Invalid email address',
          });
        return proxyIdentity(request, reply, 'POST', '/auth/password-reset/request', parsed.data);
      },
    );

    app.get(
      '/api/auth/me',
      {
        schema: {
          tags: ['Identity'],
          summary: 'Read current profile and email verification state',
          security: [{ bearerAuth: [] }],
          response: {
            200: jsonSchema(authenticatedUserResponseSchema),
            401: vehicleErrorResponse,
            503: vehicleErrorResponse,
          },
        },
      },
      async (request, reply) => proxyIdentity(request, reply, 'GET', '/auth/me'),
    );
    app.post(
      '/api/auth/verification/resend/me',
      {
        schema: {
          tags: ['Identity'],
          summary: 'Request verification email for the authenticated account',
          security: [{ bearerAuth: [] }],
          response: {
            202: jsonSchema(acceptedResponseSchema),
            401: vehicleErrorResponse,
            429: vehicleErrorResponse,
            503: vehicleErrorResponse,
          },
        },
      },
      async (request, reply) =>
        proxyIdentity(request, reply, 'POST', '/auth/verification/resend/me'),
    );

    app.post(
      '/api/auth/password-reset/confirm',
      {
        schema: {
          tags: ['Identity'],
          summary: 'Confirm password reset',
          body: jsonSchema(passwordResetConfirmBodySchema),
          response: {
            200: {
              type: 'object',
              properties: { reset: { const: true } },
              required: ['reset'],
              additionalProperties: false,
            },
          },
        },
      },
      async (request, reply) => {
        const parsed = passwordResetConfirmBodySchema.safeParse(request.body);
        if (!parsed.success)
          return sendProxyResult(reply, getRequestId(request), 400, {
            message: 'Invalid password reset request',
          });
        return proxyIdentity(request, reply, 'POST', '/auth/password-reset/confirm', parsed.data);
      },
    );

    app.post('/api/auth/logout', async (request, reply) =>
      proxyIdentity(request, reply, 'POST', '/auth/logout'),
    );
    app.post('/api/auth/logout-all', async (request, reply) =>
      proxyIdentity(request, reply, 'POST', '/auth/logout-all'),
    );
    app.get('/api/sessions', async (request, reply) =>
      proxyIdentity(request, reply, 'GET', '/sessions'),
    );
    app.delete<{ Params: { sessionId: string } }>(
      '/api/sessions/:sessionId',
      async (request, reply) => {
        if (!/^[a-f0-9]{24}$/.test(request.params.sessionId))
          return sendProxyResult(reply, getRequestId(request), 404, {
            message: 'Session not found',
          });
        return proxyIdentity(request, reply, 'DELETE', `/sessions/${request.params.sessionId}`);
      },
    );

    // TKT-023: mobile identity. Identity owns authentication, step-up (current password),
    // idempotency and every domain rule; the gateway validates transport shape and forwards the
    // caller's JWT. It never derives or injects a user id and never retries these calls.
    const mobileDeviceUpstream = (request: FastifyRequest, suffix = ''): string | undefined => {
      const params = mobileDeviceParamsSchema.safeParse(request.params);
      return params.success
        ? `/me/mobile-devices/${params.data.mobileDeviceId}${suffix}`
        : undefined;
    };
    const mobileQueryString = (
      query: unknown,
      schema: {
        safeParse(value: unknown): { success: true; data: object } | { success: false };
      },
    ) => {
      const parsed = schema.safeParse(query);
      if (!parsed.success) return undefined;
      const search = new URLSearchParams();
      for (const [name, value] of Object.entries(parsed.data)) {
        if (value !== undefined) search.set(name, String(value));
      }
      const text = search.toString();
      return text ? `?${text}` : '';
    };
    const mobileAuthRequired = (request: FastifyRequest, reply: FastifyReply): boolean => {
      const requestId = getRequestId(request);
      if (extractUserId(request.headers.authorization, env.JWT_SECRET, env)) return true;
      void sendProxyResult(reply, requestId, 401, {
        message: 'Authentication required',
        requestId,
      });
      return false;
    };
    const mobileBodyRoute = (options: {
      method: 'POST' | 'PATCH';
      url: string;
      summary: string;
      body: {
        safeParse(value: unknown): { success: true; data: object } | { success: false };
      };
      idempotent: boolean;
      successStatus: 200 | 201;
      response: z.ZodType;
      upstream: (request: FastifyRequest) => string | undefined;
    }) =>
      app.route({
        method: options.method,
        url: options.url,
        schema: {
          tags: ['Mobile identity'],
          summary: options.summary,
          security: [{ bearerAuth: [] }],
          response: { [options.successStatus]: jsonSchema(options.response) },
        },
        handler: async (request, reply) => {
          if (!mobileAuthRequired(request, reply)) return reply;
          const requestId = getRequestId(request);
          const upstream = options.upstream(request);
          if (!upstream)
            return sendProxyResult(reply, requestId, 404, { message: 'Mobile device not found' });
          if (
            options.idempotent &&
            !idempotencyKeyInputSchema.safeParse(request.headers['idempotency-key']).success
          )
            return sendProxyResult(reply, requestId, 400, {
              error: 'VALIDATION_ERROR',
              message: 'A valid Idempotency-Key header is required',
            });
          const parsed = options.body.safeParse(request.body);
          if (!parsed.success)
            return sendProxyResult(reply, requestId, 400, {
              error: 'VALIDATION_ERROR',
              message: 'Invalid request',
            });
          return proxyIdentity(request, reply, options.method, upstream, parsed.data);
        },
      });

    mobileBodyRoute({
      method: 'POST',
      url: '/api/me/mobile-devices/registration/challenge',
      summary: 'Create a mobile registration challenge (password step-up)',
      body: mobileRegistrationChallengeRequestSchema,
      idempotent: false,
      successStatus: 200,
      response: mobileRegistrationChallengeResponseSchema,
      upstream: () => '/me/mobile-devices/registration/challenge',
    });
    mobileBodyRoute({
      method: 'POST',
      url: '/api/me/mobile-devices/registration/confirm',
      summary: 'Confirm mobile registration with proof of possession (Idempotency-Key required)',
      body: mobileRegistrationConfirmRequestSchema,
      idempotent: true,
      successStatus: 201,
      response: mobileDeviceResponseSchema,
      upstream: () => '/me/mobile-devices/registration/confirm',
    });
    app.get(
      '/api/me/mobile-devices',
      {
        schema: {
          tags: ['Mobile identity'],
          summary: 'List the caller mobile devices',
          security: [{ bearerAuth: [] }],
          response: { 200: jsonSchema(mobileDeviceListResponseSchema) },
        },
      },
      async (request, reply) => {
        if (!mobileAuthRequired(request, reply)) return reply;
        const search = mobileQueryString(request.query, mobileDeviceListQuerySchema);
        if (search === undefined)
          return sendProxyResult(reply, getRequestId(request), 400, {
            error: 'VALIDATION_ERROR',
            message: 'Invalid request',
          });
        return proxyIdentity(request, reply, 'GET', `/me/mobile-devices${search}`);
      },
    );
    app.get(
      '/api/me/mobile-devices/:mobileDeviceId',
      {
        schema: {
          tags: ['Mobile identity'],
          summary: 'Read one mobile device',
          security: [{ bearerAuth: [] }],
          response: { 200: jsonSchema(mobileDeviceResponseSchema) },
        },
      },
      async (request, reply) => {
        if (!mobileAuthRequired(request, reply)) return reply;
        const upstream = mobileDeviceUpstream(request);
        if (!upstream)
          return sendProxyResult(reply, getRequestId(request), 404, {
            message: 'Mobile device not found',
          });
        return proxyIdentity(request, reply, 'GET', upstream);
      },
    );
    mobileBodyRoute({
      method: 'PATCH',
      url: '/api/me/mobile-devices/:mobileDeviceId',
      summary: 'Update mobile device metadata (Idempotency-Key required)',
      body: mobileDevicePatchRequestSchema,
      idempotent: true,
      successStatus: 200,
      response: mobileDeviceResponseSchema,
      upstream: (request) => mobileDeviceUpstream(request),
    });
    mobileBodyRoute({
      method: 'POST',
      url: '/api/me/mobile-devices/:mobileDeviceId/credentials/rotate/challenge',
      summary: 'Create a credential rotation challenge (password step-up)',
      body: mobileRotationChallengeRequestSchema,
      idempotent: false,
      successStatus: 200,
      response: mobileRotationChallengeResponseSchema,
      upstream: (request) => mobileDeviceUpstream(request, '/credentials/rotate/challenge'),
    });
    mobileBodyRoute({
      method: 'POST',
      url: '/api/me/mobile-devices/:mobileDeviceId/credentials/rotate/confirm',
      summary: 'Confirm credential rotation with dual proofs (Idempotency-Key required)',
      body: mobileRotationConfirmRequestSchema,
      idempotent: true,
      successStatus: 200,
      response: mobileDeviceResponseSchema,
      upstream: (request) => mobileDeviceUpstream(request, '/credentials/rotate/confirm'),
    });
    mobileBodyRoute({
      method: 'POST',
      url: '/api/me/mobile-devices/:mobileDeviceId/revoke',
      summary: 'Revoke a mobile device (password step-up, Idempotency-Key required)',
      body: mobileRevokeRequestSchema,
      idempotent: true,
      successStatus: 200,
      response: mobileDeviceResponseSchema,
      upstream: (request) => mobileDeviceUpstream(request, '/revoke'),
    });
    mobileBodyRoute({
      method: 'POST',
      url: '/api/me/mobile-devices/:mobileDeviceId/compromise',
      summary: 'Report a mobile device as compromised (password step-up, Idempotency-Key required)',
      body: mobileCompromiseRequestSchema,
      idempotent: true,
      successStatus: 200,
      response: mobileDeviceResponseSchema,
      upstream: (request) => mobileDeviceUpstream(request, '/compromise'),
    });
    app.get(
      '/api/me/mobile-devices/:mobileDeviceId/security-events',
      {
        schema: {
          tags: ['Mobile identity'],
          summary: 'List mobile device security events',
          security: [{ bearerAuth: [] }],
          response: { 200: jsonSchema(mobileSecurityEventListResponseSchema) },
        },
      },
      async (request, reply) => {
        if (!mobileAuthRequired(request, reply)) return reply;
        const requestId = getRequestId(request);
        const upstream = mobileDeviceUpstream(request, '/security-events');
        if (!upstream)
          return sendProxyResult(reply, requestId, 404, { message: 'Mobile device not found' });
        const search = mobileQueryString(
          request.query,
          mobileSecurityEventListQuerySchema as unknown as typeof mobileDeviceListQuerySchema,
        );
        if (search === undefined)
          return sendProxyResult(reply, requestId, 400, {
            error: 'VALIDATION_ERROR',
            message: 'Invalid request',
          });
        return proxyIdentity(request, reply, 'GET', `${upstream}${search}`);
      },
    );

    app.post(
      '/api/vehicles',
      {
        schema: {
          tags: ['Vehicles'],
          summary: 'Create vehicle (verified email required)',
          security: [{ bearerAuth: [] }],
          body: vehicleBodyJsonSchema(jsonSchema(vehicleCreateBodySchema)),
          response: {
            ...vehicleCommonErrors,
            201: {
              ...jsonSchema(vehicleCreateResponseSchema),
              example: {
                vehicleId: vehicleResponseExample.id,
                message: 'Vehicle created',
                data: vehicleResponseExample,
                requestId: 'request-1',
              },
            },
          },
        },
      },
      async (request, reply) => {
        const parsed = vehicleCreateBodySchema.safeParse(request.body);
        if (!parsed.success)
          return sendProxyResult(reply, getRequestId(request), 400, {
            message: 'Invalid vehicle data',
          });
        return proxyVehicle(request, reply, 'POST', '/vehicles', parsed.data);
      },
    );

    app.get(
      '/api/vehicles',
      {
        schema: {
          tags: ['Vehicles'],
          summary: 'List vehicles (verified email required)',
          security: [{ bearerAuth: [] }],
          querystring: jsonSchema(vehicleListQueryInputSchema),
          response: {
            ...vehicleCommonErrors,
            200: {
              ...jsonSchema(vehicleListResponseSchema),
              example: {
                vehicles: [vehicleResponseExample],
                page: { nextCursor: null },
                requestId: 'request-1',
              },
            },
          },
        },
      },
      async (request, reply) => {
        const parsed = vehicleListQueryInputSchema.safeParse(request.query);
        if (!parsed.success)
          return sendProxyResult(reply, getRequestId(request), 400, {
            message: 'Invalid vehicle query',
          });
        const userId = extractUserId(request.headers.authorization, env.JWT_SECRET, env);
        const query = new URLSearchParams({ userId: userId ?? '' });
        if (parsed.data.limit !== undefined) query.set('limit', String(parsed.data.limit));
        if (parsed.data.cursor !== undefined) query.set('cursor', parsed.data.cursor);
        if (parsed.data.role !== undefined) query.set('role', parsed.data.role);
        return proxyVehicle(request, reply, 'GET', `/vehicles?${query.toString()}`);
      },
    );

    app.get<{ Params: { vehicleId: string } }>(
      '/api/vehicles/:vehicleId',
      {
        schema: {
          tags: ['Vehicles'],
          summary: 'Get vehicle (verified email required)',
          security: [{ bearerAuth: [] }],
          params: jsonSchema(vehicleIdParamsInputSchema),
          response: {
            ...vehicleCommonErrors,
            404: vehicleNotFoundErrorResponse,
            200: {
              ...jsonSchema(vehicleDetailResponseSchema),
              example: { ...vehicleResponseExample, role: 'MEMBER', requestId: 'request-1' },
            },
          },
        },
      },
      async (request, reply) => {
        const params = vehicleIdParamsInputSchema.safeParse(request.params);
        if (!params.success || !zodEmptyQuery(request.query))
          return sendProxyResult(reply, getRequestId(request), 400, {
            message: 'Invalid vehicle request',
          });
        const userId = extractUserId(request.headers.authorization, env.JWT_SECRET, env);
        return proxyVehicle(
          request,
          reply,
          'GET',
          `/vehicles/${params.data.vehicleId}?userId=${userId ?? ''}`,
        );
      },
    );

    app.patch<{ Params: { vehicleId: string } }>(
      '/api/vehicles/:vehicleId',
      {
        schema: {
          tags: ['Vehicles'],
          summary: 'Update vehicle fields (canonical owner only, verified email required)',
          description:
            'Partial update: omitted fields are preserved, null clears optional fields, and ' +
            'name cannot be null. At least one field is required.',
          security: [{ bearerAuth: [] }],
          params: jsonSchema(vehicleIdParamsInputSchema),
          body: vehicleBodyJsonSchema(jsonSchema(vehicleUpdateBodySchema)),
          response: {
            ...vehicleCommonErrors,
            403: vehicleOwnerOnlyErrorResponse,
            404: vehicleNotFoundErrorResponse,
            409: vehicleConflictErrorResponse,
            200: {
              ...jsonSchema(vehicleUpdateResponseSchema),
              example: {
                vehicleId: vehicleResponseExample.id,
                message: 'Vehicle updated',
                data: { ...vehicleResponseExample, trim: 'i Touring', engine: null },
                requestId: 'request-1',
              },
            },
          },
        },
      },
      async (request, reply) => {
        const params = vehicleIdParamsInputSchema.safeParse(request.params);
        const body = vehicleUpdateBodySchema.safeParse(request.body);
        if (!params.success || !body.success || !zodEmptyQuery(request.query))
          return sendProxyResult(reply, getRequestId(request), 400, {
            message: 'Invalid vehicle data',
          });
        return proxyVehicle(
          request,
          reply,
          'PATCH',
          `/vehicles/${params.data.vehicleId}`,
          body.data,
        );
      },
    );

    app.delete<{ Params: { vehicleId: string } }>(
      '/api/vehicles/:vehicleId',
      {
        schema: {
          tags: ['Vehicles'],
          summary: 'Archive vehicle (canonical owner only, verified email required)',
          description:
            'Logical, idempotent archive. The body is optional; `{ "reason": "..." }` may be ' +
            'sent as application/json. Repeating the request returns the original archive ' +
            'record. Archiving blocks new Vehicle-evaluated authorizations and device linking ' +
            'but does not delete Device records or revoke already issued BLE credentials.',
          security: [{ bearerAuth: [] }],
          params: jsonSchema(vehicleIdParamsInputSchema),
          response: {
            ...vehicleCommonErrors,
            403: vehicleOwnerOnlyErrorResponse,
            404: vehicleNotFoundErrorResponse,
            409: vehicleConflictErrorResponse,
            200: {
              ...jsonSchema(vehicleArchiveResponseSchema),
              example: {
                vehicleId: vehicleResponseExample.id,
                status: 'ARCHIVED',
                archivedAt: '2026-11-26T12:00:00.000Z',
                message: 'Vehicle archived',
                requestId: 'request-1',
              },
            },
          },
        },
      },
      async (request, reply) => {
        const params = vehicleIdParamsInputSchema.safeParse(request.params);
        const body = vehicleArchiveBodySchema.safeParse(request.body);
        if (!params.success || !body.success || !zodEmptyQuery(request.query))
          return sendProxyResult(reply, getRequestId(request), 400, {
            message: 'Invalid vehicle archive request',
          });
        return proxyVehicle(
          request,
          reply,
          'DELETE',
          `/vehicles/${params.data.vehicleId}`,
          body.data ?? {},
        );
      },
    );

    // Instance-local issuance limit on top of the global one: per authenticated user (JWT
    // subject, verified locally without I/O) and, complementarily, per client IP.
    const invitationIssuanceRateLimit = async (request: FastifyRequest, reply: FastifyReply) => {
      const windowMs = env.INVITATION_RATE_LIMIT_WINDOW_SECONDS * 1000;
      const byIp = rateLimiter.consume(
        `${request.ip}:invitation-issue`,
        env.INVITATION_IP_RATE_LIMIT_MAX,
        windowMs,
      );
      const userId =
        byIp === undefined
          ? extractUserId(request.headers.authorization, env.JWT_SECRET, env)
          : undefined;
      const retryAfter =
        byIp ??
        (userId
          ? rateLimiter.consume(
              `user:${userId}:invitation-issue`,
              env.INVITATION_RATE_LIMIT_MAX,
              windowMs,
            )
          : undefined);
      if (retryAfter === undefined) return;
      reply.header('retry-after', retryAfter);
      await reply
        .code(429)
        .send(
          normalizeErrorResponse(
            429,
            { error: 'RATE_LIMITED', message: 'Too many invitation requests' },
            getRequestId(request),
          ),
        );
    };

    const invitationExample = {
      invitationId: '507f1f77bcf86cd799439013',
      vehicleId: vehicleResponseExample.id,
      inviterUserId: vehicleResponseExample.ownerUserId,
      inviteeUserId: '507f1f77bcf86cd799439014',
      permissions: ['vehicle:read'],
      status: 'PENDING',
      expiresAt: '2026-12-03T12:00:00.000Z',
      createdAt: '2026-11-26T12:00:00.000Z',
      acceptedAt: null,
      revokedAt: null,
      revokeReason: null,
    };
    const membershipExample = {
      membershipId: '507f1f77bcf86cd799439016',
      vehicleId: vehicleResponseExample.id,
      userId: '507f1f77bcf86cd799439014',
      role: 'MEMBER',
      permissions: ['vehicle:read'],
      status: 'ACTIVE',
    };
    const memberExample = {
      ...membershipExample,
      createdAt: '2026-11-26T12:00:00.000Z',
      suspendedAt: null,
      revokedAt: null,
    };
    const invitationNotFoundErrorResponse = vehicleErrorResponseWithExample(
      'NOT_FOUND',
      'Invitation not found',
    );
    const membershipNotFoundErrorResponse = vehicleErrorResponseWithExample(
      'NOT_FOUND',
      'Membership not found',
    );
    const invitationAuthorityErrorResponse = {
      ...vehicleErrorResponseWithExample('FORBIDDEN', 'Insufficient permissions to invite members'),
      description:
        'Email not verified (EMAIL_NOT_VERIFIED), or caller can read the vehicle but lacks ' +
        'invitation authority or tries to delegate a permission they may not delegate (FORBIDDEN)',
    };
    const invitationConflictErrorResponse = vehicleErrorResponseWithExample(
      'CONFLICT',
      'A pending invitation already exists for this user',
    );
    const membershipConflictErrorResponse = {
      ...vehicleErrorResponseWithExample('CONFLICT', 'Cannot suspend membership in status REVOKED'),
      description:
        'OWNER membership, incompatible membership state, archived vehicle, or concurrent change',
    };
    /** Upstream list query; the actor is always derived from the verified JWT. */
    const actorListQuery = (
      request: FastifyRequest,
      query: {
        limit?: number;
        cursor?: string;
        status?: string;
        includeArchived?: boolean | string;
      },
    ): string => {
      const userId = extractUserId(request.headers.authorization, env.JWT_SECRET, env);
      const params = new URLSearchParams({ userId: userId ?? '' });
      if (query.limit !== undefined) params.set('limit', String(query.limit));
      if (query.cursor !== undefined) params.set('cursor', query.cursor);
      if (query.status !== undefined) params.set('status', query.status);
      if (query.includeArchived !== undefined) {
        params.set('includeArchived', String(query.includeArchived));
      }
      return params.toString();
    };

    app.post<{ Params: { vehicleId: string } }>(
      '/api/vehicles/:vehicleId/invitations',
      {
        onRequest: invitationIssuanceRateLimit,
        schema: {
          tags: ['Invitations'],
          summary: 'Create invitation (owner or authorized delegate, verified email required)',
          description:
            'The issuer is derived from the JWT. The canonical owner may delegate any delegable ' +
            'permission; a MEMBER holding vehicle:manage or invitation:create directly may only ' +
            'delegate vehicle:read, device:read or module:read that they hold directly. A ' +
            'duplicate valid pending invitation is 409 and is never overwritten: revoke it and ' +
            'issue a new one. Rate limited per authenticated user and per IP (429 + Retry-After).',
          security: [{ bearerAuth: [] }],
          params: jsonSchema(vehicleIdParamsInputSchema),
          body: jsonSchema(invitationCreateBodySchema),
          response: {
            ...vehicleCommonErrors,
            403: invitationAuthorityErrorResponse,
            404: vehicleNotFoundErrorResponse,
            409: invitationConflictErrorResponse,
            201: {
              ...jsonSchema(invitationCreateResponseSchema),
              example: {
                invitationId: invitationExample.invitationId,
                status: 'PENDING',
                message: 'Invitation created',
                data: invitationExample,
                requestId: 'request-1',
              },
            },
          },
        },
      },
      async (request, reply) => {
        const params = vehicleIdParamsInputSchema.safeParse(request.params);
        const body = invitationCreateBodySchema.safeParse(request.body);
        if (!params.success || !body.success || !zodEmptyQuery(request.query))
          return sendProxyResult(reply, getRequestId(request), 400, {
            message: 'Invalid invitation data',
          });
        return proxyVehicle(
          request,
          reply,
          'POST',
          `/vehicles/${params.data.vehicleId}/invitations`,
          body.data,
          env.VEHICLE_SERVICE_URL,
          'inviterUserId',
        );
      },
    );

    app.get<{ Params: { vehicleId: string } }>(
      '/api/vehicles/:vehicleId/invitations',
      {
        schema: {
          tags: ['Invitations'],
          summary: 'List invitations issued for a vehicle (verified email required)',
          description:
            'The canonical owner sees every invitation of the vehicle; an authorized delegate ' +
            'only those issued through their current membership. Keyset pagination ' +
            '(createdAt ASC, _id ASC); status is the effective state.',
          security: [{ bearerAuth: [] }],
          params: jsonSchema(vehicleIdParamsInputSchema),
          querystring: jsonSchema(vehicleInvitationListQueryInputSchema),
          response: {
            ...vehicleCommonErrors,
            403: invitationAuthorityErrorResponse,
            404: vehicleNotFoundErrorResponse,
            200: {
              ...jsonSchema(vehicleInvitationListResponseSchema),
              example: {
                invitations: [invitationExample],
                page: { nextCursor: null },
                requestId: 'request-1',
              },
            },
          },
        },
      },
      async (request, reply) => {
        const params = vehicleIdParamsInputSchema.safeParse(request.params);
        const query = vehicleInvitationListQueryInputSchema.safeParse(request.query);
        if (!params.success || !query.success)
          return sendProxyResult(reply, getRequestId(request), 400, {
            message: 'Invalid invitation query',
          });
        return proxyVehicle(
          request,
          reply,
          'GET',
          `/vehicles/${params.data.vehicleId}/invitations?${actorListQuery(request, query.data)}`,
        );
      },
    );

    app.get(
      '/api/invitations',
      {
        schema: {
          tags: ['Invitations'],
          summary: 'List invitations received by the caller (verified email required)',
          description:
            "Only the caller's own invitations; no prior membership is required. Without status " +
            'only effective PENDING invitations are listed.',
          security: [{ bearerAuth: [] }],
          querystring: jsonSchema(receivedInvitationListQueryInputSchema),
          response: {
            ...vehicleCommonErrors,
            200: {
              ...jsonSchema(receivedInvitationListResponseSchema),
              example: {
                invitations: [
                  {
                    invitationId: invitationExample.invitationId,
                    vehicleId: vehicleResponseExample.id,
                    vehicleName: vehicleResponseExample.name,
                    permissions: ['vehicle:read'],
                    status: 'PENDING',
                    expiresAt: invitationExample.expiresAt,
                    createdAt: invitationExample.createdAt,
                  },
                ],
                page: { nextCursor: null },
                requestId: 'request-1',
              },
            },
          },
        },
      },
      async (request, reply) => {
        const query = receivedInvitationListQueryInputSchema.safeParse(request.query);
        if (!query.success)
          return sendProxyResult(reply, getRequestId(request), 400, {
            message: 'Invalid invitation query',
          });
        return proxyVehicle(
          request,
          reply,
          'GET',
          `/invitations?${actorListQuery(request, query.data)}`,
        );
      },
    );

    app.post<{ Params: { invitationId: string } }>(
      '/api/invitations/:invitationId/accept',
      {
        schema: {
          tags: ['Invitations'],
          summary: 'Accept invitation (verified email required)',
          description:
            'Only the invitee may accept. Inexistent or foreign invitations are 404; own ' +
            'non-pending or expired invitations are 409. If the issuer no longer holds the ' +
            'delegated authority the invitation is durably revoked (issuer_authority_lost) and ' +
            'the acceptance is rejected with 409.',
          security: [{ bearerAuth: [] }],
          params: jsonSchema(invitationIdParamsInputSchema),
          body: jsonSchema(invitationAcceptBodySchema),
          response: {
            ...vehicleCommonErrors,
            404: invitationNotFoundErrorResponse,
            409: vehicleErrorResponseWithExample('CONFLICT', 'Invitation is no longer pending'),
            200: {
              ...jsonSchema(invitationAcceptResponseSchema),
              example: {
                accepted: true,
                vehicleId: vehicleResponseExample.id,
                message: 'Invitation accepted',
                data: membershipExample,
                requestId: 'request-1',
              },
            },
          },
        },
      },
      async (request, reply) => {
        const params = invitationIdParamsInputSchema.safeParse(request.params);
        const body = invitationAcceptBodySchema.safeParse(request.body);
        if (!params.success || !body.success || !zodEmptyQuery(request.query))
          return sendProxyResult(reply, getRequestId(request), 400, {
            message: 'Invalid invitation data',
          });
        return proxyVehicle(
          request,
          reply,
          'POST',
          `/invitations/${params.data.invitationId}/accept`,
          body.data,
        );
      },
    );

    app.delete<{ Params: { vehicleId: string; invitationId: string } }>(
      '/api/vehicles/:vehicleId/invitations/:invitationId',
      {
        schema: {
          tags: ['Invitations'],
          summary: 'Revoke a pending invitation (verified email required)',
          description:
            'The canonical owner may revoke any pending invitation of the vehicle; an ' +
            'authorized delegate only those issued through their current membership. The body ' +
            'is optional; `{ "reason": "..." }` may be sent. Repeating returns the original ' +
            'revocation unchanged.',
          security: [{ bearerAuth: [] }],
          params: jsonSchema(invitationRevokeParamsInputSchema),
          response: {
            ...vehicleCommonErrors,
            403: invitationAuthorityErrorResponse,
            404: invitationNotFoundErrorResponse,
            409: vehicleErrorResponseWithExample('CONFLICT', 'Invitation already expired'),
            200: {
              ...jsonSchema(invitationRevokeResponseSchema),
              example: {
                invitationId: invitationExample.invitationId,
                status: 'REVOKED',
                message: 'Invitation revoked',
                data: {
                  ...invitationExample,
                  status: 'REVOKED',
                  revokedAt: '2026-11-26T13:00:00.000Z',
                  revokeReason: 'Wrong recipient',
                },
                requestId: 'request-1',
              },
            },
          },
        },
      },
      async (request, reply) => {
        const params = invitationRevokeParamsInputSchema.safeParse(request.params);
        const body = invitationRevokeBodySchema.safeParse(request.body);
        if (!params.success || !body.success || !zodEmptyQuery(request.query))
          return sendProxyResult(reply, getRequestId(request), 400, {
            message: 'Invalid invitation revocation request',
          });
        return proxyVehicle(
          request,
          reply,
          'DELETE',
          `/vehicles/${params.data.vehicleId}/invitations/${params.data.invitationId}`,
          body.data ?? {},
        );
      },
    );

    app.get<{ Params: { vehicleId: string } }>(
      '/api/vehicles/:vehicleId/members',
      {
        schema: {
          tags: ['Members'],
          summary: 'List vehicle members (canonical owner only, verified email required)',
          description:
            'Defaults to ACTIVE and SUSPENDED members; REVOKED history requires status=REVOKED. ' +
            'Keyset pagination (createdAt ASC, _id ASC).',
          security: [{ bearerAuth: [] }],
          params: jsonSchema(vehicleIdParamsInputSchema),
          querystring: jsonSchema(memberListQueryInputSchema),
          response: {
            ...vehicleCommonErrors,
            403: vehicleOwnerOnlyErrorResponse,
            404: vehicleNotFoundErrorResponse,
            200: {
              ...jsonSchema(memberListResponseSchema),
              example: {
                members: [memberExample],
                page: { nextCursor: null },
                requestId: 'request-1',
              },
            },
          },
        },
      },
      async (request, reply) => {
        const params = vehicleIdParamsInputSchema.safeParse(request.params);
        const query = memberListQueryInputSchema.safeParse(request.query);
        if (!params.success || !query.success)
          return sendProxyResult(reply, getRequestId(request), 400, {
            message: 'Invalid member query',
          });
        return proxyVehicle(
          request,
          reply,
          'GET',
          `/vehicles/${params.data.vehicleId}/members?${actorListQuery(request, query.data)}`,
        );
      },
    );

    const memberMutationSchema = (
      summary: string,
      description: string,
      example: { status: string } & Record<string, unknown>,
      message: string,
      body?: Record<string, unknown>,
    ) => ({
      tags: ['Members'],
      summary,
      description,
      security: [{ bearerAuth: [] }],
      params: jsonSchema(memberParamsInputSchema),
      ...(body ? { body } : {}),
      response: {
        ...vehicleCommonErrors,
        403: vehicleOwnerOnlyErrorResponse,
        404: membershipNotFoundErrorResponse,
        409: membershipConflictErrorResponse,
        200: {
          ...jsonSchema(memberMutationResponseSchema),
          example: {
            membershipId: memberExample.membershipId,
            status: example.status,
            message,
            data: example,
            requestId: 'request-1',
          },
        },
      },
    });
    type MemberRoute = { Params: { vehicleId: string; membershipId: string } };

    app.patch<MemberRoute>(
      '/api/vehicles/:vehicleId/members/:membershipId',
      {
        schema: memberMutationSchema(
          'Replace member base permissions (canonical owner only, verified email required)',
          'Replaces the complete permission set (empty allowed) of an ACTIVE or SUSPENDED MEMBER. ' +
            'Role, identity, status and audit fields cannot be changed and the OWNER membership ' +
            'is never a valid target. AccessGrants are independent and are not revoked; pending ' +
            'invitations issued by the member that the new set no longer authorizes are revoked.',
          { ...memberExample, permissions: ['vehicle:read', 'device:read'] },
          'Member permissions updated',
          jsonSchema(memberPermissionsUpdateBodySchema),
        ),
      },
      async (request, reply) => {
        const params = memberParamsInputSchema.safeParse(request.params);
        const body = memberPermissionsUpdateBodySchema.safeParse(request.body);
        if (!params.success || !body.success || !zodEmptyQuery(request.query))
          return sendProxyResult(reply, getRequestId(request), 400, {
            message: 'Invalid member permissions',
          });
        return proxyVehicle(
          request,
          reply,
          'PATCH',
          `/vehicles/${params.data.vehicleId}/members/${params.data.membershipId}`,
          body.data,
        );
      },
    );

    app.post<MemberRoute>(
      '/api/vehicles/:vehicleId/members/:membershipId/suspend',
      {
        schema: memberMutationSchema(
          'Suspend member (canonical owner only, verified email required)',
          "ACTIVE → SUSPENDED. Access is blocked, the membership's active AccessGrants and " +
            'pending issued invitations are revoked in the same transaction, and base ' +
            'permissions are kept. Optional body `{ "reason": "..." }`. Credentials already ' +
            'stored on physical devices are not invalidated by this operation.',
          { ...memberExample, status: 'SUSPENDED', suspendedAt: '2026-11-26T13:00:00.000Z' },
          'Member suspended',
        ),
      },
      async (request, reply) => {
        const params = memberParamsInputSchema.safeParse(request.params);
        const body = memberTransitionBodySchema.safeParse(request.body);
        if (!params.success || !body.success || !zodEmptyQuery(request.query))
          return sendProxyResult(reply, getRequestId(request), 400, {
            message: 'Invalid member suspension request',
          });
        return proxyVehicle(
          request,
          reply,
          'POST',
          `/vehicles/${params.data.vehicleId}/members/${params.data.membershipId}/suspend`,
          body.data ?? {},
        );
      },
    );

    app.post<MemberRoute>(
      '/api/vehicles/:vehicleId/members/:membershipId/reactivate',
      {
        schema: memberMutationSchema(
          'Reactivate suspended member (canonical owner only, verified email required)',
          'SUSPENDED → ACTIVE with the current base permissions only; revoked AccessGrants and ' +
            'invitations are not restored. REVOKED memberships cannot be reactivated. The body ' +
            'is optional and must be `{}` when sent.',
          memberExample,
          'Member reactivated',
        ),
      },
      async (request, reply) => {
        const params = memberParamsInputSchema.safeParse(request.params);
        const body = memberReactivateBodySchema.safeParse(request.body);
        if (!params.success || !body.success || !zodEmptyQuery(request.query))
          return sendProxyResult(reply, getRequestId(request), 400, {
            message: 'Invalid member reactivation request',
          });
        return proxyVehicle(
          request,
          reply,
          'POST',
          `/vehicles/${params.data.vehicleId}/members/${params.data.membershipId}/reactivate`,
          body.data ?? {},
        );
      },
    );

    app.delete<MemberRoute>(
      '/api/vehicles/:vehicleId/members/:membershipId',
      {
        schema: memberMutationSchema(
          'Revoke member (canonical owner only, verified email required)',
          'Terminal revocation of an ACTIVE or SUSPENDED MEMBER, revoking its AccessGrants and ' +
            'pending issued invitations in the same transaction. Optional body ' +
            '`{ "reason": "..." }`. Repeating returns the original revocation unchanged. ' +
            'Credentials already stored on physical devices are not invalidated immediately.',
          { ...memberExample, status: 'REVOKED', revokedAt: '2026-11-26T13:00:00.000Z' },
          'Member revoked',
        ),
      },
      async (request, reply) => {
        const params = memberParamsInputSchema.safeParse(request.params);
        const body = memberTransitionBodySchema.safeParse(request.body);
        if (!params.success || !body.success || !zodEmptyQuery(request.query))
          return sendProxyResult(reply, getRequestId(request), 400, {
            message: 'Invalid member revocation request',
          });
        return proxyVehicle(
          request,
          reply,
          'DELETE',
          `/vehicles/${params.data.vehicleId}/members/${params.data.membershipId}`,
          body.data ?? {},
        );
      },
    );

    app.post<{ Params: { vehicleId: string } }>(
      '/api/vehicles/:vehicleId/members/leave',
      {
        schema: {
          tags: ['Members'],
          summary: 'Leave a vehicle voluntarily (own MEMBER membership, verified email required)',
          description:
            "Revokes the caller's own ACTIVE or SUSPENDED MEMBER membership identified by the " +
            'required `membershipId` (reason member_left), with its AccessGrants and pending ' +
            'issued invitations. The membership must belong to the caller and to the vehicle. ' +
            'Repeating returns it unchanged and never affects a later membership. The canonical ' +
            'owner cannot leave (409).',
          security: [{ bearerAuth: [] }],
          params: jsonSchema(vehicleIdParamsInputSchema),
          body: jsonSchema(memberLeaveBodySchema),
          response: {
            ...vehicleCommonErrors,
            404: membershipNotFoundErrorResponse,
            409: vehicleErrorResponseWithExample(
              'CONFLICT',
              'The vehicle owner cannot leave the vehicle',
            ),
            200: {
              ...jsonSchema(memberLeaveResponseSchema),
              example: {
                membershipId: membershipExample.membershipId,
                status: 'REVOKED',
                message: 'Left vehicle',
                data: { ...membershipExample, status: 'REVOKED' },
                requestId: 'request-1',
              },
            },
          },
        },
      },
      async (request, reply) => {
        const params = vehicleIdParamsInputSchema.safeParse(request.params);
        const body = memberLeaveBodySchema.safeParse(request.body);
        if (!params.success || !body.success || !zodEmptyQuery(request.query))
          return sendProxyResult(reply, getRequestId(request), 400, {
            message: 'Invalid leave request',
          });
        return proxyVehicle(
          request,
          reply,
          'POST',
          `/vehicles/${params.data.vehicleId}/members/leave`,
          body.data,
        );
      },
    );

    type VehicleModuleRoute = { Params: { vehicleId: string; moduleId: string } };
    type VehicleModuleConfigurationRoute = {
      Params: { vehicleId: string; moduleId: string; version: string };
    };
    const moduleMutationHeaders = requiredIdempotencyKeyHeadersJsonSchema;
    const moduleResponseSchema = jsonSchema(vehicleModuleSchema);
    const openObjectResponseSchema = { type: 'object', additionalProperties: true } as const;
    const validModuleMutation = (request: FastifyRequest): boolean =>
      idempotencyKeyInputSchema.safeParse(request.headers['idempotency-key']).success &&
      zodEmptyQuery(request.query);

    app.post<{ Params: { vehicleId: string } }>('/api/vehicles/:vehicleId/modules', {
      schema: {
        tags: ['Automation'],
        summary: 'Create a vehicle automation module',
        security: [{ bearerAuth: [] }],
        headers: moduleMutationHeaders,
        params: jsonSchema(vehicleIdParamsInputSchema),
        body: jsonSchema(moduleCreateRequestSchema),
        response: {
          ...vehicleCommonErrors,
          200: moduleResponseSchema,
          201: moduleResponseSchema,
        },
      },
      handler: async (request, reply) => {
        const params = vehicleIdParamsInputSchema.safeParse(request.params);
        const body = moduleCreateRequestSchema.safeParse(request.body);
        if (!params.success || !body.success || !validModuleMutation(request))
          return sendProxyResult(reply, getRequestId(request), 400, {
            message: 'Invalid module creation request or Idempotency-Key',
          });
        return proxyAutomation(
          request,
          reply,
          'POST',
          `/vehicles/${params.data.vehicleId}/modules`,
          body.data,
        );
      },
    });

    app.get<{ Params: { vehicleId: string } }>('/api/vehicles/:vehicleId/modules', {
      schema: {
        tags: ['Automation'],
        summary: 'List authorized vehicle automation modules',
        security: [{ bearerAuth: [] }],
        params: jsonSchema(vehicleIdParamsInputSchema),
        querystring: jsonSchema(moduleListQuerySchema),
        response: { ...vehicleCommonErrors, 200: jsonSchema(moduleListResponseSchema) },
      },
      handler: async (request, reply) => {
        const params = vehicleIdParamsInputSchema.safeParse(request.params);
        const query = moduleListQuerySchema.safeParse(request.query);
        if (!params.success || !query.success)
          return sendProxyResult(reply, getRequestId(request), 400, {
            message: 'Invalid module list query',
          });
        return proxyAutomation(
          request,
          reply,
          'GET',
          `/vehicles/${params.data.vehicleId}/modules?${actorListQuery(request, query.data)}`,
        );
      },
    });

    app.get<VehicleModuleRoute>('/api/vehicles/:vehicleId/modules/:moduleId', {
      schema: {
        tags: ['Automation'],
        summary: 'Get a vehicle automation module',
        security: [{ bearerAuth: [] }],
        params: jsonSchema(moduleParamsSchema),
        response: { ...vehicleCommonErrors, 200: moduleResponseSchema },
      },
      handler: async (request, reply) => {
        const params = moduleParamsSchema.safeParse(request.params);
        if (!params.success || !zodEmptyQuery(request.query))
          return sendProxyResult(reply, getRequestId(request), 400, {
            message: 'Invalid module request',
          });
        const userId = extractUserId(request.headers.authorization, env.JWT_SECRET, env);
        return proxyAutomation(
          request,
          reply,
          'GET',
          `/vehicles/${params.data.vehicleId}/modules/${params.data.moduleId}?userId=${userId ?? ''}`,
        );
      },
    });

    app.patch<VehicleModuleRoute>('/api/vehicles/:vehicleId/modules/:moduleId', {
      schema: {
        tags: ['Automation'],
        summary: 'Update automation module metadata',
        security: [{ bearerAuth: [] }],
        headers: moduleMutationHeaders,
        params: jsonSchema(moduleParamsSchema),
        body: jsonSchema(moduleMetadataUpdateRequestSchema),
        response: { ...vehicleCommonErrors, 200: moduleResponseSchema },
      },
      handler: async (request, reply) => {
        const params = moduleParamsSchema.safeParse(request.params);
        const body = moduleMetadataUpdateRequestSchema.safeParse(request.body);
        if (!params.success || !body.success || !validModuleMutation(request))
          return sendProxyResult(reply, getRequestId(request), 400, {
            message: 'Invalid module metadata request or Idempotency-Key',
          });
        return proxyAutomation(
          request,
          reply,
          'PATCH',
          `/vehicles/${params.data.vehicleId}/modules/${params.data.moduleId}`,
          body.data,
        );
      },
    });

    const registerModuleStatusMutation = (
      action: 'enable' | 'disable',
      bodySchema: typeof moduleEnableRequestSchema | typeof moduleDisableRequestSchema,
    ) => {
      app.post<VehicleModuleRoute>(`/api/vehicles/:vehicleId/modules/:moduleId/${action}`, {
        schema: {
          tags: ['Automation'],
          summary: `${action === 'enable' ? 'Enable' : 'Disable'} an automation module`,
          security: [{ bearerAuth: [] }],
          headers: moduleMutationHeaders,
          params: jsonSchema(moduleParamsSchema),
          body: jsonSchema(bodySchema),
          response: { ...vehicleCommonErrors, 200: moduleResponseSchema },
        },
        handler: async (request, reply) => {
          const params = moduleParamsSchema.safeParse(request.params);
          const body = bodySchema.safeParse(request.body);
          if (!params.success || !body.success || !validModuleMutation(request))
            return sendProxyResult(reply, getRequestId(request), 400, {
              message: `Invalid module ${action} request or Idempotency-Key`,
            });
          return proxyAutomation(
            request,
            reply,
            'POST',
            `/vehicles/${params.data.vehicleId}/modules/${params.data.moduleId}/${action}`,
            body.data,
          );
        },
      });
    };
    registerModuleStatusMutation('enable', moduleEnableRequestSchema);
    registerModuleStatusMutation('disable', moduleDisableRequestSchema);

    app.delete<VehicleModuleRoute>('/api/vehicles/:vehicleId/modules/:moduleId', {
      schema: {
        tags: ['Automation'],
        summary: 'Retire an automation module',
        security: [{ bearerAuth: [] }],
        headers: moduleMutationHeaders,
        params: jsonSchema(moduleParamsSchema),
        body: jsonSchema(moduleRetireRequestSchema),
        response: { ...vehicleCommonErrors, 200: moduleResponseSchema },
      },
      handler: async (request, reply) => {
        const params = moduleParamsSchema.safeParse(request.params);
        const body = moduleRetireRequestSchema.safeParse(request.body);
        if (!params.success || !body.success || !validModuleMutation(request))
          return sendProxyResult(reply, getRequestId(request), 400, {
            message: 'Invalid module retirement request or Idempotency-Key',
          });
        return proxyAutomation(
          request,
          reply,
          'DELETE',
          `/vehicles/${params.data.vehicleId}/modules/${params.data.moduleId}`,
          body.data,
        );
      },
    });

    app.post<VehicleModuleRoute>('/api/vehicles/:vehicleId/modules/:moduleId/configurations', {
      schema: {
        tags: ['Automation'],
        summary: 'Create an immutable module configuration version',
        security: [{ bearerAuth: [] }],
        headers: moduleMutationHeaders,
        params: jsonSchema(moduleParamsSchema),
        body: jsonSchema(moduleConfigurationCreateRequestSchema),
        response: {
          ...vehicleCommonErrors,
          200: openObjectResponseSchema,
          201: openObjectResponseSchema,
        },
      },
      handler: async (request, reply) => {
        const params = moduleParamsSchema.safeParse(request.params);
        const body = moduleConfigurationCreateRequestSchema.safeParse(request.body);
        if (!params.success || !body.success || !validModuleMutation(request))
          return sendProxyResult(reply, getRequestId(request), 400, {
            message: 'Invalid configuration request or Idempotency-Key',
          });
        return proxyAutomation(
          request,
          reply,
          'POST',
          `/vehicles/${params.data.vehicleId}/modules/${params.data.moduleId}/configurations`,
          body.data,
        );
      },
    });

    app.get<VehicleModuleRoute>('/api/vehicles/:vehicleId/modules/:moduleId/configurations', {
      schema: {
        tags: ['Automation'],
        summary: 'List module configuration versions',
        security: [{ bearerAuth: [] }],
        params: jsonSchema(moduleParamsSchema),
        response: { ...vehicleCommonErrors, 200: openObjectResponseSchema },
      },
      handler: async (request, reply) => {
        const params = moduleParamsSchema.safeParse(request.params);
        if (!params.success || !zodEmptyQuery(request.query))
          return sendProxyResult(reply, getRequestId(request), 400, {
            message: 'Invalid configuration list request',
          });
        const userId = extractUserId(request.headers.authorization, env.JWT_SECRET, env);
        return proxyAutomation(
          request,
          reply,
          'GET',
          `/vehicles/${params.data.vehicleId}/modules/${params.data.moduleId}/configurations?userId=${userId ?? ''}`,
        );
      },
    });

    app.get<VehicleModuleConfigurationRoute>(
      '/api/vehicles/:vehicleId/modules/:moduleId/configurations/:version',
      {
        schema: {
          tags: ['Automation'],
          summary: 'Get one module configuration version',
          security: [{ bearerAuth: [] }],
          params: jsonSchema(moduleConfigurationParamsSchema),
          response: { ...vehicleCommonErrors, 200: jsonSchema(moduleConfigurationSchema) },
        },
        handler: async (request, reply) => {
          const params = moduleConfigurationParamsSchema.safeParse(request.params);
          if (!params.success || !zodEmptyQuery(request.query))
            return sendProxyResult(reply, getRequestId(request), 400, {
              message: 'Invalid configuration version request',
            });
          const userId = extractUserId(request.headers.authorization, env.JWT_SECRET, env);
          return proxyAutomation(
            request,
            reply,
            'GET',
            `/vehicles/${params.data.vehicleId}/modules/${params.data.moduleId}/configurations/${params.data.version}?userId=${userId ?? ''}`,
          );
        },
      },
    );

    type AutomationRuleRoute = {
      Params: { vehicleId: string; moduleId: string; ruleId: string };
    };
    const ruleResponseSchema = jsonSchema(automationRuleSchema);
    const ruleBase = '/api/vehicles/:vehicleId/modules/:moduleId/rules';

    app.post<{ Params: { vehicleId: string; moduleId: string } }>(ruleBase, {
      schema: {
        tags: ['Automation'],
        summary: 'Create a draft automation rule',
        description:
          'Validates current verified SUNROOF CLOSE capability evidence. Creation never executes a physical action.',
        security: [{ bearerAuth: [] }],
        headers: moduleMutationHeaders,
        params: jsonSchema(moduleParamsSchema),
        body: jsonSchema(automationRuleCreateRequestSchema),
        response: {
          ...vehicleCommonErrors,
          200: ruleResponseSchema,
          201: ruleResponseSchema,
        },
      },
      handler: async (request, reply) => {
        const params = moduleParamsSchema.safeParse(request.params);
        const body = automationRuleCreateRequestSchema.safeParse(request.body);
        if (!params.success || !body.success || !validModuleMutation(request))
          return sendProxyResult(reply, getRequestId(request), 400, {
            message: 'Invalid rule creation request or Idempotency-Key',
          });
        return proxyAutomation(
          request,
          reply,
          'POST',
          `/vehicles/${params.data.vehicleId}/modules/${params.data.moduleId}/rules`,
          body.data,
        );
      },
    });

    app.get<{ Params: { vehicleId: string; moduleId: string } }>(ruleBase, {
      schema: {
        tags: ['Automation'],
        summary: 'List current automation rules for a module',
        security: [{ bearerAuth: [] }],
        params: jsonSchema(moduleParamsSchema),
        querystring: jsonSchema(automationRuleListQuerySchema),
        response: { ...vehicleCommonErrors, 200: jsonSchema(automationRuleListResponseSchema) },
      },
      handler: async (request, reply) => {
        const params = moduleParamsSchema.safeParse(request.params);
        const query = automationRuleListQuerySchema.safeParse(request.query);
        if (!params.success || !query.success)
          return sendProxyResult(reply, getRequestId(request), 400, {
            message: 'Invalid rule list query',
          });
        return proxyAutomation(
          request,
          reply,
          'GET',
          `/vehicles/${params.data.vehicleId}/modules/${params.data.moduleId}/rules?${actorListQuery(request, query.data)}`,
        );
      },
    });

    app.get<{ Params: { vehicleId: string; moduleId: string; ruleFamilyId: string } }>(
      `${ruleBase}/families/:ruleFamilyId/history`,
      {
        schema: {
          tags: ['Automation'],
          summary: 'List all versions in an automation rule family',
          description: 'History may include archived definitions.',
          security: [{ bearerAuth: [] }],
          params: jsonSchema(automationRuleHistoryParamsSchema),
          querystring: jsonSchema(automationRuleHistoryQuerySchema),
          response: { ...vehicleCommonErrors, 200: jsonSchema(automationRuleListResponseSchema) },
        },
        handler: async (request, reply) => {
          const params = automationRuleHistoryParamsSchema.safeParse(request.params);
          const query = automationRuleHistoryQuerySchema.safeParse(request.query);
          if (!params.success || !query.success)
            return sendProxyResult(reply, getRequestId(request), 400, {
              message: 'Invalid rule history request',
            });
          return proxyAutomation(
            request,
            reply,
            'GET',
            `/vehicles/${params.data.vehicleId}/modules/${params.data.moduleId}/rules/families/${params.data.ruleFamilyId}/history?${actorListQuery(request, query.data)}`,
          );
        },
      },
    );

    app.get<AutomationRuleRoute>(`${ruleBase}/:ruleId`, {
      schema: {
        tags: ['Automation'],
        summary: 'Get one automation rule',
        security: [{ bearerAuth: [] }],
        params: jsonSchema(automationRuleParamsSchema),
        response: { ...vehicleCommonErrors, 200: ruleResponseSchema },
      },
      handler: async (request, reply) => {
        const params = automationRuleParamsSchema.safeParse(request.params);
        if (!params.success || !zodEmptyQuery(request.query))
          return sendProxyResult(reply, getRequestId(request), 400, {
            message: 'Invalid rule request',
          });
        const userId = extractUserId(request.headers.authorization, env.JWT_SECRET, env);
        return proxyAutomation(
          request,
          reply,
          'GET',
          `/vehicles/${params.data.vehicleId}/modules/${params.data.moduleId}/rules/${params.data.ruleId}?userId=${userId ?? ''}`,
        );
      },
    });

    app.post<AutomationRuleRoute>(`${ruleBase}/:ruleId/supersede`, {
      schema: {
        tags: ['Automation'],
        summary: 'Supersede an immutable automation rule definition',
        security: [{ bearerAuth: [] }],
        headers: moduleMutationHeaders,
        params: jsonSchema(automationRuleParamsSchema),
        body: jsonSchema(automationRuleSupersedeRequestSchema),
        response: {
          ...vehicleCommonErrors,
          200: ruleResponseSchema,
          201: ruleResponseSchema,
        },
      },
      handler: async (request, reply) => {
        const params = automationRuleParamsSchema.safeParse(request.params);
        const body = automationRuleSupersedeRequestSchema.safeParse(request.body);
        if (!params.success || !body.success || !validModuleMutation(request))
          return sendProxyResult(reply, getRequestId(request), 400, {
            message: 'Invalid rule supersede request or Idempotency-Key',
          });
        return proxyAutomation(
          request,
          reply,
          'POST',
          `/vehicles/${params.data.vehicleId}/modules/${params.data.moduleId}/rules/${params.data.ruleId}/supersede`,
          body.data,
        );
      },
    });

    const registerRuleStatusMutation = (
      action: 'enable' | 'disable',
      bodySchema:
        typeof automationRuleEnableRequestSchema | typeof automationRuleDisableRequestSchema,
    ) => {
      app.post<AutomationRuleRoute>(`${ruleBase}/:ruleId/${action}`, {
        schema: {
          tags: ['Automation'],
          summary: `${action === 'enable' ? 'Enable' : 'Disable'} an automation rule (OWNER only)`,
          description:
            action === 'enable'
              ? 'The production catalog has no executor; after authorization this operation responds 422 EXECUTION_UNAVAILABLE and the rule is never enabled.'
              : 'Administrative transition only; it does not contact Device Service.',
          security: [{ bearerAuth: [] }],
          headers: moduleMutationHeaders,
          params: jsonSchema(automationRuleParamsSchema),
          body: jsonSchema(bodySchema),
          response: {
            ...vehicleCommonErrors,
            200: ruleResponseSchema,
            ...(action === 'enable'
              ? {
                  422: {
                    ...vehicleErrorResponseWithExample(
                      'EXECUTION_UNAVAILABLE',
                      'Execution is unavailable for the production rule catalog',
                    ),
                    description:
                      'EXECUTION_UNAVAILABLE: the production rule catalog has no executor, so rules cannot be enabled',
                  },
                }
              : {}),
          },
        },
        handler: async (request, reply) => {
          const params = automationRuleParamsSchema.safeParse(request.params);
          const body = bodySchema.safeParse(request.body);
          if (!params.success || !body.success || !validModuleMutation(request))
            return sendProxyResult(reply, getRequestId(request), 400, {
              message: `Invalid rule ${action} request or Idempotency-Key`,
            });
          return proxyAutomation(
            request,
            reply,
            'POST',
            `/vehicles/${params.data.vehicleId}/modules/${params.data.moduleId}/rules/${params.data.ruleId}/${action}`,
            body.data,
          );
        },
      });
    };
    registerRuleStatusMutation('enable', automationRuleEnableRequestSchema);
    registerRuleStatusMutation('disable', automationRuleDisableRequestSchema);

    app.delete<AutomationRuleRoute>(`${ruleBase}/:ruleId`, {
      schema: {
        tags: ['Automation'],
        summary: 'Archive an automation rule (OWNER only)',
        description: 'Terminal administrative transition; it does not contact Device Service.',
        security: [{ bearerAuth: [] }],
        headers: moduleMutationHeaders,
        params: jsonSchema(automationRuleParamsSchema),
        body: jsonSchema(automationRuleArchiveRequestSchema),
        response: { ...vehicleCommonErrors, 200: ruleResponseSchema },
      },
      handler: async (request, reply) => {
        const params = automationRuleParamsSchema.safeParse(request.params);
        const body = automationRuleArchiveRequestSchema.safeParse(request.body);
        if (!params.success || !body.success || !validModuleMutation(request))
          return sendProxyResult(reply, getRequestId(request), 400, {
            message: 'Invalid rule archive request or Idempotency-Key',
          });
        return proxyAutomation(
          request,
          reply,
          'DELETE',
          `/vehicles/${params.data.vehicleId}/modules/${params.data.moduleId}/rules/${params.data.ruleId}`,
          body.data,
        );
      },
    });

    // TKT-021: reported operational state. The value schema is a `z.custom` canonical-JSON
    // predicate, so JSON Schema renders it open; the handlers re-validate with the Zod contracts.
    const reportedStateBase = '/api/vehicles/:vehicleId/modules/:moduleId/reported-state';
    const reportedStateSubmitResponse = jsonSchema(reportedStateSubmitResponseSchema, {
      unrepresentableAsAny: true,
    });

    app.post<{ Params: { vehicleId: string; moduleId: string } }>(reportedStateBase, {
      schema: {
        tags: ['Automation'],
        summary: 'Submit a device-signed reported state (relayed by the phone)',
        description:
          'Requires OWNER or module:configure (module:actuate is not enough: reporting is not ' +
          'actuation). The Ed25519 signature covers the report; the phone only relays it and ' +
          'the user identity comes from the verified JWT, never from the body. ' +
          'Outcomes: ACCEPTED (201), REPLAY, NO_CHANGE or STALE_REPORT (200). The production ' +
          'catalog accepts SUNROOF_STATE v1 only as ESTIMATED (device inference) or UNKNOWN. ' +
          'It never writes applied configuration and never actuates the vehicle.',
        security: [{ bearerAuth: [] }],
        headers: moduleMutationHeaders,
        params: jsonSchema(reportedStateParamsSchema),
        body: jsonSchema(reportedStateSubmitRequestSchema, { unrepresentableAsAny: true }),
        response: {
          ...vehicleCommonErrors,
          200: reportedStateSubmitResponse,
          201: reportedStateSubmitResponse,
          409: vehicleErrorResponseWithExample(
            'SEQUENCE_CONFLICT',
            'Boot, sequence or reportId conflict; retired module; Device rejected the credential or evidence',
          ),
          422: vehicleErrorResponseWithExample(
            'UNSUPPORTED_REPORTED_STATE',
            'Reported state schema, quality or time trust not approved',
          ),
        },
      },
      handler: async (request, reply) => {
        const params = reportedStateParamsSchema.safeParse(request.params);
        const body = reportedStateSubmitRequestSchema.safeParse(request.body);
        if (!params.success || !body.success || !validModuleMutation(request))
          return sendProxyResult(reply, getRequestId(request), 400, {
            message: 'Invalid reported state request or Idempotency-Key',
          });
        return proxyAutomation(
          request,
          reply,
          'POST',
          `/vehicles/${params.data.vehicleId}/modules/${params.data.moduleId}/reported-state`,
          body.data,
        );
      },
    });

    app.get<{ Params: { vehicleId: string; moduleId: string } }>(reportedStateBase, {
      schema: {
        tags: ['Automation'],
        summary: 'Read the last reported state with derived freshness and evidence validity',
        description:
          'Requires OWNER or module:read. The stored state is the last accepted device ' +
          'declaration; freshness and current evidence validity are derived at read time and ' +
          'returned separately. Only a fresh MEASURED observation confirms the physical state.',
        security: [{ bearerAuth: [] }],
        params: jsonSchema(reportedStateParamsSchema),
        response: {
          ...vehicleCommonErrors,
          200: jsonSchema(reportedStateReadResponseSchema, { unrepresentableAsAny: true }),
        },
      },
      handler: async (request, reply) => {
        const params = reportedStateParamsSchema.safeParse(request.params);
        if (!params.success || !reportedStateReadQuerySchema.safeParse(request.query).success)
          return sendProxyResult(reply, getRequestId(request), 400, {
            message: 'Invalid reported state read request',
          });
        const userId = extractUserId(request.headers.authorization, env.JWT_SECRET, env);
        return proxyAutomation(
          request,
          reply,
          'GET',
          `/vehicles/${params.data.vehicleId}/modules/${params.data.moduleId}/reported-state?userId=${userId ?? ''}`,
        );
      },
    });

    const deviceDetailExample = {
      deviceId: '507f1f77bcf86cd799439015',
      vehicleId: vehicleResponseExample.id,
      identifier: 'esp32-sunroof-01',
      status: 'PENDING' as const,
      operational: false,
      credential: {
        credentialId: '507f1f77bcf86cd799439017',
        keyId: 'dk_AAAAAAAAAAAAAAAAAAAAAA',
        algorithm: 'Ed25519' as const,
        fingerprint: `sha256:${'a'.repeat(64)}`,
        status: 'ACTIVE' as const,
        usable: true,
        activatedAt: '2026-11-26T12:00:00.000Z',
        expiresAt: null,
        revokedAt: null,
      },
      connectivity: { lastSeenAt: null },
      metadata: {
        name: 'Sunroof Node',
        manufacturer: 'Espressif',
        hardwareModel: 'ESP32-S3',
        hardwareRevision: 'rev-1.0',
        firmwareVersion: '1.0.0',
        serialNumber: 'SN-001',
      },
      createdAt: '2026-11-26T12:00:00.000Z',
      updatedAt: '2026-11-26T12:00:00.000Z',
      linkedAt: null,
      compromisedAt: null,
      revokedAt: null,
      revocationReason: null,
    };
    const deviceChallengeExample = {
      protocol: 'pichu-device-link-v1' as const,
      challengeId: '507f1f77bcf86cd799439018',
      deviceId: deviceDetailExample.deviceId,
      vehicleId: vehicleResponseExample.id,
      credentialId: deviceDetailExample.credential.credentialId,
      requestedByUserId: vehicleResponseExample.ownerUserId,
      challenge: 'ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8',
      expiresAt: '2026-11-26T12:05:00.000Z',
    };
    const deviceAuthorityErrorResponse = {
      ...vehicleErrorResponseWithExample('FORBIDDEN', 'Insufficient permissions for this device'),
      description:
        'Email not verified (EMAIL_NOT_VERIFIED) or caller can legitimately see the resource ' +
        'but lacks the required authority (FORBIDDEN)',
    };
    const deviceConflictErrorResponse = {
      ...vehicleErrorResponseWithExample(
        'CONFLICT',
        'Device cannot complete the requested transition',
      ),
    };
    type VehicleDeviceRoute = { Params: { vehicleId: string; deviceId: string } };

    app.post<{ Params: { vehicleId: string } }>(
      '/api/vehicles/:vehicleId/devices',
      {
        schema: {
          tags: ['Devices'],
          summary: 'Register a PENDING device for a vehicle (verified email required)',
          description:
            'Requires canonical OWNER or an active MEMBER authorized via vehicle:manage or ' +
            'device:link. Creates a PENDING device and ACTIVE Ed25519 credential atomically; ' +
            'registration does not prove possession or activate the link.',
          security: [{ bearerAuth: [] }],
          params: jsonSchema(vehicleIdParamsInputSchema),
          body: deviceBodyJsonSchema(jsonSchema(deviceRegistrationBodySchema)),
          response: {
            ...vehicleCommonErrors,
            403: deviceAuthorityErrorResponse,
            404: vehicleNotFoundErrorResponse,
            409: deviceConflictErrorResponse,
            201: {
              ...jsonSchema(vehicleDeviceRegistrationResponseSchema),
              example: {
                deviceId: deviceDetailExample.deviceId,
                status: 'PENDING',
                message: 'Device registration accepted',
                data: deviceDetailExample,
                requestId: 'request-1',
              },
            },
          },
        },
      },
      async (request, reply) => {
        const params = vehicleIdParamsInputSchema.safeParse(request.params);
        const body = deviceRegistrationBodySchema.safeParse(request.body);
        if (!params.success || !body.success || !zodEmptyQuery(request.query))
          return sendProxyResult(reply, getRequestId(request), 400, {
            message: 'Invalid device registration data',
          });
        return proxyVehicle(
          request,
          reply,
          'POST',
          `/vehicles/${params.data.vehicleId}/devices`,
          body.data,
        );
      },
    );

    app.get<{ Params: { vehicleId: string } }>(
      '/api/vehicles/:vehicleId/devices',
      {
        schema: {
          tags: ['Devices'],
          summary: 'List authorized devices for a vehicle (verified email required)',
          description:
            'Keyset pagination (createdAt ASC, _id ASC) bound to actor, vehicle and status ' +
            'filter. Re-authorizes every page and filters visibility before applying page limits.',
          security: [{ bearerAuth: [] }],
          params: jsonSchema(vehicleIdParamsInputSchema),
          querystring: jsonSchema(vehicleDeviceListQueryInputSchema),
          response: {
            ...vehicleCommonErrors,
            403: deviceAuthorityErrorResponse,
            404: vehicleNotFoundErrorResponse,
            200: {
              ...jsonSchema(vehicleDeviceListResponseSchema),
              example: {
                devices: [{ ...deviceDetailExample, status: 'ACTIVE', operational: true }],
                page: { nextCursor: null },
                requestId: 'request-1',
              },
            },
          },
        },
      },
      async (request, reply) => {
        const params = vehicleIdParamsInputSchema.safeParse(request.params);
        const query = vehicleDeviceListQueryInputSchema.safeParse(request.query);
        if (!params.success || !query.success)
          return sendProxyResult(reply, getRequestId(request), 400, {
            message: 'Invalid device list query',
          });
        return proxyVehicle(
          request,
          reply,
          'GET',
          `/vehicles/${params.data.vehicleId}/devices?${actorListQuery(request, query.data)}`,
        );
      },
    );

    app.get<VehicleDeviceRoute>(
      '/api/vehicles/:vehicleId/devices/:deviceId',
      {
        schema: {
          tags: ['Devices'],
          summary: 'Get vehicle-scoped device detail (verified email required)',
          security: [{ bearerAuth: [] }],
          params: jsonSchema(vehicleDeviceParamsInputSchema),
          response: {
            ...vehicleCommonErrors,
            404: vehicleNotFoundErrorResponse,
            200: {
              ...jsonSchema(deviceDetailResponseSchema),
              example: {
                ...deviceDetailExample,
                status: 'ACTIVE',
                operational: true,
                linkedAt: '2026-11-26T12:02:00.000Z',
                requestId: 'request-1',
              },
            },
          },
        },
      },
      async (request, reply) => {
        const params = vehicleDeviceParamsInputSchema.safeParse(request.params);
        if (!params.success || !zodEmptyQuery(request.query))
          return sendProxyResult(reply, getRequestId(request), 400, {
            message: 'Invalid device request',
          });
        const userId = extractUserId(request.headers.authorization, env.JWT_SECRET, env);
        return proxyVehicle(
          request,
          reply,
          'GET',
          `/vehicles/${params.data.vehicleId}/devices/${params.data.deviceId}?userId=${userId ?? ''}`,
        );
      },
    );

    app.get<{ Params: { deviceId: string } }>(
      '/api/devices/:deviceId',
      {
        schema: {
          tags: ['Devices'],
          summary: 'Get device detail authorized through Vehicle (verified email required)',
          security: [{ bearerAuth: [] }],
          params: jsonSchema(deviceIdParamsInputSchema),
          response: {
            ...vehicleCommonErrors,
            404: vehicleNotFoundErrorResponse,
            200: {
              ...jsonSchema(deviceDetailResponseSchema),
              example: {
                ...deviceDetailExample,
                status: 'ACTIVE',
                operational: true,
                linkedAt: '2026-11-26T12:02:00.000Z',
                requestId: 'request-1',
              },
            },
          },
        },
      },
      async (request, reply) => {
        const params = deviceIdParamsInputSchema.safeParse(request.params);
        if (!params.success || !zodEmptyQuery(request.query))
          return sendProxyResult(reply, getRequestId(request), 400, {
            message: 'Invalid device request',
          });
        const userId = extractUserId(request.headers.authorization, env.JWT_SECRET, env);
        return proxyVehicle(
          request,
          reply,
          'GET',
          `/devices/${params.data.deviceId}?userId=${userId ?? ''}`,
        );
      },
    );

    app.patch<VehicleDeviceRoute>(
      '/api/vehicles/:vehicleId/devices/:deviceId',
      {
        schema: {
          tags: ['Devices'],
          summary: 'Partially update descriptive device metadata (verified email required)',
          description:
            'Restricted to canonical OWNER or active MEMBER with base vehicle:manage. ' +
            'null clears a field; omitted preserves its value; empty PATCH, COMPROMISED and ' +
            'REVOKED devices are rejected.',
          security: [{ bearerAuth: [] }],
          params: jsonSchema(vehicleDeviceParamsInputSchema),
          body: deviceBodyJsonSchema(jsonSchema(deviceMetadataUpdateBodySchema), {
            requireAtLeastOneProperty: true,
          }),
          response: {
            ...vehicleCommonErrors,
            403: deviceAuthorityErrorResponse,
            404: vehicleNotFoundErrorResponse,
            409: deviceConflictErrorResponse,
            200: {
              ...jsonSchema(vehicleDeviceMetadataUpdateResponseSchema),
              example: {
                deviceId: deviceDetailExample.deviceId,
                status: 'ACTIVE',
                message: 'Device metadata updated',
                data: {
                  ...deviceDetailExample,
                  status: 'ACTIVE',
                  operational: true,
                  metadata: {
                    ...deviceDetailExample.metadata,
                    firmwareVersion: '1.1.0',
                    serialNumber: null,
                  },
                },
                requestId: 'request-1',
              },
            },
          },
        },
      },
      async (request, reply) => {
        const params = vehicleDeviceParamsInputSchema.safeParse(request.params);
        const body = deviceMetadataUpdateBodySchema.safeParse(request.body);
        if (!params.success || !body.success || !zodEmptyQuery(request.query))
          return sendProxyResult(reply, getRequestId(request), 400, {
            message: 'Invalid device metadata update',
          });
        return proxyVehicle(
          request,
          reply,
          'PATCH',
          `/vehicles/${params.data.vehicleId}/devices/${params.data.deviceId}`,
          body.data,
        );
      },
    );

    app.post<VehicleDeviceRoute>(
      '/api/vehicles/:vehicleId/devices/:deviceId/challenge',
      {
        schema: {
          tags: ['Devices'],
          summary:
            'Issue a single-use cryptographic enrollment challenge (verified email required)',
          description:
            'Restricted to the original requester under their original active membership while ' +
            'holding vehicle:manage or device:link. Invalidates prior unused challenges.',
          security: [{ bearerAuth: [] }],
          params: jsonSchema(vehicleDeviceParamsInputSchema),
          response: {
            ...vehicleCommonErrors,
            403: deviceAuthorityErrorResponse,
            404: vehicleNotFoundErrorResponse,
            409: deviceConflictErrorResponse,
            201: {
              ...jsonSchema(vehicleDeviceChallengeResponseSchema),
              example: {
                challengeId: deviceChallengeExample.challengeId,
                status: 'PENDING',
                message: 'Device enrollment challenge issued',
                data: deviceChallengeExample,
                requestId: 'request-1',
              },
            },
          },
        },
      },
      async (request, reply) => {
        const params = vehicleDeviceParamsInputSchema.safeParse(request.params);
        const body = deviceChallengeBodySchema.safeParse(request.body);
        if (!params.success || !body.success || !zodEmptyQuery(request.query))
          return sendProxyResult(reply, getRequestId(request), 400, {
            message: 'Invalid device challenge request',
          });
        return proxyVehicle(
          request,
          reply,
          'POST',
          `/vehicles/${params.data.vehicleId}/devices/${params.data.deviceId}/challenge`,
          body.data ?? {},
        );
      },
    );

    app.post<VehicleDeviceRoute>(
      '/api/vehicles/:vehicleId/devices/:deviceId/link',
      {
        schema: {
          tags: ['Devices'],
          summary:
            'Complete device linking via Ed25519 proof of possession (verified email required)',
          description:
            'Verifies the Ed25519 signature over the canonical 7-line UTF-8 pichu-device-link-v1 ' +
            'message reconstructed from authoritative challenge context.',
          security: [{ bearerAuth: [] }],
          params: jsonSchema(vehicleDeviceParamsInputSchema),
          body: jsonSchema(deviceLinkCompletionBodySchema),
          response: {
            ...vehicleCommonErrors,
            403: deviceAuthorityErrorResponse,
            404: vehicleNotFoundErrorResponse,
            409: deviceConflictErrorResponse,
            200: {
              ...jsonSchema(vehicleDeviceLinkResponseSchema),
              example: {
                deviceId: deviceDetailExample.deviceId,
                status: 'ACTIVE',
                message: 'Device linked',
                data: {
                  ...deviceDetailExample,
                  status: 'ACTIVE',
                  operational: true,
                  linkedAt: '2026-11-26T12:02:00.000Z',
                },
                requestId: 'request-1',
              },
            },
          },
        },
      },
      async (request, reply) => {
        const params = vehicleDeviceParamsInputSchema.safeParse(request.params);
        const body = deviceLinkCompletionBodySchema.safeParse(request.body);
        if (!params.success || !body.success || !zodEmptyQuery(request.query))
          return sendProxyResult(reply, getRequestId(request), 400, {
            message: 'Invalid device link request',
          });
        return proxyVehicle(
          request,
          reply,
          'POST',
          `/vehicles/${params.data.vehicleId}/devices/${params.data.deviceId}/link`,
          body.data,
        );
      },
    );

    app.post<VehicleDeviceRoute>(
      '/api/vehicles/:vehicleId/devices/:deviceId/revoke',
      {
        schema: {
          tags: ['Devices'],
          summary: 'Irreversibly revoke a vehicle device (verified email required)',
          description:
            'Canonical OWNER exclusively for administrative revocation of PENDING, ACTIVE or ' +
            'COMPROMISED devices (administrative reasons exclude CREDENTIAL_ROTATED). The ' +
            'original requester under their original active membership may cancel their own ' +
            'PENDING device with REGISTRATION_CANCELLED.',
          security: [{ bearerAuth: [] }],
          params: jsonSchema(vehicleDeviceParamsInputSchema),
          body: jsonSchema(deviceRevocationBodySchema),
          response: {
            ...vehicleCommonErrors,
            403: deviceAuthorityErrorResponse,
            404: vehicleNotFoundErrorResponse,
            409: deviceConflictErrorResponse,
            200: {
              ...jsonSchema(vehicleDeviceRevokeResponseSchema),
              example: {
                deviceId: deviceDetailExample.deviceId,
                status: 'REVOKED',
                message: 'Device revoked',
                data: {
                  ...deviceDetailExample,
                  status: 'REVOKED',
                  operational: false,
                  revokedAt: '2026-11-26T12:10:00.000Z',
                  revocationReason: 'ADMINISTRATIVE',
                },
                requestId: 'request-1',
              },
            },
          },
        },
      },
      async (request, reply) => {
        const params = vehicleDeviceParamsInputSchema.safeParse(request.params);
        const body = deviceRevocationBodySchema.safeParse(request.body);
        if (!params.success || !body.success || !zodEmptyQuery(request.query))
          return sendProxyResult(reply, getRequestId(request), 400, {
            message: 'Invalid device revocation request',
          });
        return proxyVehicle(
          request,
          reply,
          'POST',
          `/vehicles/${params.data.vehicleId}/devices/${params.data.deviceId}/revoke`,
          body.data,
        );
      },
    );

    type VehicleDeviceCredentialRoute = {
      Params: { vehicleId: string; deviceId: string; credentialId: string };
    };

    const deviceCredentialRotationChallengeExample = {
      protocol: 'pichu-device-cred-rotate-v1' as const,
      challengeId: '507f1f77bcf86cd799439019',
      deviceId: deviceDetailExample.deviceId,
      vehicleId: vehicleResponseExample.id,
      actorUserId: vehicleResponseExample.ownerUserId,
      actorMembershipId: '507f1f77bcf86cd799439024',
      previousCredentialId: deviceDetailExample.credential.credentialId,
      previousFingerprint: deviceDetailExample.credential.fingerprint,
      newFingerprint: `sha256:${'b'.repeat(64)}`,
      challenge: 'ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8',
      expiresAt: '2026-11-26T12:05:00.000Z',
    };

    app.post<VehicleDeviceCredentialRoute>(
      '/api/vehicles/:vehicleId/devices/:deviceId/credentials/:credentialId/revoke',
      {
        schema: {
          tags: ['Devices'],
          summary:
            'Irreversibly revoke an individual device credential (OWNER only, Idempotency-Key required)',
          description:
            'Canonical OWNER of an ACTIVE vehicle exclusively. Requires Idempotency-Key (24h ' +
            'authenticated replay window; 409 IDEMPOTENCY_KEY_CONFLICT on context/payload ' +
            'mismatch). Distinguishes current vs historical credential revocation without ' +
            'revoking a newer active credential or consuming CREDENTIAL_ROTATED.',
          security: [{ bearerAuth: [] }],
          headers: requiredIdempotencyKeyHeadersJsonSchema,
          params: jsonSchema(vehicleDeviceCredentialParamsInputSchema),
          body: jsonSchema(deviceCredentialRevocationBodySchema),
          response: {
            ...vehicleCommonErrors,
            403: deviceAuthorityErrorResponse,
            404: vehicleNotFoundErrorResponse,
            409: deviceConflictErrorResponse,
            200: {
              ...jsonSchema(vehicleDeviceCredentialRevokeResponseSchema),
              example: {
                deviceId: deviceDetailExample.deviceId,
                credentialId: deviceDetailExample.credential.credentialId,
                replayed: false,
                receipt: {
                  operation: 'CREDENTIAL_REVOCATION',
                  deviceId: deviceDetailExample.deviceId,
                  vehicleId: vehicleResponseExample.id,
                  credentialId: deviceDetailExample.credential.credentialId,
                  keyId: deviceDetailExample.credential.keyId,
                  fingerprint: deviceDetailExample.credential.fingerprint,
                  status: 'REVOKED',
                  revocationId: '507f1f77bcf86cd799439020',
                  revocationTargetType: 'CREDENTIAL',
                  reason: 'ADMINISTRATIVE',
                  actorType: 'USER',
                  revokedAt: '2026-11-26T12:08:00.000Z',
                  created: true,
                },
                currentDevice: {
                  ...deviceDetailExample,
                  status: 'ACTIVE',
                  operational: false,
                  linkedAt: '2026-11-26T12:02:00.000Z',
                  credential: {
                    ...deviceDetailExample.credential,
                    status: 'REVOKED',
                    usable: false,
                    revokedAt: '2026-11-26T12:08:00.000Z',
                  },
                },
                message: 'Device credential revoked',
                requestId: 'request-1',
              },
            },
          },
        },
      },
      async (request, reply) => {
        const idempotencyKey = idempotencyKeyInputSchema.safeParse(
          request.headers['idempotency-key'],
        );
        if (!idempotencyKey.success)
          return sendProxyResult(reply, getRequestId(request), 400, {
            message: 'Missing or invalid Idempotency-Key header',
          });
        const params = vehicleDeviceCredentialParamsInputSchema.safeParse(request.params);
        const body = deviceCredentialRevocationBodySchema.safeParse(request.body);
        if (!params.success || !body.success || !zodEmptyQuery(request.query))
          return sendProxyResult(reply, getRequestId(request), 400, {
            message: 'Invalid credential revocation request',
          });
        return proxyVehicle(
          request,
          reply,
          'POST',
          `/vehicles/${params.data.vehicleId}/devices/${params.data.deviceId}/credentials/${params.data.credentialId}/revoke`,
          body.data,
        );
      },
    );

    app.post<VehicleDeviceRoute>(
      '/api/vehicles/:vehicleId/devices/:deviceId/credentials/rotate/challenge',
      {
        schema: {
          tags: ['Devices'],
          summary: 'Issue a single-use dual-signature credential rotation challenge (OWNER only)',
          description:
            'Canonical OWNER of an ACTIVE vehicle exclusively. Requires an ACTIVE device with ' +
            'a usable previous credential and a globally unique Ed25519 newPublicKey. Does not ' +
            'revoke or activate credentials until rotation confirmation.',
          security: [{ bearerAuth: [] }],
          params: jsonSchema(vehicleDeviceParamsInputSchema),
          body: deviceBodyJsonSchema(jsonSchema(deviceCredentialRotateChallengeBodySchema)),
          response: {
            ...vehicleCommonErrors,
            403: deviceAuthorityErrorResponse,
            404: vehicleNotFoundErrorResponse,
            409: deviceConflictErrorResponse,
            201: {
              ...jsonSchema(vehicleDeviceCredentialRotateChallengeResponseSchema),
              example: {
                challengeId: deviceCredentialRotationChallengeExample.challengeId,
                status: 'ACTIVE',
                message: 'Device credential rotation challenge issued',
                data: deviceCredentialRotationChallengeExample,
                requestId: 'request-1',
              },
            },
          },
        },
      },
      async (request, reply) => {
        const params = vehicleDeviceParamsInputSchema.safeParse(request.params);
        const body = deviceCredentialRotateChallengeBodySchema.safeParse(request.body);
        if (!params.success || !body.success || !zodEmptyQuery(request.query))
          return sendProxyResult(reply, getRequestId(request), 400, {
            message: 'Invalid credential rotation challenge request',
          });
        return proxyVehicle(
          request,
          reply,
          'POST',
          `/vehicles/${params.data.vehicleId}/devices/${params.data.deviceId}/credentials/rotate/challenge`,
          body.data,
        );
      },
    );

    app.post<VehicleDeviceRoute>(
      '/api/vehicles/:vehicleId/devices/:deviceId/credentials/rotate',
      {
        schema: {
          tags: ['Devices'],
          summary:
            'Confirm atomic Ed25519 credential rotation via dual proof (OWNER only, Idempotency-Key required)',
          description:
            'Canonical OWNER of an ACTIVE vehicle exclusively. Verifies dual Ed25519 signatures ' +
            'under pichu-device-cred-rotate-v1 (continuity-previous-credential and ' +
            'possession-new-credential), atomically revokes the previous credential with ' +
            'CREDENTIAL_ROTATED, activates the new credential with expiresAt: null, and persists ' +
            'an immutable receipt separate from currentDevice.',
          security: [{ bearerAuth: [] }],
          headers: requiredIdempotencyKeyHeadersJsonSchema,
          params: jsonSchema(vehicleDeviceParamsInputSchema),
          body: deviceBodyJsonSchema(jsonSchema(deviceCredentialRotateBodySchema)),
          response: {
            ...vehicleCommonErrors,
            403: deviceAuthorityErrorResponse,
            404: vehicleNotFoundErrorResponse,
            409: deviceConflictErrorResponse,
            200: {
              ...jsonSchema(vehicleDeviceCredentialRotateResponseSchema),
              example: {
                deviceId: deviceDetailExample.deviceId,
                replayed: false,
                receipt: {
                  operation: 'CREDENTIAL_ROTATION',
                  deviceId: deviceDetailExample.deviceId,
                  vehicleId: vehicleResponseExample.id,
                  previousCredentialId: deviceDetailExample.credential.credentialId,
                  previousKeyId: deviceDetailExample.credential.keyId,
                  previousFingerprint: deviceDetailExample.credential.fingerprint,
                  revocationId: '507f1f77bcf86cd799439022',
                  revocationReason: 'CREDENTIAL_ROTATED',
                  newCredentialId: '507f1f77bcf86cd799439021',
                  newKeyId: 'dk_BBBBBBBBBBBBBBBBBBBBBB',
                  newFingerprint: `sha256:${'b'.repeat(64)}`,
                  rotatedAt: '2026-11-26T12:06:00.000Z',
                },
                currentDevice: {
                  ...deviceDetailExample,
                  status: 'ACTIVE',
                  operational: true,
                  linkedAt: '2026-11-26T12:02:00.000Z',
                  credential: {
                    credentialId: '507f1f77bcf86cd799439021',
                    keyId: 'dk_BBBBBBBBBBBBBBBBBBBBBB',
                    algorithm: 'Ed25519',
                    fingerprint: `sha256:${'b'.repeat(64)}`,
                    status: 'ACTIVE',
                    usable: true,
                    activatedAt: '2026-11-26T12:06:00.000Z',
                    expiresAt: null,
                    revokedAt: null,
                  },
                },
                message: 'Device credential rotated',
                requestId: 'request-1',
              },
            },
          },
        },
      },
      async (request, reply) => {
        const idempotencyKey = idempotencyKeyInputSchema.safeParse(
          request.headers['idempotency-key'],
        );
        if (!idempotencyKey.success)
          return sendProxyResult(reply, getRequestId(request), 400, {
            message: 'Missing or invalid Idempotency-Key header',
          });
        const params = vehicleDeviceParamsInputSchema.safeParse(request.params);
        const body = deviceCredentialRotateBodySchema.safeParse(request.body);
        if (!params.success || !body.success || !zodEmptyQuery(request.query))
          return sendProxyResult(reply, getRequestId(request), 400, {
            message: 'Invalid credential rotation request',
          });
        return proxyVehicle(
          request,
          reply,
          'POST',
          `/vehicles/${params.data.vehicleId}/devices/${params.data.deviceId}/credentials/rotate`,
          body.data,
        );
      },
    );

    app.post<VehicleDeviceRoute>(
      '/api/vehicles/:vehicleId/devices/:deviceId/compromise',
      {
        schema: {
          tags: ['Devices'],
          summary:
            'Mark a device as COMPROMISED and revoke all ACTIVE credentials (OWNER only, Idempotency-Key required)',
          description:
            'Canonical OWNER of an ACTIVE vehicle exclusively. Transitions PENDING or ACTIVE ' +
            'to COMPROMISED, freezes metadata, invalidates pending challenges, revokes all ' +
            'persisted ACTIVE credentials (even if expired) with SECURITY_COMPROMISE, and ' +
            'preserves compromise audit across subsequent COMPROMISED -> REVOKED.',
          security: [{ bearerAuth: [] }],
          headers: requiredIdempotencyKeyHeadersJsonSchema,
          params: jsonSchema(vehicleDeviceParamsInputSchema),
          response: {
            ...vehicleCommonErrors,
            403: deviceAuthorityErrorResponse,
            404: vehicleNotFoundErrorResponse,
            409: deviceConflictErrorResponse,
            200: {
              ...jsonSchema(vehicleDeviceCompromiseResponseSchema),
              example: {
                deviceId: deviceDetailExample.deviceId,
                replayed: false,
                receipt: {
                  operation: 'DEVICE_COMPROMISE',
                  deviceId: deviceDetailExample.deviceId,
                  vehicleId: vehicleResponseExample.id,
                  compromisedAt: '2026-11-26T12:09:00.000Z',
                  credentialRevocationId: '507f1f77bcf86cd799439023',
                  revokedCredentialId: deviceDetailExample.credential.credentialId,
                  created: true,
                },
                currentDevice: {
                  ...deviceDetailExample,
                  status: 'COMPROMISED',
                  operational: false,
                  compromisedAt: '2026-11-26T12:09:00.000Z',
                  credential: {
                    ...deviceDetailExample.credential,
                    status: 'REVOKED',
                    usable: false,
                    revokedAt: '2026-11-26T12:09:00.000Z',
                  },
                },
                message: 'Device marked as compromised',
                requestId: 'request-1',
              },
            },
          },
        },
      },
      async (request, reply) => {
        const idempotencyKey = idempotencyKeyInputSchema.safeParse(
          request.headers['idempotency-key'],
        );
        if (!idempotencyKey.success)
          return sendProxyResult(reply, getRequestId(request), 400, {
            message: 'Missing or invalid Idempotency-Key header',
          });
        const params = vehicleDeviceParamsInputSchema.safeParse(request.params);
        const body = deviceCompromiseBodySchema.safeParse(request.body);
        if (!params.success || !body.success || !zodEmptyQuery(request.query))
          return sendProxyResult(reply, getRequestId(request), 400, {
            message: 'Invalid device compromise request',
          });
        return proxyVehicle(
          request,
          reply,
          'POST',
          `/vehicles/${params.data.vehicleId}/devices/${params.data.deviceId}/compromise`,
          body.data ?? {},
        );
      },
    );

    app.get<VehicleDeviceRoute>(
      '/api/vehicles/:vehicleId/devices/:deviceId/revocations',
      {
        schema: {
          tags: ['Devices'],
          summary:
            'List device revocation history via keyset pagination (OWNER only, verified email required)',
          description:
            'Canonical OWNER of an ACTIVE vehicle exclusively. Keyset pagination ordered by ' +
            '(revokedAt DESC, _id DESC) with AES-256-GCM cursor bound to actor, vehicle and ' +
            'device; strips internal actor identifiers.',
          security: [{ bearerAuth: [] }],
          params: jsonSchema(vehicleDeviceParamsInputSchema),
          querystring: jsonSchema(vehicleDeviceRevocationListQueryInputSchema),
          response: {
            ...vehicleCommonErrors,
            403: deviceAuthorityErrorResponse,
            404: vehicleNotFoundErrorResponse,
            200: {
              ...jsonSchema(vehicleDeviceRevocationListResponseSchema),
              example: {
                revocations: [
                  {
                    revocationId: '507f1f77bcf86cd799439022',
                    targetType: 'CREDENTIAL',
                    deviceId: deviceDetailExample.deviceId,
                    vehicleId: vehicleResponseExample.id,
                    credentialId: deviceDetailExample.credential.credentialId,
                    fingerprint: deviceDetailExample.credential.fingerprint,
                    reason: 'CREDENTIAL_ROTATED',
                    actorType: 'USER',
                    revokedAt: '2026-11-26T12:06:00.000Z',
                    createdAt: '2026-11-26T12:06:00.000Z',
                  },
                ],
                page: { nextCursor: null },
                requestId: 'request-1',
              },
            },
          },
        },
      },
      async (request, reply) => {
        const params = vehicleDeviceParamsInputSchema.safeParse(request.params);
        const query = vehicleDeviceRevocationListQueryInputSchema.safeParse(request.query);
        if (!params.success || !query.success)
          return sendProxyResult(reply, getRequestId(request), 400, {
            message: 'Invalid revocation history query',
          });
        return proxyVehicle(
          request,
          reply,
          'GET',
          `/vehicles/${params.data.vehicleId}/devices/${params.data.deviceId}/revocations?${actorListQuery(request, query.data)}`,
        );
      },
    );

    const deviceCapabilityManifestExample = {
      manifestSequence: 1,
      protocolVersion: 1,
      firmwareVersion: '1.0.0',
      capabilities: [
        {
          capabilityKey: 'sunroof.main',
          kind: 'SUNROOF',
          capabilityVersion: 1,
          supportedConfigSchemaVersions: [1],
          supportedActions: ['CLOSE', 'OPEN', 'STOP'],
        },
      ],
    };
    const deviceCapabilityChallengeExample = {
      protocol: 'pichu-device-capabilities-v1',
      challengeId: '507f1f77bcf86cd799439031',
      deviceId: deviceDetailExample.deviceId,
      vehicleId: vehicleResponseExample.id,
      actorUserId: vehicleResponseExample.ownerUserId,
      actorMembershipId: '507f1f77bcf86cd799439013',
      credentialId: deviceDetailExample.credential.credentialId,
      credentialFingerprint: deviceDetailExample.credential.fingerprint,
      manifestSequence: 1,
      challenge: deviceChallengeExample.challenge,
      expiresAt: '2026-11-26T12:12:00.000Z',
    };
    const deviceCapabilitiesExample = {
      deviceId: deviceDetailExample.deviceId,
      vehicleId: vehicleResponseExample.id,
      deviceStatus: 'ACTIVE',
      deviceOperational: true,
      credential: {
        credentialId: deviceDetailExample.credential.credentialId,
        fingerprint: deviceDetailExample.credential.fingerprint,
        status: 'ACTIVE',
        usable: true,
      },
      evidence: {
        assurance: 'AUTHENTICATED_DEVICE_DECLARATION',
        status: 'VERIFIED',
        operational: true,
        manifest: {
          manifestId: '507f1f77bcf86cd799439032',
          ...deviceCapabilityManifestExample,
          credentialId: deviceDetailExample.credential.credentialId,
          credentialFingerprint: deviceDetailExample.credential.fingerprint,
          verifiedAt: '2026-11-26T12:08:00.000Z',
          expiresAt: '2026-12-26T12:08:00.000Z',
        },
        invalidationReason: null,
        invalidatedAt: null,
        evaluatedAt: '2026-11-26T12:08:00.000Z',
      },
    };

    app.post<VehicleDeviceRoute>(
      '/api/vehicles/:vehicleId/devices/:deviceId/capabilities/challenge',
      {
        schema: {
          tags: ['Devices'],
          summary:
            'Issue a single-use capability attestation challenge with a server-assigned manifestSequence (OWNER only)',
          description:
            'Canonical OWNER of an ACTIVE vehicle exclusively. Requires an ACTIVE device with a ' +
            'usable credential. Binds pichu-device-capabilities-v1 to device, vehicle, actor, ' +
            'membership and credential; invalidates prior unused capability challenges. Expires ' +
            'after 5 minutes.',
          security: [{ bearerAuth: [] }],
          params: jsonSchema(vehicleDeviceParamsInputSchema),
          response: {
            ...vehicleCommonErrors,
            403: deviceAuthorityErrorResponse,
            404: vehicleNotFoundErrorResponse,
            409: deviceConflictErrorResponse,
            201: {
              ...jsonSchema(vehicleDeviceCapabilityChallengeResponseSchema),
              example: {
                challengeId: deviceCapabilityChallengeExample.challengeId,
                status: 'ACTIVE',
                message: 'Device capability attestation challenge issued',
                data: deviceCapabilityChallengeExample,
                requestId: 'request-1',
              },
            },
          },
        },
      },
      async (request, reply) => {
        const params = vehicleDeviceParamsInputSchema.safeParse(request.params);
        const body = deviceCapabilityChallengeBodySchema.safeParse(request.body);
        if (!params.success || !body.success || !zodEmptyQuery(request.query))
          return sendProxyResult(reply, getRequestId(request), 400, {
            message: 'Invalid capability challenge request',
          });
        return proxyVehicle(
          request,
          reply,
          'POST',
          `/vehicles/${params.data.vehicleId}/devices/${params.data.deviceId}/capabilities/challenge`,
          body.data ?? {},
        );
      },
    );

    app.post<VehicleDeviceRoute>(
      '/api/vehicles/:vehicleId/devices/:deviceId/capabilities',
      {
        schema: {
          tags: ['Devices'],
          summary:
            'Confirm a device-signed capability manifest (OWNER only, Idempotency-Key required)',
          description:
            'Canonical OWNER of an ACTIVE vehicle exclusively. Verifies the Ed25519 signature of ' +
            'the current credential over the canonical pichu-device-capabilities-v1 message, ' +
            'atomically consumes the challenge and replaces the CURRENT manifest. Evidence is an ' +
            'authenticated device declaration valid for 30 days; it is not physical ' +
            'certification and does not authorize any action.',
          security: [{ bearerAuth: [] }],
          headers: requiredIdempotencyKeyHeadersJsonSchema,
          params: jsonSchema(vehicleDeviceParamsInputSchema),
          body: jsonSchema(deviceCapabilityManifestConfirmBodySchema),
          response: {
            ...vehicleCommonErrors,
            403: deviceAuthorityErrorResponse,
            404: vehicleNotFoundErrorResponse,
            409: deviceConflictErrorResponse,
            200: {
              ...jsonSchema(vehicleDeviceCapabilityManifestConfirmResponseSchema),
              example: {
                deviceId: deviceDetailExample.deviceId,
                replayed: false,
                receipt: {
                  operation: 'CAPABILITY_MANIFEST_ATTESTATION',
                  deviceId: deviceDetailExample.deviceId,
                  vehicleId: vehicleResponseExample.id,
                  manifestId: deviceCapabilitiesExample.evidence.manifest.manifestId,
                  challengeId: deviceCapabilityChallengeExample.challengeId,
                  ...deviceCapabilityManifestExample,
                  credentialId: deviceDetailExample.credential.credentialId,
                  credentialFingerprint: deviceDetailExample.credential.fingerprint,
                  supersededManifestId: null,
                  verifiedAt: '2026-11-26T12:08:00.000Z',
                  expiresAt: '2026-12-26T12:08:00.000Z',
                },
                currentDevice: {
                  ...deviceDetailExample,
                  status: 'ACTIVE',
                  operational: true,
                  linkedAt: '2026-11-26T12:02:00.000Z',
                },
                currentCapabilities: deviceCapabilitiesExample,
                message: 'Device capability manifest verified',
                requestId: 'request-1',
              },
            },
          },
        },
      },
      async (request, reply) => {
        const idempotencyKey = idempotencyKeyInputSchema.safeParse(
          request.headers['idempotency-key'],
        );
        if (!idempotencyKey.success)
          return sendProxyResult(reply, getRequestId(request), 400, {
            message: 'Missing or invalid Idempotency-Key header',
          });
        const params = vehicleDeviceParamsInputSchema.safeParse(request.params);
        const body = deviceCapabilityManifestConfirmBodySchema.safeParse(request.body);
        if (!params.success || !body.success || !zodEmptyQuery(request.query))
          return sendProxyResult(reply, getRequestId(request), 400, {
            message: 'Invalid capability manifest request',
          });
        return proxyVehicle(
          request,
          reply,
          'POST',
          `/vehicles/${params.data.vehicleId}/devices/${params.data.deviceId}/capabilities`,
          body.data,
        );
      },
    );

    app.get<VehicleDeviceRoute>(
      '/api/vehicles/:vehicleId/devices/:deviceId/capabilities',
      {
        schema: {
          tags: ['Devices'],
          summary: 'Get live device capability evidence (verified email required)',
          description:
            'Same visibility as the vehicle-scoped device detail. Re-evaluates device status, ' +
            'credential, invalidation and expiry on every read; only evidence.status VERIFIED ' +
            '(operational: true) is current evidence.',
          security: [{ bearerAuth: [] }],
          params: jsonSchema(vehicleDeviceParamsInputSchema),
          response: {
            ...vehicleCommonErrors,
            404: vehicleNotFoundErrorResponse,
            200: {
              ...jsonSchema(vehicleDeviceCapabilitiesResponseSchema),
              example: { data: deviceCapabilitiesExample, requestId: 'request-1' },
            },
          },
        },
      },
      async (request, reply) => {
        const params = vehicleDeviceParamsInputSchema.safeParse(request.params);
        if (!params.success || !zodEmptyQuery(request.query))
          return sendProxyResult(reply, getRequestId(request), 400, {
            message: 'Invalid capability request',
          });
        const userId = extractUserId(request.headers.authorization, env.JWT_SECRET, env);
        return proxyVehicle(
          request,
          reply,
          'GET',
          `/vehicles/${params.data.vehicleId}/devices/${params.data.deviceId}/capabilities?userId=${userId ?? ''}`,
        );
      },
    );
  });
  return app;
}

function zodEmptyQuery(value: unknown): boolean {
  return typeof value === 'object' && value !== null && Object.keys(value).length === 0;
}
