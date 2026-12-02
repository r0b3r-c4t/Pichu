import { randomInt, randomUUID } from 'node:crypto';
import type { FastifyRequest } from 'fastify';
import type { InternalUnsignedHeadersV2 } from '@pichu/contracts';
import { generateNonce, signRequest, type Keyring } from '@pichu/internal-auth';
import { getInternalPrincipal, getInternalSignal } from '@pichu/internal-auth-adapters/fastify';
import { internalJsonRequest, type HttpsJsonResponse } from '@pichu/internal-auth-adapters/tls';

export interface AutomationInternalClientConfig {
  environment: 'development' | 'test' | 'staging' | 'production';
  keyring: Keyring;
  sender: 'automation-service';
  tlsCaPath?: string;
}

export class OutboundDeadlineExceededError extends Error {
  override name = 'OutboundDeadlineExceededError';
}

const VALID_ID = /^[A-Za-z0-9_-]{1,128}$/;

export function signedHeaders(
  config: AutomationInternalClientConfig,
  audience: 'vehicle-service' | 'device-service',
  method: string,
  target: string,
  body: Buffer,
  request: FastifyRequest,
): Record<string, string> {
  const principal = getInternalPrincipal(request);
  const now = Date.now();
  const deadline = Math.min(principal.deadline, now + 5_000);
  if (deadline <= now) throw new OutboundDeadlineExceededError();
  const key = config.keyring.find(
    (candidate) =>
      candidate.environment === config.environment &&
      candidate.sender === config.sender &&
      candidate.audience === audience &&
      candidate.state === 'active' &&
      candidate.notBefore <= now &&
      now < candidate.notAfter,
  );
  if (!key) throw new Error('Internal authentication unavailable');
  const headers: InternalUnsignedHeadersV2 = {
    'x-internal-auth-version': '2',
    'x-service-name': config.sender,
    'x-service-audience': audience,
    'x-service-key-id': key.keyId,
    'x-contract-version': 'v1',
    'x-timestamp': String(now),
    'x-nonce': generateNonce(),
    'x-request-id': VALID_ID.test(principal.requestId) ? principal.requestId : randomUUID(),
    'x-internal-deadline': String(deadline),
    ...(body.byteLength ? { 'content-type': 'application/json' as const } : {}),
  };
  return {
    ...headers,
    'x-signature': signRequest(
      {
        environment: config.environment,
        sender: config.sender,
        audience,
        keyring: config.keyring,
        now,
      },
      headers,
      { method, target, body },
    ),
  };
}

export async function executeSignedInternalRequest(
  request: FastifyRequest,
  config: AutomationInternalClientConfig,
  input: {
    audience: 'vehicle-service' | 'device-service';
    baseUrl: string;
    method: 'GET' | 'POST';
    path: string;
    body?: Buffer;
  },
): Promise<HttpsJsonResponse> {
  const inboundSignal = getInternalSignal(request);
  const deadline = getInternalPrincipal(request).deadline;
  const attempts = input.method === 'GET' ? 2 : 1;
  const payload = input.body ?? Buffer.alloc(0);
  for (let attempt = 0; attempt < attempts; attempt += 1) {
    const remaining = deadline - Date.now();
    if (remaining <= 0 || inboundSignal.aborted) throw new OutboundDeadlineExceededError();
    const timeoutMs = Math.min(input.method === 'GET' ? 1_000 : 2_000, remaining);
    try {
      const response = await internalJsonRequest({
        url: `${input.baseUrl.replace(/\/+$/, '')}${input.path}`,
        method: input.method,
        headers: signedHeaders(config, input.audience, input.method, input.path, payload, request),
        body: input.method === 'GET' ? undefined : payload,
        signal: AbortSignal.any([inboundSignal, AbortSignal.timeout(timeoutMs)]),
        timeoutMs,
        tls: { caPath: config.tlsCaPath ?? '' },
      });
      if (
        input.method !== 'GET' ||
        ![502, 503, 504].includes(response.status) ||
        attempt + 1 >= attempts
      ) {
        return response;
      }
    } catch (error) {
      if (attempt + 1 >= attempts) {
        if (inboundSignal.aborted || deadline <= Date.now()) {
          throw new OutboundDeadlineExceededError();
        }
        throw error;
      }
    }
    const delay = randomInt(100, 301);
    if (deadline - Date.now() <= delay) throw new OutboundDeadlineExceededError();
    await new Promise<void>((resolve, reject) => {
      const timer = setTimeout(resolve, delay);
      inboundSignal.addEventListener(
        'abort',
        () => {
          clearTimeout(timer);
          reject(new OutboundDeadlineExceededError());
        },
        { once: true },
      );
    });
  }
  throw new OutboundDeadlineExceededError();
}
