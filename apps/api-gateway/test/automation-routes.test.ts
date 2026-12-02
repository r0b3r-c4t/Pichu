import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import test from 'node:test';
import { createApp } from '../src/app.js';
import { gatewayEnvSchema, type GatewayEnv } from '../src/config/env.js';
import { testInternalAuthEnv } from './test-env.js';

const userId = '507f1f77bcf86cd799439011';
const vehicleId = '507f1f77bcf86cd799439012';
const moduleId = '507f1f77bcf86cd799439013';
const secret = 'j'.repeat(32);

function token(): string {
  const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
  const payload = Buffer.from(
    JSON.stringify({
      sub: userId,
      sid: '507f1f77bcf86cd799439014',
      iss: 'issuer',
      aud: 'audience',
      iat: Math.floor(Date.now() / 1000),
      exp: Math.floor(Date.now() / 1000) + 900,
    }),
  ).toString('base64url');
  const signature = createHmac('sha256', secret).update(`${header}.${payload}`).digest('base64url');
  return `${header}.${payload}.${signature}`;
}

function environment(): GatewayEnv {
  return gatewayEnvSchema.parse({
    NODE_ENV: 'test',
    ...testInternalAuthEnv,
    JWT_SECRET: secret,
    JWT_ISSUER: 'issuer',
    JWT_AUDIENCE: 'audience',
    IDENTITY_SERVICE_URL: 'http://identity.test',
    VEHICLE_SERVICE_URL: 'http://vehicle.test',
    DEVICE_SERVICE_URL: 'http://device.test',
    AUTOMATION_SERVICE_URL: 'http://automation.test',
  });
}

const moduleResponse = {
  moduleId,
  vehicleId,
  deviceId: moduleId,
  kind: 'SUNROOF',
  capabilityKey: 'sunroof.main',
  administrativeStatus: 'DRAFT',
  revision: 0,
  metadata: { displayName: null },
  desiredConfigurationVersion: null,
  appliedConfiguration: null,
  desiredOperationalState: null,
  capabilityVerification: {
    status: 'UNVERIFIED',
    capabilityVersion: null,
    firmwareVersion: null,
    verifiedAt: null,
    expiresAt: null,
    source: null,
  },
  effectiveAvailability: {
    status: 'CAPABILITY_UNVERIFIED',
    reason: 'Capability evidence has not been verified',
    evaluatedAt: '2026-12-01T12:00:00.000Z',
  },
  createdAt: '2026-12-01T12:00:00.000Z',
  updatedAt: '2026-12-01T12:00:00.000Z',
};

test('Gateway registers and proxies all module routes exclusively to Automation', async (context) => {
  const calls: Array<{
    url: string;
    method: string;
    audience: string | null;
    idempotencyKey: string | null;
    body?: Record<string, unknown>;
  }> = [];
  const app = createApp({
    env: environment(),
    fetchImpl: async (url, init) => {
      const target = String(url);
      if (target.endsWith('/auth/me')) {
        return new Response(
          JSON.stringify({
            id: userId,
            name: 'Owner',
            username: 'owner_01',
            email: 'owner@example.com',
            emailVerified: true,
            emailVerifiedAt: '2026-12-01T12:00:00.000Z',
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      const headers = new Headers(init?.headers);
      const body =
        init?.body instanceof Uint8Array
          ? (JSON.parse(Buffer.from(init.body).toString('utf8')) as Record<string, unknown>)
          : undefined;
      calls.push({
        url: target,
        method: init?.method ?? 'GET',
        audience: headers.get('x-service-audience'),
        idempotencyKey: headers.get('idempotency-key'),
        body,
      });
      const responseBody = target.includes('/configurations/1')
        ? {
            moduleId,
            vehicleId,
            capabilityKey: 'sunroof.main',
            version: 1,
            schemaVersion: 1,
            parameters: {},
            parametersHash: 'a'.repeat(64),
            supersedesVersion: null,
            createdAt: '2026-12-01T12:00:00.000Z',
          }
        : target.includes('/configurations')
          ? {}
          : target.includes('/modules?')
            ? { modules: [], nextCursor: null }
            : moduleResponse;
      return new Response(JSON.stringify(responseBody), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    },
  });
  context.after(async () => app.close());

  const auth = { authorization: `Bearer ${token()}` };
  const mutation = { ...auth, 'idempotency-key': 'module-idem-1' };
  const requests = [
    {
      method: 'POST',
      url: `/api/vehicles/${vehicleId}/modules`,
      headers: mutation,
      payload: { deviceId: moduleId, capabilityKey: 'sunroof.main' },
    },
    { method: 'GET', url: `/api/vehicles/${vehicleId}/modules?limit=10`, headers: auth },
    { method: 'GET', url: `/api/vehicles/${vehicleId}/modules/${moduleId}`, headers: auth },
    {
      method: 'PATCH',
      url: `/api/vehicles/${vehicleId}/modules/${moduleId}`,
      headers: mutation,
      payload: { expectedRevision: 0, metadata: { displayName: 'Roof' } },
    },
    {
      method: 'POST',
      url: `/api/vehicles/${vehicleId}/modules/${moduleId}/enable`,
      headers: mutation,
      payload: { expectedRevision: 1 },
    },
    {
      method: 'POST',
      url: `/api/vehicles/${vehicleId}/modules/${moduleId}/disable`,
      headers: mutation,
      payload: { expectedRevision: 2 },
    },
    {
      method: 'DELETE',
      url: `/api/vehicles/${vehicleId}/modules/${moduleId}`,
      headers: mutation,
      payload: { expectedRevision: 3, reason: 'ADMINISTRATIVE' },
    },
    {
      method: 'POST',
      url: `/api/vehicles/${vehicleId}/modules/${moduleId}/configurations`,
      headers: mutation,
      payload: { expectedRevision: 0, schemaVersion: 1, parameters: {} },
    },
    {
      method: 'GET',
      url: `/api/vehicles/${vehicleId}/modules/${moduleId}/configurations`,
      headers: auth,
    },
    {
      method: 'GET',
      url: `/api/vehicles/${vehicleId}/modules/${moduleId}/configurations/1`,
      headers: auth,
    },
  ] as const;

  for (const request of requests) {
    const response = await app.inject(request);
    assert.equal(response.statusCode, 200, `${request.method} ${request.url}`);
  }
  assert.equal(calls.length, requests.length);
  assert.ok(
    calls.every(
      (call) =>
        call.url.startsWith('http://automation.test/') && call.audience === 'automation-service',
    ),
  );
  assert.equal(calls[0]?.body?.userId, userId);
  assert.match(calls[1]?.url ?? '', new RegExp(`userId=${userId}`));
  assert.equal(calls[0]?.idempotencyKey, 'module-idem-1');

  const docs = await app.inject({ method: 'GET', url: '/docs/json' });
  const paths = (docs.json() as { paths: Record<string, Record<string, unknown>> }).paths;
  for (const [path, method] of [
    ['/api/vehicles/{vehicleId}/modules', 'post'],
    ['/api/vehicles/{vehicleId}/modules', 'get'],
    ['/api/vehicles/{vehicleId}/modules/{moduleId}', 'get'],
    ['/api/vehicles/{vehicleId}/modules/{moduleId}', 'patch'],
    ['/api/vehicles/{vehicleId}/modules/{moduleId}/enable', 'post'],
    ['/api/vehicles/{vehicleId}/modules/{moduleId}/disable', 'post'],
    ['/api/vehicles/{vehicleId}/modules/{moduleId}', 'delete'],
    ['/api/vehicles/{vehicleId}/modules/{moduleId}/configurations', 'post'],
    ['/api/vehicles/{vehicleId}/modules/{moduleId}/configurations', 'get'],
    ['/api/vehicles/{vehicleId}/modules/{moduleId}/configurations/{version}', 'get'],
  ] as const) {
    assert.ok(paths[path]?.[method], `${method.toUpperCase()} ${path}`);
  }
});

test('Gateway rejects invalid module params and missing Idempotency-Key before proxying', async (context) => {
  let upstreamCalls = 0;
  const app = createApp({
    env: environment(),
    fetchImpl: async (url) => {
      if (String(url).endsWith('/auth/me')) {
        return new Response(
          JSON.stringify({
            id: userId,
            name: 'Owner',
            username: 'owner_01',
            email: 'owner@example.com',
            emailVerified: true,
            emailVerifiedAt: '2026-12-01T12:00:00.000Z',
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      upstreamCalls += 1;
      return new Response('{}', { status: 200 });
    },
  });
  context.after(async () => app.close());
  const auth = { authorization: `Bearer ${token()}` };

  const invalidId = await app.inject({
    method: 'GET',
    url: `/api/vehicles/${vehicleId}/modules/not-an-object-id`,
    headers: auth,
  });
  assert.equal(invalidId.statusCode, 400);

  const invalidVersion = await app.inject({
    method: 'GET',
    url: `/api/vehicles/${vehicleId}/modules/${moduleId}/configurations/0`,
    headers: auth,
  });
  assert.equal(invalidVersion.statusCode, 400);

  const missingKey = await app.inject({
    method: 'POST',
    url: `/api/vehicles/${vehicleId}/modules`,
    headers: auth,
    payload: { deviceId: moduleId, capabilityKey: 'sunroof.main' },
  });
  assert.equal(missingKey.statusCode, 400);
  assert.equal(upstreamCalls, 0);
});
