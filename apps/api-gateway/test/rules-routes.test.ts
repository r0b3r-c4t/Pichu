import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import test from 'node:test';
import { createApp } from '../src/app.js';
import { gatewayEnvSchema, type GatewayEnv } from '../src/config/env.js';
import { testInternalAuthEnv } from './test-env.js';

const userId = '507f1f77bcf86cd799439011';
const vehicleId = '507f1f77bcf86cd799439012';
const moduleId = '507f1f77bcf86cd799439013';
const ruleId = '507f1f77bcf86cd799439014';
const secret = 'r'.repeat(32);

function token(): string {
  const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
  const payload = Buffer.from(
    JSON.stringify({
      sub: userId,
      sid: '507f1f77bcf86cd799439015',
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

const definition = {
  kind: 'SUNROOF_SCHEDULED_ACTION',
  schemaVersion: 1,
  spec: {
    trigger: { kind: 'DAILY_TIME', localTime: '08:30', timeZone: 'America/Mexico_City' },
    action: { kind: 'MODULE_ACTION', action: 'CLOSE' },
  },
} as const;

const rule = {
  ruleId,
  ruleFamilyId: ruleId,
  vehicleId,
  moduleId,
  definitionVersion: 1,
  definition,
  definitionHash: `sha256:${'a'.repeat(64)}`,
  supersedesRuleId: null,
  administrativeStatus: 'DRAFT',
  revision: 0,
  effectiveEligibility: {
    status: 'COMPATIBLE_BUT_UNSUPPORTED',
    reason: 'Execution is unavailable',
    evaluatedAt: '2026-12-01T12:00:00.000Z',
  },
  executionSupport: 'UNSUPPORTED',
  createdAt: '2026-12-01T12:00:00.000Z',
  updatedAt: '2026-12-01T12:00:00.000Z',
  archivedAt: null,
  archiveReason: null,
};

test('Gateway validates, documents and proxies every rule route to Automation', async (context) => {
  const calls: Array<{
    url: string;
    method: string;
    body?: Record<string, unknown>;
    key: string | null;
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
        body,
        key: headers.get('idempotency-key'),
      });
      if (target.endsWith('/enable')) {
        return new Response(JSON.stringify({ error: 'EXECUTION_UNAVAILABLE' }), {
          status: 422,
          headers: { 'content-type': 'application/json' },
        });
      }
      const responseBody =
        target.includes('/history') || (target.includes('/rules?') && init?.method === 'GET')
          ? { rules: [rule], nextCursor: null }
          : rule;
      return new Response(JSON.stringify(responseBody), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    },
  });
  context.after(async () => app.close());

  const auth = { authorization: `Bearer ${token()}` };
  const mutation = { ...auth, 'idempotency-key': 'rule-idem-1' };
  const base = `/api/vehicles/${vehicleId}/modules/${moduleId}/rules`;
  const requests = [
    { method: 'POST', url: base, headers: mutation, payload: { definition } },
    { method: 'GET', url: base, headers: auth },
    { method: 'GET', url: `${base}/${ruleId}`, headers: auth },
    {
      method: 'GET',
      url: `${base}/families/${ruleId}/history`,
      headers: auth,
    },
    {
      method: 'POST',
      url: `${base}/${ruleId}/supersede`,
      headers: mutation,
      payload: { expectedRevision: 0, definition },
    },
    {
      method: 'POST',
      url: `${base}/${ruleId}/enable`,
      headers: mutation,
      payload: { expectedRevision: 0 },
    },
    {
      method: 'POST',
      url: `${base}/${ruleId}/disable`,
      headers: mutation,
      payload: { expectedRevision: 0 },
    },
    {
      method: 'DELETE',
      url: `${base}/${ruleId}`,
      headers: mutation,
      payload: { expectedRevision: 0 },
    },
  ] as const;

  for (const request of requests) {
    const response = await app.inject(request);
    const isEnable = request.url.endsWith('/enable');
    assert.equal(
      response.statusCode,
      isEnable ? 422 : 200,
      `${request.method} ${request.url}: ${response.body}`,
    );
    if (isEnable) {
      assert.equal(response.json<{ error: string }>().error, 'EXECUTION_UNAVAILABLE');
    }
  }
  assert.equal(calls.length, requests.length);
  assert.ok(calls.every((call) => call.url.startsWith('http://automation.test/')));
  assert.equal(calls[0]?.body?.userId, userId);
  assert.equal(calls[0]?.key, 'rule-idem-1');
  assert.match(calls[1]?.url ?? '', new RegExp(`userId=${userId}`));

  const docs = await app.inject({ method: 'GET', url: '/docs/json' });
  const paths = (docs.json() as { paths: Record<string, Record<string, unknown>> }).paths;
  for (const path of [
    '/api/vehicles/{vehicleId}/modules/{moduleId}/rules',
    '/api/vehicles/{vehicleId}/modules/{moduleId}/rules/{ruleId}',
    '/api/vehicles/{vehicleId}/modules/{moduleId}/rules/{ruleId}/supersede',
    '/api/vehicles/{vehicleId}/modules/{moduleId}/rules/{ruleId}/enable',
    '/api/vehicles/{vehicleId}/modules/{moduleId}/rules/{ruleId}/disable',
    '/api/vehicles/{vehicleId}/modules/{moduleId}/rules/families/{ruleFamilyId}/history',
  ]) {
    assert.ok(paths[path], path);
  }
  const enableResponses = (
    paths['/api/vehicles/{vehicleId}/modules/{moduleId}/rules/{ruleId}/enable'] as {
      post: { responses: Record<string, unknown> };
    }
  ).post.responses;
  assert.ok(enableResponses['422'], 'enable documents 422 EXECUTION_UNAVAILABLE');
});

test('Gateway rejects malformed rules and missing mutation idempotency', async (context) => {
  let calls = 0;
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
      calls += 1;
      return new Response('{}', { status: 200 });
    },
  });
  context.after(async () => app.close());
  const response = await app.inject({
    method: 'POST',
    url: `/api/vehicles/${vehicleId}/modules/${moduleId}/rules`,
    headers: { authorization: `Bearer ${token()}` },
    payload: {
      definition: {
        ...definition,
        spec: {
          ...definition.spec,
          trigger: { ...definition.spec.trigger, localTime: '24:00' },
        },
      },
    },
  });
  assert.equal(response.statusCode, 400);
  assert.equal(calls, 0);
});
