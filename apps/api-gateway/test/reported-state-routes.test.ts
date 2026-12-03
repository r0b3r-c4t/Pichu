import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import test from 'node:test';
import { createApp } from '../src/app.js';
import { gatewayEnvSchema, type GatewayEnv } from '../src/config/env.js';
import { testInternalAuthEnv } from './test-env.js';

const userId = '507f1f77bcf86cd799439011';
const vehicleId = '507f1f77bcf86cd799439012';
const moduleId = '507f1f77bcf86cd799439013';
const deviceId = '507f1f77bcf86cd799439014';
const credentialId = '507f1f77bcf86cd799439016';
const secret = 'r'.repeat(32);
const fingerprint = `sha256:${'a'.repeat(64)}`;
const signature =
  'H3aM2cM1xRnmvpIAqfvSvcxMwSAjVkPEH5gmI-iTyIlwdn24ZJsjrdFUEKJpn4s-BN_XiJTntJTKU6jTMOg6Cw';
const base = `/api/vehicles/${vehicleId}/modules/${moduleId}/reported-state`;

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
  const mac = createHmac('sha256', secret).update(`${header}.${payload}`).digest('base64url');
  return `${header}.${payload}.${mac}`;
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

const envelope = {
  deviceId,
  vehicleId,
  moduleId,
  credentialId,
  credentialFingerprint: fingerprint,
  reportId: 'rep_0001',
  bootId: 'boot_abc-01',
  bootCounter: 3,
  sequence: 7,
  schemaKind: 'SUNROOF_STATE',
  schemaVersion: 1,
  quality: 'ESTIMATED',
  observationSource: 'DEVICE_INFERENCE',
  observationTimeTrust: 'UNTRUSTED',
  observedAt: '2026-12-02T20:03:04.005Z',
  appliedConfigurationVersion: null,
  commandId: null,
  value: { motion: 'STOPPED', position: 'UNKNOWN', faultCode: 'NONE' },
  signature,
};
const submit = { envelope, transport: { channel: 'PHONE_RELAY_BLE' } };

const reportedState = {
  moduleId,
  vehicleId,
  deviceId,
  schemaKind: 'SUNROOF_STATE',
  schemaVersion: 1,
  quality: 'ESTIMATED',
  value: { motion: 'STOPPED', position: 'UNKNOWN', faultCode: 'NONE' },
  observationSource: 'DEVICE_INFERENCE',
  observedAt: '2026-12-02T20:03:04.005Z',
  observationTimeTrust: 'UNTRUSTED',
  receivedAt: '2026-12-02T20:03:06.000Z',
  emitter: { type: 'DEVICE', deviceId, credentialId, credentialFingerprint: fingerprint },
  transport: { channel: 'PHONE_RELAY_BLE' },
  reportId: 'rep_0001',
  bootId: 'boot_abc-01',
  bootCounter: 3,
  sequence: 7,
  commandId: null,
  appliedConfigurationVersion: null,
  revision: 0,
};
const submitResponse = { outcome: 'ACCEPTED', reportId: 'rep_0001', reportedState };

interface Call {
  url: string;
  method: string;
  body?: Record<string, unknown>;
  key: string | null;
}

function buildApp(
  respond: (call: Call) => Response = () =>
    new Response(JSON.stringify(submitResponse), {
      status: 201,
      headers: { 'content-type': 'application/json' },
    }),
) {
  const calls: Call[] = [];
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
      const body =
        init?.body instanceof Uint8Array
          ? (JSON.parse(Buffer.from(init.body).toString('utf8')) as Record<string, unknown>)
          : undefined;
      const call: Call = {
        url: target,
        method: init?.method ?? 'GET',
        body,
        key: new Headers(init?.headers).get('idempotency-key'),
      };
      calls.push(call);
      return respond(call);
    },
  });
  return { app, calls };
}

const auth = { authorization: `Bearer ${token()}` };

test('Gateway proxies reported-state POST with the verified user and the Idempotency-Key', async (context) => {
  const { app, calls } = buildApp();
  context.after(async () => app.close());

  const response = await app.inject({
    method: 'POST',
    url: base,
    headers: { ...auth, 'idempotency-key': 'reported-idem-1' },
    payload: submit,
  });
  assert.equal(response.statusCode, 201, response.body);
  const json = response.json<typeof submitResponse>();
  assert.equal(json.outcome, 'ACCEPTED');
  assert.deepEqual(json.reportedState.value, {
    motion: 'STOPPED',
    position: 'UNKNOWN',
    faultCode: 'NONE',
  });

  assert.equal(calls.length, 1);
  const call = calls[0]!;
  assert.equal(call.method, 'POST');
  assert.equal(
    call.url,
    `http://automation.test/vehicles/${vehicleId}/modules/${moduleId}/reported-state`,
  );
  assert.equal(call.key, 'reported-idem-1');
  assert.equal(call.body?.userId, userId);
  assert.deepEqual(call.body?.transport, { channel: 'PHONE_RELAY_BLE' });
  assert.deepEqual(call.body?.envelope, envelope);
});

test('Gateway ignores a client-supplied userId and rejects it as an unknown field', async (context) => {
  const { app, calls } = buildApp();
  context.after(async () => app.close());

  const response = await app.inject({
    method: 'POST',
    url: base,
    headers: { ...auth, 'idempotency-key': 'reported-idem-2' },
    payload: { ...submit, userId: '507f1f77bcf86cd7994390ff' },
  });
  assert.equal(response.statusCode, 400);
  assert.equal(calls.length, 0);
});

test('Gateway proxies reported-state GET deriving userId from the JWT', async (context) => {
  const readResponse = {
    moduleId,
    vehicleId,
    reportedState: null,
    freshness: null,
    validity: {
      evaluatedAt: '2026-12-02T20:03:10.000Z',
      upstreamStatus: 'UNAVAILABLE',
      moduleStatus: 'ENABLED',
      effectiveAvailability: {
        status: 'UNKNOWN',
        reason: 'UPSTREAM_UNAVAILABLE',
        evaluatedAt: '2026-12-02T20:03:10.000Z',
      },
      deviceStatus: null,
      credentialStatus: null,
      emitterCredentialCurrent: null,
      capabilityEvidenceStatus: null,
      validity: 'UNVERIFIABLE',
    },
  };
  const { app, calls } = buildApp(
    () =>
      new Response(JSON.stringify(readResponse), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      }),
  );
  context.after(async () => app.close());

  const response = await app.inject({ method: 'GET', url: base, headers: auth });
  assert.equal(response.statusCode, 200, response.body);
  assert.equal(calls.length, 1);
  assert.equal(calls[0]?.method, 'GET');
  assert.equal(
    calls[0]?.url,
    `http://automation.test/vehicles/${vehicleId}/modules/${moduleId}/reported-state?userId=${userId}`,
  );
  assert.equal(response.json<{ reportedState: unknown }>().reportedState, null);
});

test('Gateway requires authentication for both reported-state routes', async (context) => {
  const { app, calls } = buildApp();
  context.after(async () => app.close());
  const post = await app.inject({
    method: 'POST',
    url: base,
    headers: { 'idempotency-key': 'reported-idem-3' },
    payload: submit,
  });
  const get = await app.inject({ method: 'GET', url: base });
  assert.equal(post.statusCode, 401);
  assert.equal(get.statusCode, 401);
  assert.equal(calls.length, 0);
});

test('Gateway rejects reported-state POST without a valid Idempotency-Key', async (context) => {
  const { app, calls } = buildApp();
  context.after(async () => app.close());

  const missing = await app.inject({ method: 'POST', url: base, headers: auth, payload: submit });
  assert.equal(missing.statusCode, 400);
  const malformed = await app.inject({
    method: 'POST',
    url: base,
    headers: { ...auth, 'idempotency-key': 'no spaces allowed' },
    payload: submit,
  });
  assert.equal(malformed.statusCode, 400);
  assert.equal(calls.length, 0);
});

test('Gateway validates reported-state params, body and query before proxying', async (context) => {
  const { app, calls } = buildApp();
  context.after(async () => app.close());
  const headers = { ...auth, 'idempotency-key': 'reported-idem-4' };

  const cases: Array<{ name: string; url: string; payload: unknown }> = [
    {
      name: 'malformed module id',
      url: `/api/vehicles/${vehicleId}/modules/not-an-id/reported-state`,
      payload: submit,
    },
    { name: 'missing envelope', url: base, payload: { transport: submit.transport } },
    { name: 'missing transport', url: base, payload: { envelope } },
    {
      name: 'unknown transport channel',
      url: base,
      payload: { envelope, transport: { channel: 'SMOKE_SIGNAL' } },
    },
    {
      name: 'truncated signature',
      url: base,
      payload: { ...submit, envelope: { ...envelope, signature: signature.slice(0, 40) } },
    },
    {
      name: 'UNKNOWN quality carrying a value',
      url: base,
      payload: {
        ...submit,
        envelope: {
          ...envelope,
          quality: 'UNKNOWN',
          observationSource: 'NONE',
          observationTimeTrust: 'UNAVAILABLE',
          observedAt: null,
        },
      },
    },
    {
      name: 'non-canonical value',
      url: base,
      payload: { ...submit, envelope: { ...envelope, value: { position: 1.5 } } },
    },
    {
      name: 'extra envelope field',
      url: base,
      payload: { ...submit, envelope: { ...envelope, extra: true } },
    },
    { name: 'unexpected query', url: `${base}?force=true`, payload: submit },
  ];
  for (const item of cases) {
    const response = await app.inject({
      method: 'POST',
      url: item.url,
      headers,
      payload: item.payload as Record<string, unknown>,
    });
    assert.equal(response.statusCode, 400, `${item.name}: ${response.body}`);
  }

  const getWithQuery = await app.inject({ method: 'GET', url: `${base}?userId=x`, headers: auth });
  assert.equal(getWithQuery.statusCode, 400);
  const getBadModule = await app.inject({
    method: 'GET',
    url: `/api/vehicles/${vehicleId}/modules/not-an-id/reported-state`,
    headers: auth,
  });
  assert.equal(getBadModule.statusCode, 400);
  assert.equal(calls.length, 0);
});

test('Gateway normalizes upstream reported-state errors', async (context) => {
  const { app } = buildApp(
    () =>
      new Response(JSON.stringify({ error: 'SEQUENCE_CONFLICT', message: 'sequence conflict' }), {
        status: 409,
        headers: { 'content-type': 'application/json' },
      }),
  );
  context.after(async () => app.close());
  const response = await app.inject({
    method: 'POST',
    url: base,
    headers: { ...auth, 'idempotency-key': 'reported-idem-5' },
    payload: submit,
  });
  assert.equal(response.statusCode, 409);
  assert.equal(response.json<{ error: string }>().error, 'SEQUENCE_CONFLICT');
});

test('Gateway documents the reported-state routes in OpenAPI', async (context) => {
  const { app } = buildApp();
  context.after(async () => app.close());
  const docs = await app.inject({ method: 'GET', url: '/docs/json' });
  assert.equal(docs.statusCode, 200);
  const paths = (
    docs.json() as {
      paths: Record<string, Record<string, { parameters?: Array<{ name: string }> }>>;
    }
  ).paths;
  const path = paths['/api/vehicles/{vehicleId}/modules/{moduleId}/reported-state'];
  assert.ok(path?.post, 'POST documented');
  assert.ok(path?.get, 'GET documented');
  assert.ok(
    path?.post?.parameters?.some((parameter) => parameter.name === 'idempotency-key'),
    'POST documents Idempotency-Key',
  );
});
