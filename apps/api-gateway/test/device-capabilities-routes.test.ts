import assert from 'node:assert/strict';
import test from 'node:test';
import { createHmac } from 'node:crypto';
import { createApp } from '../src/app.js';
import { gatewayEnvSchema, type GatewayEnv } from '../src/config/env.js';
import { testInternalAuthEnv } from './test-env.js';

const userId = '507f1f77bcf86cd799439011';
const vehicleId = '507f1f77bcf86cd799439013';
const deviceId = '507f1f77bcf86cd799439015';
const credentialId = '507f1f77bcf86cd799439017';
const challengeId = '507f1f77bcf86cd799439031';
const manifestId = '507f1f77bcf86cd799439032';
const secret = 'j'.repeat(32);
const fingerprint = `sha256:${'a'.repeat(64)}`;
const challenge = 'ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8';
const signature =
  'pobMhCedEBz-1oaWKnuirWj96o5UNkmbADvBNgNkBiI-x3RD1u0PzJ-TVXsE1P0h4udxA0izS_3vUtn4DeYpDw';

function token(sub = userId): string {
  const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
  const payload = Buffer.from(
    JSON.stringify({
      sub,
      sid: '507f1f77bcf86cd799439012',
      iss: 'issuer',
      aud: 'audience',
      iat: Math.floor(Date.now() / 1000),
      exp: Math.floor(Date.now() / 1000) + 900,
    }),
  ).toString('base64url');
  const sig = createHmac('sha256', secret).update(`${header}.${payload}`).digest('base64url');
  return `${header}.${payload}.${sig}`;
}

function environment(): GatewayEnv {
  return gatewayEnvSchema.parse({
    HOST: '127.0.0.1',
    PORT: 3000,
    NODE_ENV: 'test',
    ...testInternalAuthEnv,
    JWT_SECRET: secret,
    JWT_ISSUER: 'issuer',
    JWT_AUDIENCE: 'audience',
    VEHICLE_SERVICE_URL: 'http://vehicle.test',
    DEVICE_SERVICE_URL: 'http://device.test',
    IDENTITY_SERVICE_URL: 'http://identity.test',
    PROXY_TIMEOUT_MS: 200,
  });
}

const manifest = {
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

const detail = {
  deviceId,
  vehicleId,
  identifier: 'esp32-sunroof-01',
  status: 'ACTIVE',
  operational: true,
  credential: {
    credentialId,
    keyId: 'dk_AAAAAAAAAAAAAAAAAAAAAA',
    algorithm: 'Ed25519',
    fingerprint,
    status: 'ACTIVE',
    usable: true,
    activatedAt: '2026-11-30T10:00:00.000Z',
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
  createdAt: '2026-11-30T10:00:00.000Z',
  updatedAt: '2026-11-30T10:00:00.000Z',
  linkedAt: '2026-11-30T10:01:00.000Z',
  compromisedAt: null,
  revokedAt: null,
  revocationReason: null,
};

const capabilities = {
  deviceId,
  vehicleId,
  deviceStatus: 'ACTIVE',
  deviceOperational: true,
  credential: { credentialId, fingerprint, status: 'ACTIVE', usable: true },
  evidence: {
    assurance: 'AUTHENTICATED_DEVICE_DECLARATION',
    status: 'VERIFIED',
    operational: true,
    manifest: {
      manifestId,
      ...manifest,
      credentialId,
      credentialFingerprint: fingerprint,
      verifiedAt: '2026-11-30T10:02:00.000Z',
      expiresAt: '2026-12-30T10:02:00.000Z',
    },
    invalidationReason: null,
    invalidatedAt: null,
    evaluatedAt: '2026-11-30T10:02:00.000Z',
  },
};

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

test('TKT-019.1: Gateway routes capability challenge, attestation and read exclusively to Vehicle with JWT-derived identity, strict bodies and mandatory Idempotency-Key', async (context) => {
  const upstreamCalls: Array<{
    url: string;
    method: string;
    audience: string | null;
    idempotencyKey: string | null;
    nonce: string | null;
    body: unknown;
  }> = [];
  let mode: 'normal' | 'conflict' | 'forbidden' | '503' = 'normal';

  const app = createApp({
    env: environment(),
    fetchImpl: async (url, init) => {
      const target = String(url);
      if (target.endsWith('/auth/me')) {
        return json(200, {
          id: userId,
          name: 'Owner',
          username: 'owner_01',
          email: 'owner@example.com',
          emailVerified: true,
          emailVerifiedAt: '2026-11-26T12:00:00.000Z',
        });
      }
      const headers = new Headers(init?.headers);
      const rawBody =
        typeof init?.body === 'string'
          ? JSON.parse(init.body)
          : init?.body instanceof Uint8Array
            ? JSON.parse(Buffer.from(init.body).toString('utf8'))
            : undefined;
      upstreamCalls.push({
        url: target,
        method: init?.method ?? 'GET',
        audience: headers.get('x-service-audience'),
        idempotencyKey: headers.get('idempotency-key'),
        nonce: headers.get('x-nonce'),
        body: rawBody,
      });

      if (mode === '503') {
        return json(503, {
          error: 'SERVICE_UNAVAILABLE',
          message: 'Upstream unavailable',
          requestId: 'req-503',
        });
      }
      if (mode === 'conflict') {
        return json(409, {
          error: 'IDEMPOTENCY_KEY_CONFLICT',
          message: 'Idempotency-Key already used with different context or payload',
          requestId: 'req-409',
        });
      }
      if (mode === 'forbidden') {
        return json(403, {
          error: 'FORBIDDEN',
          message: 'Only the canonical vehicle owner may perform this operation',
          requestId: 'req-403',
        });
      }

      if (target.endsWith('/capabilities/challenge')) {
        return json(201, {
          challengeId,
          status: 'ACTIVE',
          message: 'Device capability attestation challenge issued',
          data: {
            protocol: 'pichu-device-capabilities-v1',
            challengeId,
            deviceId,
            vehicleId,
            actorUserId: userId,
            actorMembershipId: '507f1f77bcf86cd799439024',
            credentialId,
            credentialFingerprint: fingerprint,
            manifestSequence: 1,
            challenge,
            expiresAt: '2026-11-30T10:05:00.000Z',
          },
          requestId: 'req-cap-chal',
        });
      }
      if (target.endsWith(`/devices/${deviceId}/capabilities`) && init?.method === 'POST') {
        return json(200, {
          deviceId,
          replayed: false,
          receipt: {
            operation: 'CAPABILITY_MANIFEST_ATTESTATION',
            deviceId,
            vehicleId,
            manifestId,
            challengeId,
            ...manifest,
            credentialId,
            credentialFingerprint: fingerprint,
            supersededManifestId: null,
            verifiedAt: '2026-11-30T10:02:00.000Z',
            expiresAt: '2026-12-30T10:02:00.000Z',
          },
          currentDevice: detail,
          currentCapabilities: capabilities,
          message: 'Device capability manifest verified',
          requestId: 'req-cap',
        });
      }
      if (target.includes(`/devices/${deviceId}/capabilities?`)) {
        return json(200, { data: capabilities, requestId: 'req-cap-read' });
      }
      throw new Error(`Unexpected upstream call: ${init?.method} ${target}`);
    },
  });
  context.after(async () => app.close());

  const baseHeaders = { authorization: `Bearer ${token()}`, 'x-request-id': 'gw-tkt0191' };
  const base = `/api/vehicles/${vehicleId}/devices/${deviceId}/capabilities`;
  const confirmPayload = { challengeId, challenge, manifest, signature };

  // OpenAPI documents the three public endpoints
  const docs = await app.inject({ method: 'GET', url: '/docs/json' });
  assert.equal(docs.statusCode, 200);
  const spec = docs.json() as { paths: Record<string, Record<string, unknown>> };
  for (const [route, method] of [
    ['/api/vehicles/{vehicleId}/devices/{deviceId}/capabilities/challenge', 'post'],
    ['/api/vehicles/{vehicleId}/devices/{deviceId}/capabilities', 'post'],
    ['/api/vehicles/{vehicleId}/devices/{deviceId}/capabilities', 'get'],
  ] as const) {
    assert.ok(spec.paths[route]?.[method], `OpenAPI documents ${method.toUpperCase()} ${route}`);
  }

  // Boundary validation happens before any upstream call
  const rejected: Array<{
    label: string;
    method: 'GET' | 'POST';
    url: string;
    headers?: Record<string, string>;
    payload?: unknown;
  }> = [
    { label: 'unauthenticated read', method: 'GET', url: base, headers: {} },
    {
      label: 'unauthenticated attestation',
      method: 'POST',
      url: base,
      headers: { 'idempotency-key': 'idem-x' },
      payload: confirmPayload,
    },
    { label: 'missing Idempotency-Key', method: 'POST', url: base, payload: confirmPayload },
    {
      label: 'malformed Idempotency-Key',
      method: 'POST',
      url: base,
      headers: { 'idempotency-key': 'bad key!' },
      payload: confirmPayload,
    },
    {
      label: 'client-supplied userId',
      method: 'POST',
      url: base,
      headers: { 'idempotency-key': 'idem-x' },
      payload: { ...confirmPayload, userId: '507f1f77bcf86cd799439099' },
    },
    {
      label: 'unknown action',
      method: 'POST',
      url: base,
      headers: { 'idempotency-key': 'idem-x' },
      payload: {
        ...confirmPayload,
        manifest: {
          ...manifest,
          capabilities: [{ ...manifest.capabilities[0], supportedActions: ['OPEN', 'TILT'] }],
        },
      },
    },
    {
      label: 'duplicate action',
      method: 'POST',
      url: base,
      headers: { 'idempotency-key': 'idem-x' },
      payload: {
        ...confirmPayload,
        manifest: {
          ...manifest,
          capabilities: [{ ...manifest.capabilities[0], supportedActions: ['OPEN', 'OPEN'] }],
        },
      },
    },
    {
      label: 'non-canonical action order',
      method: 'POST',
      url: base,
      headers: { 'idempotency-key': 'idem-x' },
      payload: {
        ...confirmPayload,
        manifest: {
          ...manifest,
          capabilities: [{ ...manifest.capabilities[0], supportedActions: ['STOP', 'OPEN'] }],
        },
      },
    },
    {
      label: 'manifest without sequence',
      method: 'POST',
      url: base,
      headers: { 'idempotency-key': 'idem-x' },
      payload: { ...confirmPayload, manifest: { ...manifest, manifestSequence: undefined } },
    },
    {
      label: 'challenge body with fields',
      method: 'POST',
      url: `${base}/challenge`,
      payload: { manifestSequence: 7 },
    },
    { label: 'read with query', method: 'GET', url: `${base}?userId=${userId}` },
  ];
  for (const req of rejected) {
    const res = await app.inject({
      method: req.method,
      url: req.url,
      headers: req.label.startsWith('unauthenticated')
        ? { 'x-request-id': 'gw-tkt0191', ...req.headers }
        : { ...baseHeaders, ...req.headers },
      ...(req.payload !== undefined ? { payload: req.payload as object } : {}),
    });
    const expected = req.label.startsWith('unauthenticated') ? 401 : 400;
    assert.equal(res.statusCode, expected, `${req.label} rejected`);
  }
  assert.equal(upstreamCalls.length, 0, 'invalid requests never reach Vehicle');

  // Challenge: empty body, JWT-derived userId, no Idempotency-Key forwarded
  const chal = await app.inject({ method: 'POST', url: `${base}/challenge`, headers: baseHeaders });
  assert.equal(chal.statusCode, 201);
  assert.equal(
    upstreamCalls.at(-1)?.url,
    `http://vehicle.test/vehicles/${vehicleId}/devices/${deviceId}/capabilities/challenge`,
  );
  assert.deepEqual(upstreamCalls.at(-1)?.body, { userId });
  assert.equal(upstreamCalls.at(-1)?.idempotencyKey, null);

  // Attestation: signed forwarding of Idempotency-Key and payload with JWT-derived userId
  const confirm = await app.inject({
    method: 'POST',
    url: base,
    headers: { ...baseHeaders, 'idempotency-key': 'idem-cap-01' },
    payload: confirmPayload,
  });
  assert.equal(confirm.statusCode, 200);
  const confirmBody = confirm.json() as {
    replayed: boolean;
    currentCapabilities: { evidence: { status: string } };
  };
  assert.equal(confirmBody.replayed, false);
  assert.equal(confirmBody.currentCapabilities.evidence.status, 'VERIFIED');
  assert.equal(upstreamCalls.at(-1)?.idempotencyKey, 'idem-cap-01');
  assert.deepEqual(upstreamCalls.at(-1)?.body, { ...confirmPayload, userId });
  const firstNonce = upstreamCalls.at(-1)?.nonce;
  assert.ok(firstNonce);

  // Explicit client retry with the same key uses a fresh transport nonce
  const retry = await app.inject({
    method: 'POST',
    url: base,
    headers: { ...baseHeaders, 'idempotency-key': 'idem-cap-01' },
    payload: confirmPayload,
  });
  assert.equal(retry.statusCode, 200);
  assert.notEqual(upstreamCalls.at(-1)?.nonce, firstNonce);

  // Read: userId comes from the JWT only
  const read = await app.inject({ method: 'GET', url: base, headers: baseHeaders });
  assert.equal(read.statusCode, 200);
  assert.equal(
    upstreamCalls.at(-1)?.url,
    `http://vehicle.test/vehicles/${vehicleId}/devices/${deviceId}/capabilities?userId=${userId}`,
  );
  assert.equal(
    (read.json() as { data: { evidence: { operational: boolean } } }).data.evidence.operational,
    true,
  );

  // Upstream 403/409 propagate; mutations are never auto-retried on 503
  mode = 'forbidden';
  const forbidden = await app.inject({
    method: 'POST',
    url: `${base}/challenge`,
    headers: baseHeaders,
  });
  assert.equal(forbidden.statusCode, 403);
  assert.equal((forbidden.json() as { error: string }).error, 'FORBIDDEN');

  mode = 'conflict';
  const conflict = await app.inject({
    method: 'POST',
    url: base,
    headers: { ...baseHeaders, 'idempotency-key': 'idem-cap-01' },
    payload: confirmPayload,
  });
  assert.equal(conflict.statusCode, 409);
  assert.equal((conflict.json() as { error: string }).error, 'IDEMPOTENCY_KEY_CONFLICT');

  mode = '503';
  const before = upstreamCalls.length;
  const unavailable = await app.inject({
    method: 'POST',
    url: base,
    headers: { ...baseHeaders, 'idempotency-key': 'idem-cap-503' },
    payload: confirmPayload,
  });
  assert.equal(unavailable.statusCode, 503);
  assert.equal(upstreamCalls.length - before, 1);

  assert.ok(
    upstreamCalls.every(
      (call) => call.url.startsWith('http://vehicle.test/') && call.audience === 'vehicle-service',
    ),
    'capability routes target vehicle-service exclusively; the Gateway never calls Device',
  );
});
