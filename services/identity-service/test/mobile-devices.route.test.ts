import assert from 'node:assert/strict';
import test from 'node:test';
import { Types } from 'mongoose';
import { generateNonce, signRequest, type KeyEntry } from '@pichu/internal-auth';
import type { NonceStore } from '@pichu/internal-auth-adapters/types';
import { createApp } from '../src/app.js';
import { JwtService } from '../src/security/jwt.js';
import {
  MobileIdentityError,
  type MobileIdentityErrorCode,
} from '../src/services/mobile-errors.js';
import type { MobileIdentityService } from '../src/services/mobile-identity.service.js';

const userId = new Types.ObjectId().toHexString();
const sessionId = new Types.ObjectId().toHexString();
const deviceId = new Types.ObjectId().toHexString();
const jwt = new JwtService({
  secret: 'test-secret-with-at-least-32-bytes-long',
  issuer: 'pichu-test',
  audience: 'pichu-api',
  accessTokenTtlSeconds: 900,
});
const publicKey = 'A'.repeat(121);
const nonce = 'A'.repeat(43);
const signature = 'B'.repeat(86);
const objectId = '507f1f77bcf86cd799439011';

type Call = { method: string; args: unknown[] };

function fakeService(overrides: Record<string, (...args: never[]) => unknown> = {}) {
  const calls: Call[] = [];
  const record =
    (method: string, result: unknown) =>
    async (...args: unknown[]) => {
      calls.push({ method, args });
      const override = overrides[method];
      if (override) return (override as (...a: unknown[]) => unknown)(...args);
      return result;
    };
  const service = {
    createRegistrationChallenge: record('createRegistrationChallenge', { challengeId: objectId }),
    confirmRegistration: record('confirmRegistration', {
      device: { mobileDeviceId: deviceId },
      current: { usable: true, status: 'ACTIVE' },
    }),
    createRotationChallenge: record('createRotationChallenge', { challengeId: objectId }),
    confirmRotation: record('confirmRotation', {
      device: { mobileDeviceId: deviceId },
      current: { usable: true, status: 'ACTIVE' },
    }),
    revokeDevice: record('revokeDevice', {
      device: { mobileDeviceId: deviceId },
      current: { usable: false, status: 'REVOKED' },
    }),
    compromiseDevice: record('compromiseDevice', {
      device: { mobileDeviceId: deviceId },
      current: { usable: false, status: 'COMPROMISED' },
    }),
    patchDevice: record('patchDevice', {
      device: { mobileDeviceId: deviceId },
      current: { usable: true, status: 'ACTIVE' },
    }),
    listDevices: record('listDevices', { devices: [], page: { nextCursor: null } }),
    getDevice: record('getDevice', {
      device: { mobileDeviceId: deviceId },
      current: { usable: true, status: 'ACTIVE' },
    }),
    listSecurityEvents: record('listSecurityEvents', { events: [], page: { nextCursor: null } }),
    getUsableCredentialForInternal: record('getUsableCredentialForInternal', null),
  };
  return { service: service as unknown as MobileIdentityService, calls };
}

function appFor(service: MobileIdentityService, rateLimit?: { limit: number; windowMs: number }) {
  return createApp({
    jwtService: jwt,
    sessionService: { isSessionActive: async () => true } as never,
    mobileIdentityService: service,
    mobileRateLimit: rateLimit,
  });
}

async function bearer() {
  return { authorization: `Bearer ${await jwt.createAccessToken(userId, sessionId)}` };
}

const ROUTES: Array<{ method: 'GET' | 'POST' | 'PATCH'; url: string }> = [
  { method: 'POST', url: '/me/mobile-devices/registration/challenge' },
  { method: 'POST', url: '/me/mobile-devices/registration/confirm' },
  { method: 'GET', url: '/me/mobile-devices' },
  { method: 'GET', url: `/me/mobile-devices/${deviceId}` },
  { method: 'PATCH', url: `/me/mobile-devices/${deviceId}` },
  { method: 'POST', url: `/me/mobile-devices/${deviceId}/credentials/rotate/challenge` },
  { method: 'POST', url: `/me/mobile-devices/${deviceId}/credentials/rotate/confirm` },
  { method: 'POST', url: `/me/mobile-devices/${deviceId}/revoke` },
  { method: 'POST', url: `/me/mobile-devices/${deviceId}/compromise` },
  { method: 'GET', url: `/me/mobile-devices/${deviceId}/security-events` },
];

test('every mobile route requires an authenticated session', async (t) => {
  const { service, calls } = fakeService();
  const app = appFor(service);
  t.after(() => app.close());
  for (const route of ROUTES) {
    const response = await app.inject({
      ...route,
      payload: route.method === 'GET' ? undefined : {},
    });
    assert.equal(response.statusCode, 401, `${route.method} ${route.url}`);
  }
  const revoked = createApp({
    jwtService: jwt,
    sessionService: { isSessionActive: async () => false } as never,
    mobileIdentityService: service,
  });
  t.after(() => revoked.close());
  const response = await revoked.inject({
    method: 'GET',
    url: '/me/mobile-devices',
    headers: await bearer(),
  });
  assert.equal(response.statusCode, 401);
  assert.deepEqual(calls, []);
});

test('the actor comes from the verified token, never from the body', async (t) => {
  const { service, calls } = fakeService();
  const app = appFor(service);
  t.after(() => app.close());
  const headers = await bearer();
  const spoofed = await app.inject({
    method: 'POST',
    url: '/me/mobile-devices/registration/challenge',
    headers,
    payload: { publicKey, currentPassword: 'secret', platform: 'ANDROID', userId: objectId },
  });
  assert.equal(spoofed.statusCode, 400);
  assert.deepEqual(calls, []);

  const ok = await app.inject({
    method: 'POST',
    url: '/me/mobile-devices/registration/challenge',
    headers,
    payload: { publicKey, currentPassword: 'secret', platform: 'ANDROID' },
  });
  assert.equal(ok.statusCode, 200);
  assert.deepEqual(calls[0]?.args[0], { userId, sessionId });
  assert.equal(ok.body.includes('secret'), false);
});

test('registration challenge requires platform; confirm rejects platform/displayName', async (t) => {
  const { service, calls } = fakeService();
  const app = appFor(service, { limit: 1000, windowMs: 60_000 });
  t.after(() => app.close());
  const headers = await bearer();
  const post = (url: string, payload: object, extra: Record<string, string> = {}) =>
    app.inject({ method: 'POST', url, headers: { ...headers, ...extra }, payload });
  const challengeUrl = '/me/mobile-devices/registration/challenge';
  const confirmUrl = '/me/mobile-devices/registration/confirm';

  assert.equal(
    (await post(challengeUrl, { publicKey, currentPassword: 'secret' })).statusCode,
    400,
    'platform is required',
  );
  assert.equal(
    (await post(challengeUrl, { publicKey, currentPassword: 'secret', platform: 'WINDOWS' }))
      .statusCode,
    400,
  );
  const confirmBody = { challengeId: objectId, challenge: nonce, signature };
  for (const extra of [{ platform: 'ANDROID' }, { displayName: 'Pixel' }]) {
    assert.equal(
      (await post(confirmUrl, { ...confirmBody, ...extra }, { 'idempotency-key': 'key-1' }))
        .statusCode,
      400,
      JSON.stringify(extra),
    );
  }
  assert.deepEqual(calls, []);

  const ok = await post(challengeUrl, {
    publicKey,
    currentPassword: 'secret',
    platform: 'IOS',
    displayName: null,
  });
  assert.equal(ok.statusCode, 200);
  assert.deepEqual(calls[0]?.args[1], {
    publicKey,
    currentPassword: 'secret',
    platform: 'IOS',
    displayName: null,
  });
});

test('mutations require a valid Idempotency-Key and strict bodies', async (t) => {
  const { service, calls } = fakeService();
  const app = appFor(service, { limit: 1000, windowMs: 60_000 });
  t.after(() => app.close());
  const headers = await bearer();
  const confirmBody = { challengeId: objectId, challenge: nonce, signature };
  const cases = [
    { url: '/me/mobile-devices/registration/confirm', method: 'POST', body: confirmBody },
    {
      url: `/me/mobile-devices/${deviceId}/credentials/rotate/confirm`,
      method: 'POST',
      body: {
        challengeId: objectId,
        challenge: nonce,
        previousSignature: signature,
        newSignature: signature,
      },
    },
    {
      url: `/me/mobile-devices/${deviceId}/revoke`,
      method: 'POST',
      body: { reason: 'LOST', currentPassword: 'secret' },
    },
    {
      url: `/me/mobile-devices/${deviceId}/compromise`,
      method: 'POST',
      body: { reason: 'STOLEN', currentPassword: 'secret' },
    },
    {
      url: `/me/mobile-devices/${deviceId}`,
      method: 'PATCH',
      body: { displayName: 'Pixel', expectedRevision: 0 },
    },
  ] as const;
  for (const { url, method, body } of cases) {
    const missing = await app.inject({ method, url, headers, payload: body });
    assert.equal(missing.statusCode, 400, `${url} without key`);
    assert.equal(missing.json().error, 'VALIDATION_ERROR');
    const malformed = await app.inject({
      method,
      url,
      headers: { ...headers, 'idempotency-key': 'has space' },
      payload: body,
    });
    assert.equal(malformed.statusCode, 400, `${url} with malformed key`);
    const extra = await app.inject({
      method,
      url,
      headers: { ...headers, 'idempotency-key': 'key-1' },
      payload: { ...body, status: 'ACTIVE' },
    });
    assert.equal(extra.statusCode, 400, `${url} with extra field`);
  }
  assert.deepEqual(calls, []);
  for (const { url, method, body } of cases) {
    const ok = await app.inject({
      method,
      url,
      headers: { ...headers, 'idempotency-key': 'key-1' },
      payload: body,
    });
    assert.equal(ok.statusCode, url.endsWith('registration/confirm') ? 201 : 200, url);
  }
  assert.equal(calls.length, cases.length);
  for (const call of calls) assert.ok(call.args.includes('key-1'));
});

test('system-only revoke reasons and invalid ids never reach the service', async (t) => {
  const { service, calls } = fakeService();
  const app = appFor(service);
  t.after(() => app.close());
  const headers = { ...(await bearer()), 'idempotency-key': 'key-1' };
  for (const reason of ['ACCOUNT_RECOVERY', 'CREDENTIAL_ROTATION']) {
    for (const action of ['revoke', 'compromise']) {
      const response = await app.inject({
        method: 'POST',
        url: `/me/mobile-devices/${deviceId}/${action}`,
        headers,
        payload: { reason, currentPassword: 'secret' },
      });
      assert.equal(response.statusCode, 400);
    }
  }
  const missingPassword = await app.inject({
    method: 'POST',
    url: `/me/mobile-devices/${deviceId}/revoke`,
    headers,
    payload: { reason: 'LOST' },
  });
  assert.equal(missingPassword.statusCode, 400);
  const badId = await app.inject({
    method: 'GET',
    url: '/me/mobile-devices/not-an-id',
    headers: await bearer(),
  });
  assert.equal(badId.statusCode, 404);
  assert.deepEqual(calls, []);
});

test('domain errors map to stable codes without leaking internals', async (t) => {
  const expectations: Array<[MobileIdentityErrorCode, number, string]> = [
    ['INVALID_PROOF', 400, 'INVALID_PROOF'],
    ['INVALID_CHALLENGE', 400, 'INVALID_CHALLENGE'],
    ['STEP_UP_REQUIRED', 403, 'STEP_UP_REQUIRED'],
    ['EMAIL_NOT_VERIFIED', 403, 'EMAIL_NOT_VERIFIED'],
    ['MOBILE_DEVICE_NOT_FOUND', 404, 'RESOURCE_NOT_FOUND'],
    ['IDEMPOTENCY_KEY_CONFLICT', 409, 'IDEMPOTENCY_KEY_CONFLICT'],
    ['DEVICE_LIMIT_REACHED', 409, 'DEVICE_LIMIT_REACHED'],
    ['TOO_MANY_PENDING_CHALLENGES', 429, 'TOO_MANY_PENDING_CHALLENGES'],
    ['SESSION_NOT_ACTIVE', 401, 'UNAUTHORIZED'],
    ['SCHEMA_NOT_READY', 503, 'SERVICE_UNAVAILABLE'],
    ['DATABASE_UNAVAILABLE', 503, 'SERVICE_UNAVAILABLE'],
  ];
  const headers = await bearer();
  for (const [code, status, apiError] of expectations) {
    const { service } = fakeService({
      createRegistrationChallenge: () => {
        throw new MobileIdentityError(code, 'secret internal detail', {
          cause: new Error('mongodb://user:pass@host'),
        });
      },
    });
    const app = appFor(service);
    t.after(() => app.close());
    const response = await app.inject({
      method: 'POST',
      url: '/me/mobile-devices/registration/challenge',
      headers,
      payload: { publicKey, currentPassword: 'secret', platform: 'ANDROID' },
    });
    assert.equal(response.statusCode, status, code);
    assert.equal(response.json().error, apiError, code);
    assert.equal(response.body.includes('secret internal detail'), false);
    assert.equal(response.body.includes('mongodb://'), false);
    assert.ok(response.json().requestId);
  }
});

test('sensitive operations are rate limited per user and IP', async (t) => {
  const { service, calls } = fakeService();
  const app = appFor(service, { limit: 2, windowMs: 60_000 });
  t.after(() => app.close());
  const headers = await bearer();
  const request = (remoteAddress: string) =>
    app.inject({
      method: 'POST',
      url: '/me/mobile-devices/registration/challenge',
      headers,
      remoteAddress,
      payload: { publicKey, currentPassword: 'secret', platform: 'ANDROID' },
    });
  assert.equal((await request('192.0.2.1')).statusCode, 200);
  assert.equal((await request('192.0.2.1')).statusCode, 200);
  const limited = await request('192.0.2.1');
  assert.equal(limited.statusCode, 429);
  assert.ok(Number(limited.headers['retry-after']) >= 1);
  assert.equal(limited.json().error, 'RATE_LIMIT_EXCEEDED');
  assert.equal(calls.length, 2);
  assert.equal((await request('192.0.2.2')).statusCode, 200, 'a different IP has its own budget');
  // Reads are not part of the sensitive budget.
  const read = await app.inject({
    method: 'GET',
    url: '/me/mobile-devices',
    headers,
    remoteAddress: '192.0.2.1',
  });
  assert.equal(read.statusCode, 200);
});

test('list and event queries are validated and forwarded', async (t) => {
  const { service, calls } = fakeService();
  const app = appFor(service);
  t.after(() => app.close());
  const headers = await bearer();
  assert.equal(
    (await app.inject({ method: 'GET', url: '/me/mobile-devices?limit=0', headers })).statusCode,
    400,
  );
  assert.equal(
    (await app.inject({ method: 'GET', url: '/me/mobile-devices?status=BOGUS', headers }))
      .statusCode,
    400,
  );
  assert.equal(
    (await app.inject({ method: 'GET', url: '/me/mobile-devices?userId=x', headers })).statusCode,
    400,
  );
  assert.equal(
    (await app.inject({ method: 'GET', url: '/me/mobile-devices?limit=5&status=ACTIVE', headers }))
      .statusCode,
    200,
  );
  assert.deepEqual(calls[0]?.args[1], { limit: 5, status: 'ACTIVE' });
  assert.equal(
    (
      await app.inject({
        method: 'GET',
        url: `/me/mobile-devices/${deviceId}/security-events?type=ROTATED`,
        headers,
      })
    ).statusCode,
    200,
  );
  assert.equal(
    (
      await app.inject({
        method: 'GET',
        url: `/me/mobile-devices/${deviceId}/security-events?type=ACCOUNT_RECOVERY`,
        headers,
      })
    ).statusCode,
    400,
  );
});

/* ------------------------------ Internal usable-credential ------------------------------ */

function internalKey(sender: 'vehicle-service' | 'device-service'): KeyEntry {
  return {
    environment: 'test',
    sender,
    audience: 'identity-service',
    keyId: `${sender}-test`,
    secret: Buffer.alloc(32, sender === 'vehicle-service' ? 1 : 2),
    notBefore: 1,
    notAfter: 9_000_000_000_000,
    state: 'active',
  };
}

function nonceStore(): NonceStore {
  const seen = new Set<string>();
  return {
    assertReady: async () => undefined,
    reserve: async ({ nonce: value }) =>
      seen.has(value) ? 'replay' : (seen.add(value), 'reserved'),
  };
}

async function signedGet(path: string, entry: KeyEntry, tokenUserId = userId) {
  const now = Date.now();
  const headers = {
    'x-internal-auth-version': '2' as const,
    'x-service-name': entry.sender,
    'x-service-audience': 'identity-service' as const,
    'x-service-key-id': entry.keyId,
    'x-contract-version': 'v1' as const,
    'x-timestamp': String(now),
    'x-nonce': generateNonce(),
    'x-request-id': `request-${entry.sender}`,
    'x-internal-deadline': String(now + 2000),
    authorization: `Bearer ${await jwt.createAccessToken(tokenUserId, sessionId)}`,
  };
  return {
    ...headers,
    'x-signature': signRequest(
      {
        environment: 'test',
        sender: entry.sender,
        audience: 'identity-service',
        keyring: [entry],
        now,
      },
      headers,
      { method: 'GET', target: path, body: Buffer.alloc(0) },
    ),
  };
}

const usable = {
  userId,
  mobileDeviceId: deviceId,
  securityGeneration: 3,
  usable: true,
  status: 'ACTIVE',
  credentialId: objectId,
  keyId: `mk_${'A'.repeat(22)}`,
  fingerprint: `sha256:${'a'.repeat(64)}`,
  publicKey,
};

function internalApp(entries: readonly KeyEntry[], result: unknown) {
  const { service, calls } = fakeService({ getUsableCredentialForInternal: () => result });
  const app = createApp({
    jwtService: jwt,
    sessionService: { isSessionActive: async () => true } as never,
    userProfileService: { isEmailVerified: async () => true } as never,
    mobileIdentityService: service,
    internalAuth: { environment: 'test', keyring: entries, nonces: nonceStore() },
  });
  return { app, calls };
}

test('usable-credential lookup is Vehicle-only, token-bound and signed', async (t) => {
  const vehicle = internalKey('vehicle-service');
  const device = internalKey('device-service');
  const { app, calls } = internalApp([vehicle, device], usable);
  t.after(() => app.close());
  const path = `/internal/users/${userId}/mobile-devices/${deviceId}/usable-credential`;

  assert.equal((await app.inject({ method: 'GET', url: path })).statusCode, 401, 'unsigned');
  const ok = await app.inject({
    method: 'GET',
    url: path,
    headers: await signedGet(path, vehicle),
  });
  assert.equal(ok.statusCode, 200);
  assert.deepEqual(ok.json(), usable);
  assert.deepEqual(calls[0]?.args, [userId, deviceId]);

  const deviceSender = await app.inject({
    method: 'GET',
    url: path,
    headers: await signedGet(path, device),
  });
  assert.equal(deviceSender.statusCode, 403, 'device-service is not an allowed sender');

  const otherUser = await app.inject({
    method: 'GET',
    url: path,
    headers: await signedGet(path, vehicle, new Types.ObjectId().toHexString()),
  });
  assert.equal(otherUser.statusCode, 403, 'token must belong to the user in the path');

  const replayHeaders = await signedGet(path, vehicle);
  assert.equal(
    (await app.inject({ method: 'GET', url: path, headers: replayHeaders })).statusCode,
    200,
  );
  assert.equal(
    (await app.inject({ method: 'GET', url: path, headers: replayHeaders })).statusCode,
    401,
  );

  const badId = `/internal/users/${userId}/mobile-devices/not-an-id/usable-credential`;
  assert.equal(
    (await app.inject({ method: 'GET', url: badId, headers: await signedGet(badId, vehicle) }))
      .statusCode,
    400,
  );
});

test('usable-credential lookup returns 404 for unknown devices and fails closed on errors', async (t) => {
  const vehicle = internalKey('vehicle-service');
  const path = `/internal/users/${userId}/mobile-devices/${deviceId}/usable-credential`;
  const missing = internalApp([vehicle], null);
  t.after(() => missing.app.close());
  assert.equal(
    (
      await missing.app.inject({
        method: 'GET',
        url: path,
        headers: await signedGet(path, vehicle),
      })
    ).statusCode,
    404,
  );
  const { service } = fakeService({
    getUsableCredentialForInternal: () => {
      throw new Error('database exploded');
    },
  });
  const failing = createApp({
    jwtService: jwt,
    sessionService: { isSessionActive: async () => true } as never,
    mobileIdentityService: service,
    internalAuth: { environment: 'test', keyring: [vehicle], nonces: nonceStore() },
  });
  t.after(() => failing.close());
  const response = await failing.inject({
    method: 'GET',
    url: path,
    headers: await signedGet(path, vehicle),
  });
  assert.equal(response.statusCode, 503);
  assert.equal(response.body.includes('database exploded'), false);
});
