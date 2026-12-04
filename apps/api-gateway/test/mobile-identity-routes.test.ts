import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import test from 'node:test';
import { createApp } from '../src/app.js';
import { testInternalAuthEnv } from './test-env.js';

const secret = 'j'.repeat(32);
const userId = '507f1f77bcf86cd799439011';
const deviceId = '507f1f77bcf86cd799439013';
const publicKey = 'A'.repeat(121);
const nonce = 'A'.repeat(43);
const signature = 'B'.repeat(86);

function token(): string {
  const now = Math.floor(Date.now() / 1000);
  const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
  const payload = Buffer.from(
    JSON.stringify({
      sub: userId,
      sid: '507f1f77bcf86cd799439012',
      iss: 'issuer',
      aud: 'audience',
      iat: now,
      exp: now + 600,
    }),
  ).toString('base64url');
  const mac = createHmac('sha256', secret).update(`${header}.${payload}`).digest('base64url');
  return `${header}.${payload}.${mac}`;
}

const keyId = `mk_${'A'.repeat(22)}`;
const fingerprint = `sha256:${'a'.repeat(64)}`;
const timestamp = '2026-12-02T12:00:00.000Z';
const errorBody = { error: 'SERVICE_UNAVAILABLE', message: 'Upstream failure' };
const deviceDetail = {
  mobileDeviceId: deviceId,
  displayName: null,
  platform: 'ANDROID',
  status: 'ACTIVE',
  keyId,
  fingerprint,
  revision: 0,
  createdAt: timestamp,
  updatedAt: timestamp,
  revokedAt: null,
  revokedReason: null,
  credentialId: deviceId,
  credentialStatus: 'ACTIVE',
  publicKey,
  securityGeneration: 0,
};
const {
  publicKey: _omitted,
  credentialId: _c,
  credentialStatus: _s,
  securityGeneration: _g,
  ...summary
} = deviceDetail;

function successStatus(url: string, method: string): number {
  return method === 'POST' && url.endsWith('/registration/confirm') ? 201 : 200;
}

function upstreamBody(url: string): unknown {
  const path = new URL(url).pathname;
  if (path.endsWith('/registration/challenge')) {
    return {
      protocol: 'pichu-mobile-register-v1',
      challengeId: deviceId,
      challenge: nonce,
      keyId,
      fingerprint,
      expiresAt: timestamp,
    };
  }
  if (path.endsWith('/rotate/challenge')) {
    return {
      protocol: 'pichu-mobile-credential-rotate-v1',
      challengeId: deviceId,
      challenge: nonce,
      mobileDeviceId: deviceId,
      previousKeyId: keyId,
      previousFingerprint: fingerprint,
      newKeyId: keyId,
      newFingerprint: fingerprint,
      expiresAt: timestamp,
    };
  }
  if (path.endsWith('/security-events')) {
    return { events: [], page: { nextCursor: null } };
  }
  if (path === '/me/mobile-devices') return { devices: [summary], page: { nextCursor: null } };
  return {
    device: deviceDetail,
    current: {
      usable: deviceDetail.status === 'ACTIVE' && deviceDetail.credentialStatus === 'ACTIVE',
      status: deviceDetail.status,
      credentialStatus: deviceDetail.credentialStatus,
      credentialId: deviceDetail.credentialId,
      keyId: deviceDetail.keyId,
      fingerprint: deviceDetail.fingerprint,
      securityGeneration: deviceDetail.securityGeneration,
      revision: deviceDetail.revision,
    },
  };
}

interface Upstream {
  url: string;
  method: string;
  headers: Headers;
  body: string | undefined;
}

function gateway(options: { status?: number; env?: Record<string, unknown> } = {}) {
  const upstream: Upstream[] = [];
  const app = createApp({
    env: {
      NODE_ENV: 'test',
      ...testInternalAuthEnv,
      JWT_SECRET: secret,
      JWT_ISSUER: 'issuer',
      JWT_AUDIENCE: 'audience',
      ...options.env,
    } as never,
    fetchImpl: async (url, init) => {
      upstream.push({
        url: String(url),
        method: init?.method ?? 'GET',
        headers: new Headers(init?.headers),
        body:
          init?.body === undefined || init.body === null
            ? undefined
            : Buffer.from(init.body as Buffer).toString('utf8'),
      });
      const status = options.status ?? successStatus(String(url), init?.method ?? 'GET');
      return new Response(JSON.stringify(status >= 400 ? errorBody : upstreamBody(String(url))), {
        status,
        headers: { 'content-type': 'application/json' },
      });
    },
  });
  return { app, upstream };
}

const auth = () => ({ authorization: `Bearer ${token()}` });

const bodies = {
  challenge: {
    publicKey,
    currentPassword: 'correct horse battery staple',
    platform: 'ANDROID',
    displayName: null,
  },
  confirm: { challengeId: deviceId, challenge: nonce, signature },
  rotateChallenge: { newPublicKey: publicKey, currentPassword: 'correct horse battery staple' },
  rotateConfirm: {
    challengeId: deviceId,
    challenge: nonce,
    previousSignature: signature,
    newSignature: signature,
  },
  revoke: { reason: 'LOST', currentPassword: 'correct horse battery staple' },
  compromise: { reason: 'STOLEN', currentPassword: 'correct horse battery staple' },
  patch: { displayName: 'Pixel', expectedRevision: 0 },
};

const mutations = [
  ['POST', '/api/me/mobile-devices/registration/challenge', bodies.challenge, false],
  ['POST', '/api/me/mobile-devices/registration/confirm', bodies.confirm, true],
  ['PATCH', `/api/me/mobile-devices/${deviceId}`, bodies.patch, true],
  [
    'POST',
    `/api/me/mobile-devices/${deviceId}/credentials/rotate/challenge`,
    bodies.rotateChallenge,
    false,
  ],
  [
    'POST',
    `/api/me/mobile-devices/${deviceId}/credentials/rotate/confirm`,
    bodies.rotateConfirm,
    true,
  ],
  ['POST', `/api/me/mobile-devices/${deviceId}/revoke`, bodies.revoke, true],
  ['POST', `/api/me/mobile-devices/${deviceId}/compromise`, bodies.compromise, true],
] as const;

test('mobile routes require a verified JWT and never reach Identity without one', async (t) => {
  const { app, upstream } = gateway();
  t.after(() => app.close());
  for (const [method, url, body] of mutations) {
    const response = await app.inject({ method, url, payload: body });
    assert.equal(response.statusCode, 401, `${method} ${url}`);
  }
  for (const url of [
    '/api/me/mobile-devices',
    `/api/me/mobile-devices/${deviceId}`,
    `/api/me/mobile-devices/${deviceId}/security-events`,
  ]) {
    assert.equal((await app.inject({ method: 'GET', url })).statusCode, 401, url);
  }
  const forged = await app.inject({
    method: 'GET',
    url: '/api/me/mobile-devices',
    headers: { authorization: `Bearer ${token().slice(0, -2)}xx` },
  });
  assert.equal(forged.statusCode, 401);
  assert.deepEqual(upstream, []);
});

test('mutations are proxied once with the JWT, validated body and Idempotency-Key', async (t) => {
  const { app, upstream } = gateway();
  t.after(() => app.close());
  for (const [method, url, body, idempotent] of mutations) {
    upstream.length = 0;
    const response = await app.inject({
      method,
      url,
      headers: { ...auth(), ...(idempotent ? { 'idempotency-key': 'key-1' } : {}) },
      payload: body,
    });
    assert.equal(
      response.statusCode,
      url.endsWith('/registration/confirm') ? 201 : 200,
      `${method} ${url}`,
    );
    assert.equal(upstream.length, 1, 'exactly one attempt');
    const call = upstream[0]!;
    assert.equal(call.method, method);
    assert.equal(call.url.endsWith(url.replace('/api', '')), true, call.url);
    assert.ok(call.headers.get('authorization')?.startsWith('Bearer '));
    assert.equal(call.headers.get('idempotency-key'), idempotent ? 'key-1' : null);
    assert.deepEqual(JSON.parse(call.body ?? '{}'), body);
  }
});

test('mutations that need an Idempotency-Key are rejected locally without it', async (t) => {
  const { app, upstream } = gateway();
  t.after(() => app.close());
  for (const [method, url, body, idempotent] of mutations) {
    if (!idempotent) continue;
    const missing = await app.inject({ method, url, headers: auth(), payload: body });
    assert.equal(missing.statusCode, 400, url);
    const malformed = await app.inject({
      method,
      url,
      headers: { ...auth(), 'idempotency-key': 'not valid!' },
      payload: body,
    });
    assert.equal(malformed.statusCode, 400, url);
  }
  assert.deepEqual(upstream, []);
});

test('invalid bodies, forged fields and system-only reasons never reach Identity', async (t) => {
  const { app, upstream } = gateway();
  t.after(() => app.close());
  const headers = { ...auth(), 'idempotency-key': 'key-1' };
  const rejected: Array<[string, string, unknown]> = [
    ['POST', '/api/me/mobile-devices/registration/challenge', { ...bodies.challenge, userId }],
    ['POST', '/api/me/mobile-devices/registration/challenge', { publicKey }],
    [
      'POST',
      '/api/me/mobile-devices/registration/challenge',
      { publicKey, currentPassword: 'correct horse battery staple' },
    ],
    [
      'POST',
      '/api/me/mobile-devices/registration/challenge',
      { ...bodies.challenge, platform: 'WINDOWS' },
    ],
    [
      'POST',
      '/api/me/mobile-devices/registration/confirm',
      { ...bodies.confirm, status: 'ACTIVE' },
    ],
    [
      'POST',
      '/api/me/mobile-devices/registration/confirm',
      { ...bodies.confirm, platform: 'ANDROID' },
    ],
    [
      'POST',
      '/api/me/mobile-devices/registration/confirm',
      { ...bodies.confirm, displayName: 'Pixel' },
    ],
    [
      'POST',
      `/api/me/mobile-devices/${deviceId}/revoke`,
      { ...bodies.revoke, reason: 'ACCOUNT_RECOVERY' },
    ],
    [
      'POST',
      `/api/me/mobile-devices/${deviceId}/revoke`,
      { ...bodies.revoke, reason: 'CREDENTIAL_ROTATION' },
    ],
    ['POST', `/api/me/mobile-devices/${deviceId}/compromise`, { reason: 'STOLEN' }],
    [
      'PATCH',
      `/api/me/mobile-devices/${deviceId}`,
      { displayName: 'x'.repeat(65), expectedRevision: 0 },
    ],
  ];
  for (const [method, url, body] of rejected) {
    const response = await app.inject({
      method: method as 'POST' | 'PATCH',
      url,
      headers,
      payload: body as object,
    });
    assert.equal(response.statusCode, 400, `${method} ${url} ${JSON.stringify(body)}`);
    assert.equal(response.body.includes('correct horse'), false);
  }
  const badId = await app.inject({
    method: 'POST',
    url: '/api/me/mobile-devices/not-an-id/revoke',
    headers,
    payload: bodies.revoke,
  });
  assert.equal(badId.statusCode, 404);
  assert.deepEqual(upstream, []);
});

test('read routes validate queries and forward only the parsed query string', async (t) => {
  const { app, upstream } = gateway();
  t.after(() => app.close());
  const list = await app.inject({
    method: 'GET',
    url: '/api/me/mobile-devices?limit=5&status=ACTIVE',
    headers: auth(),
  });
  assert.equal(list.statusCode, 200);
  const listUrl = new URL(upstream[0]!.url);
  assert.equal(listUrl.pathname, '/me/mobile-devices');
  assert.equal(listUrl.searchParams.get('limit'), '5');
  assert.equal(listUrl.searchParams.get('status'), 'ACTIVE');
  assert.equal(upstream[0]!.method, 'GET');

  assert.equal(
    (
      await app.inject({
        method: 'GET',
        url: '/api/me/mobile-devices?limit=0',
        headers: auth(),
      })
    ).statusCode,
    400,
  );
  assert.equal(
    (
      await app.inject({
        method: 'GET',
        url: `/api/me/mobile-devices/${deviceId}/security-events?type=ACCOUNT_RECOVERY`,
        headers: auth(),
      })
    ).statusCode,
    400,
  );
  const events = await app.inject({
    method: 'GET',
    url: `/api/me/mobile-devices/${deviceId}/security-events?type=ROTATED`,
    headers: auth(),
  });
  assert.equal(events.statusCode, 200);
  assert.equal(
    new URL(upstream.at(-1)!.url).pathname,
    `/me/mobile-devices/${deviceId}/security-events`,
  );
  assert.equal(
    (await app.inject({ method: 'GET', url: '/api/me/mobile-devices/zzz', headers: auth() }))
      .statusCode,
    404,
  );
});

test('upstream failures are surfaced without retrying mutations', async (t) => {
  for (const status of [429, 502, 503]) {
    const { app, upstream } = gateway({ status });
    t.after(() => app.close());
    const response = await app.inject({
      method: 'POST',
      url: '/api/me/mobile-devices/registration/confirm',
      headers: { ...auth(), 'idempotency-key': 'key-1' },
      payload: bodies.confirm,
    });
    assert.equal(response.statusCode, status);
    assert.equal(upstream.length, 1, `status ${status} must not be retried`);
  }
});

test('mutating mobile routes share the sensitive gateway rate limit', async (t) => {
  const { app, upstream } = gateway({
    env: { RATE_LIMIT_MAX: 1000, SENSITIVE_RATE_LIMIT_MAX: 2, RATE_LIMIT_WINDOW_SECONDS: 60 },
  });
  t.after(() => app.close());
  const request = () =>
    app.inject({
      method: 'POST',
      url: '/api/me/mobile-devices/registration/challenge',
      headers: auth(),
      payload: bodies.challenge,
    });
  assert.equal((await request()).statusCode, 200);
  assert.equal((await request()).statusCode, 200);
  const limited = await request();
  assert.equal(limited.statusCode, 429);
  assert.ok(limited.headers['retry-after']);
  assert.equal(upstream.length, 2);
  const read = await app.inject({ method: 'GET', url: '/api/me/mobile-devices', headers: auth() });
  assert.equal(read.statusCode, 200, 'reads stay on the global bucket');
});
