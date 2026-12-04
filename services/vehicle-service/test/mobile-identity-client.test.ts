import assert from 'node:assert/strict';
import test, { type TestContext } from 'node:test';
import { Types } from 'mongoose';
import {
  createMobileIdentityClient,
  MobileIdentityClientError,
  type MobileIdentityClientErrorReason,
  type MobileIdentityServiceClient,
} from '../src/services/mobile-identity-client.service.js';
import { createVehicleTestApp, v2Headers } from './v2-fixture.js';

const userId = String(new Types.ObjectId());
const mobileDeviceId = String(new Types.ObjectId());
const credentialId = String(new Types.ObjectId());
const keyId = `mk_${'A'.repeat(22)}`;
const fingerprint = `sha256:${'a'.repeat(64)}`;
const publicKey = 'A'.repeat(121);
const accessToken = ['e30', 'e30', 'c2ln'].join('.');

const usable = {
  userId,
  mobileDeviceId,
  securityGeneration: 2,
  usable: true,
  status: 'ACTIVE',
  credentialId,
  keyId,
  fingerprint,
  publicKey,
};
const revoked = {
  userId,
  mobileDeviceId,
  securityGeneration: 3,
  usable: false,
  status: 'REVOKED',
  credentialId: null,
  keyId: null,
  fingerprint: null,
  publicKey: null,
};

interface Upstream {
  status?: number;
  body?: unknown;
  throws?: boolean;
}

function createProbe(t: TestContext) {
  let upstream: Upstream = {};
  const outbound: Array<{ method: string; url: URL; headers: Headers; body: unknown }> = [];

  t.mock.method(globalThis, 'fetch', async (url: string | URL | Request, init?: RequestInit) => {
    const target = new URL(String(url instanceof Request ? url.url : url));
    if (target.pathname.endsWith('/verified')) {
      return new Response(JSON.stringify({ verified: true }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    }
    outbound.push({
      method: init?.method ?? 'GET',
      url: target,
      headers: new Headers(init?.headers),
      body: init?.body,
    });
    if (upstream.throws) throw new Error('connect ECONNREFUSED 10.0.0.5:3001 secret-detail');
    return new Response(JSON.stringify(upstream.body ?? {}), {
      status: upstream.status ?? 200,
      headers: { 'content-type': 'application/json' },
    });
  });

  const app = createVehicleTestApp();
  t.after(async () => app.close());
  let runner: ((client: MobileIdentityServiceClient) => Promise<void>) | undefined;
  let captured: unknown;
  app.addHook('preHandler', async (request, reply) => {
    if (request.headers['x-unit-mobile-identity-probe'] !== '1' || !runner) return;
    const client = createMobileIdentityClient(
      request,
      {
        environment: 'test',
        sender: 'vehicle-service',
        keyring: [
          {
            environment: 'test',
            sender: 'vehicle-service',
            audience: 'identity-service',
            keyId: 'veh-id',
            secret: Buffer.alloc(32, 8),
            state: 'active',
            notBefore: 0,
            notAfter: 9_000_000_000_000_000,
          },
        ],
      },
      'http://identity-unit.local',
    );
    try {
      await runner(client);
    } catch (error) {
      captured = error;
    }
    return reply.code(200).send({ ok: true });
  });

  async function run(
    next: Upstream,
    fn: (client: MobileIdentityServiceClient) => Promise<void>,
  ): Promise<unknown> {
    upstream = next;
    outbound.length = 0;
    captured = undefined;
    runner = fn;
    const url = `/devices/${mobileDeviceId}?userId=${userId}`;
    const response = await app.inject({
      method: 'GET',
      url,
      headers: {
        ...v2Headers(Buffer.alloc(0), 'GET', url, { authorization: `Bearer ${accessToken}` }),
        'x-unit-mobile-identity-probe': '1',
      },
    });
    assert.equal(response.statusCode, 200);
    return captured;
  }

  return { outbound, run };
}

function assertReason(error: unknown, reason: MobileIdentityClientErrorReason): void {
  assert.ok(error instanceof MobileIdentityClientError, String(error));
  assert.equal(error.reason, reason);
  assert.equal(error.message.includes('secret-detail'), false);
  assert.equal(error.message.includes('10.0.0.5'), false);
}

test('usable-credential lookup sends a signed GET to Identity and returns the parsed credential', async (t) => {
  const probe = createProbe(t);
  let result: unknown;
  const error = await probe.run({ status: 200, body: usable }, async (client) => {
    result = await client.getUsableCredential(userId, mobileDeviceId);
  });
  assert.equal(error, undefined);
  assert.deepEqual(result, usable);
  assert.equal(probe.outbound.length, 1);
  const call = probe.outbound[0]!;
  assert.equal(call.method, 'GET');
  assert.equal(call.url.origin, 'http://identity-unit.local');
  assert.equal(
    call.url.pathname,
    `/internal/users/${userId}/mobile-devices/${mobileDeviceId}/usable-credential`,
  );
  assert.equal(call.body === undefined || call.body === null, true, 'GET carries no body');
  assert.equal(call.headers.get('x-internal-auth-version'), '2');
  assert.equal(call.headers.get('x-service-name'), 'vehicle-service');
  assert.equal(call.headers.get('x-service-audience'), 'identity-service');
  assert.equal(call.headers.get('x-service-key-id'), 'veh-id');
  assert.ok(call.headers.get('x-signature'));
  assert.ok(call.headers.get('x-nonce'));
  assert.equal(call.headers.get('authorization'), `Bearer ${accessToken}`);
});

test('a revoked or otherwise unusable device resolves as usable=false, not as an error', async (t) => {
  const probe = createProbe(t);
  let result: unknown;
  const error = await probe.run({ status: 200, body: revoked }, async (client) => {
    result = await client.getUsableCredential(userId, mobileDeviceId);
  });
  assert.equal(error, undefined);
  assert.deepEqual(result, revoked);
});

test('an unknown device resolves null', async (t) => {
  const probe = createProbe(t);
  let result: unknown = 'unset';
  const error = await probe.run({ status: 404, body: { message: 'x' } }, async (client) => {
    result = await client.getUsableCredential(userId, mobileDeviceId);
  });
  assert.equal(error, undefined);
  assert.equal(result, null);
});

test('upstream failures fail closed with a payload-free error', async (t) => {
  const probe = createProbe(t);
  const cases: Array<[Upstream, MobileIdentityClientErrorReason]> = [
    [{ status: 401, body: { message: 'secret-detail' } }, 'UNAUTHENTICATED'],
    [{ status: 403, body: { message: 'secret-detail' } }, 'FORBIDDEN'],
    [{ status: 500, body: { message: 'secret-detail' } }, 'UNAVAILABLE'],
    [{ status: 429, body: {} }, 'UNAVAILABLE'],
    [{ status: 504, body: {} }, 'TIMEOUT'],
    [{ throws: true }, 'UNAVAILABLE'],
  ];
  for (const [upstream, reason] of cases) {
    const error = await probe.run(upstream, async (client) => {
      await client.getUsableCredential(userId, mobileDeviceId);
    });
    assertReason(error, reason);
  }
});

test('malformed, widened or mismatched upstream bodies are protocol errors', async (t) => {
  const probe = createProbe(t);
  const otherUser = String(new Types.ObjectId());
  const otherDevice = String(new Types.ObjectId());
  const bodies: unknown[] = [
    {},
    [],
    null,
    { ...usable, extra: true },
    { ...usable, usable: 'yes' },
    { ...usable, publicKey: null },
    { ...usable, userId: otherUser },
    { ...usable, mobileDeviceId: otherDevice },
    { ...revoked, publicKey },
    { ...revoked, usable: true },
    { ...usable, fingerprint: 'sha256:short' },
  ];
  for (const body of bodies) {
    const error = await probe.run({ status: 200, body }, async (client) => {
      await client.getUsableCredential(userId, mobileDeviceId);
    });
    assertReason(error, 'PROTOCOL_ERROR');
  }
});

test('malformed identifiers are rejected before any network call', async (t) => {
  const probe = createProbe(t);
  for (const [user, device] of [
    ['not-an-id', mobileDeviceId],
    [userId, 'not-an-id'],
    [userId.toUpperCase(), mobileDeviceId],
    [`${userId}/../x`, mobileDeviceId],
    [userId, `${mobileDeviceId}?x=1`],
    ['', ''],
  ] as const) {
    const error = await probe.run({ status: 200, body: usable }, async (client) => {
      await client.getUsableCredential(user, device);
    });
    assertReason(error, 'INVALID_IDENTIFIER');
    assert.equal(probe.outbound.length, 0);
  }
});
