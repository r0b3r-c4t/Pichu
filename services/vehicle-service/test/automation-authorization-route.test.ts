import assert from 'node:assert/strict';
import test from 'node:test';
import { generateNonce, signRequest, type KeyEntry } from '@pichu/internal-auth';
import type { InternalUnsignedHeadersV2 } from '@pichu/contracts';
import { Types } from 'mongoose';
import { createApp } from '../src/app.js';
import type { AutomationAuthorizationService } from '../src/services/automation-authorization.service.js';
import { setupVehicleTestAuth, v2Headers } from './v2-fixture.js';

const automationKey: KeyEntry = {
  environment: 'test',
  sender: 'automation-service',
  audience: 'vehicle-service',
  keyId: 'automation-test-key',
  secret: Buffer.alloc(32, 12),
  state: 'active',
  notBefore: 1,
  notAfter: 8000000000000000,
};

function automationHeaders(body: Buffer, target: string): Record<string, string> {
  const now = Date.now();
  const unsigned: InternalUnsignedHeadersV2 = {
    'x-internal-auth-version': '2',
    'x-service-name': 'automation-service',
    'x-service-audience': 'vehicle-service',
    'x-service-key-id': automationKey.keyId,
    'x-contract-version': 'v1',
    'x-timestamp': String(now),
    'x-nonce': generateNonce(),
    'x-request-id': `req-${generateNonce()}`,
    'x-internal-deadline': String(now + 5_000),
    'content-type': 'application/json',
  };
  return {
    ...unsigned,
    'x-signature': signRequest({ ...automationKey, keyring: [automationKey], now }, unsigned, {
      method: 'POST',
      target,
      body,
    }),
  };
}

test('automation authorization route admits only automation-service and validates contracts', async (t) => {
  const dependencies = setupVehicleTestAuth();
  let evaluations = 0;
  const authorization: AutomationAuthorizationService = {
    async evaluate() {
      evaluations += 1;
      return { allowed: true, membershipId: new Types.ObjectId().toHexString() };
    },
    async evaluateBatch(input) {
      evaluations += 1;
      return {
        results: input.request.modules.map((module) => ({
          moduleId: module.moduleId,
          decision: { allowed: true, membershipId: new Types.ObjectId().toHexString() },
        })),
      };
    },
  };
  const app = createApp({
    ...dependencies,
    internalAuth: {
      ...dependencies.internalAuth,
      keyring: [...dependencies.internalAuth.keyring, automationKey],
    },
    automationAuthorization: authorization,
  });
  t.after(async () => app.close());

  const vehicleId = new Types.ObjectId().toHexString();
  const moduleId = new Types.ObjectId().toHexString();
  const target = `/vehicles/${vehicleId}/automation/authorization/evaluate`;
  const body = {
    vehicleId,
    userId: new Types.ObjectId().toHexString(),
    permission: 'module:read',
    channel: 'ONLINE',
    resource: { type: 'MODULE', moduleId, isActive: true },
    moduleDescriptor: {
      moduleId,
      vehicleId,
      deviceId: new Types.ObjectId().toHexString(),
      kind: 'SUNROOF',
      capabilityKey: 'sunroof.main',
      status: 'ENABLED',
    },
  };
  const payload = Buffer.from(JSON.stringify(body));

  const wrongSender = await app.inject({
    method: 'POST',
    url: target,
    headers: v2Headers(payload, 'POST', target),
    payload,
  });
  assert.equal(wrongSender.statusCode, 403);
  assert.equal(evaluations, 0);

  const accepted = await app.inject({
    method: 'POST',
    url: target,
    headers: automationHeaders(payload, target),
    payload,
  });
  assert.equal(accepted.statusCode, 200);
  assert.equal(accepted.json().allowed, true);
  assert.equal(evaluations, 1);

  const invalidPayload = Buffer.from(JSON.stringify({ ...body, permission: 'module:actuate' }));
  const invalid = await app.inject({
    method: 'POST',
    url: target,
    headers: automationHeaders(invalidPayload, target),
    payload: invalidPayload,
  });
  assert.equal(invalid.statusCode, 400);
  assert.equal(evaluations, 1);

  const batchTarget = `/vehicles/${vehicleId}/automation/authorization/evaluate-batch`;
  const batchBody = {
    vehicleId,
    userId: body.userId,
    permission: 'module:read',
    channel: 'ONLINE',
    modules: [
      {
        moduleId,
        isActive: true,
        moduleDescriptor: body.moduleDescriptor,
      },
    ],
  };
  const batchPayload = Buffer.from(JSON.stringify(batchBody));
  const batch = await app.inject({
    method: 'POST',
    url: batchTarget,
    headers: automationHeaders(batchPayload, batchTarget),
    payload: batchPayload,
  });
  assert.equal(batch.statusCode, 200, batch.body);
  assert.equal(batch.json().results[0].moduleId, moduleId);
  assert.equal(evaluations, 2);

  const duplicatePayload = Buffer.from(
    JSON.stringify({ ...batchBody, modules: [batchBody.modules[0], batchBody.modules[0]] }),
  );
  const duplicate = await app.inject({
    method: 'POST',
    url: batchTarget,
    headers: automationHeaders(duplicatePayload, batchTarget),
    payload: duplicatePayload,
  });
  assert.equal(duplicate.statusCode, 400);
  assert.equal(evaluations, 2);
});
