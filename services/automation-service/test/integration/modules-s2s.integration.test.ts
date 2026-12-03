import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import { after, before, test } from 'node:test';
import Fastify, { type FastifyInstance } from 'fastify';
import mongoose, { Types } from 'mongoose';
import { generateNonce, signRequest, type KeyEntry } from '@pichu/internal-auth';
import type { InternalUnsignedHeadersV2 } from '@pichu/contracts';
import { internalAuthPlugin } from '@pichu/internal-auth-adapters/fastify';
import { httpsJsonRequest, readTlsServerOptions } from '@pichu/internal-auth-adapters/tls';
import type { NonceReservation, NonceStore } from '@pichu/internal-auth-adapters/types';
import { createApp } from '../../src/app.js';
import { closeDatabase, connectDatabase } from '../../src/database/connection.js';
import {
  applyAutomationHttpMigration,
  applyAutomationMigration,
} from '../../src/database/migration.js';
import { startAutomationMongo, type AutomationMongo } from './automation-mongo.js';

const run = promisify(execFile);
const secret = (value: number) => Buffer.alloc(32, value);
const gatewayAutomation: KeyEntry = {
  environment: 'test',
  sender: 'api-gateway',
  audience: 'automation-service',
  keyId: 'gateway-automation',
  secret: secret(31),
  state: 'active',
  notBefore: 1,
  notAfter: 8_000_000_000_000_000,
};
const automationVehicle: KeyEntry = {
  ...gatewayAutomation,
  sender: 'automation-service',
  audience: 'vehicle-service',
  keyId: 'automation-vehicle',
  secret: secret(32),
};
const automationDevice: KeyEntry = {
  ...gatewayAutomation,
  sender: 'automation-service',
  audience: 'device-service',
  keyId: 'automation-device',
  secret: secret(33),
};
const unauthorizedVehicle: KeyEntry = {
  ...automationVehicle,
  sender: 'api-gateway',
  keyId: 'gateway-vehicle-denied',
  secret: secret(34),
};

class Nonces implements NonceStore {
  private readonly seen = new Set<string>();
  async assertReady(): Promise<void> {}
  async reserve(input: NonceReservation): Promise<'reserved' | 'replay'> {
    if (this.seen.has(input.nonce)) return 'replay';
    this.seen.add(input.nonce);
    return 'reserved';
  }
}

let mongo: AutomationMongo | undefined;
let tlsDir = '';
let caPath = '';
let vehicle: FastifyInstance | undefined;
let device: FastifyInstance | undefined;
let vehicleUrl = '';
let deviceUrl = '';
let incoherentDeviceResponse = false;
let vehicleCalls = 0;
let deviceCalls = 0;

async function openssl(): Promise<string> {
  const candidates =
    process.platform === 'win32'
      ? ['C:/Program Files/Git/usr/bin/openssl.exe', 'openssl']
      : ['openssl'];
  for (const candidate of candidates) {
    try {
      await run(candidate, ['version']);
      return candidate;
    } catch {
      // Try the next installed OpenSSL.
    }
  }
  throw new Error('openssl is required for the HTTPS integration test');
}

async function createTlsFixture() {
  const binary = await openssl();
  tlsDir = await mkdtemp(path.join(tmpdir(), 'pichu-tkt0192-tls-'));
  const caKey = path.join(tlsDir, 'ca.key');
  caPath = path.join(tlsDir, 'ca.crt');
  const keyPath = path.join(tlsDir, 'server.key');
  const csr = path.join(tlsDir, 'server.csr');
  const certPath = path.join(tlsDir, 'server.crt');
  const ext = path.join(tlsDir, 'server.ext');
  await run(binary, [
    'req',
    '-x509',
    '-newkey',
    'rsa:2048',
    '-nodes',
    '-keyout',
    caKey,
    '-out',
    caPath,
    '-subj',
    '/CN=PICHU TKT-019.2 Test CA',
    '-days',
    '1',
  ]);
  await run(binary, [
    'req',
    '-newkey',
    'rsa:2048',
    '-nodes',
    '-keyout',
    keyPath,
    '-out',
    csr,
    '-subj',
    '/CN=localhost',
  ]);
  await writeFile(ext, 'subjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n');
  await run(binary, [
    'x509',
    '-req',
    '-in',
    csr,
    '-CA',
    caPath,
    '-CAkey',
    caKey,
    '-CAcreateserial',
    '-out',
    certPath,
    '-days',
    '1',
    '-extfile',
    ext,
  ]);
  return readTlsServerOptions({ certPath, keyPath, caPath });
}

function signed(
  key: KeyEntry,
  method: string,
  target: string,
  body: Buffer,
  idempotencyKey?: string,
) {
  const now = Date.now();
  const unsigned: InternalUnsignedHeadersV2 = {
    'x-internal-auth-version': '2',
    'x-service-name': key.sender,
    'x-service-audience': key.audience,
    'x-service-key-id': key.keyId,
    'x-contract-version': 'v1',
    'x-timestamp': String(now),
    'x-nonce': generateNonce(),
    'x-request-id': `req-${generateNonce()}`,
    'x-internal-deadline': String(now + 5_000),
    ...(idempotencyKey ? { 'idempotency-key': idempotencyKey } : {}),
    ...(body.length ? { 'content-type': 'application/json' as const } : {}),
  };
  return {
    ...unsigned,
    'x-signature': signRequest({ ...key, keyring: [key], now }, unsigned, {
      method,
      target,
      body,
    }),
  };
}

before(async () => {
  const https = await createTlsFixture();
  mongo = await startAutomationMongo({ replicaSet: true });
  await connectDatabase(mongo.uri);
  assert.ok(mongoose.connection.db);
  await applyAutomationMigration(mongoose.connection.db);
  await applyAutomationHttpMigration(mongoose.connection.db);

  vehicle = Fastify({ logger: false, https }) as unknown as FastifyInstance;
  await vehicle.register(internalAuthPlugin, {
    environment: 'test',
    audience: 'vehicle-service',
    keyring: () => [automationVehicle, unauthorizedVehicle],
    nonces: new Nonces(),
    policies: {
      evaluate: {
        method: 'POST',
        route: '/vehicles/:vehicleId/automation/authorization/evaluate',
        senders: ['automation-service'],
      },
    },
    routes: async (scope) => {
      scope.post(
        '/vehicles/:vehicleId/automation/authorization/evaluate',
        { config: { internalOperation: 'evaluate' } },
        async () => {
          vehicleCalls += 1;
          return { allowed: true, membershipId: new Types.ObjectId().toHexString() };
        },
      );
    },
  });
  await vehicle.listen({ host: '127.0.0.1', port: 0 });
  vehicleUrl = `https://localhost:${(vehicle.server.address() as { port: number }).port}`;

  device = Fastify({ logger: false, https }) as unknown as FastifyInstance;
  await device.register(internalAuthPlugin, {
    environment: 'test',
    audience: 'device-service',
    keyring: () => [automationDevice],
    nonces: new Nonces(),
    policies: {
      capabilities: {
        method: 'GET',
        route: '/internal/vehicles/:vehicleId/devices/:deviceId/capabilities',
        senders: ['automation-service'],
      },
    },
    routes: async (scope) => {
      scope.get<{ Params: { vehicleId: string; deviceId: string } }>(
        '/internal/vehicles/:vehicleId/devices/:deviceId/capabilities',
        { config: { internalOperation: 'capabilities' } },
        async (request) => {
          deviceCalls += 1;
          const now = Date.now();
          const credentialId = new Types.ObjectId().toHexString();
          const actualDeviceId = incoherentDeviceResponse
            ? new Types.ObjectId().toHexString()
            : request.params.deviceId;
          return {
            data: {
              deviceId: actualDeviceId,
              vehicleId: request.params.vehicleId,
              deviceStatus: 'ACTIVE',
              deviceOperational: true,
              credential: {
                credentialId,
                fingerprint: `sha256:${'b'.repeat(64)}`,
                status: 'ACTIVE',
                usable: true,
              },
              evidence: {
                assurance: 'AUTHENTICATED_DEVICE_DECLARATION',
                status: 'VERIFIED',
                operational: true,
                manifest: {
                  manifestId: new Types.ObjectId().toHexString(),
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
                  credentialId,
                  credentialFingerprint: `sha256:${'b'.repeat(64)}`,
                  verifiedAt: new Date(now - 1_000).toISOString(),
                  expiresAt: new Date(now + 60_000).toISOString(),
                },
                invalidationReason: null,
                invalidatedAt: null,
                evaluatedAt: new Date(now).toISOString(),
              },
            },
          };
        },
      );
    },
  });
  await device.listen({ host: '127.0.0.1', port: 0 });
  deviceUrl = `https://localhost:${(device.server.address() as { port: number }).port}`;
});

after(async () => {
  await Promise.all([
    vehicle?.close().catch(() => undefined),
    device?.close().catch(() => undefined),
  ]);
  await closeDatabase().catch(() => undefined);
  await mongo?.cleanup();
  if (tlsDir) await rm(tlsDir, { recursive: true, force: true });
});

test('Automation authenticates to Vehicle and Device over HTTPS and fails closed', async () => {
  const automation = createApp({
    logger: false,
    readinessCheck: async () => undefined,
    internalAuth: {
      environment: 'test',
      keyring: [gatewayAutomation],
      nonces: new Nonces(),
    },
    runtimeConfig: {
      vehicleServiceUrl: vehicleUrl,
      deviceServiceUrl: deviceUrl,
      tlsCaPath: caPath,
      outboundKeyring: [automationVehicle, automationDevice],
    },
  });
  const vehicleId = new Types.ObjectId().toHexString();
  const userId = new Types.ObjectId().toHexString();
  const target = `/vehicles/${vehicleId}/modules`;
  const createBody = Buffer.from(
    JSON.stringify({
      userId,
      deviceId: new Types.ObjectId().toHexString(),
      capabilityKey: 'sunroof.main',
    }),
  );
  try {
    const created = await automation.inject({
      method: 'POST',
      url: target,
      headers: signed(gatewayAutomation, 'POST', target, createBody, 's2s-create-1'),
      payload: createBody,
    });
    assert.equal(created.statusCode, 201, created.body);
    assert.equal(vehicleCalls, 1);
    assert.equal(deviceCalls, 1);

    incoherentDeviceResponse = true;
    const incoherentBody = Buffer.from(
      JSON.stringify({
        userId,
        deviceId: new Types.ObjectId().toHexString(),
        capabilityKey: 'sunroof.main',
      }),
    );
    const incoherent = await automation.inject({
      method: 'POST',
      url: target,
      headers: signed(gatewayAutomation, 'POST', target, incoherentBody, 's2s-create-2'),
      payload: incoherentBody,
    });
    assert.equal(incoherent.statusCode, 503, incoherent.body);

    const evaluatePath = `/vehicles/${vehicleId}/automation/authorization/evaluate`;
    const deniedBody = Buffer.from(
      JSON.stringify({
        vehicleId,
        userId,
        permission: 'vehicle:read',
        channel: 'ONLINE',
        resource: { type: 'VEHICLE' },
      }),
    );
    const denied = await httpsJsonRequest({
      url: `${vehicleUrl}${evaluatePath}`,
      method: 'POST',
      headers: signed(unauthorizedVehicle, 'POST', evaluatePath, deniedBody),
      body: deniedBody,
      timeoutMs: 2_000,
      tls: { caPath },
    });
    assert.equal(denied.status, 403);
  } finally {
    await automation.close();
  }
});
