import assert from 'node:assert/strict';
import { after, before, beforeEach, test } from 'node:test';
import mongoose, { Types } from 'mongoose';
import { generateNonce, signRequest, type KeyEntry } from '@pichu/internal-auth';
import type { InternalUnsignedHeadersV2, DeviceCapabilitiesRecord } from '@pichu/contracts';
import type {
  InternalPrincipal,
  NonceReservation,
  NonceStore,
} from '@pichu/internal-auth-adapters/types';
import { createApp } from '../../src/app.js';
import { applyAutomationRuleMigration } from '../../src/database/automation-rule-migration.js';
import { applyAutomationReportedStateMigration } from '../../src/database/reported-state-migration.js';
import {
  AUTOMATION_DOMAIN_MODELS,
  AUTOMATION_HTTP_MIGRATION_ID,
  AUTOMATION_MIGRATION_COLLECTION,
  assertAutomationDatabaseReady,
} from '../../src/database/bootstrap.js';
import { closeDatabase, connectDatabase } from '../../src/database/connection.js';
import {
  applyAutomationHttpMigration,
  applyAutomationMigration,
} from '../../src/database/migration.js';
import { AutomationRuleModel } from '../../src/models/automation-rule.model.js';
import {
  AUTOMATION_IDEMPOTENCY_TTL_MS,
  AutomationIdempotencyRecordModel,
} from '../../src/models/automation-idempotency.model.js';
import { ModuleConfigurationModel } from '../../src/models/module-configuration.model.js';
import { ReportedStateModel } from '../../src/models/reported-state.model.js';
import { VehicleModuleModel } from '../../src/models/vehicle-module.model.js';
import { createDraftAutomationRule } from '../../src/services/automation-rule.service.js';
import type { AutomationDeviceClient } from '../../src/services/device-client.service.js';
import type { AutomationVehicleClient } from '../../src/services/vehicle-client.service.js';
import {
  automationRequestHash,
  executeIdempotentAutomationMutation,
} from '../../src/services/automation-idempotency.service.js';
import { createVehicleModule } from '../../src/services/vehicle-module.service.js';
import { TEST_RULE_CATALOG, VALID_RULE_DEFINITION } from '../fixtures/catalogs.js';
import { startAutomationMongo, type AutomationMongo } from './automation-mongo.js';

const gatewayKey: KeyEntry = {
  environment: 'test',
  sender: 'api-gateway',
  audience: 'automation-service',
  keyId: 'gateway-automation-test',
  secret: Buffer.alloc(32, 19),
  state: 'active',
  notBefore: 1,
  notAfter: 8_000_000_000_000_000,
};

class TestNonceStore implements NonceStore {
  private readonly seen = new Set<string>();
  async assertReady(): Promise<void> {}
  async reserve(input: NonceReservation): Promise<'reserved' | 'replay'> {
    if (this.seen.has(input.nonce)) return 'replay';
    this.seen.add(input.nonce);
    return 'reserved';
  }
}

let mongo: AutomationMongo | undefined;
let actions: Array<'CLOSE' | 'OPEN' | 'STOP'> = ['CLOSE', 'OPEN', 'STOP'];
let permissionAllowed = true;
let capabilityInvalidated = false;
let batchPermissionCalls = 0;

function db() {
  assert.ok(mongoose.connection.db);
  return mongoose.connection.db;
}

function capability(vehicleId: string, deviceId: string): DeviceCapabilitiesRecord {
  const now = Date.now();
  const credentialId = new Types.ObjectId().toHexString();
  const fingerprint = `sha256:${'a'.repeat(64)}`;
  return {
    deviceId,
    vehicleId,
    deviceStatus: 'ACTIVE',
    deviceOperational: true,
    credential: { credentialId, fingerprint, status: 'ACTIVE', usable: true },
    evidence: {
      assurance: 'AUTHENTICATED_DEVICE_DECLARATION',
      status: capabilityInvalidated ? 'INVALIDATED' : 'VERIFIED',
      operational: !capabilityInvalidated,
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
            supportedActions: actions,
          },
        ],
        credentialId,
        credentialFingerprint: fingerprint,
        verifiedAt: new Date(now - 1_000).toISOString(),
        expiresAt: new Date(now + 60_000).toISOString(),
      },
      invalidationReason: capabilityInvalidated ? 'DEVICE_COMPROMISED' : null,
      invalidatedAt: capabilityInvalidated ? new Date(now).toISOString() : null,
      evaluatedAt: new Date(now).toISOString(),
    },
  };
}

const vehicleClient: AutomationVehicleClient = {
  async evaluateModulePermission() {
    return permissionAllowed
      ? { allowed: true as const, membershipId: new Types.ObjectId().toHexString() }
      : { allowed: false as const, reason: 'PERMISSION_NOT_GRANTED' as const };
  },
  async evaluateModulePermissionsBatch(input) {
    batchPermissionCalls += 1;
    return {
      results: input.modules.map((module) => ({
        moduleId: module.moduleId,
        decision: permissionAllowed
          ? { allowed: true as const, membershipId: new Types.ObjectId().toHexString() }
          : { allowed: false as const, reason: 'PERMISSION_NOT_GRANTED' as const },
      })),
    };
  },
};

const deviceClient: AutomationDeviceClient = {
  async verifyStateReport() {
    throw new Error('Module tests never verify state reports');
  },
  async getCapabilities(vehicleId, deviceId) {
    return capability(vehicleId, deviceId);
  },
  async getCapabilitiesBatch(vehicleId, deviceIds) {
    return new Map(deviceIds.map((deviceId) => [deviceId, capability(vehicleId, deviceId)]));
  },
};

function app() {
  return createApp({
    logger: false,
    readinessCheck: () => assertAutomationDatabaseReady(),
    internalAuth: {
      environment: 'test',
      keyring: [gatewayKey],
      nonces: new TestNonceStore(),
    },
    runtimeConfig: {
      vehicleServiceUrl: 'https://unused.vehicle.test',
      deviceServiceUrl: 'https://unused.device.test',
      outboundKeyring: [],
    },
    moduleClients: {
      vehicle: () => vehicleClient,
      device: () => deviceClient,
    },
  });
}

let principalSequence = 0;
function principal(idempotencyKey: string): InternalPrincipal {
  principalSequence += 1;
  return Object.freeze({
    environment: 'test',
    sender: 'api-gateway',
    audience: 'automation-service',
    keyId: gatewayKey.keyId,
    operationId: 'moduleMetadataUpdate',
    requestId: `req-idempotency-${principalSequence}`,
    nonce: `nonce-idempotency-${principalSequence}`,
    timestamp: Date.now(),
    deadline: Date.now() + 5_000,
    idempotencyKey,
  });
}

function headers(
  method: string,
  target: string,
  body: Buffer,
  idempotencyKey?: string,
): Record<string, string> {
  const now = Date.now();
  const unsigned: InternalUnsignedHeadersV2 = {
    'x-internal-auth-version': '2',
    'x-service-name': 'api-gateway',
    'x-service-audience': 'automation-service',
    'x-service-key-id': gatewayKey.keyId,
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
    'x-signature': signRequest({ ...gatewayKey, keyring: [gatewayKey], now }, unsigned, {
      method,
      target,
      body,
    }),
  };
}

async function inject(
  application: ReturnType<typeof app>,
  method: 'POST' | 'PATCH' | 'DELETE' | 'GET',
  url: string,
  payload?: Record<string, unknown>,
  idempotencyKey?: string,
) {
  const body = payload === undefined ? Buffer.alloc(0) : Buffer.from(JSON.stringify(payload));
  return application.inject({
    method,
    url,
    headers: headers(method, url, body, idempotencyKey),
    payload: body.length ? body : undefined,
  });
}

before(async () => {
  mongo = await startAutomationMongo({ replicaSet: true });
  await connectDatabase(mongo.uri);
  await applyAutomationMigration(db());
  await applyAutomationHttpMigration(db());
  await applyAutomationRuleMigration(db());
  await applyAutomationReportedStateMigration(db());
});

after(async () => {
  await closeDatabase().catch(() => undefined);
  await mongo?.cleanup();
});

beforeEach(async () => {
  actions = ['CLOSE', 'OPEN', 'STOP'];
  permissionAllowed = true;
  capabilityInvalidated = false;
  batchPermissionCalls = 0;
  for (const model of [...AUTOMATION_DOMAIN_MODELS, AutomationIdempotencyRecordModel]) {
    await db().collection(model.collection.name).deleteMany({});
  }
});

test('HTTP migration is mandatory, fail-closed, idempotent, and TTL is limited to idempotency', async () => {
  await db()
    .collection(AUTOMATION_MIGRATION_COLLECTION)
    .deleteOne({ _id: AUTOMATION_HTTP_MIGRATION_ID } as never);
  const application = app();
  try {
    assert.equal((await application.inject('/health/ready')).statusCode, 503);
    assert.equal(await applyAutomationHttpMigration(db()), true);
    assert.equal(await applyAutomationHttpMigration(db()), false);
    assert.equal((await application.inject('/health/ready')).statusCode, 200);
    for (const model of AUTOMATION_DOMAIN_MODELS) {
      assert.equal(
        (await db().collection(model.collection.name).indexes()).some(
          (index) => index.expireAfterSeconds !== undefined,
        ),
        false,
      );
    }
    assert.ok(
      (await db().collection(AutomationIdempotencyRecordModel.collection.name).indexes()).some(
        (index) =>
          index.name === 'automation_idempotency_expires_ttl' && index.expireAfterSeconds === 0,
      ),
    );
  } finally {
    await application.close();
  }
});

test('concurrent create enforces one current device/capability module', async () => {
  const vehicleId = new Types.ObjectId();
  const deviceId = new Types.ObjectId();
  const actorUserId = new Types.ObjectId();
  const outcomes = await Promise.allSettled(
    [0, 1, 2, 3].map(() =>
      createVehicleModule({
        vehicleId,
        deviceId,
        actorUserId,
        kind: 'SUNROOF',
        capabilityKey: 'sunroof.main',
      }),
    ),
  );
  assert.equal(outcomes.filter((outcome) => outcome.status === 'fulfilled').length, 1);
  assert.equal(
    await VehicleModuleModel.countDocuments({ deviceId, capabilityKey: 'sunroof.main' }),
    1,
  );
});

test('listing ten modules performs one batch authorization call', async () => {
  const application = app();
  const vehicleId = new Types.ObjectId();
  const actorUserId = new Types.ObjectId();
  try {
    for (let index = 0; index < 10; index += 1) {
      await createVehicleModule({
        vehicleId,
        deviceId: new Types.ObjectId(),
        actorUserId,
        kind: 'SUNROOF',
        capabilityKey: 'sunroof.main',
      });
    }
    const url = `/vehicles/${vehicleId.toHexString()}/modules?userId=${actorUserId.toHexString()}&limit=10`;
    const response = await inject(application, 'GET', url);
    assert.equal(response.statusCode, 200, response.body);
    assert.equal(response.json().modules.length, 10);
    assert.equal(batchPermissionCalls, 1);
  } finally {
    await application.close();
  }
});

test('HTTP covers CAS metadata, configuration NO_CHANGE, evidence-gated lifecycle and idempotency', async () => {
  const application = app();
  const vehicleId = new Types.ObjectId().toHexString();
  const deviceId = new Types.ObjectId().toHexString();
  const userId = new Types.ObjectId().toHexString();
  const createUrl = `/vehicles/${vehicleId}/modules`;
  const createBody = { userId, deviceId, capabilityKey: 'sunroof.main' };
  try {
    const created = await inject(application, 'POST', createUrl, createBody, 'create-1');
    assert.equal(created.statusCode, 201, created.body);
    const module = created.json<{ moduleId: string; revision: number }>();
    assert.equal(module.revision, 0);
    assert.equal(
      (await inject(application, 'POST', createUrl, createBody, 'create-1')).statusCode,
      200,
    );
    assert.equal(
      (
        await inject(
          application,
          'POST',
          createUrl,
          { ...createBody, metadata: { displayName: 'Other' } },
          'create-1',
        )
      ).statusCode,
      409,
    );

    const moduleUrl = `${createUrl}/${module.moduleId}`;
    const patched = await inject(
      application,
      'PATCH',
      moduleUrl,
      { userId, expectedRevision: 0, metadata: { displayName: 'Front sunroof' } },
      'metadata-1',
    );
    assert.equal(patched.statusCode, 200, patched.body);
    assert.equal(
      (
        await inject(
          application,
          'PATCH',
          moduleUrl,
          { userId, expectedRevision: 0, metadata: { displayName: 'Stale' } },
          'metadata-2',
        )
      ).statusCode,
      409,
    );

    const enableWithoutConfig = await inject(
      application,
      'POST',
      `${moduleUrl}/enable`,
      { userId, expectedRevision: 1 },
      'enable-no-config',
    );
    assert.equal(enableWithoutConfig.statusCode, 400);

    const configurationUrl = `${moduleUrl}/configurations`;
    const configuration = await inject(
      application,
      'POST',
      configurationUrl,
      { userId, expectedRevision: 1, schemaVersion: 1, parameters: {} },
      'configuration-1',
    );
    assert.equal(configuration.statusCode, 201, configuration.body);
    const noChange = await inject(
      application,
      'POST',
      configurationUrl,
      { userId, expectedRevision: 2, schemaVersion: 1, parameters: {} },
      'configuration-2',
    );
    assert.equal(noChange.statusCode, 200, noChange.body);
    assert.equal(noChange.json().outcome, 'NO_CHANGE');
    assert.equal(await ModuleConfigurationModel.countDocuments({}), 1);
    assert.equal(
      (await VehicleModuleModel.findById(module.moduleId).lean().orFail()).revision,
      2,
      'NO_CHANGE does not increment the module revision',
    );

    actions = ['OPEN', 'STOP'];
    assert.equal(
      (
        await inject(
          application,
          'POST',
          `${moduleUrl}/enable`,
          { userId, expectedRevision: 2 },
          'enable-incomplete-actions',
        )
      ).statusCode,
      400,
    );
    actions = ['CLOSE', 'OPEN', 'STOP'];
    const enabled = await inject(
      application,
      'POST',
      `${moduleUrl}/enable`,
      { userId, expectedRevision: 2 },
      'enable-1',
    );
    assert.equal(enabled.statusCode, 200, enabled.body);
    assert.equal(enabled.json().administrativeStatus, 'ENABLED');
    assert.equal(enabled.json().effectiveAvailability.status, 'AVAILABLE');
    assert.equal(enabled.json().appliedConfiguration, null);
    assert.equal(enabled.json().desiredOperationalState, null);

    const disabled = await inject(
      application,
      'POST',
      `${moduleUrl}/disable`,
      { userId, expectedRevision: 3 },
      'disable-1',
    );
    assert.equal(disabled.json().administrativeStatus, 'DISABLED');
    const reenabled = await inject(
      application,
      'POST',
      `${moduleUrl}/enable`,
      { userId, expectedRevision: 4 },
      'enable-2',
    );
    assert.equal(reenabled.json().administrativeStatus, 'ENABLED');
    capabilityInvalidated = true;
    assert.equal(
      (
        await inject(
          application,
          'POST',
          `${moduleUrl}/enable`,
          { userId, expectedRevision: 4 },
          'enable-2',
        )
      ).statusCode,
      400,
      'enable replay must re-check live evidence instead of rehabilitating it',
    );
    capabilityInvalidated = false;

    const persisted = await VehicleModuleModel.findById(module.moduleId).lean().orFail();
    await createDraftAutomationRule({
      vehicleId,
      moduleId: persisted._id,
      definition: VALID_RULE_DEFINITION,
      actorUserId: userId,
      catalog: TEST_RULE_CATALOG,
    });
    const revision = (await VehicleModuleModel.findById(module.moduleId).lean().orFail()).revision;
    const retired = await inject(
      application,
      'DELETE',
      moduleUrl,
      { userId, expectedRevision: revision, reason: 'ADMINISTRATIVE' },
      'retire-1',
    );
    assert.equal(retired.json().administrativeStatus, 'RETIRED');
    assert.equal((await AutomationRuleModel.findOne().lean().orFail()).status, 'ARCHIVED');
    assert.equal(
      (await inject(application, 'POST', createUrl, createBody, 'create-1')).statusCode,
      409,
      'create replay cannot recreate or return a stale DRAFT receipt after retirement',
    );
    assert.equal(await VehicleModuleModel.countDocuments({ deviceId }), 1);
    assert.equal(
      (
        await inject(
          application,
          'POST',
          `${moduleUrl}/enable`,
          { userId, expectedRevision: revision + 1 },
          'enable-retired',
        )
      ).statusCode,
      409,
    );
    assert.equal(await ReportedStateModel.countDocuments({}), 0);
  } finally {
    await application.close();
  }
});

test('authorization is re-evaluated before an idempotent replay', async () => {
  const application = app();
  const vehicleId = new Types.ObjectId().toHexString();
  const body = {
    userId: new Types.ObjectId().toHexString(),
    deviceId: new Types.ObjectId().toHexString(),
    capabilityKey: 'sunroof.main',
  };
  const url = `/vehicles/${vehicleId}/modules`;
  try {
    assert.equal((await inject(application, 'POST', url, body, 'reauth-1')).statusCode, 201);
    permissionAllowed = false;
    assert.equal((await inject(application, 'POST', url, body, 'reauth-1')).statusCode, 403);
  } finally {
    await application.close();
  }
});

test('idempotency is atomic, exact for 24h, and safe under concurrent keys', async () => {
  const actorUserId = new Types.ObjectId().toHexString();
  const mutations = db().collection<{ marker: string }>('automation_idempotency_test_mutations');
  await mutations.deleteMany({});
  const execute = (key: string, content: string) =>
    executeIdempotentAutomationMutation({
      principal: principal(key),
      actorUserId,
      operationId: 'moduleMetadataUpdate',
      requestHash: automationRequestHash('moduleMetadataUpdate', { content }),
      mutate: async (session) => {
        await mutations.insertOne({ marker: `${key}:${content}` }, { session });
        return { content };
      },
    });

  const sameKey = await Promise.all([execute('same-key', 'A'), execute('same-key', 'A')]);
  assert.equal(sameKey.filter((result) => result.replayed).length, 1);
  assert.equal(await mutations.countDocuments({ marker: 'same-key:A' }), 1);
  await assert.rejects(execute('same-key', 'B'), (error: unknown) => {
    return error instanceof Error && 'code' in error && error.code === 'IDEMPOTENCY_CONFLICT';
  });

  const differentKeys = await Promise.all([
    execute('different-1', 'A'),
    execute('different-2', 'B'),
  ]);
  assert.equal(
    differentKeys.every((result) => !result.replayed),
    true,
  );
  assert.equal(await mutations.countDocuments({ marker: /^different-/ }), 2);

  const desired = db().collection<{ _id: string; value: string }>(
    'automation_idempotency_test_state',
  );
  await desired.deleteMany({});
  const configure = (key: string, value: string) =>
    executeIdempotentAutomationMutation({
      principal: principal(key),
      actorUserId,
      operationId: 'moduleConfigurationCreate',
      requestHash: automationRequestHash('moduleConfigurationCreate', { value }),
      mutate: async (session) => {
        await desired.updateOne({ _id: 'desired' }, { $set: { value } }, { upsert: true, session });
        return { historicalValue: value };
      },
    });
  assert.equal((await configure('configuration-A', 'A')).receipt.historicalValue, 'A');
  assert.equal((await configure('configuration-B', 'B')).receipt.historicalValue, 'B');
  const replayA = await configure('configuration-A', 'A');
  assert.equal(replayA.replayed, true);
  assert.equal(replayA.receipt.historicalValue, 'A');
  assert.equal((await desired.findOne({ _id: 'desired' }))?.value, 'B');

  const record = await AutomationIdempotencyRecordModel.findOne({ key: 'same-key' })
    .lean()
    .orFail();
  assert.equal(
    record.expiresAt.getTime() - record.createdAt.getTime(),
    AUTOMATION_IDEMPOTENCY_TTL_MS,
  );
  const boundary = new Date('2026-12-02T12:00:00.000Z');
  await db()
    .collection(AutomationIdempotencyRecordModel.collection.name)
    .updateOne({ _id: record._id }, { $set: { expiresAt: boundary } });
  const originalNow = Date.now;
  Date.now = () => boundary.getTime();
  try {
    await assert.rejects(execute('same-key', 'A'), (error: unknown) => {
      return error instanceof Error && 'code' in error && error.code === 'IDEMPOTENCY_CONFLICT';
    });
  } finally {
    Date.now = originalNow;
  }

  await assert.rejects(
    executeIdempotentAutomationMutation({
      principal: principal('rollback-key'),
      actorUserId,
      operationId: 'moduleMetadataUpdate',
      requestHash: automationRequestHash('moduleMetadataUpdate', { rollback: true }),
      mutate: async (session) => {
        await mutations.insertOne({ marker: 'rollback' }, { session });
        throw new Error('simulated mutation failure');
      },
    }),
    /simulated mutation failure/,
  );
  assert.equal(await mutations.countDocuments({ marker: 'rollback' }), 0);
  assert.equal(await AutomationIdempotencyRecordModel.countDocuments({ key: 'rollback-key' }), 0);
});
