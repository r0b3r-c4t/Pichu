import assert from 'node:assert/strict';
import { after, before, beforeEach, test } from 'node:test';
import mongoose, { Types } from 'mongoose';
import { generateNonce, signRequest, type KeyEntry } from '@pichu/internal-auth';
import {
  internalModulePermissionEvaluationRequestSchema,
  type DeviceCapabilitiesRecord,
  type InternalUnsignedHeadersV2,
} from '@pichu/contracts';
import type { NonceReservation, NonceStore } from '@pichu/internal-auth-adapters/types';
import { createApp } from '../../src/app.js';
import {
  applyAutomationRuleMigration,
  postflightAutomationRuleMigration,
  preflightAutomationRuleMigration,
} from '../../src/database/automation-rule-migration.js';
import { applyAutomationReportedStateMigration } from '../../src/database/reported-state-migration.js';
import {
  AUTOMATION_DOMAIN_MODELS,
  AUTOMATION_MIGRATION_COLLECTION,
  AUTOMATION_RULES_MIGRATION_ID,
  assertAutomationDatabaseReady,
  AutomationSchemaNotReadyError,
} from '../../src/database/bootstrap.js';
import { closeDatabase, connectDatabase } from '../../src/database/connection.js';
import {
  applyAutomationHttpMigration,
  applyAutomationMigration,
  AutomationMigrationBlockedError,
  preflightAutomationMigration,
} from '../../src/database/migration.js';
import { automationRuleHash } from '../../src/domain/catalogs.js';
import {
  AUTOMATION_CONCURRENCY_BARRIER_COLLECTION,
  AutomationConcurrencyBarrierModel,
  vehicleOpenRulesBarrierId,
} from '../../src/models/automation-concurrency-barrier.model.js';
import { AutomationIdempotencyRecordModel } from '../../src/models/automation-idempotency.model.js';
import { AutomationRuleModel } from '../../src/models/automation-rule.model.js';
import { VehicleModuleModel } from '../../src/models/vehicle-module.model.js';
import { AutomationWriteProtectionError } from '../../src/models/write-guards.js';
import { AutomationServiceError } from '../../src/services/automation-errors.js';
import {
  archiveAutomationRule,
  createDraftAutomationRule,
  disableAutomationRule,
  enableAutomationRule,
  MAX_OPEN_RULES_PER_MODULE,
  MAX_OPEN_RULES_PER_VEHICLE,
  supersedeAutomationRule,
} from '../../src/services/automation-rule.service.js';
import { retireVehicleModule } from '../../src/services/vehicle-module.service.js';
import type { AutomationDeviceClient } from '../../src/services/device-client.service.js';
import type { AutomationVehicleClient } from '../../src/services/vehicle-client.service.js';
import { TEST_RULE_CATALOG, VALID_RULE_DEFINITION } from '../fixtures/catalogs.js';
import { startAutomationMongo, type AutomationMongo } from './automation-mongo.js';

const gatewayKey: KeyEntry = {
  environment: 'test',
  sender: 'api-gateway',
  audience: 'automation-service',
  keyId: 'gateway-automation-rules-test',
  secret: Buffer.alloc(32, 23),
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

/**
 * Faithful HTTP stand-in for Vehicle's `POST .../authorize` (automation-authorization.service.ts).
 * Evidence that the production decision matches this mock, all in `services/vehicle-service`:
 *  - OWNER_ROLE gate for `vehicle:manage` (lines 70-74 of automation-authorization.service.ts),
 *    pinned by test/automation-authorization.service.test.ts ("vehicle:manage evaluates the
 *    VEHICLE resource ..." and the TKT-020 matrix added next to it).
 *  - Membership/subject resolution (ACTIVE, not suspended/revoked, same vehicle, archived vehicle
 *    denied): test/resource-authorization.test.ts "classifySubject ..." and the decision matrix
 *    "decision matrix: OWNER, reserved permissions, base permissions ONLINE, BLE_OFFLINE, ...".
 *  - AccessGrant channels ONLINE / ANY / BLE_OFFLINE, expiry and binding:
 *    test/resource-authorization.test.ts "grant criteria pin exact subject, scope, resource,
 *    channel, window, and expiry-by-channel semantics"; real MongoDB coverage in
 *    test/integration/vehicle.integration.test.ts tests 29 and 30 (TKT-013). `vehicle:manage` is
 *    not an issuable grant permission, so no grant of any channel can ever produce OWNER_ROLE.
 * Automation requests are `ONLINE` only (contract `z.literal('ONLINE')`).
 */
type HeldPermission = 'module:read' | 'module:configure' | 'vehicle:manage' | 'module:actuate';

interface MockMembership {
  role: 'OWNER' | 'MEMBER';
  status: 'ACTIVE' | 'SUSPENDED';
  permissions: Set<string>;
  /** Membership is bound to one vehicle; `null` means "the vehicle under test". */
  vehicleId: string | null;
}

const OWNER = new Types.ObjectId().toHexString();
const SECOND_OWNER = new Types.ObjectId().toHexString();
const MEMBER = new Types.ObjectId().toHexString();
/** MEMBER whose membership carries `vehicle:manage`; Vehicle must still deny it (OWNER only). */
const MANAGER_MEMBER = new Types.ObjectId().toHexString();
/** MEMBER holding only `module:configure`. */
const CONFIGURE_ONLY = new Types.ObjectId().toHexString();
/** MEMBER holding only `module:actuate`: no read, no configure, no manage. */
const ACTUATOR_ONLY = new Types.ObjectId().toHexString();
const SUSPENDED_MEMBER = new Types.ObjectId().toHexString();
const STRANGER = new Types.ObjectId().toHexString();
const FOREIGN_VEHICLE = new Types.ObjectId().toHexString();
/** Canonical OWNER, but of a different vehicle. */
const FOREIGN_OWNER = new Types.ObjectId().toHexString();
const memberships = new Map<string, MockMembership>();
const unavailableVehicles = new Set<string>();
const authorizationLog: Array<{
  userId: string;
  permission: string;
  resourceType: string;
  decision: 'ALLOWED' | string;
}> = [];

function membership(
  role: MockMembership['role'],
  permissions: HeldPermission[],
  overrides: Partial<MockMembership> = {},
): MockMembership {
  return {
    role,
    status: 'ACTIVE',
    permissions: new Set(permissions),
    vehicleId: null,
    ...overrides,
  };
}

function resetGrants(): void {
  memberships.clear();
  unavailableVehicles.clear();
  authorizationLog.length = 0;
  memberships.set(
    OWNER,
    membership('OWNER', ['module:read', 'module:configure', 'vehicle:manage']),
  );
  memberships.set(SECOND_OWNER, membership('OWNER', []));
  memberships.set(MEMBER, membership('MEMBER', ['module:read', 'module:configure']));
  memberships.set(
    MANAGER_MEMBER,
    membership('MEMBER', ['module:read', 'module:configure', 'vehicle:manage']),
  );
  memberships.set(CONFIGURE_ONLY, membership('MEMBER', ['module:configure']));
  memberships.set(ACTUATOR_ONLY, membership('MEMBER', ['module:actuate']));
  memberships.set(
    SUSPENDED_MEMBER,
    membership('MEMBER', ['module:read', 'module:configure', 'vehicle:manage'], {
      status: 'SUSPENDED',
    }),
  );
  memberships.set(STRANGER, membership('MEMBER', []));
  memberships.set(
    FOREIGN_OWNER,
    membership('OWNER', ['module:read', 'module:configure', 'vehicle:manage'], {
      vehicleId: FOREIGN_VEHICLE,
    }),
  );
}

type Decision = Awaited<ReturnType<AutomationVehicleClient['evaluateModulePermission']>>;

function decide(
  input: Parameters<AutomationVehicleClient['evaluateModulePermission']>[0],
  descriptor: Parameters<AutomationVehicleClient['evaluateModulePermission']>[1],
): Decision {
  const request = internalModulePermissionEvaluationRequestSchema.parse(input);
  const deny = (reason: Exclude<Decision, { allowed: true }>['reason']): Decision => ({
    allowed: false,
    reason,
  });
  if (request.resource.type === 'MODULE') {
    if (
      !descriptor ||
      descriptor.moduleId !== request.resource.moduleId ||
      descriptor.vehicleId !== request.vehicleId ||
      !request.resource.isActive
    ) {
      return deny('UNVERIFIED_EXTERNAL_RESOURCE');
    }
  } else if (descriptor !== undefined) {
    return deny('INVALID_SCOPE');
  }
  if (unavailableVehicles.has(request.vehicleId))
    return deny('VEHICLE_UNAVAILABLE_OR_INCONSISTENT');
  const held = memberships.get(request.userId);
  // Vehicle verifies the canonical OWNER membership first: a suspended/revoked OWNER makes the
  // whole vehicle unavailable/inconsistent for everybody (vehicle-service test "vehicle:manage is
  // denied for inactive memberships, strangers, archived vehicles and mismatched context").
  if (held?.role === 'OWNER' && held.status !== 'ACTIVE' && held.vehicleId === null) {
    return deny('VEHICLE_UNAVAILABLE_OR_INCONSISTENT');
  }
  if (
    !held ||
    held.status !== 'ACTIVE' ||
    (held.vehicleId !== null && held.vehicleId !== request.vehicleId)
  ) {
    return deny('MEMBERSHIP_INACTIVE_OR_MISSING');
  }
  const allowed = (): Decision => ({
    allowed: true,
    membershipId: new Types.ObjectId().toHexString(),
  });
  if (held.role === 'OWNER') return allowed(); // OWNER_ROLE: every evaluable ONLINE permission
  if (!held.permissions.has(request.permission)) return deny('PERMISSION_NOT_GRANTED');
  // Same gate as automation-authorization.service.ts lines 70-74: a MEMBERSHIP_PERMISSION source
  // never satisfies `vehicle:manage`.
  return request.permission === 'vehicle:manage' ? deny('OWNER_PERMISSION_FORBIDDEN') : allowed();
}

const vehicleClient: AutomationVehicleClient = {
  async evaluateModulePermission(input, descriptor) {
    const decision = decide(input, descriptor);
    authorizationLog.push({
      userId: input.userId,
      permission: input.permission,
      resourceType: input.resource.type,
      decision: decision.allowed ? 'ALLOWED' : decision.reason,
    });
    return decision;
  },
  async evaluateModulePermissionsBatch() {
    throw new Error('Batch authorization is not used by rule routes');
  },
};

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
        credentialFingerprint: fingerprint,
        verifiedAt: new Date(now - 1_000).toISOString(),
        expiresAt: new Date(now + 60_000).toISOString(),
      },
      invalidationReason: null,
      invalidatedAt: null,
      evaluatedAt: new Date(now).toISOString(),
    },
  };
}

const deviceClient: AutomationDeviceClient = {
  async verifyStateReport() {
    throw new Error('Rule tests never verify state reports');
  },
  async getCapabilities(vehicleId, deviceId) {
    return capability(vehicleId, deviceId);
  },
  async getCapabilitiesBatch(vehicleId, deviceIds) {
    return new Map(deviceIds.map((deviceId) => [deviceId, capability(vehicleId, deviceId)]));
  },
};

let mongo: AutomationMongo | undefined;

function db() {
  assert.ok(mongoose.connection.db);
  return mongoose.connection.db;
}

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
    moduleClients: { vehicle: () => vehicleClient, device: () => deviceClient },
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
  method: 'POST' | 'DELETE' | 'GET',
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

function code(expected: string) {
  return (error: unknown) => error instanceof AutomationServiceError && error.code === expected;
}

const id = () => new Types.ObjectId();

/** Production catalog definition: each `localTime` is a distinct semantic definition. */
function productionDefinition(localTime: string) {
  return {
    kind: 'SUNROOF_SCHEDULED_ACTION',
    schemaVersion: 1,
    spec: {
      trigger: { kind: 'DAILY_TIME', localTime, timeZone: 'America/Mexico_City' },
      action: { kind: 'MODULE_ACTION', action: 'CLOSE' },
    },
  };
}

function testDefinition(testCase: string) {
  return {
    ...VALID_RULE_DEFINITION,
    spec: { ...VALID_RULE_DEFINITION.spec, testCase },
  };
}

async function createModule(vehicleId: Types.ObjectId = id()) {
  return VehicleModuleModel.create({
    vehicleId,
    deviceId: id(),
    kind: 'SUNROOF',
    capabilityKey: 'sunroof.main',
    createdByUserId: id(),
  });
}

/** Raw fillers bypass the service on purpose: they reach the ceiling without 100 transactions. */
async function insertRawOpenRules(
  vehicleId: Types.ObjectId,
  moduleId: Types.ObjectId,
  count: number,
  label: string,
): Promise<void> {
  if (count === 0) return;
  const now = new Date();
  const actor = id();
  await db()
    .collection('automation_rules')
    .insertMany(
      Array.from({ length: count }, (_, index) => {
        const definition = testDefinition(`${label}-${index}`);
        return {
          vehicleId,
          moduleId,
          ruleFamilyId: id(),
          definitionVersion: 1,
          definition,
          definitionHash: automationRuleHash(
            definition.kind,
            definition.schemaVersion,
            definition.spec,
          ),
          supersedesRuleId: null,
          status: 'DRAFT',
          revision: 0,
          createdByUserId: actor,
          archivedAt: null,
          archivedByUserId: null,
          archiveReason: null,
          createdAt: now,
          updatedAt: now,
        };
      }),
    );
}

function createTestRule(
  vehicleId: Types.ObjectId,
  moduleId: Types.ObjectId,
  definition: ReturnType<typeof testDefinition>,
) {
  return createDraftAutomationRule({
    vehicleId,
    moduleId,
    definition,
    actorUserId: id(),
    catalog: TEST_RULE_CATALOG,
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
  resetGrants();
  for (const name of [
    ...AUTOMATION_DOMAIN_MODELS.map((model) => model.collection.name),
    AutomationIdempotencyRecordModel.collection.name,
    AUTOMATION_CONCURRENCY_BARRIER_COLLECTION,
  ]) {
    await db().collection(name).deleteMany({});
  }
});

test('HTTP authorization matrix for rules: MEMBER configures, OWNER manages, EXECUTION_UNAVAILABLE after auth', async () => {
  const application = app();
  const vehicleId = id();
  const module = await createModule(vehicleId);
  const base = `/vehicles/${vehicleId.toHexString()}/modules/${module._id.toHexString()}/rules`;
  const rawStatus = async (ruleId: string) =>
    (
      await db()
        .collection('automation_rules')
        .findOne({ _id: new Types.ObjectId(ruleId) })
    )?.status;
  try {
    // MEMBER (module:configure) creates; STRANGER (no grants) and a missing vehicle cannot.
    const created = await inject(
      application,
      'POST',
      base,
      { userId: MEMBER, definition: productionDefinition('08:00') },
      'matrix-create-member',
    );
    assert.equal(created.statusCode, 201, created.body);
    const draftId = created.json<{ ruleId: string }>().ruleId;
    const stranger = await inject(
      application,
      'POST',
      base,
      { userId: STRANGER, definition: productionDefinition('08:05') },
      'matrix-create-stranger',
    );
    assert.equal(stranger.statusCode, 403);
    assert.equal(await AutomationRuleModel.countDocuments({}), 1);

    // Reads need module:read; unavailable/inconsistent vehicle is NOT_FOUND, not FORBIDDEN.
    assert.equal((await inject(application, 'GET', `${base}?userId=${MEMBER}`)).statusCode, 200);
    assert.equal((await inject(application, 'GET', `${base}?userId=${STRANGER}`)).statusCode, 403);
    assert.equal(
      (await inject(application, 'GET', `${base}/${draftId}?userId=${STRANGER}`)).statusCode,
      403,
    );
    unavailableVehicles.add(vehicleId.toHexString());
    const ghost = await inject(application, 'GET', `${base}?userId=${MEMBER}`);
    assert.equal(ghost.statusCode, 404);
    assert.equal(ghost.json().error, 'NOT_FOUND');
    unavailableVehicles.clear();

    // MEMBER may supersede a non-ENABLED rule (module:configure) ...
    const superseded = await inject(
      application,
      'POST',
      `${base}/${draftId}/supersede`,
      { userId: MEMBER, expectedRevision: 0, definition: productionDefinition('08:10') },
      'matrix-supersede-draft',
    );
    assert.equal(superseded.statusCode, 201, superseded.body);

    // ... but not an ENABLED one, nor enable/disable/archive (vehicle:manage).
    const second = await inject(
      application,
      'POST',
      base,
      { userId: OWNER, definition: productionDefinition('09:00') },
      'matrix-create-owner',
    );
    assert.equal(second.statusCode, 201, second.body);
    const enabledId = second.json<{ ruleId: string }>().ruleId;
    // The production catalog can never enable; force the state raw to exercise the permission gate.
    await db()
      .collection('automation_rules')
      .updateOne({ _id: new Types.ObjectId(enabledId) }, { $set: { status: 'ENABLED' } });
    assert.equal(
      (
        await inject(
          application,
          'POST',
          `${base}/${enabledId}/supersede`,
          { userId: MEMBER, expectedRevision: 0, definition: productionDefinition('09:10') },
          'matrix-supersede-enabled-member',
        )
      ).statusCode,
      403,
    );
    for (const [method, suffix, key] of [
      ['POST', '/enable', 'matrix-enable-member'],
      ['POST', '/disable', 'matrix-disable-member'],
      ['DELETE', '', 'matrix-archive-member'],
    ] as const) {
      const denied = await inject(
        application,
        method,
        `${base}/${enabledId}${suffix}`,
        { userId: MEMBER, expectedRevision: 0 },
        key,
      );
      assert.equal(denied.statusCode, 403, `${method} ${suffix}: ${denied.body}`);
    }
    assert.equal(await rawStatus(enabledId), 'ENABLED', 'denied mutations changed nothing');

    // OWNER: enable authorizes first, then answers 422 EXECUTION_UNAVAILABLE and mutates nothing.
    const draft = await inject(
      application,
      'POST',
      base,
      { userId: OWNER, definition: productionDefinition('10:00') },
      'matrix-create-draft-2',
    );
    const ownerDraftId = draft.json<{ ruleId: string }>().ruleId;
    const enable = await inject(
      application,
      'POST',
      `${base}/${ownerDraftId}/enable`,
      { userId: OWNER, expectedRevision: 0 },
      'matrix-enable-owner',
    );
    assert.equal(enable.statusCode, 422, enable.body);
    assert.equal(enable.json().error, 'EXECUTION_UNAVAILABLE');
    assert.equal(await rawStatus(ownerDraftId), 'DRAFT');

    // OWNER disable and archive succeed (CAS revision advances each time).
    const disabled = await inject(
      application,
      'POST',
      `${base}/${ownerDraftId}/disable`,
      { userId: OWNER, expectedRevision: 0 },
      'matrix-disable-owner',
    );
    assert.equal(disabled.statusCode, 200, disabled.body);
    assert.equal(disabled.json().administrativeStatus, 'DISABLED');
    const archived = await inject(
      application,
      'DELETE',
      `${base}/${ownerDraftId}`,
      { userId: OWNER, expectedRevision: 1 },
      'matrix-archive-owner',
    );
    assert.equal(archived.statusCode, 200, archived.body);
    assert.equal(archived.json().administrativeStatus, 'ARCHIVED');

    // OWNER may supersede the ENABLED rule (vehicle:manage).
    const ownerSupersede = await inject(
      application,
      'POST',
      `${base}/${enabledId}/supersede`,
      { userId: OWNER, expectedRevision: 0, definition: productionDefinition('09:10') },
      'matrix-supersede-enabled-owner',
    );
    assert.equal(ownerSupersede.statusCode, 201, ownerSupersede.body);
  } finally {
    await application.close();
  }
});

test('ruleCreate idempotency: exact 24h replay, reauthorization first, expiry frees the key', async () => {
  const application = app();
  const vehicleId = id();
  const module = await createModule(vehicleId);
  const base = `/vehicles/${vehicleId.toHexString()}/modules/${module._id.toHexString()}/rules`;
  const body = { userId: MEMBER, definition: productionDefinition('07:00') };
  try {
    const first = await inject(application, 'POST', base, body, 'rule-idem-1');
    assert.equal(first.statusCode, 201, first.body);
    const replay = await inject(application, 'POST', base, body, 'rule-idem-1');
    assert.equal(replay.statusCode, 200, replay.body);
    assert.equal(replay.json().ruleId, first.json().ruleId);
    assert.equal(await AutomationRuleModel.countDocuments({}), 1);

    // Same key + different request is never a silent replay.
    const different = await inject(
      application,
      'POST',
      base,
      { userId: MEMBER, definition: productionDefinition('07:30') },
      'rule-idem-1',
    );
    assert.equal(different.statusCode, 409);
    assert.equal(different.json().error, 'IDEMPOTENCY_CONFLICT');

    // Authorization is re-evaluated BEFORE the replay is served.
    memberships.get(MEMBER)?.permissions.delete('module:configure');
    const revoked = await inject(application, 'POST', base, body, 'rule-idem-1');
    assert.equal(revoked.statusCode, 403, revoked.body);
    memberships.get(MEMBER)?.permissions.add('module:configure');

    // The record lives exactly 24h; before the TTL sweep an expired key is still not reusable.
    const record = await AutomationIdempotencyRecordModel.findOne({ key: 'rule-idem-1' })
      .lean()
      .orFail();
    assert.equal(record.expiresAt.getTime() - record.createdAt.getTime(), 24 * 60 * 60 * 1000);
    const collection = db().collection(AutomationIdempotencyRecordModel.collection.name);
    await collection.updateOne(
      { _id: record._id },
      { $set: { expiresAt: new Date(Date.now() - 1_000) } },
    );
    const expiredUnswept = await inject(application, 'POST', base, body, 'rule-idem-1');
    assert.equal(expiredUnswept.statusCode, 409);
    assert.equal(expiredUnswept.json().error, 'IDEMPOTENCY_CONFLICT');

    // Once the TTL monitor purged it, the key can carry a brand-new request.
    await collection.deleteOne({ _id: record._id });
    const fresh = await inject(
      application,
      'POST',
      base,
      { userId: MEMBER, definition: productionDefinition('07:30') },
      'rule-idem-1',
    );
    assert.equal(fresh.statusCode, 201, fresh.body);
    assert.notEqual(fresh.json().ruleId, first.json().ruleId);
    assert.equal(await AutomationRuleModel.countDocuments({}), 2);
  } finally {
    await application.close();
  }
});

test('concurrent creates of the same definitionHash: exactly one wins, the rest are DUPLICATE_RULE_DEFINITION', async () => {
  const vehicleId = id();
  const module = await createModule(vehicleId);
  const outcomes = await Promise.allSettled(
    [0, 1, 2, 3].map(() => createTestRule(vehicleId, module._id, testDefinition('same-hash'))),
  );
  assert.equal(outcomes.filter((outcome) => outcome.status === 'fulfilled').length, 1);
  for (const outcome of outcomes) {
    if (outcome.status === 'rejected') {
      assert.ok(code('DUPLICATE_RULE_DEFINITION')(outcome.reason), String(outcome.reason));
    }
  }
  assert.equal(await AutomationRuleModel.countDocuments({ moduleId: module._id }), 1);

  // Sequential duplicate is mapped identically; a different definition is unaffected.
  await assert.rejects(
    createTestRule(vehicleId, module._id, testDefinition('same-hash')),
    code('DUPLICATE_RULE_DEFINITION'),
  );
  await createTestRule(vehicleId, module._id, testDefinition('other-hash'));
});

test('HTTP maps a duplicate definition to 409 DUPLICATE_RULE_DEFINITION', async () => {
  const application = app();
  const vehicleId = id();
  const module = await createModule(vehicleId);
  const base = `/vehicles/${vehicleId.toHexString()}/modules/${module._id.toHexString()}/rules`;
  try {
    const body = { userId: MEMBER, definition: productionDefinition('06:00') };
    assert.equal((await inject(application, 'POST', base, body, 'dup-1')).statusCode, 201);
    const duplicate = await inject(application, 'POST', base, body, 'dup-2');
    assert.equal(duplicate.statusCode, 409, duplicate.body);
    assert.equal(duplicate.json().error, 'DUPLICATE_RULE_DEFINITION');
  } finally {
    await application.close();
  }
});

test('per-module ceiling is exact under concurrency near the limit', async () => {
  const vehicleId = id();
  const module = await createModule(vehicleId);
  await insertRawOpenRules(vehicleId, module._id, MAX_OPEN_RULES_PER_MODULE - 3, 'module-fill');
  const outcomes = await Promise.allSettled(
    [0, 1, 2, 3, 4].map((index) =>
      createTestRule(vehicleId, module._id, testDefinition(`module-race-${index}`)),
    ),
  );
  assert.equal(outcomes.filter((outcome) => outcome.status === 'fulfilled').length, 3);
  for (const outcome of outcomes) {
    if (outcome.status === 'rejected') {
      assert.ok(code('LIMIT_EXCEEDED')(outcome.reason), String(outcome.reason));
    }
  }
  assert.equal(
    await AutomationRuleModel.countDocuments({ moduleId: module._id }),
    MAX_OPEN_RULES_PER_MODULE,
  );
});

test('vehicle barrier serializes creates on different modules at the real 100-rule ceiling', async () => {
  for (let round = 0; round < 3; round += 1) {
    const vehicleId = id();
    const fillerModules = await Promise.all([0, 1, 2, 3, 4].map(() => createModule(vehicleId)));
    // 20 + 20 + 20 + 20 + 19 = MAX - 1: every module-local limit still has room.
    for (const [index, module] of fillerModules.entries()) {
      await insertRawOpenRules(
        vehicleId,
        module._id,
        index < 4 ? MAX_OPEN_RULES_PER_MODULE : MAX_OPEN_RULES_PER_MODULE - 1,
        `vehicle-fill-${round}-${index}`,
      );
    }
    assert.equal(
      await AutomationRuleModel.countDocuments({ vehicleId }),
      MAX_OPEN_RULES_PER_VEHICLE - 1,
    );
    const racers = await Promise.all([createModule(vehicleId), createModule(vehicleId)]);
    const outcomes = await Promise.allSettled(
      racers.map((module, index) =>
        createTestRule(vehicleId, module._id, testDefinition(`vehicle-race-${round}-${index}`)),
      ),
    );
    assert.equal(
      outcomes.filter((outcome) => outcome.status === 'fulfilled').length,
      1,
      `round ${round}: exactly one create may take the last slot`,
    );
    const failure = outcomes.find((outcome) => outcome.status === 'rejected');
    assert.ok(failure && code('LIMIT_EXCEEDED')(failure.reason), String(failure));
    assert.equal(
      await AutomationRuleModel.countDocuments({ vehicleId }),
      MAX_OPEN_RULES_PER_VEHICLE,
    );

    // Barrier is infrastructure: one committed increment per successful create, no domain data.
    const barrier = await db()
      .collection<{ _id: string; revision: number }>(AUTOMATION_CONCURRENCY_BARRIER_COLLECTION)
      .findOne({ _id: vehicleOpenRulesBarrierId(vehicleId) });
    assert.equal(barrier?._id, `vehicle:${vehicleId.toHexString()}:open-rules`);
    assert.equal(barrier?.revision, 1);

    // At the ceiling, supersession is length-neutral and must still succeed; a plain create fails.
    const [predecessor] = await AutomationRuleModel.find({ moduleId: fillerModules[0]!._id })
      .limit(1)
      .lean();
    assert.ok(predecessor);
    const superseded = await supersedeAutomationRule({
      ruleId: predecessor._id,
      expectedRevision: predecessor.revision,
      definition: testDefinition(`vehicle-supersede-${round}`),
      actorUserId: id(),
      catalog: TEST_RULE_CATALOG,
    });
    assert.equal(superseded.outcome, 'SUPERSEDED');
    assert.equal(
      await AutomationRuleModel.countDocuments({
        vehicleId,
        status: { $in: ['DRAFT', 'ENABLED', 'DISABLED'] },
      }),
      MAX_OPEN_RULES_PER_VEHICLE,
    );
    await assert.rejects(
      createTestRule(vehicleId, racers[0]!._id, testDefinition(`vehicle-overflow-${round}`)),
      code('LIMIT_EXCEEDED'),
    );
  }
});

test('vehicle ceiling holds with many concurrent modules and keeps other vehicles independent', async () => {
  const vehicleId = id();
  const otherVehicleId = id();
  const fillerModules = await Promise.all([0, 1, 2, 3, 4].map(() => createModule(vehicleId)));
  for (const [index, module] of fillerModules.entries()) {
    await insertRawOpenRules(
      vehicleId,
      module._id,
      index < 4 ? MAX_OPEN_RULES_PER_MODULE : MAX_OPEN_RULES_PER_MODULE - 3,
      `many-fill-${index}`,
    );
  }
  const racers = await Promise.all([0, 1, 2, 3, 4, 5].map(() => createModule(vehicleId)));
  const otherModule = await createModule(otherVehicleId);
  const outcomes = await Promise.allSettled([
    ...racers.map((module, index) =>
      createTestRule(vehicleId, module._id, testDefinition(`many-race-${index}`)),
    ),
    createTestRule(otherVehicleId, otherModule._id, testDefinition('other-vehicle')),
  ]);
  const vehicleOutcomes = outcomes.slice(0, racers.length);
  assert.equal(vehicleOutcomes.filter((outcome) => outcome.status === 'fulfilled').length, 3);
  for (const outcome of vehicleOutcomes) {
    if (outcome.status === 'rejected') assert.ok(code('LIMIT_EXCEEDED')(outcome.reason));
  }
  assert.equal(outcomes[racers.length]?.status, 'fulfilled');
  assert.equal(await AutomationRuleModel.countDocuments({ vehicleId }), MAX_OPEN_RULES_PER_VEHICLE);
});

interface RawRule {
  _id: Types.ObjectId;
  vehicleId: Types.ObjectId;
  moduleId: Types.ObjectId;
  definition: ReturnType<typeof testDefinition>;
  definitionHash: string;
  supersedesRuleId: Types.ObjectId | null;
  status: string;
  revision: number;
  createdByUserId: Types.ObjectId;
  archivedAt: Date | null;
  archivedByUserId: Types.ObjectId | null;
  archiveReason: string | null;
  createdAt: Date;
  updatedAt: Date;
}

function legacyRule(
  vehicleId: Types.ObjectId,
  moduleId: Types.ObjectId,
  testCase: string,
  overrides: Partial<RawRule> = {},
): RawRule {
  const definition = testDefinition(testCase);
  const now = new Date('2026-11-30T10:00:00.000Z');
  return {
    _id: id(),
    vehicleId,
    moduleId,
    definition,
    definitionHash: automationRuleHash(definition.kind, definition.schemaVersion, definition.spec),
    supersedesRuleId: null,
    status: 'DRAFT',
    revision: 0,
    createdByUserId: id(),
    archivedAt: null,
    archivedByUserId: null,
    archiveReason: null,
    createdAt: now,
    updatedAt: now,
    ...overrides,
  };
}

test('rule migration preflight/apply block inconsistent legacy data and change nothing', async () => {
  const vehicleId = id();
  const otherVehicleId = id();
  const moduleA = await createModule(vehicleId);
  const moduleB = await createModule(vehicleId);
  const otherModule = await createModule(otherVehicleId);
  const rules = db().collection<RawRule>('automation_rules');
  const archived = (extra: Partial<RawRule> = {}): Partial<RawRule> => ({
    status: 'ARCHIVED',
    revision: 1,
    archivedAt: new Date('2026-11-30T10:00:00.000Z'),
    archivedByUserId: id(),
    archiveReason: 'SUPERSEDED',
    ...extra,
  });

  const cycleA = id();
  const cycleB = id();
  const rootA = legacyRule(vehicleId, moduleA._id, 'family-root', archived());
  const familyRoot = legacyRule(vehicleId, moduleA._id, 'family-two-root');
  const cases: Array<{ name: string; expected: RegExp; docs: RawRule[] }> = [
    {
      name: 'cycle',
      expected: /Successor cycle includes rule/,
      docs: [
        legacyRule(vehicleId, moduleA._id, 'cycle-a', { _id: cycleA, supersedesRuleId: cycleB }),
        legacyRule(vehicleId, moduleA._id, 'cycle-b', {
          _id: cycleB,
          supersedesRuleId: cycleA,
          ...archived(),
        }),
      ],
    },
    {
      name: 'orphan successor',
      expected: /Orphan successor/,
      docs: [legacyRule(vehicleId, moduleA._id, 'orphan', { supersedesRuleId: id() })],
    },
    {
      name: 'cross module',
      expected: /Cross vehicle\/module successor reference/,
      docs: [
        rootA,
        legacyRule(vehicleId, moduleB._id, 'cross-module', { supersedesRuleId: rootA._id }),
      ],
    },
    {
      name: 'cross vehicle',
      expected: /Cross vehicle\/module successor reference/,
      docs: [
        rootA,
        legacyRule(otherVehicleId, otherModule._id, 'cross-vehicle', {
          supersedesRuleId: rootA._id,
        }),
      ],
    },
    {
      name: 'two current rules in one family',
      expected: /Multiple current rules in family/,
      // Successor chain whose predecessor is still current (never archived as SUPERSEDED).
      docs: [
        familyRoot,
        legacyRule(vehicleId, moduleA._id, 'family-two-child', {
          supersedesRuleId: familyRoot._id,
        }),
      ],
    },
    {
      name: 'semantic duplicate (module + hash)',
      expected: /Semantic duplicate current rules/,
      docs: [
        legacyRule(vehicleId, moduleA._id, 'semantic-dup'),
        legacyRule(vehicleId, moduleA._id, 'semantic-dup'),
      ],
    },
  ];

  // The unique indexes would reject these documents at insert time; drop the ones under test and
  // rebuild them with the real migration afterwards.
  const droppable = [
    'automation_rule_current_family_unique',
    'automation_rule_family_definition_version_unique',
    'automation_rule_current_module_definition_unique',
  ];
  for (const name of droppable) await rules.dropIndex(name);
  try {
    for (const scenario of cases) {
      await rules.deleteMany({});
      await rules.insertMany(scenario.docs);
      const preflight = await preflightAutomationRuleMigration(db());
      assert.equal(preflight.canMigrateSafely, false, scenario.name);
      assert.ok(
        preflight.conflicts.some((conflict) => scenario.expected.test(conflict)),
        `${scenario.name}: ${JSON.stringify(preflight.conflicts)}`,
      );
      await assert.rejects(
        applyAutomationRuleMigration(db()),
        (error: unknown) =>
          error instanceof AutomationMigrationBlockedError &&
          error.conflicts.some((conflict) => scenario.expected.test(conflict)),
        scenario.name,
      );
      const postflight = await postflightAutomationRuleMigration(db());
      assert.equal(postflight.ready, false, scenario.name);
      assert.ok(postflight.issues.length > 0, scenario.name);
      assert.equal(
        await rules.countDocuments({ ruleFamilyId: { $exists: true } }),
        0,
        `${scenario.name}: a blocked apply must not backfill`,
      );
      // Blocked means the dropped indexes were not silently recreated over bad data.
      const names = (await rules.indexes()).map((index) => index.name);
      for (const name of droppable) assert.equal(names.includes(name), false, scenario.name);
    }
  } finally {
    await rules.deleteMany({});
    await applyAutomationRuleMigration(db());
  }
  const restored = await postflightAutomationRuleMigration(db());
  assert.equal(restored.ready, true, JSON.stringify(restored.issues));
  await assertAutomationDatabaseReady();
});

// ---------------------------------------------------------------------------------------------
// TKT-020 hardening: authorization matrix aligned with Vehicle, barriers, idempotency, migration.
// ---------------------------------------------------------------------------------------------

const rulesBase = (vehicleId: Types.ObjectId, moduleId: Types.ObjectId) =>
  `/vehicles/${vehicleId.toHexString()}/modules/${moduleId.toHexString()}/rules`;

interface RuleView {
  ruleId: string;
  ruleFamilyId: string;
  administrativeStatus: string;
  revision: number;
  definitionVersion: number;
  archiveReason: string | null;
}

async function httpCreate(
  application: ReturnType<typeof app>,
  base: string,
  userId: string,
  localTime: string,
  key: string,
): Promise<RuleView> {
  const response = await inject(
    application,
    'POST',
    base,
    { userId, definition: productionDefinition(localTime) },
    key,
  );
  assert.equal(response.statusCode, 201, response.body);
  return response.json<RuleView>();
}

function forceStatus(ruleId: string, status: 'ENABLED' | 'DISABLED'): Promise<unknown> {
  // The production catalog can never enable; the raw write exercises only the permission gate.
  return db()
    .collection('automation_rules')
    .updateOne({ _id: new Types.ObjectId(ruleId) }, { $set: { status } });
}

function rawRules() {
  return db().collection('automation_rules').find({}).sort({ _id: 1 }).toArray();
}

function rawModule(moduleId: Types.ObjectId) {
  return db().collection('vehicle_modules').findOne({ _id: moduleId });
}

function barrierOf(vehicleId: Types.ObjectId) {
  return db()
    .collection<{ _id: string; revision: number }>(AUTOMATION_CONCURRENCY_BARRIER_COLLECTION)
    .findOne({ _id: vehicleOpenRulesBarrierId(vehicleId) });
}

function patchStatic(
  target: object,
  name: string,
  replacement: (...args: never[]) => unknown,
): () => void {
  const own = Object.getOwnPropertyDescriptor(target, name);
  Object.defineProperty(target, name, { value: replacement, configurable: true, writable: true });
  return () => {
    if (own) Object.defineProperty(target, name, own);
    else Reflect.deleteProperty(target, name);
  };
}

/** Enables through the structural ODM path, which the service only allows under NODE_ENV=test. */
async function enableForTest(ruleId: Types.ObjectId, expectedRevision: number) {
  const previous = process.env.NODE_ENV;
  process.env.NODE_ENV = 'test';
  try {
    return await enableAutomationRule({ ruleId, expectedRevision, catalog: TEST_RULE_CATALOG });
  } finally {
    if (previous === undefined) delete process.env.NODE_ENV;
    else process.env.NODE_ENV = previous;
  }
}

async function administrativeStatuses(
  application: ReturnType<typeof app>,
  base: string,
  userId: string,
  ruleId: string,
  tag: string,
): Promise<Record<string, number>> {
  const statuses: Record<string, number> = {};
  const call = async (
    label: string,
    method: 'POST' | 'DELETE',
    url: string,
    payload: Record<string, unknown>,
  ) => {
    statuses[label] = (
      await inject(application, method, url, payload, `${tag}-${label}`)
    ).statusCode;
  };
  await call('enable', 'POST', `${base}/${ruleId}/enable`, { userId, expectedRevision: 0 });
  await call('disable', 'POST', `${base}/${ruleId}/disable`, { userId, expectedRevision: 0 });
  await call('archive', 'DELETE', `${base}/${ruleId}`, { userId, expectedRevision: 0 });
  await call('supersede', 'POST', `${base}/${ruleId}/supersede`, {
    userId,
    expectedRevision: 0,
    definition: productionDefinition('23:45'),
  });
  return statuses;
}

async function readStatuses(
  application: ReturnType<typeof app>,
  base: string,
  userId: string,
  ruleId: string,
  familyId: string,
): Promise<Record<string, number>> {
  return {
    list: (await inject(application, 'GET', `${base}?userId=${userId}`)).statusCode,
    get: (await inject(application, 'GET', `${base}/${ruleId}?userId=${userId}`)).statusCode,
    history: (
      await inject(application, 'GET', `${base}/families/${familyId}/history?userId=${userId}`)
    ).statusCode,
  };
}

test('a MEMBER holding vehicle:manage is denied every administrative operation (OWNER_ROLE gate)', async () => {
  const application = app();
  const vehicleId = id();
  const module = await createModule(vehicleId);
  const base = rulesBase(vehicleId, module._id);
  try {
    // The mock answers exactly like Vehicle: membership permission is never an OWNER_ROLE source.
    const evaluate = (userId: string) =>
      vehicleClient.evaluateModulePermission({
        vehicleId: vehicleId.toHexString(),
        userId,
        permission: 'vehicle:manage',
        channel: 'ONLINE',
        resource: { type: 'VEHICLE' },
      });
    assert.deepEqual(await evaluate(MANAGER_MEMBER), {
      allowed: false,
      reason: 'OWNER_PERMISSION_FORBIDDEN',
    });
    assert.deepEqual(await evaluate(MEMBER), { allowed: false, reason: 'PERMISSION_NOT_GRANTED' });
    assert.equal((await evaluate(OWNER)).allowed, true);
    authorizationLog.length = 0;

    const draft = await httpCreate(application, base, OWNER, '05:00', 'manage-seed-draft');
    const enabled = await httpCreate(application, base, OWNER, '05:30', 'manage-seed-enabled');
    await forceStatus(enabled.ruleId, 'ENABLED');
    const snapshot = await rawRules();
    const receipts = await AutomationIdempotencyRecordModel.countDocuments({});

    for (const target of [draft, enabled]) {
      const statuses = await administrativeStatuses(
        application,
        base,
        MANAGER_MEMBER,
        target.ruleId,
        `manager-${target.ruleId.slice(-6)}`,
      );
      // Draft supersession only needs module:configure, which MANAGER_MEMBER legitimately holds.
      const expectedSupersede = target === draft ? 201 : 403;
      assert.deepEqual(statuses, {
        enable: 403,
        disable: 403,
        archive: 403,
        supersede: expectedSupersede,
      });
    }

    // Every vehicle:manage evaluation of the MEMBER carried the VEHICLE resource and was denied
    // by the OWNER_ROLE gate; no mutation reached the database (only the draft supersession).
    const manage = authorizationLog.filter(
      (entry) => entry.userId === MANAGER_MEMBER && entry.permission === 'vehicle:manage',
    );
    assert.equal(manage.length, 7);
    assert.ok(manage.every((entry) => entry.resourceType === 'VEHICLE'));
    assert.ok(manage.every((entry) => entry.decision === 'OWNER_PERMISSION_FORBIDDEN'));
    const after = await rawRules();
    const untouched = (rule: { _id: Types.ObjectId }) =>
      JSON.stringify(after.find((candidate) => candidate._id.equals(rule._id))) ===
      JSON.stringify(snapshot.find((candidate) => candidate._id.equals(rule._id)));
    assert.equal(
      untouched({ _id: new Types.ObjectId(enabled.ruleId) }),
      true,
      'the ENABLED rule was not changed',
    );
    const draftAfter = after.find((rule) => rule._id.equals(draft.ruleId));
    assert.equal(draftAfter?.status, 'ARCHIVED', 'only the module:configure supersession ran');
    assert.equal(draftAfter?.archiveReason, 'SUPERSEDED');
    assert.equal(after.length, snapshot.length + 1);
    assert.equal(await AutomationIdempotencyRecordModel.countDocuments({}), receipts + 1);

    // The canonical OWNER can do what the MEMBER cannot (same endpoint, same rule).
    const archived = await inject(
      application,
      'DELETE',
      `${base}/${enabled.ruleId}`,
      { userId: OWNER, expectedRevision: 0 },
      'manage-owner-archive',
    );
    assert.equal(archived.statusCode, 200, archived.body);
    assert.equal(archived.json().administrativeStatus, 'ARCHIVED');
  } finally {
    await application.close();
  }
});

test('module:configure alone configures non-enabled rules but cannot read or administer', async () => {
  const application = app();
  const vehicleId = id();
  const module = await createModule(vehicleId);
  const base = rulesBase(vehicleId, module._id);
  try {
    const owned = await httpCreate(application, base, OWNER, '06:00', 'configure-seed');
    const enabled = await httpCreate(application, base, OWNER, '06:30', 'configure-seed-enabled');
    await forceStatus(enabled.ruleId, 'ENABLED');

    // Create and supersede a non-ENABLED rule need only module:configure.
    const created = await httpCreate(
      application,
      base,
      CONFIGURE_ONLY,
      '07:00',
      'configure-create',
    );
    const superseded = await inject(
      application,
      'POST',
      `${base}/${created.ruleId}/supersede`,
      { userId: CONFIGURE_ONLY, expectedRevision: 0, definition: productionDefinition('07:15') },
      'configure-supersede-draft',
    );
    assert.equal(superseded.statusCode, 201, superseded.body);

    // Without module:read every read is forbidden, and so is everything under vehicle:manage.
    assert.deepEqual(
      await readStatuses(application, base, CONFIGURE_ONLY, owned.ruleId, owned.ruleFamilyId),
      { list: 403, get: 403, history: 403 },
    );
    assert.deepEqual(
      await administrativeStatuses(application, base, CONFIGURE_ONLY, enabled.ruleId, 'cfg-en'),
      { enable: 403, disable: 403, archive: 403, supersede: 403 },
    );
    const afterEnabled = await db()
      .collection('automation_rules')
      .findOne({ _id: new Types.ObjectId(enabled.ruleId) });
    assert.equal(afterEnabled?.status, 'ENABLED');
    assert.equal(afterEnabled?.revision, 0);
  } finally {
    await application.close();
  }
});

test('module:actuate alone grants nothing: every read and administrative operation is forbidden', async () => {
  const application = app();
  const vehicleId = id();
  const module = await createModule(vehicleId);
  const base = rulesBase(vehicleId, module._id);
  try {
    const draft = await httpCreate(application, base, OWNER, '08:00', 'actuate-seed');
    const enabled = await httpCreate(application, base, OWNER, '08:30', 'actuate-seed-enabled');
    await forceStatus(enabled.ruleId, 'ENABLED');
    const snapshot = await rawRules();
    const receipts = await AutomationIdempotencyRecordModel.countDocuments({});

    const denied = await inject(
      application,
      'POST',
      base,
      { userId: ACTUATOR_ONLY, definition: productionDefinition('08:45') },
      'actuate-create',
    );
    assert.equal(denied.statusCode, 403, denied.body);
    assert.deepEqual(
      await readStatuses(application, base, ACTUATOR_ONLY, draft.ruleId, draft.ruleFamilyId),
      { list: 403, get: 403, history: 403 },
    );
    for (const target of [draft, enabled]) {
      assert.deepEqual(
        await administrativeStatuses(application, base, ACTUATOR_ONLY, target.ruleId, 'act'),
        { enable: 403, disable: 403, archive: 403, supersede: 403 },
      );
    }
    assert.deepEqual(await rawRules(), snapshot);
    assert.equal(await AutomationIdempotencyRecordModel.countDocuments({}), receipts);
  } finally {
    await application.close();
  }
});

test('inactive membership, unavailable vehicle and cross-vehicle access are denied without side effects', async () => {
  const application = app();
  const vehicleId = id();
  const module = await createModule(vehicleId);
  const sibling = await createModule(vehicleId);
  const otherVehicle = id();
  const otherModule = await createModule(otherVehicle);
  const base = rulesBase(vehicleId, module._id);
  try {
    const rule = await httpCreate(application, base, OWNER, '09:00', 'denial-seed');
    const snapshot = await rawRules();
    const receipts = await AutomationIdempotencyRecordModel.countDocuments({});
    const create = (userId: string, key: string, path = base) =>
      inject(application, 'POST', path, { userId, definition: productionDefinition('09:20') }, key);

    // Suspended membership: forbidden for reads, create and OWNER-class mutations alike.
    assert.equal((await create(SUSPENDED_MEMBER, 'denial-suspended')).statusCode, 403);
    assert.deepEqual(
      await readStatuses(application, base, SUSPENDED_MEMBER, rule.ruleId, rule.ruleFamilyId),
      { list: 403, get: 403, history: 403 },
    );
    assert.deepEqual(
      await administrativeStatuses(application, base, SUSPENDED_MEMBER, rule.ruleId, 'susp'),
      { enable: 403, disable: 403, archive: 403, supersede: 403 },
    );
    // A canonical OWNER of ANOTHER vehicle has no authority here (cross-vehicle membership).
    assert.equal((await create(FOREIGN_OWNER, 'denial-foreign')).statusCode, 403);
    assert.deepEqual(
      await readStatuses(application, base, FOREIGN_OWNER, rule.ruleId, rule.ruleFamilyId),
      { list: 403, get: 403, history: 403 },
    );
    assert.deepEqual(
      await administrativeStatuses(application, base, FOREIGN_OWNER, rule.ruleId, 'foreign'),
      { enable: 403, disable: 403, archive: 403, supersede: 403 },
    );

    // Unavailable / inconsistent vehicle is NOT_FOUND for every operation, even for the OWNER.
    unavailableVehicles.add(vehicleId.toHexString());
    assert.equal((await create(OWNER, 'denial-unavailable')).statusCode, 404);
    assert.deepEqual(await readStatuses(application, base, OWNER, rule.ruleId, rule.ruleFamilyId), {
      list: 404,
      get: 404,
      history: 404,
    });
    assert.deepEqual(
      await administrativeStatuses(application, base, OWNER, rule.ruleId, 'unavail'),
      { enable: 404, disable: 404, archive: 404, supersede: 404 },
    );
    unavailableVehicles.clear();

    // Path scoping: a module of another vehicle, or a rule of another module, never resolves.
    assert.equal(
      (await create(OWNER, 'denial-cross-path', rulesBase(otherVehicle, module._id))).statusCode,
      404,
    );
    assert.equal(
      (await create(OWNER, 'denial-cross-path-2', rulesBase(vehicleId, otherModule._id)))
        .statusCode,
      404,
    );
    const siblingBase = rulesBase(vehicleId, sibling._id);
    assert.equal(
      (await inject(application, 'GET', `${siblingBase}/${rule.ruleId}?userId=${OWNER}`))
        .statusCode,
      404,
      'a rule is not readable through another module of the same vehicle',
    );
    assert.equal(
      (
        await inject(
          application,
          'DELETE',
          `${siblingBase}/${rule.ruleId}`,
          { userId: OWNER, expectedRevision: 0 },
          'denial-cross-module-archive',
        )
      ).statusCode,
      404,
    );

    assert.deepEqual(await rawRules(), snapshot, 'no denial changed a rule');
    assert.equal(await AutomationIdempotencyRecordModel.countDocuments({}), receipts);
    assert.equal((await rawModule(module._id))?.revision, 1, 'only the seed creation touched it');
  } finally {
    await application.close();
  }
});

test('an archived version stays readable with a current module:read and unreadable once it is lost', async () => {
  const application = app();
  const vehicleId = id();
  const module = await createModule(vehicleId);
  const base = rulesBase(vehicleId, module._id);
  try {
    const first = await httpCreate(application, base, OWNER, '10:00', 'archived-read-1');
    const superseded = await inject(
      application,
      'POST',
      `${base}/${first.ruleId}/supersede`,
      { userId: OWNER, expectedRevision: 0, definition: productionDefinition('10:30') },
      'archived-read-2',
    );
    assert.equal(superseded.statusCode, 201, superseded.body);

    const archived = await inject(application, 'GET', `${base}/${first.ruleId}?userId=${MEMBER}`);
    assert.equal(archived.statusCode, 200, archived.body);
    assert.equal(archived.json().administrativeStatus, 'ARCHIVED');
    assert.equal(archived.json().archiveReason, 'SUPERSEDED');
    const defaultList = await inject(application, 'GET', `${base}?userId=${MEMBER}`);
    assert.deepEqual(
      defaultList.json<{ rules: RuleView[] }>().rules.map((rule) => rule.definitionVersion),
      [2],
    );
    const withArchived = await inject(
      application,
      'GET',
      `${base}?userId=${MEMBER}&includeArchived=true`,
    );
    assert.equal(withArchived.json<{ rules: RuleView[] }>().rules.length, 2);
    const history = await inject(
      application,
      'GET',
      `${base}/families/${first.ruleFamilyId}/history?userId=${MEMBER}`,
    );
    assert.deepEqual(
      history.json<{ rules: RuleView[] }>().rules.map((rule) => rule.definitionVersion),
      [2, 1],
    );

    memberships.get(MEMBER)?.permissions.delete('module:read');
    assert.deepEqual(
      await readStatuses(application, base, MEMBER, first.ruleId, first.ruleFamilyId),
      { list: 403, get: 403, history: 403 },
    );
  } finally {
    await application.close();
  }
});

test('supersede of an ENABLED rule re-evaluates vehicle:manage before and after a replay', async () => {
  const application = app();
  const vehicleId = id();
  const module = await createModule(vehicleId);
  const base = rulesBase(vehicleId, module._id);
  const body = {
    userId: SECOND_OWNER,
    expectedRevision: 0,
    definition: productionDefinition('11:10'),
  };
  try {
    const target = await httpCreate(application, base, OWNER, '11:00', 'enabled-supersede-seed');
    await forceStatus(target.ruleId, 'ENABLED');
    const url = `${base}/${target.ruleId}/supersede`;

    assert.equal(
      (await inject(application, 'POST', url, { ...body, userId: MEMBER }, 'enabled-supersede-1'))
        .statusCode,
      403,
      'a MEMBER cannot supersede an ENABLED rule',
    );
    assert.equal(
      (
        await inject(
          application,
          'POST',
          url,
          { ...body, userId: MANAGER_MEMBER },
          'enabled-supersede-2',
        )
      ).statusCode,
      403,
      'vehicle:manage in the membership is not enough',
    );
    assert.equal(await AutomationRuleModel.countDocuments({}), 1);

    const accepted = await inject(application, 'POST', url, body, 'enabled-supersede-3');
    assert.equal(accepted.statusCode, 201, accepted.body);
    const replay = await inject(application, 'POST', url, body, 'enabled-supersede-3');
    assert.equal(replay.statusCode, 200, replay.body);
    assert.equal(replay.json().ruleId, accepted.json().ruleId);
    assert.equal(await AutomationRuleModel.countDocuments({}), 2);

    memberships.get(SECOND_OWNER)!.status = 'SUSPENDED';
    const lost = await inject(application, 'POST', url, body, 'enabled-supersede-3');
    assert.equal(lost.statusCode, 404, 'authorization is lost before the replay is served');
    assert.equal(lost.json().error, 'NOT_FOUND');
    assert.equal(await AutomationRuleModel.countDocuments({}), 2);
  } finally {
    await application.close();
  }
});

test('replays: create after supersede/archive, A->B after B->C, key conflicts and monotonic versions', async () => {
  const application = app();
  const vehicleId = id();
  const module = await createModule(vehicleId);
  const base = rulesBase(vehicleId, module._id);
  const createBody = { userId: OWNER, definition: productionDefinition('12:00') };
  const toB = {
    userId: OWNER,
    expectedRevision: 0,
    definition: productionDefinition('12:10'),
  };
  const toC = {
    userId: OWNER,
    expectedRevision: 0,
    definition: productionDefinition('12:20'),
  };
  try {
    const a = await inject(application, 'POST', base, createBody, 'replay-create');
    assert.equal(a.statusCode, 201, a.body);
    const b = await inject(
      application,
      'POST',
      `${base}/${a.json().ruleId}/supersede`,
      toB,
      'replay-a-to-b',
    );
    assert.equal(b.statusCode, 201, b.body);
    const c = await inject(
      application,
      'POST',
      `${base}/${b.json().ruleId}/supersede`,
      toC,
      'replay-b-to-c',
    );
    assert.equal(c.statusCode, 201, c.body);
    assert.deepEqual(
      [a, b, c].map((response) => response.json().definitionVersion),
      [1, 2, 3],
    );
    const familyId = a.json().ruleFamilyId;
    assert.equal(b.json().ruleFamilyId, familyId);
    assert.equal(c.json().ruleFamilyId, familyId);
    assert.equal(
      await AutomationRuleModel.countDocuments({
        ruleFamilyId: familyId,
        status: { $in: ['DRAFT', 'ENABLED', 'DISABLED'] },
      }),
      1,
      'one current rule per family',
    );
    const snapshot = await rawRules();
    const receipts = await AutomationIdempotencyRecordModel.countDocuments({});

    // Replay create after the rule was superseded: original receipt, nothing new is created.
    const createReplay = await inject(application, 'POST', base, createBody, 'replay-create');
    assert.equal(createReplay.statusCode, 200, createReplay.body);
    assert.equal(createReplay.json().ruleId, a.json().ruleId);
    // Replay A->B after B->C: still B, and B stays archived.
    const supersedeReplay = await inject(
      application,
      'POST',
      `${base}/${a.json().ruleId}/supersede`,
      toB,
      'replay-a-to-b',
    );
    assert.equal(supersedeReplay.statusCode, 200, supersedeReplay.body);
    assert.equal(supersedeReplay.json().ruleId, b.json().ruleId);
    assert.deepEqual(await rawRules(), snapshot);

    // Archive C, then replay the create once more: still the original receipt.
    const archiveC = await inject(
      application,
      'DELETE',
      `${base}/${c.json().ruleId}`,
      { userId: OWNER, expectedRevision: 0 },
      'replay-archive-c',
    );
    assert.equal(archiveC.statusCode, 200, archiveC.body);
    const archiveSnapshot = await rawRules();
    const afterArchive = await inject(application, 'POST', base, createBody, 'replay-create');
    assert.equal(afterArchive.statusCode, 200, afterArchive.body);
    assert.equal(afterArchive.json().ruleId, a.json().ruleId);
    const archiveReplay = await inject(
      application,
      'DELETE',
      `${base}/${c.json().ruleId}`,
      { userId: OWNER, expectedRevision: 0 },
      'replay-archive-c',
    );
    assert.equal(archiveReplay.statusCode, 200, archiveReplay.body);
    assert.deepEqual(await rawRules(), archiveSnapshot);
    assert.equal(await AutomationIdempotencyRecordModel.countDocuments({}), receipts + 1);

    // Same key, different request or different operation: never a silent replay.
    const differentBody = await inject(
      application,
      'POST',
      `${base}/${a.json().ruleId}/supersede`,
      { ...toB, definition: productionDefinition('12:11') },
      'replay-a-to-b',
    );
    assert.equal(differentBody.statusCode, 409);
    assert.equal(differentBody.json().error, 'IDEMPOTENCY_CONFLICT');
    const differentOperation = await inject(
      application,
      'DELETE',
      `${base}/${c.json().ruleId}`,
      { userId: OWNER, expectedRevision: 0 },
      'replay-create',
    );
    assert.equal(differentOperation.statusCode, 409);
    assert.equal(differentOperation.json().error, 'IDEMPOTENCY_CONFLICT');
    assert.deepEqual(await rawRules(), archiveSnapshot);
  } finally {
    await application.close();
  }
});

test('NO_CHANGE supersession writes nothing, and a rejected supersession leaves the family intact', async () => {
  const application = app();
  const vehicleId = id();
  const module = await createModule(vehicleId);
  const base = rulesBase(vehicleId, module._id);
  try {
    const rule = await httpCreate(application, base, OWNER, '13:00', 'nochange-seed');
    const before = await rawRules();
    const barrier = await barrierOf(vehicleId);
    const moduleBefore = await rawModule(module._id);
    const noChange = await inject(
      application,
      'POST',
      `${base}/${rule.ruleId}/supersede`,
      { userId: OWNER, expectedRevision: 0, definition: productionDefinition('13:00') },
      'nochange-1',
    );
    assert.equal(noChange.statusCode, 201, noChange.body);
    assert.equal(noChange.json().ruleId, rule.ruleId, 'the predecessor is returned unchanged');
    assert.deepEqual(await rawRules(), before);
    assert.deepEqual(await barrierOf(vehicleId), barrier, 'NO_CHANGE never touches the barrier');
    assert.deepEqual(await rawModule(module._id), moduleBefore);

    const stale = await inject(
      application,
      'POST',
      `${base}/${rule.ruleId}/supersede`,
      { userId: OWNER, expectedRevision: 7, definition: productionDefinition('13:10') },
      'nochange-stale',
    );
    assert.equal(stale.statusCode, 409);
    assert.equal(stale.json().error, 'REVISION_CONFLICT');
    assert.deepEqual(await rawRules(), before);
    assert.deepEqual(await barrierOf(vehicleId), barrier);
  } finally {
    await application.close();
  }
});

test('LIMIT_EXCEEDED is HTTP 400 for module and vehicle ceilings and changes nothing', async () => {
  const application = app();
  const vehicleId = id();
  const module = await createModule(vehicleId);
  const base = rulesBase(vehicleId, module._id);
  try {
    await insertRawOpenRules(vehicleId, module._id, MAX_OPEN_RULES_PER_MODULE, 'http-module');
    const moduleBefore = await rawModule(module._id);
    const rejected = await inject(
      application,
      'POST',
      base,
      { userId: OWNER, definition: productionDefinition('14:00') },
      'limit-module',
    );
    assert.equal(rejected.statusCode, 400, rejected.body);
    assert.equal(rejected.json().error, 'LIMIT_EXCEEDED');
    assert.equal(await AutomationRuleModel.countDocuments({}), MAX_OPEN_RULES_PER_MODULE);
    assert.deepEqual(await rawModule(module._id), moduleBefore, 'rolled back with the 400');
    assert.equal(await barrierOf(vehicleId), null, 'the aborted barrier increment is rolled back');
    assert.equal(await AutomationIdempotencyRecordModel.countDocuments({}), 0);

    // Vehicle ceiling: five full modules (5 x 20 = 100); a sixth module has room locally only.
    const others = await Promise.all([0, 1, 2, 3].map(() => createModule(vehicleId)));
    for (const [index, other] of others.entries()) {
      await insertRawOpenRules(
        vehicleId,
        other._id,
        MAX_OPEN_RULES_PER_MODULE,
        `http-vehicle-${index}`,
      );
    }
    const sixth = await createModule(vehicleId);
    const vehicleLimit = await inject(
      application,
      'POST',
      rulesBase(vehicleId, sixth._id),
      { userId: OWNER, definition: productionDefinition('14:30') },
      'limit-vehicle',
    );
    assert.equal(vehicleLimit.statusCode, 400, vehicleLimit.body);
    assert.equal(vehicleLimit.json().error, 'LIMIT_EXCEEDED');
    assert.equal(
      await AutomationRuleModel.countDocuments({ vehicleId }),
      MAX_OPEN_RULES_PER_VEHICLE,
    );
  } finally {
    await application.close();
  }
});

test('receipt failure rolls back the rule mutation: create, supersede, disable and archive are atomic', async () => {
  const application = app();
  const vehicleId = id();
  const module = await createModule(vehicleId);
  const base = rulesBase(vehicleId, module._id);
  try {
    const seed = await httpCreate(application, base, OWNER, '15:00', 'receipt-seed');
    const rulesBefore = await rawRules();
    const moduleBefore = await rawModule(module._id);
    const barrierBefore = await barrierOf(vehicleId);
    const receiptsBefore = await AutomationIdempotencyRecordModel.countDocuments({});

    const restore = patchStatic(AutomationIdempotencyRecordModel, 'create', async () => {
      throw new Error('simulated receipt failure');
    });
    try {
      const attempts: Array<['POST' | 'DELETE', string, Record<string, unknown>]> = [
        ['POST', base, { userId: OWNER, definition: productionDefinition('15:10') }],
        [
          'POST',
          `${base}/${seed.ruleId}/supersede`,
          { userId: OWNER, expectedRevision: 0, definition: productionDefinition('15:20') },
        ],
        ['POST', `${base}/${seed.ruleId}/disable`, { userId: OWNER, expectedRevision: 0 }],
        ['DELETE', `${base}/${seed.ruleId}`, { userId: OWNER, expectedRevision: 0 }],
      ];
      for (const [index, [method, url, payload]] of attempts.entries()) {
        const failed = await inject(application, method, url, payload, `receipt-failure-${index}`);
        assert.equal(failed.statusCode, 503, `${method} ${url}: ${failed.body}`);
        assert.deepEqual(await rawRules(), rulesBefore, `operation ${index} left no rule change`);
        assert.deepEqual(await rawModule(module._id), moduleBefore);
        assert.deepEqual(await barrierOf(vehicleId), barrierBefore);
        assert.equal(await AutomationIdempotencyRecordModel.countDocuments({}), receiptsBefore);
      }
    } finally {
      restore();
    }

    // The same keys now succeed exactly once: nothing was half-applied.
    const created = await inject(
      application,
      'POST',
      base,
      { userId: OWNER, definition: productionDefinition('15:10') },
      'receipt-failure-0',
    );
    assert.equal(created.statusCode, 201, created.body);
    assert.equal(await AutomationRuleModel.countDocuments({}), 2);
  } finally {
    await application.close();
  }
});

test('immutable rule fields are protected on every ODM write path', async () => {
  const vehicleId = id();
  const module = await createModule(vehicleId);
  const predecessor = await createTestRule(vehicleId, module._id, testDefinition('immutable-a'));
  const superseded = await supersedeAutomationRule({
    ruleId: predecessor._id,
    expectedRevision: 0,
    definition: testDefinition('immutable-b'),
    actorUserId: id(),
    catalog: TEST_RULE_CATALOG,
  });
  assert.equal(superseded.outcome, 'SUPERSEDED');
  if (superseded.outcome !== 'SUPERSEDED') throw new Error('Expected supersession');
  const target = superseded.successor;
  const before = await db().collection('automation_rules').findOne({ _id: target._id });

  const replacements: Record<string, unknown> = {
    ruleFamilyId: id(),
    definitionVersion: 99,
    definition: {
      kind: 'NOTIFY_ON_STATE',
      schemaVersion: 1,
      spec: { state: 'OPEN', channel: 'PUSH' },
    },
    'definition.spec': { state: 'OPEN', channel: 'PUSH' },
    definitionHash: `sha256:${'2'.repeat(64)}`,
    vehicleId: id(),
    moduleId: id(),
    supersedesRuleId: id(),
    createdByUserId: id(),
  };
  for (const [path, value] of Object.entries(replacements)) {
    for (const attempt of [
      () =>
        AutomationRuleModel.updateOne(
          { _id: target._id, revision: target.revision },
          { $set: { [path]: value }, $inc: { revision: 1 } },
        ),
      () =>
        AutomationRuleModel.findOneAndUpdate(
          { _id: target._id, revision: target.revision },
          { $set: { [path]: value }, $inc: { revision: 1 } },
        ),
      // Immutable path smuggled in next to a legitimate archive transition.
      () =>
        AutomationRuleModel.updateOne(
          { _id: target._id, revision: target.revision },
          {
            $set: {
              status: 'ARCHIVED',
              archivedAt: new Date(),
              archivedByUserId: id(),
              archiveReason: 'ADMINISTRATIVE',
              [path]: value,
            },
            $inc: { revision: 1 },
          },
        ),
    ]) {
      await assert.rejects(attempt(), AutomationWriteProtectionError, path);
    }
  }
  // Document-level edits: immutable paths are ignored, any other change is refused.
  const document = await AutomationRuleModel.findById(target._id).orFail();
  document.set('vehicleId', id());
  document.set('definitionVersion', 99);
  document.set('supersedesRuleId', id());
  await document.save();
  const reloaded = await AutomationRuleModel.findById(target._id).orFail();
  reloaded.status = 'ENABLED';
  await assert.rejects(reloaded.save(), AutomationWriteProtectionError);
  assert.deepEqual(await db().collection('automation_rules').findOne({ _id: target._id }), before);
});

test('rule enablement is closed outside NODE_ENV=test and for the production catalog', async () => {
  const vehicleId = id();
  const module = await createModule(vehicleId);
  const rule = await createTestRule(vehicleId, module._id, testDefinition('enable-gate'));
  const production = await createDraftAutomationRule({
    vehicleId,
    moduleId: module._id,
    definition: productionDefinition('16:00'),
    actorUserId: id(),
  });
  const previous = process.env.NODE_ENV;
  try {
    for (const environment of ['production', 'development', undefined]) {
      if (environment === undefined) delete process.env.NODE_ENV;
      else process.env.NODE_ENV = environment;
      await assert.rejects(
        enableAutomationRule({ ruleId: rule._id, expectedRevision: 0, catalog: TEST_RULE_CATALOG }),
        code('EXECUTION_UNAVAILABLE'),
        String(environment),
      );
    }
    process.env.NODE_ENV = 'test';
    await assert.rejects(
      enableAutomationRule({ ruleId: production._id, expectedRevision: 0 }),
      code('EXECUTION_UNAVAILABLE'),
      'the production catalog never executes, even under NODE_ENV=test',
    );
  } finally {
    if (previous === undefined) delete process.env.NODE_ENV;
    else process.env.NODE_ENV = previous;
  }
  for (const stored of await rawRules()) assert.notEqual(stored.status, 'ENABLED');
});

// -- Concurrency barriers ---------------------------------------------------------------------

test('19 open rules + 2 concurrent creates on one module: exactly one reaches 20', async () => {
  for (let round = 0; round < 5; round += 1) {
    const vehicleId = id();
    const module = await createModule(vehicleId);
    await insertRawOpenRules(
      vehicleId,
      module._id,
      MAX_OPEN_RULES_PER_MODULE - 1,
      `nineteen-${round}`,
    );
    const outcomes = await Promise.allSettled(
      [0, 1].map((index) =>
        createTestRule(vehicleId, module._id, testDefinition(`nineteen-race-${round}-${index}`)),
      ),
    );
    assert.equal(
      outcomes.filter((outcome) => outcome.status === 'fulfilled').length,
      1,
      `round ${round}`,
    );
    const failure = outcomes.find((outcome) => outcome.status === 'rejected');
    assert.ok(failure && code('LIMIT_EXCEEDED')(failure.reason), String(failure));
    assert.equal(await AutomationRuleModel.countDocuments({ moduleId: module._id }), 20);
    assert.equal((await rawModule(module._id))?.revision, 1, 'the loser never committed its CAS');
    assert.equal((await barrierOf(vehicleId))?.revision, 1, 'nor its barrier increment');
  }
});

test('the first barrier is created safely by concurrent creates and the collection is recreated lazily', async () => {
  const barriers = db().collection<{ _id: string; revision: number }>(
    AUTOMATION_CONCURRENCY_BARRIER_COLLECTION,
  );
  // Variant 1: collection present, vehicle document absent (the normal first-use case).
  const vehicleId = id();
  const modules = await Promise.all([0, 1, 2, 3].map(() => createModule(vehicleId)));
  assert.equal(await barrierOf(vehicleId), null);
  const first = await Promise.allSettled(
    modules.map((module, index) =>
      createTestRule(vehicleId, module._id, testDefinition(`first-barrier-${index}`)),
    ),
  );
  assert.deepEqual(
    first.map((outcome) => outcome.status),
    ['fulfilled', 'fulfilled', 'fulfilled', 'fulfilled'],
    JSON.stringify(first.filter((outcome) => outcome.status === 'rejected')),
  );
  assert.equal(await barriers.countDocuments({ _id: vehicleOpenRulesBarrierId(vehicleId) }), 1);
  assert.equal((await barrierOf(vehicleId))?.revision, 4);
  assert.deepEqual(Object.keys((await barrierOf(vehicleId)) ?? {}).sort(), ['_id', 'revision']);

  // Variant 2: the whole infrastructure collection is gone (never initialized / dropped).
  await barriers.drop();
  await assertAutomationDatabaseReady(); // infrastructure, not a readiness prerequisite
  const otherVehicle = id();
  const otherModules = await Promise.all([0, 1, 2].map(() => createModule(otherVehicle)));
  const second = await Promise.allSettled(
    otherModules.map((module, index) =>
      createTestRule(otherVehicle, module._id, testDefinition(`first-collection-${index}`)),
    ),
  );
  assert.deepEqual(
    second.map((outcome) => outcome.status),
    ['fulfilled', 'fulfilled', 'fulfilled'],
    JSON.stringify(second.filter((outcome) => outcome.status === 'rejected')),
  );
  assert.equal((await barrierOf(otherVehicle))?.revision, 3);

  // The collection never carries a secondary index or a TTL, however it was created.
  const indexes = await barriers.indexes();
  assert.deepEqual(
    indexes.map((index) => index.name),
    ['_id_'],
  );
  assert.ok(indexes.every((index) => index.expireAfterSeconds === undefined));

  // Migration/bootstrap creation is idempotent over an existing and over a missing collection.
  // (Raw filler rules from other tests are not a coherent legacy graph; start from a clean slate.)
  await db().collection('automation_rules').deleteMany({});
  await applyAutomationRuleMigration(db());
  await barriers.drop();
  await applyAutomationRuleMigration(db());
  assert.equal(
    await db().listCollections({ name: AUTOMATION_CONCURRENCY_BARRIER_COLLECTION }).hasNext(),
    true,
  );
  await assertAutomationDatabaseReady();
});

test('supersession at the module ceiling is length-neutral and a concurrent create is still refused', async () => {
  const vehicleId = id();
  const module = await createModule(vehicleId);
  await insertRawOpenRules(vehicleId, module._id, MAX_OPEN_RULES_PER_MODULE, 'ceiling');
  const predecessors = await AutomationRuleModel.find({ moduleId: module._id }).limit(5).lean();
  assert.equal(predecessors.length, 5);
  const [supersessions, creation] = await Promise.all([
    Promise.allSettled(
      predecessors.map((rule, index) =>
        supersedeAutomationRule({
          ruleId: rule._id,
          expectedRevision: rule.revision,
          definition: testDefinition(`ceiling-successor-${index}`),
          actorUserId: id(),
          catalog: TEST_RULE_CATALOG,
        }),
      ),
    ),
    Promise.allSettled([createTestRule(vehicleId, module._id, testDefinition('ceiling-create'))]),
  ]);
  assert.deepEqual(
    supersessions.map((outcome) => outcome.status),
    Array(5).fill('fulfilled'),
    JSON.stringify(supersessions.filter((outcome) => outcome.status === 'rejected')),
  );
  assert.equal(creation[0].status, 'rejected');
  assert.ok(creation[0].status === 'rejected' && code('LIMIT_EXCEEDED')(creation[0].reason));
  const open: { status: { $in: Array<'DRAFT' | 'ENABLED' | 'DISABLED'> } } = {
    status: { $in: ['DRAFT', 'ENABLED', 'DISABLED'] },
  };
  assert.equal(await AutomationRuleModel.countDocuments({ moduleId: module._id, ...open }), 20);
  assert.equal(await AutomationRuleModel.countDocuments({ moduleId: module._id }), 25);
  assert.equal(
    await AutomationRuleModel.countDocuments({
      moduleId: module._id,
      status: 'ARCHIVED',
      archiveReason: 'SUPERSEDED',
    }),
    5,
  );
  assert.equal(
    (await barrierOf(vehicleId))?.revision,
    5,
    'one increment per committed supersession',
  );
  assert.equal((await rawModule(module._id))?.revision, 5);
});

test('archiving frees a slot at both ceilings and archived rules never consume one', async () => {
  const vehicleId = id();
  const module = await createModule(vehicleId);
  await insertRawOpenRules(vehicleId, module._id, MAX_OPEN_RULES_PER_MODULE, 'archive-slot');
  await assert.rejects(
    createTestRule(vehicleId, module._id, testDefinition('slot-overflow')),
    code('LIMIT_EXCEEDED'),
  );
  const [first, second] = await AutomationRuleModel.find({ moduleId: module._id }).limit(2).lean();
  assert.ok(first && second);
  await archiveAutomationRule({ ruleId: first._id, expectedRevision: 0, actorUserId: id() });
  const freed = await createTestRule(vehicleId, module._id, testDefinition('slot-reuse'));
  assert.equal(freed.status, 'DRAFT');
  const open: { status: { $in: Array<'DRAFT' | 'ENABLED' | 'DISABLED'> } } = {
    status: { $in: ['DRAFT', 'ENABLED', 'DISABLED'] },
  };
  assert.equal(await AutomationRuleModel.countDocuments({ moduleId: module._id, ...open }), 20);
  assert.equal(await AutomationRuleModel.countDocuments({ moduleId: module._id }), 21);
  await assert.rejects(
    createTestRule(vehicleId, module._id, testDefinition('slot-overflow-2')),
    code('LIMIT_EXCEEDED'),
  );
  // An archived definition is reusable once a slot exists (uniqueness only covers open rules).
  await archiveAutomationRule({ ruleId: second._id, expectedRevision: 0, actorUserId: id() });
  const reused = await createTestRule(vehicleId, module._id, second.definition as never);
  assert.equal(reused.definitionHash, second.definitionHash);

  // Vehicle ceiling: 5 x 20 open rules; archiving one rule of another module frees exactly one slot.
  const vehicle = id();
  const modules = await Promise.all([0, 1, 2, 3, 4].map(() => createModule(vehicle)));
  for (const [index, current] of modules.entries()) {
    await insertRawOpenRules(
      vehicle,
      current._id,
      MAX_OPEN_RULES_PER_MODULE,
      `archive-vehicle-${index}`,
    );
  }
  const extra = await createModule(vehicle);
  await assert.rejects(
    createTestRule(vehicle, extra._id, testDefinition('vehicle-slot-overflow')),
    code('LIMIT_EXCEEDED'),
  );
  const victim = await AutomationRuleModel.findOne({ moduleId: modules[0]!._id }).lean().orFail();
  await archiveAutomationRule({ ruleId: victim._id, expectedRevision: 0, actorUserId: id() });
  await createTestRule(vehicle, extra._id, testDefinition('vehicle-slot-reuse'));
  assert.equal(
    await AutomationRuleModel.countDocuments({ vehicleId: vehicle, ...open }),
    MAX_OPEN_RULES_PER_VEHICLE,
  );
});

test('module retirement races supersession: exactly one wins and the outcome is consistent', async () => {
  for (let round = 0; round < 5; round += 1) {
    const vehicleId = id();
    const module = await createModule(vehicleId);
    const rule = await createTestRule(
      vehicleId,
      module._id,
      testDefinition(`retire-race-${round}`),
    );
    await enableForTest(rule._id, 0);
    const actor = id();
    const [retire, supersede] = await Promise.allSettled([
      retireVehicleModule({
        moduleId: module._id,
        expectedRevision: 1,
        actorUserId: actor,
        reason: 'ADMINISTRATIVE',
      }),
      supersedeAutomationRule({
        ruleId: rule._id,
        expectedRevision: 1,
        definition: testDefinition(`retire-race-successor-${round}`),
        actorUserId: actor,
        catalog: TEST_RULE_CATALOG,
      }),
    ]);
    assert.equal(
      [retire, supersede].filter((outcome) => outcome.status === 'fulfilled').length,
      1,
      `round ${round}: ${JSON.stringify([retire.status, supersede.status])}`,
    );
    const finalModule = await rawModule(module._id);
    const stored = await db()
      .collection('automation_rules')
      .find({ vehicleId })
      .sort({ _id: 1 })
      .toArray();
    const open = stored.filter((candidate) => candidate.status !== 'ARCHIVED');
    if (retire.status === 'fulfilled') {
      assert.equal(finalModule?.status, 'RETIRED');
      assert.equal(open.length, 0, 'no open rule survives a retired module');
      assert.equal(stored.length, 1, 'no successor was created');
      assert.equal(stored[0]?.archiveReason, 'MODULE_RETIRED');
      assert.ok(
        supersede.status === 'rejected' &&
          (code('RULE_ARCHIVED')(supersede.reason) ||
            code('MODULE_RETIRED')(supersede.reason) ||
            code('REVISION_CONFLICT')(supersede.reason)),
        String(supersede.status === 'rejected' && supersede.reason),
      );
    } else {
      assert.notEqual(finalModule?.status, 'RETIRED');
      assert.equal(stored.length, 2);
      assert.equal(open.length, 1);
      assert.equal(
        stored.find((candidate) => candidate.status === 'ARCHIVED')?.archiveReason,
        'SUPERSEDED',
      );
      assert.ok(retire.status === 'rejected' && code('REVISION_CONFLICT')(retire.reason));
    }
  }
});

test('retirement archives ENABLED and DISABLED rules in the same transaction or not at all', async () => {
  const vehicleId = id();
  const module = await createModule(vehicleId);
  const enabled = await createTestRule(vehicleId, module._id, testDefinition('retire-enabled'));
  const disabled = await createTestRule(vehicleId, module._id, testDefinition('retire-disabled'));
  const draft = await createTestRule(vehicleId, module._id, testDefinition('retire-draft'));
  await enableForTest(enabled._id, 0);
  await disableAutomationRule({ ruleId: disabled._id, expectedRevision: 0 });
  const rulesBefore = await rawRules();
  const moduleBefore = await rawModule(module._id);
  const barrierBefore = await barrierOf(vehicleId);

  const original = AutomationRuleModel.updateOne;
  let archived = 0;
  const restore = patchStatic(AutomationRuleModel, 'updateOne', async (...args: unknown[]) => {
    const result = await Reflect.apply(original, AutomationRuleModel, args);
    archived += 1;
    if (archived === 2) throw new Error('simulated failure after two archives');
    return result;
  });
  try {
    await assert.rejects(
      retireVehicleModule({
        moduleId: module._id,
        expectedRevision: 3,
        actorUserId: id(),
        reason: 'ADMINISTRATIVE',
      }),
      /simulated failure after two archives/,
    );
  } finally {
    restore();
  }
  assert.ok(archived >= 2, 'the archive loop ran before the failure');
  assert.deepEqual(await rawRules(), rulesBefore, 'ENABLED rule is still ENABLED');
  assert.deepEqual(await rawModule(module._id), moduleBefore);
  assert.deepEqual(await barrierOf(vehicleId), barrierBefore, 'retirement never uses the barrier');

  const actor = id();
  const now = new Date('2026-12-01T12:00:00.000Z');
  const { archivedRuleIds } = await retireVehicleModule({
    moduleId: module._id,
    expectedRevision: 3,
    actorUserId: actor,
    reason: 'ADMINISTRATIVE',
    now,
  });
  assert.deepEqual(
    archivedRuleIds.map(String).sort(),
    [enabled._id, disabled._id, draft._id].map(String).sort(),
  );
  for (const stored of await rawRules()) {
    assert.equal(stored.status, 'ARCHIVED');
    assert.equal(stored.archiveReason, 'MODULE_RETIRED');
    assert.equal(stored.archivedAt.getTime(), now.getTime());
    assert.ok(stored.archivedByUserId.equals(actor));
  }
  assert.deepEqual(await barrierOf(vehicleId), barrierBefore);
});

test('a failure after both barriers and the insert rolls back module, barrier and rule', async () => {
  const vehicleId = id();
  const module = await createModule(vehicleId);
  const seed = await createTestRule(vehicleId, module._id, testDefinition('rollback-seed'));
  const freshVehicle = id();
  const freshModule = await createModule(freshVehicle);
  const snapshot = async () => ({
    rules: await rawRules(),
    module: await rawModule(module._id),
    freshModule: await rawModule(freshModule._id),
    barrier: await barrierOf(vehicleId),
    freshBarrier: await barrierOf(freshVehicle),
  });
  const before = await snapshot();
  assert.equal(before.barrier?.revision, 1);
  assert.equal(before.module?.revision, 1);
  assert.equal(before.freshBarrier, null);

  const originalSave = AutomationRuleModel.prototype.save;
  let inserted = 0;
  const restore = patchStatic(
    AutomationRuleModel.prototype,
    'save',
    async function (this: unknown, ...args: never[]) {
      await Reflect.apply(originalSave, this, args);
      inserted += 1;
      throw new Error('simulated failure after insert');
    },
  );
  try {
    await assert.rejects(
      createTestRule(vehicleId, module._id, testDefinition('rollback-create')),
      /simulated failure after insert/,
    );
    await assert.rejects(
      supersedeAutomationRule({
        ruleId: seed._id,
        expectedRevision: 0,
        definition: testDefinition('rollback-successor'),
        actorUserId: id(),
        catalog: TEST_RULE_CATALOG,
      }),
      /simulated failure after insert/,
    );
    // First-ever barrier for this vehicle: the aborted upsert must not leave a document behind.
    await assert.rejects(
      createTestRule(freshVehicle, freshModule._id, testDefinition('rollback-fresh')),
      /simulated failure after insert/,
    );
  } finally {
    restore();
  }
  assert.equal(inserted, 3, 'every attempt reached the insert, after both barriers');
  assert.deepEqual(await snapshot(), before);
  assert.equal(await AutomationRuleModel.countDocuments({ moduleId: module._id }), 1);

  // After the failures the paths still work and count each success exactly once.
  await createTestRule(vehicleId, module._id, testDefinition('rollback-recovered'));
  assert.equal((await barrierOf(vehicleId))?.revision, 2);
  assert.equal((await rawModule(module._id))?.revision, 2);
});

test('a transient retry re-reads a fresh snapshot and never double-counts the barrier', async () => {
  const transient = () => {
    const error = new mongoose.mongo.MongoError('simulated write conflict');
    error.addErrorLabel('TransientTransactionError');
    return error;
  };
  const barrierModel = AutomationConcurrencyBarrierModel;
  const original = barrierModel.updateOne;

  // Scenario 1: the retry succeeds; the aborted attempt's $inc is rolled back.
  const vehicleId = id();
  const module = await createModule(vehicleId);
  await createTestRule(vehicleId, module._id, testDefinition('retry-seed'));
  let attempts = 0;
  let restore = patchStatic(barrierModel, 'updateOne', async (...args: unknown[]) => {
    attempts += 1;
    const result = await Reflect.apply(original, barrierModel, args);
    if (attempts === 1) throw transient();
    return result;
  });
  try {
    await createTestRule(vehicleId, module._id, testDefinition('retry-success'));
  } finally {
    restore();
  }
  assert.equal(attempts, 2);
  assert.equal((await barrierOf(vehicleId))?.revision, 2, 'seed + one retried create');
  assert.equal((await rawModule(module._id))?.revision, 2);
  assert.equal(await AutomationRuleModel.countDocuments({ moduleId: module._id }), 2);

  // Scenario 2: a competitor commits during the first attempt; the retry must see its rule.
  const racedVehicle = id();
  const racedModule = await createModule(racedVehicle);
  await insertRawOpenRules(
    racedVehicle,
    racedModule._id,
    MAX_OPEN_RULES_PER_MODULE - 1,
    'retry-fill',
  );
  const racedBefore = await rawModule(racedModule._id);
  attempts = 0;
  restore = patchStatic(barrierModel, 'updateOne', async (...args: unknown[]) => {
    attempts += 1;
    const result = await Reflect.apply(original, barrierModel, args);
    if (attempts === 1) {
      await insertRawOpenRules(racedVehicle, racedModule._id, 1, 'retry-competitor');
      throw transient();
    }
    return result;
  });
  try {
    await assert.rejects(
      createTestRule(racedVehicle, racedModule._id, testDefinition('retry-loser')),
      code('LIMIT_EXCEEDED'),
    );
  } finally {
    restore();
  }
  assert.equal(attempts, 2, 'the callback ran again against a new snapshot');
  assert.equal(await AutomationRuleModel.countDocuments({ moduleId: racedModule._id }), 20);
  assert.deepEqual(await rawModule(racedModule._id), racedBefore);
  assert.equal(await barrierOf(racedVehicle), null);
});

test('create and supersede mutate only the module revision, never administrative or runtime fields', async () => {
  const verifiedAt = new Date('2026-12-01T10:00:00.000Z');
  for (const variant of ['DRAFT', 'ENABLED'] as const) {
    const vehicleId = id();
    const module = await VehicleModuleModel.create({
      vehicleId,
      deviceId: id(),
      kind: 'SUNROOF',
      capabilityKey: 'sunroof.main',
      createdByUserId: id(),
      metadata: { displayName: 'Techo principal' },
    });
    if (variant === 'ENABLED') {
      await db()
        .collection('vehicle_modules')
        .updateOne(
          { _id: module._id },
          {
            $set: {
              status: 'ENABLED',
              capabilityVerification: {
                status: 'VERIFIED',
                capabilityVersion: 1,
                firmwareVersion: '1.0.0',
                verifiedAt,
                expiresAt: new Date(verifiedAt.getTime() + 60_000),
                source: 'device-service',
              },
              desiredConfigurationVersion: 1,
              appliedConfiguration: { marker: 'untouched' },
              desiredOperationalState: { marker: 'untouched' },
            },
          },
        );
    }
    const strip = (document: Record<string, unknown> | null) => {
      assert.ok(document);
      const { revision, updatedAt, ...rest } = document;
      void updatedAt;
      return { revision: revision as number, rest };
    };
    const initial = strip(await rawModule(module._id));
    const configurations = await db().collection('module_configurations').countDocuments({});

    const rule = await createTestRule(vehicleId, module._id, testDefinition(`admin-${variant}-a`));
    const afterCreate = strip(await rawModule(module._id));
    assert.equal(afterCreate.revision, initial.revision + 1, variant);
    assert.deepEqual(afterCreate.rest, initial.rest, `${variant}: create left every field alone`);

    await supersedeAutomationRule({
      ruleId: rule._id,
      expectedRevision: 0,
      definition: testDefinition(`admin-${variant}-b`),
      actorUserId: id(),
      catalog: TEST_RULE_CATALOG,
    });
    const afterSupersede = strip(await rawModule(module._id));
    assert.equal(afterSupersede.revision, initial.revision + 2, variant);
    assert.deepEqual(
      afterSupersede.rest,
      initial.rest,
      `${variant}: supersede left every field alone`,
    );

    // Rule lifecycle never produces reported state or configuration versions.
    assert.equal(
      await db().collection('reported_states').countDocuments({ moduleId: module._id }),
      0,
    );
    assert.equal(await db().collection('module_configurations').countDocuments({}), configurations);
  }
});

// -- Migration ----------------------------------------------------------------------------------

test('rule migration backfills module-less legacy rules without activating anything and is idempotent', async () => {
  const vehicleId = id();
  const module = await createModule(vehicleId);
  const rules = db().collection<RawRule>('automation_rules');
  const markers = db().collection<{ _id: string }>(AUTOMATION_MIGRATION_COLLECTION);
  const droppable = [
    'automation_rule_current_family_unique',
    'automation_rule_family_definition_version_unique',
    'automation_rule_current_module_definition_unique',
    'automation_rule_module_created_id_idx',
  ];
  await markers.deleteOne({ _id: AUTOMATION_RULES_MIGRATION_ID });
  for (const name of droppable) await rules.dropIndex(name);
  try {
    const archived = {
      status: 'ARCHIVED',
      revision: 1,
      archivedAt: new Date('2026-11-30T10:00:00.000Z'),
      archivedByUserId: id(),
      archiveReason: 'SUPERSEDED',
    };
    const legacy = [
      // Rules written before modules existed: no moduleId at all, or an explicit null.
      legacyRule(vehicleId, null as never, 'legacy-no-module-draft', { moduleId: undefined }),
      legacyRule(vehicleId, null as never, 'legacy-null-module-enabled', {
        moduleId: null as never,
        status: 'ENABLED',
      }),
      legacyRule(vehicleId, module._id, 'legacy-disabled', { status: 'DISABLED' }),
      legacyRule(vehicleId, module._id, 'legacy-archived', archived),
    ];
    await rules.insertMany(
      legacy.map((rule) => {
        const document: Record<string, unknown> = { ...rule };
        if (document.moduleId === undefined) delete document.moduleId; // truly absent field
        return document as never;
      }),
    );
    const statusesBefore = new Map(legacy.map((rule) => [String(rule._id), rule.status]));

    const preflight = await preflightAutomationRuleMigration(db());
    assert.equal(preflight.canMigrateSafely, true, JSON.stringify(preflight.conflicts));
    assert.equal(preflight.backfills, 4);
    assert.equal((await postflightAutomationRuleMigration(db())).ready, false);
    await assert.rejects(assertAutomationDatabaseReady(), AutomationSchemaNotReadyError);

    const first = await applyAutomationRuleMigration(db());
    assert.equal(first.applied, true);
    for (const stored of await rules.find({}).toArray()) {
      const original = legacy.find((rule) => rule._id.equals(stored._id));
      assert.ok(original);
      assert.ok(
        (stored as unknown as { ruleFamilyId: Types.ObjectId }).ruleFamilyId.equals(stored._id),
      );
      assert.equal((stored as unknown as { definitionVersion: number }).definitionVersion, 1);
      assert.equal(
        stored.status,
        statusesBefore.get(String(stored._id)),
        'no status was activated',
      );
      assert.equal(stored.revision, original.revision, 'revisions are untouched');
    }
    assert.equal(
      await rules.countDocuments({ status: 'ENABLED' }),
      1,
      'only the legacy ENABLED one',
    );
    assert.equal(await markers.countDocuments({ _id: AUTOMATION_RULES_MIGRATION_ID }), 1);

    const second = await applyAutomationRuleMigration(db());
    assert.equal(second.applied, false);
    assert.equal(second.report.backfills, 0);
    assert.equal(await markers.countDocuments({ _id: AUTOMATION_RULES_MIGRATION_ID }), 1);
    assert.deepEqual(await postflightAutomationRuleMigration(db()), {
      ready: true,
      migrationRecorded: true,
      issues: [],
    });
    await assertAutomationDatabaseReady();

    // Module-bound reads (filtered by moduleId) never include the module-less legacy rules.
    assert.equal(await rules.countDocuments({ moduleId: module._id }), 2);
  } finally {
    await rules.deleteMany({});
    await applyAutomationRuleMigration(db());
  }
});

test('the migration marker is recorded only after the invariants hold; barrier TTL fails readiness', async () => {
  const rules = db().collection('automation_rules');
  const markers = db().collection<{ _id: string }>(AUTOMATION_MIGRATION_COLLECTION);
  await markers.deleteOne({ _id: AUTOMATION_RULES_MIGRATION_ID });
  await rules.createIndex({ createdAt: 1 }, { name: 'illegal_rules_ttl', expireAfterSeconds: 60 });
  try {
    await assert.rejects(applyAutomationRuleMigration(db()), AutomationMigrationBlockedError);
    assert.equal(
      await markers.countDocuments({ _id: AUTOMATION_RULES_MIGRATION_ID }),
      0,
      'a failed invariant check never records the marker',
    );
    assert.equal((await postflightAutomationRuleMigration(db())).ready, false);
    await assert.rejects(assertAutomationDatabaseReady(), AutomationSchemaNotReadyError);
  } finally {
    await rules.dropIndex('illegal_rules_ttl');
  }
  assert.equal((await applyAutomationRuleMigration(db())).applied, true);
  await assertAutomationDatabaseReady();

  // A TTL on the barrier collection could silently delete live barriers: readiness fails closed.
  const barriers = db().collection(AUTOMATION_CONCURRENCY_BARRIER_COLLECTION);
  await barriers.createIndex(
    { revision: 1 },
    { name: 'illegal_barrier_ttl', expireAfterSeconds: 60 },
  );
  try {
    await assert.rejects(
      assertAutomationDatabaseReady(),
      /Illegal TTL index on automation_concurrency_barriers/,
    );
    assert.equal((await preflightAutomationMigration(db())).canMigrateSafely, false);
  } finally {
    await barriers.dropIndex('illegal_barrier_ttl');
  }
  await assertAutomationDatabaseReady();
  const permanent = [
    AUTOMATION_CONCURRENCY_BARRIER_COLLECTION,
    ...AUTOMATION_DOMAIN_MODELS.map((model) => model.collection.name),
    AUTOMATION_MIGRATION_COLLECTION,
  ];
  for (const name of permanent) {
    const indexes = await db().collection(name).indexes();
    assert.ok(
      indexes.every((index) => index.expireAfterSeconds === undefined),
      name,
    );
  }
});
