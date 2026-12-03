import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { after, before, beforeEach, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import mongoose, { Types, type ClientSession } from 'mongoose';
import { z } from 'zod';
import { generateNonce, signRequest, type KeyEntry } from '@pichu/internal-auth';
import {
  DEVICE_STATE_REPORT_PROTOCOL_VERSION,
  deviceCapabilitiesRecordSchema,
  type DeviceCapabilitiesRecord,
  type InternalDeviceStateReportVerifyResponse,
  type InternalUnsignedHeadersV2,
} from '@pichu/contracts';
import type { NonceReservation, NonceStore } from '@pichu/internal-auth-adapters/types';
import { createApp } from '../../src/app.js';
import { applyAutomationRuleMigration } from '../../src/database/automation-rule-migration.js';
import {
  AUTOMATION_DOMAIN_MODELS,
  AUTOMATION_MIGRATION_COLLECTION,
  AUTOMATION_REPORTED_STATE_MIGRATION_ID,
  assertAutomationDatabaseReady,
  AutomationSchemaNotReadyError,
} from '../../src/database/bootstrap.js';
import { closeDatabase, connectDatabase } from '../../src/database/connection.js';
import {
  applyAutomationHttpMigration,
  applyAutomationMigration,
  AutomationMigrationBlockedError,
} from '../../src/database/migration.js';
import {
  applyAutomationReportedStateMigration,
  postflightAutomationReportedStateMigration,
  preflightAutomationReportedStateMigration,
} from '../../src/database/reported-state-migration.js';
import { runInAutomationTransaction } from '../../src/database/transaction.js';
import {
  createReportedStateCatalog,
  type ReportedStateCatalog,
} from '../../src/domain/reported-state-catalog.js';
import {
  buildStateReportMessage,
  hashStateReportMessage,
} from '../../src/domain/state-report-message.js';
import { AutomationIdempotencyRecordModel } from '../../src/models/automation-idempotency.model.js';
import { AutomationBootBindingModel } from '../../src/models/automation-boot-binding.model.js';
import { AutomationReportDedupeModel } from '../../src/models/automation-report-dedupe.model.js';
import { ModuleConfigurationModel } from '../../src/models/module-configuration.model.js';
import { ReportedStateModel } from '../../src/models/reported-state.model.js';
import { authorizeReportedStateIngestionWrite } from '../../src/models/reported-state-write-authority.js';
import { VehicleModuleModel } from '../../src/models/vehicle-module.model.js';
import { AutomationWriteProtectionError } from '../../src/models/write-guards.js';
import {
  DeviceClientUnavailableError,
  DeviceStateReportRejectedError,
  type AutomationDeviceClient,
  type DeviceStateReportRejectionCode,
} from '../../src/services/device-client.service.js';
import { appendModuleConfigurationVersion } from '../../src/services/module-configuration.service.js';
import {
  VehicleClientUnavailableError,
  type AutomationVehicleClient,
} from '../../src/services/vehicle-client.service.js';
import { retireVehicleModule } from '../../src/services/vehicle-module.service.js';
import {
  TEST_CAPABILITY_KEY,
  TEST_CONFIGURATION_CATALOG,
  VALID_PARAMETERS,
} from '../fixtures/catalogs.js';
import { startAutomationMongo, type AutomationMongo } from './automation-mongo.js';

const serviceRoot = fileURLToPath(new URL('../../', import.meta.url));

const gatewayKey: KeyEntry = {
  environment: 'test',
  sender: 'api-gateway',
  audience: 'automation-service',
  keyId: 'gateway-automation-reported-state',
  secret: Buffer.alloc(32, 21),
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

function db() {
  assert.ok(mongoose.connection.db);
  return mongoose.connection.db;
}

const id = () => new Types.ObjectId();
const hex = () => id().toHexString();

// ---------------------------------------------------------------------------------------------
// Fakes: Vehicle (authorization) and Device (signature verification, capabilities).
// ---------------------------------------------------------------------------------------------

const OWNER = hex();
const CONFIGURATOR = hex();
const READER = hex();
const ACTUATOR = hex();
const GHOST = hex();
const grants = new Map<string, ReadonlySet<string>>([
  [OWNER, new Set(['*'])],
  [CONFIGURATOR, new Set(['module:configure'])],
  [READER, new Set(['module:read'])],
  [ACTUATOR, new Set(['module:actuate'])],
]);
let permissionCalls: Array<{ userId: string; permission: string }> = [];
let vehicleDown = false;

const vehicleClient: AutomationVehicleClient = {
  async evaluateModulePermission(input) {
    permissionCalls.push({ userId: input.userId, permission: input.permission });
    if (vehicleDown) throw new VehicleClientUnavailableError();
    if (input.userId === GHOST) {
      return { allowed: false as const, reason: 'VEHICLE_UNAVAILABLE_OR_INCONSISTENT' as const };
    }
    const granted = grants.get(input.userId);
    return granted && (granted.has('*') || granted.has(input.permission))
      ? { allowed: true as const, membershipId: hex() }
      : { allowed: false as const, reason: 'PERMISSION_NOT_GRANTED' as const };
  },
  async evaluateModulePermissionsBatch(input) {
    return {
      results: input.modules.map((module) => ({
        moduleId: module.moduleId,
        decision: { allowed: false as const, reason: 'PERMISSION_NOT_GRANTED' as const },
      })),
    };
  },
};

const CREDENTIAL_ID = hex();
const FINGERPRINT = `sha256:${'a'.repeat(64)}`;
const SIGNATURE =
  'H3aM2cM1xRnmvpIAqfvSvcxMwSAjVkPEH5gmI-iTyIlwdn24ZJsjrdFUEKJpn4s-BN_XiJTntJTKU6jTMOg6Cw';

type VerifyMode =
  | { kind: 'ok' }
  | { kind: 'reject'; code: DeviceStateReportRejectionCode }
  | { kind: 'unavailable' }
  | { kind: 'wrong-hash' }
  | { kind: 'wrong-credential' }
  /** Device answers with a response altered after the honest one was built (or a non-object). */
  | { kind: 'tamper'; alter: (honest: Record<string, unknown>) => unknown };
let verifyMode: VerifyMode = { kind: 'ok' };
let verifyCalls = 0;
let onVerify: (() => Promise<void>) | undefined;
let capabilitiesMode: 'ok' | 'other-credential' | 'invalidated' | 'throw' | 'missing' = 'ok';
/** Reshapes the live capabilities (scenario of the GET evidence tests); schema-validated. */
let capabilitiesTransform: ((base: DeviceCapabilitiesRecord) => DeviceCapabilitiesRecord) | null =
  null;

function capability(vehicleId: string, deviceId: string): DeviceCapabilitiesRecord {
  const base = baseCapability(vehicleId, deviceId);
  if (!capabilitiesTransform) return base;
  // The real client parses Device's answer: a scenario must be a record Device could really send.
  return deviceCapabilitiesRecordSchema.parse(capabilitiesTransform(base));
}

function baseCapability(vehicleId: string, deviceId: string): DeviceCapabilitiesRecord {
  const now = Date.now();
  const credentialId = capabilitiesMode === 'other-credential' ? hex() : CREDENTIAL_ID;
  const fingerprint =
    capabilitiesMode === 'other-credential' ? `sha256:${'b'.repeat(64)}` : FINGERPRINT;
  const invalidated = capabilitiesMode === 'invalidated';
  return {
    deviceId,
    vehicleId,
    deviceStatus: 'ACTIVE',
    deviceOperational: true,
    credential: { credentialId, fingerprint, status: 'ACTIVE', usable: true },
    evidence: {
      assurance: 'AUTHENTICATED_DEVICE_DECLARATION',
      status: invalidated ? 'INVALIDATED' : 'VERIFIED',
      operational: !invalidated,
      manifest: {
        manifestId: hex(),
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
      invalidationReason: invalidated ? 'DEVICE_COMPROMISED' : null,
      invalidatedAt: invalidated ? new Date(now).toISOString() : null,
      evaluatedAt: new Date(now).toISOString(),
    },
  };
}

const deviceClient: AutomationDeviceClient = {
  async verifyStateReport(vehicleId, deviceId, input) {
    verifyCalls += 1;
    await onVerify?.();
    if (verifyMode.kind === 'reject') throw new DeviceStateReportRejectedError(verifyMode.code);
    if (verifyMode.kind === 'unavailable') throw new DeviceClientUnavailableError();
    const { signature, ...signed } = input.envelope;
    void signature;
    const messageHash = hashStateReportMessage(buildStateReportMessage(signed));
    const response: InternalDeviceStateReportVerifyResponse = {
      verified: true,
      protocol: DEVICE_STATE_REPORT_PROTOCOL_VERSION,
      messageHash: verifyMode.kind === 'wrong-hash' ? `sha256:${'0'.repeat(64)}` : messageHash,
      deviceId,
      vehicleId,
      moduleId: input.envelope.moduleId,
      credentialId: verifyMode.kind === 'wrong-credential' ? hex() : input.envelope.credentialId,
      fingerprint: input.envelope.credentialFingerprint,
      credentialStatus: 'ACTIVE',
      deviceStatus: 'ACTIVE',
      capabilityEvidenceStatus: 'VERIFIED',
      capabilityKey: input.expectedCapability.capabilityKey,
      capabilityKind: input.expectedCapability.kind,
      capabilityVersion: 1,
      capabilityManifestId: hex(),
      evaluatedAt: new Date().toISOString(),
    };
    if (verifyMode.kind === 'tamper') {
      // Cast: the fake deliberately returns shapes the typed client could never produce, to prove
      // that the route re-validates whatever the client hands back.
      return verifyMode.alter({ ...response }) as InternalDeviceStateReportVerifyResponse;
    }
    return response;
  },
  async getCapabilities(vehicleId, deviceId) {
    if (capabilitiesMode === 'throw') throw new DeviceClientUnavailableError();
    if (capabilitiesMode === 'missing') return null;
    return capability(vehicleId, deviceId);
  },
  async getCapabilitiesBatch(vehicleId, deviceIds) {
    return new Map(deviceIds.map((deviceId) => [deviceId, capability(vehicleId, deviceId)]));
  },
};

let clockNow = () => new Date();

function app(options: { catalog?: ReportedStateCatalog } = {}) {
  return createApp({
    logger: false,
    readinessCheck: () => assertAutomationDatabaseReady(),
    internalAuth: { environment: 'test', keyring: [gatewayKey], nonces: new TestNonceStore() },
    runtimeConfig: {
      vehicleServiceUrl: 'https://unused.vehicle.test',
      deviceServiceUrl: 'https://unused.device.test',
      outboundKeyring: [],
    },
    moduleClients: { vehicle: () => vehicleClient, device: () => deviceClient },
    reportedState: {
      now: () => clockNow(),
      ...(options.catalog ? { catalog: options.catalog } : {}),
    },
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

type TestApp = ReturnType<typeof app>;

async function inject(
  application: TestApp,
  method: 'POST' | 'GET',
  url: string,
  payload?: unknown,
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

// ---------------------------------------------------------------------------------------------
// Fixtures.
// ---------------------------------------------------------------------------------------------

interface ModuleRef {
  _id: Types.ObjectId;
  vehicleId: Types.ObjectId;
  deviceId: Types.ObjectId;
}

async function createModule(): Promise<ModuleRef> {
  return VehicleModuleModel.create({
    vehicleId: id(),
    deviceId: id(),
    kind: 'SUNROOF',
    capabilityKey: TEST_CAPABILITY_KEY,
    createdByUserId: id(),
  });
}

/** A second module of the same device (same vehicle, another capability). */
async function createSiblingModule(
  module: ModuleRef,
  capabilityKey = 'sunroof.rear',
): Promise<ModuleRef> {
  return VehicleModuleModel.create({
    vehicleId: module.vehicleId,
    deviceId: module.deviceId,
    kind: 'SUNROOF',
    capabilityKey,
    createdByUserId: id(),
  });
}

const STATE = { motion: 'STOPPED', position: 'UNKNOWN', faultCode: 'NONE' };
/** A coherent SUNROOF_STATE value: a fault code exists exactly while the motion is FAULT. */
const stateOf = (motion: string) => ({
  ...STATE,
  motion,
  faultCode: motion === 'FAULT' ? 'UNSPECIFIED' : 'NONE',
});
let reportCounter = 0;

function envelope(module: ModuleRef, overrides: Record<string, unknown> = {}) {
  reportCounter += 1;
  return {
    deviceId: String(module.deviceId),
    vehicleId: String(module.vehicleId),
    moduleId: String(module._id),
    credentialId: CREDENTIAL_ID,
    credentialFingerprint: FINGERPRINT,
    reportId: `rep-${reportCounter}`,
    bootId: 'boot-a',
    bootCounter: 1,
    sequence: 1,
    schemaKind: 'SUNROOF_STATE',
    schemaVersion: 1,
    quality: 'ESTIMATED',
    observationSource: 'DEVICE_INFERENCE',
    observationTimeTrust: 'UNTRUSTED',
    observedAt: '2026-12-02T20:00:00.000Z',
    appliedConfigurationVersion: null,
    commandId: null,
    value: STATE,
    signature: SIGNATURE,
    ...overrides,
  };
}

const reportedStateUrl = (module: ModuleRef) =>
  `/vehicles/${module.vehicleId}/modules/${module._id}/reported-state`;

let keySequence = 0;
async function postReport(
  application: TestApp,
  module: ModuleRef,
  report: Record<string, unknown>,
  options: { userId?: string; key?: string; channel?: string } = {},
) {
  keySequence += 1;
  return inject(
    application,
    'POST',
    reportedStateUrl(module),
    {
      userId: options.userId ?? OWNER,
      envelope: report,
      transport: { channel: options.channel ?? 'PHONE_RELAY_BLE' },
    },
    options.key ?? `report-key-${keySequence}`,
  );
}

async function getState(application: TestApp, module: ModuleRef, userId = OWNER) {
  return inject(application, 'GET', `${reportedStateUrl(module)}?userId=${userId}`);
}

async function counts(module: ModuleRef) {
  return {
    states: await db().collection('reported_states').countDocuments({ moduleId: module._id }),
    ledger: await db().collection('automation_report_dedupe').countDocuments({
      moduleId: module._id,
    }),
    revision: (await db().collection('vehicle_modules').findOne({ _id: module._id }))?.revision as
      number | undefined,
  };
}

async function projectionOf(module: ModuleRef) {
  return db().collection('reported_states').findOne({ moduleId: module._id });
}

/** Boot bindings (`recordKind: 'BOOT_BINDING'`) of the module's device, ordered by counter. */
async function bindingsOf(module: ModuleRef) {
  return db()
    .collection('automation_report_dedupe')
    .find({ recordKind: 'BOOT_BINDING', deviceId: module.deviceId })
    .sort({ bootCounter: 1 })
    .toArray();
}

/** Report documents of the module's whole device, ordered by position. */
async function deviceLedgerOf(module: ModuleRef) {
  return db()
    .collection('automation_report_dedupe')
    .find({ deviceId: module.deviceId, reportId: { $type: 'string' } })
    .sort({ bootCounter: 1, sequence: 1 })
    .toArray();
}

async function barrierRevision(module: ModuleRef): Promise<number | undefined> {
  const barrier = await db()
    .collection<{ _id: string; revision: number }>('automation_concurrency_barriers')
    .findOne({ _id: `device:${module.deviceId}:reported-state` });
  return barrier?.revision;
}

function errorOf(response: { json: () => unknown }): string {
  return (response.json() as { error: string }).error;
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
  verifyMode = { kind: 'ok' };
  verifyCalls = 0;
  onVerify = undefined;
  capabilitiesMode = 'ok';
  capabilitiesTransform = null;
  vehicleDown = false;
  permissionCalls = [];
  clockNow = () => new Date();
  for (const model of [...AUTOMATION_DOMAIN_MODELS, AutomationIdempotencyRecordModel]) {
    await db().collection(model.collection.name).deleteMany({});
  }
  await db().collection('automation_concurrency_barriers').deleteMany({});
});

// ---------------------------------------------------------------------------------------------
// Acceptance, replay and idempotency.
// ---------------------------------------------------------------------------------------------

test('the first valid report is ACCEPTED, stored once, and touches nothing else', async () => {
  const module = await createModule();
  const application = app();
  try {
    const response = await postReport(application, module, envelope(module));
    assert.equal(response.statusCode, 201, response.body);
    const body = response.json<{
      outcome: string;
      reportId: string;
      reportedState: Record<string, unknown> & { transport: Record<string, unknown> };
    }>();
    assert.equal(body.outcome, 'ACCEPTED');
    assert.equal(body.reportedState.quality, 'ESTIMATED');
    assert.equal(body.reportedState.revision, 0);
    assert.deepEqual(body.reportedState.transport, { channel: 'PHONE_RELAY_BLE' });
    assert.equal(response.body.includes(OWNER), false, 'the relaying user is never exposed');
    assert.equal(response.body.includes('relayUserId'), false);
    assert.equal(
      response.body.includes(SIGNATURE),
      false,
      'the signature is never stored or echoed',
    );

    assert.deepEqual(await counts(module), { states: 1, ledger: 1, revision: 1 });
    const bindings = await bindingsOf(module);
    assert.equal(bindings.length, 1, 'the first report of a boot binds its counter and boot id');
    assert.equal(bindings[0]?.bootId, 'boot-a');
    assert.equal(bindings[0]?.bootCounter, 1);
    assert.equal(await barrierRevision(module), 1, 'the device barrier was taken once');
    const stored = await projectionOf(module);
    assert.equal(stored?.revision, 0);
    assert.equal(stored?.emitter.credentialId.toHexString(), CREDENTIAL_ID);
    assert.equal(stored?.emitter.credentialFingerprint, FINGERPRINT);
    assert.equal(stored?.transport.relayUserId.toHexString(), OWNER, 'kept for audit only');
    assert.equal(JSON.stringify(stored).includes(SIGNATURE), false);
    const ledger = await db().collection('automation_report_dedupe').findOne({
      moduleId: module._id,
    });
    assert.equal(ledger?.outcome, 'ACCEPTED');
    assert.match(String(ledger?.messageHash), /^sha256:[0-9a-f]{64}$/);

    const raw = await db().collection('vehicle_modules').findOne({ _id: module._id });
    assert.equal(raw?.appliedConfiguration, null, 'a report never writes appliedConfiguration');
    assert.equal(raw?.desiredOperationalState, null);
    assert.equal(raw?.status, 'DRAFT');
    assert.equal(verifyCalls, 1);
    assert.deepEqual(
      permissionCalls.map((call) => call.permission),
      ['module:configure'],
      'POST is authorized as module:configure and never as module:actuate',
    );
  } finally {
    await application.close();
  }
});

test('the same Idempotency-Key replays the receipt; a different body under it conflicts', async () => {
  const module = await createModule();
  const application = app();
  try {
    const report = envelope(module);
    const first = await postReport(application, module, report, { key: 'idem-1' });
    assert.equal(first.statusCode, 201);
    const again = await postReport(application, module, report, { key: 'idem-1' });
    assert.equal(again.statusCode, 200);
    assert.deepEqual(again.json(), first.json());
    assert.deepEqual(await counts(module), { states: 1, ledger: 1, revision: 1 });

    const other = await postReport(
      application,
      module,
      envelope(module, { sequence: 2, reportId: 'rep-other' }),
      { key: 'idem-1' },
    );
    assert.equal(other.statusCode, 409, other.body);
    assert.deepEqual(await counts(module), { states: 1, ledger: 1, revision: 1 });
  } finally {
    await application.close();
  }
});

test('an unsigned or key-less request never reaches ingestion', async () => {
  const module = await createModule();
  const application = app();
  try {
    const unsigned = await application.inject({
      method: 'POST',
      url: reportedStateUrl(module),
      payload: {
        userId: OWNER,
        envelope: envelope(module),
        transport: { channel: 'PHONE_RELAY_BLE' },
      },
    });
    assert.ok([400, 401, 403].includes(unsigned.statusCode), String(unsigned.statusCode));
    const noKey = await inject(application, 'POST', reportedStateUrl(module), {
      userId: OWNER,
      envelope: envelope(module),
      transport: { channel: 'PHONE_RELAY_BLE' },
    });
    assert.equal(noKey.statusCode, 400, noKey.body);
    assert.equal(verifyCalls, 0);
    assert.deepEqual(await counts(module), { states: 0, ledger: 0, revision: 0 });
  } finally {
    await application.close();
  }
});

test('the same reportId with the same content is a REPLAY; with different content it conflicts', async () => {
  const module = await createModule();
  const application = app();
  try {
    const report = envelope(module);
    assert.equal((await postReport(application, module, report)).statusCode, 201);
    const before = await counts(module);
    const storedBefore = await projectionOf(module);
    const barrierBefore = await barrierRevision(module);

    const replay = await postReport(application, module, report);
    assert.equal(replay.statusCode, 200, replay.body);
    assert.equal(replay.json().outcome, 'REPLAY');
    assert.deepEqual(await counts(module), before, 'a replay writes nothing');
    assert.deepEqual(
      await projectionOf(module),
      storedBefore,
      'a replay keeps receivedAt and the projection revision',
    );
    assert.equal(await barrierRevision(module), barrierBefore, 'a replay takes no barrier');

    const conflict = await postReport(application, module, {
      ...report,
      value: { ...STATE, motion: 'OPENING' },
    });
    assert.equal(conflict.statusCode, 409, conflict.body);
    assert.equal(errorOf(conflict), 'REPORT_ID_CONFLICT');
    assert.deepEqual(await counts(module), before);
    assert.equal((await projectionOf(module))?.value.motion, 'STOPPED');
  } finally {
    await application.close();
  }
});

// ---------------------------------------------------------------------------------------------
// Ordering by (bootCounter, sequence), STALE_REPORT, NO_CHANGE and conflicts.
// ---------------------------------------------------------------------------------------------

test('reports are ordered by (bootCounter, sequence); older reports are STALE_REPORT, recorded but never applied', async () => {
  const module = await createModule();
  const application = app();
  try {
    const at = (sequence: number, extra: Record<string, unknown> = {}) =>
      envelope(module, { sequence, observedAt: `2026-12-02T20:00:0${sequence}.000Z`, ...extra });
    assert.equal((await postReport(application, module, at(1))).statusCode, 201);
    assert.equal(
      (await postReport(application, module, at(3, { value: { ...STATE, motion: 'OPENING' } })))
        .statusCode,
      201,
    );
    const afterThird = await counts(module);

    const stale = await postReport(
      application,
      module,
      at(2, { value: { ...STATE, motion: 'CLOSING' } }),
    );
    assert.equal(stale.statusCode, 200, stale.body);
    const staleBody = stale.json();
    assert.equal(staleBody.outcome, 'STALE_REPORT');
    assert.equal(staleBody.reportedState.sequence, 3, 'the response carries the stored state');
    assert.equal(staleBody.reportedState.value.motion, 'OPENING');
    const projectionAfterThird = await projectionOf(module);
    assert.deepEqual(
      await counts(module),
      { ...afterThird, ledger: afterThird.ledger + 1, revision: (afterThird.revision ?? 0) + 1 },
      'a stale report is recorded in the ledger (module CAS) and writes no projection',
    );
    assert.equal((await projectionOf(module))?.sequence, 3);
    assert.deepEqual(await projectionOf(module), projectionAfterThird);
    const staleRecord = await db()
      .collection('automation_report_dedupe')
      .findOne({ moduleId: module._id, sequence: 2 });
    assert.equal(staleRecord?.outcome, 'STALE_REPORT');
    assert.equal(
      (await postReport(application, module, at(2, { value: { ...STATE, motion: 'CLOSING' } })))
        .statusCode,
      409,
      'the recorded stale position now belongs to its report: a different report conflicts',
    );

    // A new boot counter wins whatever the (opaque) bootId looks like, and sequences restart at 0.
    const reboot = await postReport(
      application,
      module,
      envelope(module, {
        bootId: 'a-lexicographically-smaller-boot',
        bootCounter: 2,
        sequence: 0,
        value: { ...STATE, motion: 'CLOSING' },
      }),
    );
    assert.equal(reboot.statusCode, 201, reboot.body);
    assert.equal((await projectionOf(module))?.bootCounter, 2);

    // The previous boot can no longer speak, even with a high sequence.
    const old = await postReport(
      application,
      module,
      envelope(module, { sequence: 99, value: STATE }),
    );
    assert.equal(old.statusCode, 200);
    assert.equal(old.json().outcome, 'STALE_REPORT');
    assert.equal((await projectionOf(module))?.bootCounter, 2);
  } finally {
    await application.close();
  }
});

test('NO_CHANGE advances the order without churning the projection', async () => {
  const module = await createModule();
  const application = app();
  try {
    assert.equal((await postReport(application, module, envelope(module))).statusCode, 201);
    const stored = await projectionOf(module);

    const heartbeat = await postReport(
      application,
      module,
      envelope(module, { sequence: 5, reportId: 'heartbeat-5' }),
    );
    assert.equal(heartbeat.statusCode, 200, heartbeat.body);
    const body = heartbeat.json();
    assert.equal(body.outcome, 'NO_CHANGE');
    assert.equal(body.reportedState.reportId, stored?.reportId, 'the stored state is returned');
    assert.deepEqual(await projectionOf(module), stored, 'the projection is untouched');
    assert.equal((await counts(module)).ledger, 2);
    assert.equal(
      (await db().collection('automation_report_dedupe').findOne({ reportId: 'heartbeat-5' }))
        ?.outcome,
      'NO_CHANGE',
    );

    // The heartbeat consumed position 5: an older, different report is stale, not accepted.
    const late = await postReport(
      application,
      module,
      envelope(module, { sequence: 3, value: stateOf('FAULT') }),
    );
    assert.equal(late.json().outcome, 'STALE_REPORT');
    assert.deepEqual(await projectionOf(module), stored);

    // The heartbeat itself replays as REPLAY.
    const replay = await postReport(
      application,
      module,
      envelope(module, { sequence: 5, reportId: 'heartbeat-5' }),
    );
    assert.equal(replay.json().outcome, 'REPLAY');

    // A newer observation instant alone is a change and replaces the projection.
    const newer = await postReport(
      application,
      module,
      envelope(module, { sequence: 6, observedAt: '2026-12-02T20:00:30.000Z' }),
    );
    assert.equal(newer.statusCode, 201, newer.body);
    assert.equal(newer.json().outcome, 'ACCEPTED');
    assert.equal(newer.json().reportedState.revision, 1);
  } finally {
    await application.close();
  }
});

test('boot and sequence conflicts are rejected without writing', async () => {
  const module = await createModule();
  const application = app();
  try {
    assert.equal(
      (await postReport(application, module, envelope(module, { sequence: 4, reportId: 'base' })))
        .statusCode,
      201,
    );
    const before = await counts(module);

    const sameCounterOtherBoot = await postReport(
      application,
      module,
      envelope(module, { bootId: 'boot-forged', sequence: 9 }),
    );
    assert.equal(sameCounterOtherBoot.statusCode, 409, sameCounterOtherBoot.body);
    assert.equal(errorOf(sameCounterOtherBoot), 'BOOT_CONFLICT');

    const sameBootOtherCounter = await postReport(
      application,
      module,
      envelope(module, { bootCounter: 7, sequence: 0 }),
    );
    assert.equal(sameBootOtherCounter.statusCode, 409, sameBootOtherCounter.body);
    assert.equal(errorOf(sameBootOtherCounter), 'BOOT_CONFLICT');

    const samePosition = await postReport(
      application,
      module,
      envelope(module, { sequence: 4, reportId: 'twin', value: { ...STATE, motion: 'CLOSING' } }),
    );
    assert.equal(samePosition.statusCode, 409, samePosition.body);
    assert.equal(errorOf(samePosition), 'SEQUENCE_CONFLICT');

    assert.deepEqual(await counts(module), before);
    assert.equal((await projectionOf(module))?.reportId, 'base');
  } finally {
    await application.close();
  }
});

// ---------------------------------------------------------------------------------------------
// Catalog (SUNROOF_STATE v1), identity checks, appliedConfigurationVersion.
// ---------------------------------------------------------------------------------------------

test('SUNROOF_STATE v1 accepts ESTIMATED inference and UNKNOWN, and blocks everything else before Device is called', async () => {
  const module = await createModule();
  const application = app();
  try {
    const unknown = await postReport(
      application,
      module,
      envelope(module, {
        quality: 'UNKNOWN',
        observationSource: 'NONE',
        observationTimeTrust: 'UNAVAILABLE',
        observedAt: null,
        value: null,
      }),
    );
    assert.equal(unknown.statusCode, 201, unknown.body);
    assert.equal(unknown.json().reportedState.value, null);
    assert.equal(verifyCalls, 1);
    const before = await counts(module);

    const rejected: Array<[string, Record<string, unknown>, number, string]> = [
      [
        'MEASURED / DEVICE_SENSOR',
        { quality: 'MEASURED', observationSource: 'DEVICE_SENSOR', sequence: 2 },
        422,
        'UNSUPPORTED_REPORTED_STATE',
      ],
      [
        'TRUSTED observation time',
        { observationTimeTrust: 'TRUSTED', sequence: 2 },
        422,
        'UNSUPPORTED_REPORTED_STATE',
      ],
      [
        'unknown schemaKind',
        { schemaKind: 'SUNROOF_POSITION', sequence: 2 },
        422,
        'UNSUPPORTED_REPORTED_STATE',
      ],
      [
        'unknown schemaVersion',
        { schemaVersion: 2, sequence: 2 },
        422,
        'UNSUPPORTED_REPORTED_STATE',
      ],
      [
        'position other than UNKNOWN',
        { value: { ...STATE, position: 'OPEN' }, sequence: 2 },
        400,
        'INVALID_REPORTED_STATE',
      ],
      [
        'invented motion',
        { value: { ...STATE, motion: 'JAMMED' }, sequence: 2 },
        400,
        'INVALID_REPORTED_STATE',
      ],
      [
        'extra value key',
        { value: { ...STATE, extra: 1 }, sequence: 2 },
        400,
        'INVALID_REPORTED_STATE',
      ],
      [
        'PARTIAL position',
        { value: { ...STATE, position: 'PARTIAL' }, sequence: 2 },
        400,
        'INVALID_REPORTED_STATE',
      ],
      [
        'CLOSED position',
        { value: { ...STATE, position: 'CLOSED' }, sequence: 2 },
        400,
        'INVALID_REPORTED_STATE',
      ],
      [
        'FAULT motion without a fault code',
        { value: { ...STATE, motion: 'FAULT' }, sequence: 2 },
        400,
        'INVALID_REPORTED_STATE',
      ],
      [
        'fault code on a healthy motion',
        { value: { ...STATE, motion: 'OPENING', faultCode: 'MOTOR_TIMEOUT' }, sequence: 2 },
        400,
        'INVALID_REPORTED_STATE',
      ],
    ];
    for (const [label, change, status, code] of rejected) {
      const response = await postReport(application, module, envelope(module, change));
      assert.equal(response.statusCode, status, `${label}: ${response.body}`);
      assert.equal(errorOf(response), code, label);
    }
    assert.equal(verifyCalls, 1, 'catalog rejections never reach Device');
    assert.deepEqual(await counts(module), before);

    // Structurally invalid envelopes are 400 as well (ESTIMATED with a SENSOR source).
    const inconsistent = await postReport(
      application,
      module,
      envelope(module, { observationSource: 'DEVICE_SENSOR', sequence: 2 }),
    );
    assert.equal(inconsistent.statusCode, 400);

    // The same structural coherence for the rest of quality / source / value combinations.
    const unknownShape = {
      quality: 'UNKNOWN',
      observationSource: 'NONE',
      observationTimeTrust: 'UNAVAILABLE',
      observedAt: null,
      value: null,
    };
    const incoherent: Array<[string, Record<string, unknown>]> = [
      ['UNKNOWN carrying a value', { ...unknownShape, value: STATE }],
      [
        'UNKNOWN with an inference source',
        { ...unknownShape, observationSource: 'DEVICE_INFERENCE' },
      ],
      [
        'UNKNOWN with an observation time',
        { ...unknownShape, observedAt: '2026-12-02T20:00:00.000Z' },
      ],
      ['ESTIMATED without a value', { value: null }],
      ['ESTIMATED with source NONE', { observationSource: 'NONE' }],
      [
        'ESTIMATED with an unavailable clock but an instant',
        { observationTimeTrust: 'UNAVAILABLE' },
      ],
    ];
    for (const [label, change] of incoherent) {
      const response = await postReport(
        application,
        module,
        envelope(module, { ...change, sequence: 2 }),
      );
      assert.equal(response.statusCode, 400, `${label}: ${response.body}`);
    }
    assert.equal(verifyCalls, 1, 'incoherent reports never reach Device');
    assert.deepEqual(await counts(module), before);
  } finally {
    await application.close();
  }
});

test('MEASURED and TRUSTED stay blocked in production even with a permissive catalog', async () => {
  const permissive = createReportedStateCatalog([
    {
      moduleKind: 'SUNROOF',
      schemaKind: 'SUNROOF_STATE',
      schemaVersion: 1,
      qualities: ['MEASURED', 'ESTIMATED', 'UNKNOWN'],
      timeTrust: ['TRUSTED', 'UNTRUSTED', 'UNAVAILABLE'],
      value: z.strictObject({ position: z.enum(['OPEN', 'CLOSED']) }),
    },
  ]);
  const measured = (module: ModuleRef, sequence: number) =>
    envelope(module, {
      sequence,
      quality: 'MEASURED',
      observationSource: 'DEVICE_SENSOR',
      observationTimeTrust: 'TRUSTED',
      value: { position: 'CLOSED' },
    });
  const module = await createModule();
  const application = app({ catalog: permissive });
  const previous = process.env.NODE_ENV;
  try {
    process.env.NODE_ENV = 'production';
    const blocked = await postReport(application, module, measured(module, 1));
    assert.equal(blocked.statusCode, 422, blocked.body);
    assert.equal(errorOf(blocked), 'UNSUPPORTED_REPORTED_STATE');
  } finally {
    if (previous === undefined) delete process.env.NODE_ENV;
    else process.env.NODE_ENV = previous;
  }
  try {
    assert.deepEqual(await counts(module), { states: 0, ledger: 0, revision: 0 });
    // Outside production the same catalog admits it: the block is policy, not a parsing accident.
    const allowed = await postReport(application, module, measured(module, 1));
    assert.equal(allowed.statusCode, 201, allowed.body);
  } finally {
    await application.close();
  }
});

test('the signed identity must name the route module, vehicle and its device', async () => {
  const module = await createModule();
  const application = app();
  try {
    const mismatches: Array<[string, Record<string, unknown>]> = [
      ['vehicleId', { vehicleId: hex() }],
      ['moduleId', { moduleId: hex() }],
      ['deviceId', { deviceId: hex() }],
    ];
    for (const [label, change] of mismatches) {
      const response = await postReport(application, module, envelope(module, change));
      assert.equal(response.statusCode, 400, `${label}: ${response.body}`);
      assert.equal(errorOf(response), 'INVALID_REPORTED_STATE', label);
    }
    // A route module that does not exist for the vehicle is not found.
    const foreign = await postReport(
      application,
      { _id: id(), vehicleId: module.vehicleId, deviceId: module.deviceId },
      envelope(module),
    );
    assert.equal(foreign.statusCode, 404);
    assert.equal(verifyCalls, 0);
    assert.deepEqual(await counts(module), { states: 0, ledger: 0, revision: 0 });
  } finally {
    await application.close();
  }
});

test('appliedConfigurationVersion must exist and is only a claim: appliedConfiguration is never written', async () => {
  const module = await createModule();
  const application = app();
  try {
    const missing = await postReport(
      application,
      module,
      envelope(module, { appliedConfigurationVersion: 1 }),
    );
    assert.equal(missing.statusCode, 422, missing.body);
    assert.equal(errorOf(missing), 'UNKNOWN_CONFIGURATION_VERSION');
    assert.equal(verifyCalls, 0, 'the version is checked before Device is asked');

    await appendModuleConfigurationVersion({
      moduleId: module._id,
      expectedRevision: 0,
      schemaVersion: 1,
      parameters: VALID_PARAMETERS,
      actorUserId: id(),
      catalog: TEST_CONFIGURATION_CATALOG,
    });
    const claimed = await postReport(
      application,
      module,
      envelope(module, { appliedConfigurationVersion: 1 }),
    );
    assert.equal(claimed.statusCode, 201, claimed.body);
    assert.equal(claimed.json().reportedState.appliedConfigurationVersion, 1);
    const raw = await db().collection('vehicle_modules').findOne({ _id: module._id });
    assert.equal(raw?.appliedConfiguration, null);
    assert.equal(raw?.desiredConfigurationVersion, 1);

    const future = await postReport(
      application,
      module,
      envelope(module, { appliedConfigurationVersion: 2, sequence: 2 }),
    );
    assert.equal(future.statusCode, 422);
  } finally {
    await application.close();
  }
});

// ---------------------------------------------------------------------------------------------
// Authorization matrix.
// ---------------------------------------------------------------------------------------------

test('POST needs OWNER or module:configure and GET needs OWNER or module:read; module:actuate grants neither', async () => {
  const module = await createModule();
  const application = app();
  try {
    const post = (userId: string, sequence: number) =>
      postReport(
        application,
        module,
        envelope(module, { sequence, observedAt: `2026-12-02T20:00:0${sequence}.000Z` }),
        { userId },
      );

    assert.equal((await post(OWNER, 1)).statusCode, 201);
    assert.equal((await post(CONFIGURATOR, 2)).statusCode, 201, 'module:configure may report');
    const before = await counts(module);
    const callsBefore = verifyCalls;
    for (const [label, userId] of [
      ['module:read only', READER],
      ['module:actuate only', ACTUATOR],
      ['no membership', hex()],
    ] as const) {
      const denied = await post(userId, 3);
      assert.equal(denied.statusCode, 403, `${label}: ${denied.body}`);
    }
    const ghost = await post(GHOST, 3);
    assert.equal(ghost.statusCode, 404, 'an invisible vehicle looks like a missing resource');
    assert.deepEqual(await counts(module), before);
    assert.equal(
      verifyCalls,
      callsBefore,
      'unauthorized callers never trigger Device verification',
    );

    assert.equal((await getState(application, module, OWNER)).statusCode, 200);
    assert.equal((await getState(application, module, READER)).statusCode, 200);
    for (const userId of [CONFIGURATOR, ACTUATOR, hex()]) {
      assert.equal((await getState(application, module, userId)).statusCode, 403);
    }
    assert.equal((await getState(application, module, GHOST)).statusCode, 404);

    const asked = new Set(permissionCalls.map((call) => call.permission));
    assert.deepEqual([...asked].sort(), ['module:configure', 'module:read']);
    assert.equal(asked.has('module:actuate'), false);
  } finally {
    await application.close();
  }
});

// ---------------------------------------------------------------------------------------------
// Device verification: outside the transaction, authoritative, cross-checked.
// ---------------------------------------------------------------------------------------------

test('Device refusals and outages store nothing and map to their statuses', async () => {
  const module = await createModule();
  const application = app();
  try {
    const expectations: Array<[DeviceStateReportRejectionCode, number]> = [
      ['INVALID_STATE_REPORT', 400],
      ['INVALID_PROOF', 400],
      ['DEVICE_NOT_FOUND', 409],
      ['DEVICE_REVOKED', 409],
      ['DEVICE_COMPROMISED', 409],
      ['DEVICE_NOT_OPERATIONAL', 409],
      ['CREDENTIAL_UNAVAILABLE', 409],
      ['CAPABILITY_EVIDENCE_UNAVAILABLE', 409],
    ];
    for (const [code, status] of expectations) {
      verifyMode = { kind: 'reject', code };
      const response = await postReport(application, module, envelope(module));
      assert.equal(response.statusCode, status, `${code}: ${response.body}`);
      assert.equal(errorOf(response), code);
    }
    verifyMode = { kind: 'unavailable' };
    const outage = await postReport(application, module, envelope(module));
    assert.equal(outage.statusCode, 503, outage.body);
    // Device vouching for something other than what was submitted is an outage, never stored.
    for (const kind of ['wrong-hash', 'wrong-credential'] as const) {
      verifyMode = { kind };
      const mismatch = await postReport(application, module, envelope(module));
      assert.equal(mismatch.statusCode, 503, `${kind}: ${mismatch.body}`);
    }
    assert.deepEqual(await counts(module), { states: 0, ledger: 0, revision: 0 });
    assert.equal(
      await db().collection('automation_idempotency_records').countDocuments({}),
      0,
      'a refused verification leaves no idempotency receipt behind',
    );

    verifyMode = { kind: 'ok' };
    assert.equal((await postReport(application, module, envelope(module))).statusCode, 201);
  } finally {
    await application.close();
  }
});

test('an incomplete or inconsistent Device verification is never stored, whatever it vouches for', async () => {
  const module = await createModule();
  const application = app();
  try {
    const tampered: Array<[string, (honest: Record<string, unknown>) => unknown]> = [
      ['null body', () => null],
      ['empty object', () => ({})],
      [
        'messageHash of another message',
        (r) => ({ ...r, messageHash: `sha256:${'1'.repeat(64)}` }),
      ],
      ['malformed messageHash', (r) => ({ ...r, messageHash: 'sha256:abc' })],
      ['other deviceId', (r) => ({ ...r, deviceId: hex() })],
      ['other vehicleId', (r) => ({ ...r, vehicleId: hex() })],
      ['other moduleId', (r) => ({ ...r, moduleId: hex() })],
      ['other credentialId', (r) => ({ ...r, credentialId: hex() })],
      ['other fingerprint', (r) => ({ ...r, fingerprint: `sha256:${'9'.repeat(64)}` })],
      ['other capabilityKey', (r) => ({ ...r, capabilityKey: 'sunroof.rear' })],
      ['other capabilityKind', (r) => ({ ...r, capabilityKind: 'WINDOW' })],
      ['verified false', (r) => ({ ...r, verified: false })],
      ['other protocol', (r) => ({ ...r, protocol: 'pichu-device-state-report-v2' })],
      ['revoked credential', (r) => ({ ...r, credentialStatus: 'REVOKED' })],
      ['compromised device', (r) => ({ ...r, deviceStatus: 'COMPROMISED' })],
      ['expired evidence', (r) => ({ ...r, capabilityEvidenceStatus: 'EXPIRED' })],
      ['unattested evidence', (r) => ({ ...r, capabilityEvidenceStatus: 'UNATTESTED' })],
      ['unexpected extra field', (r) => ({ ...r, trusted: true })],
      ...Object.keys(
        // Every field of an honest answer is required: dropping any one makes it incomplete.
        {
          verified: 0,
          protocol: 0,
          messageHash: 0,
          deviceId: 0,
          vehicleId: 0,
          moduleId: 0,
          credentialId: 0,
          fingerprint: 0,
          credentialStatus: 0,
          deviceStatus: 0,
          capabilityEvidenceStatus: 0,
          capabilityKey: 0,
          capabilityKind: 0,
          capabilityVersion: 0,
          capabilityManifestId: 0,
          evaluatedAt: 0,
        },
      ).map((field): [string, (honest: Record<string, unknown>) => unknown] => [
        `missing ${field}`,
        (r) => {
          const { [field]: dropped, ...rest } = r;
          void dropped;
          return rest;
        },
      ]),
    ];
    for (const [label, alter] of tampered) {
      verifyMode = { kind: 'tamper', alter };
      const response = await postReport(application, module, envelope(module));
      assert.equal(response.statusCode, 503, `${label}: ${response.body}`);
      assert.equal(errorOf(response), 'UPSTREAM_UNAVAILABLE', label);
    }
    assert.ok(verifyCalls >= tampered.length);
    assert.deepEqual(await counts(module), { states: 0, ledger: 0, revision: 0 });
    assert.equal(await db().collection('automation_idempotency_records').countDocuments({}), 0);
    assert.equal((await bindingsOf(module)).length, 0);

    // The honest answer of the very same report is accepted.
    verifyMode = { kind: 'ok' };
    assert.equal((await postReport(application, module, envelope(module))).statusCode, 201);
  } finally {
    await application.close();
  }
});

test('an unavailable Vehicle fails authorization closed with 503 before Device is consulted', async () => {
  const module = await createModule();
  const application = app();
  try {
    assert.equal((await postReport(application, module, envelope(module))).statusCode, 201);
    const before = await counts(module);
    const callsBefore = verifyCalls;
    vehicleDown = true;
    const post = await postReport(application, module, envelope(module, { sequence: 2 }));
    assert.equal(post.statusCode, 503, post.body);
    assert.equal(errorOf(post), 'UPSTREAM_UNAVAILABLE');
    const read = await getState(application, module);
    assert.equal(read.statusCode, 503, 'no authorization decision, no state');
    assert.equal(errorOf(read), 'UPSTREAM_UNAVAILABLE');
    assert.equal(read.body.includes('reportId'), false, 'nothing of the state leaks on failure');
    assert.equal(verifyCalls, callsBefore);
    assert.deepEqual(await counts(module), before);
  } finally {
    await application.close();
  }
});

test('Device verification runs before and outside the transaction; retirement in between is refused', async () => {
  const module = await createModule();
  const application = app();
  try {
    let sessionDuringVerify: unknown = 'unset';
    onVerify = async () => {
      // The fake runs while the HTTP handler awaits Device: no transaction can be open here, so a
      // module write commits immediately and is visible to the transaction that follows.
      sessionDuringVerify = null;
      await retireVehicleModule({
        moduleId: module._id,
        expectedRevision: 0,
        actorUserId: id(),
        reason: 'ADMINISTRATIVE',
      });
    };
    const response = await postReport(application, module, envelope(module));
    assert.equal(sessionDuringVerify, null);
    assert.equal(response.statusCode, 409, response.body);
    assert.equal(errorOf(response), 'MODULE_RETIRED');
    assert.equal((await counts(module)).states, 0);
    assert.equal((await counts(module)).ledger, 0);

    // A retired module is refused up front, without asking Device.
    onVerify = undefined;
    const callsBefore = verifyCalls;
    const afterRetirement = await postReport(application, module, envelope(module));
    assert.equal(afterRetirement.statusCode, 409);
    assert.equal(verifyCalls, callsBefore);
  } finally {
    await application.close();
  }
});

// ---------------------------------------------------------------------------------------------
// Concurrency.
// ---------------------------------------------------------------------------------------------

test('concurrent submissions of the same report accept it exactly once', async () => {
  const module = await createModule();
  const application = app();
  try {
    const report = envelope(module, { reportId: 'race-same' });
    const responses = await Promise.all(
      Array.from({ length: 6 }, () => postReport(application, module, report)),
    );
    const statuses = responses.map((response) => response.statusCode).sort();
    assert.deepEqual(statuses, [200, 200, 200, 200, 200, 201], JSON.stringify(statuses));
    assert.equal(responses.filter((r) => r.json().outcome === 'ACCEPTED').length, 1);
    assert.equal(responses.filter((r) => r.json().outcome === 'REPLAY').length, 5);
    assert.deepEqual(await counts(module), { states: 1, ledger: 1, revision: 1 });
  } finally {
    await application.close();
  }
});

test('concurrent reports converge on the highest position and never overtake it', async () => {
  const module = await createModule();
  const application = app();
  try {
    const responses = await Promise.all(
      [3, 1, 5, 2, 4].map((sequence) =>
        postReport(
          application,
          module,
          envelope(module, {
            sequence,
            observedAt: `2026-12-02T20:00:0${sequence}.000Z`,
            value: stateOf(['STOPPED', 'OPENING', 'CLOSING', 'FAULT'][sequence % 4] ?? 'STOPPED'),
          }),
        ),
      ),
    );
    for (const response of responses) {
      assert.ok([200, 201].includes(response.statusCode), response.body);
    }
    const outcomes = responses.map((response) => response.json().outcome as string);
    assert.ok(outcomes.every((outcome) => outcome === 'ACCEPTED' || outcome === 'STALE_REPORT'));
    const stored = await projectionOf(module);
    assert.equal(stored?.sequence, 5, 'the highest sequence always wins the projection');
    const accepted = outcomes.filter((outcome) => outcome === 'ACCEPTED').length;
    assert.ok(accepted >= 1);
    assert.equal(stored?.revision, accepted - 1, 'one revision per accepted replacement');
    const ledger = await db()
      .collection('automation_report_dedupe')
      .find({ moduleId: module._id })
      .toArray();
    assert.equal(ledger.length, 5, 'every authenticated report is recorded, stale ones too');
    assert.equal(ledger.filter((entry) => entry.outcome === 'ACCEPTED').length, accepted);
    assert.equal(ledger.filter((entry) => entry.outcome === 'STALE_REPORT').length, 5 - accepted);
    assert.equal(new Set(ledger.map((entry) => entry.sequence)).size, ledger.length);
    assert.equal((await bindingsOf(module)).length, 1, 'one boot, one binding');
  } finally {
    await application.close();
  }
});

test('two reports for the same position: one wins, the other is a SEQUENCE_CONFLICT', async () => {
  const module = await createModule();
  const application = app();
  try {
    const [a, b] = await Promise.all([
      postReport(application, module, envelope(module, { reportId: 'twin-a' })),
      postReport(
        application,
        module,
        envelope(module, { reportId: 'twin-b', value: { ...STATE, motion: 'CLOSING' } }),
      ),
    ]);
    assert.deepEqual([a.statusCode, b.statusCode].sort(), [201, 409]);
    const loser = a.statusCode === 409 ? a : b;
    assert.equal(errorOf(loser), 'SEQUENCE_CONFLICT');
    assert.deepEqual(await counts(module), { states: 1, ledger: 1, revision: 1 });
  } finally {
    await application.close();
  }
});

test('a report racing retirement is either stored before it or refused after it', async () => {
  const application = app();
  try {
    for (let iteration = 0; iteration < 6; iteration += 1) {
      const module = await createModule();
      const [reported, retired] = await Promise.allSettled([
        postReport(application, module, envelope(module)),
        retireVehicleModule({
          moduleId: module._id,
          expectedRevision: 0,
          actorUserId: id(),
          reason: 'ADMINISTRATIVE',
        }),
      ]);
      assert.equal(reported.status, 'fulfilled');
      const response = reported.status === 'fulfilled' ? reported.value : undefined;
      const raw = await db().collection('vehicle_modules').findOne({ _id: module._id });
      const state = await counts(module);
      if (retired.status === 'fulfilled') {
        assert.equal(raw?.status, 'RETIRED');
        assert.equal(response?.statusCode, 409, response?.body);
        assert.equal(state.states, 0, 'nothing is stored on a retired module');
        assert.equal(state.ledger, 0);
      } else {
        assert.equal(response?.statusCode, 201, response?.body);
        assert.notEqual(raw?.status, 'RETIRED');
        assert.equal(state.states, 1);
        assert.equal(state.ledger, 1);
      }
    }
  } finally {
    await application.close();
  }
});

// ---------------------------------------------------------------------------------------------
// Device-wide boot identity, position uniqueness and order across the modules of one device.
// ---------------------------------------------------------------------------------------------

const MOTIONS = ['STOPPED', 'OPENING', 'CLOSING', 'FAULT'] as const;

/** A report of `module` whose observation is distinct per (motion) so it is never NO_CHANGE. */
function bootReport(
  module: ModuleRef,
  bootCounter: number,
  sequence: number,
  motion: (typeof MOTIONS)[number] = 'OPENING',
  overrides: Record<string, unknown> = {},
) {
  return envelope(module, {
    bootId: `boot-${bootCounter}`,
    bootCounter,
    sequence,
    value: stateOf(motion),
    ...overrides,
  });
}

async function snapshotOf(module: ModuleRef, sibling?: ModuleRef) {
  const modules = [module, ...(sibling ? [sibling] : [])];
  return {
    ledger: await deviceLedgerOf(module),
    bindings: await bindingsOf(module),
    barrier: await barrierRevision(module),
    projections: await Promise.all(modules.map((owner) => projectionOf(owner))),
    revisions: await Promise.all(modules.map(async (owner) => (await counts(owner)).revision)),
  };
}

test('a bootCounter cannot map to two bootIds, nor a bootId to two counters, across modules', async () => {
  const a = await createModule();
  const b = await createSiblingModule(a);
  const application = app();
  try {
    assert.equal((await postReport(application, a, bootReport(a, 1, 1))).statusCode, 201);
    const before = await snapshotOf(a, b);
    assert.equal(before.bindings.length, 1);

    const sameCounterOtherBoot = await postReport(
      application,
      b,
      bootReport(b, 1, 2, 'CLOSING', { bootId: 'boot-forged' }),
    );
    assert.equal(sameCounterOtherBoot.statusCode, 409, sameCounterOtherBoot.body);
    assert.equal(errorOf(sameCounterOtherBoot), 'BOOT_CONFLICT');

    const sameBootOtherCounter = await postReport(
      application,
      b,
      bootReport(b, 2, 2, 'CLOSING', { bootId: 'boot-1' }),
    );
    assert.equal(sameBootOtherCounter.statusCode, 409, sameBootOtherCounter.body);
    assert.equal(errorOf(sameBootOtherCounter), 'BOOT_CONFLICT');

    assert.deepEqual(await snapshotOf(a, b), before, 'a rejected report writes nothing at all');
  } finally {
    await application.close();
  }
});

test('a report position (bootCounter, sequence) and a reportId are unique across the modules of a device', async () => {
  const a = await createModule();
  const b = await createSiblingModule(a);
  const elsewhere = await createModule();
  const application = app();
  try {
    const first = bootReport(a, 1, 1);
    assert.equal((await postReport(application, a, first)).statusCode, 201);
    const before = await snapshotOf(a, b);

    const samePosition = await postReport(application, b, bootReport(b, 1, 1, 'CLOSING'));
    assert.equal(samePosition.statusCode, 409, samePosition.body);
    assert.equal(errorOf(samePosition), 'SEQUENCE_CONFLICT');

    const sameReportId = await postReport(
      application,
      b,
      bootReport(b, 1, 2, 'CLOSING', { reportId: first.reportId }),
    );
    assert.equal(sameReportId.statusCode, 409, sameReportId.body);
    assert.equal(errorOf(sameReportId), 'REPORT_ID_CONFLICT');
    assert.deepEqual(await snapshotOf(a, b), before);

    // The same position and reportId belong to the device: another device is unaffected.
    const other = await postReport(
      application,
      elsewhere,
      bootReport(elsewhere, 1, 1, 'OPENING', { reportId: first.reportId }),
    );
    assert.equal(other.statusCode, 201, other.body);
  } finally {
    await application.close();
  }
});

test('a delayed report of an older boot is STALE_REPORT in every module and never replaces a projection', async () => {
  const a = await createModule();
  const b = await createSiblingModule(a);
  const c = await createSiblingModule(a, 'sunroof.third');
  const application = app();
  try {
    // c already applied boot 40; a and b have no state yet.
    assert.equal(
      (await postReport(application, c, bootReport(c, 40, 1, 'CLOSING'))).statusCode,
      201,
    );
    assert.equal(
      (await postReport(application, a, bootReport(a, 42, 1, 'OPENING'))).statusCode,
      201,
    );
    const projectionA = await projectionOf(a);
    const projectionC = await projectionOf(c);

    // Module b never reported: the stale report leaves it without projection.
    const delayedB = bootReport(b, 41, 1, 'FAULT');
    const staleB = await postReport(application, b, delayedB);
    assert.equal(staleB.statusCode, 200, staleB.body);
    assert.equal(staleB.json().outcome, 'STALE_REPORT');
    assert.equal(staleB.json().reportedState, null);
    assert.equal(await projectionOf(b), null, 'no projection is created by a stale report');

    // Module c has a boot-40 projection: boot 41 must not replace it either.
    const delayedC = bootReport(c, 41, 2, 'STOPPED');
    const staleC = await postReport(application, c, delayedC);
    assert.equal(staleC.json().outcome, 'STALE_REPORT');
    assert.equal(staleC.json().reportedState.bootCounter, 40);
    assert.deepEqual(await projectionOf(c), projectionC);
    assert.deepEqual(await projectionOf(a), projectionA);

    // Identity and position are durable: both stale reports are in the ledger and bound.
    const recorded = await deviceLedgerOf(a);
    assert.deepEqual(
      recorded.map((entry) => [entry.bootCounter, entry.outcome]),
      [
        [40, 'ACCEPTED'],
        [41, 'STALE_REPORT'],
        [41, 'STALE_REPORT'],
        [42, 'ACCEPTED'],
      ],
    );
    assert.deepEqual(
      (await bindingsOf(a)).map((binding) => [binding.bootCounter, binding.bootId]),
      [
        [40, 'boot-40'],
        [41, 'boot-41'],
        [42, 'boot-42'],
      ],
    );

    // A stale report replays as REPLAY and writes nothing; its binding blocks forged boots.
    const afterStale = await snapshotOf(a, b);
    const replay = await postReport(application, b, delayedB);
    assert.equal(replay.json().outcome, 'REPLAY');
    assert.equal(replay.json().reportedState, null);
    assert.deepEqual(await snapshotOf(a, b), afterStale);
    const forged = await postReport(
      application,
      b,
      bootReport(b, 41, 3, 'STOPPED', { bootId: 'boot-forged-41' }),
    );
    assert.equal(errorOf(forged), 'BOOT_CONFLICT');

    const read = (await getState(application, b)).json();
    assert.equal(read.reportedState, null);
  } finally {
    await application.close();
  }
});

test('within the current boot each module orders by its own sequence cursor', async () => {
  const a = await createModule();
  const b = await createSiblingModule(a);
  const application = app();
  try {
    const outcome = async (module: ModuleRef, sequence: number, motion: (typeof MOTIONS)[number]) =>
      (await postReport(application, module, bootReport(module, 42, sequence, motion))).json()
        .outcome as string;

    assert.equal(await outcome(a, 5, 'OPENING'), 'ACCEPTED');
    // b's sequence 2 is lower than a's 5 but b has not observed anything in boot 42: accepted.
    assert.equal(await outcome(b, 2, 'OPENING'), 'ACCEPTED');
    // Now each module's own cursor decides.
    assert.equal(await outcome(b, 1, 'CLOSING'), 'STALE_REPORT');
    assert.equal(await outcome(a, 3, 'CLOSING'), 'STALE_REPORT');
    assert.equal(await outcome(a, 6, 'CLOSING'), 'ACCEPTED');
    assert.equal(await outcome(b, 4, 'CLOSING'), 'ACCEPTED');

    assert.equal((await projectionOf(a))?.sequence, 6);
    assert.equal((await projectionOf(b))?.sequence, 4);
    assert.equal((await projectionOf(a))?.revision, 1);
    assert.equal((await projectionOf(b))?.revision, 1);
    const ledger = await deviceLedgerOf(a);
    assert.deepEqual(
      ledger.map((entry) => [entry.sequence, entry.outcome]),
      [
        [1, 'STALE_REPORT'],
        [2, 'ACCEPTED'],
        [3, 'STALE_REPORT'],
        [4, 'ACCEPTED'],
        [5, 'ACCEPTED'],
        [6, 'ACCEPTED'],
      ],
    );
    assert.equal((await bindingsOf(a)).length, 1);
  } finally {
    await application.close();
  }
});

test('a pure replay and a NO_CHANGE differ: replay writes nothing, NO_CHANGE records new evidence only', async () => {
  const a = await createModule();
  const application = app();
  try {
    const first = bootReport(a, 3, 1, 'OPENING');
    assert.equal((await postReport(application, a, first)).statusCode, 201);
    const projection = await projectionOf(a);
    const afterFirst = await snapshotOf(a);

    assert.equal((await postReport(application, a, first)).json().outcome, 'REPLAY');
    assert.deepEqual(await snapshotOf(a), afterFirst, 'REPLAY: nothing changes, barrier included');

    const heartbeat = await postReport(application, a, bootReport(a, 3, 2, 'OPENING'));
    assert.equal(heartbeat.json().outcome, 'NO_CHANGE');
    assert.deepEqual(await projectionOf(a), projection, 'NO_CHANGE keeps receivedAt and revision');
    const afterHeartbeat = await snapshotOf(a);
    assert.equal(afterHeartbeat.ledger.length, 2, 'NO_CHANGE records the new reportId');
    assert.equal(afterHeartbeat.barrier, 2, 'new evidence takes the device barrier');
    assert.equal(afterHeartbeat.revisions[0], (afterFirst.revisions[0] ?? 0) + 1);
  } finally {
    await application.close();
  }
});

test('credential rotation continues the boot: no boot identity reset, no new binding', async () => {
  const a = await createModule();
  const b = await createSiblingModule(a);
  const application = app();
  try {
    assert.equal(
      (await postReport(application, a, bootReport(a, 42, 1, 'OPENING'))).statusCode,
      201,
    );
    const rotated = {
      credentialId: hex(),
      credentialFingerprint: `sha256:${'e'.repeat(64)}`,
    };
    // Same observation, new credential: not a NO_CHANGE (the emitter changes), same boot binding.
    const sameBoot = await postReport(application, a, bootReport(a, 42, 2, 'OPENING', rotated));
    assert.equal(sameBoot.statusCode, 201, sameBoot.body);
    assert.equal(sameBoot.json().outcome, 'ACCEPTED');
    assert.equal(
      sameBoot.json().reportedState.emitter.credentialFingerprint,
      rotated.credentialFingerprint,
    );
    // The rotated credential also serves the sibling module in the same boot.
    const sibling = await postReport(application, b, bootReport(b, 42, 3, 'CLOSING', rotated));
    assert.equal(sibling.statusCode, 201, sibling.body);
    assert.equal((await bindingsOf(a)).length, 1, 'rotation never creates or changes a boot');

    // A rotation is not a reset: a restarted counter or a forged boot is still refused.
    const reset = await postReport(
      application,
      a,
      bootReport(a, 1, 1, 'STOPPED', { ...rotated, bootId: 'boot-reset' }),
    );
    assert.equal(reset.json().outcome, 'STALE_REPORT');
    assert.equal((await projectionOf(a))?.bootCounter, 42);
    const forged = await postReport(
      application,
      a,
      bootReport(a, 42, 4, 'STOPPED', { ...rotated, bootId: 'boot-reset' }),
    );
    assert.equal(errorOf(forged), 'BOOT_CONFLICT');
  } finally {
    await application.close();
  }
});

test('a new boot racing an old boot in different modules never lets the old boot overtake', async () => {
  const application = app();
  try {
    for (let iteration = 0; iteration < 8; iteration += 1) {
      const a = await createModule();
      const b = await createSiblingModule(a);
      const [fresh, old] = await Promise.all([
        postReport(application, a, bootReport(a, 42, 1, 'OPENING')),
        postReport(application, b, bootReport(b, 41, 1, 'CLOSING')),
      ]);
      assert.equal(fresh.statusCode, 201, fresh.body);
      assert.equal(fresh.json().outcome, 'ACCEPTED');
      assert.ok([200, 201].includes(old.statusCode), old.body);
      assert.ok(['ACCEPTED', 'STALE_REPORT'].includes(old.json().outcome as string));

      const ledger = await deviceLedgerOf(a);
      assert.equal(ledger.length, 2, 'both authenticated reports are recorded exactly once');
      const oldEntry = ledger.find((entry) => entry.bootCounter === 41);
      const freshEntry = ledger.find((entry) => entry.bootCounter === 42);
      assert.ok(oldEntry && freshEntry);
      if (old.json().outcome === 'ACCEPTED') {
        assert.ok(
          oldEntry.recordedAt.getTime() <= freshEntry.recordedAt.getTime(),
          'the old boot was applied before the new boot was recorded',
        );
        assert.equal((await projectionOf(b))?.bootCounter, 41);
      } else {
        assert.equal(oldEntry.outcome, 'STALE_REPORT');
        assert.equal(await projectionOf(b), null);
      }
      assert.equal((await projectionOf(a))?.bootCounter, 42);
      assert.equal((await bindingsOf(a)).length, 2);
    }
  } finally {
    await application.close();
  }
});

test('concurrent modules of one device cannot bind a boot twice or share a position', async () => {
  const application = app();
  try {
    for (let iteration = 0; iteration < 6; iteration += 1) {
      const a = await createModule();
      const b = await createSiblingModule(a);
      const [one, two] = await Promise.all([
        postReport(application, a, bootReport(a, 7, 1, 'OPENING', { bootId: 'boot-x' })),
        postReport(application, b, bootReport(b, 7, 2, 'CLOSING', { bootId: 'boot-y' })),
      ]);
      assert.deepEqual([one.statusCode, two.statusCode].sort(), [201, 409], one.body + two.body);
      assert.equal(errorOf(one.statusCode === 409 ? one : two), 'BOOT_CONFLICT');
      assert.equal((await bindingsOf(a)).length, 1, 'exactly one boot for counter 7');
      assert.equal((await deviceLedgerOf(a)).length, 1);

      const c = await createModule();
      const d = await createSiblingModule(c);
      const [first, second] = await Promise.all([
        postReport(application, c, bootReport(c, 7, 1, 'OPENING')),
        postReport(application, d, bootReport(d, 7, 1, 'CLOSING')),
      ]);
      assert.deepEqual([first.statusCode, second.statusCode].sort(), [201, 409]);
      assert.equal(errorOf(first.statusCode === 409 ? first : second), 'SEQUENCE_CONFLICT');
      assert.equal((await deviceLedgerOf(c)).length, 1);
    }

    // Many modules' reports of one boot converge: unique positions, one binding, one barrier id.
    const base = await createModule();
    const modules = [
      base,
      ...(await Promise.all(
        ['sunroof.s1', 'sunroof.s2', 'sunroof.s3'].map((key) => createSiblingModule(base, key)),
      )),
    ];
    const responses = await Promise.all(
      Array.from({ length: 12 }, (_, index) => {
        const module = modules[index % modules.length]!;
        return postReport(
          application,
          module,
          bootReport(module, 9, index, MOTIONS[(index >> 2) % 4], {
            observedAt: `2026-12-02T20:00:${String(10 + index).padStart(2, '0')}.000Z`,
          }),
        );
      }),
    );
    for (const response of responses)
      assert.ok([200, 201].includes(response.statusCode), response.body);
    const ledger = await deviceLedgerOf(base);
    assert.equal(ledger.length, 12);
    assert.equal(new Set(ledger.map((entry) => entry.sequence)).size, 12);
    assert.equal((await bindingsOf(base)).length, 1);
    for (const module of modules) {
      const own = ledger.filter((entry) => entry.moduleId.equals(module._id));
      const top = Math.max(...own.map((entry) => entry.sequence as number));
      assert.equal((await projectionOf(module))?.sequence, top, 'each module keeps its newest');
    }
  } finally {
    await application.close();
  }
});

test('a failure after the ledger, binding, barrier and projection writes rolls everything back', async () => {
  const a = await createModule();
  const b = await createSiblingModule(a);
  const application = app();
  const original = AutomationIdempotencyRecordModel.create.bind(AutomationIdempotencyRecordModel);
  try {
    assert.equal(
      (await postReport(application, a, bootReport(a, 1, 1, 'OPENING'))).statusCode,
      201,
    );
    const before = await snapshotOf(a, b);
    const receiptsBefore = await db()
      .collection('automation_idempotency_records')
      .countDocuments({});

    // A new boot, applied to a module with a projection: every write kind is exercised before the
    // idempotency receipt fails the transaction.
    const failing = bootReport(a, 2, 0, 'CLOSING');
    (AutomationIdempotencyRecordModel as { create: unknown }).create = async () => {
      throw new Error('receipt write failed');
    };
    const failed = await postReport(application, a, failing, { key: 'rollback-key' });
    (AutomationIdempotencyRecordModel as { create: unknown }).create = original;
    assert.equal(failed.statusCode, 503, failed.body);

    assert.deepEqual(
      await snapshotOf(a, b),
      before,
      'ledger, bindings, barrier, projection, revision',
    );
    assert.equal(
      await db().collection('automation_idempotency_records').countDocuments({}),
      receiptsBefore,
    );

    // Nothing was consumed: the same report is accepted afterwards.
    const retry = await postReport(application, a, failing, { key: 'rollback-key' });
    assert.equal(retry.statusCode, 201, retry.body);
    assert.equal(retry.json().outcome, 'ACCEPTED');
    assert.equal((await bindingsOf(a)).length, 2);
  } finally {
    (AutomationIdempotencyRecordModel as { create: unknown }).create = original;
    await application.close();
  }
});

// ---------------------------------------------------------------------------------------------
// GET: derived freshness and validity.
// ---------------------------------------------------------------------------------------------

test('GET without a report is empty and carries no invented state', async () => {
  const module = await createModule();
  const application = app();
  try {
    const response = await getState(application, module);
    assert.equal(response.statusCode, 200, response.body);
    const body = response.json();
    assert.equal(body.reportedState, null);
    assert.equal(body.freshness, null);
    assert.equal(body.validity.emitterCredentialCurrent, false, 'no report, no current emitter');
    assert.notEqual(body.validity.validity, 'VALID');

    assert.equal((await inject(application, 'GET', reportedStateUrl(module))).statusCode, 400);
    assert.equal(
      (await inject(application, 'GET', `${reportedStateUrl(module)}?userId=${OWNER}&x=1`))
        .statusCode,
      400,
    );
    const unknown = await inject(
      application,
      'GET',
      `/vehicles/${module.vehicleId}/modules/${hex()}/reported-state?userId=${OWNER}`,
    );
    assert.equal(unknown.statusCode, 404);
  } finally {
    await application.close();
  }
});

test('GET derives freshness and validity at read time and never confirms physical state from an inference', async () => {
  const module = await createModule();
  const application = app();
  try {
    assert.equal((await postReport(application, module, envelope(module))).statusCode, 201);
    const response = await getState(application, module);
    assert.equal(response.statusCode, 200, response.body);
    const body = response.json();
    assert.equal(body.reportedState.quality, 'ESTIMATED');
    assert.equal(body.reportedState.value.position, 'UNKNOWN');
    assert.equal(body.freshness.temporalFreshness, 'UNKNOWN', 'an untrusted clock is never fresh');
    assert.equal(body.freshness.confirmsPhysicalState, false);
    assert.equal(body.validity.validity, 'VALID');
    assert.equal(body.validity.emitterCredentialCurrent, true);
    assert.equal(response.body.includes('relayUserId'), false);
    assert.equal(response.body.includes(OWNER), false);
    assert.equal(
      Object.keys((await projectionOf(module)) ?? {}).some((key) =>
        /fresh|stale|validity/i.test(key),
      ),
      false,
      'freshness and validity are never persisted',
    );

    capabilitiesMode = 'other-credential';
    const rotated = await getState(application, module);
    assert.equal(rotated.json().validity.validity, 'EVIDENCE_NOT_CURRENT');
    assert.equal(rotated.json().validity.emitterCredentialCurrent, false);
    assert.equal(rotated.json().reportedState.reportId, body.reportedState.reportId);

    capabilitiesMode = 'invalidated';
    assert.equal(
      (await getState(application, module)).json().validity.validity,
      'EVIDENCE_NOT_CURRENT',
    );

    capabilitiesMode = 'throw';
    const unverifiable = await getState(application, module);
    assert.equal(
      unverifiable.statusCode,
      200,
      'a Device outage degrades the read, it does not fail it',
    );
    assert.equal(unverifiable.json().validity.validity, 'UNVERIFIABLE');
    assert.equal(unverifiable.json().validity.upstreamStatus, 'UNAVAILABLE');
    assert.equal(unverifiable.json().reportedState.reportId, body.reportedState.reportId);
  } finally {
    await application.close();
  }
});

type Transform = (base: DeviceCapabilitiesRecord) => DeviceCapabilitiesRecord;

const invalidated =
  (reason: 'DEVICE_REVOKED' | 'DEVICE_COMPROMISED' | 'CREDENTIAL_REVOKED' | 'CREDENTIAL_ROTATED') =>
  (base: DeviceCapabilitiesRecord): DeviceCapabilitiesRecord['evidence'] => ({
    ...base.evidence,
    status: 'INVALIDATED',
    operational: false,
    invalidationReason: reason,
    invalidatedAt: base.evidence.evaluatedAt,
  });

const READ_SCENARIOS: Array<{
  label: string;
  transform: Transform;
  expect: {
    deviceStatus?: string;
    credentialStatus?: string;
    emitterCredentialCurrent: boolean;
    capabilityEvidenceStatus: string;
  };
  /** Automation clock shift in ms (the manifest expires 60 s after Device evaluated it). */
  clockShiftMs?: number;
}> = [
  {
    label: 'credential revoked',
    transform: (base) => ({
      ...base,
      credential: { ...base.credential, status: 'REVOKED', usable: false },
      evidence: invalidated('CREDENTIAL_REVOKED')(base),
    }),
    expect: {
      credentialStatus: 'REVOKED',
      emitterCredentialCurrent: true,
      capabilityEvidenceStatus: 'INVALIDATED',
    },
  },
  {
    label: 'credential expired',
    transform: (base) => ({
      ...base,
      deviceOperational: true,
      credential: { ...base.credential, status: 'EXPIRED', usable: false },
      evidence: { ...base.evidence, status: 'UNVERIFIABLE', operational: false },
    }),
    expect: {
      credentialStatus: 'EXPIRED',
      emitterCredentialCurrent: true,
      capabilityEvidenceStatus: 'UNVERIFIABLE',
    },
  },
  {
    label: 'device compromised',
    transform: (base) => ({
      ...base,
      deviceStatus: 'COMPROMISED',
      deviceOperational: false,
      credential: { ...base.credential, usable: false },
      evidence: invalidated('DEVICE_COMPROMISED')(base),
    }),
    expect: {
      deviceStatus: 'COMPROMISED',
      emitterCredentialCurrent: true,
      capabilityEvidenceStatus: 'INVALIDATED',
    },
  },
  {
    label: 'device revoked',
    transform: (base) => ({
      ...base,
      deviceStatus: 'REVOKED',
      deviceOperational: false,
      credential: { ...base.credential, status: 'REVOKED', usable: false },
      evidence: invalidated('DEVICE_REVOKED')(base),
    }),
    expect: {
      deviceStatus: 'REVOKED',
      credentialStatus: 'REVOKED',
      emitterCredentialCurrent: true,
      capabilityEvidenceStatus: 'INVALIDATED',
    },
  },
  {
    label: 'credential rotated (new credential, attested again)',
    transform: (base) => {
      const credentialId = hex();
      const fingerprint = `sha256:${'c'.repeat(64)}`;
      return {
        ...base,
        credential: { ...base.credential, credentialId, fingerprint },
        evidence: {
          ...base.evidence,
          manifest: base.evidence.manifest && {
            ...base.evidence.manifest,
            credentialId,
            credentialFingerprint: fingerprint,
          },
        },
      };
    },
    expect: { emitterCredentialCurrent: false, capabilityEvidenceStatus: 'VERIFIED' },
  },
  {
    label: 'credential rotated (evidence invalidated until re-attested)',
    transform: (base) => ({
      ...base,
      credential: {
        ...base.credential,
        credentialId: hex(),
        fingerprint: `sha256:${'d'.repeat(64)}`,
      },
      // INVALIDATED keeps the old manifest as historical context only.
      evidence: invalidated('CREDENTIAL_ROTATED')(base),
    }),
    expect: { emitterCredentialCurrent: false, capabilityEvidenceStatus: 'INVALIDATED' },
  },
  {
    label: 'capability evidence expired at Device',
    transform: (base) => ({
      ...base,
      evidence: {
        ...base.evidence,
        status: 'EXPIRED',
        operational: false,
        manifest: base.evidence.manifest && {
          ...base.evidence.manifest,
          expiresAt: new Date(Date.parse(base.evidence.evaluatedAt) - 1_000).toISOString(),
        },
      },
    }),
    expect: { emitterCredentialCurrent: true, capabilityEvidenceStatus: 'EXPIRED' },
  },
  {
    label: 'capability evidence expired by the time Automation reads it',
    transform: (base) => base,
    clockShiftMs: 5 * 60_000,
    expect: { emitterCredentialCurrent: true, capabilityEvidenceStatus: 'VERIFIED' },
  },
  {
    label: 'capability evidence unattested again',
    transform: (base) => ({
      ...base,
      evidence: { ...base.evidence, status: 'UNATTESTED', operational: false, manifest: null },
    }),
    expect: { emitterCredentialCurrent: true, capabilityEvidenceStatus: 'UNATTESTED' },
  },
  {
    label: 'capability withdrawn by a later manifest',
    transform: (base) => ({
      ...base,
      evidence: {
        ...base.evidence,
        manifest: base.evidence.manifest && {
          ...base.evidence.manifest,
          capabilities: base.evidence.manifest.capabilities.map((item) => ({
            ...item,
            capabilityKey: 'sunroof.rear',
          })),
        },
      },
    }),
    expect: { emitterCredentialCurrent: true, capabilityEvidenceStatus: 'VERIFIED' },
  },
];

test('GET keeps the historical declaration but never calls it current evidence once identity, credential, device or capabilities change', async () => {
  const module = await createModule();
  const application = app();
  try {
    assert.equal((await postReport(application, module, envelope(module))).statusCode, 201);
    const stored = await projectionOf(module);
    const countsBefore = await counts(module);
    const ledgerBefore = await deviceLedgerOf(module);
    assert.equal(verifyCalls, 1);
    const baseline = (await getState(application, module)).json();
    assert.equal(baseline.validity.validity, 'VALID');

    for (const scenario of READ_SCENARIOS) {
      capabilitiesTransform = scenario.transform;
      clockNow = () => new Date(Date.now() + (scenario.clockShiftMs ?? 0));
      const response = await getState(application, module);
      assert.equal(response.statusCode, 200, `${scenario.label}: ${response.body}`);
      const body = response.json();
      const label = scenario.label;

      // Current evidence: never VALID, and it says why.
      assert.equal(body.validity.validity, 'EVIDENCE_NOT_CURRENT', label);
      assert.equal(body.validity.upstreamStatus, 'AVAILABLE', label);
      assert.equal(
        body.validity.emitterCredentialCurrent,
        scenario.expect.emitterCredentialCurrent,
        label,
      );
      assert.equal(
        body.validity.capabilityEvidenceStatus,
        scenario.expect.capabilityEvidenceStatus,
        label,
      );
      if (scenario.expect.deviceStatus) {
        assert.equal(body.validity.deviceStatus, scenario.expect.deviceStatus, label);
      }
      if (scenario.expect.credentialStatus) {
        assert.equal(body.validity.credentialStatus, scenario.expect.credentialStatus, label);
      }
      assert.equal(body.freshness.confirmsPhysicalState, false, label);

      // Historical authenticity: the stored declaration and the emitter evidence at acceptance
      // are exactly what was verified then; the current credential never replaces them.
      assert.equal(body.reportedState.reportId, baseline.reportedState.reportId, label);
      assert.deepEqual(body.reportedState.emitter, baseline.reportedState.emitter, label);
      assert.equal(body.reportedState.emitter.credentialId, CREDENTIAL_ID, label);
      assert.equal(body.reportedState.emitter.credentialFingerprint, FINGERPRINT, label);
      assert.deepEqual(body.reportedState.value, STATE, label);
    }

    // A read never re-verifies a signature (with an old or a new credential) and writes nothing.
    assert.equal(verifyCalls, 1, 'GET never calls Device signature verification');
    assert.deepEqual(await projectionOf(module), stored);
    assert.deepEqual(await counts(module), countsBefore);
    assert.deepEqual(await deviceLedgerOf(module), ledgerBefore);

    // Once the world is back to the verified credential, the same stored report is VALID again;
    // validity is derived, never persisted.
    capabilitiesTransform = null;
    clockNow = () => new Date();
    assert.equal((await getState(application, module)).json().validity.validity, 'VALID');
  } finally {
    await application.close();
  }
});

test('GET after Device cannot be consulted never asserts current evidence; a missing device record is unverifiable too', async () => {
  const module = await createModule();
  const application = app();
  try {
    assert.equal((await postReport(application, module, envelope(module))).statusCode, 201);
    for (const mode of ['throw', 'missing'] as const) {
      capabilitiesMode = mode;
      const response = await getState(application, module);
      assert.equal(response.statusCode, 200, `${mode}: ${response.body}`);
      const { validity, reportedState } = response.json();
      assert.equal(validity.validity, 'UNVERIFIABLE', mode);
      assert.equal(validity.upstreamStatus, 'UNAVAILABLE', mode);
      for (const field of [
        'deviceStatus',
        'credentialStatus',
        'emitterCredentialCurrent',
        'capabilityEvidenceStatus',
      ]) {
        assert.equal(validity[field], null, `${mode}: ${field} is not asserted`);
      }
      assert.equal(reportedState.reportId, 'rep-' + reportCounter, 'the declaration is kept');
    }
    assert.equal(verifyCalls, 1);
  } finally {
    await application.close();
  }
});

test('GET after module retirement or a configuration change keeps the declaration without claiming more', async () => {
  const module = await createModule();
  const application = app();
  try {
    await appendModuleConfigurationVersion({
      moduleId: module._id,
      expectedRevision: 0,
      schemaVersion: 1,
      parameters: VALID_PARAMETERS,
      actorUserId: id(),
      catalog: TEST_CONFIGURATION_CATALOG,
    });
    const claimed = await postReport(
      application,
      module,
      envelope(module, { appliedConfigurationVersion: 1 }),
    );
    assert.equal(claimed.statusCode, 201, claimed.body);

    // A newer desired configuration does not make the stored claim current or applied.
    const revision = (await counts(module)).revision ?? 0;
    await appendModuleConfigurationVersion({
      moduleId: module._id,
      expectedRevision: revision,
      schemaVersion: 1,
      parameters: { ventPositionPercent: 50, closeOnRain: false },
      actorUserId: id(),
      catalog: TEST_CONFIGURATION_CATALOG,
    });
    const afterConfig = (await getState(application, module)).json();
    assert.equal(afterConfig.reportedState.appliedConfigurationVersion, 1);
    assert.equal(afterConfig.validity.validity, 'VALID');
    const raw = await db().collection('vehicle_modules').findOne({ _id: module._id });
    assert.equal(
      await db().collection(ModuleConfigurationModel.collection.name).countDocuments({
        moduleId: module._id,
      }),
      2,
      'a newer configuration version exists than the one the device claimed',
    );
    assert.equal(raw?.appliedConfiguration, null, 'the claim is not an applied configuration');
    assert.equal(raw?.desiredOperationalState, null);

    // A report may not claim a version this module does not have, even after the change.
    const future = await postReport(
      application,
      module,
      envelope(module, { appliedConfigurationVersion: 3, sequence: 2 }),
    );
    assert.equal(future.statusCode, 422);

    const stored = await projectionOf(module);
    await retireVehicleModule({
      moduleId: module._id,
      expectedRevision: (await counts(module)).revision ?? 0,
      actorUserId: id(),
      reason: 'ADMINISTRATIVE',
    });
    const retired = await getState(application, module);
    assert.equal(retired.statusCode, 200, retired.body);
    const body = retired.json();
    assert.equal(body.reportedState.reportId, stored?.reportId, 'history is readable');
    assert.equal(body.validity.moduleStatus, 'RETIRED');
    assert.equal(body.validity.validity, 'EVIDENCE_NOT_CURRENT');
    assert.equal(body.validity.effectiveAvailability.status, 'RETIRED');
    assert.deepEqual(await projectionOf(module), stored);
  } finally {
    await application.close();
  }
});

test('after the credential was revoked or the device compromised, replaying a stored report is refused and the declaration stays readable but not current', async () => {
  const module = await createModule();
  const application = app();
  try {
    const report = envelope(module);
    assert.equal((await postReport(application, module, report)).statusCode, 201);
    const stored = await projectionOf(module);
    const before = await counts(module);
    const callsBefore = verifyCalls;

    for (const code of [
      'CREDENTIAL_UNAVAILABLE',
      'DEVICE_COMPROMISED',
      'DEVICE_REVOKED',
    ] as const) {
      verifyMode = { kind: 'reject', code };
      const replay = await postReport(application, module, report);
      assert.equal(replay.statusCode, 409, `${code}: ${replay.body}`);
      assert.equal(errorOf(replay), code);
    }
    assert.equal(verifyCalls, callsBefore + 3, 'authenticity is checked again, never assumed');
    assert.deepEqual(await counts(module), before);
    assert.deepEqual(await projectionOf(module), stored);

    capabilitiesTransform = (base) => ({
      ...base,
      deviceStatus: 'COMPROMISED',
      deviceOperational: false,
      credential: { ...base.credential, usable: false },
      evidence: invalidated('DEVICE_COMPROMISED')(base),
    });
    const read = (await getState(application, module)).json();
    assert.equal(read.reportedState.reportId, report.reportId);
    assert.equal(read.validity.validity, 'EVIDENCE_NOT_CURRENT');
  } finally {
    await application.close();
  }
});

test('a fresh MEASURED trusted observation confirms the state only in a non-production catalog, and goes stale', async () => {
  const permissive = createReportedStateCatalog([
    {
      moduleKind: 'SUNROOF',
      schemaKind: 'SUNROOF_STATE',
      schemaVersion: 1,
      qualities: ['MEASURED'],
      timeTrust: ['TRUSTED'],
      value: z.strictObject({ position: z.enum(['OPEN', 'CLOSED']) }),
    },
  ]);
  const module = await createModule();
  const application = app({ catalog: permissive });
  try {
    const base = new Date('2026-12-02T20:00:10.000Z');
    clockNow = () => base;
    const posted = await postReport(
      application,
      module,
      envelope(module, {
        quality: 'MEASURED',
        observationSource: 'DEVICE_SENSOR',
        observationTimeTrust: 'TRUSTED',
        observedAt: '2026-12-02T20:00:09.000Z',
        value: { position: 'CLOSED' },
      }),
    );
    assert.equal(posted.statusCode, 201, posted.body);
    const fresh = (await getState(application, module)).json();
    assert.equal(fresh.freshness.temporalFreshness, 'FRESH');
    assert.equal(fresh.freshness.confirmsPhysicalState, true);

    clockNow = () => new Date(base.getTime() + 10 * 60_000);
    const stale = (await getState(application, module)).json();
    assert.equal(stale.freshness.temporalFreshness, 'STALE');
    assert.equal(stale.freshness.confirmsPhysicalState, false);
    assert.equal(stale.reportedState.reportId, fresh.reportedState.reportId);
  } finally {
    await application.close();
  }
});

// ---------------------------------------------------------------------------------------------
// ODM guards.
// ---------------------------------------------------------------------------------------------

test('the dedupe ledger accepts only the branded save inside a transaction and no other write', async () => {
  const module = await createModule();
  const document = () =>
    new AutomationReportDedupeModel({
      moduleId: module._id,
      vehicleId: module.vehicleId,
      deviceId: module.deviceId,
      reportId: 'direct-1',
      messageHash: `sha256:${'c'.repeat(64)}`,
      bootId: 'boot-a',
      bootCounter: 1,
      sequence: 1,
      outcome: 'ACCEPTED',
      recordedAt: new Date(),
    });
  await assert.rejects(document().save(), AutomationWriteProtectionError);
  await assert.rejects(
    document().save({ validateBeforeSave: false }),
    AutomationWriteProtectionError,
  );
  await assert.rejects(
    authorizeReportedStateIngestionWrite(document()).save(),
    AutomationWriteProtectionError,
    'branded but outside a transaction session',
  );
  await assert.rejects(
    runInAutomationTransaction((session) =>
      AutomationReportDedupeModel.create([document()], { session }),
    ),
    AutomationWriteProtectionError,
    'in a transaction but without the ingestion brand',
  );
  for (const attempt of [
    () => AutomationReportDedupeModel.insertMany([document()]),
    () => AutomationReportDedupeModel.insertOne(document().toObject()),
    () => AutomationReportDedupeModel.updateOne({}, { $set: { outcome: 'NO_CHANGE' } }),
    () => AutomationReportDedupeModel.updateMany({}, { $set: { outcome: 'NO_CHANGE' } }),
    () => AutomationReportDedupeModel.findOneAndUpdate({}, { $set: { sequence: 9 } }),
    () => AutomationReportDedupeModel.replaceOne({}, document().toObject()),
    () => AutomationReportDedupeModel.deleteOne({}),
    () => AutomationReportDedupeModel.deleteMany({}),
    () =>
      AutomationReportDedupeModel.bulkWrite([{ insertOne: { document: document().toObject() } }]),
  ]) {
    await assert.rejects(attempt(), AutomationWriteProtectionError);
  }
  assert.equal(await db().collection('automation_report_dedupe').countDocuments({}), 0);

  // The indexes carry no TTL: dedupe history is durable and bounded only by its own policy.
  const indexes = await db().collection('automation_report_dedupe').indexes();
  assert.ok(indexes.every((index) => index.expireAfterSeconds === undefined));
  assert.deepEqual(indexes.map((index) => index.name).sort(), [
    '_id_',
    'automation_report_dedupe_boot_counter_unique',
    'automation_report_dedupe_boot_id_unique',
    'automation_report_dedupe_device_position_unique',
    'automation_report_dedupe_device_report_unique',
    'automation_report_dedupe_module_cursor_idx',
  ]);
});

test('the boot binding is append-only and only the branded in-transaction save creates it', async () => {
  const module = await createModule();
  const binding = () =>
    new AutomationBootBindingModel({
      deviceId: module.deviceId,
      vehicleId: module.vehicleId,
      bootId: 'boot-a',
      bootCounter: 1,
      recordedAt: new Date(),
    });
  await assert.rejects(binding().save(), AutomationWriteProtectionError);
  await assert.rejects(
    authorizeReportedStateIngestionWrite(binding()).save(),
    AutomationWriteProtectionError,
    'branded but outside a transaction session',
  );
  await assert.rejects(
    runInAutomationTransaction((session) =>
      AutomationBootBindingModel.create([binding()], { session }),
    ),
    AutomationWriteProtectionError,
    'in a transaction but without the ingestion brand',
  );
  for (const attempt of [
    () => AutomationBootBindingModel.insertMany([binding()]),
    () => AutomationBootBindingModel.updateOne({}, { $set: { bootId: 'other' } }),
    () => AutomationBootBindingModel.updateMany({}, { $set: { bootCounter: 9 } }),
    () => AutomationBootBindingModel.findOneAndUpdate({}, { $set: { bootCounter: 9 } }),
    () => AutomationBootBindingModel.replaceOne({}, binding().toObject()),
    () => AutomationBootBindingModel.deleteOne({}),
    () => AutomationBootBindingModel.deleteMany({}),
    () => AutomationBootBindingModel.bulkWrite([{ insertOne: { document: binding().toObject() } }]),
  ]) {
    await assert.rejects(attempt(), AutomationWriteProtectionError);
  }
  assert.equal(await db().collection('automation_report_dedupe').countDocuments({}), 0);
});

test('the dedupe indexes make report id, position and boot identity unique per DEVICE at the database level', async () => {
  const module = await createModule();
  const sibling = await createSiblingModule(module);
  const otherDevice = await createModule();
  const ledger = db().collection('automation_report_dedupe');
  const duplicateKey = (error: unknown) => {
    assert.equal((error as { code?: unknown }).code, 11000);
    return true;
  };
  const entry = (
    owner: ModuleRef,
    reportId: string,
    sequence: number,
    bootCounter = 1,
    bootId = `boot-${bootCounter}`,
  ) => ({
    recordKind: 'REPORT',
    moduleId: owner._id,
    vehicleId: owner.vehicleId,
    deviceId: owner.deviceId,
    reportId,
    messageHash: `sha256:${'d'.repeat(64)}`,
    bootId,
    bootCounter,
    sequence,
    outcome: 'ACCEPTED',
    recordedAt: new Date(),
  });
  const binding = (owner: ModuleRef, bootCounter: number, bootId: string) => ({
    recordKind: 'BOOT_BINDING',
    deviceId: owner.deviceId,
    vehicleId: owner.vehicleId,
    bootId,
    bootCounter,
    recordedAt: new Date(),
  });

  await ledger.insertOne(entry(module, 'r1', 1));
  // The same reportId or position is refused in the OTHER module of the same device ...
  for (const duplicate of [
    entry(module, 'r1', 2),
    entry(sibling, 'r1', 2),
    entry(module, 'r2', 1),
    entry(sibling, 'r2', 1),
  ]) {
    await assert.rejects(ledger.insertOne(duplicate), duplicateKey);
  }
  // ... but not in another device, another boot or another sequence.
  await ledger.insertOne(entry(otherDevice, 'r1', 1));
  await ledger.insertOne(entry(sibling, 'r3', 1, 2));
  await ledger.insertOne(entry(sibling, 'r4', 2));
  assert.equal(await ledger.countDocuments({ reportId: { $type: 'string' } }), 4);

  // Boot bindings: one counter per boot id and one boot id per counter, device-wide.
  await ledger.insertOne(binding(module, 1, 'boot-1'));
  for (const duplicate of [binding(module, 1, 'boot-other'), binding(module, 7, 'boot-1')]) {
    await assert.rejects(ledger.insertOne(duplicate), duplicateKey);
  }
  await ledger.insertOne(binding(otherDevice, 1, 'boot-1'));
  await ledger.insertOne(binding(module, 2, 'boot-2'));
  assert.equal(await ledger.countDocuments({ recordKind: 'BOOT_BINDING' }), 3);
  // A binding document is outside the report indexes: several can coexist without reportId.
  assert.equal(await ledger.countDocuments({}), 7);
});

test('the projection update guard only admits the branded, revision-pinned, forward replacement', async () => {
  const module = await createModule();
  const application = app();
  try {
    assert.equal((await postReport(application, module, envelope(module))).statusCode, 201);
  } finally {
    await application.close();
  }
  const stored = await projectionOf(module);
  assert.ok(stored);
  const pinned = {
    _id: stored._id,
    moduleId: module._id,
    vehicleId: module.vehicleId,
    deviceId: module.deviceId,
    revision: 0,
  };
  const validSet = {
    schemaKind: stored.schemaKind,
    schemaVersion: stored.schemaVersion,
    quality: stored.quality,
    value: stored.value,
    observationSource: stored.observationSource,
    observedAt: stored.observedAt,
    observationTimeTrust: stored.observationTimeTrust,
    receivedAt: stored.receivedAt,
    emitter: stored.emitter,
    transport: stored.transport,
    reportId: stored.reportId,
    bootId: stored.bootId,
    bootCounter: stored.bootCounter,
    sequence: stored.sequence,
    commandId: stored.commandId,
    appliedConfigurationVersion: stored.appliedConfigurationVersion,
  };
  const brandedAttempts: Array<() => Promise<unknown>> = [
    // Not branded at all.
    () => ReportedStateModel.updateOne(pinned, { $set: validSet, $inc: { revision: 1 } }),
    // Branded, but not pinned to revision / ids.
    () =>
      authorizeReportedStateIngestionWrite(
        ReportedStateModel.updateOne(
          { _id: stored._id },
          { $set: validSet, $inc: { revision: 1 } },
        ),
      ),
    () =>
      authorizeReportedStateIngestionWrite(
        ReportedStateModel.updateOne(
          { _id: stored._id, moduleId: module._id, vehicleId: module.vehicleId, revision: 0 },
          { $set: validSet, $inc: { revision: 1 } },
        ),
      ),
    // Branded, pinned, but changing something that is not part of the projection.
    () =>
      authorizeReportedStateIngestionWrite(
        ReportedStateModel.updateOne(pinned, {
          $set: { ...validSet, moduleId: id() },
          $inc: { revision: 1 },
        }),
      ),
    () =>
      authorizeReportedStateIngestionWrite(
        ReportedStateModel.updateOne(pinned, {
          $set: { quality: 'UNKNOWN' },
          $inc: { revision: 1 },
        }),
      ),
    // Branded, pinned, but violating the observation invariants.
    () =>
      authorizeReportedStateIngestionWrite(
        ReportedStateModel.updateOne(pinned, {
          $set: { ...validSet, quality: 'MEASURED' },
          $inc: { revision: 1 },
        }),
      ),
    // Upserts and bulk shapes.
    () =>
      authorizeReportedStateIngestionWrite(
        ReportedStateModel.updateOne(
          pinned,
          { $set: validSet, $inc: { revision: 1 } },
          { upsert: true },
        ),
      ),
    () => ReportedStateModel.updateMany({}, { $set: validSet }),
    () => ReportedStateModel.deleteOne(pinned),
  ];
  for (const [index, attempt] of brandedAttempts.entries()) {
    await assert.rejects(
      attempt(),
      AutomationWriteProtectionError,
      `attempt ${index} must be rejected by the write guard`,
    );
  }
  assert.deepEqual(await projectionOf(module), stored);
});

function projectionDocument(module: ModuleRef, overrides: Record<string, unknown> = {}) {
  return new ReportedStateModel({
    moduleId: module._id,
    vehicleId: module.vehicleId,
    deviceId: module.deviceId,
    schemaKind: 'SUNROOF_STATE',
    schemaVersion: 1,
    quality: 'ESTIMATED',
    value: STATE,
    observationSource: 'DEVICE_INFERENCE',
    observedAt: new Date('2026-12-02T20:00:00.000Z'),
    observationTimeTrust: 'UNTRUSTED',
    receivedAt: new Date(),
    emitter: {
      type: 'DEVICE',
      deviceId: module.deviceId,
      credentialId: new Types.ObjectId(CREDENTIAL_ID),
      credentialFingerprint: FINGERPRINT,
    },
    transport: { channel: 'PHONE_RELAY_BLE', relayUserId: id() },
    reportId: 'direct-state',
    bootId: 'boot-a',
    bootCounter: 1,
    sequence: 1,
    ...overrides,
  });
}

test('reported_states has no write path but the branded ingestion save and CAS, in or out of a transaction', async () => {
  const module = await createModule();
  const other = await createModule();
  const application = app();
  try {
    assert.equal((await postReport(application, module, envelope(module))).statusCode, 201);
  } finally {
    await application.close();
  }
  const stored = await projectionOf(module);
  assert.ok(stored);
  const existing = async () => {
    const found = await ReportedStateModel.findOne({ moduleId: module._id });
    assert.ok(found);
    return found;
  };
  const inTransaction = (build: (session: ClientSession) => Promise<unknown>) =>
    runInAutomationTransaction(build);
  const brand = authorizeReportedStateIngestionWrite;
  const pinned = {
    _id: stored._id,
    moduleId: module._id,
    vehicleId: module.vehicleId,
    deviceId: module.deviceId,
    revision: 0,
  };

  const attempts: Array<[string, () => Promise<unknown>]> = [
    ['save', () => projectionDocument(other).save()],
    [
      'save without validation',
      () => projectionDocument(other).save({ validateBeforeSave: false }),
    ],
    [
      'branded save outside a transaction',
      () => brand(projectionDocument(other)).save({ validateBeforeSave: false }),
    ],
    [
      'unbranded create inside a transaction',
      () =>
        inTransaction((session) =>
          ReportedStateModel.create([projectionDocument(other)], { session }),
        ),
    ],
    [
      'unbranded save inside a transaction',
      () => inTransaction((session) => projectionDocument(other).save({ session })),
    ],
    [
      'branded save without validation of an invalid source',
      () =>
        inTransaction((session) =>
          brand(projectionDocument(other, { observationSource: 'DEVICE_SENSOR' })).save({
            session,
            validateBeforeSave: false,
          }),
        ),
    ],
    [
      'branded save without validation of an UNKNOWN carrying a value',
      () =>
        inTransaction((session) =>
          brand(
            projectionDocument(other, {
              quality: 'UNKNOWN',
              observationSource: 'NONE',
              observationTimeTrust: 'UNAVAILABLE',
              observedAt: null,
            }),
          ).save({ session, validateBeforeSave: false }),
        ),
    ],
    [
      'branded save without validation starting above revision 0',
      () =>
        inTransaction((session) =>
          brand(projectionDocument(other, { revision: 4 })).save({
            session,
            validateBeforeSave: false,
          }),
        ),
    ],
    ['insertMany', () => ReportedStateModel.insertMany([projectionDocument(other).toObject()])],
    ['insertOne', () => ReportedStateModel.insertOne(projectionDocument(other).toObject())],
    [
      'bulkWrite insertOne',
      () =>
        ReportedStateModel.bulkWrite([
          { insertOne: { document: projectionDocument(other).toObject() } },
        ]),
    ],
    [
      'bulkWrite updateOne',
      () =>
        ReportedStateModel.bulkWrite([
          {
            updateOne: { filter: pinned, update: { $set: { sequence: 9 }, $inc: { revision: 1 } } },
          },
        ]),
    ],
    [
      'bulkWrite replaceOne with upsert',
      () =>
        ReportedStateModel.bulkWrite([
          {
            replaceOne: {
              filter: { moduleId: other._id },
              replacement: projectionDocument(other).toObject(),
              upsert: true,
            },
          },
        ]),
    ],
    [
      'findOneAndUpdate with upsert',
      () =>
        ReportedStateModel.findOneAndUpdate(
          { moduleId: other._id },
          { $set: { sequence: 3 } },
          { upsert: true },
        ),
    ],
    [
      'branded findOneAndUpdate with upsert',
      () =>
        brand(
          ReportedStateModel.findOneAndUpdate(
            pinned,
            { $set: { sequence: 3 }, $inc: { revision: 1 } },
            { upsert: true },
          ),
        ),
    ],
    ['findOneAndReplace', () => ReportedStateModel.findOneAndReplace(pinned, {})],
    ['findByIdAndUpdate', () => ReportedStateModel.findByIdAndUpdate(stored._id, { sequence: 9 })],
    ['updateMany', () => ReportedStateModel.updateMany({}, { $set: { sequence: 9 } })],
    ['replaceOne', () => ReportedStateModel.replaceOne(pinned, {})],
    ['findOneAndDelete', () => ReportedStateModel.findOneAndDelete(pinned)],
    ['deleteOne', () => ReportedStateModel.deleteOne(pinned)],
    ['deleteMany', () => ReportedStateModel.deleteMany({})],
    [
      'document save after a change',
      async () => {
        const document = await existing();
        document.set('sequence', 99);
        return document.save();
      },
    ],
    ['document updateOne', async () => (await existing()).updateOne({ $set: { sequence: 99 } })],
    ['document deleteOne', async () => (await existing()).deleteOne()],
    // Writes that never touch the lifecycle, the rules or the module: reports own none of them.
    [
      'module appliedConfiguration',
      () =>
        VehicleModuleModel.updateOne(
          { _id: module._id },
          { $set: { appliedConfiguration: { version: 1 } } },
        ),
    ],
    [
      'module desiredOperationalState',
      () =>
        VehicleModuleModel.updateOne(
          { _id: module._id },
          { $set: { desiredOperationalState: { value: 'OPEN' } } },
        ),
    ],
  ];
  for (const [label, attempt] of attempts) {
    await assert.rejects(attempt(), AutomationWriteProtectionError, label);
  }
  assert.deepEqual(await projectionOf(module), stored);
  assert.equal(await db().collection('reported_states').countDocuments({}), 1);
  assert.equal(await db().collection('reported_states').countDocuments({ moduleId: other._id }), 0);
  const raw = await db().collection('vehicle_modules').findOne({ _id: module._id });
  assert.equal(raw?.appliedConfiguration, null);
  assert.equal(raw?.desiredOperationalState, null);
});

test('the append-only ledger and boot bindings reject every other write path, validation bypasses included', async () => {
  const module = await createModule();
  const application = app();
  try {
    assert.equal((await postReport(application, module, envelope(module))).statusCode, 201);
  } finally {
    await application.close();
  }
  const ledger = db().collection('automation_report_dedupe');
  const before = await ledger.find({}).sort({ recordKind: 1 }).toArray();
  assert.equal(before.length, 2, 'one report and one boot binding');
  const report = await AutomationReportDedupeModel.findOne({ reportId: { $type: 'string' } });
  const binding = await AutomationBootBindingModel.findOne({ recordKind: 'BOOT_BINDING' });
  assert.ok(report && binding);
  const brand = authorizeReportedStateIngestionWrite;
  const reportDocument = (overrides: Record<string, unknown> = {}) =>
    new AutomationReportDedupeModel({
      moduleId: module._id,
      vehicleId: module.vehicleId,
      deviceId: module.deviceId,
      reportId: 'direct-ledger',
      messageHash: `sha256:${'c'.repeat(64)}`,
      bootId: 'boot-z',
      bootCounter: 5,
      sequence: 5,
      outcome: 'ACCEPTED',
      recordedAt: new Date(),
      ...overrides,
    });
  const bindingDocument = (overrides: Record<string, unknown> = {}) =>
    new AutomationBootBindingModel({
      deviceId: module.deviceId,
      vehicleId: module.vehicleId,
      bootId: 'boot-z',
      bootCounter: 5,
      recordedAt: new Date(),
      ...overrides,
    });
  const attempts: Array<[string, () => Promise<unknown>]> = [
    [
      'branded report save without validation, invalid bootCounter',
      () =>
        runInAutomationTransaction((session) =>
          brand(reportDocument({ bootCounter: 0 })).save({ session, validateBeforeSave: false }),
        ),
    ],
    [
      'branded report save without validation, negative sequence',
      () =>
        runInAutomationTransaction((session) =>
          brand(reportDocument({ sequence: -1 })).save({ session, validateBeforeSave: false }),
        ),
    ],
    [
      'branded binding save without validation, invalid bootCounter',
      () =>
        runInAutomationTransaction((session) =>
          brand(bindingDocument({ bootCounter: 0 })).save({
            session,
            validateBeforeSave: false,
          }),
        ),
    ],
    ['report insertOne', () => AutomationReportDedupeModel.insertOne(reportDocument().toObject())],
    ['binding insertOne', () => AutomationBootBindingModel.insertOne(bindingDocument().toObject())],
    [
      'report bulkWrite upsert',
      () =>
        AutomationReportDedupeModel.bulkWrite([
          {
            updateOne: {
              filter: { reportId: 'direct-ledger' },
              update: { $set: { outcome: 'NO_CHANGE' } },
              upsert: true,
            },
          },
        ]),
    ],
    [
      'report findOneAndUpdate with upsert',
      () =>
        AutomationReportDedupeModel.findOneAndUpdate(
          { reportId: 'direct-ledger' },
          { $set: { outcome: 'NO_CHANGE' } },
          { upsert: true },
        ),
    ],
    ['report findOneAndReplace', () => AutomationReportDedupeModel.findOneAndReplace({}, {})],
    ['binding findOneAndReplace', () => AutomationBootBindingModel.findOneAndReplace({}, {})],
    ['report findOneAndDelete', () => AutomationReportDedupeModel.findOneAndDelete({})],
    ['binding findOneAndDelete', () => AutomationBootBindingModel.findOneAndDelete({})],
    ['report document updateOne', () => report.updateOne({ $set: { outcome: 'NO_CHANGE' } })],
    ['binding document updateOne', () => binding.updateOne({ $set: { bootCounter: 9 } })],
    ['report document deleteOne', () => report.deleteOne()],
    ['binding document deleteOne', () => binding.deleteOne()],
    [
      'report document save after a change',
      () => {
        report.set('outcome', 'STALE_REPORT');
        return report.save();
      },
    ],
  ];
  for (const [label, attempt] of attempts) {
    await assert.rejects(attempt(), AutomationWriteProtectionError, label);
  }
  assert.deepEqual(await ledger.find({}).sort({ recordKind: 1 }).toArray(), before);
});

// ---------------------------------------------------------------------------------------------
// Swagger.
// ---------------------------------------------------------------------------------------------

test('Swagger documents the reported-state operations', async () => {
  const application = app();
  try {
    const response = await application.inject({ method: 'GET', url: '/docs/json' });
    assert.equal(response.statusCode, 200);
    const docs = response.json<{
      paths: Record<string, Record<string, { operationId?: string; tags?: string[] }>>;
    }>();
    const path = docs.paths['/vehicles/{vehicleId}/modules/{moduleId}/reported-state'];
    assert.ok(path);
    assert.equal(path.post?.operationId, 'reportedStateAccept');
    assert.equal(path.get?.operationId, 'reportedStateGet');
    assert.deepEqual(path.post?.tags, ['ReportedState']);
  } finally {
    await application.close();
  }
});

// ---------------------------------------------------------------------------------------------
// Migration tkt-021-reported-state-ingestion.
// ---------------------------------------------------------------------------------------------

async function runCli(args: string[]): Promise<{ code: number | null; output: string }> {
  assert.ok(mongo);
  const child = spawn(
    process.execPath,
    ['--import', 'tsx', 'src/scripts/automation-reported-state-migration.ts', ...args],
    {
      cwd: serviceRoot,
      env: {
        ...process.env,
        NODE_ENV: 'test',
        DATABASE_URL: mongo.uri,
        INTERNAL_AUTH_KEYRING_JSON: '[]',
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    },
  );
  let output = '';
  child.stdout.on('data', (chunk: Buffer) => (output += chunk.toString()));
  child.stderr.on('data', (chunk: Buffer) => (output += chunk.toString()));
  const code = await new Promise<number | null>((resolve) => child.once('exit', resolve));
  return { code, output };
}

const markers = () => db().collection<{ _id: string }>(AUTOMATION_MIGRATION_COLLECTION);

test('the reported-state migration is additive, idempotent, verifies indexes and gates readiness', async () => {
  assert.equal(AUTOMATION_REPORTED_STATE_MIGRATION_ID, 'tkt-021-reported-state-ingestion');
  await assertAutomationDatabaseReady();
  const ledger = db().collection('automation_report_dedupe');

  // Remove the marker and the dedupe collection: a deployment that predates TKT-021.
  await markers().deleteOne({ _id: AUTOMATION_REPORTED_STATE_MIGRATION_ID });
  await ledger.drop();
  await assert.rejects(assertAutomationDatabaseReady(), AutomationSchemaNotReadyError);
  const before = await preflightAutomationReportedStateMigration(db());
  assert.equal(before.canMigrateSafely, true);
  assert.equal(before.migrationRecorded, false);
  assert.equal(before.missingIndexes.length, 5);
  assert.deepEqual(before.legacyIndexes, []);
  assert.equal(
    (await db().listCollections({ name: 'automation_report_dedupe' }).toArray()).length,
    0,
    'preflight is read-only',
  );
  assert.equal((await postflightAutomationReportedStateMigration(db())).ready, false);

  const first = await applyAutomationReportedStateMigration(db());
  assert.equal(first.applied, true);
  assert.deepEqual(await postflightAutomationReportedStateMigration(db()), {
    ready: true,
    migrationRecorded: true,
    issues: [],
  });
  await assertAutomationDatabaseReady();
  assert.equal(await markers().countDocuments({ _id: AUTOMATION_REPORTED_STATE_MIGRATION_ID }), 1);

  const second = await applyAutomationReportedStateMigration(db());
  assert.equal(second.applied, false);
  assert.equal(second.report.missingIndexes.length, 0);
  assert.equal(await markers().countDocuments({ _id: AUTOMATION_REPORTED_STATE_MIGRATION_ID }), 1);
});

test('the reported-state migration blocks on legacy documents, TTL and conflicting indexes without recording the marker', async () => {
  const states = db().collection('reported_states');
  const ledger = db().collection('automation_report_dedupe');
  await markers().deleteOne({ _id: AUTOMATION_REPORTED_STATE_MIGRATION_ID });
  try {
    // A TKT-018-shaped document has no verified credential, boot counter or schema.
    const module = await createModule();
    await states.insertOne({
      moduleId: module._id,
      vehicleId: module.vehicleId,
      deviceId: module.deviceId,
      quality: 'UNKNOWN',
      value: null,
      observationSource: 'NONE',
      observedAt: null,
      observationTimeTrust: 'UNAVAILABLE',
      receivedAt: new Date(),
      emitter: { type: 'DEVICE', deviceId: module.deviceId, credentialId: null, keyId: null },
      transport: { channel: 'PHONE_RELAY_BLE', relayUserId: id() },
      reportId: 'legacy',
      bootId: 'legacy',
      sequence: 0,
      revision: 0,
    });
    const report = await preflightAutomationReportedStateMigration(db());
    assert.equal(report.canMigrateSafely, false);
    assert.equal(report.legacyReportedStates, 1);
    await assert.rejects(
      applyAutomationReportedStateMigration(db()),
      AutomationMigrationBlockedError,
    );
    assert.equal(
      await markers().countDocuments({ _id: AUTOMATION_REPORTED_STATE_MIGRATION_ID }),
      0,
    );
    assert.equal(
      await states.countDocuments({}),
      1,
      'the legacy document is left for manual review',
    );
    await states.deleteMany({});

    await ledger.createIndex({ recordedAt: 1 }, { name: 'illegal_ttl', expireAfterSeconds: 60 });
    await assert.rejects(
      applyAutomationReportedStateMigration(db()),
      AutomationMigrationBlockedError,
    );
    assert.equal(
      await markers().countDocuments({ _id: AUTOMATION_REPORTED_STATE_MIGRATION_ID }),
      0,
    );
    await ledger.dropIndex('illegal_ttl');

    // A missing critical index is recreated; a same-key index under another name is a conflict.
    await ledger.dropIndex('automation_report_dedupe_module_cursor_idx');
    await ledger.createIndex(
      { moduleId: 1, bootCounter: 1, sequence: 1 },
      { name: 'renamed_position_unique', unique: true },
    );
    const conflicting = await preflightAutomationReportedStateMigration(db());
    assert.equal(conflicting.canMigrateSafely, false);
    await assert.rejects(
      applyAutomationReportedStateMigration(db()),
      AutomationMigrationBlockedError,
    );
    await ledger.dropIndex('renamed_position_unique');

    const repaired = await applyAutomationReportedStateMigration(db());
    assert.equal(repaired.applied, true);
    await assertAutomationDatabaseReady();
  } finally {
    await states.deleteMany({});
    await applyAutomationReportedStateMigration(db()).catch(() => undefined);
  }
});

test('the reported-state migration replaces the module-scoped ledger indexes by device-scoped ones and backfills boot bindings', async () => {
  const ledger = db().collection('automation_report_dedupe');
  const legacyIndexes = async () => {
    await ledger.createIndex(
      { moduleId: 1, reportId: 1 },
      { name: 'automation_report_dedupe_report_unique', unique: true },
    );
    await ledger.createIndex(
      { moduleId: 1, bootCounter: 1, sequence: 1 },
      { name: 'automation_report_dedupe_position_unique', unique: true },
    );
    await ledger.createIndex(
      { moduleId: 1, bootId: 1 },
      { name: 'automation_report_dedupe_boot_idx' },
    );
  };
  const resetLegacyLedger = async () => {
    await markers().deleteOne({ _id: AUTOMATION_REPORTED_STATE_MIGRATION_ID });
    await ledger.drop();
    await legacyIndexes();
  };
  const device = id();
  const vehicle = id();
  const first = id();
  const second = id();
  const legacyDocument = (
    moduleId: Types.ObjectId,
    reportId: string,
    bootId: string,
    bootCounter: number,
    sequence: number,
  ) => ({
    moduleId,
    vehicleId: vehicle,
    deviceId: device,
    reportId,
    messageHash: `sha256:${'f'.repeat(64)}`,
    bootId,
    bootCounter,
    sequence,
    outcome: 'ACCEPTED',
    recordedAt: new Date(`2026-12-02T20:00:0${sequence}.000Z`),
  });
  try {
    await resetLegacyLedger();
    await ledger.insertMany([
      legacyDocument(first, 'r1', 'boot-1', 1, 1),
      legacyDocument(first, 'r2', 'boot-1', 1, 2),
      legacyDocument(second, 'r3', 'boot-2', 2, 1),
    ]);
    await assert.rejects(assertAutomationDatabaseReady(), AutomationSchemaNotReadyError);

    const preflight = await preflightAutomationReportedStateMigration(db());
    assert.equal(preflight.canMigrateSafely, true, JSON.stringify(preflight.conflicts));
    assert.equal(preflight.dedupeDocuments, 3);
    assert.equal(preflight.legacyIndexes.length, 3);
    assert.equal(preflight.missingIndexes.length, 5);
    assert.equal(preflight.missingBootBindings, 2);
    assert.equal((await postflightAutomationReportedStateMigration(db())).ready, false);

    const applied = await applyAutomationReportedStateMigration(db());
    assert.equal(applied.applied, true);
    await assertAutomationDatabaseReady();
    assert.deepEqual(
      (await ledger.indexes()).map((index) => index.name).sort(),
      [
        '_id_',
        'automation_report_dedupe_boot_counter_unique',
        'automation_report_dedupe_boot_id_unique',
        'automation_report_dedupe_device_position_unique',
        'automation_report_dedupe_device_report_unique',
        'automation_report_dedupe_module_cursor_idx',
      ],
      'legacy indexes are dropped only after the device-scoped ones exist',
    );
    const bindings = await ledger
      .find({ recordKind: 'BOOT_BINDING' })
      .sort({ bootCounter: 1 })
      .toArray();
    assert.deepEqual(
      bindings.map((binding) => [binding.bootCounter, binding.bootId]),
      [
        [1, 'boot-1'],
        [2, 'boot-2'],
      ],
    );
    assert.equal(
      await ledger.countDocuments({
        reportId: { $type: 'string' },
        recordKind: { $exists: false },
      }),
      3,
      'ledger reports are never rewritten',
    );
    assert.deepEqual(await postflightAutomationReportedStateMigration(db()), {
      ready: true,
      migrationRecorded: true,
      issues: [],
    });
    assert.equal((await applyAutomationReportedStateMigration(db())).applied, false);
    assert.equal(await ledger.countDocuments({ recordKind: 'BOOT_BINDING' }), 2);

    // Data that the device-wide uniqueness would reject blocks the migration, changing nothing.
    const conflicts: Array<[string, Array<ReturnType<typeof legacyDocument>>]> = [
      [
        'the same reportId in two modules',
        [
          legacyDocument(first, 'dup', 'boot-1', 1, 1),
          legacyDocument(second, 'dup', 'boot-1', 1, 2),
        ],
      ],
      [
        'the same position in two modules',
        [legacyDocument(first, 'p1', 'boot-1', 1, 1), legacyDocument(second, 'p2', 'boot-1', 1, 1)],
      ],
      [
        'one counter with two boot ids',
        [
          legacyDocument(first, 'c1', 'boot-1', 1, 1),
          legacyDocument(second, 'c2', 'boot-other', 1, 2),
        ],
      ],
      [
        'one boot id with two counters',
        [legacyDocument(first, 'b1', 'boot-1', 1, 1), legacyDocument(second, 'b2', 'boot-1', 2, 1)],
      ],
    ];
    for (const [label, documents] of conflicts) {
      await resetLegacyLedger();
      await ledger.insertMany(documents);
      const report = await preflightAutomationReportedStateMigration(db());
      assert.equal(report.canMigrateSafely, false, label);
      await assert.rejects(
        applyAutomationReportedStateMigration(db()),
        AutomationMigrationBlockedError,
        label,
      );
      assert.equal(
        (await ledger.indexes()).filter((index) => index.unique && index.name !== '_id_').length,
        2,
        `${label}: the legacy indexes are untouched`,
      );
      assert.equal(await ledger.countDocuments({ recordKind: 'BOOT_BINDING' }), 0, label);
      assert.equal(
        await markers().countDocuments({ _id: AUTOMATION_REPORTED_STATE_MIGRATION_ID }),
        0,
        label,
      );
    }
  } finally {
    await ledger.drop().catch(() => undefined);
    await applyAutomationReportedStateMigration(db());
  }
});

test('the reported-state migration preserves every marker, fails readiness closed and records its marker only after the indexes verify', async () => {
  const ledger = db().collection('automation_report_dedupe');
  const before = await markers().find({}).sort({ _id: 1 }).toArray();
  const own = before.find((marker) => marker._id === AUTOMATION_REPORTED_STATE_MIGRATION_ID);
  assert.ok(own, 'the marker is recorded by the suite setup');
  assert.ok(before.length >= 4, 'foundation, http, rules and reported-state markers coexist');

  // Re-applying never rewrites any marker (appliedAt included).
  assert.equal((await applyAutomationReportedStateMigration(db())).applied, false);
  assert.deepEqual(await markers().find({}).sort({ _id: 1 }).toArray(), before);

  // A recorded marker does not make a damaged index set ready: readiness fails closed ...
  try {
    await ledger.dropIndex('automation_report_dedupe_device_position_unique');
    await assert.rejects(assertAutomationDatabaseReady(), AutomationSchemaNotReadyError);
    const postflight = await postflightAutomationReportedStateMigration(db());
    assert.equal(postflight.ready, false);
    assert.equal(postflight.migrationRecorded, true);
    assert.ok(postflight.issues.length > 0);

    // ... and apply restores the exact index without touching any marker.
    const repaired = await applyAutomationReportedStateMigration(db());
    assert.equal(repaired.applied, true);
    await assertAutomationDatabaseReady();
    assert.deepEqual(await markers().find({}).sort({ _id: 1 }).toArray(), before);
  } finally {
    await applyAutomationReportedStateMigration(db()).catch(() => undefined);
  }

  // The marker is recorded only after verification: a blocked run leaves it absent, and the
  // other migrations' markers stay intact.
  await markers().deleteOne({ _id: AUTOMATION_REPORTED_STATE_MIGRATION_ID });
  await ledger.createIndex({ recordedAt: 1 }, { name: 'illegal_ttl', expireAfterSeconds: 60 });
  try {
    await assert.rejects(
      applyAutomationReportedStateMigration(db()),
      AutomationMigrationBlockedError,
    );
    assert.equal(
      await markers().countDocuments({ _id: AUTOMATION_REPORTED_STATE_MIGRATION_ID }),
      0,
    );
    assert.deepEqual(
      await markers()
        .find({ _id: { $ne: AUTOMATION_REPORTED_STATE_MIGRATION_ID } })
        .sort({ _id: 1 })
        .toArray(),
      before.filter((marker) => marker._id !== AUTOMATION_REPORTED_STATE_MIGRATION_ID),
    );
  } finally {
    await ledger.dropIndex('illegal_ttl');
    await applyAutomationReportedStateMigration(db());
  }
  const after = await markers().find({}).sort({ _id: 1 }).toArray();
  assert.deepEqual(
    after.map((marker) => marker._id),
    before.map((marker) => marker._id),
  );
  // No TTL anywhere in the touched collections once the migration is complete.
  for (const collection of ['automation_report_dedupe', 'reported_states']) {
    const indexes = await db().collection(collection).indexes();
    assert.ok(
      indexes.every((index) => index.expireAfterSeconds === undefined),
      collection,
    );
  }
});

test('the reported-state migration CLI requires one mode and never prints credentials', async () => {
  assert.ok(mongo);
  assert.equal((await runCli([])).code, 2);
  assert.equal((await runCli(['--preflight', '--apply'])).code, 2);
  const preflight = await runCli(['--preflight']);
  assert.equal(preflight.code, 0, preflight.output);
  assert.match(preflight.output, /"canMigrateSafely": true/);
  const apply = await runCli(['--apply']);
  assert.equal(apply.code, 0, apply.output);
  assert.match(apply.output, /"applied": false/);
  const postflight = await runCli(['--postflight']);
  assert.equal(postflight.code, 0, postflight.output);
  assert.match(postflight.output, /"ready": true/);

  await db()
    .collection('automation_report_dedupe')
    .createIndex({ recordedAt: 1 }, { name: 'illegal_ttl', expireAfterSeconds: 60 });
  try {
    const blocked = await runCli(['--apply']);
    assert.equal(blocked.code, 1, blocked.output);
    assert.match(blocked.output, /"blocked": true/);
    assert.equal((await runCli(['--postflight'])).code, 1);
  } finally {
    await db().collection('automation_report_dedupe').dropIndex('illegal_ttl');
  }
  for (const run of [preflight, apply, postflight]) {
    assert.equal(run.output.includes(mongo.password), false);
    assert.equal(run.output.includes('mongodb://'), false);
  }
});
