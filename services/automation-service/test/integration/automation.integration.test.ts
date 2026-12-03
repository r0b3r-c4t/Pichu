import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createServer } from 'node:net';
import { after, before, beforeEach, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import mongoose, { Types } from 'mongoose';
import { createApp } from '../../src/app.js';
import { loadEnv } from '../../src/config/env.js';
import {
  applyAutomationRuleMigration,
  postflightAutomationRuleMigration,
  preflightAutomationRuleMigration,
} from '../../src/database/automation-rule-migration.js';
import {
  applyAutomationReportedStateMigration,
  postflightAutomationReportedStateMigration,
  preflightAutomationReportedStateMigration,
} from '../../src/database/reported-state-migration.js';
import {
  assertAutomationDatabaseReady,
  AUTOMATION_DOMAIN_MODELS,
  AUTOMATION_FOUNDATION_MIGRATION_ID,
  AUTOMATION_MIGRATION_COLLECTION,
  AUTOMATION_RULES_MIGRATION_ID,
  AutomationSchemaNotReadyError,
  findCriticalAutomationIndexIssues,
} from '../../src/database/bootstrap.js';
import { closeDatabase, connectDatabase } from '../../src/database/connection.js';
import {
  applyAutomationMigration,
  applyAutomationHttpMigration,
  AutomationMigrationBlockedError,
  postflightAutomationMigration,
  preflightAutomationMigration,
} from '../../src/database/migration.js';
import { runInAutomationTransaction } from '../../src/database/transaction.js';
import { automationRuleHash, moduleConfigurationHash } from '../../src/domain/catalogs.js';
import { assessReportedStateFreshness } from '../../src/domain/reported-state-freshness.js';
import { AutomationRuleModel } from '../../src/models/automation-rule.model.js';
import {
  CONFIGURATION_CATALOG_LOCAL,
  ModuleConfigurationModel,
} from '../../src/models/module-configuration.model.js';
import { ReportedStateModel } from '../../src/models/reported-state.model.js';
import { VehicleModuleModel } from '../../src/models/vehicle-module.model.js';
import { AutomationWriteProtectionError } from '../../src/models/write-guards.js';
import {
  archiveAutomationRule,
  createDraftAutomationRule,
  disableAutomationRule,
  enableAutomationRule,
  supersedeAutomationRule,
} from '../../src/services/automation-rule.service.js';
import { AutomationServiceError } from '../../src/services/automation-errors.js';
import { appendModuleConfigurationVersion } from '../../src/services/module-configuration.service.js';
import {
  enableVehicleModule,
  retireVehicleModule,
} from '../../src/services/vehicle-module.service.js';
import {
  TEST_CAPABILITY_KEY,
  TEST_CONFIGURATION_CATALOG,
  TEST_RULE_CATALOG,
  VALID_PARAMETERS,
  VALID_RULE_DEFINITION,
} from '../fixtures/catalogs.js';
import { startAutomationMongo, type AutomationMongo } from './automation-mongo.js';

const serviceRoot = fileURLToPath(new URL('../../', import.meta.url));
let mongo: AutomationMongo | undefined;

function db() {
  const current = mongoose.connection.db;
  assert.ok(current, 'Automation database must be connected');
  return current;
}

function code(expected: string) {
  return (error: unknown) => error instanceof AutomationServiceError && error.code === expected;
}

const id = () => new Types.ObjectId();

async function createModule(overrides: Record<string, unknown> = {}) {
  return VehicleModuleModel.create({
    vehicleId: id(),
    deviceId: id(),
    kind: 'SUNROOF',
    capabilityKey: TEST_CAPABILITY_KEY,
    createdByUserId: id(),
    ...overrides,
  });
}

async function rawModule(moduleId: Types.ObjectId) {
  return db().collection('vehicle_modules').findOne({ _id: moduleId });
}

async function clearDomainData(): Promise<void> {
  for (const model of AUTOMATION_DOMAIN_MODELS) {
    await db().collection(model.collection.name).deleteMany({});
  }
}

before(async () => {
  mongo = await startAutomationMongo({ replicaSet: true });
  assert.equal(
    loadEnv({
      NODE_ENV: 'test',
      DATABASE_URL: mongo.uri,
      INTERNAL_AUTH_KEYRING_JSON: '[]',
    }).NODE_ENV,
    'test',
  );
  await connectDatabase(mongo.uri);
  const hello = await db().admin().command({ hello: 1 });
  assert.equal(typeof hello.setName, 'string');
  assert.equal(hello.isWritablePrimary, true);
});

after(async () => {
  await closeDatabase().catch(() => undefined);
  await mongo?.cleanup();
});

test('the automation credentials cannot read other service databases', async () => {
  await assert.rejects(
    mongoose.connection.getClient().db('device_db').collection('devices').findOne({}),
    /not authorized|Unauthorized/i,
  );
  await assert.rejects(
    mongoose.connection.getClient().db('vehicle_db').collection('vehicles').findOne({}),
    /not authorized|Unauthorized/i,
  );
});

test('fresh database is unready until the explicit migration applies; apply is idempotent', async () => {
  assert.ok((await findCriticalAutomationIndexIssues(db())).length > 0);
  await assert.rejects(assertAutomationDatabaseReady(), AutomationSchemaNotReadyError);

  const preflight = await preflightAutomationMigration(db());
  assert.equal(preflight.canMigrateSafely, true);
  assert.equal(preflight.migrationRecorded, false);
  assert.equal(preflight.missingIndexes.length, 22);
  assert.equal(
    (await db().listCollections({}, { nameOnly: true }).toArray()).length,
    0,
    'preflight is read-only',
  );
  assert.equal((await postflightAutomationMigration(db())).ready, false);

  const first = await applyAutomationMigration(db());
  assert.equal(first.applied, true);
  assert.deepEqual(await postflightAutomationMigration(db()), {
    ready: true,
    migrationRecorded: true,
    issues: [],
  });
  const marker = await db()
    .collection<{ _id: string }>(AUTOMATION_MIGRATION_COLLECTION)
    .findOne({ _id: AUTOMATION_FOUNDATION_MIGRATION_ID });
  assert.ok(marker);

  const second = await applyAutomationMigration(db());
  assert.equal(second.applied, false);
  assert.equal(second.report.missingIndexes.length, 0);
  assert.equal(
    await db().collection(AUTOMATION_MIGRATION_COLLECTION).countDocuments({}),
    1,
    'marker is recorded once',
  );
  await assert.rejects(assertAutomationDatabaseReady(), /HTTP migration has not been applied/);
  assert.equal(await applyAutomationHttpMigration(db()), true);
  assert.equal(await applyAutomationHttpMigration(db()), false);
  await assert.rejects(assertAutomationDatabaseReady(), /rules migration has not been applied/);
  assert.equal((await preflightAutomationRuleMigration(db())).canMigrateSafely, true);
  assert.equal((await applyAutomationRuleMigration(db())).applied, true);
  assert.equal((await applyAutomationRuleMigration(db())).applied, false);
  assert.deepEqual(await postflightAutomationRuleMigration(db()), {
    ready: true,
    migrationRecorded: true,
    issues: [],
  });
  await assert.rejects(
    assertAutomationDatabaseReady(),
    /reported state migration has not been applied/,
  );
  assert.equal((await preflightAutomationReportedStateMigration(db())).canMigrateSafely, true);
  assert.equal((await applyAutomationReportedStateMigration(db())).applied, true);
  assert.equal((await applyAutomationReportedStateMigration(db())).applied, false);
  assert.deepEqual(await postflightAutomationReportedStateMigration(db()), {
    ready: true,
    migrationRecorded: true,
    issues: [],
  });
  await assertAutomationDatabaseReady();

  const app = createApp({ logger: false });
  try {
    const ready = await app.inject({ method: 'GET', url: '/health/ready' });
    assert.equal(ready.statusCode, 200);
  } finally {
    await app.close();
  }
});

beforeEach(async () => {
  if (await db().listCollections({ name: 'vehicle_modules' }).hasNext()) await clearDomainData();
});

test('readiness rejects missing and altered indexes; migration never drops them', async () => {
  const states = db().collection('reported_states');
  await states.dropIndex('reported_state_vehicle_idx');
  await assert.rejects(assertAutomationDatabaseReady(), /reported_state_vehicle_idx/);
  const repaired = await applyAutomationMigration(db());
  assert.equal(repaired.applied, false);
  await assertAutomationDatabaseReady();

  await states.dropIndex('reported_state_vehicle_idx');
  await states.createIndex({ vehicleId: 1, deviceId: 1 }, { name: 'reported_state_vehicle_idx' });
  await assert.rejects(assertAutomationDatabaseReady(), /reported_state_vehicle_idx/);
  const preflight = await preflightAutomationMigration(db());
  assert.equal(preflight.canMigrateSafely, false);
  await assert.rejects(applyAutomationMigration(db()), AutomationMigrationBlockedError);
  assert.ok(
    (await states.indexes()).some((index) => index.name === 'reported_state_vehicle_idx'),
    'the conflicting index is left for manual review',
  );
  await states.dropIndex('reported_state_vehicle_idx');
  await applyAutomationMigration(db());

  const modules = db().collection('vehicle_modules');
  await modules.dropIndex('vehicle_module_current_device_capability_unique');
  await modules.createIndex(
    { deviceId: 1, capabilityKey: 1 },
    { name: 'vehicle_module_current_device_capability_unique', unique: true },
  );
  await assert.rejects(assertAutomationDatabaseReady(), /vehicle_module_current_device_capability/);
  await modules.dropIndex('vehicle_module_current_device_capability_unique');
  await modules.createIndex(
    { deviceId: 1, capabilityKey: 1 },
    { name: 'renamed_capability_idx', unique: true },
  );
  const renamed = await preflightAutomationMigration(db());
  assert.ok(renamed.conflicts.some((conflict) => /renamed_capability_idx/.test(conflict)));
  await modules.dropIndex('renamed_capability_idx');
  await applyAutomationMigration(db());

  await db()
    .collection('module_configurations')
    .createIndex({ moduleId: 1 }, { name: 'one_configuration_per_module', unique: true });
  assert.ok(
    (await findCriticalAutomationIndexIssues(db())).includes(
      'Unexpected unique index on module_configurations',
    ),
  );
  await db().collection('module_configurations').dropIndex('one_configuration_per_module');
  await assertAutomationDatabaseReady();
});

test('TTL indexes on durable collections are illegal', async () => {
  for (const collection of [
    'reported_states',
    'automation_report_dedupe',
    'vehicle_modules',
    'automation_concurrency_barriers',
    AUTOMATION_MIGRATION_COLLECTION,
  ]) {
    await db()
      .collection(collection)
      .createIndex({ createdAt: 1 }, { name: 'illegal_ttl', expireAfterSeconds: 60 });
    await assert.rejects(assertAutomationDatabaseReady(), /Illegal TTL index/);
    assert.equal((await preflightAutomationMigration(db())).canMigrateSafely, false);
    await db().collection(collection).dropIndex('illegal_ttl');
  }
  await assertAutomationDatabaseReady();
});

test('migration blocks on unverified pre-existing documents when no marker exists', async () => {
  await db().collection(AUTOMATION_MIGRATION_COLLECTION).deleteMany({});
  await db().collection('automation_rules').insertOne({ legacy: true });
  const report = await preflightAutomationMigration(db());
  assert.deepEqual(report.conflicts, ['Unverified existing documents in automation_rules']);
  await assert.rejects(applyAutomationMigration(db()), AutomationMigrationBlockedError);
  await assert.rejects(assertAutomationDatabaseReady(), /migration has not been applied/);
  await db().collection('automation_rules').deleteMany({});
  assert.equal((await applyAutomationMigration(db())).applied, true);
  assert.equal(await applyAutomationHttpMigration(db()), true);
  assert.equal((await applyAutomationRuleMigration(db())).applied, true);
  assert.equal((await applyAutomationReportedStateMigration(db())).applied, true);
  await assertAutomationDatabaseReady();
});

test('TKT-020 migration backfills rule families and definition versions', async () => {
  const module = await createModule();
  const actor = id();
  const predecessorId = id();
  const successorId = id();
  const createdAt = new Date('2026-11-30T10:00:00.000Z');
  const first = VALID_RULE_DEFINITION;
  const second = {
    ...VALID_RULE_DEFINITION,
    spec: { state: 'CLOSED', channel: 'PUSH' },
  };
  for (const index of [
    'automation_rule_current_family_unique',
    'automation_rule_family_definition_version_unique',
    'automation_rule_current_module_definition_unique',
    'automation_rule_module_created_id_idx',
  ]) {
    await db().collection('automation_rules').dropIndex(index);
  }
  await db()
    .collection('automation_rules')
    .insertMany([
      {
        _id: predecessorId,
        vehicleId: module.vehicleId,
        moduleId: module._id,
        definition: first,
        definitionHash: automationRuleHash(first.kind, first.schemaVersion, first.spec),
        supersedesRuleId: null,
        status: 'ARCHIVED',
        revision: 1,
        createdByUserId: actor,
        archivedAt: createdAt,
        archivedByUserId: actor,
        archiveReason: 'SUPERSEDED',
        createdAt,
        updatedAt: createdAt,
      },
      {
        _id: successorId,
        vehicleId: module.vehicleId,
        moduleId: module._id,
        definition: second,
        definitionHash: automationRuleHash(second.kind, second.schemaVersion, second.spec),
        supersedesRuleId: predecessorId,
        status: 'DRAFT',
        revision: 0,
        createdByUserId: actor,
        archivedAt: null,
        archivedByUserId: null,
        archiveReason: null,
        createdAt,
        updatedAt: createdAt,
      },
    ]);
  await db()
    .collection(AUTOMATION_MIGRATION_COLLECTION)
    .deleteOne({ _id: AUTOMATION_RULES_MIGRATION_ID } as never);
  const preflight = await preflightAutomationRuleMigration(db());
  assert.equal(preflight.canMigrateSafely, true);
  assert.equal(preflight.backfills, 2);
  assert.equal((await applyAutomationRuleMigration(db())).applied, true);
  const migrated = await db()
    .collection('automation_rules')
    .find({})
    .sort({ definitionVersion: 1 })
    .toArray();
  assert.deepEqual(
    migrated.map((rule) => ({
      family: String(rule.ruleFamilyId),
      version: rule.definitionVersion,
    })),
    [
      { family: String(predecessorId), version: 1 },
      { family: String(predecessorId), version: 2 },
    ],
  );
  const repeated = await applyAutomationRuleMigration(db());
  assert.equal(repeated.applied, false);
  assert.equal(repeated.report.backfills, 0);
  await assertAutomationDatabaseReady();
});

test('one current module per device and capability; retired modules free the slot', async () => {
  const deviceId = id();
  const actor = id();
  const first = await createModule({ deviceId });
  await assert.rejects(createModule({ deviceId }), (error: unknown) => {
    assert.equal((error as { code?: unknown }).code, 11000);
    return true;
  });
  await createModule({ deviceId, capabilityKey: 'sunroof.aux' });
  await createModule({ capabilityKey: TEST_CAPABILITY_KEY });

  const retired = await retireVehicleModule({
    moduleId: first._id,
    expectedRevision: 0,
    actorUserId: actor,
    reason: 'HARDWARE_REMOVED',
  });
  assert.equal(retired.module.status, 'RETIRED');
  const replacement = await createModule({ deviceId });
  assert.equal(replacement.status, 'DRAFT');
  await assert.rejects(createModule({ deviceId }), /E11000|duplicate key/);
  assert.equal(
    await VehicleModuleModel.countDocuments({ deviceId, capabilityKey: TEST_CAPABILITY_KEY }),
    2,
  );
});

test('no Mongoose path verifies capability, enables a module or sets applied state', async () => {
  const module = await createModule();
  const before = await rawModule(module._id);
  const filter = { _id: module._id, revision: 0 };
  const verified = {
    status: 'VERIFIED',
    capabilityVersion: 1,
    firmwareVersion: '1.0.0',
    verifiedAt: new Date(),
    expiresAt: new Date(Date.now() + 60_000),
    source: 'device-service',
  };
  const attempts: Array<() => Promise<unknown>> = [
    () => createModule({ status: 'ENABLED', capabilityVerification: verified }),
    () => createModule({ capabilityVerification: verified }),
    () =>
      new VehicleModuleModel({
        vehicleId: id(),
        deviceId: id(),
        kind: 'SUNROOF',
        capabilityKey: TEST_CAPABILITY_KEY,
        createdByUserId: id(),
        status: 'ENABLED',
        capabilityVerification: verified,
      }).save({ validateBeforeSave: false }),
    () =>
      VehicleModuleModel.updateOne(filter, { $set: { status: 'ENABLED' }, $inc: { revision: 1 } }),
    () =>
      VehicleModuleModel.findOneAndUpdate(filter, {
        $set: { capabilityVerification: verified },
        $inc: { revision: 1 },
      }),
    () =>
      VehicleModuleModel.updateOne(filter, {
        $set: { 'capabilityVerification.status': 'VERIFIED' },
        $inc: { revision: 1 },
      }),
    () =>
      VehicleModuleModel.updateOne(filter, {
        $set: { appliedConfiguration: { version: 1 } },
        $inc: { revision: 1 },
      }),
    () =>
      VehicleModuleModel.updateOne(filter, {
        $set: { desiredOperationalState: { open: true } },
        $inc: { revision: 1 },
      }),
    () =>
      VehicleModuleModel.updateOne(
        filter,
        { $set: { deviceId: id() }, $inc: { revision: 1 } },
        { overwriteImmutable: true },
      ),
    () =>
      VehicleModuleModel.updateOne(filter, [{ $set: { status: 'ENABLED' } }], {
        updatePipeline: true,
      }),
    () => VehicleModuleModel.updateOne(filter, { $inc: { revision: 1 } }, { upsert: true }),
    () => VehicleModuleModel.updateOne(filter, { $rename: { status: 'previousStatus' } }),
    () => VehicleModuleModel.updateOne(filter, { $setOnInsert: { status: 'ENABLED' } }),
    () => VehicleModuleModel.updateOne(filter, { $currentDate: { retiredAt: true } }),
    () => VehicleModuleModel.updateMany({}, { $set: { status: 'ENABLED' } }),
    () => VehicleModuleModel.replaceOne({ _id: module._id }, { ...before, status: 'ENABLED' }),
    () => VehicleModuleModel.findOneAndReplace({ _id: module._id }, { status: 'ENABLED' }),
    () =>
      VehicleModuleModel.bulkWrite([
        { updateOne: { filter: { _id: module._id }, update: { $set: { status: 'ENABLED' } } } },
      ]),
    async () => {
      const loaded = await VehicleModuleModel.findById(module._id).orFail();
      loaded.status = 'ENABLED';
      loaded.set('capabilityVerification', verified);
      return VehicleModuleModel.bulkSave([loaded]);
    },
    () => VehicleModuleModel.insertMany([{ ...before, _id: id(), status: 'ENABLED' }]),
    async () => {
      const loaded = await VehicleModuleModel.findById(module._id).orFail();
      loaded.set('capabilityVerification', verified);
      loaded.status = 'ENABLED';
      return loaded.save({ validateBeforeSave: false });
    },
    async () => {
      const loaded = await VehicleModuleModel.findById(module._id).orFail();
      return loaded.updateOne({ $set: { status: 'ENABLED' } });
    },
    () => VehicleModuleModel.deleteOne({ _id: module._id }),
    () => VehicleModuleModel.deleteMany({}),
    () => VehicleModuleModel.findByIdAndDelete(module._id),
    async () => (await VehicleModuleModel.findById(module._id).orFail()).deleteOne(),
  ];
  for (const [index, attempt] of attempts.entries()) {
    await assert.rejects(
      attempt(),
      (error: unknown) => {
        assert.ok(
          error instanceof AutomationWriteProtectionError ||
            error instanceof mongoose.Error.ValidationError,
          `attempt ${index} failed for the wrong reason: ${String(error)}`,
        );
        return true;
      },
      `write-protection attempt ${index} unexpectedly succeeded`,
    );
  }
  assert.deepEqual(await rawModule(module._id), before, 'the persisted module never changed');
  assert.equal(await VehicleModuleModel.countDocuments({ status: 'ENABLED' }), 0);
  assert.equal(
    await VehicleModuleModel.countDocuments({
      'capabilityVerification.status': { $ne: 'UNVERIFIED' },
    }),
    0,
  );
});

test('retirement is terminal, audited and archives the module open rules atomically', async () => {
  const module = await createModule();
  const actor = id();
  const rule = await createDraftAutomationRule({
    vehicleId: module.vehicleId,
    moduleId: module._id,
    definition: VALID_RULE_DEFINITION,
    actorUserId: actor,
    catalog: TEST_RULE_CATALOG,
  });
  const afterRule = await rawModule(module._id);
  assert.equal(afterRule?.revision, 1, 'rule creation touches the module revision');

  await assert.rejects(
    retireVehicleModule({
      moduleId: module._id,
      expectedRevision: 0,
      actorUserId: actor,
      reason: 'ADMINISTRATIVE',
    }),
    code('REVISION_CONFLICT'),
  );
  const now = new Date('2026-11-30T10:00:00.000Z');
  const { module: retired, archivedRuleIds } = await retireVehicleModule({
    moduleId: module._id,
    expectedRevision: 1,
    actorUserId: actor,
    reason: 'DEVICE_REPLACED',
    now,
  });
  assert.equal(retired.status, 'RETIRED');
  assert.equal(retired.revision, 2);
  assert.equal(retired.retiredAt?.getTime(), now.getTime());
  assert.ok(retired.retiredByUserId?.equals(actor));
  assert.equal(retired.retirementReason, 'DEVICE_REPLACED');
  assert.deepEqual(archivedRuleIds.map(String), [String(rule._id)]);
  const archived = await AutomationRuleModel.findById(rule._id).lean().orFail();
  assert.equal(archived.status, 'ARCHIVED');
  assert.equal(archived.archiveReason, 'MODULE_RETIRED');
  assert.equal(archived.archivedAt?.getTime(), now.getTime());

  const frozen = await rawModule(module._id);
  const repeated = await retireVehicleModule({
    moduleId: module._id,
    expectedRevision: 2,
    actorUserId: actor,
    reason: 'ADMINISTRATIVE',
  });
  assert.equal(repeated.module.retirementReason, 'DEVICE_REPLACED');
  assert.deepEqual(repeated.archivedRuleIds, []);
  const pointer = await VehicleModuleModel.updateOne(
    { _id: module._id, revision: 2 },
    {
      $set: {
        retiredAt: new Date(),
        status: 'RETIRED',
        retiredByUserId: id(),
        retirementReason: 'ADMINISTRATIVE',
      },
      $inc: { revision: 1 },
    },
  );
  assert.equal(pointer.matchedCount, 0, 'a retired module cannot be re-retired with new audit');
  await assert.rejects(
    appendModuleConfigurationVersion({
      moduleId: module._id,
      expectedRevision: 2,
      schemaVersion: 1,
      parameters: VALID_PARAMETERS,
      actorUserId: actor,
      catalog: TEST_CONFIGURATION_CATALOG,
    }),
    code('MODULE_RETIRED'),
  );
  await assert.rejects(
    createDraftAutomationRule({
      vehicleId: module.vehicleId,
      moduleId: module._id,
      definition: VALID_RULE_DEFINITION,
      actorUserId: actor,
      catalog: TEST_RULE_CATALOG,
    }),
    code('MODULE_RETIRED'),
  );
  assert.deepEqual(await rawModule(module._id), frozen);
  await assert.rejects(
    retireVehicleModule({
      moduleId: id(),
      expectedRevision: 0,
      actorUserId: actor,
      reason: 'ADMINISTRATIVE',
    }),
    code('MODULE_NOT_FOUND'),
  );
});

test('production catalog permits scheduled close rules but blocks execution', async () => {
  const module = await createModule();
  await assert.rejects(
    appendModuleConfigurationVersion({
      moduleId: module._id,
      expectedRevision: 0,
      schemaVersion: 1,
      parameters: VALID_PARAMETERS,
      actorUserId: id(),
    }),
    code('INVALID_CONFIGURATION'),
  );
  const approved = await appendModuleConfigurationVersion({
    moduleId: module._id,
    expectedRevision: 0,
    schemaVersion: 1,
    parameters: {},
    actorUserId: id(),
  });
  assert.equal(approved.outcome, 'CREATED');
  const secondary = await createModule({
    deviceId: module.deviceId,
    vehicleId: module.vehicleId,
    capabilityKey: 'sunroof.secondary',
  });
  const secondaryApproved = await appendModuleConfigurationVersion({
    moduleId: secondary._id,
    expectedRevision: 0,
    schemaVersion: 1,
    parameters: {},
    actorUserId: id(),
  });
  assert.equal(secondaryApproved.outcome, 'CREATED');
  await assert.rejects(
    createDraftAutomationRule({
      vehicleId: module.vehicleId,
      moduleId: module._id,
      definition: VALID_RULE_DEFINITION,
      actorUserId: id(),
    }),
    code('UNSUPPORTED_RULE_DEFINITION'),
  );
  const scheduled = await createDraftAutomationRule({
    vehicleId: module.vehicleId,
    moduleId: module._id,
    definition: {
      kind: 'SUNROOF_SCHEDULED_ACTION',
      schemaVersion: 1,
      spec: {
        trigger: {
          kind: 'DAILY_TIME',
          localTime: '20:30',
          timeZone: 'America/Mexico_City',
        },
        action: { kind: 'MODULE_ACTION', action: 'CLOSE' },
      },
    },
    actorUserId: id(),
  });
  await assert.rejects(
    enableAutomationRule({ ruleId: scheduled._id, expectedRevision: 0 }),
    code('EXECUTION_UNAVAILABLE'),
  );
  await assert.rejects(
    ModuleConfigurationModel.create({
      moduleId: module._id,
      vehicleId: module.vehicleId,
      version: 1,
      capabilityKey: TEST_CAPABILITY_KEY,
      schemaVersion: 1,
      parameters: VALID_PARAMETERS,
      parametersHash: moduleConfigurationHash(TEST_CAPABILITY_KEY, 1, VALID_PARAMETERS),
      createdByUserId: id(),
    }),
    AutomationWriteProtectionError,
  );
  assert.equal(await ModuleConfigurationModel.countDocuments({}), 2);
  assert.equal(await AutomationRuleModel.countDocuments({}), 1);
  assert.equal((await rawModule(module._id))?.revision, 2);
  assert.equal((await rawModule(secondary._id))?.revision, 1);
});

test('test-only catalog exercises the structural ODM enable path', async () => {
  const module = await createModule();
  const rule = await createDraftAutomationRule({
    vehicleId: module.vehicleId,
    moduleId: module._id,
    definition: VALID_RULE_DEFINITION,
    actorUserId: id(),
    catalog: TEST_RULE_CATALOG,
  });
  const previous = process.env.NODE_ENV;
  process.env.NODE_ENV = 'test';
  try {
    const enabled = await enableAutomationRule({
      ruleId: rule._id,
      expectedRevision: 0,
      catalog: TEST_RULE_CATALOG,
    });
    assert.equal(enabled.status, 'ENABLED');
    const disabled = await disableAutomationRule({ ruleId: rule._id, expectedRevision: 1 });
    assert.equal(disabled.status, 'DISABLED');
  } finally {
    if (previous === undefined) delete process.env.NODE_ENV;
    else process.env.NODE_ENV = previous;
  }
});

test('rule creation enforces the per-module open-rule limit after the write barrier', async () => {
  const module = await createModule();
  for (let index = 0; index < 20; index += 1) {
    await createDraftAutomationRule({
      vehicleId: module.vehicleId,
      moduleId: module._id,
      definition: {
        ...VALID_RULE_DEFINITION,
        spec: { ...VALID_RULE_DEFINITION.spec, testCase: `limit-${index}` },
      },
      actorUserId: id(),
      catalog: TEST_RULE_CATALOG,
    });
  }
  await assert.rejects(
    createDraftAutomationRule({
      vehicleId: module.vehicleId,
      moduleId: module._id,
      definition: {
        ...VALID_RULE_DEFINITION,
        spec: { ...VALID_RULE_DEFINITION.spec, testCase: 'limit-overflow' },
      },
      actorUserId: id(),
      catalog: TEST_RULE_CATALOG,
    }),
    code('LIMIT_EXCEEDED'),
  );
  assert.equal(await AutomationRuleModel.countDocuments({ moduleId: module._id }), 20);
  assert.equal((await rawModule(module._id))?.revision, 20);
});

test('configuration versions append with a CAS pointer and stay immutable', async () => {
  const module = await createModule();
  const actor = id();
  const first = await appendModuleConfigurationVersion({
    moduleId: module._id,
    expectedRevision: 0,
    schemaVersion: 1,
    parameters: { closeOnRain: true, ventPositionPercent: 20 },
    actorUserId: actor,
    catalog: TEST_CONFIGURATION_CATALOG,
  });
  assert.equal(first.configuration.version, 1);
  assert.equal(first.configuration.supersedesVersion, null);
  assert.equal(first.moduleRevision, 1);
  assert.equal(
    first.configuration.parametersHash,
    moduleConfigurationHash(TEST_CAPABILITY_KEY, 1, VALID_PARAMETERS),
  );
  const second = await appendModuleConfigurationVersion({
    moduleId: module._id,
    expectedRevision: 1,
    schemaVersion: 1,
    parameters: { ventPositionPercent: 0, closeOnRain: false },
    actorUserId: actor,
    catalog: TEST_CONFIGURATION_CATALOG,
  });
  assert.equal(second.configuration.version, 2);
  assert.equal(second.configuration.supersedesVersion, 1);
  const stored = await rawModule(module._id);
  assert.equal(stored?.desiredConfigurationVersion, 2);
  assert.equal(stored?.revision, 2);
  assert.equal(stored?.appliedConfiguration, null, 'desired never implies applied');

  await assert.rejects(
    appendModuleConfigurationVersion({
      moduleId: module._id,
      expectedRevision: 2,
      schemaVersion: 1,
      parameters: { ...VALID_PARAMETERS, stallCurrentMa: 900 },
      actorUserId: actor,
      catalog: TEST_CONFIGURATION_CATALOG,
    }),
    code('INVALID_CONFIGURATION'),
  );
  await assert.rejects(
    appendModuleConfigurationVersion({
      moduleId: module._id,
      expectedRevision: 2,
      schemaVersion: 2,
      parameters: { notes: 'x'.repeat(5000) },
      actorUserId: actor,
      catalog: TEST_CONFIGURATION_CATALOG,
    }),
    code('INVALID_CONFIGURATION'),
  );
  await assert.rejects(
    VehicleModuleModel.updateOne(
      { _id: module._id, revision: 2 },
      { $set: { desiredConfigurationVersion: 7 }, $inc: { revision: 1 } },
    ),
    /existing version of the same module/,
  );

  const history = await db()
    .collection('module_configurations')
    .find({ moduleId: module._id })
    .sort({ version: 1 })
    .toArray();
  const configurationId = history[0]?._id;
  assert.ok(configurationId);
  for (const attempt of [
    () => ModuleConfigurationModel.updateOne({ _id: configurationId }, { $set: { version: 9 } }),
    () =>
      ModuleConfigurationModel.findOneAndUpdate(
        { _id: configurationId },
        { $set: { parameters: {} } },
      ),
    () => ModuleConfigurationModel.updateMany({}, { $set: { schemaVersion: 2 } }),
    () => ModuleConfigurationModel.replaceOne({ _id: configurationId }, {}),
    () => ModuleConfigurationModel.findOneAndReplace({ _id: configurationId }, {}),
    () => ModuleConfigurationModel.deleteOne({ _id: configurationId }),
    () => ModuleConfigurationModel.findByIdAndDelete(configurationId),
    () => ModuleConfigurationModel.deleteMany({}),
    () => ModuleConfigurationModel.bulkWrite([{ deleteOne: { filter: { _id: configurationId } } }]),
    async () => {
      const loaded = await ModuleConfigurationModel.findById(configurationId).orFail();
      loaded.set('parameters', { ventPositionPercent: 99, closeOnRain: false });
      return loaded.save({ validateBeforeSave: false });
    },
    () =>
      ModuleConfigurationModel.bulkSave([
        new ModuleConfigurationModel({
          moduleId: module._id,
          vehicleId: module.vehicleId,
          version: 3,
          capabilityKey: TEST_CAPABILITY_KEY,
          schemaVersion: 1,
          parameters: VALID_PARAMETERS,
          parametersHash: moduleConfigurationHash(TEST_CAPABILITY_KEY, 1, VALID_PARAMETERS),
          createdByUserId: actor,
        }),
      ]),
    async () => (await ModuleConfigurationModel.findById(configurationId).orFail()).deleteOne(),
    async () =>
      (await ModuleConfigurationModel.findById(configurationId).orFail()).updateOne({
        $set: { version: 5 },
      }),
  ]) {
    await assert.rejects(attempt(), AutomationWriteProtectionError);
  }
  assert.deepEqual(
    await db()
      .collection('module_configurations')
      .find({ moduleId: module._id })
      .sort({ version: 1 })
      .toArray(),
    history,
    'historical versions are unchanged',
  );
});

function directConfiguration(moduleId: Types.ObjectId, overrides: Record<string, unknown> = {}) {
  const configuration = new ModuleConfigurationModel({
    moduleId,
    vehicleId: id(),
    version: 1,
    capabilityKey: TEST_CAPABILITY_KEY,
    schemaVersion: 1,
    parameters: VALID_PARAMETERS,
    parametersHash: moduleConfigurationHash(TEST_CAPABILITY_KEY, 1, VALID_PARAMETERS),
    createdByUserId: id(),
    ...overrides,
  });
  configuration.$locals[CONFIGURATION_CATALOG_LOCAL] = TEST_CONFIGURATION_CATALOG;
  return configuration;
}

test('configuration references: same vehicle, capability and current module; own versions only', async () => {
  const module = await createModule();
  const coherence = /current module with the same vehicle and capability/;
  await assert.rejects(directConfiguration(module._id).save(), coherence);
  const auxiliary = await createModule({
    vehicleId: module.vehicleId,
    capabilityKey: 'sunroof.aux',
  });
  await assert.rejects(
    directConfiguration(auxiliary._id, { vehicleId: module.vehicleId }).save(),
    coherence,
  );
  await assert.rejects(
    directConfiguration(id(), { vehicleId: module.vehicleId }).save(),
    coherence,
  );
  const retired = await createModule();
  await retireVehicleModule({
    moduleId: retired._id,
    expectedRevision: 0,
    actorUserId: id(),
    reason: 'ADMINISTRATIVE',
  });
  await assert.rejects(
    directConfiguration(retired._id, { vehicleId: retired.vehicleId }).save(),
    coherence,
  );

  const sibling = await createModule({ vehicleId: module.vehicleId });
  assert.equal(String(sibling.vehicleId), String(module.vehicleId));
  await appendModuleConfigurationVersion({
    moduleId: sibling._id,
    expectedRevision: 0,
    schemaVersion: 1,
    parameters: VALID_PARAMETERS,
    actorUserId: id(),
    catalog: TEST_CONFIGURATION_CATALOG,
  });
  await assert.rejects(
    VehicleModuleModel.updateOne(
      { _id: module._id, revision: 0 },
      { $set: { desiredConfigurationVersion: 1 }, $inc: { revision: 1 } },
    ),
    /existing version of the same module/,
    'a version that exists only for another module is not a valid pointer',
  );
  assert.equal(await ModuleConfigurationModel.countDocuments({ moduleId: module._id }), 0);
  assert.equal((await rawModule(module._id))?.desiredConfigurationVersion, null);
});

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

test('a CAS failure after the configuration insert rolls the insert back (service path)', async () => {
  const module = await createModule();
  const original = VehicleModuleModel.updateOne;
  const append = () =>
    appendModuleConfigurationVersion({
      moduleId: module._id,
      expectedRevision: 0,
      schemaVersion: 1,
      parameters: VALID_PARAMETERS,
      actorUserId: id(),
      catalog: TEST_CONFIGURATION_CATALOG,
    });

  let missedCalls = 0;
  let restore = patchStatic(VehicleModuleModel, 'updateOne', (...args: unknown[]) => {
    missedCalls += 1;
    const [filter, ...rest] = args as [Record<string, unknown>, ...unknown[]];
    return Reflect.apply(original, VehicleModuleModel, [
      { ...filter, revision: Number(filter.revision) + 1_000 },
      ...rest,
    ]) as unknown;
  });
  try {
    await assert.rejects(append(), code('REVISION_CONFLICT'));
  } finally {
    restore();
  }
  assert.equal(missedCalls, 1, 'the pointer CAS ran after the insert and matched nothing');
  assert.equal(await ModuleConfigurationModel.countDocuments({ moduleId: module._id }), 0);
  assert.equal((await rawModule(module._id))?.revision, 0);

  let interfered = false;
  restore = patchStatic(VehicleModuleModel, 'updateOne', async (...args: unknown[]) => {
    if (!interfered) {
      interfered = true;
      await db()
        .collection('vehicle_modules')
        .updateOne({ _id: module._id }, { $inc: { revision: 1 } });
    }
    return Reflect.apply(original, VehicleModuleModel, args) as unknown;
  });
  try {
    await assert.rejects(append(), code('REVISION_CONFLICT'));
  } finally {
    restore();
  }
  assert.ok(interfered, 'a concurrent committed write landed between the insert and the CAS');
  assert.equal(await ModuleConfigurationModel.countDocuments({ moduleId: module._id }), 0);
  const final = await rawModule(module._id);
  assert.equal(final?.revision, 1);
  assert.equal(final?.desiredConfigurationVersion, null);
});

test('retirement and rule archiving commit together or not at all', async () => {
  const module = await createModule();
  const rule = await createDraftAutomationRule({
    vehicleId: module.vehicleId,
    moduleId: module._id,
    definition: VALID_RULE_DEFINITION,
    actorUserId: id(),
    catalog: TEST_RULE_CATALOG,
  });
  const moduleBefore = await rawModule(module._id);
  const ruleBefore = await db().collection('automation_rules').findOne({ _id: rule._id });
  const restore = patchStatic(AutomationRuleModel, 'updateOne', () => {
    throw new Error('simulated archive failure');
  });
  try {
    await assert.rejects(
      retireVehicleModule({
        moduleId: module._id,
        expectedRevision: 1,
        actorUserId: id(),
        reason: 'ADMINISTRATIVE',
      }),
      /simulated archive failure/,
    );
  } finally {
    restore();
  }
  assert.deepEqual(await rawModule(module._id), moduleBefore, 'the retirement was rolled back');
  assert.deepEqual(
    await db().collection('automation_rules').findOne({ _id: rule._id }),
    ruleBefore,
  );

  const raced = await Promise.allSettled([
    retireVehicleModule({
      moduleId: module._id,
      expectedRevision: 1,
      actorUserId: id(),
      reason: 'ADMINISTRATIVE',
    }),
    createDraftAutomationRule({
      vehicleId: module.vehicleId,
      moduleId: module._id,
      definition: VALID_RULE_DEFINITION,
      actorUserId: id(),
      catalog: TEST_RULE_CATALOG,
    }),
  ]);
  assert.equal(raced.filter((outcome) => outcome.status === 'fulfilled').length, 1);
  const final = await rawModule(module._id);
  const openRules = await AutomationRuleModel.countDocuments({
    moduleId: module._id,
    status: { $in: ['DRAFT', 'ENABLED', 'DISABLED'] },
  });
  if (final?.status === 'RETIRED') assert.equal(openRules, 0, 'no open rule on a retired module');
  else assert.equal(openRules, 2);
});

test('concurrent writers with the same revision: exactly one wins, nothing partial remains', async () => {
  const module = await createModule();
  const append = () =>
    appendModuleConfigurationVersion({
      moduleId: module._id,
      expectedRevision: 0,
      schemaVersion: 1,
      parameters: VALID_PARAMETERS,
      actorUserId: id(),
      catalog: TEST_CONFIGURATION_CATALOG,
    });
  const outcomes = await Promise.allSettled([append(), append(), append(), append()]);
  assert.equal(outcomes.filter((outcome) => outcome.status === 'fulfilled').length, 1);
  for (const outcome of outcomes) {
    if (outcome.status === 'rejected') assert.ok(code('REVISION_CONFLICT')(outcome.reason));
  }
  assert.equal(await ModuleConfigurationModel.countDocuments({ moduleId: module._id }), 1);
  assert.equal((await rawModule(module._id))?.revision, 1);

  const raced = await Promise.allSettled([
    retireVehicleModule({
      moduleId: module._id,
      expectedRevision: 1,
      actorUserId: id(),
      reason: 'ADMINISTRATIVE',
    }),
    appendModuleConfigurationVersion({
      moduleId: module._id,
      expectedRevision: 1,
      schemaVersion: 1,
      parameters: { ventPositionPercent: 0, closeOnRain: false },
      actorUserId: id(),
      catalog: TEST_CONFIGURATION_CATALOG,
    }),
  ]);
  assert.equal(
    raced.filter((outcome) => outcome.status === 'fulfilled').length,
    1,
    'retirement and a mutating configuration CAS cannot both commit',
  );
  const final = await rawModule(module._id);
  const versions = await ModuleConfigurationModel.countDocuments({ moduleId: module._id });
  assert.ok(final?.status === 'RETIRED' || final?.status === 'DRAFT');
  assert.equal(versions, final?.status === 'RETIRED' ? 1 : 2);
  assert.equal(final?.revision, 2);

  const ruleModule = await createModule();
  const rule = await createDraftAutomationRule({
    vehicleId: ruleModule.vehicleId,
    moduleId: ruleModule._id,
    definition: VALID_RULE_DEFINITION,
    actorUserId: id(),
    catalog: TEST_RULE_CATALOG,
  });
  const disables = await Promise.allSettled([
    disableAutomationRule({ ruleId: rule._id, expectedRevision: 0 }),
    disableAutomationRule({ ruleId: rule._id, expectedRevision: 0 }),
  ]);
  assert.equal(disables.filter((outcome) => outcome.status === 'fulfilled').length, 1);
  assert.equal((await AutomationRuleModel.findById(rule._id).lean().orFail()).revision, 1);
});

test('retirement and enablement with the same revision cannot both commit', async () => {
  const module = await createModule();
  await appendModuleConfigurationVersion({
    moduleId: module._id,
    expectedRevision: 0,
    schemaVersion: 1,
    parameters: {},
    actorUserId: id(),
  });
  const now = new Date();
  const outcomes = await Promise.allSettled([
    retireVehicleModule({
      moduleId: module._id,
      expectedRevision: 1,
      actorUserId: id(),
      reason: 'ADMINISTRATIVE',
      now,
    }),
    enableVehicleModule({
      moduleId: module._id,
      expectedRevision: 1,
      actorUserId: id(),
      now,
      evidence: {
        capabilityVersion: 1,
        firmwareVersion: '1.0.0',
        verifiedAt: new Date(now.getTime() - 1_000),
        expiresAt: new Date(now.getTime() + 60_000),
        source: 'device-service',
      },
    }),
  ]);
  assert.equal(outcomes.filter((outcome) => outcome.status === 'fulfilled').length, 1);
  const stored = await VehicleModuleModel.findById(module._id).lean().orFail();
  assert.ok(stored.status === 'RETIRED' || stored.status === 'ENABLED');
  assert.equal(stored.revision, 2);
});

test('a failing transaction rolls back the configuration insert and the pointer move', async () => {
  const module = await createModule();
  const before = await rawModule(module._id);
  await assert.rejects(
    runInAutomationTransaction(async (session) => {
      const configuration = new ModuleConfigurationModel({
        moduleId: module._id,
        vehicleId: module.vehicleId,
        version: 1,
        capabilityKey: TEST_CAPABILITY_KEY,
        schemaVersion: 1,
        parameters: VALID_PARAMETERS,
        parametersHash: moduleConfigurationHash(TEST_CAPABILITY_KEY, 1, VALID_PARAMETERS),
        createdByUserId: id(),
      });
      configuration.$locals[CONFIGURATION_CATALOG_LOCAL] = TEST_CONFIGURATION_CATALOG;
      await configuration.save({ session });
      const moved = await VehicleModuleModel.updateOne(
        { _id: module._id, revision: 0 },
        { $set: { desiredConfigurationVersion: 1 }, $inc: { revision: 1 } },
        { session },
      );
      assert.equal(moved.modifiedCount, 1);
      throw new Error('simulated failure after both writes');
    }),
    /simulated failure/,
  );
  assert.equal(await ModuleConfigurationModel.countDocuments({ moduleId: module._id }), 0);
  assert.deepEqual(await rawModule(module._id), before);
});

test('rules: strict transitions, terminal archive and a single successor', async () => {
  const module = await createModule();
  const actor = id();
  const rule = await createDraftAutomationRule({
    vehicleId: module.vehicleId,
    moduleId: module._id,
    definition: VALID_RULE_DEFINITION,
    actorUserId: actor,
    catalog: TEST_RULE_CATALOG,
  });
  assert.equal(rule.status, 'DRAFT');
  assert.equal(rule.revision, 0);
  assert.equal(rule.definitionVersion, 1);
  assert.ok(rule.ruleFamilyId);
  const noChange = await supersedeAutomationRule({
    ruleId: rule._id,
    expectedRevision: 0,
    definition: VALID_RULE_DEFINITION,
    actorUserId: actor,
    catalog: TEST_RULE_CATALOG,
  });
  assert.equal(noChange.outcome, 'NO_CHANGE');
  assert.equal(await AutomationRuleModel.countDocuments({}), 1);
  assert.equal((await AutomationRuleModel.findById(rule._id).lean().orFail()).revision, 0);
  await assert.rejects(
    createDraftAutomationRule({
      vehicleId: id(),
      moduleId: module._id,
      definition: VALID_RULE_DEFINITION,
      actorUserId: actor,
      catalog: TEST_RULE_CATALOG,
    }),
    code('MODULE_NOT_FOUND'),
  );

  const disabled = await disableAutomationRule({ ruleId: rule._id, expectedRevision: 0 });
  assert.equal(disabled.status, 'DISABLED');
  await assert.rejects(
    disableAutomationRule({ ruleId: rule._id, expectedRevision: 1 }),
    code('INVALID_TRANSITION'),
  );
  await assert.rejects(
    disableAutomationRule({ ruleId: rule._id, expectedRevision: 0 }),
    code('REVISION_CONFLICT'),
  );
  await assert.rejects(
    AutomationRuleModel.updateOne(
      { _id: rule._id, revision: 1 },
      { $set: { 'definition.spec.state': 'CLOSED' }, $inc: { revision: 1 } },
    ),
    AutomationWriteProtectionError,
  );

  const superseded = await supersedeAutomationRule({
    ruleId: rule._id,
    expectedRevision: 1,
    definition: { ...VALID_RULE_DEFINITION, spec: { state: 'CLOSED', channel: 'PUSH' } },
    actorUserId: actor,
    catalog: TEST_RULE_CATALOG,
  });
  assert.equal(superseded.outcome, 'SUPERSEDED');
  if (superseded.outcome !== 'SUPERSEDED') throw new Error('Expected supersession');
  const { predecessor, successor } = superseded;
  assert.equal(predecessor.status, 'ARCHIVED');
  assert.equal(predecessor.archiveReason, 'SUPERSEDED');
  assert.ok(successor.supersedesRuleId?.equals(rule._id));
  assert.ok(successor.ruleFamilyId.equals(rule.ruleFamilyId));
  assert.equal(successor.definitionVersion, 2);
  assert.notEqual(successor.definitionHash, rule.definitionHash);
  assert.equal(
    (await AutomationRuleModel.findById(rule._id).lean().orFail()).definitionHash,
    rule.definitionHash,
    'the historical definition is unchanged',
  );

  await assert.rejects(
    supersedeAutomationRule({
      ruleId: rule._id,
      expectedRevision: 2,
      definition: VALID_RULE_DEFINITION,
      actorUserId: actor,
      catalog: TEST_RULE_CATALOG,
    }),
    code('RULE_ARCHIVED'),
  );
  const rival = new AutomationRuleModel({
    vehicleId: module.vehicleId,
    moduleId: module._id,
    ruleFamilyId: predecessor.ruleFamilyId,
    definitionVersion: predecessor.definitionVersion + 1,
    definition: VALID_RULE_DEFINITION,
    definitionHash: rule.definitionHash,
    supersedesRuleId: rule._id,
    createdByUserId: actor,
  });
  rival.$locals.ruleCatalog = TEST_RULE_CATALOG;
  await assert.rejects(rival.save(), (error: unknown) => {
    assert.equal((error as { code?: unknown }).code, 11000);
    return true;
  });
  await assert.rejects(
    archiveAutomationRule({ ruleId: rule._id, expectedRevision: 2, actorUserId: actor }),
    code('RULE_ARCHIVED'),
  );
  const archived = await archiveAutomationRule({
    ruleId: successor._id,
    expectedRevision: 0,
    actorUserId: actor,
  });
  assert.equal(archived.archiveReason, 'ADMINISTRATIVE');
  for (const attempt of [
    () => AutomationRuleModel.deleteOne({ _id: rule._id }),
    () => AutomationRuleModel.bulkWrite([{ deleteMany: { filter: {} } }]),
    () => AutomationRuleModel.insertMany([{}]),
    () => AutomationRuleModel.replaceOne({ _id: rule._id }, {}),
  ]) {
    await assert.rejects(attempt(), AutomationWriteProtectionError);
  }
  assert.equal(await AutomationRuleModel.countDocuments({}), 2);
});

test('supersession never crosses vehicles or modules and never forks', async () => {
  const module = await createModule();
  const otherVehicleModule = await createModule();
  const actor = id();
  let testCase = 0;
  const createRule = (moduleId: Types.ObjectId, vehicleId = module.vehicleId) =>
    createDraftAutomationRule({
      vehicleId,
      moduleId,
      definition: {
        ...VALID_RULE_DEFINITION,
        spec: { ...VALID_RULE_DEFINITION.spec, testCase: `rule-${(testCase += 1)}` },
      },
      actorUserId: actor,
      catalog: TEST_RULE_CATALOG,
    });
  await assert.rejects(
    createRule(otherVehicleModule._id),
    code('MODULE_NOT_FOUND'),
    'a rule cannot link a module of another vehicle',
  );

  const predecessor = await createRule(module._id);
  const administrative = await createRule(module._id);
  await archiveAutomationRule({
    ruleId: administrative._id,
    expectedRevision: 0,
    actorUserId: actor,
  });
  const open = await createRule(module._id);
  const superseded = await supersedeAutomationRule({
    ruleId: predecessor._id,
    expectedRevision: 0,
    definition: { ...VALID_RULE_DEFINITION, spec: { state: 'CLOSED', channel: 'PUSH' } },
    actorUserId: actor,
    catalog: TEST_RULE_CATALOG,
  });
  assert.equal(superseded.outcome, 'SUPERSEDED');
  if (superseded.outcome !== 'SUPERSEDED') throw new Error('Expected supersession');
  const { successor } = superseded;
  assert.ok(successor.moduleId?.equals(module._id));
  assert.ok(successor.vehicleId.equals(module.vehicleId));

  const sibling = await createModule({ vehicleId: module.vehicleId, capabilityKey: 'sunroof.aux' });
  const crossReference = /predecessor archived as SUPERSEDED for the same vehicle and module/;
  const directSuccessor = (overrides: Record<string, unknown>) => {
    const rule = new AutomationRuleModel({
      vehicleId: module.vehicleId,
      moduleId: module._id,
      ruleFamilyId: predecessor.ruleFamilyId,
      definitionVersion: predecessor.definitionVersion + 1,
      definition: VALID_RULE_DEFINITION,
      definitionHash: automationRuleHash(
        VALID_RULE_DEFINITION.kind,
        VALID_RULE_DEFINITION.schemaVersion,
        VALID_RULE_DEFINITION.spec,
      ),
      createdByUserId: actor,
      ...overrides,
    });
    rule.$locals.ruleCatalog = TEST_RULE_CATALOG;
    return rule.save();
  };
  for (const overrides of [
    { supersedesRuleId: administrative._id },
    { supersedesRuleId: open._id },
    { supersedesRuleId: id() },
    { supersedesRuleId: predecessor._id, moduleId: sibling._id },
    {
      supersedesRuleId: predecessor._id,
      vehicleId: otherVehicleModule.vehicleId,
      moduleId: otherVehicleModule._id,
    },
  ]) {
    await assert.rejects(directSuccessor(overrides), crossReference);
  }
  await assert.rejects(
    directSuccessor({ supersedesRuleId: predecessor._id }),
    (error: unknown) => (error as { code?: unknown }).code === 11000,
  );

  const forked = await Promise.allSettled(
    [0, 1, 2].map(() =>
      supersedeAutomationRule({
        ruleId: open._id,
        expectedRevision: 0,
        definition: {
          ...VALID_RULE_DEFINITION,
          spec: { state: 'CLOSED', channel: 'PUSH', testCase: 'fork-successor' },
        },
        actorUserId: actor,
        catalog: TEST_RULE_CATALOG,
      }),
    ),
  );
  assert.equal(forked.filter((outcome) => outcome.status === 'fulfilled').length, 1);
  for (const outcome of forked) {
    if (outcome.status === 'rejected') {
      assert.ok(
        code('REVISION_CONFLICT')(outcome.reason) ||
          code('RULE_ARCHIVED')(outcome.reason) ||
          code('RULE_ALREADY_SUPERSEDED')(outcome.reason),
        String(outcome.reason),
      );
    }
  }
  for (const ruleId of [predecessor._id, open._id]) {
    assert.equal(await AutomationRuleModel.countDocuments({ supersedesRuleId: ruleId }), 1);
  }
});

function reportedStateFor(module: {
  _id: Types.ObjectId;
  vehicleId: Types.ObjectId;
  deviceId: Types.ObjectId;
}) {
  return {
    moduleId: module._id,
    vehicleId: module.vehicleId,
    deviceId: module.deviceId,
    schemaKind: 'SUNROOF_STATE',
    schemaVersion: 1,
    quality: 'ESTIMATED' as const,
    value: { motion: 'STOPPED', position: 'UNKNOWN', faultCode: 'NONE' },
    observationSource: 'DEVICE_INFERENCE' as const,
    observedAt: new Date(Date.now() - 1_000),
    observationTimeTrust: 'UNTRUSTED' as const,
    receivedAt: new Date(),
    emitter: {
      type: 'DEVICE' as const,
      deviceId: module.deviceId,
      credentialId: id(),
      credentialFingerprint: `sha256:${'a'.repeat(64)}`,
    },
    transport: { channel: 'PHONE_RELAY_LOCAL_WIFI' as const, relayUserId: id() },
    reportId: 'r-1',
    bootId: 'b-7f3a',
    bootCounter: 1,
    sequence: 12,
    commandId: null,
    appliedConfigurationVersion: null,
  };
}

test('reported state: no unbranded Mongoose creation path exists, in or out of a transaction', async () => {
  const module = await createModule();
  const base = reportedStateFor(module);
  const byModule = { moduleId: module._id };
  const attempts: Array<() => Promise<unknown>> = [
    () => ReportedStateModel.create(base),
    () => ReportedStateModel.insertOne(base),
    () => ReportedStateModel.insertOne(base, { validateBeforeSave: false }),
    () => new ReportedStateModel(base).save(),
    () => new ReportedStateModel(base).save({ validateBeforeSave: false }),
    () => ReportedStateModel.insertMany([base]),
    () => ReportedStateModel.bulkWrite([{ insertOne: { document: base } }]),
    () => ReportedStateModel.bulkSave([new ReportedStateModel(base)]),
    () => ReportedStateModel.updateOne(byModule, { $set: base }, { upsert: true }),
    () => ReportedStateModel.findOneAndUpdate(byModule, { $set: base }, { upsert: true }),
    () => ReportedStateModel.replaceOne(byModule, base, { upsert: true }),
    () => ReportedStateModel.findOneAndReplace(byModule, base, { upsert: true }),
    () => runInAutomationTransaction((session) => ReportedStateModel.create([base], { session })),
    () =>
      runInAutomationTransaction(async (session) => {
        await new ReportedStateModel(base).save({ session, validateBeforeSave: false });
      }),
  ];
  for (const [index, attempt] of attempts.entries()) {
    await assert.rejects(attempt(), (error: unknown) => {
      assert.ok(
        error instanceof AutomationWriteProtectionError,
        `attempt ${index} failed for the wrong reason: ${String(error)}`,
      );
      return true;
    });
  }
  assert.equal(await db().collection('reported_states').countDocuments({}), 0);
  assert.equal((await rawModule(module._id))?.revision, 0);
});

test('unbranded reported state creation fails whatever the retirement order (ingestion races are in reported-state.integration)', async () => {
  const first = await createModule();
  await retireVehicleModule({
    moduleId: first._id,
    expectedRevision: 0,
    actorUserId: id(),
    reason: 'ADMINISTRATIVE',
  });
  await assert.rejects(
    ReportedStateModel.create(reportedStateFor(first)),
    AutomationWriteProtectionError,
  );

  const second = await createModule();
  const [created, retired] = await Promise.allSettled([
    runInAutomationTransaction((session) =>
      ReportedStateModel.create([reportedStateFor(second)], { session }),
    ),
    retireVehicleModule({
      moduleId: second._id,
      expectedRevision: 0,
      actorUserId: id(),
      reason: 'ADMINISTRATIVE',
    }),
  ]);
  assert.equal(created?.status, 'rejected');
  assert.ok(
    created?.status === 'rejected' && created.reason instanceof AutomationWriteProtectionError,
  );
  assert.equal(retired?.status, 'fulfilled');

  const third = await createModule();
  const [retiredFirst, createdAfter] = await Promise.allSettled([
    retireVehicleModule({
      moduleId: third._id,
      expectedRevision: 0,
      actorUserId: id(),
      reason: 'ADMINISTRATIVE',
    }),
    runInAutomationTransaction((session) =>
      ReportedStateModel.create([reportedStateFor(third)], { session }),
    ),
  ]);
  assert.equal(retiredFirst?.status, 'fulfilled');
  assert.equal(createdAfter?.status, 'rejected');
  assert.equal(await db().collection('reported_states').countDocuments({}), 0);
});

test('reported state storage: unique per module, no mutation path, freshness on read', async () => {
  const module = await createModule();
  const base = reportedStateFor(module);
  const states = db().collection('reported_states');
  // Test-only seeding through the raw driver: only the TKT-021 ingestion service writes through Mongoose.
  const inserted = await states.insertOne({
    ...base,
    createdAt: new Date(),
    updatedAt: new Date(),
  });
  await assert.rejects(states.insertOne({ ...base, reportId: 'r-2' }), (error: unknown) => {
    assert.equal((error as { code?: unknown }).code, 11000);
    return true;
  });
  const stored = await states.findOne({ _id: inserted.insertedId });
  assert.ok(stored);

  for (const attempt of [
    () => ReportedStateModel.updateOne({ _id: stored._id }, { $set: { quality: 'UNKNOWN' } }),
    () => ReportedStateModel.findOneAndUpdate({ _id: stored._id }, { $inc: { sequence: 1 } }),
    () => ReportedStateModel.updateMany({}, { $set: { quality: 'UNKNOWN' } }),
    () => ReportedStateModel.replaceOne({ _id: stored._id }, base),
    () => ReportedStateModel.deleteOne({ _id: stored._id }),
    () => ReportedStateModel.deleteMany({}),
    () => ReportedStateModel.bulkWrite([{ deleteOne: { filter: { _id: stored._id } } }]),
    async () => {
      const loaded = await ReportedStateModel.findById(stored._id).orFail();
      loaded.sequence = 13;
      return loaded.save({ validateBeforeSave: false });
    },
    async () => (await ReportedStateModel.findById(stored._id).orFail()).deleteOne(),
  ]) {
    await assert.rejects(attempt(), AutomationWriteProtectionError);
  }
  assert.deepEqual(await states.findOne({ _id: stored._id }), stored);

  const loaded = await ReportedStateModel.findById(stored._id).lean().orFail();
  const freshness = assessReportedStateFreshness(
    {
      quality: loaded.quality,
      observedAt: loaded.observedAt ?? null,
      observationTimeTrust: loaded.observationTimeTrust,
      receivedAt: loaded.receivedAt,
    },
    new Date(),
    { maxObservationAgeMs: 60_000, maxClockSkewMs: 1_000 },
  );
  assert.equal(freshness.temporalFreshness, 'UNKNOWN', 'an untrusted clock never yields freshness');
  assert.equal(freshness.confirmsPhysicalState, false);
  assert.notEqual(freshness.receptionAgeMs, null);
});

async function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const server = createServer();
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const address = server.address();
      server.close(() =>
        typeof address === 'object' && address ? resolve(address.port) : reject(new Error('port')),
      );
    });
  });
}

async function runMigrationCli(args: string[]): Promise<{ code: number | null; output: string }> {
  assert.ok(mongo);
  const child = spawn(
    process.execPath,
    ['--import', 'tsx', 'src/scripts/automation-foundation-migration.ts', ...args],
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

test('the migration CLI requires exactly one mode and never prints credentials', async () => {
  assert.ok(mongo);
  assert.equal((await runMigrationCli([])).code, 2);
  assert.equal((await runMigrationCli(['--preflight', '--apply'])).code, 2);
  const preflight = await runMigrationCli(['--preflight']);
  assert.equal(preflight.code, 0, preflight.output);
  assert.match(preflight.output, /"canMigrateSafely": true/);
  const apply = await runMigrationCli(['--apply']);
  assert.equal(apply.code, 0, apply.output);
  assert.match(apply.output, /"applied": false/);
  const postflight = await runMigrationCli(['--postflight']);
  assert.equal(postflight.code, 0, postflight.output);
  assert.match(postflight.output, /"ready": true/);

  await db()
    .collection('reported_states')
    .createIndex({ receivedAt: 1 }, { name: 'illegal_ttl', expireAfterSeconds: 60 });
  try {
    const blocked = await runMigrationCli(['--apply']);
    assert.equal(blocked.code, 1);
    assert.match(blocked.output, /"blocked": true/);
    assert.equal((await runMigrationCli(['--postflight'])).code, 1);
  } finally {
    await db().collection('reported_states').dropIndex('illegal_ttl');
  }
  for (const run of [preflight, apply, postflight]) {
    assert.equal(run.output.includes(mongo.password), false);
    assert.equal(run.output.includes('mongodb://'), false);
  }
});

test('the real server starts on the migrated replica set and never logs credentials', async () => {
  assert.ok(mongo);
  const port = await freePort();
  const child = spawn(process.execPath, ['--import', 'tsx', 'src/server.ts'], {
    cwd: serviceRoot,
    env: {
      ...process.env,
      NODE_ENV: 'test',
      HOST: '127.0.0.1',
      PORT: String(port),
      DATABASE_URL: mongo.uri,
      INTERNAL_AUTH_KEYRING_JSON: '[]',
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let output = '';
  child.stdout.on('data', (chunk: Buffer) => (output += chunk.toString()));
  child.stderr.on('data', (chunk: Buffer) => (output += chunk.toString()));
  const exited = new Promise<number | null>((resolve) => child.once('exit', resolve));
  try {
    let ready: Response | undefined;
    for (let attempt = 0; attempt < 240 && !ready; attempt += 1) {
      try {
        ready = await fetch(`http://127.0.0.1:${port}/health/ready`, {
          signal: AbortSignal.timeout(500),
        });
      } catch {
        await new Promise((resolve) => setTimeout(resolve, 250));
      }
    }
    assert.ok(ready, output.slice(-2000));
    assert.equal(ready.status, 200);
    const live = await fetch(`http://127.0.0.1:${port}/health`);
    assert.equal(live.status, 200);
    const docs = (await (await fetch(`http://127.0.0.1:${port}/docs/json`)).json()) as {
      paths: Record<string, unknown>;
    };
    assert.deepEqual(Object.keys(docs.paths).sort(), [
      '/health',
      '/health/ready',
      '/vehicles/{vehicleId}/modules',
      '/vehicles/{vehicleId}/modules/{moduleId}',
      '/vehicles/{vehicleId}/modules/{moduleId}/configurations',
      '/vehicles/{vehicleId}/modules/{moduleId}/configurations/{version}',
      '/vehicles/{vehicleId}/modules/{moduleId}/disable',
      '/vehicles/{vehicleId}/modules/{moduleId}/enable',
      '/vehicles/{vehicleId}/modules/{moduleId}/reported-state',
      '/vehicles/{vehicleId}/modules/{moduleId}/rules',
      '/vehicles/{vehicleId}/modules/{moduleId}/rules/families/{ruleFamilyId}/history',
      '/vehicles/{vehicleId}/modules/{moduleId}/rules/{ruleId}',
      '/vehicles/{vehicleId}/modules/{moduleId}/rules/{ruleId}/disable',
      '/vehicles/{vehicleId}/modules/{moduleId}/rules/{ruleId}/enable',
      '/vehicles/{vehicleId}/modules/{moduleId}/rules/{ruleId}/supersede',
    ]);
  } finally {
    child.kill();
    await exited;
  }
  assert.match(output, /"phase":"http-server","status":"ready"/);
  assert.equal(output.includes(mongo.password), false);
  assert.equal(output.includes(encodeURIComponent(mongo.password)), false);
  assert.equal(output.includes('mongodb://'), false);
});
