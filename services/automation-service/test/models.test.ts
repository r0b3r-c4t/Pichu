import assert from 'node:assert/strict';
import { test } from 'node:test';
import mongoose, { Types } from 'mongoose';
import { moduleConfigurationHash, automationRuleHash } from '../src/domain/catalogs.js';
import { AUTOMATION_DOMAIN_MODELS, CRITICAL_INDEXES } from '../src/database/bootstrap.js';
import { REPORTED_STATE_VALUE_MAX_BYTES } from '../src/models/automation-constants.js';
import { AutomationRuleModel } from '../src/models/automation-rule.model.js';
import { ModuleConfigurationModel } from '../src/models/module-configuration.model.js';
import {
  authorizeReportedStateIngestionWrite,
  isAuthorizedReportedStateIngestionWrite,
} from '../src/models/reported-state-write-authority.js';
import { ReportedStateModel } from '../src/models/reported-state.model.js';
import { VehicleModuleModel } from '../src/models/vehicle-module.model.js';
import { AutomationWriteProtectionError } from '../src/models/write-guards.js';
import { TEST_CAPABILITY_KEY, VALID_PARAMETERS } from './fixtures/catalogs.js';

const id = () => new Types.ObjectId();

async function invalid(document: mongoose.Document, pattern: RegExp): Promise<void> {
  await assert.rejects(document.validate(), (error: unknown) => {
    assert.ok(error instanceof mongoose.Error.ValidationError);
    assert.match(error.message, pattern);
    return true;
  });
}

test('schema indexes match the exact critical index specification', () => {
  for (const model of AUTOMATION_DOMAIN_MODELS) {
    const expected = CRITICAL_INDEXES.find((spec) => spec.collection === model.collection.name);
    assert.ok(expected, `missing critical index spec for ${model.collection.name}`);
    const declared = model.schema.indexes().map(([key, options]) => ({
      name: options.name,
      key,
      ...(options.unique ? { unique: true } : {}),
      ...(options.partialFilterExpression
        ? { partialFilterExpression: options.partialFilterExpression }
        : {}),
    }));
    assert.deepEqual(declared, expected.indexes);
  }
  assert.deepEqual(
    AUTOMATION_DOMAIN_MODELS.map((model) => model.collection.name),
    [
      'vehicle_modules',
      'module_configurations',
      'automation_rules',
      'reported_states',
      'automation_report_dedupe',
    ],
  );
});

function newModule(overrides: Record<string, unknown> = {}) {
  return new VehicleModuleModel({
    vehicleId: id(),
    deviceId: id(),
    kind: 'SUNROOF',
    capabilityKey: TEST_CAPABILITY_KEY,
    createdByUserId: id(),
    ...overrides,
  });
}

test('vehicle modules default to DRAFT, UNVERIFIED, unconfigured and without intent', async () => {
  const module = newModule();
  await module.validate();
  assert.equal(module.status, 'DRAFT');
  assert.equal(module.capabilityVerification.status, 'UNVERIFIED');
  assert.equal(module.metadata.displayName, null);
  assert.equal(module.desiredConfigurationVersion, null);
  assert.equal(module.appliedConfiguration, null);
  assert.equal(module.desiredOperationalState, null);
  assert.equal(module.revision, 0);
});

test('vehicle module invariants reject invented capability, state and audit', async () => {
  await invalid(newModule({ kind: 'WINDOW' }), /kind|Unsupported/);
  await invalid(newModule({ capabilityKey: 'Sunroof Main' }), /capability/i);
  await invalid(newModule({ status: 'ENABLED' }), /verified capability/);
  await invalid(
    newModule({ capabilityVerification: { status: 'VERIFIED' } }),
    /complete, bounded evidence/,
  );
  await invalid(
    newModule({ capabilityVerification: { status: 'UNVERIFIED', firmwareVersion: '1.2.3' } }),
    /carry no evidence/,
  );
  await invalid(newModule({ appliedConfiguration: { version: 1 } }), /verified device/);
  await invalid(newModule({ desiredOperationalState: { open: true } }), /Operational intents/);
  await invalid(newModule({ desiredConfigurationVersion: 0 }), /desiredConfigurationVersion/);
  await invalid(newModule({ status: 'RETIRED' }), /Retirement audit/);
  await invalid(newModule({ retiredAt: new Date() }), /Retirement audit/);
  await invalid(newModule({ metadata: { displayName: '' } }), /displayName/);
  await invalid(newModule({ metadata: { displayName: 'x'.repeat(81) } }), /displayName/);
  await newModule({
    status: 'ENABLED',
    desiredConfigurationVersion: 1,
    capabilityVerification: {
      status: 'VERIFIED',
      capabilityVersion: 1,
      firmwareVersion: '1.0.0',
      verifiedAt: new Date('2026-11-30T10:00:00.000Z'),
      expiresAt: new Date('2026-12-01T10:00:00.000Z'),
      source: 'device-service',
    },
  }).validate();
});

test('vehicle module save guard holds even when validation is skipped', async () => {
  for (const overrides of [
    { status: 'ENABLED' },
    { capabilityVerification: { status: 'REJECTED' } },
    { desiredConfigurationVersion: 1 },
    { revision: 3 },
    {
      status: 'RETIRED',
      retiredAt: new Date(),
      retiredByUserId: id(),
      retirementReason: 'ADMINISTRATIVE',
    },
  ]) {
    await assert.rejects(
      newModule(overrides).save({ validateBeforeSave: false }),
      AutomationWriteProtectionError,
    );
    await assert.rejects(
      VehicleModuleModel.insertOne(newModule(overrides).toObject(), { validateBeforeSave: false }),
      AutomationWriteProtectionError,
    );
  }
});

test('vehicle module query guards reject bypass shapes before reaching the database', async () => {
  const filter = { _id: id(), revision: 0 };
  const completeEvidence = {
    status: 'VERIFIED',
    capabilityVersion: 1,
    firmwareVersion: '1.0.0',
    verifiedAt: new Date('2026-12-01T10:00:00.000Z'),
    expiresAt: new Date('2026-12-01T11:00:00.000Z'),
    source: 'device-service',
  };
  const attempts: Array<() => Promise<unknown>> = [
    () => VehicleModuleModel.updateOne({ _id: id() }, { $set: { status: 'RETIRED' } }),
    () =>
      VehicleModuleModel.updateOne(filter, { $set: { status: 'ENABLED' }, $inc: { revision: 1 } }),
    () =>
      VehicleModuleModel.updateOne(filter, {
        $set: { 'capabilityVerification.status': 'VERIFIED' },
        $inc: { revision: 1 },
      }),
    () =>
      VehicleModuleModel.findOneAndUpdate(filter, {
        $set: { status: 'ENABLED', capabilityVerification: completeEvidence },
        $inc: { revision: 1 },
      }),
    () =>
      VehicleModuleModel.updateOne(filter, [{ $set: { status: 'ENABLED' } }], {
        updatePipeline: true,
      }),
    () => VehicleModuleModel.updateOne(filter, { $inc: { revision: 1 } }, { upsert: true }),
    () =>
      VehicleModuleModel.updateOne(
        filter,
        { $set: { capabilityKey: 'other' }, $inc: { revision: 1 } },
        { overwriteImmutable: true },
      ),
    () => VehicleModuleModel.updateOne(filter, { $rename: { status: 'legacy' } }),
    () => VehicleModuleModel.updateOne(filter, { $unset: { retiredAt: 1 }, $inc: { revision: 1 } }),
    () => VehicleModuleModel.updateMany({}, { $set: { status: 'DISABLED' } }),
    () => VehicleModuleModel.replaceOne(filter, {}),
    () => VehicleModuleModel.findOneAndReplace(filter, {}),
    () => VehicleModuleModel.deleteOne(filter),
    () => VehicleModuleModel.deleteMany({}),
    () => VehicleModuleModel.findOneAndDelete(filter),
    () => VehicleModuleModel.insertMany([{}]),
    () =>
      VehicleModuleModel.bulkWrite([
        { updateOne: { filter, update: { $set: { status: 'ENABLED' } } } },
      ]),
    () =>
      VehicleModuleModel.bulkSave([
        newModule({ status: 'ENABLED', capabilityVerification: completeEvidence }),
      ]),
  ];
  for (const attempt of attempts) {
    await assert.rejects(attempt(), AutomationWriteProtectionError);
  }
});

function newConfiguration(overrides: Record<string, unknown> = {}) {
  return new ModuleConfigurationModel({
    moduleId: id(),
    vehicleId: id(),
    version: 1,
    capabilityKey: TEST_CAPABILITY_KEY,
    schemaVersion: 1,
    parameters: VALID_PARAMETERS,
    parametersHash: moduleConfigurationHash(TEST_CAPABILITY_KEY, 1, VALID_PARAMETERS),
    createdByUserId: id(),
    ...overrides,
  });
}

test('module configurations enforce versions and the canonical versioned hash', async () => {
  await newConfiguration().validate();
  await invalid(newConfiguration({ version: 0 }), /version/);
  await invalid(newConfiguration({ version: Number.MAX_SAFE_INTEGER + 1 }), /version/);
  await invalid(newConfiguration({ version: 1.5 }), /version/);
  await invalid(newConfiguration({ supersedesVersion: 1 }), /supersedesVersion/);
  await invalid(newConfiguration({ parametersHash: `sha256:${'0'.repeat(64)}` }), /does not match/);
  await invalid(
    newConfiguration({ parameters: { ...VALID_PARAMETERS, closeOnRain: false } }),
    /does not match/,
  );
});

test('module configuration saves fall back to the strict production catalog', async () => {
  await assert.rejects(newConfiguration().save(), /do not match the approved schema/);
  await assert.rejects(
    newConfiguration().save({ validateBeforeSave: false }),
    AutomationWriteProtectionError,
  );
  const forged = newConfiguration();
  forged.$locals.configurationCatalog = { size: 1, find: () => ({}) };
  await assert.rejects(forged.save(), /do not match the approved schema/);
});

test('default catalogs ignore NODE_ENV and also guard insertOne', async () => {
  const previous = process.env.NODE_ENV;
  try {
    for (const environment of ['test', 'development', undefined]) {
      if (environment === undefined) delete process.env.NODE_ENV;
      else process.env.NODE_ENV = environment;
      await assert.rejects(
        ModuleConfigurationModel.insertOne(newConfiguration().toObject()),
        /do not match the approved schema/,
      );
      await assert.rejects(
        AutomationRuleModel.insertOne(newRule().toObject()),
        /No approved rule definition/,
      );
    }
  } finally {
    if (previous === undefined) delete process.env.NODE_ENV;
    else process.env.NODE_ENV = previous;
  }
});

test('module configuration history rejects every Mongoose mutation path', async () => {
  const attempts: Array<() => Promise<unknown>> = [
    () => ModuleConfigurationModel.updateOne({}, { $set: { version: 2 } }),
    () => ModuleConfigurationModel.findOneAndUpdate({}, { $set: { version: 2 } }),
    () => ModuleConfigurationModel.updateMany({}, { $set: { version: 2 } }),
    () => ModuleConfigurationModel.replaceOne({}, {}),
    () => ModuleConfigurationModel.findOneAndReplace({}, {}),
    () => ModuleConfigurationModel.deleteOne({}),
    () => ModuleConfigurationModel.deleteMany({}),
    () => ModuleConfigurationModel.findOneAndDelete({}),
    () => ModuleConfigurationModel.insertMany([{}]),
    () => ModuleConfigurationModel.bulkWrite([{ deleteMany: { filter: {} } }]),
    () => ModuleConfigurationModel.bulkSave([newConfiguration({ version: 2 })]),
  ];
  for (const attempt of attempts) {
    await assert.rejects(attempt(), AutomationWriteProtectionError);
  }
});

function newRule(overrides: Record<string, unknown> = {}) {
  const definition = { kind: 'NOTIFY_ON_STATE', schemaVersion: 1, spec: { state: 'OPEN' } };
  return new AutomationRuleModel({
    vehicleId: id(),
    moduleId: id(),
    ruleFamilyId: id(),
    definitionVersion: 1,
    definition,
    definitionHash: automationRuleHash(definition.kind, definition.schemaVersion, definition.spec),
    createdByUserId: id(),
    ...overrides,
  });
}

test('automation rules enforce definitions, hashes, statuses and archive audit', async () => {
  await newRule().validate();
  await invalid(newRule({ moduleId: null }), /moduleId|required/i);
  await invalid(newRule({ ruleFamilyId: null }), /ruleFamilyId/i);
  await invalid(newRule({ definitionVersion: 0 }), /definitionVersion/i);
  await invalid(newRule({ definitionHash: `sha256:${'1'.repeat(64)}` }), /does not match/);
  await invalid(newRule({ definition: { kind: 'bad kind', schemaVersion: 1, spec: {} } }), /kind/);
  await invalid(newRule({ status: 'ACTIVE' }), /status/);
  await invalid(newRule({ status: 'ARCHIVED' }), /Archive audit/);
  await assert.rejects(newRule().save(), /No approved rule definition/);
  await assert.rejects(
    newRule({ status: 'DISABLED' }).save({ validateBeforeSave: false }),
    /DRAFT at revision 0/,
  );
  const filter = { _id: id(), revision: 0 };
  for (const attempt of [
    () =>
      AutomationRuleModel.updateOne(filter, {
        $set: { 'definition.spec': {} },
        $inc: { revision: 1 },
      }),
    () =>
      AutomationRuleModel.updateOne(filter, { $set: { status: 'ACTIVE' }, $inc: { revision: 1 } }),
    () => AutomationRuleModel.updateOne({ _id: id() }, { $set: { status: 'DISABLED' } }),
    () => AutomationRuleModel.updateMany({}, { $set: { status: 'ARCHIVED' } }),
    () => AutomationRuleModel.deleteOne(filter),
  ]) {
    await assert.rejects(attempt(), AutomationWriteProtectionError);
  }
});

const FINGERPRINT = `sha256:${'a'.repeat(64)}`;

function newReportedState(overrides: Record<string, unknown> = {}) {
  const deviceId = id();
  return new ReportedStateModel({
    moduleId: id(),
    vehicleId: id(),
    deviceId,
    quality: 'MEASURED',
    value: { position: 'CLOSED' },
    observationSource: 'DEVICE_SENSOR',
    observedAt: new Date(),
    observationTimeTrust: 'TRUSTED',
    receivedAt: new Date(),
    schemaKind: 'SUNROOF_STATE',
    schemaVersion: 1,
    emitter: {
      type: 'DEVICE',
      deviceId,
      credentialId: id(),
      credentialFingerprint: FINGERPRINT,
    },
    transport: { channel: 'PHONE_RELAY_BLE', relayUserId: id() },
    reportId: 'report-1',
    bootId: 'boot-a1',
    bootCounter: 1,
    sequence: 0,
    ...overrides,
  });
}

test('reported state separates quality, source, time trust, emitter and transport', async () => {
  await newReportedState().validate();
  await newReportedState({
    quality: 'UNKNOWN',
    value: null,
    observationSource: 'NONE',
    observedAt: null,
    observationTimeTrust: 'UNAVAILABLE',
    transport: { channel: 'PHONE_RELAY_LOCAL_WIFI', relayUserId: id() },
    emitter: undefined,
  })
    .validate()
    .then(
      () => assert.fail('emitter is required'),
      (error: unknown) => assert.ok(error instanceof mongoose.Error.ValidationError),
    );
  await invalid(newReportedState({ quality: 'UNKNOWN' }), /Observation source/);
  await invalid(
    newReportedState({ quality: 'UNKNOWN', observationSource: 'NONE' }),
    /carry no value/,
  );
  await invalid(newReportedState({ observationSource: 'DEVICE_INFERENCE' }), /Observation source/);
  await invalid(newReportedState({ value: null }), /require a value/);
  await invalid(newReportedState({ observedAt: null }), /observedAt/);
  await invalid(newReportedState({ observationTimeTrust: 'UNAVAILABLE' }), /observedAt/);
  await invalid(
    newReportedState({
      emitter: {
        type: 'DEVICE',
        deviceId: id(),
        credentialId: id(),
        credentialFingerprint: FINGERPRINT,
      },
    }),
    /module device/,
  );
  await invalid(
    newReportedState({
      emitter: { type: 'DEVICE', deviceId: id(), credentialId: null, credentialFingerprint: null },
    }),
    /emitter|credential/i,
  );
  await invalid(newReportedState({ schemaKind: 'sunroof' }), /schemaKind/);
  await invalid(newReportedState({ schemaVersion: 0 }), /schemaVersion/);
  await invalid(newReportedState({ bootCounter: 0 }), /bootCounter/);
  await invalid(newReportedState({ commandId: 'NONE' }), /commandId/);
  await invalid(
    newReportedState({ transport: { channel: 'CLOUD', relayUserId: id() } }),
    /channel|Transport/,
  );
  await invalid(newReportedState({ bootId: 'not opaque!' }), /bootId|opaque/);
  await invalid(newReportedState({ commandId: '' }), /commandId/);
  await invalid(newReportedState({ sequence: -1 }), /sequence/);
  await invalid(
    newReportedState({ appliedConfigurationVersion: 0 }),
    /appliedConfigurationVersion/,
  );
  await invalid(
    newReportedState({ value: { blob: 'x'.repeat(REPORTED_STATE_VALUE_MAX_BYTES) } }),
    /maximum size/,
  );
  for (const attempt of [
    () => ReportedStateModel.updateOne({}, { $set: { quality: 'UNKNOWN' } }),
    () => ReportedStateModel.updateOne({}, { $set: { quality: 'UNKNOWN' } }, { upsert: true }),
    () => ReportedStateModel.replaceOne({}, {}),
    () => ReportedStateModel.deleteMany({}),
    () => ReportedStateModel.insertMany([{}]),
  ]) {
    await assert.rejects(attempt(), AutomationWriteProtectionError);
  }
});

test('valid reported states are created only by the branded ingestion save inside a transaction', async () => {
  await newReportedState().validate();
  await assert.rejects(newReportedState().save(), AutomationWriteProtectionError);
  const branded = newReportedState();
  authorizeReportedStateIngestionWrite(branded);
  assert.equal(isAuthorizedReportedStateIngestionWrite(branded), true);
  // Even branded, a save outside a session (and thus outside the retirement barrier) is refused.
  await assert.rejects(branded.save(), AutomationWriteProtectionError);
  assert.equal(isAuthorizedReportedStateIngestionWrite(newReportedState()), false);
  await assert.rejects(
    newReportedState().save({ validateBeforeSave: false }),
    AutomationWriteProtectionError,
  );
  await assert.rejects(
    ReportedStateModel.insertOne(newReportedState().toObject()),
    AutomationWriteProtectionError,
  );
});

test('production never persists MEASURED observations or a TRUSTED observation time, whatever the catalog says', async () => {
  const previous = process.env.NODE_ENV;
  try {
    // Outside production the model admits them (the catalog is the first line of defense).
    delete process.env.NODE_ENV;
    await newReportedState().validate();
    process.env.NODE_ENV = 'production';
    const blocked = /blocked in production/;
    await invalid(newReportedState(), blocked);
    await invalid(
      newReportedState({
        quality: 'ESTIMATED',
        observationSource: 'DEVICE_INFERENCE',
        observationTimeTrust: 'TRUSTED',
      }),
      blocked,
    );
    await invalid(
      newReportedState({
        quality: 'MEASURED',
        observationSource: 'DEVICE_SENSOR',
        observationTimeTrust: 'UNTRUSTED',
      }),
      blocked,
    );
    // The approved shapes keep validating.
    await newReportedState({
      quality: 'ESTIMATED',
      observationSource: 'DEVICE_INFERENCE',
      observationTimeTrust: 'UNTRUSTED',
    }).validate();
    await newReportedState({
      quality: 'UNKNOWN',
      value: null,
      observationSource: 'NONE',
      observedAt: null,
      observationTimeTrust: 'UNAVAILABLE',
    }).validate();
  } finally {
    if (previous === undefined) delete process.env.NODE_ENV;
    else process.env.NODE_ENV = previous;
  }
});

test('stale is never a persisted reported state field', () => {
  const paths = Object.keys(ReportedStateModel.schema.paths);
  assert.equal(
    paths.some((path) => /stale|fresh/i.test(path)),
    false,
  );
});
