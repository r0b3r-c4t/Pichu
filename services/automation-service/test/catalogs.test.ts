import assert from 'node:assert/strict';
import { readdir, readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { z } from 'zod';
import {
  automationRuleHash,
  createConfigurationCatalog,
  createRuleCatalog,
  findSafetyCriticalKey,
  isConfigurationCatalog,
  isRuleCatalog,
  moduleConfigurationHash,
  PRODUCTION_CONFIGURATION_CATALOG,
  PRODUCTION_RULE_CATALOG,
  validateModuleConfiguration,
  validateRuleDefinition,
  type ConfigurationCatalog,
  type ConfigurationSchemaEntry,
} from '../src/domain/catalogs.js';
import { canonicalJson, CanonicalJsonError } from '../src/domain/canonical-json.js';
import { MODULE_CONFIGURATION_MAX_BYTES } from '../src/models/automation-constants.js';
import { AutomationServiceError } from '../src/services/automation-errors.js';
import {
  TEST_CAPABILITY_KEY,
  TEST_CONFIGURATION_CATALOG,
  TEST_RULE_CATALOG,
  VALID_PARAMETERS,
  VALID_RULE_DEFINITION,
} from './fixtures/catalogs.js';

function code(expected: string) {
  return (error: unknown) => error instanceof AutomationServiceError && error.code === expected;
}

test('canonical JSON is deterministic and rejects non-JSON or operator-like input', () => {
  assert.equal(canonicalJson({ b: 1, a: [true, null, 'x'] }), '{"a":[true,null,"x"],"b":1}');
  assert.equal(canonicalJson({ a: { d: 1, c: 2 } }), canonicalJson({ a: { c: 2, d: 1 } }));
  for (const bad of [
    { a: undefined },
    { a: Number.NaN },
    { a: Number.POSITIVE_INFINITY },
    { a: -0 },
    { a: new Date() },
    { $set: 1 },
    { 'a.b': 1 },
    { a: () => 1 },
    { a: 1n },
  ]) {
    assert.throws(() => canonicalJson(bad), CanonicalJsonError);
  }
  let deep: unknown = 1;
  for (let index = 0; index < 9; index += 1) deep = { a: deep };
  assert.throws(() => canonicalJson(deep), /too deep/);
});

test('hashes are versioned, domain-separated and order-independent', () => {
  const first = moduleConfigurationHash('sunroof.main', 1, { b: 2, a: 1 });
  assert.equal(first, moduleConfigurationHash('sunroof.main', 1, { a: 1, b: 2 }));
  assert.match(first, /^sha256:[0-9a-f]{64}$/);
  assert.notEqual(first, moduleConfigurationHash('sunroof.main', 2, { a: 1, b: 2 }));
  assert.notEqual(first, moduleConfigurationHash('sunroof.alt', 1, { a: 1, b: 2 }));
  assert.notEqual(first, automationRuleHash('sunroof.main', 1, { a: 1, b: 2 }));
});

test('production catalogs approve SUNROOF configuration and scheduled close rules', () => {
  assert.equal(PRODUCTION_CONFIGURATION_CATALOG.size, 1);
  assert.equal(PRODUCTION_RULE_CATALOG.size, 1);
  assert.ok(Object.isFrozen(PRODUCTION_CONFIGURATION_CATALOG));
  assert.match(
    validateModuleConfiguration(PRODUCTION_CONFIGURATION_CATALOG, {
      kind: 'SUNROOF',
      capabilityKey: 'sunroof.main',
      schemaVersion: 1,
      parameters: {},
    }).parametersHash,
    /^sha256:/,
  );
  assert.doesNotThrow(() =>
    validateModuleConfiguration(PRODUCTION_CONFIGURATION_CATALOG, {
      kind: 'SUNROOF',
      capabilityKey: 'sunroof.secondary',
      schemaVersion: 1,
      parameters: {},
    }),
  );
  assert.throws(
    () =>
      validateModuleConfiguration(PRODUCTION_CONFIGURATION_CATALOG, {
        kind: 'SUNROOF',
        capabilityKey: 'sunroof.main',
        schemaVersion: 1,
        parameters: { extra: true },
      }),
    code('INVALID_CONFIGURATION'),
  );
  assert.throws(
    () => validateRuleDefinition(PRODUCTION_RULE_CATALOG, VALID_RULE_DEFINITION),
    code('UNSUPPORTED_RULE_DEFINITION'),
  );
  const scheduled = {
    kind: 'SUNROOF_SCHEDULED_ACTION',
    schemaVersion: 1,
    spec: {
      trigger: { kind: 'DAILY_TIME', localTime: '23:59', timeZone: 'America/Mexico_City' },
      action: { kind: 'MODULE_ACTION', action: 'CLOSE' },
    },
  };
  assert.match(
    validateRuleDefinition(PRODUCTION_RULE_CATALOG, scheduled).definitionHash,
    /^sha256:/,
  );
  for (const localTime of ['24:00', '9:00', '12:60']) {
    assert.throws(
      () =>
        validateRuleDefinition(PRODUCTION_RULE_CATALOG, {
          ...scheduled,
          spec: { ...scheduled.spec, trigger: { ...scheduled.spec.trigger, localTime } },
        }),
      code('INVALID_RULE_DEFINITION'),
    );
  }
  assert.throws(
    () =>
      validateRuleDefinition(PRODUCTION_RULE_CATALOG, {
        ...scheduled,
        spec: {
          ...scheduled.spec,
          trigger: { ...scheduled.spec.trigger, timeZone: 'US/Central' },
        },
      }),
    code('INVALID_RULE_DEFINITION'),
  );
  assert.equal(
    PRODUCTION_RULE_CATALOG.find('SUNROOF_SCHEDULED_ACTION', 1)?.executionSupported,
    false,
  );
});

test('non-empty catalogs cannot be created in production and only branded catalogs count', () => {
  const previous = process.env.NODE_ENV;
  process.env.NODE_ENV = 'production';
  try {
    assert.throws(
      () =>
        createConfigurationCatalog([
          { capabilityKey: 'sunroof.main', schemaVersion: 1, parameters: z.strictObject({}) },
        ]),
      /not approved for production/,
    );
    assert.throws(
      () =>
        createRuleCatalog([
          {
            kind: 'X',
            schemaVersion: 1,
            executionSupported: false,
            spec: z.strictObject({}),
          },
        ]),
      /not approved for production/,
    );
    assert.equal(createConfigurationCatalog([]).size, 0);
  } finally {
    if (previous === undefined) delete process.env.NODE_ENV;
    else process.env.NODE_ENV = previous;
  }
  const forged: ConfigurationCatalog = { size: 1, find: () => undefined };
  assert.equal(isConfigurationCatalog(forged), false);
  assert.equal(isConfigurationCatalog(TEST_CONFIGURATION_CATALOG), true);
  assert.equal(isRuleCatalog(TEST_RULE_CATALOG), true);
  assert.equal(isRuleCatalog(TEST_CONFIGURATION_CATALOG), false);
});

test('catalogs and their entries cannot change after construction', () => {
  const parameters = z.strictObject({ a: z.number() });
  const replacement = z.strictObject({ b: z.number() });
  const entries: ConfigurationSchemaEntry[] = [
    { capabilityKey: 'mutable.key', schemaVersion: 1, parameters },
  ];
  const catalog = createConfigurationCatalog(entries);
  entries[0] = { capabilityKey: 'mutable.key', schemaVersion: 1, parameters: replacement };
  entries.push({ capabilityKey: 'mutable.key', schemaVersion: 2, parameters: replacement });
  assert.equal(catalog.size, 1);
  const mutableIdentity = { kind: 'SUNROOF' as const, capabilityKey: 'mutable.key' };
  assert.equal(catalog.find(mutableIdentity, 1)?.parameters, parameters);
  assert.equal(catalog.find(mutableIdentity, 2), undefined);

  const entry = catalog.find(mutableIdentity, 1);
  assert.ok(entry && Object.isFrozen(entry));
  for (const target of [catalog, PRODUCTION_CONFIGURATION_CATALOG, PRODUCTION_RULE_CATALOG]) {
    assert.ok(Object.isFrozen(target));
    assert.throws(() => Object.assign(target, { size: 9 }), TypeError);
    assert.throws(() => Object.assign(target, { find: () => entry }), TypeError);
  }
  assert.throws(() => Object.assign(entry, { parameters: replacement }), TypeError);
  assert.equal(PRODUCTION_CONFIGURATION_CATALOG.find(mutableIdentity, 1)?.kind, 'SUNROOF');
  assert.equal(PRODUCTION_CONFIGURATION_CATALOG.size, 1);
});

test('production catalogs stay fixed whatever NODE_ENV says at runtime', () => {
  const previous = process.env.NODE_ENV;
  try {
    for (const environment of ['test', 'development', 'production', undefined]) {
      if (environment === undefined) delete process.env.NODE_ENV;
      else process.env.NODE_ENV = environment;
      assert.equal(PRODUCTION_CONFIGURATION_CATALOG.size, 1);
      assert.equal(PRODUCTION_RULE_CATALOG.size, 1);
      assert.doesNotThrow(() =>
        validateModuleConfiguration(PRODUCTION_CONFIGURATION_CATALOG, {
          kind: 'SUNROOF',
          capabilityKey: 'sunroof.main',
          schemaVersion: 1,
          parameters: {},
        }),
      );
      assert.throws(
        () => validateRuleDefinition(PRODUCTION_RULE_CATALOG, VALID_RULE_DEFINITION),
        code('UNSUPPORTED_RULE_DEFINITION'),
      );
    }
  } finally {
    if (previous === undefined) delete process.env.NODE_ENV;
    else process.env.NODE_ENV = previous;
  }
});

test('source code keeps the approved production catalog isolated from fixtures', async () => {
  const sourceRoot = fileURLToPath(new URL('../src/', import.meta.url));
  const files = (await readdir(sourceRoot, { recursive: true })).filter((file) =>
    file.endsWith('.ts'),
  );
  assert.ok(files.length > 0);
  const constructions: string[] = [];
  for (const file of files) {
    const source = await readFile(join(sourceRoot, file), 'utf8');
    assert.doesNotMatch(source, /from\s+'[^']*(?:\/test\/|fixtures)[^']*'/, file);
    assert.doesNotMatch(source, /NOTIFY_ON_STATE/, file);
    for (const match of source.matchAll(/create(?:Configuration|Rule)Catalog\(([^)]*)\)/g)) {
      if (!source.slice(0, match.index).endsWith('function ')) constructions.push(match[0]);
    }
  }
  assert.equal(constructions.length, 1);
  const tsconfig = JSON.parse(
    await readFile(fileURLToPath(new URL('../tsconfig.json', import.meta.url)), 'utf8'),
  ) as { include?: string[] };
  assert.deepEqual(tsconfig.include, ['src/**/*.ts']);
});

test('catalog construction rejects invalid or duplicate entries', () => {
  const parameters = z.strictObject({});
  assert.throws(
    () => createConfigurationCatalog([{ capabilityKey: 'Bad Key', schemaVersion: 1, parameters }]),
    /capabilityKey/,
  );
  assert.throws(
    () => createConfigurationCatalog([{ capabilityKey: 'a', schemaVersion: 0, parameters }]),
    /schemaVersion/,
  );
  assert.throws(
    () =>
      createConfigurationCatalog([
        { capabilityKey: 'a', schemaVersion: 1, parameters },
        { capabilityKey: 'a', schemaVersion: 1, parameters },
      ]),
    /Duplicate/,
  );
  assert.throws(
    () =>
      createConfigurationCatalog([
        { kind: 'SUNROOF', schemaVersion: 1, parameters },
        { kind: 'SUNROOF', schemaVersion: 1, parameters },
      ]),
    /Duplicate/,
  );
  assert.throws(
    () =>
      createConfigurationCatalog([
        {
          kind: 'SUNROOF',
          capabilityKey: 'sunroof.main',
          schemaVersion: 1,
          parameters,
        } as unknown as ConfigurationSchemaEntry,
      ]),
    /exactly one/,
  );
  assert.throws(() =>
    createRuleCatalog([
      { kind: 'lower', schemaVersion: 1, executionSupported: false, spec: parameters },
    ]),
  );
});

test('configuration validation enforces schema, size, canonical form and safety denylist', () => {
  const valid = validateModuleConfiguration(TEST_CONFIGURATION_CATALOG, {
    kind: 'SUNROOF',
    capabilityKey: TEST_CAPABILITY_KEY,
    schemaVersion: 1,
    parameters: VALID_PARAMETERS,
  });
  assert.equal(
    valid.parametersHash,
    moduleConfigurationHash(TEST_CAPABILITY_KEY, 1, VALID_PARAMETERS),
  );
  const attempt =
    (parameters: unknown, schemaVersion = 1) =>
    () =>
      validateModuleConfiguration(TEST_CONFIGURATION_CATALOG, {
        kind: 'SUNROOF',
        capabilityKey: TEST_CAPABILITY_KEY,
        schemaVersion,
        parameters,
      });
  assert.throws(attempt({ ...VALID_PARAMETERS, extra: 1 }), code('INVALID_CONFIGURATION'));
  assert.throws(
    attempt({ ventPositionPercent: 101, closeOnRain: true }),
    code('INVALID_CONFIGURATION'),
  );
  assert.throws(attempt([1, 2]), code('INVALID_CONFIGURATION'));
  assert.throws(
    attempt({ ...VALID_PARAMETERS, motorCurrentLimit: 5 }),
    code('INVALID_CONFIGURATION'),
  );
  assert.throws(attempt(VALID_PARAMETERS, 9), code('UNSUPPORTED_CONFIGURATION_SCHEMA'));
  const overhead = Buffer.byteLength('{"notes":""}');
  assert.ok(attempt({ notes: 'x'.repeat(MODULE_CONFIGURATION_MAX_BYTES - overhead) }, 2)());
  assert.throws(
    attempt({ notes: 'x'.repeat(MODULE_CONFIGURATION_MAX_BYTES - overhead + 1) }, 2),
    /maximum size/,
  );
});

test('the firmware safety denylist inspects nested keys', () => {
  for (const key of [
    'maxMotorCurrent',
    'pinch_sensitivity',
    'travelTimeMs',
    'relay',
    'watchdogMs',
  ]) {
    assert.equal(findSafetyCriticalKey({ outer: [{ [key]: 1 }] }), key);
  }
  assert.equal(findSafetyCriticalKey(VALID_PARAMETERS), undefined);
});

test('rule validation is discriminated by kind and version and rejects transforms', () => {
  assert.match(
    validateRuleDefinition(TEST_RULE_CATALOG, VALID_RULE_DEFINITION).definitionHash,
    /^sha256:/,
  );
  assert.throws(
    () => validateRuleDefinition(TEST_RULE_CATALOG, { ...VALID_RULE_DEFINITION, schemaVersion: 2 }),
    code('UNSUPPORTED_RULE_DEFINITION'),
  );
  assert.throws(
    () =>
      validateRuleDefinition(TEST_RULE_CATALOG, {
        ...VALID_RULE_DEFINITION,
        spec: { state: 'OPEN', channel: 'SMS' },
      }),
    code('INVALID_RULE_DEFINITION'),
  );
  const stripping = createRuleCatalog([
    {
      kind: 'STRIP',
      schemaVersion: 1,
      executionSupported: false,
      spec: z.object({ a: z.number() }),
    },
  ]);
  assert.throws(
    () =>
      validateRuleDefinition(stripping, { kind: 'STRIP', schemaVersion: 1, spec: { a: 1, b: 2 } }),
    code('INVALID_RULE_DEFINITION'),
  );
});
