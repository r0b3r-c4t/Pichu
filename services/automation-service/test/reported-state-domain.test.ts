import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { z } from 'zod';
import {
  createReportedStateCatalog,
  isReportedStateCatalog,
  PRODUCTION_REPORTED_STATE_CATALOG,
  validateReportedStateAgainstCatalog,
  type ReportedStateCandidate,
} from '../src/domain/reported-state-catalog.js';
import {
  compareReportOrder,
  contradictsBootBinding,
  evaluateReportOrder,
  highestReportPosition,
  isSameObservation,
  type ObservationFacts,
} from '../src/domain/reported-state-ordering.js';
import { reportedStateHttpStatus } from '../src/routes/reported-state.js';
import { AutomationServiceError } from '../src/services/automation-errors.js';
import {
  DeviceClientUnavailableError,
  DeviceStateReportRejectedError,
} from '../src/services/device-client.service.js';

const estimated = (overrides: Partial<ReportedStateCandidate> = {}): ReportedStateCandidate => ({
  moduleKind: 'SUNROOF',
  schemaKind: 'SUNROOF_STATE',
  schemaVersion: 1,
  quality: 'ESTIMATED',
  observationTimeTrust: 'UNTRUSTED',
  value: { motion: 'STOPPED', position: 'UNKNOWN', faultCode: 'NONE' },
  ...overrides,
});

function code(fn: () => void): string {
  try {
    fn();
  } catch (error) {
    assert.ok(error instanceof AutomationServiceError);
    return error.code;
  }
  return 'ACCEPTED';
}

const validate = (candidate: ReportedStateCandidate) =>
  code(() => validateReportedStateAgainstCatalog(PRODUCTION_REPORTED_STATE_CATALOG, candidate));

test('the production catalog accepts only SUNROOF_STATE v1 inference or UNKNOWN', () => {
  assert.equal(PRODUCTION_REPORTED_STATE_CATALOG.size, 1);
  assert.equal(isReportedStateCatalog(PRODUCTION_REPORTED_STATE_CATALOG), true);
  assert.equal(isReportedStateCatalog({ size: 1, find: () => undefined }), false);
  assert.equal(validate(estimated()), 'ACCEPTED');
  assert.equal(
    validate(estimated({ observationTimeTrust: 'UNAVAILABLE' })),
    'ACCEPTED',
    'an unavailable clock is allowed',
  );
  // Motion and fault code are coherent: a fault code exists exactly while the motion is FAULT.
  for (const motion of ['STOPPED', 'OPENING', 'CLOSING', 'FAULT']) {
    for (const faultCode of ['NONE', 'OBSTRUCTION_SUSPECTED', 'MOTOR_TIMEOUT', 'UNSPECIFIED']) {
      const coherent = (motion === 'FAULT') === (faultCode !== 'NONE');
      assert.equal(
        validate(estimated({ value: { motion, position: 'UNKNOWN', faultCode } })),
        coherent ? 'ACCEPTED' : 'INVALID_REPORTED_STATE',
        `${motion}/${faultCode}`,
      );
    }
  }
  assert.equal(
    validate(estimated({ quality: 'UNKNOWN', value: null, observationTimeTrust: 'UNAVAILABLE' })),
    'ACCEPTED',
  );
});

test('MEASURED and TRUSTED time are blocked, unknown schemas are unsupported', () => {
  assert.equal(validate(estimated({ quality: 'MEASURED' })), 'UNSUPPORTED_REPORTED_STATE');
  assert.equal(
    validate(estimated({ observationTimeTrust: 'TRUSTED' })),
    'UNSUPPORTED_REPORTED_STATE',
  );
  assert.equal(
    validate(estimated({ quality: 'MEASURED', observationTimeTrust: 'TRUSTED' })),
    'UNSUPPORTED_REPORTED_STATE',
  );
  assert.equal(
    validate(estimated({ schemaKind: 'SUNROOF_POSITION' })),
    'UNSUPPORTED_REPORTED_STATE',
  );
  assert.equal(validate(estimated({ schemaVersion: 2 })), 'UNSUPPORTED_REPORTED_STATE');
  assert.equal(validate(estimated({ schemaVersion: 0 })), 'UNSUPPORTED_REPORTED_STATE');
});

test('SUNROOF_STATE values are closed: position, motion, fault code and extra keys', () => {
  const bad: unknown[] = [
    null,
    {},
    { motion: 'STOPPED', position: 'OPEN', faultCode: 'NONE' },
    { motion: 'STOPPED', position: 'CLOSED', faultCode: 'NONE' },
    { motion: 'STOPPED', position: 'PARTIAL', faultCode: 'NONE' },
    { motion: 'STOPPED', position: 'anything', faultCode: 'NONE' },
    { motion: 'FAULT', position: 'UNKNOWN', faultCode: 'NONE' },
    { motion: 'STOPPED', position: 'UNKNOWN', faultCode: 'MOTOR_TIMEOUT' },
    { motion: 'MOVING', position: 'UNKNOWN', faultCode: 'NONE' },
    { motion: 'STOPPED', position: 'UNKNOWN', faultCode: 'ELECTRICAL' },
    { motion: 'STOPPED', position: 'UNKNOWN' },
    { motion: 'STOPPED', position: 'UNKNOWN', faultCode: 'NONE', extra: true },
    { motion: 'stopped', position: 'UNKNOWN', faultCode: 'NONE' },
    ['STOPPED'],
    'STOPPED',
  ];
  for (const value of bad) {
    assert.equal(validate(estimated({ value })), 'INVALID_REPORTED_STATE', JSON.stringify(value));
  }
  // UNKNOWN never carries a value.
  assert.equal(
    validate(estimated({ quality: 'UNKNOWN', value: { motion: 'STOPPED' } })),
    'INVALID_REPORTED_STATE',
  );
});

test('a schema that would silently rewrite the value is rejected', () => {
  const catalog = createReportedStateCatalog([
    {
      moduleKind: 'SUNROOF',
      schemaKind: 'SUNROOF_STATE',
      schemaVersion: 9,
      qualities: ['ESTIMATED'],
      timeTrust: ['UNTRUSTED'],
      value: z.object({ motion: z.string() }),
    },
  ]);
  const candidate = estimated({ schemaVersion: 9, value: { motion: 'STOPPED', hidden: 1 } });
  assert.equal(
    code(() => validateReportedStateAgainstCatalog(catalog, candidate)),
    'INVALID_REPORTED_STATE',
  );
  assert.equal(
    code(() =>
      validateReportedStateAgainstCatalog(catalog, { ...candidate, value: { motion: 'STOPPED' } }),
    ),
    'ACCEPTED',
  );
});

test('catalog construction validates entries and blocks MEASURED and TRUSTED in production', () => {
  const entry = {
    moduleKind: 'SUNROOF' as const,
    schemaKind: 'SUNROOF_STATE',
    schemaVersion: 1,
    qualities: ['ESTIMATED' as const],
    timeTrust: ['UNTRUSTED' as const],
    value: z.strictObject({}),
  };
  assert.throws(() => createReportedStateCatalog([entry, entry]), /Duplicate/);
  assert.throws(() => createReportedStateCatalog([{ ...entry, schemaKind: 'bad kind' }]));
  assert.throws(() => createReportedStateCatalog([{ ...entry, schemaVersion: 0 }]));
  assert.throws(() => createReportedStateCatalog([{ ...entry, qualities: [] }]));
  assert.throws(() => createReportedStateCatalog([{ ...entry, moduleKind: 'WINDOW' as never }]));
  // Non-production fixtures may declare MEASURED and TRUSTED so tests can prove they are blocked.
  const permissive = createReportedStateCatalog([
    { ...entry, qualities: ['MEASURED', 'ESTIMATED'], timeTrust: ['TRUSTED'] },
  ]);
  const previous = process.env.NODE_ENV;
  try {
    process.env.NODE_ENV = 'production';
    assert.equal(
      code(() =>
        validateReportedStateAgainstCatalog(
          permissive,
          estimated({
            quality: 'MEASURED',
            observationTimeTrust: 'TRUSTED',
            value: {},
          }),
        ),
      ),
      'UNSUPPORTED_REPORTED_STATE',
    );
    assert.throws(() => createReportedStateCatalog([entry]), /not approved for production/);
  } finally {
    if (previous === undefined) delete process.env.NODE_ENV;
    else process.env.NODE_ENV = previous;
  }
});

const at = (bootId: string, bootCounter: number, sequence: number) => ({
  bootId,
  bootCounter,
  sequence,
});

test('reports are ordered by (bootCounter, sequence) and bootId is only compared for equality', () => {
  assert.equal(compareReportOrder(at('a', 1, 5), at('b', 1, 6)), -1);
  assert.equal(compareReportOrder(at('z', 2, 0), at('a', 1, 99)), 1);
  assert.equal(compareReportOrder(at('a', 2, 3), at('b', 2, 3)), 0);

  // Module cursor only (the device has no other recorded boot).
  const module = (cursor: ReturnType<typeof at> | null) => ({
    deviceHighestBoot: cursor ? { bootId: cursor.bootId, bootCounter: cursor.bootCounter } : null,
    moduleCursor: cursor,
  });
  assert.equal(evaluateReportOrder(at('a', 1, 0), module(null)), 'NEWER');
  assert.equal(evaluateReportOrder(at('a', 1, 6), module(at('a', 1, 5))), 'NEWER');
  assert.equal(evaluateReportOrder(at('a', 1, 4), module(at('a', 1, 5))), 'STALE');
  assert.equal(evaluateReportOrder(at('a', 1, 5), module(at('a', 1, 5))), 'SEQUENCE_CONFLICT');
  // A higher counter wins whatever the (opaque, unordered) boot identifier looks like.
  assert.equal(evaluateReportOrder(at('a', 2, 0), module(at('zzz', 1, 100))), 'NEWER');
  assert.equal(evaluateReportOrder(at('zzz', 1, 100), module(at('a', 2, 0))), 'STALE');
  // The same counter under a different boot is a conflict in either direction, never an ordering.
  assert.equal(evaluateReportOrder(at('b', 2, 9), module(at('a', 2, 1))), 'BOOT_CONFLICT');
  assert.equal(evaluateReportOrder(at('a', 2, 0), module(at('b', 2, 1))), 'BOOT_CONFLICT');
  // Sequences restart at 0 on a new boot counter.
  assert.equal(evaluateReportOrder(at('c', 3, 0), module(at('b', 2, 500))), 'NEWER');
});

test('boot order is decided by the device, sequence order by the module', () => {
  const device = (bootId: string, bootCounter: number) => ({ bootId, bootCounter });
  // Boot 42 was accepted in another module: a module without cursor still refuses boot 41.
  assert.equal(
    evaluateReportOrder(at('b41', 41, 900), {
      deviceHighestBoot: device('b42', 42),
      moduleCursor: null,
    }),
    'STALE',
  );
  // ... and a module whose own cursor is in boot 41 cannot resume it either.
  assert.equal(
    evaluateReportOrder(at('b41', 41, 900), {
      deviceHighestBoot: device('b42', 42),
      moduleCursor: at('b41', 41, 3),
    }),
    'STALE',
  );
  // The device's current boot is the same boot for every module: another bootId is a conflict.
  assert.equal(
    evaluateReportOrder(at('forged', 42, 1), {
      deviceHighestBoot: device('b42', 42),
      moduleCursor: null,
    }),
    'BOOT_CONFLICT',
  );
  // A sequence below the one another module observed is NOT stale for this module.
  assert.equal(
    evaluateReportOrder(at('b42', 42, 2), {
      deviceHighestBoot: device('b42', 42),
      moduleCursor: null,
    }),
    'NEWER',
  );
  assert.equal(
    evaluateReportOrder(at('b42', 42, 2), {
      deviceHighestBoot: device('b42', 42),
      moduleCursor: at('b42', 42, 1),
    }),
    'NEWER',
  );
  // ... but it is stale against the module's own cursor.
  assert.equal(
    evaluateReportOrder(at('b42', 42, 2), {
      deviceHighestBoot: device('b42', 42),
      moduleCursor: at('b42', 42, 7),
    }),
    'STALE',
  );
  // A newer boot is newer everywhere.
  assert.equal(
    evaluateReportOrder(at('b43', 43, 0), {
      deviceHighestBoot: device('b42', 42),
      moduleCursor: at('b42', 42, 7),
    }),
    'NEWER',
  );
});

test('a boot is bound one-to-one: counter to boot id and boot id to counter', () => {
  const none = { byCounter: null, byId: null };
  const boot = (bootId: string, bootCounter: number) => ({ bootId, bootCounter });
  assert.equal(contradictsBootBinding(boot('a', 1), none), false);
  assert.equal(
    contradictsBootBinding(boot('a', 1), { byCounter: boot('a', 1), byId: boot('a', 1) }),
    false,
  );
  assert.equal(
    contradictsBootBinding(boot('a', 1), { byCounter: boot('other', 1), byId: null }),
    true,
  );
  assert.equal(contradictsBootBinding(boot('a', 1), { byCounter: null, byId: boot('a', 7) }), true);
});

test('the highest recorded position wins and empty cursors are null', () => {
  assert.equal(highestReportPosition([]), null);
  assert.equal(highestReportPosition([null, null]), null);
  assert.deepEqual(
    highestReportPosition([at('a', 1, 9), null, at('b', 2, 0), at('a', 1, 10)]),
    at('b', 2, 0),
  );
});

const facts = (overrides: Partial<ObservationFacts> = {}): ObservationFacts => ({
  deviceId: 'd',
  schemaKind: 'SUNROOF_STATE',
  schemaVersion: 1,
  quality: 'ESTIMATED',
  observationSource: 'DEVICE_INFERENCE',
  observationTimeTrust: 'UNTRUSTED',
  observedAt: new Date('2026-12-02T20:00:00.000Z'),
  value: { motion: 'STOPPED', position: 'UNKNOWN', faultCode: 'NONE' },
  commandId: null,
  appliedConfigurationVersion: null,
  credentialId: 'c',
  credentialFingerprint: 'f',
  ...overrides,
});

test('a newer report is NO_CHANGE only when it re-declares the whole observation', () => {
  assert.equal(isSameObservation(facts(), facts()), true);
  assert.equal(
    isSameObservation(
      facts(),
      facts({ value: { faultCode: 'NONE', position: 'UNKNOWN', motion: 'STOPPED' } }),
    ),
    true,
    'key order is irrelevant',
  );
  const different: Array<Partial<ObservationFacts>> = [
    { observedAt: new Date('2026-12-02T20:00:00.001Z') },
    { observedAt: null },
    { value: { motion: 'OPENING', position: 'UNKNOWN', faultCode: 'NONE' } },
    { quality: 'UNKNOWN' },
    { commandId: 'cmd-1' },
    { appliedConfigurationVersion: 1 },
    { credentialId: 'c2' },
    { credentialFingerprint: 'f2' },
    { observationTimeTrust: 'UNAVAILABLE' },
    { schemaVersion: 2 },
    { deviceId: 'd2' },
  ];
  for (const change of different) {
    assert.equal(isSameObservation(facts(), facts(change)), false, JSON.stringify(change));
  }
});

test('HTTP statuses distinguish validation, conflicts, unsupported schemas and outages', () => {
  const service = (serviceCode: string) =>
    reportedStateHttpStatus(new AutomationServiceError(serviceCode as never, 'x'));
  assert.equal(service('INVALID_REPORTED_STATE'), 400);
  assert.equal(service('UNSUPPORTED_REPORTED_STATE'), 422);
  assert.equal(service('UNKNOWN_CONFIGURATION_VERSION'), 422);
  assert.equal(service('REPORT_ID_CONFLICT'), 409);
  assert.equal(service('BOOT_CONFLICT'), 409);
  assert.equal(service('SEQUENCE_CONFLICT'), 409);
  assert.equal(service('MODULE_RETIRED'), 409);
  assert.equal(service('MODULE_NOT_FOUND'), 404);
  assert.equal(service('FORBIDDEN'), 403);
  assert.equal(reportedStateHttpStatus(new DeviceStateReportRejectedError('INVALID_PROOF')), 400);
  assert.equal(reportedStateHttpStatus(new DeviceStateReportRejectedError('DEVICE_REVOKED')), 409);
  assert.equal(reportedStateHttpStatus(new DeviceClientUnavailableError()), 503);
  assert.equal(reportedStateHttpStatus(new DeviceClientUnavailableError(true)), 504);
  assert.equal(reportedStateHttpStatus(new Error('boom')), 503);
});

test('ingestion takes the device barrier before reading the ledger, then the module CAS before any write, and Device verification stays outside the transaction', () => {
  const service = readFileSync(
    new URL('../src/services/reported-state.service.ts', import.meta.url),
    'utf8',
  );
  const barrierIndex = service.indexOf('await touchConcurrencyBarrier(');
  const bindingReadIndex = service.indexOf('AutomationBootBindingModel.findOne');
  const casIndex = service.indexOf('VehicleModuleModel.updateOne');
  const bindingWriteIndex = service.indexOf('new AutomationBootBindingModel');
  const ledgerIndex = service.indexOf('new AutomationReportDedupeModel');
  const projectionIndex = Math.min(
    ...['new ReportedStateModel', 'ReportedStateModel.updateOne']
      .map((needle) => service.indexOf(needle))
      .filter((index) => index >= 0),
  );
  assert.ok(barrierIndex > 0 && bindingReadIndex > barrierIndex, 'barrier before device reads');
  assert.ok(casIndex > bindingReadIndex, 'module CAS after the device barrier and reads');
  assert.ok(
    bindingWriteIndex > casIndex && ledgerIndex > casIndex && projectionIndex > casIndex,
    'no ledger, binding or projection write before the module CAS',
  );
  assert.ok(
    service.indexOf("submitResponse('REPLAY'") < barrierIndex,
    'a pure replay returns before any barrier or write',
  );

  const route = readFileSync(new URL('../src/routes/reported-state.ts', import.meta.url), 'utf8');
  const verifyIndex = route.indexOf('device.verifyStateReport');
  const mutateIndex = route.indexOf('await executeIdempotentAutomationMutation');
  assert.ok(verifyIndex > 0 && mutateIndex > verifyIndex, 'verify before the transaction');
  assert.equal(service.includes('verifyStateReport'), false, 'no Device call inside the service');
  assert.equal(service.includes('appliedConfiguration:'), false, 'appliedConfiguration untouched');
  assert.equal(/\$set[^}]*appliedConfiguration\b(?!Version)/.test(service), false);
});
