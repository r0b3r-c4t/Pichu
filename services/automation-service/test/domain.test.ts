import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  assessReportedStateFreshness,
  type FreshnessInput,
} from '../src/domain/reported-state-freshness.js';
import {
  assertModuleEnablementAllowed,
  assertVehicleModuleTransition,
  evaluateEffectiveAvailability,
  isCapabilityEvidenceCurrent,
} from '../src/domain/vehicle-module-lifecycle.js';
import { AutomationServiceError } from '../src/services/automation-errors.js';

const now = new Date('2026-11-30T12:00:00.000Z');
const policy = { maxObservationAgeMs: 30_000, maxClockSkewMs: 2_000 };
const at = (offsetMs: number) => new Date(now.getTime() + offsetMs);

function code(expected: string) {
  return (error: unknown) => error instanceof AutomationServiceError && error.code === expected;
}

const measured = (overrides: Partial<FreshnessInput> = {}): FreshnessInput => ({
  quality: 'MEASURED',
  observedAt: at(-10_000),
  observationTimeTrust: 'TRUSTED',
  receivedAt: at(-100),
  ...overrides,
});

const assess = (overrides: Partial<FreshnessInput> = {}) =>
  assessReportedStateFreshness(measured(overrides), now, policy);

test('a recent trusted MEASURED observation is fresh and confirms the physical state', () => {
  assert.deepEqual(assess(), {
    receptionAgeMs: 100,
    observationAgeMs: 10_000,
    observationTimeTrust: 'TRUSTED',
    temporalFreshness: 'FRESH',
    quality: 'MEASURED',
    confirmsPhysicalState: true,
  });
});

test('an old observation received recently is stale: receivedAt never refreshes it', () => {
  const result = assess({ observedAt: at(-600_000), receivedAt: at(-1) });
  assert.equal(result.receptionAgeMs, 1);
  assert.equal(result.observationAgeMs, 600_000);
  assert.equal(result.temporalFreshness, 'STALE');
  assert.equal(result.confirmsPhysicalState, false);
});

test('an untrusted or unavailable device clock yields UNKNOWN freshness', () => {
  for (const observationTimeTrust of ['UNTRUSTED', 'UNAVAILABLE'] as const) {
    const result = assess({ observedAt: at(-1), observationTimeTrust, receivedAt: at(-1) });
    assert.equal(result.temporalFreshness, 'UNKNOWN');
    assert.equal(result.observationAgeMs, null);
    assert.equal(result.receptionAgeMs, 1);
    assert.equal(result.confirmsPhysicalState, false);
  }
  const missing = assess({ observedAt: null, observationTimeTrust: 'UNAVAILABLE' });
  assert.equal(missing.temporalFreshness, 'UNKNOWN');
  const trustedButMissing = assess({ observedAt: null });
  assert.equal(trustedButMissing.temporalFreshness, 'UNKNOWN');
  assert.equal(trustedButMissing.confirmsPhysicalState, false);
});

test('temporal freshness is separate from physical quality', () => {
  const estimated = assess({ quality: 'ESTIMATED' });
  assert.equal(estimated.temporalFreshness, 'FRESH');
  assert.equal(estimated.confirmsPhysicalState, false, 'an estimate never confirms a position');
  const unknown = assess({ quality: 'UNKNOWN' });
  assert.equal(unknown.temporalFreshness, 'FRESH', 'fresh news that the state is unknown');
  assert.equal(unknown.quality, 'UNKNOWN');
  assert.equal(unknown.confirmsPhysicalState, false, 'UNKNOWN never confirms a position');
});

test('exact boundaries: maximum age, clock-skew tolerance and future reception', () => {
  assert.equal(assess({ observedAt: at(-30_000) }).temporalFreshness, 'FRESH');
  assert.equal(assess({ observedAt: at(-30_001) }).temporalFreshness, 'STALE');
  const skewed = assess({ observedAt: at(2_000) });
  assert.equal(skewed.temporalFreshness, 'FRESH');
  assert.equal(skewed.observationAgeMs, 0);
  const future = assess({ observedAt: at(2_001) });
  assert.equal(future.temporalFreshness, 'UNKNOWN');
  assert.equal(future.observationAgeMs, null);
  assert.equal(future.confirmsPhysicalState, false);
  assert.equal(assess({ receivedAt: at(5) }).receptionAgeMs, null);
  assert.equal(assess({ receivedAt: now }).receptionAgeMs, 0);
  const zeroPolicy = assessReportedStateFreshness(measured({ observedAt: now }), now, {
    maxObservationAgeMs: 0,
    maxClockSkewMs: 0,
  });
  assert.equal(zeroPolicy.temporalFreshness, 'FRESH');
  assert.equal(
    assessReportedStateFreshness(measured({ observedAt: at(1) }), now, {
      maxObservationAgeMs: 0,
      maxClockSkewMs: 0,
    }).temporalFreshness,
    'UNKNOWN',
  );
});

test('invalid temporal values degrade to UNKNOWN or are rejected as programming errors', () => {
  const invalid = new Date(Number.NaN);
  const badObservation = assess({ observedAt: invalid });
  assert.equal(badObservation.temporalFreshness, 'UNKNOWN');
  assert.equal(badObservation.observationAgeMs, null);
  assert.equal(badObservation.confirmsPhysicalState, false);
  assert.equal(assess({ receivedAt: invalid }).receptionAgeMs, null);
  assert.equal(
    assess({ observedAt: '2026-11-30T12:00:00Z' as unknown as Date }).temporalFreshness,
    'UNKNOWN',
  );
  assert.throws(() => assessReportedStateFreshness(measured(), invalid, policy), RangeError);
  for (const broken of [
    { maxObservationAgeMs: -1, maxClockSkewMs: 0 },
    { maxObservationAgeMs: Number.NaN, maxClockSkewMs: 0 },
    { maxObservationAgeMs: 1, maxClockSkewMs: Number.POSITIVE_INFINITY },
  ]) {
    assert.throws(() => assessReportedStateFreshness(measured(), now, broken), RangeError);
  }
});

test('module transitions: RETIRED is terminal and ENABLED requires DRAFT or DISABLED', () => {
  assertVehicleModuleTransition('DRAFT', 'RETIRED');
  assertVehicleModuleTransition('ENABLED', 'DISABLED');
  for (const to of ['DRAFT', 'ENABLED', 'DISABLED', 'RETIRED'] as const) {
    assert.throws(() => assertVehicleModuleTransition('RETIRED', to), code('INVALID_TRANSITION'));
  }
  assert.throws(
    () => assertVehicleModuleTransition('DRAFT', 'DISABLED'),
    code('INVALID_TRANSITION'),
  );
  assert.throws(
    () => assertVehicleModuleTransition('ENABLED', 'ENABLED'),
    code('INVALID_TRANSITION'),
  );
});

const evidence = {
  status: 'VERIFIED',
  capabilityVersion: 1,
  verifiedAt: at(-1_000),
  expiresAt: at(60_000),
  source: 'device-service',
};

test('capability evidence must be verified, authoritative, in effect and unexpired', () => {
  assert.equal(isCapabilityEvidenceCurrent(evidence, now), true);
  assert.equal(isCapabilityEvidenceCurrent({ ...evidence, status: 'UNVERIFIED' }, now), false);
  assert.equal(isCapabilityEvidenceCurrent({ ...evidence, source: 'client' }, now), false);
  assert.equal(isCapabilityEvidenceCurrent({ ...evidence, expiresAt: now }, now), false);
  assert.equal(isCapabilityEvidenceCurrent({ ...evidence, verifiedAt: at(1) }, now), false);
  assert.equal(isCapabilityEvidenceCurrent({ ...evidence, capabilityVersion: null }, now), false);
});

test('enablement requires a valid transition, current evidence and configuration', () => {
  assert.doesNotThrow(() =>
    assertModuleEnablementAllowed(
      {
        status: 'DRAFT',
        capabilityVerification: evidence,
        desiredConfigurationVersion: 1,
      },
      now,
    ),
  );
  assert.throws(
    () =>
      assertModuleEnablementAllowed(
        {
          status: 'DRAFT',
          capabilityVerification: { ...evidence, expiresAt: at(-1) },
          desiredConfigurationVersion: 1,
        },
        now,
      ),
    code('CAPABILITY_NOT_VERIFIED'),
  );
  assert.throws(
    () =>
      assertModuleEnablementAllowed(
        {
          status: 'DRAFT',
          capabilityVerification: evidence,
          desiredConfigurationVersion: null,
        },
        now,
      ),
    code('CONFIGURATION_REQUIRED'),
  );
  assert.throws(
    () =>
      assertModuleEnablementAllowed(
        {
          status: 'RETIRED',
          capabilityVerification: evidence,
          desiredConfigurationVersion: 1,
        },
        now,
      ),
    code('INVALID_TRANSITION'),
  );
});

const enabledModule = {
  status: 'ENABLED' as const,
  capabilityVerification: evidence,
  desiredConfigurationVersion: 1,
};
const liveEvidence = {
  kind: 'LIVE_EVIDENCE' as const,
  capabilityStatus: 'VERIFIED' as const,
  capabilityExpired: false,
  deviceOperational: true,
  credentialUsable: true,
  configurationCompatible: true,
  protocolCompatible: true,
};

test('effective availability evaluates administrative prerequisites before live evidence', () => {
  assert.deepEqual(evaluateEffectiveAvailability(enabledModule, liveEvidence, now), {
    status: 'AVAILABLE',
    reason: null,
  });
  assert.equal(
    evaluateEffectiveAvailability({ ...enabledModule, status: 'DISABLED' }, liveEvidence, now)
      .status,
    'ADMINISTRATIVELY_DISABLED',
  );
  assert.equal(
    evaluateEffectiveAvailability(
      { ...enabledModule, desiredConfigurationVersion: null },
      liveEvidence,
      now,
    ).status,
    'CONFIGURATION_MISSING',
  );
  assert.equal(
    evaluateEffectiveAvailability(
      {
        ...enabledModule,
        capabilityVerification: { ...evidence, expiresAt: now },
      },
      liveEvidence,
      now,
    ).status,
    'AVAILABLE',
    'historical persisted evidence is not treated as current technical evidence',
  );
});

test('effective availability maps live and upstream failures to contract statuses', () => {
  assert.equal(
    evaluateEffectiveAvailability(
      enabledModule,
      { kind: 'UPSTREAM_FAILURE', reason: 'Device service timed out' },
      now,
    ).status,
    'UPSTREAM_UNAVAILABLE',
  );
  assert.equal(
    evaluateEffectiveAvailability(enabledModule, { ...liveEvidence, capabilityExpired: true }, now)
      .status,
    'CAPABILITY_EXPIRED',
  );
  for (const [field, status] of [
    ['deviceOperational', 'DEVICE_NOT_OPERATIONAL'],
    ['credentialUsable', 'CREDENTIAL_UNUSABLE'],
    ['configurationCompatible', 'CONFIGURATION_INCOMPATIBLE'],
    ['protocolCompatible', 'PROTOCOL_INCOMPATIBLE'],
  ] as const) {
    assert.equal(
      evaluateEffectiveAvailability(enabledModule, { ...liveEvidence, [field]: false }, now).status,
      status,
    );
  }
  assert.equal(
    evaluateEffectiveAvailability(
      enabledModule,
      { ...liveEvidence, capabilityStatus: 'WITHDRAWN' },
      now,
    ).status,
    'CAPABILITY_WITHDRAWN',
  );
});
