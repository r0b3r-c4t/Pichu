import assert from 'node:assert/strict';
import test from 'node:test';
import {
  DEVICE_STATE_REPORT_PROTOCOL_VERSION,
  REPORTED_STATE_SUBMIT_OUTCOMES,
  canonicalDeviceStateReportValue,
  deviceStateReportEnvelopeSchema,
  deviceStateReportSignedFieldsSchema,
  internalDeviceStateReportVerifyRequestSchema,
  internalDeviceStateReportVerifyResponseSchema,
  internalReportedStateReadQuerySchema,
  internalReportedStateSubmitRequestSchema,
  reportedStateFreshnessSchema,
  reportedStateReadResponseSchema,
  reportedStateSchema,
  reportedStateSubmitOutcomeSchema,
  reportedStateSubmitRequestSchema,
  reportedStateSubmitResponseSchema,
  reportedStateValidityContextSchema,
} from '../src/index.js';

const id = (suffix: string) => `6650000000000000000000${suffix}`;
const fingerprint = 'sha256:a050837d85070582ccf7394b0988847cc312cb88259b894899f6f239cf1791a5';
const signature =
  'H3aM2cM1xRnmvpIAqfvSvcxMwSAjVkPEH5gmI-iTyIlwdn24ZJsjrdFUEKJpn4s-BN_XiJTntJTKU6jTMOg6Cw';

const signedFields = {
  deviceId: id('11'),
  vehicleId: id('22'),
  moduleId: id('55'),
  credentialId: id('33'),
  credentialFingerprint: fingerprint,
  reportId: 'rep_0001',
  bootId: 'boot_abc-01',
  bootCounter: 3,
  sequence: 7,
  schemaKind: 'SUNROOF_POSITION',
  schemaVersion: 1,
  quality: 'MEASURED',
  observationSource: 'DEVICE_SENSOR',
  observationTimeTrust: 'TRUSTED',
  observedAt: '2026-12-02T20:03:04.005Z',
  appliedConfigurationVersion: 2,
  commandId: null,
  value: { travel: { percent: 0 }, position: 'CLOSED', tilt: false },
};
const envelope = { ...signedFields, signature };
const unknownFields = {
  ...signedFields,
  quality: 'UNKNOWN',
  observationSource: 'NONE',
  observationTimeTrust: 'UNAVAILABLE',
  observedAt: null,
  appliedConfigurationVersion: null,
  value: null,
};

const projection = {
  moduleId: signedFields.moduleId,
  vehicleId: signedFields.vehicleId,
  deviceId: signedFields.deviceId,
  schemaKind: signedFields.schemaKind,
  schemaVersion: 1,
  quality: 'MEASURED',
  value: signedFields.value,
  observationSource: 'DEVICE_SENSOR',
  observedAt: signedFields.observedAt,
  observationTimeTrust: 'TRUSTED',
  receivedAt: '2026-12-02T20:03:06.000Z',
  emitter: {
    type: 'DEVICE',
    deviceId: signedFields.deviceId,
    credentialId: signedFields.credentialId,
    credentialFingerprint: fingerprint,
  },
  transport: { channel: 'PHONE_RELAY_BLE' },
  reportId: 'rep_0001',
  bootId: 'boot_abc-01',
  bootCounter: 3,
  sequence: 7,
  commandId: null,
  appliedConfigurationVersion: 2,
  revision: 0,
};

const freshness = {
  evaluatedAt: '2026-12-02T20:03:10.000Z',
  receptionAgeMs: 4000,
  observationAgeMs: 5995,
  observationTimeTrust: 'TRUSTED',
  temporalFreshness: 'FRESH',
  quality: 'MEASURED',
  confirmsPhysicalState: true,
};

const availability = {
  status: 'AVAILABLE',
  reason: null,
  evaluatedAt: '2026-12-02T20:03:10.000Z',
};
const validContext = {
  evaluatedAt: '2026-12-02T20:03:10.000Z',
  upstreamStatus: 'AVAILABLE',
  moduleStatus: 'ENABLED',
  effectiveAvailability: availability,
  deviceStatus: 'ACTIVE',
  credentialStatus: 'ACTIVE',
  emitterCredentialCurrent: true,
  capabilityEvidenceStatus: 'VERIFIED',
  validity: 'VALID',
};

const ok = (schema: { safeParse: (value: unknown) => { success: boolean } }, value: unknown) =>
  schema.safeParse(value).success;

test('signed envelope accepts the vector and never carries userId or transport', () => {
  assert.equal(ok(deviceStateReportSignedFieldsSchema, signedFields), true);
  assert.equal(ok(deviceStateReportEnvelopeSchema, envelope), true);
  assert.equal(ok(deviceStateReportEnvelopeSchema, { ...unknownFields, signature }), true);
  // The signed-field schema is exactly the signed set: the signature is not part of it.
  assert.equal(ok(deviceStateReportSignedFieldsSchema, envelope), false);
  for (const extra of [
    { userId: id('44') },
    { transport: { channel: 'PHONE_RELAY_BLE' } },
    { message: 'pichu-device-state-report-v1' },
    { messageHash: `sha256:${'0'.repeat(64)}` },
  ]) {
    assert.equal(ok(deviceStateReportEnvelopeSchema, { ...envelope, ...extra }), false);
  }
  assert.equal(
    ok(deviceStateReportEnvelopeSchema, { ...envelope, signature: `${signature}=` }),
    false,
  );
  assert.equal(ok(deviceStateReportEnvelopeSchema, { ...envelope, signature: 'AAAA' }), false);
});

test('observation invariants: UNKNOWN, ESTIMATED, MEASURED, observation time and reserved NONE', () => {
  const bad: Array<[string, Record<string, unknown>]> = [
    ['UNKNOWN with value', { ...unknownFields, value: { a: 1 } }],
    ['UNKNOWN with source SENSOR', { ...unknownFields, observationSource: 'DEVICE_SENSOR' }],
    ['ESTIMATED with source SENSOR', { ...signedFields, quality: 'ESTIMATED' }],
    ['MEASURED with source INFERENCE', { ...signedFields, observationSource: 'DEVICE_INFERENCE' }],
    ['MEASURED without value', { ...signedFields, value: null }],
    ['TRUSTED without observedAt', { ...signedFields, observedAt: null }],
    ['UNAVAILABLE with observedAt', { ...unknownFields, observedAt: signedFields.observedAt }],
    ['observedAt without ms', { ...signedFields, observedAt: '2026-12-02T20:03:04Z' }],
    ['observedAt offset', { ...signedFields, observedAt: '2026-12-02T14:03:04.005-06:00' }],
    ['commandId NONE reserved', { ...signedFields, commandId: 'NONE' }],
    ['bootCounter 0', { ...signedFields, bootCounter: 0 }],
    ['sequence -1', { ...signedFields, sequence: -1 }],
    ['sequence unsafe', { ...signedFields, sequence: Number.MAX_SAFE_INTEGER + 1 }],
    ['schemaVersion 0', { ...signedFields, schemaVersion: 0 }],
    ['control char in reportId', { ...signedFields, reportId: 'rep\n01' }],
    ['lowercase schemaKind', { ...signedFields, schemaKind: 'sunroof' }],
    ['float in value', { ...signedFields, value: { a: 1.5 } }],
    ['value array root', { ...signedFields, value: [1] }],
    ['value oversize', { ...signedFields, value: { a: 'x'.repeat(2041) } }],
  ];
  for (const [label, fields] of bad) {
    assert.equal(ok(deviceStateReportSignedFieldsSchema, fields), false, label);
  }
  // Boundaries.
  for (const fields of [
    { ...signedFields, sequence: 0 },
    { ...signedFields, sequence: Number.MAX_SAFE_INTEGER, bootCounter: Number.MAX_SAFE_INTEGER },
    { ...signedFields, value: { a: 'x'.repeat(2040) } },
    { ...signedFields, observationTimeTrust: 'UNTRUSTED' },
    {
      ...signedFields,
      quality: 'ESTIMATED',
      observationSource: 'DEVICE_INFERENCE',
      commandId: 'cmd-9',
    },
  ]) {
    assert.equal(ok(deviceStateReportSignedFieldsSchema, fields), true);
  }
});

test('canonicalDeviceStateReportValue is deterministic and strict', () => {
  assert.equal(
    canonicalDeviceStateReportValue({ b: 1, a: { d: [3, 2], c: 'x' }, e: null, f: true, g: -4 }),
    '{"a":{"c":"x","d":[3,2]},"b":1,"e":null,"f":true,"g":-4}',
  );
  assert.equal(canonicalDeviceStateReportValue({}), '{}');
  for (const value of [
    null,
    [],
    'x',
    1,
    { a: 1.5 },
    { a: -0 },
    { a: NaN },
    { a: undefined },
    { 'a b': 1 },
    { a: 'x"y' },
    { a: 'ñ' },
    JSON.parse('{"__proto__":{}}'),
  ]) {
    assert.equal(canonicalDeviceStateReportValue(value), null, JSON.stringify(value));
  }
});

test('public submission carries the signed envelope and relay channel only; userId is internal', () => {
  const request = { envelope, transport: { channel: 'PHONE_RELAY_LOCAL_WIFI' } };
  assert.equal(ok(reportedStateSubmitRequestSchema, request), true);
  assert.equal(ok(reportedStateSubmitRequestSchema, { ...request, userId: id('44') }), false);
  assert.equal(ok(reportedStateSubmitRequestSchema, { ...request, transport: {} }), false);
  assert.equal(
    ok(reportedStateSubmitRequestSchema, { ...request, transport: { channel: 'DIRECT_DEVICE' } }),
    false,
  );
  assert.equal(
    ok(reportedStateSubmitRequestSchema, {
      ...request,
      transport: { channel: 'PHONE_RELAY_BLE', relayUserId: id('44') },
    }),
    false,
  );
  assert.equal(ok(reportedStateSubmitRequestSchema, { envelope }), false);
  assert.equal(
    ok(internalReportedStateSubmitRequestSchema, { ...request, userId: id('44') }),
    true,
  );
  assert.equal(ok(internalReportedStateSubmitRequestSchema, request), false);
  assert.equal(ok(internalReportedStateReadQuerySchema, { userId: id('44') }), true);
  assert.equal(ok(internalReportedStateReadQuerySchema, {}), false);
});

test('outcomes are exactly ACCEPTED, REPLAY, NO_CHANGE and STALE_REPORT', () => {
  assert.deepEqual(
    [...REPORTED_STATE_SUBMIT_OUTCOMES],
    ['ACCEPTED', 'REPLAY', 'NO_CHANGE', 'STALE_REPORT'],
  );
  for (const outcome of REPORTED_STATE_SUBMIT_OUTCOMES) {
    assert.equal(ok(reportedStateSubmitOutcomeSchema, outcome), true);
    assert.equal(
      ok(reportedStateSubmitResponseSchema, {
        outcome,
        reportId: outcome === 'STALE_REPORT' ? 'rep_0000' : 'rep_0001',
        reportedState: projection,
      }),
      true,
      outcome,
    );
  }
  for (const outcome of ['OK', 'DUPLICATE', 'REJECTED', 'accepted', '']) {
    assert.equal(ok(reportedStateSubmitOutcomeSchema, outcome), false, outcome);
  }
  assert.equal(
    ok(reportedStateSubmitResponseSchema, {
      outcome: 'ACCEPTED',
      reportId: 'rep_other',
      reportedState: projection,
    }),
    false,
    'ACCEPTED must be the stored state',
  );
  assert.equal(
    ok(reportedStateSubmitResponseSchema, { outcome: 'ACCEPTED', reportId: 'rep_0001' }),
    false,
  );
  // A module without projection can only answer STALE_REPORT / REPLAY without a stored state.
  for (const outcome of ['STALE_REPORT', 'REPLAY']) {
    assert.equal(
      ok(reportedStateSubmitResponseSchema, { outcome, reportId: 'rep_0001', reportedState: null }),
      true,
      outcome,
    );
  }
  for (const outcome of ['ACCEPTED', 'NO_CHANGE']) {
    assert.equal(
      ok(reportedStateSubmitResponseSchema, { outcome, reportId: 'rep_0001', reportedState: null }),
      false,
      outcome,
    );
  }
});

test('stored projection is strict, device-emitted and never exposes the relaying user', () => {
  assert.equal(ok(reportedStateSchema, projection), true);
  assert.equal(
    ok(reportedStateSchema, {
      ...projection,
      quality: 'UNKNOWN',
      observationSource: 'NONE',
      observationTimeTrust: 'UNAVAILABLE',
      observedAt: null,
      value: null,
      appliedConfigurationVersion: null,
    }),
    true,
  );
  const bad: Array<[string, Record<string, unknown>]> = [
    ['relay user exposed', { transport: { channel: 'PHONE_RELAY_BLE', relayUserId: id('44') } }],
    ['emitter is another device', { emitter: { ...projection.emitter, deviceId: id('99') } }],
    ['emitter type phone', { emitter: { ...projection.emitter, type: 'PHONE' } }],
    ['emitter exposes a key', { emitter: { ...projection.emitter, publicKey: 'PEM' } }],
    ['legacy placeholder shape', { state: { a: 1 }, reportedAt: projection.receivedAt }],
    ['UNKNOWN with value', { quality: 'UNKNOWN', observationSource: 'NONE' }],
    ['non-canonical observedAt', { observedAt: '2026-12-02T20:03:04Z' }],
    ['negative revision', { revision: -1 }],
  ];
  for (const [label, change] of bad) {
    assert.equal(ok(reportedStateSchema, { ...projection, ...change }), false, label);
  }
});

test('freshness is derived and separate: UNKNOWN never confirms; only fresh MEASURED confirms', () => {
  assert.equal(ok(reportedStateFreshnessSchema, freshness), true);
  assert.equal(
    ok(reportedStateFreshnessSchema, {
      ...freshness,
      temporalFreshness: 'STALE',
      confirmsPhysicalState: false,
      observationAgeMs: 999_999,
    }),
    true,
  );
  assert.equal(
    ok(reportedStateFreshnessSchema, {
      ...freshness,
      observationTimeTrust: 'UNTRUSTED',
      temporalFreshness: 'UNKNOWN',
      observationAgeMs: null,
      confirmsPhysicalState: false,
    }),
    true,
  );
  assert.equal(
    ok(reportedStateFreshnessSchema, {
      ...freshness,
      quality: 'ESTIMATED',
      confirmsPhysicalState: false,
    }),
    true,
  );
  const bad: Array<[string, Record<string, unknown>]> = [
    ['ESTIMATED confirming', { quality: 'ESTIMATED' }],
    ['UNKNOWN freshness confirming', { temporalFreshness: 'UNKNOWN', observationAgeMs: null }],
    ['UNKNOWN freshness with age', { temporalFreshness: 'UNKNOWN', confirmsPhysicalState: false }],
    ['FRESH without age', { observationAgeMs: null, confirmsPhysicalState: false }],
    [
      'FRESH with untrusted time',
      { observationTimeTrust: 'UNTRUSTED', confirmsPhysicalState: false },
    ],
    ['STALE confirming', { temporalFreshness: 'STALE' }],
    ['negative age', { receptionAgeMs: -1 }],
    ['unknown freshness value', { temporalFreshness: 'OLD' }],
    ['persisted STALE state field', { stale: true }],
  ];
  for (const [label, change] of bad) {
    assert.equal(ok(reportedStateFreshnessSchema, { ...freshness, ...change }), false, label);
  }
});

test('validity context keeps current evidence separate and fails closed when upstream is unavailable', () => {
  assert.equal(ok(reportedStateValidityContextSchema, validContext), true);
  assert.equal(
    ok(reportedStateValidityContextSchema, {
      ...validContext,
      capabilityEvidenceStatus: 'EXPIRED',
      validity: 'EVIDENCE_NOT_CURRENT',
    }),
    true,
  );
  assert.equal(
    ok(reportedStateValidityContextSchema, {
      ...validContext,
      upstreamStatus: 'UNAVAILABLE',
      deviceStatus: null,
      credentialStatus: null,
      emitterCredentialCurrent: null,
      capabilityEvidenceStatus: null,
      validity: 'UNVERIFIABLE',
    }),
    true,
  );
  const bad: Array<[string, Record<string, unknown>]> = [
    ['VALID with revoked credential', { credentialStatus: 'REVOKED' }],
    ['VALID with rotated emitter credential', { emitterCredentialCurrent: false }],
    ['VALID with expired evidence', { capabilityEvidenceStatus: 'EXPIRED' }],
    ['VALID with compromised device', { deviceStatus: 'COMPROMISED' }],
    ['available without evidence', { capabilityEvidenceStatus: null }],
    ['UNVERIFIABLE while available', { validity: 'UNVERIFIABLE' }],
    ['unavailable asserting evidence', { upstreamStatus: 'UNAVAILABLE', validity: 'UNVERIFIABLE' }],
    [
      'unavailable but VALID',
      {
        upstreamStatus: 'UNAVAILABLE',
        deviceStatus: null,
        credentialStatus: null,
        emitterCredentialCurrent: null,
        capabilityEvidenceStatus: null,
      },
    ],
  ];
  for (const [label, change] of bad) {
    assert.equal(
      ok(reportedStateValidityContextSchema, { ...validContext, ...change }),
      false,
      label,
    );
  }
});

test('GET response pairs projection with freshness and validity; empty module yields no inferred state', () => {
  const response = {
    moduleId: signedFields.moduleId,
    vehicleId: signedFields.vehicleId,
    reportedState: projection,
    freshness,
    validity: validContext,
  };
  assert.equal(ok(reportedStateReadResponseSchema, response), true);
  assert.equal(
    ok(reportedStateReadResponseSchema, { ...response, reportedState: null, freshness: null }),
    true,
  );
  assert.equal(ok(reportedStateReadResponseSchema, { ...response, freshness: null }), false);
  assert.equal(ok(reportedStateReadResponseSchema, { ...response, reportedState: null }), false);
  assert.equal(ok(reportedStateReadResponseSchema, { ...response, moduleId: id('77') }), false);
  assert.equal(
    ok(reportedStateReadResponseSchema, {
      ...response,
      freshness: { ...freshness, quality: 'ESTIMATED', confirmsPhysicalState: false },
    }),
    false,
  );
  assert.equal(ok(reportedStateReadResponseSchema, { ...response, validity: undefined }), false);
});

test('Device verify DTOs: strict request, minimal verifiable response, no key material', () => {
  const request = {
    envelope,
    expectedCapability: { capabilityKey: 'sunroof.main', kind: 'SUNROOF' },
  };
  assert.equal(ok(internalDeviceStateReportVerifyRequestSchema, request), true);
  assert.equal(ok(internalDeviceStateReportVerifyRequestSchema, { envelope }), false);
  assert.equal(
    ok(internalDeviceStateReportVerifyRequestSchema, { ...request, userId: id('44') }),
    false,
  );
  assert.equal(
    ok(internalDeviceStateReportVerifyRequestSchema, { ...request, message: 'raw bytes' }),
    false,
    'client message bytes are never accepted',
  );
  assert.equal(
    ok(internalDeviceStateReportVerifyRequestSchema, {
      ...request,
      expectedCapability: { capabilityKey: 'sunroof.main', kind: 'WINDOW' },
    }),
    false,
  );

  const response = {
    verified: true,
    protocol: DEVICE_STATE_REPORT_PROTOCOL_VERSION,
    messageHash: `sha256:${'3'.repeat(64)}`,
    deviceId: signedFields.deviceId,
    vehicleId: signedFields.vehicleId,
    moduleId: signedFields.moduleId,
    credentialId: signedFields.credentialId,
    fingerprint,
    credentialStatus: 'ACTIVE',
    deviceStatus: 'ACTIVE',
    capabilityEvidenceStatus: 'VERIFIED',
    capabilityKey: 'sunroof.main',
    capabilityKind: 'SUNROOF',
    capabilityVersion: 1,
    capabilityManifestId: id('aa'),
    evaluatedAt: '2026-12-02T20:03:10.000Z',
  };
  assert.equal(ok(internalDeviceStateReportVerifyResponseSchema, response), true);
  assert.equal(DEVICE_STATE_REPORT_PROTOCOL_VERSION, 'pichu-device-state-report-v1');
  const bad: Array<[string, Record<string, unknown>]> = [
    ['verified only', { verified: false }],
    ['hash without prefix', { messageHash: '3'.repeat(64) }],
    ['revoked credential', { credentialStatus: 'REVOKED' }],
    ['expired capability evidence', { capabilityEvidenceStatus: 'EXPIRED' }],
    ['inactive device', { deviceStatus: 'REVOKED' }],
    ['PEM exposed', { publicKeyPem: '-----BEGIN PUBLIC KEY-----' }],
    ['signature echoed', { signature }],
    ['wrong protocol', { protocol: 'pichu-device-capabilities-v1' }],
  ];
  for (const [label, change] of bad) {
    assert.equal(
      ok(internalDeviceStateReportVerifyResponseSchema, { ...response, ...change }),
      false,
      label,
    );
  }
  assert.equal(ok(internalDeviceStateReportVerifyResponseSchema, { verified: true }), false);
});
