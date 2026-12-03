import assert from 'node:assert/strict';
import { createHash, createPublicKey, verify } from 'node:crypto';
import { test } from 'node:test';
import type { DeviceStateReportSignedFields } from '@pichu/contracts';
import {
  buildStateReportMessage,
  hashStateReportMessage,
  StateReportMessageError,
} from '../src/domain/state-report-message.js';

/**
 * Parity vectors shared with `services/device-service/test/device-state-report.test.ts`. They were
 * produced by an independent reference (pure-Python RFC 8032 + hand-written line builder), so this
 * file proves that Automation rebuilds, byte for byte, the message Device verified.
 */
const VECTOR_RAW_PUBLIC_KEY_HEX =
  '03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8';
const VECTOR_FINGERPRINT =
  'sha256:a050837d85070582ccf7394b0988847cc312cb88259b894899f6f239cf1791a5';
const SPKI_PREFIX_HEX = '302a300506032b6570032100';

const IDS = {
  deviceId: '665000000000000000000011',
  vehicleId: '665000000000000000000022',
  moduleId: '665000000000000000000055',
  credentialId: '665000000000000000000033',
};

const HEAD = [
  'pichu-device-state-report-v1',
  IDS.deviceId,
  IDS.vehicleId,
  IDS.moduleId,
  IDS.credentialId,
  VECTOR_FINGERPRINT,
];

const base = {
  ...IDS,
  credentialFingerprint: VECTOR_FINGERPRINT,
  schemaKind: 'SUNROOF_POSITION',
  schemaVersion: 1,
};

interface Vector {
  readonly fields: DeviceStateReportSignedFields;
  readonly message: string;
  readonly sha256: string;
  readonly signature: string;
}

const MEASURED: Vector = {
  fields: {
    ...base,
    reportId: 'rep_0001',
    bootId: 'boot_abc-01',
    bootCounter: 3,
    sequence: 7,
    quality: 'MEASURED',
    observationSource: 'DEVICE_SENSOR',
    observationTimeTrust: 'TRUSTED',
    observedAt: '2026-12-02T20:03:04.005Z',
    appliedConfigurationVersion: 2,
    commandId: null,
    value: { travel: { percent: 0 }, position: 'CLOSED', tilt: false, faults: [], delta: -12 },
  },
  message: [
    ...HEAD,
    'rep_0001',
    'boot_abc-01',
    '3',
    '7',
    'SUNROOF_POSITION',
    '1',
    'MEASURED',
    'DEVICE_SENSOR',
    'TRUSTED',
    '2026-12-02T20:03:04.005Z',
    '2',
    'NONE',
    '{"delta":-12,"faults":[],"position":"CLOSED","tilt":false,"travel":{"percent":0}}',
  ].join('\n'),
  sha256: '3ba7e37c5d68efef607142c9d5fc143dae7b12f8d055284a58791bd0ae878147',
  signature:
    'H3aM2cM1xRnmvpIAqfvSvcxMwSAjVkPEH5gmI-iTyIlwdn24ZJsjrdFUEKJpn4s-BN_XiJTntJTKU6jTMOg6Cw',
};

const ESTIMATED: Vector = {
  fields: {
    ...base,
    reportId: 'rep_0002',
    bootId: 'boot_abc-01',
    bootCounter: 3,
    sequence: 8,
    quality: 'ESTIMATED',
    observationSource: 'DEVICE_INFERENCE',
    observationTimeTrust: 'UNTRUSTED',
    observedAt: '2026-12-02T20:03:05.999Z',
    appliedConfigurationVersion: null,
    commandId: 'cmd-9',
    value: { position: 'OPEN' },
  },
  message: [
    ...HEAD,
    'rep_0002',
    'boot_abc-01',
    '3',
    '8',
    'SUNROOF_POSITION',
    '1',
    'ESTIMATED',
    'DEVICE_INFERENCE',
    'UNTRUSTED',
    '2026-12-02T20:03:05.999Z',
    'NONE',
    'cmd-9',
    '{"position":"OPEN"}',
  ].join('\n'),
  sha256: '3968f46dc6f362aba8be5b665f0fdc45054f0902988ff1cda14b8201c9328294',
  signature:
    '1q5dAtJTfjKmTAK48YBPBqkWHD4CQDzGAXdo0DK1Ti8ddpgyL1iixyqU7sqj18vyNElzDd_IOqNO8Yx9uH58DQ',
};

const UNKNOWN: Vector = {
  fields: {
    ...base,
    reportId: 'rep_0003',
    bootId: 'boot_xyz_02',
    bootCounter: 4,
    sequence: 0,
    quality: 'UNKNOWN',
    observationSource: 'NONE',
    observationTimeTrust: 'UNAVAILABLE',
    observedAt: null,
    appliedConfigurationVersion: null,
    commandId: null,
    value: null,
  },
  message: [
    ...HEAD,
    'rep_0003',
    'boot_xyz_02',
    '4',
    '0',
    'SUNROOF_POSITION',
    '1',
    'UNKNOWN',
    'NONE',
    'UNAVAILABLE',
    'UNAVAILABLE',
    'NONE',
    'NONE',
    'null',
  ].join('\n'),
  sha256: '3c726ed154ab84df52c57f618b24fb7455de5d645bb3b267dde02f9b3acf682a',
  signature:
    'oQWxIcbJVcES2sq1V3mefXe6Zn0H2e81GqB1O5TR6bfpNpM0yMhYr-pBFPq00WSfTsmK4DhanQkxPnFTfTxlCg',
};

const VECTORS = { MEASURED, ESTIMATED, UNKNOWN } as const;

function independentPublicKey() {
  return createPublicKey({
    key: Buffer.from(SPKI_PREFIX_HEX + VECTOR_RAW_PUBLIC_KEY_HEX, 'hex'),
    format: 'der',
    type: 'spki',
  });
}

test('Automation rebuilds the exact Device canonical message, hash and verifiable signature', () => {
  for (const [name, vector] of Object.entries(VECTORS)) {
    const message = buildStateReportMessage(vector.fields);
    assert.equal(message.toString('utf8'), vector.message, name);
    assert.equal(createHash('sha256').update(message).digest('hex'), vector.sha256, name);
    assert.equal(hashStateReportMessage(message), `sha256:${vector.sha256}`, name);
    assert.equal(message.toString('utf8').split('\n').length, 19, name);
    assert.equal(message.at(-1) === 0x0a, false, `${name}: no trailing LF`);
    // The independent Ed25519 signature verifies over the bytes Automation built.
    assert.equal(
      verify(null, message, independentPublicKey(), Buffer.from(vector.signature, 'base64url')),
      true,
      name,
    );
  }
});

test('the canonical message is insensitive to key order but sensitive to every field', () => {
  const reordered = {
    ...MEASURED.fields,
    value: { delta: -12, tilt: false, faults: [], position: 'CLOSED', travel: { percent: 0 } },
  };
  assert.equal(
    buildStateReportMessage(reordered).toString('utf8'),
    buildStateReportMessage(MEASURED.fields).toString('utf8'),
  );
  const other = '665000000000000000000aaa';
  const baseline = hashStateReportMessage(buildStateReportMessage(MEASURED.fields));
  const changes: Array<Partial<DeviceStateReportSignedFields>> = [
    { deviceId: other },
    { vehicleId: other },
    { moduleId: other },
    { credentialId: other },
    { credentialFingerprint: `sha256:${'b'.repeat(64)}` },
    { reportId: 'rep_0099' },
    { bootId: 'boot_other' },
    { bootCounter: 4 },
    { sequence: 8 },
    { schemaKind: 'SUNROOF_STATE' },
    { schemaVersion: 2 },
    { observationTimeTrust: 'UNTRUSTED' },
    { observedAt: '2026-12-02T20:03:04.006Z' },
    { appliedConfigurationVersion: 3 },
    { commandId: 'cmd-1' },
    { value: { ...MEASURED.fields.value, position: 'OPEN' } },
  ];
  for (const change of changes) {
    const hash = hashStateReportMessage(buildStateReportMessage({ ...MEASURED.fields, ...change }));
    assert.notEqual(hash, baseline, JSON.stringify(change));
  }
});

test('malformed, inconsistent or oversized reports never produce a message', () => {
  const invalid: unknown[] = [
    null,
    'string',
    { ...UNKNOWN.fields, value: { position: 'OPEN' } },
    { ...UNKNOWN.fields, observedAt: '2026-12-02T20:03:04.005Z' },
    { ...ESTIMATED.fields, quality: 'MEASURED' },
    { ...ESTIMATED.fields, reportId: 'has\nnewline' },
    { ...ESTIMATED.fields, bootCounter: 0 },
    { ...ESTIMATED.fields, sequence: -1 },
    { ...ESTIMATED.fields, extra: 'unsigned field' },
    { ...ESTIMATED.fields, value: { blob: 'x'.repeat(9000) } },
    { ...ESTIMATED.fields, observedAt: '2026-12-02 20:03:05' },
  ];
  for (const candidate of invalid) {
    assert.throws(() => buildStateReportMessage(candidate), StateReportMessageError);
  }
});
