import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  DEVICE_STATE_REPORT_PROTOCOL_VERSION,
  type InternalDeviceStateReportVerifyResponse,
} from '@pichu/contracts';
import {
  assertStateReportVerificationMatches,
  DeviceClientUnavailableError,
  type ExpectedStateReportVerification,
} from '../src/services/device-client.service.js';

const hex = (digit: string) => digit.repeat(24);
const FINGERPRINT = `sha256:${'a'.repeat(64)}`;

const expected: ExpectedStateReportVerification = {
  vehicleId: hex('1'),
  deviceId: hex('2'),
  moduleId: hex('3'),
  credentialId: hex('4'),
  credentialFingerprint: FINGERPRINT,
  capabilityKey: 'sunroof.main',
  capabilityKind: 'SUNROOF',
  messageHash: `sha256:${'b'.repeat(64)}`,
};

const honest = (): InternalDeviceStateReportVerifyResponse => ({
  verified: true,
  protocol: DEVICE_STATE_REPORT_PROTOCOL_VERSION,
  messageHash: expected.messageHash,
  deviceId: expected.deviceId,
  vehicleId: expected.vehicleId,
  moduleId: expected.moduleId,
  credentialId: expected.credentialId,
  fingerprint: FINGERPRINT,
  credentialStatus: 'ACTIVE',
  deviceStatus: 'ACTIVE',
  capabilityEvidenceStatus: 'VERIFIED',
  capabilityKey: expected.capabilityKey,
  capabilityKind: 'SUNROOF',
  capabilityVersion: 1,
  capabilityManifestId: hex('5'),
  evaluatedAt: '2026-12-02T20:00:00.000Z',
});

function rejected(candidate: unknown): boolean {
  try {
    assertStateReportVerificationMatches(candidate, expected);
    return false;
  } catch (error) {
    assert.ok(error instanceof DeviceClientUnavailableError);
    return true;
  }
}

test('an honest, complete verification of exactly the submitted report is returned as is', () => {
  assert.deepEqual(assertStateReportVerificationMatches(honest(), expected), honest());
});

test('every field of the verification must be present', () => {
  for (const field of Object.keys(honest())) {
    const { [field]: dropped, ...incomplete } = honest() as unknown as Record<string, unknown>;
    void dropped;
    assert.equal(rejected(incomplete), true, `missing ${field}`);
  }
  for (const body of [null, undefined, 'verified', 42, [], {}]) {
    assert.equal(rejected(body), true, JSON.stringify(body));
  }
});

test('unknown fields, malformed values and non-affirmative evidence are rejected', () => {
  const variants: Array<[string, Record<string, unknown>]> = [
    ['extra field', { trusted: true }],
    ['verified false', { verified: false }],
    ['verified as a string', { verified: 'true' }],
    ['other protocol', { protocol: 'pichu-device-state-report-v2' }],
    ['malformed hash', { messageHash: 'abc' }],
    ['upper-case hash', { messageHash: `sha256:${'B'.repeat(64)}` }],
    ['malformed object id', { moduleId: 'not-an-id' }],
    ['revoked credential', { credentialStatus: 'REVOKED' }],
    ['expired credential', { credentialStatus: 'EXPIRED' }],
    ['compromised device', { deviceStatus: 'COMPROMISED' }],
    ['revoked device', { deviceStatus: 'REVOKED' }],
    ['pending device', { deviceStatus: 'PENDING' }],
    ['expired evidence', { capabilityEvidenceStatus: 'EXPIRED' }],
    ['invalidated evidence', { capabilityEvidenceStatus: 'INVALIDATED' }],
    ['unverifiable evidence', { capabilityEvidenceStatus: 'UNVERIFIABLE' }],
    ['unattested evidence', { capabilityEvidenceStatus: 'UNATTESTED' }],
    ['malformed evaluation time', { evaluatedAt: 'yesterday' }],
  ];
  for (const [label, change] of variants) {
    assert.equal(rejected({ ...honest(), ...change }), true, label);
  }
});

test('the verification must describe exactly the submitted report', () => {
  const other = hex('9');
  const variants: Array<[string, Record<string, unknown>]> = [
    ['message hash of another message', { messageHash: `sha256:${'0'.repeat(64)}` }],
    ['another vehicle', { vehicleId: other }],
    ['another device', { deviceId: other }],
    ['another module', { moduleId: other }],
    ['another credential', { credentialId: other }],
    ['another fingerprint', { fingerprint: `sha256:${'c'.repeat(64)}` }],
    ['another capability key', { capabilityKey: 'sunroof.rear' }],
  ];
  for (const [label, change] of variants) {
    assert.equal(rejected({ ...honest(), ...change }), true, label);
  }
  // The comparison is against what Automation derived: a different expectation fails an honest answer.
  for (const change of [
    { vehicleId: other },
    { deviceId: other },
    { moduleId: other },
    { credentialId: other },
    { credentialFingerprint: `sha256:${'c'.repeat(64)}` },
    { capabilityKey: 'sunroof.rear' },
    { capabilityKind: 'WINDOW' },
    { messageHash: `sha256:${'0'.repeat(64)}` },
  ]) {
    assert.throws(
      () => assertStateReportVerificationMatches(honest(), { ...expected, ...change }),
      DeviceClientUnavailableError,
      JSON.stringify(change),
    );
  }
});
