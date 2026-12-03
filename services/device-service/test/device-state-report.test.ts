import assert from 'node:assert/strict';
import { createHash, createPrivateKey, createPublicKey, sign, verify } from 'node:crypto';
import test from 'node:test';
import { DEVICE_STATE_REPORT_LIMITS, type DeviceStateReportSignedFields } from '@pichu/contracts';
import { buildDeviceCapabilityAttestationMessage } from '../src/security/device-public-key.js';
import {
  buildDeviceStateReportMessage,
  DeviceStateReportError,
  hashDeviceStateReportMessage,
} from '../src/security/device-state-report.js';
import { parseDevicePublicKey, verifyDeviceSignature } from '../src/security/device-public-key.js';

/**
 * Public test seed shared with the TKT-017/TKT-019 vectors; never provision it on real hardware.
 * The expected messages, hashes and signatures below were produced by an INDEPENDENT reference:
 * a pure-Python RFC 8032 Ed25519 implementation plus a hand-written line builder using
 * `json.dumps(sort_keys=True, separators=(',', ':'))`. Nothing here is derived from the builder
 * under test; the tests only assert that both implementations agree byte for byte.
 */
const VECTOR_SEED_HEX = '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f';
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

interface Vector {
  readonly fields: DeviceStateReportSignedFields;
  readonly message: string;
  readonly length: number;
  readonly sha256: string;
  readonly signature: string;
}

const base = {
  ...IDS,
  credentialFingerprint: VECTOR_FINGERPRINT,
  schemaKind: 'SUNROOF_POSITION',
  schemaVersion: 1,
};

const HEAD = [
  'pichu-device-state-report-v1',
  IDS.deviceId,
  IDS.vehicleId,
  IDS.moduleId,
  IDS.credentialId,
  VECTOR_FINGERPRINT,
];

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
    // Deliberately unsorted keys and nested content: the builder must canonicalize.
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
  length: 389,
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
  length: 337,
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
  length: 296,
  sha256: '3c726ed154ab84df52c57f618b24fb7455de5d645bb3b267dde02f9b3acf682a',
  signature:
    'oQWxIcbJVcES2sq1V3mefXe6Zn0H2e81GqB1O5TR6bfpNpM0yMhYr-pBFPq00WSfTsmK4DhanQkxPnFTfTxlCg',
};

const VECTORS = { MEASURED, ESTIMATED, UNKNOWN } as const;

function vectorPrivateKey() {
  return createPrivateKey({
    key: Buffer.concat([
      Buffer.from('302e020100300506032b657004220420', 'hex'),
      Buffer.from(VECTOR_SEED_HEX, 'hex'),
    ]),
    format: 'der',
    type: 'pkcs8',
  });
}

/** Public key assembled from raw bytes: does not depend on `parseDevicePublicKey`. */
function independentPublicKey() {
  return createPublicKey({
    key: Buffer.from(SPKI_PREFIX_HEX + VECTOR_RAW_PUBLIC_KEY_HEX, 'hex'),
    format: 'der',
    type: 'spki',
  });
}

/**
 * Second, deliberately naive builder used only to cross-check the production one: explicit
 * template lines, hand-rolled JSON writer, no schema, no shared helpers.
 */
function referenceMessage(f: DeviceStateReportSignedFields): string {
  const json = (value: unknown): string => {
    if (value === null) return 'null';
    if (typeof value === 'boolean' || typeof value === 'number') return String(value);
    if (typeof value === 'string') return `"${value}"`;
    if (Array.isArray(value)) return `[${value.map(json).join(',')}]`;
    const object = value as Record<string, unknown>;
    return `{${Object.keys(object)
      .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))
      .map((key) => `"${key}":${json(object[key])}`)
      .join(',')}}`;
  };
  return [
    `pichu-device-state-report-v1`,
    `${f.deviceId}`,
    `${f.vehicleId}`,
    `${f.moduleId}`,
    `${f.credentialId}`,
    `${f.credentialFingerprint}`,
    `${f.reportId}`,
    `${f.bootId}`,
    `${f.bootCounter}`,
    `${f.sequence}`,
    `${f.schemaKind}`,
    `${f.schemaVersion}`,
    `${f.quality}`,
    `${f.observationSource}`,
    `${f.observationTimeTrust}`,
    f.observedAt === null ? 'UNAVAILABLE' : `${f.observedAt}`,
    f.appliedConfigurationVersion === null ? 'NONE' : `${f.appliedConfigurationVersion}`,
    f.commandId === null ? 'NONE' : `${f.commandId}`,
    f.value === null ? 'null' : json(f.value),
  ].join('\n');
}

test('pichu-device-state-report-v1 vectors: exact canonical message, hash and deterministic Ed25519 signature', () => {
  const privateKey = vectorPrivateKey();
  const publicKeyPem = createPublicKey(privateKey)
    .export({ type: 'spki', format: 'pem' })
    .toString()
    .trim();
  assert.equal(parseDevicePublicKey(publicKeyPem).fingerprint, VECTOR_FINGERPRINT);
  const spki = independentPublicKey().export({ type: 'spki', format: 'der' });
  assert.equal(`sha256:${createHash('sha256').update(spki).digest('hex')}`, VECTOR_FINGERPRINT);

  for (const [name, vector] of Object.entries(VECTORS)) {
    const message = buildDeviceStateReportMessage(vector.fields);
    assert.equal(message.toString('utf8'), vector.message, name);
    assert.equal(message.toString('utf8'), referenceMessage(vector.fields), `${name} reference`);
    assert.equal(message.length, vector.length, name);
    assert.equal(createHash('sha256').update(message).digest('hex'), vector.sha256, name);
    assert.equal(hashDeviceStateReportMessage(message), `sha256:${vector.sha256}`, name);
    assert.equal(message.includes(0x0d), false, `${name}: no CR`);
    assert.equal(message.at(-1) === 0x0a, false, `${name}: no trailing LF`);
    assert.equal(message.toString('utf8').split('\n').length, 19, `${name}: 19 lines`);

    // Verified by node:crypto against a key assembled from raw bytes, not by repo helpers.
    const signature = Buffer.from(vector.signature, 'base64url');
    assert.equal(signature.length, 64, name);
    assert.equal(verify(null, message, independentPublicKey(), signature), true, name);
    assert.equal(
      verify(null, Buffer.from(vector.message), independentPublicKey(), signature),
      true,
    );
    // Ed25519 is deterministic: re-signing the independent literal reproduces the signature.
    assert.equal(
      sign(null, Buffer.from(vector.message), privateKey).toString('base64url'),
      vector.signature,
    );
    assert.equal(verifyDeviceSignature(publicKeyPem, message, vector.signature), true, name);
  }
});

test('altering any signed field invalidates the vector signature (including value, optionals and domain)', () => {
  const publicKey = independentPublicKey();
  const other = '665000000000000000000aaa';
  const message = buildDeviceStateReportMessage(MEASURED.fields);
  const signature = Buffer.from(MEASURED.signature, 'base64url');
  assert.equal(verify(null, message, publicKey, signature), true);

  const tampered: Array<[string, Partial<DeviceStateReportSignedFields>]> = [
    ['deviceId', { deviceId: other }],
    ['vehicleId', { vehicleId: other }],
    ['moduleId', { moduleId: other }],
    ['credentialId', { credentialId: other }],
    ['credentialFingerprint', { credentialFingerprint: `sha256:${'b'.repeat(64)}` }],
    ['reportId', { reportId: 'rep_0002' }],
    ['bootId', { bootId: 'boot_abc-02' }],
    ['bootCounter', { bootCounter: 4 }],
    ['sequence', { sequence: 8 }],
    ['schemaKind', { schemaKind: 'SUNROOF_STATE' }],
    ['schemaVersion', { schemaVersion: 2 }],
    ['quality+source', { quality: 'ESTIMATED', observationSource: 'DEVICE_INFERENCE' }],
    ['observationTimeTrust', { observationTimeTrust: 'UNTRUSTED' }],
    ['observedAt', { observedAt: '2026-12-02T20:03:04.006Z' }],
    ['appliedConfigurationVersion', { appliedConfigurationVersion: 3 }],
    ['appliedConfigurationVersion (absent)', { appliedConfigurationVersion: null }],
    ['commandId', { commandId: 'cmd-1' }],
    ['value', { value: { ...MEASURED.fields.value, position: 'OPEN' } }],
    ['value (extra key)', { value: { ...MEASURED.fields.value, extra: 1 } }],
  ];
  for (const [label, change] of tampered) {
    const changed = buildDeviceStateReportMessage({ ...MEASURED.fields, ...change });
    assert.equal(verify(null, changed, publicKey, signature), false, label);
  }

  // Cross-domain: the same layout under another protocol domain never verifies as a state report.
  const foreign = Buffer.from(
    message
      .toString('utf8')
      .replace('pichu-device-state-report-v1', 'pichu-device-capabilities-v1'),
  );
  assert.equal(verify(null, foreign, publicKey, signature), false, 'capabilities domain');
  for (const domain of ['pichu-device-link-v1', 'pichu-device-cred-rotate-v1']) {
    const crossed = Buffer.from(
      message.toString('utf8').replace('pichu-device-state-report-v1', domain),
    );
    assert.equal(verify(null, crossed, publicKey, signature), false, domain);
  }
  // A genuine capabilities-domain signature never verifies over a state-report message.
  const capabilitySignature =
    '2g3OpirayNB9rw8hIRAyO_WDDlrDAlBquCNLGDeQEwQWKnSFoYOIGwL9L6HqucCKBIxzbmow596daHpYwFzvBQ';
  const capabilityMessage = buildDeviceCapabilityAttestationMessage({
    deviceId: IDS.deviceId,
    vehicleId: IDS.vehicleId,
    actorUserId: '665000000000000000000044',
    actorMembershipId: '665000000000000000000066',
    credentialId: '665000000000000000000033',
    credentialFingerprint: VECTOR_FINGERPRINT,
    challengeId: '665000000000000000000088',
    challenge: 'ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8',
    manifest: {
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
    },
  });
  assert.equal(
    verify(null, capabilityMessage, publicKey, Buffer.from(capabilitySignature, 'base64url')),
    true,
    'sanity: the capabilities signature is genuine in its own domain',
  );
  assert.equal(
    verify(null, message, publicKey, Buffer.from(capabilitySignature, 'base64url')),
    false,
    'capabilities signature does not authenticate a state report',
  );

  const flipped = `${MEASURED.signature.slice(0, 10)}${MEASURED.signature[10] === 'A' ? 'B' : 'A'}${MEASURED.signature.slice(11)}`;
  const publicKeyPem = createPublicKey(vectorPrivateKey())
    .export({ type: 'spki', format: 'pem' })
    .toString()
    .trim();
  assert.equal(verifyDeviceSignature(publicKeyPem, message, flipped), false, 'altered signature');
  assert.equal(verifyDeviceSignature(publicKeyPem, message, `${MEASURED.signature}=`), false);
  assert.equal(verifyDeviceSignature(publicKeyPem, message, MEASURED.signature.slice(1)), false);
});

test('canonical value encoding is deterministic regardless of key order and bounded to 2048 bytes', () => {
  const a = buildDeviceStateReportMessage({
    ...MEASURED.fields,
    value: { b: 1, a: { d: [3, 2, 1], c: 'x' } },
  });
  const b = buildDeviceStateReportMessage({
    ...MEASURED.fields,
    value: { a: { c: 'x', d: [3, 2, 1] }, b: 1 },
  });
  assert.equal(a.toString('utf8'), b.toString('utf8'));
  assert.ok(a.toString('utf8').endsWith('\n{"a":{"c":"x","d":[3,2,1]},"b":1}'));

  const exactly2048 = { a: 'x'.repeat(2040) };
  assert.equal(
    JSON.stringify(exactly2048).length,
    DEVICE_STATE_REPORT_LIMITS.valueCanonicalJsonBytes,
  );
  const boundary = buildDeviceStateReportMessage({ ...MEASURED.fields, value: exactly2048 });
  assert.ok(boundary.length <= DEVICE_STATE_REPORT_LIMITS.canonicalMessageBytes);
  assert.throws(
    () => buildDeviceStateReportMessage({ ...MEASURED.fields, value: { a: 'x'.repeat(2041) } }),
    DeviceStateReportError,
  );

  // Numeric boundaries stay exact base-10 integers without leading zeros.
  const extremes = buildDeviceStateReportMessage({
    ...MEASURED.fields,
    bootCounter: Number.MAX_SAFE_INTEGER,
    sequence: Number.MAX_SAFE_INTEGER,
    schemaVersion: Number.MAX_SAFE_INTEGER,
    appliedConfigurationVersion: Number.MAX_SAFE_INTEGER,
  });
  const lines = extremes.toString('utf8').split('\n');
  assert.deepEqual(
    [lines[8], lines[9], lines[11], lines[16]],
    Array(4).fill(String(Number.MAX_SAFE_INTEGER)),
  );
  const zero = buildDeviceStateReportMessage({ ...MEASURED.fields, sequence: 0 });
  assert.equal(zero.toString('utf8').split('\n')[9], '0');
});

test('builder rejects every value that is not a well-formed signed field set', () => {
  const m = MEASURED.fields;
  const deep = (levels: number): Record<string, unknown> =>
    levels === 0 ? { leaf: 1 } : { n: deep(levels - 1) };
  const rejected: Array<[string, unknown]> = [
    ['unknown quality', { ...m, quality: 'GUESSED' }],
    ['UNKNOWN with a value', { ...UNKNOWN.fields, value: { position: 'OPEN' } }],
    ['UNKNOWN with source SENSOR', { ...UNKNOWN.fields, observationSource: 'DEVICE_SENSOR' }],
    ['UNKNOWN with source INFERENCE', { ...UNKNOWN.fields, observationSource: 'DEVICE_INFERENCE' }],
    ['ESTIMATED with source SENSOR', { ...ESTIMATED.fields, observationSource: 'DEVICE_SENSOR' }],
    ['ESTIMATED with source NONE', { ...ESTIMATED.fields, observationSource: 'NONE' }],
    ['MEASURED with source INFERENCE', { ...m, observationSource: 'DEVICE_INFERENCE' }],
    ['MEASURED without a value', { ...m, value: null }],
    ['ESTIMATED without a value', { ...ESTIMATED.fields, value: null }],
    ['TRUSTED without observedAt', { ...m, observedAt: null }],
    ['UNTRUSTED without observedAt', { ...ESTIMATED.fields, observedAt: null }],
    ['UNAVAILABLE with observedAt', { ...UNKNOWN.fields, observedAt: '2026-12-02T20:03:04.005Z' }],
    ['observedAt without milliseconds', { ...m, observedAt: '2026-12-02T20:03:04Z' }],
    ['observedAt with offset', { ...m, observedAt: '2026-12-02T14:03:04.005-06:00' }],
    ['observedAt lowercase z', { ...m, observedAt: '2026-12-02T20:03:04.005z' }],
    ['observedAt impossible date', { ...m, observedAt: '2026-02-31T20:03:04.005Z' }],
    ['observedAt as the UNAVAILABLE literal', { ...m, observedAt: 'UNAVAILABLE' }],
    ['bootCounter 0', { ...m, bootCounter: 0 }],
    ['bootCounter fractional', { ...m, bootCounter: 1.5 }],
    ['bootCounter unsafe', { ...m, bootCounter: Number.MAX_SAFE_INTEGER + 1 }],
    ['bootCounter string', { ...m, bootCounter: '3' }],
    ['sequence negative', { ...m, sequence: -1 }],
    ['sequence unsafe', { ...m, sequence: Number.MAX_SAFE_INTEGER + 1 }],
    ['sequence NaN', { ...m, sequence: Number.NaN }],
    ['schemaVersion 0', { ...m, schemaVersion: 0 }],
    ['appliedConfigurationVersion 0', { ...m, appliedConfigurationVersion: 0 }],
    ['appliedConfigurationVersion NONE', { ...m, appliedConfigurationVersion: 'NONE' }],
    ['commandId reserved NONE', { ...m, commandId: 'NONE' }],
    ['commandId empty', { ...m, commandId: '' }],
    ['reportId with LF', { ...m, reportId: 'rep\n01' }],
    ['reportId with CR', { ...m, reportId: 'rep\r01' }],
    ['reportId with NUL', { ...m, reportId: 'rep\u000001' }],
    ['reportId with DEL', { ...m, reportId: 'rep\u007f01' }],
    ['bootId with space', { ...m, bootId: 'boot 01' }],
    ['bootId too long', { ...m, bootId: 'b'.repeat(129) }],
    ['schemaKind with LF', { ...m, schemaKind: 'SUNROOF\nPOSITION' }],
    ['schemaKind lowercase', { ...m, schemaKind: 'sunroof_position' }],
    ['deviceId uppercase hex', { ...m, deviceId: '66500000000000000000001A' }],
    ['deviceId with LF', { ...m, deviceId: '66500000000000000000001\n' }],
    ['fingerprint malformed', { ...m, credentialFingerprint: 'sha256:xyz' }],
    ['value array root', { ...m, value: [1] }],
    ['value float', { ...m, value: { a: 1.5 } }],
    ['value exponent-sized number', { ...m, value: { a: 1e21 } }],
    ['value negative zero', { ...m, value: { a: -0 } }],
    ['value unsafe integer', { ...m, value: { a: Number.MAX_SAFE_INTEGER + 1 } }],
    ['value undefined member', { ...m, value: { a: undefined } }],
    ['value non-ASCII string', { ...m, value: { a: 'cerrado\u00f1' } }],
    ['value string with quote', { ...m, value: { a: 'say "hi"' } }],
    ['value string with backslash', { ...m, value: { a: 'a\\b' } }],
    ['value string with LF', { ...m, value: { a: 'a\nb' } }],
    ['value string with DEL', { ...m, value: { a: 'a\u007fb' } }],
    ['value operator key', { ...m, value: { $set: 1 } }],
    ['value dotted key', { ...m, value: { 'a.b': 1 } }],
    ['value proto key', { ...m, value: JSON.parse('{"__proto__":1}') as unknown }],
    ['value key with LF', { ...m, value: { 'a\nb': 1 } }],
    ['value key starting with digit', { ...m, value: { '1a': 1 } }],
    ['value too deep', { ...m, value: deep(9) }],
    ['value bigint', { ...m, value: { a: 10n } }],
    ['value function', { ...m, value: { a: () => 1 } }],
    ['value Date', { ...m, value: { a: new Date(0) } }],
    ['extra signature field', { ...m, signature: MEASURED.signature }],
    ['extra userId field', { ...m, userId: '665000000000000000000044' }],
    ['missing field', { ...m, reportId: undefined }],
    ['null input', null],
    ['string input', 'pichu-device-state-report-v1'],
  ];
  for (const [label, fields] of rejected) {
    assert.throws(() => buildDeviceStateReportMessage(fields), DeviceStateReportError, label);
  }
  // Depth boundary: scalars may sit at depth 8 (root object = depth 0) but not deeper.
  assert.doesNotThrow(() => buildDeviceStateReportMessage({ ...m, value: deep(7) }));
  assert.throws(
    () => buildDeviceStateReportMessage({ ...m, value: deep(8) }),
    DeviceStateReportError,
  );
});

test('reserved literals cannot be smuggled into real fields and never collide across optionals', () => {
  // An absent commandId (NONE) and an absent configuration version (NONE) occupy distinct lines, so
  // swapping which one is present changes the signed bytes.
  const onlyCommand = buildDeviceStateReportMessage({
    ...ESTIMATED.fields,
    appliedConfigurationVersion: null,
    commandId: 'cmd-9',
  }).toString('utf8');
  const onlyConfig = buildDeviceStateReportMessage({
    ...ESTIMATED.fields,
    appliedConfigurationVersion: 9,
    commandId: null,
  }).toString('utf8');
  assert.notEqual(onlyCommand, onlyConfig);
  // A literal "null" value can only come from UNKNOWN; an object never serializes to it.
  assert.equal(
    buildDeviceStateReportMessage(UNKNOWN.fields).toString('utf8').split('\n').at(-1),
    'null',
  );
  assert.notEqual(
    buildDeviceStateReportMessage({ ...MEASURED.fields, value: {} })
      .toString('utf8')
      .split('\n')
      .at(-1),
    'null',
  );
});
