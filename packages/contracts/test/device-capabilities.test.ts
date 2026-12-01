import assert from 'node:assert/strict';
import test from 'node:test';
import {
  DEVICE_CAPABILITIES_PROTOCOL_VERSION,
  DEVICE_CAPABILITY_ACTIONS_BY_KIND,
  DEVICE_CAPABILITY_CHALLENGE_TTL_MS,
  DEVICE_CAPABILITY_EVIDENCE_VALIDITY_MS,
  DEVICE_CAPABILITY_LIMITS,
  deviceCapabilitiesRecordSchema,
  deviceCapabilityChallengeSchema,
  deviceCapabilityEvidenceSchema,
  deviceCapabilityManifestReceiptSchema,
  deviceCapabilityManifestSchema,
  internalDeviceCapabilitiesBatchRequestSchema,
  internalDeviceCapabilitiesBatchResponseSchema,
  internalDeviceCapabilityChallengeCreateRequestSchema,
  internalDeviceCapabilityManifestConfirmRequestSchema,
  internalVehicleDeviceCapabilityManifestConfirmRequestSchema,
  publicDeviceCapabilityChallengeRequestSchema,
  publicDeviceCapabilityManifestConfirmRequestSchema,
  vehicleDeviceCapabilitiesResponseSchema,
} from '../src/index.js';

const id = (suffix: string) => `6650000000000000000000${suffix}`;
const fingerprint = `sha256:${'a'.repeat(64)}`;
const signature = `${'A'.repeat(85)}A`;
const challenge = 'ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8';

const sunroof = {
  capabilityKey: 'sunroof.main',
  kind: 'SUNROOF',
  capabilityVersion: 1,
  supportedConfigSchemaVersions: [1],
  supportedActions: ['CLOSE', 'OPEN', 'STOP'],
};
const manifest = {
  manifestSequence: 1,
  protocolVersion: 1,
  firmwareVersion: '1.0.0',
  capabilities: [sunroof],
};

const verifiedAt = '2026-01-01T00:00:00.000Z';
const expiresAt = new Date(
  Date.parse(verifiedAt) + DEVICE_CAPABILITY_EVIDENCE_VALIDITY_MS,
).toISOString();
const manifestRecord = {
  manifestId: id('aa'),
  manifestSequence: 1,
  protocolVersion: 1,
  firmwareVersion: '1.0.0',
  capabilities: [sunroof],
  credentialId: id('33'),
  credentialFingerprint: fingerprint,
  verifiedAt,
  expiresAt,
};
const verifiedEvidence = {
  assurance: 'AUTHENTICATED_DEVICE_DECLARATION',
  status: 'VERIFIED',
  operational: true,
  manifest: manifestRecord,
  invalidationReason: null,
  invalidatedAt: null,
  evaluatedAt: '2026-01-02T00:00:00.000Z',
};
const record = {
  deviceId: id('11'),
  vehicleId: id('22'),
  deviceStatus: 'ACTIVE',
  deviceOperational: true,
  credential: { credentialId: id('33'), fingerprint, status: 'ACTIVE', usable: true },
  evidence: verifiedEvidence,
};

test('capability constants pin the approved protocol, SUNROOF catalogue, TTLs and limits', () => {
  assert.equal(DEVICE_CAPABILITIES_PROTOCOL_VERSION, 'pichu-device-capabilities-v1');
  assert.deepEqual(DEVICE_CAPABILITY_ACTIONS_BY_KIND, { SUNROOF: ['CLOSE', 'OPEN', 'STOP'] });
  assert.equal(Object.isFrozen(DEVICE_CAPABILITY_ACTIONS_BY_KIND), true);
  assert.equal(DEVICE_CAPABILITY_CHALLENGE_TTL_MS, 300_000);
  assert.equal(DEVICE_CAPABILITY_EVIDENCE_VALIDITY_MS, 2_592_000_000);
  assert.equal(DEVICE_CAPABILITY_LIMITS.capabilities, 16);
  assert.equal(DEVICE_CAPABILITY_LIMITS.batchDevices, 50);
});

test('manifest accepts canonical SUNROOF declarations, subsets and an explicit empty withdrawal', () => {
  assert.equal(deviceCapabilityManifestSchema.safeParse(manifest).success, true);
  assert.equal(
    deviceCapabilityManifestSchema.safeParse({ ...manifest, capabilities: [] }).success,
    true,
  );
  assert.equal(
    deviceCapabilityManifestSchema.safeParse({
      ...manifest,
      capabilities: [{ ...sunroof, supportedActions: ['STOP'] }],
    }).success,
    true,
  );
  const sixteen = Array.from({ length: 16 }, (_, index) => ({
    ...sunroof,
    capabilityKey: `sunroof.${String(index).padStart(2, '0')}`,
  }));
  assert.equal(
    deviceCapabilityManifestSchema.safeParse({ ...manifest, capabilities: sixteen }).success,
    true,
  );
  assert.equal(
    deviceCapabilityManifestSchema.safeParse({
      ...manifest,
      capabilities: [{ ...sunroof, supportedConfigSchemaVersions: [1, 2, 65535] }],
    }).success,
    true,
  );
});

test('manifest rejects unknown, duplicated, unordered, out-of-range and extra fields', () => {
  const rejected: Array<[string, unknown]> = [
    ['extra manifest field', { ...manifest, extra: true }],
    ['extra capability field', { ...manifest, capabilities: [{ ...sunroof, extra: 1 }] }],
    ['missing sequence', { ...manifest, manifestSequence: undefined }],
    ['zero sequence', { ...manifest, manifestSequence: 0 }],
    ['fractional sequence', { ...manifest, manifestSequence: 1.5 }],
    ['unsafe sequence', { ...manifest, manifestSequence: Number.MAX_SAFE_INTEGER + 1 }],
    ['zero protocol', { ...manifest, protocolVersion: 0 }],
    ['protocol above limit', { ...manifest, protocolVersion: 65536 }],
    ['empty firmware', { ...manifest, firmwareVersion: '' }],
    ['firmware with newline', { ...manifest, firmwareVersion: '1.0\n0' }],
    ['firmware too long', { ...manifest, firmwareVersion: `1${'0'.repeat(64)}` }],
    ['unknown kind', { ...manifest, capabilities: [{ ...sunroof, kind: 'WINDOW' }] }],
    ['unknown action', { ...manifest, capabilities: [{ ...sunroof, supportedActions: ['TILT'] }] }],
    [
      'duplicate action',
      { ...manifest, capabilities: [{ ...sunroof, supportedActions: ['OPEN', 'OPEN'] }] },
    ],
    [
      'unordered actions',
      { ...manifest, capabilities: [{ ...sunroof, supportedActions: ['OPEN', 'CLOSE'] }] },
    ],
    ['no actions', { ...manifest, capabilities: [{ ...sunroof, supportedActions: [] }] }],
    [
      'lowercase action',
      { ...manifest, capabilities: [{ ...sunroof, supportedActions: ['open'] }] },
    ],
    [
      'duplicate config version',
      { ...manifest, capabilities: [{ ...sunroof, supportedConfigSchemaVersions: [1, 1] }] },
    ],
    [
      'unordered config versions',
      { ...manifest, capabilities: [{ ...sunroof, supportedConfigSchemaVersions: [2, 1] }] },
    ],
    [
      'no config versions',
      { ...manifest, capabilities: [{ ...sunroof, supportedConfigSchemaVersions: [] }] },
    ],
    [
      'zero capability version',
      { ...manifest, capabilities: [{ ...sunroof, capabilityVersion: 0 }] },
    ],
    ['uppercase key', { ...manifest, capabilities: [{ ...sunroof, capabilityKey: 'Sunroof' }] }],
    ['key with pipe', { ...manifest, capabilities: [{ ...sunroof, capabilityKey: 'sun|roof' }] }],
    ['duplicate key', { ...manifest, capabilities: [sunroof, sunroof] }],
    [
      'unordered keys',
      {
        ...manifest,
        capabilities: [
          { ...sunroof, capabilityKey: 'sunroof.rear' },
          { ...sunroof, capabilityKey: 'sunroof.front' },
        ],
      },
    ],
    [
      'too many capabilities',
      {
        ...manifest,
        capabilities: Array.from({ length: 17 }, (_, index) => ({
          ...sunroof,
          capabilityKey: `sunroof.${String(index).padStart(2, '0')}`,
        })),
      },
    ],
  ];
  for (const [label, value] of rejected) {
    assert.equal(deviceCapabilityManifestSchema.safeParse(value).success, false, label);
  }
});

test('request schemas are strict and never accept a client-supplied identity on the public surface', () => {
  assert.equal(publicDeviceCapabilityChallengeRequestSchema.safeParse({}).success, true);
  assert.equal(
    publicDeviceCapabilityChallengeRequestSchema.safeParse({ userId: id('44') }).success,
    false,
  );
  const publicConfirm = { challengeId: id('88'), challenge, manifest, signature };
  assert.equal(
    publicDeviceCapabilityManifestConfirmRequestSchema.safeParse(publicConfirm).success,
    true,
  );
  for (const extra of [{ userId: id('44') }, { vehicleId: id('22') }, { sequence: 1 }]) {
    assert.equal(
      publicDeviceCapabilityManifestConfirmRequestSchema.safeParse({ ...publicConfirm, ...extra })
        .success,
      false,
    );
  }
  assert.equal(
    publicDeviceCapabilityManifestConfirmRequestSchema.safeParse({
      ...publicConfirm,
      signature: `${'A'.repeat(85)}B`,
    }).success,
    false,
    'non-canonical base64url signature',
  );
  assert.equal(
    internalVehicleDeviceCapabilityManifestConfirmRequestSchema.safeParse({
      ...publicConfirm,
      userId: id('44'),
    }).success,
    true,
  );
  assert.equal(
    internalDeviceCapabilityManifestConfirmRequestSchema.safeParse({
      ...publicConfirm,
      vehicleId: id('22'),
      userId: id('44'),
      membershipId: id('66'),
    }).success,
    true,
  );
  assert.equal(
    internalDeviceCapabilityChallengeCreateRequestSchema.safeParse({
      vehicleId: id('22'),
      userId: id('44'),
      membershipId: id('66'),
    }).success,
    false,
    'expectedCredentialId is mandatory',
  );
});

test('challenge payload pins the protocol and exposes the server-assigned sequence', () => {
  const payload = {
    protocol: 'pichu-device-capabilities-v1',
    challengeId: id('88'),
    deviceId: id('11'),
    vehicleId: id('22'),
    actorUserId: id('44'),
    actorMembershipId: id('66'),
    credentialId: id('33'),
    credentialFingerprint: fingerprint,
    manifestSequence: 1,
    challenge,
    expiresAt: '2026-01-01T00:05:00.000Z',
  };
  assert.equal(deviceCapabilityChallengeSchema.safeParse(payload).success, true);
  assert.equal(
    deviceCapabilityChallengeSchema.safeParse({ ...payload, protocol: 'pichu-device-link-v1' })
      .success,
    false,
  );
  assert.equal(
    deviceCapabilityChallengeSchema.safeParse({ ...payload, challengeHash: 'x' }).success,
    false,
  );
});

test('evidence refinements bind status, operational flag, invalidation and logical expiry', () => {
  assert.equal(deviceCapabilityEvidenceSchema.safeParse(verifiedEvidence).success, true);
  const unattested = {
    ...verifiedEvidence,
    status: 'UNATTESTED',
    operational: false,
    manifest: null,
  };
  assert.equal(deviceCapabilityEvidenceSchema.safeParse(unattested).success, true);
  const invalidated = {
    ...verifiedEvidence,
    status: 'INVALIDATED',
    operational: false,
    invalidationReason: 'CREDENTIAL_ROTATED',
    invalidatedAt: verifiedAt,
  };
  assert.equal(deviceCapabilityEvidenceSchema.safeParse(invalidated).success, true);
  const expired = {
    ...verifiedEvidence,
    status: 'EXPIRED',
    operational: false,
    evaluatedAt: expiresAt,
  };
  assert.equal(deviceCapabilityEvidenceSchema.safeParse(expired).success, true);

  const rejected: Array<[string, unknown]> = [
    ['verified but not operational', { ...verifiedEvidence, operational: false }],
    ['operational but invalidated', { ...invalidated, operational: true }],
    ['verified at expiry boundary', { ...verifiedEvidence, evaluatedAt: expiresAt }],
    ['expired before expiry', { ...expired, evaluatedAt: verifiedAt }],
    ['unattested with manifest', { ...unattested, manifest: manifestRecord }],
    ['verified without manifest', { ...verifiedEvidence, manifest: null }],
    ['invalidated without reason', { ...invalidated, invalidationReason: null }],
    ['invalidated without timestamp', { ...invalidated, invalidatedAt: null }],
    ['reason without invalidation', { ...verifiedEvidence, invalidationReason: 'DEVICE_REVOKED' }],
    ['other assurance', { ...verifiedEvidence, assurance: 'PHYSICAL_CERTIFICATION' }],
    [
      'manifest with signature',
      { ...verifiedEvidence, manifest: { ...manifestRecord, signature } },
    ],
  ];
  for (const [label, value] of rejected) {
    assert.equal(deviceCapabilityEvidenceSchema.safeParse(value).success, false, label);
  }
});

test('capabilities record ties evidence to the live device and current credential', () => {
  assert.equal(deviceCapabilitiesRecordSchema.safeParse(record).success, true);
  const rejected: Array<[string, unknown]> = [
    ['verified on revoked device', { ...record, deviceStatus: 'REVOKED' }],
    ['verified on non-operational device', { ...record, deviceOperational: false }],
    [
      'verified with unusable credential',
      { ...record, credential: { ...record.credential, usable: false } },
    ],
    [
      'verified by another credential',
      { ...record, credential: { ...record.credential, credentialId: id('99') } },
    ],
    [
      'verified with another fingerprint',
      { ...record, credential: { ...record.credential, fingerprint: `sha256:${'b'.repeat(64)}` } },
    ],
    [
      'unverifiable while usable',
      { ...record, evidence: { ...verifiedEvidence, status: 'UNVERIFIABLE', operational: false } },
    ],
  ];
  for (const [label, value] of rejected) {
    assert.equal(deviceCapabilitiesRecordSchema.safeParse(value).success, false, label);
  }
  assert.equal(
    deviceCapabilitiesRecordSchema.safeParse({
      ...record,
      credential: { ...record.credential, status: 'EXPIRED', usable: false },
      evidence: { ...verifiedEvidence, status: 'UNVERIFIABLE', operational: false },
    }).success,
    true,
  );
  assert.equal(
    deviceCapabilitiesRecordSchema.safeParse({
      ...record,
      deviceStatus: 'REVOKED',
      deviceOperational: false,
      credential: { ...record.credential, status: 'REVOKED', usable: false },
      evidence: {
        ...verifiedEvidence,
        status: 'INVALIDATED',
        operational: false,
        invalidationReason: 'DEVICE_REVOKED',
        invalidatedAt: verifiedAt,
      },
    }).success,
    true,
  );
  assert.equal(
    vehicleDeviceCapabilitiesResponseSchema.safeParse({ data: record, requestId: 'req-1' }).success,
    true,
  );
});

test('public capability read exposes only the allowlisted fields at every nesting level', () => {
  const parsed = vehicleDeviceCapabilitiesResponseSchema.parse({
    data: record,
    requestId: 'req-1',
  });
  const keys = new Set<string>();
  const collect = (value: unknown): void => {
    if (Array.isArray(value)) value.forEach(collect);
    else if (value !== null && typeof value === 'object') {
      for (const [key, nested] of Object.entries(value)) {
        keys.add(key);
        collect(nested);
      }
    }
  };
  collect(parsed);
  assert.deepEqual([...keys].sort(), [
    'assurance',
    'capabilities',
    'capabilityKey',
    'capabilityVersion',
    'credential',
    'credentialFingerprint',
    'credentialId',
    'data',
    'deviceId',
    'deviceOperational',
    'deviceStatus',
    'evaluatedAt',
    'evidence',
    'expiresAt',
    'fingerprint',
    'firmwareVersion',
    'invalidatedAt',
    'invalidationReason',
    'kind',
    'manifest',
    'manifestId',
    'manifestSequence',
    'operational',
    'protocolVersion',
    'requestId',
    'status',
    'supportedActions',
    'supportedConfigSchemaVersions',
    'usable',
    'vehicleId',
    'verifiedAt',
  ]);
  for (const [label, value] of [
    ['top level', { data: record, requestId: 'req-1', idempotencyKey: 'k' }],
    ['record', { data: { ...record, lastSeenAt: null }, requestId: 'req-1' }],
    [
      'credential',
      { data: { ...record, credential: { ...record.credential, publicKey: 'x' } }, requestId: 'r' },
    ],
    [
      'evidence',
      {
        data: { ...record, evidence: { ...verifiedEvidence, challengeHash: 'x' } },
        requestId: 'r',
      },
    ],
    [
      'manifest',
      {
        data: {
          ...record,
          evidence: {
            ...verifiedEvidence,
            manifest: { ...manifestRecord, actorUserId: id('44') },
          },
        },
        requestId: 'r',
      },
    ],
  ] as const) {
    assert.equal(vehicleDeviceCapabilitiesResponseSchema.safeParse(value).success, false, label);
  }
});

test('batch contracts are bounded, unique and never disclose foreign devices', () => {
  assert.equal(
    internalDeviceCapabilitiesBatchRequestSchema.safeParse({ deviceIds: [id('11')] }).success,
    true,
  );
  const fifty = Array.from(
    { length: 50 },
    (_, index) => `66500000000000000000${String(index).padStart(4, '0')}`,
  );
  assert.equal(
    internalDeviceCapabilitiesBatchRequestSchema.safeParse({ deviceIds: fifty }).success,
    true,
  );
  for (const deviceIds of [[], [id('11'), id('11')], [...fifty, id('11')], ['nope']]) {
    assert.equal(
      internalDeviceCapabilitiesBatchRequestSchema.safeParse({ deviceIds }).success,
      false,
    );
  }
  assert.equal(
    internalDeviceCapabilitiesBatchRequestSchema.safeParse({
      deviceIds: [id('11')],
      vehicleId: id('22'),
    }).success,
    false,
  );
  assert.equal(
    internalDeviceCapabilitiesBatchResponseSchema.safeParse({
      results: [
        { deviceId: id('11'), found: true, data: record },
        { deviceId: id('12'), found: false },
      ],
    }).success,
    true,
  );
  assert.equal(
    internalDeviceCapabilitiesBatchResponseSchema.safeParse({
      results: [{ deviceId: id('12'), found: false, data: record }],
    }).success,
    false,
    'not-found entries carry no data',
  );
});

test('receipt is strict and never carries the challenge or signature', () => {
  const receipt = {
    operation: 'CAPABILITY_MANIFEST_ATTESTATION',
    deviceId: id('11'),
    vehicleId: id('22'),
    manifestId: id('aa'),
    challengeId: id('88'),
    manifestSequence: 1,
    protocolVersion: 1,
    firmwareVersion: '1.0.0',
    capabilities: [sunroof],
    credentialId: id('33'),
    credentialFingerprint: fingerprint,
    supersededManifestId: null,
    verifiedAt,
    expiresAt,
  };
  assert.equal(deviceCapabilityManifestReceiptSchema.safeParse(receipt).success, true);
  for (const extra of [{ signature }, { challenge }, { actorUserId: id('44') }]) {
    assert.equal(
      deviceCapabilityManifestReceiptSchema.safeParse({ ...receipt, ...extra }).success,
      false,
    );
  }
});
