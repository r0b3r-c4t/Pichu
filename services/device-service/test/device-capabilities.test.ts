import assert from 'node:assert/strict';
import { createHash, createPrivateKey, createPublicKey, sign } from 'node:crypto';
import test from 'node:test';
import { Types } from 'mongoose';
import type { DeviceCapabilityManifest } from '@pichu/contracts';
import { DeviceCapabilityChallengeModel } from '../src/models/device-capability-challenge.model.js';
import { DeviceCapabilityManifestModel } from '../src/models/device-capability-manifest.model.js';
import {
  buildDeviceCapabilityAttestationMessage,
  buildDeviceCapabilityManifestLines,
  DeviceCapabilityManifestError,
  parseDevicePublicKey,
  verifyDeviceSignature,
  type DeviceCapabilityAttestationMessageFields,
} from '../src/security/device-public-key.js';
import { computeCanonicalIdempotencyRequestHash } from '../src/services/device-idempotency.service.js';

/** Public test seed shared with the TKT-017 vector; never provision it on real hardware. */
const VECTOR_SEED_HEX = '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f';
const VECTOR_PUBLIC_KEY =
  '-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAA6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg=\n-----END PUBLIC KEY-----\n';
const VECTOR_FINGERPRINT =
  'sha256:a050837d85070582ccf7394b0988847cc312cb88259b894899f6f239cf1791a5';
const VECTOR_SIGNATURE =
  '2g3OpirayNB9rw8hIRAyO_WDDlrDAlBquCNLGDeQEwQWKnSFoYOIGwL9L6HqucCKBIxzbmow596daHpYwFzvBQ';
const VECTOR_EMPTY_SIGNATURE =
  '1jn0g9jsnZMs1ToWVBPmsVNW4JaJIbVeANDN3hdf0KqO3zUkNaxz54rCE6jzhJcXlTTGwvSLTEjMHlEk0icFAg';
const VECTOR_MESSAGE = [
  'pichu-device-capabilities-v1',
  '665000000000000000000011',
  '665000000000000000000022',
  '665000000000000000000044',
  '665000000000000000000066',
  '665000000000000000000033',
  VECTOR_FINGERPRINT,
  '665000000000000000000088',
  'ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8',
  '1',
  '1',
  '1.0.0',
  '1',
  'sunroof.main|SUNROOF|1|1|CLOSE,OPEN,STOP',
].join('\n');
const VECTOR_RAW_PUBLIC_KEY_HEX =
  '03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8';
const VECTOR_MESSAGE_SHA256 = '3f24299e98fa91aabf8d5e51024bde3a4e12415ff848ac489c79cf18008f46e9';
const VECTOR_EMPTY_MESSAGE = [
  'pichu-device-capabilities-v1',
  '665000000000000000000011',
  '665000000000000000000022',
  '665000000000000000000044',
  '665000000000000000000066',
  '665000000000000000000033',
  VECTOR_FINGERPRINT,
  '665000000000000000000099',
  'ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8',
  '2',
  '1',
  '1.0.1',
  '0',
].join('\n');
const VECTOR_EMPTY_MESSAGE_SHA256 =
  '80932d04090ac2ee3a81d701c47a2991f33d5c04f0402efd88a4180fa9b64aa4';

const sunroof = {
  capabilityKey: 'sunroof.main',
  kind: 'SUNROOF' as const,
  capabilityVersion: 1,
  supportedConfigSchemaVersions: [1],
  supportedActions: ['CLOSE' as const, 'OPEN' as const, 'STOP' as const],
};

const vectorFields: DeviceCapabilityAttestationMessageFields = {
  deviceId: '665000000000000000000011',
  vehicleId: '665000000000000000000022',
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
    capabilities: [sunroof],
  },
};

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

test('pichu-device-capabilities-v1 reproducible vector: canonical message, public key, fingerprint and deterministic Ed25519 signature', () => {
  const privateKey = vectorPrivateKey();
  const publicKey = createPublicKey(privateKey).export({ type: 'spki', format: 'pem' }).toString();
  assert.equal(publicKey, VECTOR_PUBLIC_KEY);
  assert.equal(parseDevicePublicKey(publicKey.trim()).fingerprint, VECTOR_FINGERPRINT);
  const spki = createPublicKey(privateKey).export({ type: 'spki', format: 'der' });
  assert.equal(spki.subarray(12).toString('hex'), VECTOR_RAW_PUBLIC_KEY_HEX);
  assert.equal(`sha256:${createHash('sha256').update(spki).digest('hex')}`, VECTOR_FINGERPRINT);

  const message = buildDeviceCapabilityAttestationMessage(vectorFields);
  assert.equal(message.toString('utf8'), VECTOR_MESSAGE);
  assert.equal(message.length, 347);
  assert.equal(createHash('sha256').update(message).digest('hex'), VECTOR_MESSAGE_SHA256);
  assert.equal(message.includes(0x0d), false, 'no CR characters');
  assert.equal(message.at(-1) === 0x0a, false, 'no trailing LF');
  assert.equal(sign(null, message, privateKey).toString('base64url'), VECTOR_SIGNATURE);
  assert.equal(verifyDeviceSignature(publicKey.trim(), message, VECTOR_SIGNATURE), true);

  const withdrawal = buildDeviceCapabilityAttestationMessage({
    ...vectorFields,
    challengeId: '665000000000000000000099',
    manifest: {
      manifestSequence: 2,
      protocolVersion: 1,
      firmwareVersion: '1.0.1',
      capabilities: [],
    },
  });
  assert.equal(withdrawal.toString('utf8'), VECTOR_EMPTY_MESSAGE);
  assert.equal(withdrawal.length, 306);
  assert.equal(createHash('sha256').update(withdrawal).digest('hex'), VECTOR_EMPTY_MESSAGE_SHA256);
  assert.equal(sign(null, withdrawal, privateKey).toString('base64url'), VECTOR_EMPTY_SIGNATURE);
  assert.equal(verifyDeviceSignature(publicKey.trim(), withdrawal, VECTOR_EMPTY_SIGNATURE), true);
});

test('altering any signed field invalidates the vector signature', () => {
  const publicKey = VECTOR_PUBLIC_KEY.trim();
  const other = '665000000000000000000aaa';
  const tampered: Array<[string, DeviceCapabilityAttestationMessageFields]> = [
    ['deviceId', { ...vectorFields, deviceId: other }],
    ['vehicleId', { ...vectorFields, vehicleId: other }],
    ['actorUserId', { ...vectorFields, actorUserId: other }],
    ['actorMembershipId', { ...vectorFields, actorMembershipId: other }],
    ['credentialId', { ...vectorFields, credentialId: other }],
    [
      'credentialFingerprint',
      { ...vectorFields, credentialFingerprint: `sha256:${'b'.repeat(64)}` },
    ],
    ['challengeId', { ...vectorFields, challengeId: other }],
    ['challenge', { ...vectorFields, challenge: `${'A'.repeat(42)}A` }],
    [
      'manifestSequence',
      { ...vectorFields, manifest: { ...vectorFields.manifest, manifestSequence: 2 } },
    ],
    [
      'protocolVersion',
      { ...vectorFields, manifest: { ...vectorFields.manifest, protocolVersion: 2 } },
    ],
    [
      'firmwareVersion',
      { ...vectorFields, manifest: { ...vectorFields.manifest, firmwareVersion: '1.0.1' } },
    ],
    [
      'capabilityKey',
      {
        ...vectorFields,
        manifest: {
          ...vectorFields.manifest,
          capabilities: [{ ...sunroof, capabilityKey: 'sunroof.rear' }],
        },
      },
    ],
    [
      'capabilityVersion',
      {
        ...vectorFields,
        manifest: {
          ...vectorFields.manifest,
          capabilities: [{ ...sunroof, capabilityVersion: 2 }],
        },
      },
    ],
    [
      'supportedConfigSchemaVersions',
      {
        ...vectorFields,
        manifest: {
          ...vectorFields.manifest,
          capabilities: [{ ...sunroof, supportedConfigSchemaVersions: [1, 2] }],
        },
      },
    ],
    [
      'supportedActions (dropped STOP)',
      {
        ...vectorFields,
        manifest: {
          ...vectorFields.manifest,
          capabilities: [{ ...sunroof, supportedActions: ['CLOSE', 'OPEN'] }],
        },
      },
    ],
    [
      'capabilities (withdrawn)',
      { ...vectorFields, manifest: { ...vectorFields.manifest, capabilities: [] } },
    ],
  ];
  for (const [label, fields] of tampered) {
    const message = buildDeviceCapabilityAttestationMessage(fields);
    assert.equal(verifyDeviceSignature(publicKey, message, VECTOR_SIGNATURE), false, label);
  }

  const message = buildDeviceCapabilityAttestationMessage(vectorFields);
  const flipped = `${VECTOR_SIGNATURE.slice(0, 10)}${VECTOR_SIGNATURE[10] === 'A' ? 'B' : 'A'}${VECTOR_SIGNATURE.slice(11)}`;
  assert.equal(verifyDeviceSignature(publicKey, message, flipped), false, 'altered signature');
  assert.equal(verifyDeviceSignature(publicKey, message, `${VECTOR_SIGNATURE}=`), false, 'padded');
  assert.equal(
    verifyDeviceSignature(publicKey, message, VECTOR_SIGNATURE.slice(1)),
    false,
    'short',
  );
});

test('canonical manifest encoding rejects non-canonical, duplicated, unknown, inferred or out-of-bounds content', () => {
  const base = vectorFields.manifest;
  const many = Array.from({ length: 17 }, (_, index) => ({
    ...sunroof,
    capabilityKey: `sunroof.k${String(index).padStart(2, '0')}`,
  }));
  const rejected: Array<[string, unknown]> = [
    [
      'actions out of ASCII order',
      { ...base, capabilities: [{ ...sunroof, supportedActions: ['OPEN', 'CLOSE', 'STOP'] }] },
    ],
    [
      'duplicate action',
      { ...base, capabilities: [{ ...sunroof, supportedActions: ['OPEN', 'OPEN'] }] },
    ],
    [
      'unknown action',
      { ...base, capabilities: [{ ...sunroof, supportedActions: ['CLOSE', 'TILT'] }] },
    ],
    [
      'no actions (nothing inferred)',
      { ...base, capabilities: [{ ...sunroof, supportedActions: [] }] },
    ],
    ['unknown kind', { ...base, capabilities: [{ ...sunroof, kind: 'WINDOW' }] }],
    [
      'schema versions unordered',
      { ...base, capabilities: [{ ...sunroof, supportedConfigSchemaVersions: [2, 1] }] },
    ],
    [
      'schema versions duplicated',
      { ...base, capabilities: [{ ...sunroof, supportedConfigSchemaVersions: [1, 1] }] },
    ],
    [
      'no schema versions',
      { ...base, capabilities: [{ ...sunroof, supportedConfigSchemaVersions: [] }] },
    ],
    [
      'schema version 0',
      { ...base, capabilities: [{ ...sunroof, supportedConfigSchemaVersions: [0] }] },
    ],
    [
      'capability version 65536',
      { ...base, capabilities: [{ ...sunroof, capabilityVersion: 65536 }] },
    ],
    [
      'capability keys unordered',
      {
        ...base,
        capabilities: [
          { ...sunroof, capabilityKey: 'sunroof.z' },
          { ...sunroof, capabilityKey: 'sunroof.a' },
        ],
      },
    ],
    ['capability keys duplicated', { ...base, capabilities: [sunroof, sunroof] }],
    ['more than 16 capabilities', { ...base, capabilities: many }],
    ['key with separator', { ...base, capabilities: [{ ...sunroof, capabilityKey: 'sun|roof' }] }],
    ['uppercase key', { ...base, capabilities: [{ ...sunroof, capabilityKey: 'Sunroof' }] }],
    ['firmware with LF', { ...base, firmwareVersion: '1.0\n0' }],
    ['firmware with pipe', { ...base, firmwareVersion: '1|0' }],
    ['sequence 0', { ...base, manifestSequence: 0 }],
    ['fractional sequence', { ...base, manifestSequence: 1.5 }],
    ['unsafe sequence', { ...base, manifestSequence: Number.MAX_SAFE_INTEGER + 1 }],
    ['string sequence', { ...base, manifestSequence: '1' }],
    ['protocol 0', { ...base, protocolVersion: 0 }],
    ['missing capabilities', { manifestSequence: 1, protocolVersion: 1, firmwareVersion: '1.0.0' }],
    ['extra manifest field', { ...base, verified: true }],
    ['extra capability field', { ...base, capabilities: [{ ...sunroof, enabled: true }] }],
  ];
  for (const [label, manifest] of rejected) {
    assert.throws(
      () => buildDeviceCapabilityManifestLines(manifest),
      DeviceCapabilityManifestError,
      label,
    );
  }

  const boundary: DeviceCapabilityManifest = {
    manifestSequence: Number.MAX_SAFE_INTEGER,
    protocolVersion: 65535,
    firmwareVersion: 'v'.repeat(64),
    capabilities: Array.from({ length: 16 }, (_, index) => ({
      ...sunroof,
      capabilityKey: `s${'x'.repeat(61)}${String(index).padStart(2, '0')}`,
      capabilityVersion: 65535,
      supportedConfigSchemaVersions: Array.from({ length: 16 }, (__, v) => 65520 + v),
    })),
  };
  const message = buildDeviceCapabilityAttestationMessage({ ...vectorFields, manifest: boundary });
  assert.ok(message.length <= 8192, 'maximum manifest fits the canonical size bound');

  assert.throws(() =>
    buildDeviceCapabilityAttestationMessage({ ...vectorFields, challenge: 'short' }),
  );
  assert.throws(() =>
    buildDeviceCapabilityAttestationMessage({ ...vectorFields, credentialFingerprint: 'sha256:x' }),
  );
});

test('capability models: exact indexes, TTL only on challenges, partial unique CURRENT and hidden challenge hash', () => {
  const describe = (indexes: ReturnType<typeof DeviceCapabilityManifestModel.schema.indexes>) =>
    indexes.map(([key, options]) => ({
      name: options.name,
      key,
      unique: options.unique === true,
      ttl: options.expireAfterSeconds,
      partial: options.partialFilterExpression,
    }));
  assert.deepEqual(describe(DeviceCapabilityChallengeModel.schema.indexes()), [
    {
      name: 'capability_challenge_hash_unique',
      key: { challengeHash: 1 },
      unique: true,
      ttl: undefined,
      partial: undefined,
    },
    {
      name: 'capability_challenge_device_idx',
      key: { deviceId: 1 },
      unique: false,
      ttl: undefined,
      partial: undefined,
    },
    {
      name: 'capability_challenge_expires_ttl',
      key: { expiresAt: 1 },
      unique: false,
      ttl: 0,
      partial: undefined,
    },
  ]);
  assert.deepEqual(describe(DeviceCapabilityManifestModel.schema.indexes()), [
    {
      name: 'capability_manifest_current_device_unique',
      key: { deviceId: 1 },
      unique: true,
      ttl: undefined,
      partial: { status: 'CURRENT' },
    },
    {
      name: 'capability_manifest_device_sequence_unique',
      key: { deviceId: 1, manifestSequence: 1 },
      unique: true,
      ttl: undefined,
      partial: undefined,
    },
    {
      name: 'capability_manifest_challenge_unique',
      key: { challengeId: 1 },
      unique: true,
      ttl: undefined,
      partial: undefined,
    },
  ]);
  assert.equal(DeviceCapabilityChallengeModel.schema.path('challengeHash').options.select, false);
  for (const path of [
    'deviceId',
    'vehicleId',
    'credentialId',
    'credentialFingerprint',
    'challengeId',
    'manifestSequence',
    'protocolVersion',
    'firmwareVersion',
    'capabilities',
    'signedMessageHash',
    'verifiedAt',
    'expiresAt',
  ]) {
    assert.equal(DeviceCapabilityManifestModel.schema.path(path).options.immutable, true, path);
  }
  for (const forbidden of ['signature', 'challenge', 'challengeHash', 'privateKey', 'publicKey']) {
    assert.equal(DeviceCapabilityManifestModel.schema.path(forbidden), undefined, forbidden);
  }
});

test('capability manifest write guard rejects history-destroying or content-mutating ODM writes before MongoDB', async () => {
  const isGuardError = (error: unknown) =>
    error instanceof Error && error.name === 'DeviceCapabilityManifestWriteProtectionError';
  const filter = { _id: new Types.ObjectId() };
  const base = {
    deviceId: new Types.ObjectId(),
    vehicleId: new Types.ObjectId(),
    credentialId: new Types.ObjectId(),
    credentialFingerprint: VECTOR_FINGERPRINT,
    challengeId: new Types.ObjectId(),
    actorUserId: new Types.ObjectId(),
    actorMembershipId: new Types.ObjectId(),
    manifestSequence: 1,
    protocolVersion: 1,
    firmwareVersion: '1.0.0',
    capabilities: [sunroof],
    signedMessageHash: `sha256:${'c'.repeat(64)}`,
    verifiedAt: new Date('2026-11-30T10:00:00.000Z'),
    expiresAt: new Date('2026-12-30T10:00:00.000Z'),
    status: 'CURRENT' as const,
  };
  const rejected: Array<[string, () => Promise<unknown>]> = [
    [
      'rewrite capabilities',
      () => DeviceCapabilityManifestModel.updateOne(filter, { $set: { capabilities: [] } }).exec(),
    ],
    [
      'reactivate',
      () => DeviceCapabilityManifestModel.updateOne(filter, { $set: { status: 'CURRENT' } }).exec(),
    ],
    [
      'supersede many',
      () =>
        DeviceCapabilityManifestModel.updateMany(filter, {
          $set: {
            status: 'SUPERSEDED',
            supersededAt: new Date(),
            supersededByManifestId: new Types.ObjectId(),
          },
        }).exec(),
    ],
    [
      'supersede smuggling sequence',
      () =>
        DeviceCapabilityManifestModel.updateOne(filter, {
          $set: {
            status: 'SUPERSEDED',
            supersededAt: new Date(),
            supersededByManifestId: new Types.ObjectId(),
            manifestSequence: 9,
          },
        }).exec(),
    ],
    [
      'invalidate with unknown reason',
      () =>
        DeviceCapabilityManifestModel.updateMany(filter, {
          $set: { status: 'INVALIDATED', invalidatedAt: new Date(), invalidationReason: 'EXPIRED' },
        }).exec(),
    ],
    [
      'unset audit',
      () =>
        DeviceCapabilityManifestModel.updateOne(filter, { $unset: { invalidatedAt: 1 } }).exec(),
    ],
    [
      'pipeline',
      () =>
        DeviceCapabilityManifestModel.updateOne(filter, [{ $set: { status: 'SUPERSEDED' } }], {
          updatePipeline: true,
        }).exec(),
    ],
    [
      'upsert',
      () =>
        DeviceCapabilityManifestModel.updateOne(
          filter,
          { $currentDate: { updatedAt: true } },
          { upsert: true },
        ).exec(),
    ],
    [
      'overwriteImmutable',
      () =>
        DeviceCapabilityManifestModel.updateOne(
          filter,
          { $currentDate: { updatedAt: true } },
          { overwriteImmutable: true },
        ).exec(),
    ],
    ['replaceOne', () => DeviceCapabilityManifestModel.replaceOne(filter, base).exec()],
    ['bulkWrite', () => DeviceCapabilityManifestModel.bulkWrite([{ deleteOne: { filter } }])],
    ['insertMany', () => DeviceCapabilityManifestModel.insertMany([base])],
    ['deleteOne', () => DeviceCapabilityManifestModel.deleteOne(filter).exec()],
    ['deleteMany', () => DeviceCapabilityManifestModel.deleteMany({}).exec()],
    ['findOneAndDelete', () => DeviceCapabilityManifestModel.findOneAndDelete(filter).exec()],
    [
      'document deleteOne',
      () => DeviceCapabilityManifestModel.hydrate({ _id: filter._id, ...base }).deleteOne(),
    ],
    [
      'existing save',
      () => {
        const hydrated = DeviceCapabilityManifestModel.hydrate({ _id: filter._id, ...base });
        hydrated.set('status', 'SUPERSEDED');
        return hydrated.save({ validateBeforeSave: false });
      },
    ],
  ];
  for (const [label, fields] of [
    ['inserted SUPERSEDED', { status: 'SUPERSEDED' }],
    ['inserted with invalidation reason', { invalidationReason: 'DEVICE_REVOKED' }],
    [
      'non-canonical capabilities',
      { capabilities: [{ ...sunroof, supportedActions: ['STOP', 'OPEN'] }] },
    ],
    ['expiresAt not after verifiedAt', { expiresAt: new Date('2026-11-30T10:00:00.000Z') }],
    ['bad signed message hash', { signedMessageHash: 'sha256:x' }],
  ] as Array<[string, Record<string, unknown>]>) {
    rejected.push([
      `unvalidated insert: ${label}`,
      () =>
        new DeviceCapabilityManifestModel({ ...base, ...fields }).save({
          validateBeforeSave: false,
        }),
    ]);
  }
  for (const [label, run] of rejected) {
    await assert.rejects(run, isGuardError, label);
  }
});

test('capability idempotency requestHash binds context and canonical manifest without persisting secrets', () => {
  const input = {
    operationId: 'deviceCapabilityManifestConfirm' as const,
    vehicleId: vectorFields.vehicleId,
    deviceId: vectorFields.deviceId,
    actorUserId: vectorFields.actorUserId,
    actorMembershipId: vectorFields.actorMembershipId,
    challengeId: vectorFields.challengeId,
    challenge: vectorFields.challenge,
    manifestLines: buildDeviceCapabilityManifestLines(vectorFields.manifest),
    signature: VECTOR_SIGNATURE,
  };
  const hash = computeCanonicalIdempotencyRequestHash(input);
  assert.match(hash, /^sha256:[0-9a-f]{64}$/);
  assert.equal(hash.includes(VECTOR_SIGNATURE), false);
  assert.equal(computeCanonicalIdempotencyRequestHash({ ...input }), hash);
  for (const [label, changed] of [
    ['membership', { ...input, actorMembershipId: '665000000000000000000aaa' }],
    ['vehicle', { ...input, vehicleId: '665000000000000000000aaa' }],
    ['challenge', { ...input, challenge: `${'A'.repeat(42)}A` }],
    ['signature', { ...input, signature: VECTOR_EMPTY_SIGNATURE }],
    [
      'manifest',
      {
        ...input,
        manifestLines: buildDeviceCapabilityManifestLines({
          ...vectorFields.manifest,
          capabilities: [],
        }),
      },
    ],
  ] as const) {
    assert.notEqual(computeCanonicalIdempotencyRequestHash(changed), hash, label);
  }
});
