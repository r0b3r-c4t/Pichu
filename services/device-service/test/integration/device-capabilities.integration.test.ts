import assert from 'node:assert/strict';
import { generateKeyPairSync, sign, type KeyObject } from 'node:crypto';
import { after, before, beforeEach, test } from 'node:test';
import mongoose, { Types } from 'mongoose';
import { generateNonce, signRequest, type KeyEntry } from '@pichu/internal-auth';
import type {
  DeviceCapabilityChallenge,
  DeviceCapabilityManifest,
  InternalUnsignedHeadersV2,
} from '@pichu/contracts';
import { createNonceIndexes } from '@pichu/internal-auth-adapters/mongodb';
import type { InternalPrincipal } from '@pichu/internal-auth-adapters/types';
import { startAuthenticatedMongo } from '../../../../scripts/helpers/authenticated-mongo.js';
import { createApp } from '../../src/app.js';
import {
  assertDeviceDatabaseReady,
  DEVICE_CAPABILITIES_MIGRATION_ID,
  DEVICE_FOUNDATION_MIGRATION_ID,
  DEVICE_MIGRATION_COLLECTION,
  ensureDevelopmentDatabaseSchema,
  findCriticalDeviceIndexIssues,
} from '../../src/database/bootstrap.js';
import { closeDatabase, connectDatabase } from '../../src/database/connection.js';
import {
  applyDeviceCapabilitiesMigration,
  DeviceCapabilitiesMigrationBlockedError,
  inspectDeviceCapabilitiesMigrationPostflight,
  inspectDeviceCapabilitiesMigrationPreflight,
  recordDeviceMigrationIfNothingToMigrate,
} from '../../src/database/migration.js';
import { DeviceCapabilityChallengeModel } from '../../src/models/device-capability-challenge.model.js';
import { DeviceCapabilityManifestModel } from '../../src/models/device-capability-manifest.model.js';
import { DeviceIdempotencyRecordModel } from '../../src/models/device-idempotency.model.js';
import { DeviceLinkChallengeModel } from '../../src/models/device-link-challenge.model.js';
import { DeviceRotationChallengeModel } from '../../src/models/device-rotation-challenge.model.js';
import {
  buildDeviceCapabilityAttestationMessage,
  buildDeviceCredentialRotationProofMessage,
  buildDeviceLinkProofMessage,
  parseDevicePublicKey,
} from '../../src/security/device-public-key.js';
import {
  confirmDeviceCapabilityManifest,
  createDeviceCapabilityChallenge,
  getDeviceCapabilities,
  getDeviceCapabilitiesBatch,
} from '../../src/services/device-capability.service.js';
import {
  completeDeviceCredentialRotation,
  createDeviceCredentialRotationChallenge,
} from '../../src/services/device-credential-rotation.service.js';
import { DeviceServiceError } from '../../src/services/device-errors.js';
import {
  completeDeviceLink,
  createDeviceChallenge,
} from '../../src/services/device-link.service.js';
import { registerDevice } from '../../src/services/device-registration.service.js';
import {
  compromiseDeviceWithIdempotency,
  revocationActorFromInternalPrincipal,
  revokeDevice,
  revokeDeviceCredential,
} from '../../src/services/device-revocation.service.js';
import { deviceKey, setupDeviceTestAuth, TestNonceStore, vehicleKey } from '../v2-fixture.js';

let mongoCluster: Awaited<ReturnType<typeof startAuthenticatedMongo>> | undefined;

function db() {
  const current = mongoose.connection.db;
  assert.ok(current, 'Device database must be connected');
  return current;
}

before(async () => {
  for (let attempt = 0; attempt < 2; attempt += 1) {
    try {
      mongoCluster = await startAuthenticatedMongo();
      break;
    } catch (error) {
      if (attempt === 1) throw error;
    }
  }
  assert.ok(mongoCluster);
  await connectDatabase(mongoCluster.uri('device'));
  assert.equal(db().databaseName, 'device_db');
  await ensureDevelopmentDatabaseSchema(() => undefined);
  await createNonceIndexes(db());
});

after(async () => {
  await closeDatabase().catch(() => undefined);
  await mongoCluster?.cleanup().catch(() => undefined);
});

beforeEach(async () => {
  // Raw driver cleanup on the isolated test replica set: the ODM guards reject deleteMany.
  for (const name of [
    'devices',
    'device_credentials',
    'device_revocations',
    DeviceLinkChallengeModel.collection.name,
    DeviceRotationChallengeModel.collection.name,
    DeviceIdempotencyRecordModel.collection.name,
    DeviceCapabilityChallengeModel.collection.name,
    DeviceCapabilityManifestModel.collection.name,
    DEVICE_MIGRATION_COLLECTION,
  ]) {
    await db().collection(name).deleteMany({});
  }
});

function keyPair(): { pem: string; privateKey: KeyObject } {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  return { pem: publicKey.export({ type: 'spki', format: 'pem' }).toString().trim(), privateKey };
}

let identifierSequence = 0;
async function linkedDevice(vehicleId = String(new Types.ObjectId())) {
  const key = keyPair();
  const input = {
    identifier: `esp32-cap-${(identifierSequence += 1)}`,
    publicKey: key.pem,
    vehicleId,
    requestedByUserId: String(new Types.ObjectId()),
    requestedByMembershipId: String(new Types.ObjectId()),
  };
  const registered = await registerDevice(input);
  const challenge = await createDeviceChallenge({
    deviceId: registered.deviceId,
    vehicleId,
    requestedByUserId: input.requestedByUserId,
    requestedByMembershipId: input.requestedByMembershipId,
  });
  assert.equal(challenge.ok, true);
  if (!challenge.ok) throw new Error('unreachable');
  const linked = await completeDeviceLink({
    deviceId: String(registered.deviceId),
    vehicleId,
    challengeId: challenge.challengeId,
    challenge: challenge.challenge,
    signature: sign(null, buildDeviceLinkProofMessage(challenge.data), key.privateKey).toString(
      'base64url',
    ),
    actorUserId: input.requestedByUserId,
    actorMembershipId: input.requestedByMembershipId,
  });
  assert.equal(linked.linked, true);
  return {
    deviceId: String(registered.deviceId),
    vehicleId,
    userId: input.requestedByUserId,
    membershipId: input.requestedByMembershipId,
    credentialId: String(registered.credentialId),
    key,
  };
}
type Linked = Awaited<ReturnType<typeof linkedDevice>>;

const sunroof = {
  capabilityKey: 'sunroof.main',
  kind: 'SUNROOF' as const,
  capabilityVersion: 1,
  supportedConfigSchemaVersions: [1],
  supportedActions: ['CLOSE' as const, 'OPEN' as const, 'STOP' as const],
};

function manifestAt(
  manifestSequence: number,
  capabilities: DeviceCapabilityManifest['capabilities'] = [sunroof],
): DeviceCapabilityManifest {
  return { manifestSequence, protocolVersion: 1, firmwareVersion: '1.0.0', capabilities };
}

let reqSeq = 0;
function idempotentPrincipal(idempotencyKey: string): InternalPrincipal {
  return Object.freeze({
    environment: 'test',
    sender: 'vehicle-service',
    audience: 'device-service',
    keyId: 'k',
    operationId: 'deviceCapabilityManifestConfirm',
    requestId: `req-cap-${(reqSeq += 1)}`,
    nonce: `nonce-cap-${reqSeq}`,
    timestamp: Date.now(),
    deadline: Date.now() + 5_000,
    idempotencyKey,
  });
}

async function issue(
  device: Linked,
  overrides: Partial<Parameters<typeof createDeviceCapabilityChallenge>[0]> = {},
  options: Parameters<typeof createDeviceCapabilityChallenge>[1] = {},
) {
  return createDeviceCapabilityChallenge(
    {
      deviceId: device.deviceId,
      vehicleId: device.vehicleId,
      actorUserId: device.userId,
      actorMembershipId: device.membershipId,
      expectedCredentialId: device.credentialId,
      ...overrides,
    },
    options,
  );
}

function signManifest(
  privateKey: KeyObject,
  challenge: DeviceCapabilityChallenge,
  manifest: DeviceCapabilityManifest,
): string {
  return sign(
    null,
    buildDeviceCapabilityAttestationMessage({
      deviceId: challenge.deviceId,
      vehicleId: challenge.vehicleId,
      actorUserId: challenge.actorUserId,
      actorMembershipId: challenge.actorMembershipId,
      credentialId: challenge.credentialId,
      credentialFingerprint: challenge.credentialFingerprint,
      challengeId: challenge.challengeId,
      challenge: challenge.challenge,
      manifest,
    }),
    privateKey,
  ).toString('base64url');
}

function confirm(
  device: Linked,
  challenge: DeviceCapabilityChallenge,
  manifest: unknown,
  signature: string,
  idempotencyKey: string,
  options: Parameters<typeof confirmDeviceCapabilityManifest>[1] = {},
  overrides: Partial<Parameters<typeof confirmDeviceCapabilityManifest>[0]> = {},
) {
  return confirmDeviceCapabilityManifest(
    {
      principal: idempotentPrincipal(idempotencyKey),
      deviceId: device.deviceId,
      vehicleId: device.vehicleId,
      actorUserId: device.userId,
      actorMembershipId: device.membershipId,
      challengeId: challenge.challengeId,
      challenge: challenge.challenge,
      manifest,
      signature,
      ...overrides,
    },
    options,
  );
}

async function attest(device: Linked, idempotencyKey: string, capabilities = [sunroof]) {
  const challenge = await issue(device);
  const manifest = manifestAt(challenge.manifestSequence, capabilities);
  const signature = signManifest(device.key.privateKey, challenge, manifest);
  const result = await confirm(device, challenge, manifest, signature, idempotencyKey);
  return { ...result, challenge, manifest, signature };
}

async function rejectsWithCode(promise: Promise<unknown>, code: DeviceServiceError['code']) {
  await assert.rejects(
    promise,
    (error: unknown) => error instanceof DeviceServiceError && error.code === code,
    code,
  );
}

async function rotate(device: Linked, idempotencyKey: string): Promise<Linked> {
  return (await prepareRotation(device, idempotencyKey))();
}

async function prepareRotation(
  device: Linked,
  idempotencyKey: string,
): Promise<() => Promise<Linked>> {
  const newKey = keyPair();
  const challenge = await createDeviceCredentialRotationChallenge({
    deviceId: device.deviceId,
    vehicleId: device.vehicleId,
    actorUserId: device.userId,
    actorMembershipId: device.membershipId,
    expectedPreviousCredentialId: device.credentialId,
    newPublicKey: newKey.pem,
  });
  const shared = {
    deviceId: device.deviceId,
    vehicleId: device.vehicleId,
    actorUserId: device.userId,
    actorMembershipId: device.membershipId,
    previousCredentialId: device.credentialId,
    previousFingerprint: parseDevicePublicKey(device.key.pem).fingerprint,
    newFingerprint: parseDevicePublicKey(newKey.pem).fingerprint,
    challengeId: challenge.challengeId,
    challenge: challenge.challenge,
  };
  const input = {
    principal: { ...idempotentPrincipal(idempotencyKey), operationId: 'deviceCredentialRotate' },
    deviceId: device.deviceId,
    vehicleId: device.vehicleId,
    actorUserId: device.userId,
    actorMembershipId: device.membershipId,
    challengeId: challenge.challengeId,
    challenge: challenge.challenge,
    newPublicKey: newKey.pem,
    previousSignature: sign(
      null,
      buildDeviceCredentialRotationProofMessage({
        ...shared,
        proofRole: 'continuity-previous-credential',
      }),
      device.key.privateKey,
    ).toString('base64url'),
    newSignature: sign(
      null,
      buildDeviceCredentialRotationProofMessage({
        ...shared,
        proofRole: 'possession-new-credential',
      }),
      newKey.privateKey,
    ).toString('base64url'),
  };
  return async () => {
    const rotated = await completeDeviceCredentialRotation(input);
    return { ...device, credentialId: rotated.receipt.newCredentialId, key: newKey };
  };
}

async function evidence(device: Linked, now?: Date) {
  const record = await getDeviceCapabilities(
    { vehicleId: device.vehicleId, deviceId: device.deviceId },
    now ? { now } : {},
  );
  assert.ok(record);
  return record;
}

function userActor(userId: string) {
  return revocationActorFromInternalPrincipal(
    Object.freeze({
      environment: 'test',
      sender: 'vehicle-service',
      audience: 'device-service',
      keyId: 'k',
      operationId: 'deviceRevoke',
      requestId: 'req-actor',
      nonce: 'n',
      timestamp: Date.now(),
      deadline: Date.now() + 5_000,
    }),
    userId,
  );
}

test('MongoDB 8: attestation, replay, substitution under the partial unique CURRENT index, withdrawal and never-reused sequences', async () => {
  const build = await db().admin().command({ buildInfo: 1 });
  assert.match(String(build.version), /^8\./, 'Integration suite must run on MongoDB 8');

  const device = await linkedDevice();
  const before = await db()
    .collection('devices')
    .findOne({ _id: new Types.ObjectId(device.deviceId) });
  const initial = await evidence(device);
  assert.equal(initial.evidence.status, 'UNATTESTED');
  assert.equal(initial.evidence.operational, false);
  assert.equal(initial.evidence.manifest, null);

  const challenge = await issue(device);
  assert.equal(challenge.protocol, 'pichu-device-capabilities-v1');
  assert.equal(challenge.manifestSequence, 1);
  assert.equal(challenge.credentialId, device.credentialId);
  assert.equal(Date.parse(challenge.expiresAt) - Date.now() <= 5 * 60 * 1000, true);
  const rawChallenge = await db()
    .collection(DeviceCapabilityChallengeModel.collection.name)
    .findOne({ _id: new Types.ObjectId(challenge.challengeId) });
  assert.ok(rawChallenge);
  assert.equal(JSON.stringify(rawChallenge).includes(challenge.challenge), false, 'hash only');
  assert.match(String(rawChallenge.challengeHash), /^[0-9a-f]{64}$/);

  const manifest = manifestAt(1);
  const signature = signManifest(device.key.privateKey, challenge, manifest);
  const first = await confirm(device, challenge, manifest, signature, 'idem-cap-1');
  assert.equal(first.replayed, false);
  assert.equal(first.receipt.manifestSequence, 1);
  assert.equal(first.receipt.supersededManifestId, null);
  assert.equal(first.receipt.credentialId, device.credentialId);
  assert.equal(
    Date.parse(first.receipt.expiresAt) - Date.parse(first.receipt.verifiedAt),
    30 * 24 * 60 * 60 * 1000,
  );
  assert.equal(first.currentState.evidence.status, 'VERIFIED');
  assert.equal(first.currentState.evidence.operational, true);
  assert.deepEqual(first.currentState.evidence.manifest?.capabilities, [sunroof]);

  const rawManifest = await db()
    .collection(DeviceCapabilityManifestModel.collection.name)
    .findOne({ _id: new Types.ObjectId(first.receipt.manifestId) });
  assert.ok(rawManifest);
  const serialized = JSON.stringify(rawManifest);
  assert.equal(serialized.includes(signature), false, 'signature is never persisted');
  assert.equal(serialized.includes(challenge.challenge), false, 'challenge is never persisted');
  const after = await db()
    .collection('devices')
    .findOne({ _id: new Types.ObjectId(device.deviceId) });
  assert.deepEqual(after?.lastSeenAt ?? null, before?.lastSeenAt ?? null, 'lastSeenAt untouched');

  // Lost response after commit: an explicit retry with the same key replays the receipt
  const replay = await confirm(device, challenge, manifest, signature, 'idem-cap-1');
  assert.equal(replay.replayed, true);
  assert.deepEqual(replay.receipt, first.receipt);
  assert.equal(replay.currentState.evidence.status, 'VERIFIED');
  assert.equal(
    await DeviceCapabilityManifestModel.countDocuments({ deviceId: device.deviceId }),
    1,
  );

  // Same key with another payload conflicts; reusing the consumed challenge fails
  await rejectsWithCode(
    confirm(
      device,
      challenge,
      manifestAt(1, []),
      signManifest(device.key.privateKey, challenge, manifestAt(1, [])),
      'idem-cap-1',
    ),
    'IDEMPOTENCY_KEY_CONFLICT',
  );
  await rejectsWithCode(
    confirm(device, challenge, manifest, signature, 'idem-cap-reuse'),
    'INVALID_CHALLENGE',
  );

  // Substitution: CURRENT -> SUPERSEDED and a single new CURRENT, atomically
  const reduced = [{ ...sunroof, supportedActions: ['CLOSE' as const, 'STOP' as const] }];
  const second = await attest(device, 'idem-cap-2', reduced);
  assert.equal(second.receipt.manifestSequence, 2);
  assert.equal(second.receipt.supersededManifestId, first.receipt.manifestId);
  assert.deepEqual(second.currentState.evidence.manifest?.capabilities, reduced);
  const previous = await DeviceCapabilityManifestModel.findById(first.receipt.manifestId).lean();
  assert.equal(previous?.status, 'SUPERSEDED');
  assert.equal(String(previous?.supersededByManifestId), second.receipt.manifestId);
  assert.deepEqual(previous?.capabilities, [sunroof], 'historical content is immutable');

  // Historical replay of A after A -> B: A's receipt is unchanged, live evidence is B
  const replayA = await confirm(device, challenge, manifest, signature, 'idem-cap-1');
  assert.equal(replayA.replayed, true);
  assert.deepEqual(replayA.receipt, first.receipt);
  assert.equal(replayA.currentState.evidence.status, 'VERIFIED');
  assert.equal(replayA.currentState.evidence.manifest?.manifestId, second.receipt.manifestId);
  assert.deepEqual(replayA.currentState.evidence.manifest?.capabilities, reduced);
  assert.deepEqual(
    await DeviceCapabilityManifestModel.findById(first.receipt.manifestId).lean(),
    previous,
    'a replay never rewrites the superseded manifest',
  );

  // Withdrawal: an empty signed manifest is valid evidence of no capabilities
  const withdrawal = await attest(device, 'idem-cap-3', []);
  assert.equal(withdrawal.receipt.manifestSequence, 3);
  assert.equal(withdrawal.currentState.evidence.status, 'VERIFIED');
  assert.deepEqual(withdrawal.currentState.evidence.manifest?.capabilities, []);

  const history = await DeviceCapabilityManifestModel.find({ deviceId: device.deviceId })
    .sort({ manifestSequence: 1 })
    .lean();
  assert.deepEqual(
    history.map((doc) => [doc.manifestSequence, doc.status]),
    [
      [1, 'SUPERSEDED'],
      [2, 'SUPERSEDED'],
      [3, 'CURRENT'],
    ],
  );

  // The partial unique index rejects a second CURRENT even through the raw driver
  await assert.rejects(
    db()
      .collection(DeviceCapabilityManifestModel.collection.name)
      .insertOne({
        ...history[2],
        _id: new Types.ObjectId(),
        manifestSequence: 99,
        challengeId: new Types.ObjectId(),
      }),
    /E11000/,
  );
  await assert.rejects(
    db()
      .collection(DeviceCapabilityManifestModel.collection.name)
      .insertOne({
        ...history[0],
        _id: new Types.ObjectId(),
        status: 'SUPERSEDED',
        challengeId: new Types.ObjectId(),
      }),
    /E11000/,
    'sequence is unique per device across every status',
  );
});

test('rejects tampered, foreign, wrong-sequence, expired, reused or out-of-context proofs without consuming the challenge', async () => {
  const device = await linkedDevice();
  const other = await linkedDevice();

  await rejectsWithCode(
    issue(device, { expectedCredentialId: other.credentialId }),
    'CREDENTIAL_UNAVAILABLE',
  );
  await rejectsWithCode(issue(device, { vehicleId: other.vehicleId }), 'DEVICE_NOT_FOUND');

  const challenge = await issue(device);
  const manifest = manifestAt(1);
  const good = signManifest(device.key.privateKey, challenge, manifest);

  await rejectsWithCode(
    confirm(
      device,
      challenge,
      manifest,
      signManifest(other.key.privateKey, challenge, manifest),
      'k1',
    ),
    'INVALID_PROOF',
  );
  const tamperedAfterSigning = manifestAt(1, [{ ...sunroof, supportedActions: ['CLOSE', 'OPEN'] }]);
  await rejectsWithCode(
    confirm(device, challenge, tamperedAfterSigning, good, 'k2'),
    'INVALID_PROOF',
  );
  await rejectsWithCode(
    confirm(device, challenge, { ...manifest, firmwareVersion: '9.9.9' }, good, 'k3'),
    'INVALID_PROOF',
  );
  await rejectsWithCode(
    confirm(
      device,
      challenge,
      manifestAt(1, [{ ...sunroof, supportedActions: ['OPEN', 'OPEN'] as never }]),
      good,
      'k4',
    ),
    'INVALID_CAPABILITY_MANIFEST',
  );
  await rejectsWithCode(
    confirm(
      device,
      challenge,
      manifestAt(1, [{ ...sunroof, supportedActions: ['TILT'] as never }]),
      good,
      'k5',
    ),
    'INVALID_CAPABILITY_MANIFEST',
  );
  await rejectsWithCode(
    confirm(
      device,
      challenge,
      manifestAt(2),
      signManifest(device.key.privateKey, challenge, manifestAt(2)),
      'k6',
    ),
    'INVALID_MANIFEST_SEQUENCE',
  );
  await rejectsWithCode(
    confirm(device, challenge, manifest, good, 'k7', {}, { challenge: `${'A'.repeat(42)}A` }),
    'INVALID_CHALLENGE',
  );
  await rejectsWithCode(
    confirm(device, challenge, manifest, good, 'k8', {}, { actorUserId: other.userId }),
    'ACTOR_MISMATCH',
  );
  await rejectsWithCode(
    confirm(device, challenge, manifest, good, 'k9', {}, { actorMembershipId: other.membershipId }),
    'ACTOR_MISMATCH',
  );
  await rejectsWithCode(confirm(other, challenge, manifest, good, 'k10'), 'INVALID_CHALLENGE');
  await rejectsWithCode(
    confirm(device, challenge, manifest, good, 'k11', {}, { vehicleId: other.vehicleId }),
    'DEVICE_NOT_FOUND',
  );

  // Failed attempts rolled back completely: the challenge is still usable and nothing persisted
  assert.equal(await DeviceCapabilityManifestModel.countDocuments({}), 0);
  assert.equal(await DeviceIdempotencyRecordModel.countDocuments({}), 0);
  const accepted = await confirm(device, challenge, manifest, good, 'k-ok');
  assert.equal(accepted.receipt.manifestSequence, 1);

  // ESP32 reboot: a device that restarts its own counter cannot dictate the sequence
  const afterReboot = await issue(device);
  assert.equal(afterReboot.manifestSequence, 2);
  for (const [label, seq] of [
    ['restarted-repeated', 1],
    ['skipping-ahead', 3],
  ] as const) {
    await rejectsWithCode(
      confirm(
        device,
        afterReboot,
        manifestAt(seq),
        signManifest(device.key.privateKey, afterReboot, manifestAt(seq)),
        `seq-${label}`,
      ),
      'INVALID_MANIFEST_SEQUENCE',
    );
  }
  const accepted2 = await confirm(
    device,
    afterReboot,
    manifestAt(2),
    signManifest(device.key.privateKey, afterReboot, manifestAt(2)),
    'k-ok-2',
  );
  assert.equal(accepted2.receipt.manifestSequence, 2);

  // A newer challenge invalidates the previous pending one
  const older = await issue(device);
  const newer = await issue(device);
  assert.equal(older.manifestSequence, 3);
  assert.equal(newer.manifestSequence, 3);
  await rejectsWithCode(
    confirm(
      device,
      newer,
      manifestAt(1),
      signManifest(device.key.privateKey, newer, manifestAt(1)),
      'k-decreasing',
    ),
    'INVALID_MANIFEST_SEQUENCE',
  );
  await rejectsWithCode(
    confirm(
      device,
      older,
      manifestAt(3),
      signManifest(device.key.privateKey, older, manifestAt(3)),
      'k-older',
    ),
    'INVALID_CHALLENGE',
  );
  assert.equal(
    await DeviceCapabilityChallengeModel.countDocuments({
      deviceId: device.deviceId,
      usedAt: null,
    }),
    1,
  );

  // Expiry boundary, evaluated with the attempt clock
  const t0 = new Date(Date.now() + 60_000);
  const timed = await issue(device, {}, { now: t0 });
  const timedSig = signManifest(device.key.privateKey, timed, manifestAt(3));
  const expiresAt = new Date(timed.expiresAt);
  assert.equal(expiresAt.getTime() - t0.getTime(), 5 * 60 * 1000);
  await rejectsWithCode(
    confirm(device, timed, manifestAt(3), timedSig, 'k-exp', { now: expiresAt }),
    'INVALID_CHALLENGE',
  );
  const justInTime = await confirm(device, timed, manifestAt(3), timedSig, 'k-in-time', {
    now: new Date(expiresAt.getTime() - 1),
  });
  assert.equal(justInTime.receipt.manifestSequence, 3);
});

test('PENDING, revoked and compromised devices cannot obtain capability challenges', async () => {
  const key = keyPair();
  const pending = await registerDevice({
    identifier: `esp32-pending-${(identifierSequence += 1)}`,
    publicKey: key.pem,
    vehicleId: String(new Types.ObjectId()),
    requestedByUserId: String(new Types.ObjectId()),
    requestedByMembershipId: String(new Types.ObjectId()),
  });
  await rejectsWithCode(
    createDeviceCapabilityChallenge({
      deviceId: String(pending.deviceId),
      vehicleId: String(
        (await db().collection('devices').findOne({ _id: pending.deviceId }))?.vehicleId,
      ),
      actorUserId: String(new Types.ObjectId()),
      actorMembershipId: String(new Types.ObjectId()),
      expectedCredentialId: String(pending.credentialId),
    }),
    'DEVICE_NOT_ATTESTABLE',
  );

  const revoked = await linkedDevice();
  await revokeDevice({
    deviceId: revoked.deviceId,
    reason: 'LOST',
    actor: userActor(revoked.userId),
    requestId: 'r1',
  });
  await rejectsWithCode(issue(revoked), 'DEVICE_REVOKED');

  const compromised = await linkedDevice();
  await compromiseDeviceWithIdempotency({
    principal: { ...idempotentPrincipal('idem-comp-x'), operationId: 'deviceCompromise' },
    deviceId: compromised.deviceId,
    vehicleId: compromised.vehicleId,
    actorUserId: compromised.userId,
    actorMembershipId: compromised.membershipId,
  });
  await rejectsWithCode(issue(compromised), 'DEVICE_COMPROMISED');
});

test('invalidation on rotation, credential revocation, compromise and device revocation is transactional, terminal and never duplicated', async () => {
  // Rotation invalidates evidence and pending challenges; sequences continue under the new key
  const rotating = await linkedDevice();
  const signed = await attest(rotating, 'rot-1');
  const pendingBeforeRotation = await issue(rotating);
  const rotatedDevice = await rotate(rotating, 'idem-rotate');
  const afterRotation = await evidence(rotating);
  assert.equal(afterRotation.evidence.status, 'INVALIDATED');
  assert.equal(afterRotation.evidence.invalidationReason, 'CREDENTIAL_ROTATED');
  assert.equal(afterRotation.evidence.operational, false);
  assert.equal(afterRotation.evidence.manifest?.manifestId, signed.receipt.manifestId);
  await rejectsWithCode(
    confirm(
      rotating,
      pendingBeforeRotation,
      manifestAt(2),
      signManifest(rotating.key.privateKey, pendingBeforeRotation, manifestAt(2)),
      'rot-stale',
    ),
    'INVALID_CHALLENGE',
  );

  // A manifest signed by the retired credential never verifies against the new binding
  const afterRotationChallenge = await issue(rotatedDevice);
  assert.equal(afterRotationChallenge.credentialId, rotatedDevice.credentialId);
  await rejectsWithCode(
    confirm(
      rotatedDevice,
      afterRotationChallenge,
      manifestAt(2),
      signManifest(rotating.key.privateKey, afterRotationChallenge, manifestAt(2)),
      'rot-old-key',
    ),
    'INVALID_PROOF',
  );
  await rejectsWithCode(issue(rotating), 'CREDENTIAL_UNAVAILABLE');

  const reattested = await attest(rotatedDevice, 'rot-2');
  assert.equal(reattested.receipt.manifestSequence, 2, 'sequence never reused after invalidation');
  assert.equal(reattested.receipt.supersededManifestId, null);
  assert.equal(reattested.currentState.evidence.status, 'VERIFIED');

  // Revoking the historical (already rotated) credential never invalidates the current manifest
  const historical = await revokeDeviceCredential({
    deviceId: rotating.deviceId,
    credentialId: rotating.credentialId,
    reason: 'LOST',
    actor: userActor(rotating.userId),
    requestId: 'hist-revoke',
  });
  assert.equal(historical.created, false);
  const afterHistorical = await evidence(rotatedDevice);
  assert.equal(afterHistorical.evidence.status, 'VERIFIED');
  assert.equal(afterHistorical.evidence.manifest?.manifestId, reattested.receipt.manifestId);

  // Revoking the signing credential invalidates
  const credRevoked = await linkedDevice();
  await attest(credRevoked, 'cr-1');
  await revokeDeviceCredential({
    deviceId: credRevoked.deviceId,
    credentialId: credRevoked.credentialId,
    reason: 'LOST',
    actor: userActor(credRevoked.userId),
    requestId: 'cr-revoke',
  });
  const crEvidence = await evidence(credRevoked);
  assert.equal(crEvidence.evidence.status, 'INVALIDATED');
  assert.equal(crEvidence.evidence.invalidationReason, 'CREDENTIAL_REVOKED');
  assert.equal(crEvidence.deviceStatus, 'ACTIVE');
  assert.equal(crEvidence.credential.usable, false);
  await rejectsWithCode(issue(credRevoked), 'CREDENTIAL_UNAVAILABLE');

  // Compromise invalidates once; replays and a later revocation keep the first terminal audit
  const compromised = await linkedDevice();
  await attest(compromised, 'cp-1');
  const compromiseInput = {
    principal: { ...idempotentPrincipal('idem-cp'), operationId: 'deviceCompromise' },
    deviceId: compromised.deviceId,
    vehicleId: compromised.vehicleId,
    actorUserId: compromised.userId,
    actorMembershipId: compromised.membershipId,
  };
  await compromiseDeviceWithIdempotency(compromiseInput);
  const cpEvidence = await evidence(compromised);
  assert.equal(cpEvidence.evidence.status, 'INVALIDATED');
  assert.equal(cpEvidence.evidence.invalidationReason, 'DEVICE_COMPROMISED');
  await compromiseDeviceWithIdempotency({
    ...compromiseInput,
    principal: { ...compromiseInput.principal, nonce: 'n-replay' },
  });
  await revokeDevice({
    deviceId: compromised.deviceId,
    reason: 'LOST',
    actor: userActor(compromised.userId),
    requestId: 'cp-revoke',
  });
  const cpAfter = await evidence(compromised);
  assert.equal(cpAfter.evidence.invalidationReason, 'DEVICE_COMPROMISED');
  assert.equal(cpAfter.evidence.invalidatedAt, cpEvidence.evidence.invalidatedAt);
  assert.equal(cpAfter.deviceStatus, 'REVOKED');

  // Device revocation invalidates; an idempotent repeat does not rewrite the audit
  const revoked = await linkedDevice();
  const revokedAttestation = await attest(revoked, 'rv-1');
  await revokeDevice({
    deviceId: revoked.deviceId,
    reason: 'LOST',
    actor: userActor(revoked.userId),
    requestId: 'rv',
  });
  const rvEvidence = await evidence(revoked);
  assert.equal(rvEvidence.evidence.invalidationReason, 'DEVICE_REVOKED');
  await revokeDevice({
    deviceId: revoked.deviceId,
    reason: 'LOST',
    actor: userActor(revoked.userId),
    requestId: 'rv-2',
  });
  assert.equal((await evidence(revoked)).evidence.invalidatedAt, rvEvidence.evidence.invalidatedAt);
  assert.equal(
    await DeviceCapabilityManifestModel.countDocuments({
      deviceId: revoked.deviceId,
      status: 'INVALIDATED',
    }),
    1,
  );

  // A replayed attestation after invalidation returns the historical receipt with live evidence
  const revokedReplay = await confirm(
    revoked,
    revokedAttestation.challenge,
    revokedAttestation.manifest,
    revokedAttestation.signature,
    'rv-1',
  );
  assert.equal(revokedReplay.replayed, true);
  assert.deepEqual(revokedReplay.receipt, revokedAttestation.receipt);
  assert.equal(revokedReplay.currentState.evidence.status, 'INVALIDATED');
  assert.equal(revokedReplay.currentState.deviceStatus, 'REVOKED');
  await rejectsWithCode(
    confirm(
      revoked,
      revokedAttestation.challenge,
      manifestAt(1, []),
      revokedAttestation.signature,
      'rv-1',
    ),
    'IDEMPOTENCY_KEY_CONFLICT',
  );
});

test('logical expiry and unverifiable credentials are evaluated on every read', async () => {
  const device = await linkedDevice();
  const t0 = new Date(Date.now() + 1_000);
  const challenge = await issue(device, {}, { now: t0 });
  const manifest = manifestAt(1);
  const attested = await confirm(
    device,
    challenge,
    manifest,
    signManifest(device.key.privateKey, challenge, manifest),
    'exp-1',
    { now: t0 },
  );
  const expiresAt = new Date(attested.receipt.expiresAt);

  // Idempotency retention is logical: an expired record still present in MongoDB never replays
  const retentionEnd = t0.getTime() + 24 * 60 * 60 * 1000;
  const signature = signManifest(device.key.privateKey, challenge, manifest);
  const lateReplay = await confirm(device, challenge, manifest, signature, 'exp-1', {
    now: new Date(retentionEnd - 1),
  });
  assert.equal(lateReplay.replayed, true);
  assert.deepEqual(lateReplay.receipt, attested.receipt);
  await rejectsWithCode(
    confirm(device, challenge, manifest, signature, 'exp-1', { now: new Date(retentionEnd) }),
    'IDEMPOTENCY_KEY_CONFLICT',
  );
  assert.equal(await DeviceIdempotencyRecordModel.countDocuments({ idempotencyKey: 'exp-1' }), 1);
  assert.equal(
    await DeviceCapabilityManifestModel.countDocuments({ deviceId: device.deviceId }),
    1,
  );

  const justBefore = await evidence(device, new Date(expiresAt.getTime() - 1));
  assert.equal(justBefore.evidence.status, 'VERIFIED');
  const atExpiry = await evidence(device, expiresAt);
  assert.equal(atExpiry.evidence.status, 'EXPIRED');
  assert.equal(atExpiry.evidence.operational, false);
  // Device identity stays operational while capability evidence has lapsed
  assert.equal(atExpiry.deviceStatus, 'ACTIVE');
  assert.equal(atExpiry.deviceOperational, true);
  assert.equal(atExpiry.credential.usable, true);
  assert.equal('connectivity' in atExpiry || 'lastSeenAt' in atExpiry, false);
  assert.equal(
    (await DeviceCapabilityManifestModel.findById(attested.receipt.manifestId).lean())?.status,
    'CURRENT',
    'expiry is logical; no document is rewritten',
  );

  const renewed = await attest(device, 'exp-2');
  assert.equal(renewed.currentState.evidence.status, 'VERIFIED');
  assert.equal(renewed.receipt.manifestSequence, 2);

  // Physical connectivity is independent telemetry: a stale lastSeenAt changes neither state
  await db()
    .collection('devices')
    .updateOne(
      { _id: new Types.ObjectId(device.deviceId) },
      { $set: { lastSeenAt: new Date('2020-01-01T00:00:00.000Z') } },
    );
  const stale = await evidence(device);
  assert.equal(stale.evidence.status, 'VERIFIED');
  assert.equal(stale.deviceOperational, true);

  // Credential natural expiry: evidence becomes UNVERIFIABLE without being invalidated
  const credentialExpiry = new Date(Date.now() + 60 * 60 * 1000);
  await db()
    .collection('device_credentials')
    .updateOne(
      { _id: new Types.ObjectId(device.credentialId) },
      { $set: { expiresAt: credentialExpiry } },
    );
  const unverifiable = await evidence(device, new Date(credentialExpiry.getTime() + 1));
  assert.equal(unverifiable.evidence.status, 'UNVERIFIABLE');
  assert.equal(unverifiable.evidence.operational, false);
  assert.equal(unverifiable.credential.usable, false);
});

test('rollback, concurrent confirmation, concurrent lifecycle transitions and transactional clock refresh', async () => {
  // Rollback after superseding: previous CURRENT, challenge and idempotency state are untouched
  const device = await linkedDevice();
  const first = await attest(device, 'rb-1');
  const challenge = await issue(device);
  const manifest = manifestAt(2, []);
  const signature = signManifest(device.key.privateKey, challenge, manifest);
  await assert.rejects(
    confirm(device, challenge, manifest, signature, 'rb-2', {
      afterSupersededInTransaction: () => {
        throw new Error('simulated failure after supersede');
      },
    }),
    /simulated failure after supersede/,
  );
  assert.equal(
    (await DeviceCapabilityManifestModel.findById(first.receipt.manifestId).lean())?.status,
    'CURRENT',
  );
  assert.equal(
    await DeviceCapabilityManifestModel.countDocuments({ deviceId: device.deviceId }),
    1,
  );
  assert.equal(
    (await DeviceCapabilityChallengeModel.findById(challenge.challengeId).lean())?.usedAt,
    null,
  );
  assert.equal(await DeviceIdempotencyRecordModel.countDocuments({ idempotencyKey: 'rb-2' }), 0);
  const recovered = await confirm(device, challenge, manifest, signature, 'rb-2');
  assert.equal(recovered.receipt.supersededManifestId, first.receipt.manifestId);

  // Two different keys racing on the same challenge: exactly one manifest wins
  const raced = await issue(device);
  const racedManifest = manifestAt(3);
  const racedSig = signManifest(device.key.privateKey, raced, racedManifest);
  const outcomes = await Promise.allSettled([
    confirm(device, raced, racedManifest, racedSig, 'race-a'),
    confirm(device, raced, racedManifest, racedSig, 'race-b'),
  ]);
  assert.equal(outcomes.filter((o) => o.status === 'fulfilled').length, 1);
  const loser = outcomes.find((o) => o.status === 'rejected');
  assert.ok(loser && loser.status === 'rejected');
  assert.ok(loser.reason instanceof DeviceServiceError);
  assert.equal(
    await DeviceCapabilityManifestModel.countDocuments({
      deviceId: device.deviceId,
      status: 'CURRENT',
    }),
    1,
  );

  // Same key racing: a single manifest; the other attempt replays or fails closed
  const same = await issue(device);
  const sameManifest = manifestAt(4);
  const sameSig = signManifest(device.key.privateKey, same, sameManifest);
  const sameOutcomes = await Promise.allSettled([
    confirm(device, same, sameManifest, sameSig, 'race-same'),
    confirm(device, same, sameManifest, sameSig, 'race-same'),
  ]);
  const fulfilled = sameOutcomes.flatMap((o) => (o.status === 'fulfilled' ? [o.value] : []));
  assert.ok(fulfilled.length >= 1);
  assert.equal(fulfilled.filter((o) => !o.replayed).length, 1);
  assert.equal(new Set(fulfilled.map((o) => o.receipt.manifestId)).size, 1);
  assert.equal(
    await DeviceCapabilityManifestModel.countDocuments({
      manifestSequence: 4,
      deviceId: device.deviceId,
    }),
    1,
  );

  // Attestation racing compromise: never a CURRENT manifest on a compromised device
  for (let round = 0; round < 3; round += 1) {
    const target = await linkedDevice();
    const c = await issue(target);
    const m = manifestAt(1);
    const s = signManifest(target.key.privateKey, c, m);
    await Promise.allSettled([
      confirm(target, c, m, s, `race-comp-${round}`),
      compromiseDeviceWithIdempotency({
        principal: { ...idempotentPrincipal(`comp-${round}`), operationId: 'deviceCompromise' },
        deviceId: target.deviceId,
        vehicleId: target.vehicleId,
        actorUserId: target.userId,
        actorMembershipId: target.membershipId,
      }),
    ]);
    const live = await evidence(target);
    assert.equal(live.deviceStatus, 'COMPROMISED');
    assert.notEqual(live.evidence.status, 'VERIFIED');
    assert.equal(
      await DeviceCapabilityManifestModel.countDocuments({
        deviceId: target.deviceId,
        status: 'CURRENT',
      }),
      0,
    );
  }

  // Attestation racing credential revocation: never VERIFIED with a revoked signer
  for (let round = 0; round < 3; round += 1) {
    const target = await linkedDevice();
    const c = await issue(target);
    const m = manifestAt(1);
    const s = signManifest(target.key.privateKey, c, m);
    await Promise.allSettled([
      confirm(target, c, m, s, `race-cred-${round}`),
      revokeDeviceCredential({
        deviceId: target.deviceId,
        credentialId: target.credentialId,
        reason: 'LOST',
        actor: userActor(target.userId),
        requestId: `race-cred-${round}`,
      }),
    ]);
    const live = await evidence(target);
    assert.equal(live.credential.usable, false);
    assert.notEqual(live.evidence.status, 'VERIFIED');
  }

  // Attestation racing credential rotation: nothing verified under the retired credential
  for (let round = 0; round < 3; round += 1) {
    const target = await linkedDevice();
    const c = await issue(target);
    const m = manifestAt(1);
    const s = signManifest(target.key.privateKey, c, m);
    const completeRotation = await prepareRotation(target, `race-rot-${round}`);
    const [attempt, rotation] = await Promise.allSettled([
      confirm(target, c, m, s, `race-rot-confirm-${round}`),
      completeRotation(),
    ]);
    assert.equal(rotation.status, 'fulfilled', 'rotation is never blocked by an attestation');
    assert.equal(
      await DeviceCapabilityManifestModel.countDocuments({
        deviceId: target.deviceId,
        status: 'CURRENT',
      }),
      0,
    );
    const live = await evidence(target);
    assert.notEqual(live.credential.credentialId, target.credentialId);
    if (attempt.status === 'fulfilled') {
      assert.equal(live.evidence.status, 'INVALIDATED');
      assert.equal(live.evidence.invalidationReason, 'CREDENTIAL_ROTATED');
    } else {
      assert.ok(attempt.reason instanceof DeviceServiceError);
      assert.equal(live.evidence.status, 'UNATTESTED');
    }
  }

  // Rotation racing challenge issuance: no pending challenge survives bound to the old credential
  for (let round = 0; round < 3; round += 1) {
    const target = await linkedDevice();
    const completeRotation = await prepareRotation(target, `race-rot-issue-${round}`);
    const [issued, rotation] = await Promise.allSettled([issue(target), completeRotation()]);
    assert.equal(rotation.status, 'fulfilled');
    assert.equal(
      await DeviceCapabilityChallengeModel.countDocuments({
        deviceId: target.deviceId,
        credentialId: new Types.ObjectId(target.credentialId),
        usedAt: null,
      }),
      0,
    );
    if (issued.status === 'rejected') {
      assert.ok(issued.reason instanceof DeviceServiceError);
      assert.equal(issued.reason.code, 'CREDENTIAL_UNAVAILABLE');
    } else {
      await rejectsWithCode(
        confirm(
          target,
          issued.value,
          manifestAt(1),
          signManifest(target.key.privateKey, issued.value, manifestAt(1)),
          `race-rot-issue-confirm-${round}`,
        ),
        'INVALID_CHALLENGE',
      );
    }
  }

  // Concurrent challenge issuance leaves exactly one pending challenge
  const issuer = await linkedDevice();
  await Promise.allSettled([issue(issuer), issue(issuer), issue(issuer)]);
  assert.equal(
    await DeviceCapabilityChallengeModel.countDocuments({
      deviceId: issuer.deviceId,
      usedAt: null,
    }),
    1,
  );

  // A WriteConflict retry re-reads the clock: the challenge expires between attempts
  const retried = await linkedDevice();
  const tIssue = new Date(Date.now() + 60_000);
  const timed = await issue(retried, {}, { now: tIssue });
  const timedManifest = manifestAt(1);
  const timedSig = signManifest(retried.key.privateKey, timed, timedManifest);
  const blocker = await mongoose.startSession();
  blocker.startTransaction({ readConcern: { level: 'snapshot' } });
  await db()
    .collection('devices')
    .updateOne(
      { _id: new Types.ObjectId(retried.deviceId) },
      { $set: { updatedAt: tIssue } },
      { session: blocker },
    );
  let attempts = 0;
  let cleanup: Promise<unknown> | undefined;
  await rejectsWithCode(
    confirm(retried, timed, timedManifest, timedSig, 'clock-retry', {
      clock: () => {
        attempts += 1;
        if (attempts === 1) return new Date(tIssue.getTime() + 1_000);
        cleanup ??= blocker.abortTransaction().finally(() => blocker.endSession());
        return new Date(Date.parse(timed.expiresAt) + 1_000);
      },
    }),
    'INVALID_CHALLENGE',
  );
  await cleanup;
  assert.ok(attempts >= 2, 'transaction retried and re-read the clock');
});

const automationKey: KeyEntry = {
  ...deviceKey,
  sender: 'automation-service',
  keyId: 'automation-key',
};

function signedHeaders(
  key: KeyEntry,
  body: Buffer,
  method: string,
  target: string,
  idempotencyKey?: string,
): Record<string, string> {
  const now = Date.now();
  const unsigned: InternalUnsignedHeadersV2 = {
    'x-internal-auth-version': '2',
    'x-service-name': key.sender,
    'x-service-audience': 'device-service',
    'x-service-key-id': key.keyId,
    'x-contract-version': 'v1',
    'x-timestamp': String(now),
    'x-nonce': generateNonce(),
    'x-request-id': `req-${generateNonce()}`,
    'x-internal-deadline': String(now + 5000),
    ...(idempotencyKey !== undefined ? { 'idempotency-key': idempotencyKey } : {}),
    ...(body.length ? { 'content-type': 'application/json' as const } : {}),
  };
  return {
    ...unsigned,
    'x-signature': signRequest({ ...key, keyring: [key], now }, unsigned, { method, target, body }),
  };
}

test('HTTP: sender policies, vehicle isolation, bounded batch without N+1 and strict request validation', async (context) => {
  const base = setupDeviceTestAuth();
  const app = createApp({
    ...base,
    internalAuth: {
      environment: 'test',
      keyring: [deviceKey, vehicleKey, automationKey],
      nonces: new TestNonceStore(),
    },
  });
  context.after(async () => app.close());

  const vehicleId = String(new Types.ObjectId());
  const attested = await linkedDevice(vehicleId);
  await attest(attested, 'http-1');
  const unattested = await linkedDevice(vehicleId);
  const foreign = await linkedDevice();
  await attest(foreign, 'http-foreign');

  const send = (
    key: KeyEntry,
    method: 'GET' | 'POST',
    url: string,
    body?: unknown,
    idem?: string,
  ) => {
    const payload = body === undefined ? Buffer.alloc(0) : Buffer.from(JSON.stringify(body));
    return app.inject({
      method,
      url,
      headers: signedHeaders(key, payload, method, url, idem),
      ...(body === undefined ? {} : { payload }),
    });
  };
  const readUrl = (vid: string, did: string) =>
    `/internal/vehicles/${vid}/devices/${did}/capabilities`;

  for (const key of [vehicleKey, automationKey]) {
    const res = await send(key, 'GET', readUrl(vehicleId, attested.deviceId));
    assert.equal(res.statusCode, 200, key.sender);
    assert.equal(res.json().data.evidence.status, 'VERIFIED');
  }
  // The read model exposes no challenge hashes, signatures, key material, actors or idempotency
  const read = await send(vehicleKey, 'GET', readUrl(vehicleId, attested.deviceId));
  const forbiddenKeys = [
    'challenge',
    'challengeHash',
    'challengeId',
    'signature',
    'signedMessageHash',
    'publicKey',
    'publicKeyPem',
    'keyId',
    'actorUserId',
    'actorMembershipId',
    'idempotencyKey',
    'requestHash',
    'receipt',
    'lastSeenAt',
  ];
  const exposedKeys = new Set<string>();
  const collectKeys = (value: unknown): void => {
    if (Array.isArray(value)) value.forEach(collectKeys);
    else if (value !== null && typeof value === 'object') {
      for (const [key, nested] of Object.entries(value)) {
        exposedKeys.add(key);
        collectKeys(nested);
      }
    }
  };
  collectKeys(read.json());
  assert.deepEqual(
    forbiddenKeys.filter((key) => exposedKeys.has(key)),
    [],
  );
  const storedManifest = await db()
    .collection(DeviceCapabilityManifestModel.collection.name)
    .findOne({ deviceId: new Types.ObjectId(attested.deviceId), status: 'CURRENT' });
  assert.ok(storedManifest);
  for (const secret of [
    String(storedManifest.signedMessageHash),
    String(storedManifest.actorUserId),
    String(storedManifest.actorMembershipId),
    String(storedManifest.challengeId),
    attested.key.pem.split('\n')[1] ?? attested.key.pem,
  ]) {
    assert.equal(read.body.includes(secret), false);
  }
  assert.equal(
    (await send(deviceKey, 'GET', readUrl(vehicleId, attested.deviceId))).statusCode,
    403,
  );
  const isolated = await send(vehicleKey, 'GET', readUrl(vehicleId, foreign.deviceId));
  assert.equal(isolated.statusCode, 404);
  assert.equal(isolated.body.includes(foreign.vehicleId), false);
  assert.equal(
    (await send(vehicleKey, 'GET', `${readUrl(vehicleId, attested.deviceId)}?x=1`)).statusCode,
    400,
  );

  // Mutations: only vehicle-service; automation-service and the gateway are refused
  const challengeUrl = `/internal/devices/${attested.deviceId}/capabilities/challenge`;
  const challengeBody = {
    vehicleId,
    userId: attested.userId,
    membershipId: attested.membershipId,
    expectedCredentialId: attested.credentialId,
  };
  assert.equal((await send(automationKey, 'POST', challengeUrl, challengeBody)).statusCode, 403);
  assert.equal((await send(deviceKey, 'POST', challengeUrl, challengeBody)).statusCode, 403);
  assert.equal(
    (await send(vehicleKey, 'POST', challengeUrl, { ...challengeBody, extra: 1 })).statusCode,
    400,
  );
  const issued = await send(vehicleKey, 'POST', challengeUrl, challengeBody);
  assert.equal(issued.statusCode, 201);
  const challenge = issued.json().data as DeviceCapabilityChallenge;
  const manifest = manifestAt(challenge.manifestSequence);
  const confirmUrl = `/internal/devices/${attested.deviceId}/capabilities`;
  const confirmBody = {
    vehicleId,
    userId: attested.userId,
    membershipId: attested.membershipId,
    challengeId: challenge.challengeId,
    challenge: challenge.challenge,
    manifest,
    signature: signManifest(attested.key.privateKey, challenge, manifest),
  };
  assert.equal((await send(automationKey, 'POST', confirmUrl, confirmBody, 'h-1')).statusCode, 403);
  assert.equal(
    (await send(vehicleKey, 'POST', confirmUrl, confirmBody)).statusCode,
    400,
    'Idempotency-Key required',
  );
  const confirmed = await send(vehicleKey, 'POST', confirmUrl, confirmBody, 'h-1');
  assert.equal(confirmed.statusCode, 200);
  assert.equal(confirmed.json().currentCapabilities.evidence.status, 'VERIFIED');
  assert.equal(confirmed.body.includes(confirmBody.signature), false);
  assert.equal(confirmed.body.includes(challenge.challenge), false);
  const wrongSeq = await send(vehicleKey, 'POST', challengeUrl, challengeBody);
  const wrongChallenge = wrongSeq.json().data as DeviceCapabilityChallenge;
  const wrongManifest = manifestAt(wrongChallenge.manifestSequence + 1);
  const conflict = await send(
    vehicleKey,
    'POST',
    confirmUrl,
    {
      ...confirmBody,
      challengeId: wrongChallenge.challengeId,
      challenge: wrongChallenge.challenge,
      manifest: wrongManifest,
      signature: signManifest(attested.key.privateKey, wrongChallenge, wrongManifest),
    },
    'h-2',
  );
  assert.equal(conflict.statusCode, 409);
  assert.equal(conflict.json().error, 'INVALID_MANIFEST_SEQUENCE');

  // Batch: automation-service only, bounded, ordered, foreign devices indistinguishable
  const batchUrl = `/internal/vehicles/${vehicleId}/devices/capabilities-batch`;
  const missing = String(new Types.ObjectId());
  const ids = [unattested.deviceId, foreign.deviceId, attested.deviceId, missing];
  assert.equal((await send(vehicleKey, 'POST', batchUrl, { deviceIds: ids })).statusCode, 403);
  const batch = await send(automationKey, 'POST', batchUrl, { deviceIds: ids });
  assert.equal(batch.statusCode, 200);
  const results = batch.json().results as Array<{
    deviceId: string;
    found: boolean;
    data?: { evidence: { status: string } };
  }>;
  assert.deepEqual(
    results.map((r) => [r.deviceId, r.found]),
    [
      [unattested.deviceId, true],
      [foreign.deviceId, false],
      [attested.deviceId, true],
      [missing, false],
    ],
  );
  assert.equal(results[0]?.data?.evidence.status, 'UNATTESTED');
  assert.equal(results[2]?.data?.evidence.status, 'VERIFIED');
  assert.deepEqual(results[1], { deviceId: foreign.deviceId, found: false });
  assert.equal(batch.body.includes(foreign.vehicleId), false);
  for (const bad of [
    { deviceIds: [] },
    { deviceIds: [attested.deviceId, attested.deviceId] },
    { deviceIds: Array.from({ length: 51 }, () => String(new Types.ObjectId())) },
    { deviceIds: ['not-an-id'] },
    { deviceIds: [attested.deviceId], vehicleId },
  ]) {
    assert.equal((await send(automationKey, 'POST', batchUrl, bad)).statusCode, 400);
  }

  // No N+1: the number of database operations does not grow with the batch size
  const extra = await Promise.all(Array.from({ length: 6 }, () => linkedDevice(vehicleId)));
  const operations: string[] = [];
  mongoose.set('debug', (collection: string, method: string) => {
    operations.push(`${collection}.${method}`);
  });
  try {
    await getDeviceCapabilitiesBatch({ vehicleId, deviceIds: [attested.deviceId] });
    const single = operations.length;
    operations.length = 0;
    await getDeviceCapabilitiesBatch({
      vehicleId,
      deviceIds: [attested.deviceId, unattested.deviceId, ...extra.map((d) => d.deviceId)],
    });
    assert.equal(operations.length, single, `bounded reads: ${operations.join(', ')}`);
  } finally {
    mongoose.set('debug', false);
  }
});

test('reads fail closed when a manifest is not referentially bound to its device, vehicle and signing credential', async () => {
  const collection = db().collection(DeviceCapabilityManifestModel.collection.name);
  const tamperings: Array<[string, Record<string, unknown>]> = [
    ['foreign vehicle', { vehicleId: new Types.ObjectId() }],
    ['foreign signing credential', { credentialId: new Types.ObjectId() }],
    ['foreign fingerprint', { credentialFingerprint: `sha256:${'c'.repeat(64)}` }],
  ];
  for (const [label, change] of tamperings) {
    const device = await linkedDevice();
    const attested = await attest(device, `ref-${label.replaceAll(' ', '-')}`);
    await collection.updateOne(
      { _id: new Types.ObjectId(attested.receipt.manifestId) },
      { $set: change },
    );
    await rejectsWithCode(evidence(device), 'INCONSISTENT_DEVICE_STATE');
    await rejectsWithCode(
      getDeviceCapabilitiesBatch({ vehicleId: device.vehicleId, deviceIds: [device.deviceId] }),
      'INCONSISTENT_DEVICE_STATE',
    );
  }

  // A CURRENT manifest that is not the latest sequence is contradictory state
  const device = await linkedDevice();
  const attested = await attest(device, 'ref-sequence');
  await collection.insertOne({
    deviceId: new Types.ObjectId(device.deviceId),
    vehicleId: new Types.ObjectId(device.vehicleId),
    status: 'SUPERSEDED',
    manifestSequence: attested.receipt.manifestSequence + 1,
    challengeId: new Types.ObjectId(),
  });
  await rejectsWithCode(evidence(device), 'INCONSISTENT_DEVICE_STATE');
});

test('additive, idempotent capabilities migration with fail-closed readiness and no invented capabilities', async () => {
  const device = await linkedDevice();
  // TKT-014..TKT-018 history: rotated credential, revocations, rotation challenge, idempotency
  await rotate(await linkedDevice(), 'mig-rotate');
  const revoked = await linkedDevice();
  await revokeDevice({
    deviceId: revoked.deviceId,
    reason: 'LOST',
    actor: userActor(revoked.userId),
    requestId: 'mig-revoke',
  });
  const manifests = DeviceCapabilityManifestModel.collection.name;
  const challenges = DeviceCapabilityChallengeModel.collection.name;
  const restore = async () => {
    await ensureDevelopmentDatabaseSchema(() => undefined);
  };
  const historicalCollections = [
    'devices',
    'device_credentials',
    'device_revocations',
    DeviceRotationChallengeModel.collection.name,
    DeviceLinkChallengeModel.collection.name,
    DeviceIdempotencyRecordModel.collection.name,
  ];
  const historicalState = async () => {
    const state: Record<string, unknown> = {};
    for (const name of historicalCollections) {
      state[`${name}:docs`] = await db().collection(name).find({}).sort({ _id: 1 }).toArray();
      state[`${name}:indexes`] = await db().collection(name).listIndexes().toArray();
    }
    state.markers = await db()
      .collection<{ _id: string }>(DEVICE_MIGRATION_COLLECTION)
      .find({ _id: { $ne: DEVICE_CAPABILITIES_MIGRATION_ID } })
      .sort({ _id: 1 })
      .toArray();
    return state;
  };

  try {
    // Simulate a TKT-014-only database on the isolated test replica set
    await db()
      .collection(manifests)
      .drop()
      .catch(() => undefined);
    await db()
      .collection(challenges)
      .drop()
      .catch(() => undefined);
    await db()
      .collection<{ _id: string }>(DEVICE_MIGRATION_COLLECTION)
      .insertOne({
        _id: DEVICE_FOUNDATION_MIGRATION_ID,
        completedAt: new Date(),
        version: 1,
      } as never);

    const before = await historicalState();
    assert.equal((before['device_revocations:docs'] as unknown[]).length, 2);

    await assert.rejects(() => assertDeviceDatabaseReady(), /indexes are not ready|Missing/);
    const preflight = await inspectDeviceCapabilitiesMigrationPreflight(db());
    assert.deepEqual(await inspectDeviceCapabilitiesMigrationPreflight(db()), preflight);
    assert.equal(preflight.foundationMigrationRecorded, true);
    assert.equal(preflight.capabilitiesMigrationRecorded, false);
    assert.equal(preflight.canMigrateSafely, true);
    assert.ok(preflight.missingIndexIssues.length >= 6);
    assert.equal(preflight.activeDevicesWithoutManifest, 2);
    assert.deepEqual(await historicalState(), before, 'preflight is read-only');
    await assert.rejects(
      () => inspectDeviceCapabilitiesMigrationPostflight(db()),
      DeviceCapabilitiesMigrationBlockedError,
    );

    const applied = await applyDeviceCapabilitiesMigration(db());
    assert.equal(applied.capabilitiesMigrationRecorded, true);
    assert.deepEqual(applied.missingIndexIssues, []);
    assert.equal(applied.capabilityManifestCount, 0, 'no capabilities are invented');
    assert.deepEqual(await findCriticalDeviceIndexIssues(db()), []);
    await inspectDeviceCapabilitiesMigrationPostflight(db());
    await assertDeviceDatabaseReady();
    const indexes = await db().collection(manifests).listIndexes().toArray();
    assert.equal(
      indexes.some((index) => index.expireAfterSeconds !== undefined),
      false,
      'no TTL on manifests',
    );
    const challengeIndexes = await db().collection(challenges).listIndexes().toArray();
    assert.ok(
      challengeIndexes.some((index) => index.expireAfterSeconds === 0),
      'TTL on challenges',
    );
    assert.equal((await evidence(device)).evidence.status, 'UNATTESTED');

    const marker = await db()
      .collection<{ _id: string; completedAt: Date }>(DEVICE_MIGRATION_COLLECTION)
      .findOne({ _id: DEVICE_CAPABILITIES_MIGRATION_ID });
    await applyDeviceCapabilitiesMigration(db());
    const markerAgain = await db()
      .collection<{ _id: string; completedAt: Date }>(DEVICE_MIGRATION_COLLECTION)
      .findOne({ _id: DEVICE_CAPABILITIES_MIGRATION_ID });
    assert.deepEqual(markerAgain?.completedAt, marker?.completedAt, 'idempotent re-apply');
    const postflight = await inspectDeviceCapabilitiesMigrationPostflight(db());
    assert.deepEqual(await inspectDeviceCapabilitiesMigrationPostflight(db()), postflight);
    assert.deepEqual(
      await historicalState(),
      before,
      'prior markers, historical documents and pre-existing indexes are untouched',
    );
    assert.equal(await db().collection(manifests).countDocuments({}), 0);

    // Fail closed: a TTL index on durable manifests blocks migration and readiness, never dropped
    await db()
      .collection(manifests)
      .createIndex({ verifiedAt: 1 }, { name: 'illegal_ttl', expireAfterSeconds: 60 });
    try {
      const blocked = await inspectDeviceCapabilitiesMigrationPreflight(db());
      assert.equal(blocked.canMigrateSafely, false);
      await assert.rejects(
        () => applyDeviceCapabilitiesMigration(db()),
        DeviceCapabilitiesMigrationBlockedError,
      );
      await assert.rejects(() => assertDeviceDatabaseReady());
      assert.ok(
        (await db().collection(manifests).listIndexes().toArray()).some(
          (i) => i.name === 'illegal_ttl',
        ),
      );
    } finally {
      await db().collection(manifests).dropIndex('illegal_ttl');
    }

    // Without the foundation marker, or with capability documents before the marker: blocked
    await db().collection(DEVICE_MIGRATION_COLLECTION).deleteMany({});
    const noFoundation = await inspectDeviceCapabilitiesMigrationPreflight(db());
    assert.equal(noFoundation.canMigrateSafely, false);
    await assert.rejects(
      () => applyDeviceCapabilitiesMigration(db()),
      DeviceCapabilitiesMigrationBlockedError,
    );
    await assert.rejects(() => assertDeviceDatabaseReady(), /migration has not been applied/);

    await db()
      .collection<{ _id: string }>(DEVICE_MIGRATION_COLLECTION)
      .insertOne({
        _id: DEVICE_FOUNDATION_MIGRATION_ID,
        completedAt: new Date(),
        version: 1,
      } as never);
    await db()
      .collection(challenges)
      .insertOne({ deviceId: new Types.ObjectId(), expiresAt: new Date() });
    const withDocs = await inspectDeviceCapabilitiesMigrationPreflight(db());
    assert.equal(withDocs.canMigrateSafely, false);
    assert.equal(await recordDeviceMigrationIfNothingToMigrate(db()), false);
    await assert.rejects(
      () => assertDeviceDatabaseReady(),
      /capabilities migration has not been applied/,
    );
  } finally {
    await restore();
  }
});
