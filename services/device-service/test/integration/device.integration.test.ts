import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { generateKeyPairSync, sign, type KeyObject } from 'node:crypto';
import { after, before, beforeEach, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import mongoose, { Types } from 'mongoose';
import { MongoNonceStore, createNonceIndexes } from '@pichu/internal-auth-adapters/mongodb';
import type { InternalPrincipal } from '@pichu/internal-auth-adapters/types';
import { startAuthenticatedMongo } from '../../../../scripts/helpers/authenticated-mongo.js';
import { createApp } from '../../src/app.js';
import {
  assertCriticalDeviceIndexes,
  assertDeviceDatabaseReady,
  assertDeviceFoundationMigrationRecorded,
  DEVICE_FOUNDATION_MIGRATION_ID,
  DEVICE_MIGRATION_COLLECTION,
  DeviceSchemaNotReadyError,
  ensureDevelopmentDatabaseSchema,
  findCriticalDeviceIndexIssues,
} from '../../src/database/bootstrap.js';
import { closeDatabase, connectDatabase } from '../../src/database/connection.js';
import {
  applyDeviceFoundationMigration,
  DeviceMigrationBlockedError,
  inspectDeviceMigrationPostflight,
  inspectDeviceMigrationPreflight,
  recordDeviceMigrationIfNothingToMigrate,
} from '../../src/database/migration.js';
import {
  DeviceCredentialModel,
  DeviceCredentialWriteProtectionError,
} from '../../src/models/device-credential.model.js';
import { DeviceIdempotencyRecordModel } from '../../src/models/device-idempotency.model.js';
import { DeviceLinkChallengeModel } from '../../src/models/device-link-challenge.model.js';
import { DeviceRevocationModel } from '../../src/models/device-revocation.model.js';
import { DeviceRotationChallengeModel } from '../../src/models/device-rotation-challenge.model.js';
import { DeviceModel } from '../../src/models/device.model.js';
import {
  buildDeviceCredentialRotationProofMessage,
  buildDeviceLinkProofMessage,
  parseDevicePublicKey,
  type DeviceLinkProofMessageFields,
} from '../../src/security/device-public-key.js';
import { findEffectiveDeviceBinding } from '../../src/services/device-binding.service.js';
import {
  completeDeviceCredentialRotation,
  createDeviceCredentialRotationChallenge,
} from '../../src/services/device-credential-rotation.service.js';
import { DeviceServiceError } from '../../src/services/device-errors.js';
import {
  completeDeviceLink,
  createDeviceChallenge,
} from '../../src/services/device-link.service.js';
import { updateDeviceMetadata } from '../../src/services/device-metadata.service.js';
import {
  getInternalDeviceById,
  listInternalVehicleDevices,
} from '../../src/services/device-query.service.js';
import { registerDevice } from '../../src/services/device-registration.service.js';
import {
  compromiseDeviceWithIdempotency,
  listInternalDeviceRevocations,
  revocationActorFromInternalPrincipal,
  revokeDevice,
  revokeDeviceCredential,
  revokeDeviceCredentialWithIdempotency,
  systemRevocationActor,
  type RevocationActor,
} from '../../src/services/device-revocation.service.js';
import { setupDeviceTestAuth, v2Headers } from '../v2-fixture.js';

const execFileAsync = promisify(execFile);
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
  // Raw driver cleanup: the Mongoose append-only guard intentionally rejects deleteMany.
  for (const name of [
    'devices',
    'device_credentials',
    'device_revocations',
    DeviceLinkChallengeModel.collection.name,
    DeviceRotationChallengeModel.collection.name,
    DeviceIdempotencyRecordModel.collection.name,
    DEVICE_MIGRATION_COLLECTION,
  ]) {
    await db().collection(name).deleteMany({});
  }
});

function keyPair(): { pem: string; privateKey: KeyObject } {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  return { pem: publicKey.export({ type: 'spki', format: 'pem' }).toString().trim(), privateKey };
}

function signCanonicalChallenge(
  privateKey: KeyObject,
  fields: DeviceLinkProofMessageFields,
): string {
  return sign(null, buildDeviceLinkProofMessage(fields), privateKey).toString('base64url');
}

function signBareChallenge(privateKey: KeyObject, challenge: string): string {
  return sign(null, Buffer.from(challenge), privateKey).toString('base64url');
}

let identifierSequence = 0;
async function register(overrides: Partial<Parameters<typeof registerDevice>[0]> = {}) {
  const key = keyPair();
  const requestedByMembershipId = overrides.requestedByMembershipId ?? String(new Types.ObjectId());
  const input = {
    identifier: `esp32-${(identifierSequence += 1)}`,
    publicKey: key.pem,
    vehicleId: String(new Types.ObjectId()),
    requestedByUserId: String(new Types.ObjectId()),
    requestedByMembershipId,
    ...overrides,
  };
  const result = await registerDevice(input);
  return { ...result, input: { ...input, requestedByMembershipId }, key };
}

async function linkedDevice() {
  const device = await register();
  const challenge = await createDeviceChallenge({
    deviceId: device.deviceId,
    vehicleId: device.input.vehicleId,
    requestedByUserId: device.input.requestedByUserId,
    requestedByMembershipId: device.input.requestedByMembershipId!,
  });
  assert.equal(challenge.ok, true);
  const result = await completeDeviceLink({
    deviceId: String(device.deviceId),
    vehicleId: device.input.vehicleId,
    challengeId: challenge.challengeId,
    challenge: challenge.challenge,
    signature: signCanonicalChallenge(device.key.privateKey, challenge.data),
    actorUserId: device.input.requestedByUserId,
    actorMembershipId: device.input.requestedByMembershipId!,
  });
  assert.equal(result.linked, true);
  return device;
}

function principal(sender: InternalPrincipal['sender'] = 'vehicle-service'): InternalPrincipal {
  return Object.freeze({
    environment: 'test',
    sender,
    audience: 'device-service',
    keyId: 'k',
    operationId: 'deviceRevoke',
    requestId: 'req-principal',
    nonce: 'n',
    timestamp: Date.now(),
    deadline: Date.now() + 5_000,
  });
}

function userActor(userId = String(new Types.ObjectId())): RevocationActor {
  return revocationActorFromInternalPrincipal(principal(), userId);
}

async function rejectsWithCode(promise: Promise<unknown>, code: DeviceServiceError['code']) {
  await assert.rejects(
    promise,
    (error: unknown) => error instanceof DeviceServiceError && error.code === code,
  );
}

function isDeviceWriteProtectionError(error: unknown): boolean {
  return error instanceof Error && error.name === 'DeviceWriteProtectionError';
}

async function rawDevice(deviceId: Types.ObjectId) {
  return db().collection('devices').findOne({ _id: deviceId });
}

async function counts() {
  return {
    devices: await db().collection('devices').countDocuments(),
    credentials: await db().collection('device_credentials').countDocuments(),
    revocations: await db().collection('device_revocations').countDocuments(),
  };
}

test('critical indexes are exact, durable collections have no TTL and per-vehicle uniqueness is illegal', async () => {
  await assertCriticalDeviceIndexes(db());
  assert.deepEqual(await findCriticalDeviceIndexIssues(db()), []);
  assert.equal(DeviceLinkChallengeModel.collection.name, 'devicelinkchallenges');
  const challengeIndexes = await db()
    .collection(DeviceLinkChallengeModel.collection.name)
    .listIndexes()
    .toArray();
  assert.ok(challengeIndexes.some((index) => index.expireAfterSeconds === 0));

  await db()
    .collection('device_revocations')
    .createIndex({ createdAt: 1 }, { name: 'illegal_ttl', expireAfterSeconds: 60 });
  await db()
    .collection('devices')
    .createIndex({ vehicleId: 1 }, { name: 'illegal_one_per_vehicle', unique: true, sparse: true });
  try {
    const issues = await findCriticalDeviceIndexIssues(db());
    assert.ok(issues.includes('Illegal TTL index on device_revocations'));
    assert.ok(issues.includes('Illegal unique index on devices restricts devices per vehicle'));
    await assert.rejects(() => assertCriticalDeviceIndexes(db()), DeviceSchemaNotReadyError);
    await ensureDevelopmentDatabaseSchema(() => undefined);
    await assert.rejects(() => assertDeviceDatabaseReady(), /indexes are not ready/);
    const names = async (collection: string) =>
      (await db().collection(collection).listIndexes().toArray()).map((index) => index.name);
    assert.ok((await names('device_revocations')).includes('illegal_ttl'), 'never auto-dropped');
    assert.ok((await names('devices')).includes('illegal_one_per_vehicle'), 'never auto-dropped');
  } finally {
    await db().collection('device_revocations').dropIndex('illegal_ttl');
    await db().collection('devices').dropIndex('illegal_one_per_vehicle');
  }
  await db().collection('device_credentials').dropIndex('device_credential_active_device_unique');
  try {
    assert.deepEqual(await findCriticalDeviceIndexIssues(db()), [
      'Missing or invalid index device_credentials.device_credential_active_device_unique',
    ]);
  } finally {
    await DeviceCredentialModel.createIndexes();
  }
});

test('readiness requires replica set, indexes, migration marker and nonce store; liveness does not', async () => {
  await assert.rejects(() => assertDeviceDatabaseReady(), /migration has not been applied/);
  assert.equal(await recordDeviceMigrationIfNothingToMigrate(db()), true);
  await assertDeviceDatabaseReady();

  const nonces = new MongoNonceStore(() => db());
  const testAuth = setupDeviceTestAuth().internalAuth;
  assert.ok(testAuth);
  const app = createApp({ internalAuth: { ...testAuth, nonces } });
  try {
    assert.equal((await app.inject('/health/ready')).statusCode, 200);
    await db().collection(DEVICE_MIGRATION_COLLECTION).deleteMany({});
    assert.equal((await app.inject('/health/ready')).statusCode, 503);
    assert.equal((await app.inject('/health')).statusCode, 200);
  } finally {
    await app.close();
  }
});

test('registration atomically creates a PENDING device and an ACTIVE canonical credential', async () => {
  const device = await register();
  const rawDevice = await db().collection('devices').findOne({ _id: device.deviceId });
  assert.ok(rawDevice);
  assert.equal(rawDevice.status, 'PENDING');
  assert.equal(String(rawDevice.requestedByUserId), device.input.requestedByUserId);
  assert.equal(String(rawDevice.vehicleId), device.input.vehicleId);
  assert.equal(rawDevice.linkedByUserId, null);
  assert.equal(rawDevice.linkedAt, null);
  assert.equal('publicKey' in rawDevice, false);
  assert.equal('algorithm' in rawDevice, false);

  const rawCredential = await db()
    .collection('device_credentials')
    .findOne({ _id: device.credentialId });
  assert.ok(rawCredential);
  const canonical = parseDevicePublicKey(device.key.pem);
  assert.equal(rawCredential.publicKey, canonical.publicKeyPem);
  assert.notEqual(rawCredential.publicKey, device.key.pem);
  assert.equal(rawCredential.fingerprint, canonical.fingerprint);
  assert.match(rawCredential.keyId, /^dk_[A-Za-z0-9_-]{22}$/);
  assert.equal(rawCredential.status, 'ACTIVE');
  assert.equal(rawCredential.expiresAt, null);
  assert.equal(JSON.stringify(rawCredential).includes('PRIVATE'), false);
});

test('a vehicle may own multiple devices; identifiers and keys stay globally unique', async () => {
  const vehicleId = String(new Types.ObjectId());
  await register({ vehicleId });
  const second = await register({ vehicleId });
  assert.equal(await DeviceModel.countDocuments({ vehicleId }), 2);

  const before = await counts();
  await rejectsWithCode(
    register({ identifier: second.input.identifier }),
    'DEVICE_ALREADY_REGISTERED',
  );
  await rejectsWithCode(
    registerDevice({ ...second.input, identifier: 'other-identifier' }),
    'DEVICE_ALREADY_REGISTERED',
  );
  assert.deepEqual(await counts(), before, 'no orphan device or credential after rollback');

  await revokeDevice({
    deviceId: String(second.deviceId),
    reason: 'REPLACED',
    actor: userActor(),
    requestId: 'req-replace',
  });
  await rejectsWithCode(
    register({ identifier: second.input.identifier }),
    'DEVICE_ALREADY_REGISTERED',
  );
  await rejectsWithCode(
    registerDevice({ ...second.input, identifier: 'reuses-revoked-key' }),
    'DEVICE_ALREADY_REGISTERED',
  );
});

test('keyId collisions are retried, unique at the index and never leave orphans', async () => {
  const first = await register();
  const firstKeyId = first.keyId;
  let calls = 0;
  const retried = await registerDevice(
    {
      identifier: 'keyid-retry',
      publicKey: keyPair().pem,
      vehicleId: String(new Types.ObjectId()),
      requestedByUserId: String(new Types.ObjectId()),
    },
    { generateKeyId: () => (calls++ === 0 ? firstKeyId : `dk_${'B'.repeat(22)}`) },
  );
  assert.equal(retried.keyId, `dk_${'B'.repeat(22)}`);

  const before = await counts();
  await assert.rejects(
    registerDevice(
      {
        identifier: 'keyid-exhausted',
        publicKey: keyPair().pem,
        vehicleId: String(new Types.ObjectId()),
        requestedByUserId: String(new Types.ObjectId()),
      },
      { generateKeyId: () => firstKeyId },
    ),
    (error: unknown) =>
      !(error instanceof DeviceServiceError) && (error as { code?: number }).code === 11000,
  );
  assert.deepEqual(await counts(), before);
});

test('a programming error during registration rolls back the device', async (context) => {
  const create = context.mock.method(DeviceCredentialModel, 'create', async () => {
    throw new TypeError('credential writer bug');
  });
  const before = await counts();
  await assert.rejects(register(), TypeError);
  create.mock.restore();
  assert.deepEqual(await counts(), before);
});

test('HTTP registration keeps the contract and maps 201, 409, 400, 503 and 500', async (context) => {
  const app = createApp(setupDeviceTestAuth());
  context.after(async () => app.close());
  const path = '/internal/devices/register';
  const send = (body: Record<string, unknown>) => {
    const payload = Buffer.from(JSON.stringify(body));
    return app.inject({
      method: 'POST',
      url: path,
      payload,
      headers: v2Headers(payload, 'POST', path, 'vehicle-service'),
    });
  };
  const key = keyPair();
  const body = {
    identifier: 'http-esp32',
    publicKey: key.pem,
    vehicleId: String(new Types.ObjectId()),
    userId: String(new Types.ObjectId()),
    membershipId: String(new Types.ObjectId()),
  };
  const created = await send(body);
  assert.equal(created.statusCode, 201);
  assert.deepEqual(Object.keys(created.json()).sort(), ['data', 'deviceId', 'status']);
  assert.equal(created.json().status, 'PENDING');
  const stored = await DeviceModel.findById(created.json().deviceId);
  assert.equal(String(stored?.requestedByUserId), body.userId);
  assert.equal(String(stored?.requestedByMembershipId), body.membershipId);

  const duplicate = await send(body);
  assert.equal(duplicate.statusCode, 409);
  assert.equal(duplicate.json().error, 'DEVICE_ALREADY_REGISTERED');
  assert.equal(duplicate.body.includes(key.pem), false);

  const before = await counts();
  const privatePem = key.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  const privateResponse = await send({ ...body, identifier: 'priv', publicKey: privatePem });
  assert.equal(privateResponse.statusCode, 400);
  assert.deepEqual(await counts(), before);

  const startSession = context.mock.method(mongoose.connection, 'startSession', async () => {
    throw new mongoose.mongo.MongoNetworkError('connection reset');
  });
  const unavailable = await send({ ...body, identifier: 'down', publicKey: keyPair().pem });
  assert.equal(unavailable.statusCode, 503);
  assert.equal(unavailable.json().error, 'DEVICE_DATABASE_UNAVAILABLE');
  startSession.mock.restore();

  const create = context.mock.method(DeviceCredentialModel, 'create', async () => {
    throw new TypeError('bug');
  });
  const failed = await send({ ...body, identifier: 'bug', publicKey: keyPair().pem });
  assert.equal(failed.statusCode, 500);
  assert.equal(failed.body.includes('bug'), false);
  create.mock.restore();
  assert.deepEqual(await counts(), before);
});

test('challenges are bound to requester, membership, vehicle, device and usable credential; only hashes are stored', async () => {
  const device = await register();
  assert.deepEqual(
    await createDeviceChallenge({
      deviceId: device.deviceId,
      vehicleId: device.input.vehicleId,
      requestedByUserId: String(new Types.ObjectId()),
      requestedByMembershipId: device.input.requestedByMembershipId!,
    }),
    { ok: false, reason: 'ACTOR_MISMATCH' },
  );
  assert.deepEqual(
    await createDeviceChallenge({
      deviceId: device.deviceId,
      vehicleId: device.input.vehicleId,
      requestedByUserId: device.input.requestedByUserId,
      requestedByMembershipId: String(new Types.ObjectId()),
    }),
    { ok: false, reason: 'ACTOR_MISMATCH' },
  );
  const issued = await createDeviceChallenge({
    deviceId: String(device.deviceId),
    vehicleId: device.input.vehicleId,
    requestedByUserId: device.input.requestedByUserId,
    requestedByMembershipId: device.input.requestedByMembershipId!,
  });
  assert.equal(issued.ok, true);
  const raw = await db()
    .collection(DeviceLinkChallengeModel.collection.name)
    .findOne({ _id: new Types.ObjectId(issued.challengeId) });
  assert.ok(raw);
  assert.equal(String(raw.deviceId), String(device.deviceId));
  assert.equal(String(raw.credentialId), String(device.credentialId));
  assert.equal(String(raw.vehicleId), device.input.vehicleId);
  assert.equal(String(raw.requestedByUserId), device.input.requestedByUserId);
  assert.equal(String(raw.requestedByMembershipId), device.input.requestedByMembershipId);
  assert.equal(JSON.stringify(raw).includes(issued.challenge), false);
  assert.match(raw.challengeHash, /^[0-9a-f]{64}$/);

  await db()
    .collection('device_credentials')
    .updateOne({ _id: device.credentialId }, { $set: { expiresAt: new Date(Date.now() - 1) } });
  assert.deepEqual(
    await createDeviceChallenge({
      deviceId: device.deviceId,
      vehicleId: device.input.vehicleId,
      requestedByUserId: device.input.requestedByUserId,
      requestedByMembershipId: device.input.requestedByMembershipId!,
    }),
    { ok: false, reason: 'CREDENTIAL_UNAVAILABLE' },
    'expired credential',
  );
  const revokedCredential = await register();
  await revokeDeviceCredential({
    deviceId: String(revokedCredential.deviceId),
    credentialId: String(revokedCredential.credentialId),
    reason: 'SECURITY_COMPROMISE',
    actor: userActor(),
    requestId: 'req-c',
  });
  assert.deepEqual(
    await createDeviceChallenge({
      deviceId: revokedCredential.deviceId,
      vehicleId: revokedCredential.input.vehicleId,
      requestedByUserId: revokedCredential.input.requestedByUserId,
      requestedByMembershipId: revokedCredential.input.requestedByMembershipId!,
    }),
    { ok: false, reason: 'CREDENTIAL_UNAVAILABLE' },
    'revoked credential',
  );
  const linked = await linkedDevice();
  assert.deepEqual(
    await createDeviceChallenge({
      deviceId: linked.deviceId,
      vehicleId: linked.input.vehicleId,
      requestedByUserId: linked.input.requestedByUserId,
      requestedByMembershipId: linked.input.requestedByMembershipId!,
    }),
    { ok: false, reason: 'DEVICE_NOT_LINKABLE' },
    'ACTIVE devices are not re-linkable',
  );
});

test('link completion verifies canonical domain-separated proof with DeviceCredential only and records the completing actor', async () => {
  const device = await register();
  const legacyKey = keyPair();
  await db()
    .collection('devices')
    .updateOne(
      { _id: device.deviceId },
      { $set: { publicKey: legacyKey.pem, algorithm: 'Ed25519' } },
    );
  const issued = await createDeviceChallenge({
    deviceId: device.deviceId,
    vehicleId: device.input.vehicleId,
    requestedByUserId: device.input.requestedByUserId,
    requestedByMembershipId: device.input.requestedByMembershipId!,
  });
  assert.equal(issued.ok, true);
  const attempt = (
    signature: string,
    actorUserId = device.input.requestedByUserId,
    actorMembershipId = device.input.requestedByMembershipId!,
  ) =>
    completeDeviceLink({
      deviceId: String(device.deviceId),
      vehicleId: device.input.vehicleId,
      challengeId: issued.challengeId,
      challenge: issued.challenge,
      signature,
      actorUserId,
      actorMembershipId,
    });

  // Legacy bare-nonce signature MUST fail
  assert.deepEqual(await attempt(signBareChallenge(device.key.privateKey, issued.challenge)), {
    linked: false,
    reason: 'INVALID_PROOF',
  });
  // Legacy device key MUST fail
  assert.deepEqual(await attempt(signCanonicalChallenge(legacyKey.privateKey, issued.data)), {
    linked: false,
    reason: 'INVALID_PROOF',
  });
  assert.deepEqual(
    await attempt(
      signCanonicalChallenge(device.key.privateKey, issued.data),
      String(new Types.ObjectId()),
    ),
    { linked: false, reason: 'ACTOR_MISMATCH' },
  );
  assert.deepEqual(
    await attempt(
      signCanonicalChallenge(device.key.privateKey, issued.data),
      device.input.requestedByUserId,
      String(new Types.ObjectId()),
    ),
    { linked: false, reason: 'ACTOR_MISMATCH' },
  );
  assert.equal(await findEffectiveDeviceBinding(String(device.deviceId)), null, 'PENDING');

  const linked = await attempt(signCanonicalChallenge(device.key.privateKey, issued.data));
  assert.equal(linked.linked, true);
  const stored = await DeviceModel.findById(device.deviceId);
  assert.equal(stored?.status, 'ACTIVE');
  assert.equal(String(stored?.linkedByUserId), device.input.requestedByUserId);
  assert.equal(String(stored?.requestedByUserId), device.input.requestedByUserId);
  assert.ok(stored?.linkedAt instanceof Date);
  const challenge = await DeviceLinkChallengeModel.findById(issued.challengeId);
  assert.ok(challenge?.usedAt instanceof Date);
  assert.deepEqual(await attempt(signCanonicalChallenge(device.key.privateKey, issued.data)), {
    linked: false,
    reason: 'DEVICE_NOT_LINKABLE',
  });

  const binding = await findEffectiveDeviceBinding(String(device.deviceId));
  assert.ok(binding);
  assert.equal(binding.vehicleId, device.input.vehicleId);
  assert.equal(binding.credentialId, String(device.credentialId));
  assert.equal(binding.fingerprint, device.fingerprint);
  assert.equal(Object.isFrozen(binding), true);
  const legacyRaw = await db().collection('devices').findOne({ _id: device.deviceId });
  assert.equal(legacyRaw?.publicKey, legacyKey.pem, 'legacy field preserved, never used');

  await db()
    .collection('device_credentials')
    .updateOne({ _id: device.credentialId }, { $set: { expiresAt: new Date(Date.now() - 1) } });
  assert.equal(
    await findEffectiveDeviceBinding(String(device.deviceId)),
    null,
    'an ACTIVE but expired credential is not evidence',
  );
});

test('expired challenges and expired, revoked or cascaded credentials never complete a link', async () => {
  const scenarios: Array<
    [string, (device: Awaited<ReturnType<typeof register>>) => Promise<void>]
  > = [
    [
      'CREDENTIAL_UNAVAILABLE',
      async (device) => {
        await revokeDeviceCredential({
          deviceId: String(device.deviceId),
          credentialId: String(device.credentialId),
          reason: 'LOST',
          actor: userActor(),
          requestId: 'req-lost',
        });
      },
    ],
    [
      'CREDENTIAL_UNAVAILABLE',
      async (device) => {
        await db()
          .collection('device_credentials')
          .updateOne(
            { _id: device.credentialId },
            { $set: { expiresAt: new Date(Date.now() - 1_000) } },
          );
      },
    ],
    [
      'DEVICE_NOT_LINKABLE',
      async (device) => {
        await revokeDevice({
          deviceId: String(device.deviceId),
          reason: 'REGISTRATION_CANCELLED',
          actor: userActor(),
          requestId: 'req-cancel',
        });
      },
    ],
  ];
  for (const [reason, mutate] of scenarios) {
    const device = await register();
    const issued = await createDeviceChallenge({
      deviceId: device.deviceId,
      vehicleId: device.input.vehicleId,
      requestedByUserId: device.input.requestedByUserId,
      requestedByMembershipId: device.input.requestedByMembershipId!,
    });
    assert.equal(issued.ok, true);
    await mutate(device);
    const result = await completeDeviceLink({
      deviceId: String(device.deviceId),
      vehicleId: device.input.vehicleId,
      challengeId: issued.challengeId,
      challenge: issued.challenge,
      signature: signCanonicalChallenge(device.key.privateKey, issued.data),
      actorUserId: device.input.requestedByUserId,
      actorMembershipId: device.input.requestedByMembershipId!,
    });
    assert.deepEqual(result, { linked: false, reason });
    assert.notEqual((await DeviceModel.findById(device.deviceId))?.status, 'ACTIVE');
  }

  const device = await register();
  const issued = await createDeviceChallenge({
    deviceId: device.deviceId,
    vehicleId: device.input.vehicleId,
    requestedByUserId: device.input.requestedByUserId,
    requestedByMembershipId: device.input.requestedByMembershipId!,
  });
  assert.equal(issued.ok, true);
  const late = await completeDeviceLink(
    {
      deviceId: String(device.deviceId),
      vehicleId: device.input.vehicleId,
      challengeId: issued.challengeId,
      challenge: issued.challenge,
      signature: signCanonicalChallenge(device.key.privateKey, issued.data),
      actorUserId: device.input.requestedByUserId,
      actorMembershipId: device.input.requestedByMembershipId!,
    },
    { now: new Date(issued.expiresAt.getTime() + 1) },
  );
  assert.deepEqual(late, { linked: false, reason: 'INVALID_CHALLENGE' });
});

test('concurrent completion consumes the challenge exactly once', async () => {
  const device = await register();
  const issued = await createDeviceChallenge({
    deviceId: device.deviceId,
    vehicleId: device.input.vehicleId,
    requestedByUserId: device.input.requestedByUserId,
    requestedByMembershipId: device.input.requestedByMembershipId!,
  });
  assert.equal(issued.ok, true);
  const signature = signCanonicalChallenge(device.key.privateKey, issued.data);
  const results = await Promise.all(
    Array.from({ length: 6 }, () =>
      completeDeviceLink({
        deviceId: String(device.deviceId),
        vehicleId: device.input.vehicleId,
        challengeId: issued.challengeId,
        challenge: issued.challenge,
        signature,
        actorUserId: device.input.requestedByUserId,
        actorMembershipId: device.input.requestedByMembershipId!,
      }),
    ),
  );
  assert.equal(results.filter((result) => result.linked).length, 1);
  assert.ok(
    results
      .filter((result) => !result.linked)
      .every(
        (result) =>
          !result.linked &&
          (result.reason === 'INVALID_CHALLENGE' || result.reason === 'DEVICE_NOT_LINKABLE'),
      ),
  );
});

test('revocation actors must come from a verified trusted principal or the system', async () => {
  const device = await register();
  const forged = Object.freeze({
    type: 'SERVICE',
    userId: null,
    service: 'vehicle-service',
  }) as RevocationActor;
  await rejectsWithCode(
    revokeDevice({
      deviceId: String(device.deviceId),
      reason: 'LOST',
      actor: forged,
      requestId: 'r',
    }),
    'UNTRUSTED_REVOCATION_ACTOR',
  );
  assert.throws(
    () => revocationActorFromInternalPrincipal(principal('api-gateway')),
    (error: unknown) =>
      error instanceof DeviceServiceError && error.code === 'UNTRUSTED_REVOCATION_ACTOR',
  );
  assert.throws(() => revocationActorFromInternalPrincipal(principal(), 'not-an-id'));
  await rejectsWithCode(
    revokeDevice({
      deviceId: String(device.deviceId),
      reason: 'because' as never,
      actor: userActor(),
      requestId: 'r',
    }),
    'INVALID_REVOCATION_REQUEST',
  );
  await rejectsWithCode(
    revokeDevice({
      deviceId: String(device.deviceId),
      reason: 'LOST',
      actor: userActor(),
      requestId: 'bad id',
    }),
    'INVALID_REVOCATION_REQUEST',
  );
  await rejectsWithCode(
    revokeDevice({
      deviceId: String(new Types.ObjectId()),
      reason: 'LOST',
      actor: userActor(),
      requestId: 'r',
    }),
    'DEVICE_NOT_FOUND',
  );
  assert.equal((await counts()).revocations, 0);
});

test('device revocation is atomic, terminal, idempotent and preserves the original audit', async () => {
  const device = await linkedDevice();
  const actorUserId = String(new Types.ObjectId());
  const revokedAt = new Date('2026-11-01T10:00:00.000Z');
  const first = await revokeDevice(
    {
      deviceId: String(device.deviceId),
      reason: 'SECURITY_COMPROMISE',
      actor: userActor(actorUserId),
      requestId: 'req-original',
    },
    { now: revokedAt },
  );
  assert.equal(first.created, true);
  assert.equal(first.revocation.targetType, 'DEVICE');
  assert.equal(first.revocation.credentialId, null);
  assert.equal(first.revocation.fingerprint, device.fingerprint);
  assert.equal(String(first.revocation.vehicleId), device.input.vehicleId);
  assert.deepEqual(
    { ...first.revocation.actor, userId: String(first.revocation.actor.userId) },
    { type: 'USER', userId: actorUserId, service: 'vehicle-service' },
  );

  const stored = await DeviceModel.findById(device.deviceId);
  assert.equal(stored?.status, 'REVOKED');
  assert.deepEqual(stored?.revokedAt, revokedAt);
  assert.equal(String(stored?.revocationId), String(first.revocation._id));
  const credential = await DeviceCredentialModel.findById(device.credentialId);
  assert.equal(credential?.status, 'REVOKED');
  assert.equal(String(credential?.revocationId), String(first.revocation._id));
  assert.equal(await findEffectiveDeviceBinding(String(device.deviceId)), null);

  const repeat = await revokeDevice({
    deviceId: String(device.deviceId),
    reason: 'LOST',
    actor: systemRevocationActor(),
    requestId: 'req-repeat',
  });
  assert.equal(repeat.created, false);
  assert.equal(String(repeat.revocation._id), String(first.revocation._id));
  assert.equal(repeat.revocation.reason, 'SECURITY_COMPROMISE');
  assert.equal(repeat.revocation.requestId, 'req-original');
  assert.equal((await counts()).revocations, 1);
  assert.deepEqual(
    await createDeviceChallenge({
      deviceId: device.deviceId,
      vehicleId: device.input.vehicleId,
      requestedByUserId: device.input.requestedByUserId,
      requestedByMembershipId: device.input.requestedByMembershipId!,
    }),
    { ok: false, reason: 'DEVICE_NOT_LINKABLE' },
    'no reactivation path',
  );
});

test('concurrent device revocations create exactly one record', async () => {
  const device = await linkedDevice();
  const outcomes = await Promise.all(
    Array.from({ length: 6 }, (_, index) =>
      revokeDevice({
        deviceId: String(device.deviceId),
        reason: 'LOST',
        actor: userActor(),
        requestId: `req-race-${index}`,
      }),
    ),
  );
  assert.equal(outcomes.filter((outcome) => outcome.created).length, 1);
  assert.equal(new Set(outcomes.map((outcome) => String(outcome.revocation._id))).size, 1);
  assert.equal((await counts()).revocations, 1);
});

test('credential revocation is distinct, membership-checked, idempotent and race-safe', async () => {
  const device = await linkedDevice();
  const other = await register();
  await rejectsWithCode(
    revokeDeviceCredential({
      deviceId: String(other.deviceId),
      credentialId: String(device.credentialId),
      reason: 'LOST',
      actor: userActor(),
      requestId: 'req-wrong-device',
    }),
    'CREDENTIAL_NOT_FOUND',
  );

  const outcomes = await Promise.all(
    Array.from({ length: 5 }, (_, index) =>
      revokeDeviceCredential({
        deviceId: String(device.deviceId),
        credentialId: String(device.credentialId),
        reason: 'SECURITY_COMPROMISE',
        actor: revocationActorFromInternalPrincipal(principal()),
        requestId: `req-cred-${index}`,
      }),
    ),
  );
  assert.equal(outcomes.filter((outcome) => outcome.created).length, 1);
  const record = outcomes[0]!.revocation;
  assert.equal(record.targetType, 'CREDENTIAL');
  assert.equal(String(record.credentialId), String(device.credentialId));
  assert.equal(record.fingerprint, device.fingerprint);
  assert.equal(record.actor.type, 'SERVICE');

  const deviceAfter = await DeviceModel.findById(device.deviceId);
  assert.equal(deviceAfter?.status, 'ACTIVE', 'link state is unchanged');
  assert.equal(
    await findEffectiveDeviceBinding(String(device.deviceId)),
    null,
    'not operational without a usable credential',
  );
  await rejectsWithCode(
    revokeDeviceCredential({
      deviceId: String(other.deviceId),
      credentialId: String(device.credentialId),
      reason: 'LOST',
      actor: userActor(),
      requestId: 'req-wrong-device-again',
    }),
    'CREDENTIAL_NOT_FOUND',
  );

  const deviceRevocation = await revokeDevice({
    deviceId: String(device.deviceId),
    reason: 'REPLACED',
    actor: userActor(),
    requestId: 'req-device-after',
  });
  assert.equal(deviceRevocation.revocation.fingerprint, null);
  const credential = await DeviceCredentialModel.findById(device.credentialId);
  assert.equal(String(credential?.revocationId), String(record._id), 'original audit preserved');

  const cascaded = await linkedDevice();
  const cascade = await revokeDevice({
    deviceId: String(cascaded.deviceId),
    reason: 'LOST',
    actor: userActor(),
    requestId: 'req-cascade',
  });
  const viaCredential = await revokeDeviceCredential({
    deviceId: String(cascaded.deviceId),
    credentialId: String(cascaded.credentialId),
    reason: 'SECURITY_COMPROMISE',
    actor: userActor(),
    requestId: 'req-after-cascade',
  });
  assert.equal(viaCredential.created, false);
  assert.equal(String(viaCredential.revocation._id), String(cascade.revocation._id));
});

test('revocation records are append-only through Mongoose and have no TTL', async () => {
  const device = await register();
  const { revocation } = await revokeDevice({
    deviceId: String(device.deviceId),
    reason: 'ADMINISTRATIVE',
    actor: systemRevocationActor(),
    requestId: 'req-admin',
  });
  const filter = { _id: revocation._id };
  await assert.rejects(
    DeviceRevocationModel.updateOne(filter, { $set: { reason: 'LOST' } }).exec(),
  );
  await assert.rejects(DeviceRevocationModel.findOneAndUpdate(filter, { reason: 'LOST' }).exec());
  await assert.rejects(DeviceRevocationModel.replaceOne(filter, {}).exec());
  await assert.rejects(DeviceRevocationModel.deleteOne(filter).exec());
  await assert.rejects(DeviceRevocationModel.deleteMany({}).exec());
  await assert.rejects(DeviceRevocationModel.findOneAndDelete(filter).exec());
  await assert.rejects(DeviceRevocationModel.bulkWrite([{ deleteOne: { filter } }]));
  const document = await DeviceRevocationModel.findById(revocation._id);
  assert.ok(document);
  await assert.rejects(document.deleteOne());
  document.set('requestId', 'changed');
  await assert.rejects(document.save());

  const persisted = await db().collection('device_revocations').findOne(filter);
  assert.equal(persisted?.reason, 'ADMINISTRATIVE');
  assert.equal(persisted?.actor.type, 'SYSTEM');
  const indexes = await db().collection('device_revocations').listIndexes().toArray();
  assert.ok(indexes.every((index) => index.expireAfterSeconds === undefined));
});

function assertNoKeyMaterial(serialized: string, pems: readonly string[]) {
  assert.equal(/BEGIN|PRIVATE KEY|PUBLIC KEY/.test(serialized), false);
  for (const pem of pems) {
    for (const line of pem.split(/\r?\n/)) {
      if (line.length >= 16 && !line.startsWith('-----')) {
        assert.equal(serialized.includes(line), false, 'report contains key material');
      }
    }
  }
}

async function issueSignedChallenge(device: Awaited<ReturnType<typeof register>>) {
  const issued = await createDeviceChallenge({
    deviceId: device.deviceId,
    vehicleId: device.input.vehicleId,
    requestedByUserId: device.input.requestedByUserId,
    requestedByMembershipId: device.input.requestedByMembershipId!,
  });
  assert.equal(issued.ok, true);
  return {
    deviceId: String(device.deviceId),
    vehicleId: device.input.vehicleId,
    challengeId: issued.challengeId,
    challenge: issued.challenge,
    data: issued.data,
    signature: signCanonicalChallenge(device.key.privateKey, issued.data),
    actorUserId: device.input.requestedByUserId,
    actorMembershipId: device.input.requestedByMembershipId!,
  };
}

test('concurrent link completion and full device revocation always end REVOKED and unusable', async () => {
  const outcomes = { linkedBeforeRevocation: 0, rejected: 0 };
  for (let round = 0; round < 8; round += 1) {
    const device = await register();
    const proof = await issueSignedChallenge(device);
    const [link, revocation] = await Promise.all([
      completeDeviceLink(proof),
      revokeDevice({
        deviceId: String(device.deviceId),
        reason: 'SECURITY_COMPROMISE',
        actor: userActor(),
        requestId: `req-link-race-${round}`,
      }),
    ]);
    assert.equal(revocation.created, true);
    const stored = await db().collection('devices').findOne({ _id: device.deviceId });
    const credential = await db()
      .collection('device_credentials')
      .findOne({ _id: device.credentialId });
    assert.equal(stored?.status, 'REVOKED');
    assert.equal(String(stored?.revocationId), String(revocation.revocation._id));
    assert.equal(credential?.status, 'REVOKED');
    assert.equal(String(credential?.revocationId), String(revocation.revocation._id));
    assert.equal(await findEffectiveDeviceBinding(String(device.deviceId)), null);
    if (link.linked) {
      outcomes.linkedBeforeRevocation += 1;
      assert.ok(stored?.linkedAt instanceof Date);
    } else {
      outcomes.rejected += 1;
      assert.ok(
        ['CREDENTIAL_UNAVAILABLE', 'DEVICE_NOT_LINKABLE', 'INVALID_CHALLENGE'].includes(
          link.reason,
        ),
      );
      assert.equal(stored?.linkedAt ?? null, null);
    }
    assert.deepEqual(await completeDeviceLink(proof), {
      linked: false,
      reason: 'DEVICE_NOT_LINKABLE',
    });
  }
  assert.equal(outcomes.linkedBeforeRevocation + outcomes.rejected, 8);
});

test('concurrent link completion and credential revocation never yield an effective binding', async () => {
  for (let round = 0; round < 8; round += 1) {
    const device = await register();
    const proof = await issueSignedChallenge(device);
    const [link, revocation] = await Promise.all([
      completeDeviceLink(proof),
      revokeDeviceCredential({
        deviceId: String(device.deviceId),
        credentialId: String(device.credentialId),
        reason: 'LOST',
        actor: userActor(),
        requestId: `req-credential-race-${round}`,
      }),
    ]);
    assert.equal(revocation.created, true);
    const stored = await db().collection('devices').findOne({ _id: device.deviceId });
    const credential = await db()
      .collection('device_credentials')
      .findOne({ _id: device.credentialId });
    assert.equal(credential?.status, 'REVOKED');
    assert.equal(await findEffectiveDeviceBinding(String(device.deviceId)), null);
    if (link.linked) {
      assert.equal(stored?.status, 'ACTIVE', 'link committed before the revocation');
    } else {
      assert.equal(link.reason, 'CREDENTIAL_UNAVAILABLE');
      assert.equal(stored?.status, 'PENDING');
      assert.equal(stored?.linkedByUserId, null);
    }
  }
});

test('a challenge bound to a credential other than the current one never completes', async () => {
  const device = await register();
  const proof = await issueSignedChallenge(device);
  await revokeDeviceCredential({
    deviceId: String(device.deviceId),
    credentialId: String(device.credentialId),
    reason: 'REPLACED',
    actor: userActor(),
    requestId: 'req-replaced',
  });
  // Raw fixture standing in for a future rotation API: a new ACTIVE credential for the device.
  const replacement = keyPair();
  const replacementKey = parseDevicePublicKey(replacement.pem);
  const replacementId = new Types.ObjectId();
  await db().collection('device_credentials').insertOne({
    _id: replacementId,
    deviceId: device.deviceId,
    keyId: 'dk_REPLACEMENTxxxxxxxxxxx',
    algorithm: 'Ed25519',
    publicKey: replacementKey.publicKeyPem,
    fingerprint: replacementKey.fingerprint,
    status: 'ACTIVE',
    activatedAt: new Date(),
    expiresAt: null,
    revokedAt: null,
    revocationId: null,
    createdAt: new Date(),
    updatedAt: new Date(),
  });
  assert.deepEqual(await completeDeviceLink(proof), {
    linked: false,
    reason: 'CREDENTIAL_UNAVAILABLE',
  });
  assert.deepEqual(
    await completeDeviceLink({
      ...proof,
      signature: signCanonicalChallenge(replacement.privateKey, proof.data),
    }),
    { linked: false, reason: 'CREDENTIAL_UNAVAILABLE' },
    'the current credential cannot satisfy a challenge bound to the revoked one',
  );
  assert.equal((await DeviceModel.findById(device.deviceId))?.status, 'PENDING');

  const current = await createDeviceChallenge({
    deviceId: device.deviceId,
    vehicleId: device.input.vehicleId,
    requestedByUserId: device.input.requestedByUserId,
    requestedByMembershipId: device.input.requestedByMembershipId!,
  });
  assert.equal(current.ok, true);
  const rawChallenge = await db()
    .collection(DeviceLinkChallengeModel.collection.name)
    .findOne({ _id: new Types.ObjectId(current.challengeId) });
  assert.equal(String(rawChallenge?.credentialId), String(replacementId));
  assert.deepEqual(
    await completeDeviceLink({
      deviceId: String(device.deviceId),
      vehicleId: device.input.vehicleId,
      challengeId: current.challengeId,
      challenge: current.challenge,
      signature: signCanonicalChallenge(device.key.privateKey, current.data),
      actorUserId: device.input.requestedByUserId,
      actorMembershipId: device.input.requestedByMembershipId!,
    }),
    { linked: false, reason: 'INVALID_PROOF' },
    'the revoked key cannot satisfy a challenge bound to the current credential',
  );
});

test('REVOKED devices and credentials are terminal through every Mongoose write path', async () => {
  const device = await linkedDevice();
  await revokeDevice({
    deviceId: String(device.deviceId),
    reason: 'LOST',
    actor: userActor(),
    requestId: 'req-terminal',
  });

  const revokedDevice = await DeviceModel.findById(device.deviceId);
  assert.ok(revokedDevice);
  revokedDevice.status = 'ACTIVE';
  revokedDevice.revokedAt = null;
  revokedDevice.revocationId = null;
  await assert.rejects(revokedDevice.save(), /REVOKED devices are terminal/);

  const revokedCredential = await DeviceCredentialModel.findById(device.credentialId);
  assert.ok(revokedCredential);
  revokedCredential.status = 'ACTIVE';
  revokedCredential.revokedAt = null;
  revokedCredential.revocationId = null;
  await assert.rejects(revokedCredential.save(), /REVOKED credentials are terminal/);

  const reactivateDevice = {
    $set: { status: 'ACTIVE' as const, revokedAt: null, revocationId: null },
  };
  await assert.rejects(
    DeviceModel.updateOne({ _id: device.deviceId }, reactivateDevice).exec(),
    isDeviceWriteProtectionError,
  );
  await assert.rejects(
    DeviceModel.updateMany({ _id: device.deviceId }, reactivateDevice).exec(),
    isDeviceWriteProtectionError,
  );
  await assert.rejects(
    DeviceModel.findOneAndUpdate({ _id: device.deviceId }, reactivateDevice).exec(),
    isDeviceWriteProtectionError,
  );
  await assert.rejects(
    DeviceModel.updateOne({ _id: device.deviceId }, { $unset: { revokedAt: 1 } }).exec(),
    isDeviceWriteProtectionError,
  );
  await assert.rejects(
    DeviceModel.updateOne(
      { _id: device.deviceId },
      [{ $set: { status: 'ACTIVE', revokedAt: null, revocationId: null } }],
      { updatePipeline: true },
    ).exec(),
    isDeviceWriteProtectionError,
  );
  assert.equal(
    (
      await DeviceModel.updateOne(
        { _id: device.deviceId },
        {
          $set: {
            status: 'ACTIVE',
            linkedByUserId: new Types.ObjectId(device.input.requestedByUserId),
            linkedAt: new Date(),
          },
        },
      )
    ).matchedCount,
    0,
    'a link-shaped update never matches a REVOKED device',
  );
  await assert.rejects(
    DeviceCredentialModel.updateOne(
      { _id: device.credentialId },
      { $set: { status: 'ACTIVE', revokedAt: null, revocationId: null } },
    ).exec(),
    (error: unknown) => error instanceof DeviceCredentialWriteProtectionError,
  );
  assert.equal(
    (
      await DeviceCredentialModel.updateOne(
        { _id: device.credentialId },
        { $set: { status: 'REVOKED', revokedAt: new Date(), revocationId: new Types.ObjectId() } },
      )
    ).matchedCount,
    0,
    'a revocation-shaped update never overwrites a REVOKED credential',
  );
  assert.equal(
    (await DeviceModel.updateOne({ _id: device.deviceId }, { $set: { lastSeenAt: new Date() } }))
      .matchedCount,
    1,
    'non-lifecycle metadata stays writable',
  );

  const raw = await db().collection('devices').findOne({ _id: device.deviceId });
  assert.equal(raw?.status, 'REVOKED');
  const rawCredential = await db()
    .collection('device_credentials')
    .findOne({ _id: device.credentialId });
  assert.equal(rawCredential?.status, 'REVOKED');
  assert.deepEqual(
    await createDeviceChallenge({
      deviceId: device.deviceId,
      vehicleId: device.input.vehicleId,
      requestedByUserId: device.input.requestedByUserId,
      requestedByMembershipId: device.input.requestedByMembershipId!,
    }),
    { ok: false, reason: 'DEVICE_NOT_LINKABLE' },
  );
});

test('protected Device fields reject forbidden Mongoose mutations in PENDING, ACTIVE and REVOKED', async () => {
  const pending = await register();
  const active = await linkedDevice();
  const revoked = await linkedDevice();
  await revokeDevice({
    deviceId: String(revoked.deviceId),
    reason: 'LOST',
    actor: systemRevocationActor(),
    requestId: 'req-protected-paths',
  });

  const someId = () => new Types.ObjectId();
  const forbiddenUpdates: Array<[string, Record<string, unknown>]> = [
    ['reassign vehicleId', { $set: { vehicleId: someId() } }],
    ['remove vehicleId', { $unset: { vehicleId: 1 } }],
    ['change identifier', { $set: { identifier: 'hijacked-identifier' } }],
    ['change requester', { $set: { requestedByUserId: someId() } }],
    ['clear enrollment membership', { $set: { requestedByMembershipId: null } }],
    ['overwrite link actor', { $set: { linkedByUserId: someId() } }],
    ['remove linkedAt', { $unset: { linkedAt: 1 } }],
    ['stamp linkedAt', { $currentDate: { linkedAt: true } }],
    ['revert to PENDING', { $set: { status: 'PENDING' } }],
    ['status-only link', { $set: { status: 'ACTIVE' } }],
    ['link without actor', { $set: { status: 'ACTIVE', linkedAt: new Date() } }],
    [
      'link with null actor',
      { $set: { status: 'ACTIVE', linkedByUserId: null, linkedAt: new Date() } },
    ],
    ['link audit without status', { $set: { linkedByUserId: someId(), linkedAt: new Date() } }],
    [
      'link plus metadata',
      {
        $set: {
          status: 'ACTIVE',
          linkedByUserId: someId(),
          linkedAt: new Date(),
          'metadata.name': 'x',
        },
      },
    ],
    [
      'revocation clearing link audit',
      {
        $set: { status: 'REVOKED', revokedAt: new Date(), revocationId: someId(), linkedAt: null },
      },
    ],
    ['revocation without revocationId', { $set: { status: 'REVOKED', revokedAt: new Date() } }],
    ['alter revokedAt', { $set: { revokedAt: new Date() } }],
    ['remove revocationId', { $unset: { revocationId: 1 } }],
    ['other operator on status', { $max: { status: 'REVOKED' } }],
    ['rename protected source', { $rename: { linkedAt: 'formerLinkedAt' } }],
    ['rename onto protected destination', { $rename: { lastSeenAt: 'status' } }],
    ['setOnInsert protected path', { $setOnInsert: { vehicleId: someId() } }],
    ['top-level protected path', { status: 'ACTIVE' }],
    ['nested protected path', { $set: { 'linkedAt.at': new Date() } }],
  ];
  const neutral = { $set: { lastSeenAt: new Date() } };

  for (const device of [pending, active, revoked]) {
    const filter = { _id: device.deviceId };
    const before = await rawDevice(device.deviceId);
    assert.ok(before);

    for (const [label, update] of forbiddenUpdates) {
      await assert.rejects(
        DeviceModel.updateOne(filter, update as never).exec(),
        isDeviceWriteProtectionError,
        `updateOne: ${label}`,
      );
      await assert.rejects(
        DeviceModel.updateMany(filter, update as never).exec(),
        isDeviceWriteProtectionError,
        `updateMany: ${label}`,
      );
      await assert.rejects(
        DeviceModel.findOneAndUpdate(filter, update as never).exec(),
        isDeviceWriteProtectionError,
        `findOneAndUpdate: ${label}`,
      );
    }
    await assert.rejects(
      DeviceModel.findByIdAndUpdate(device.deviceId, { $set: { vehicleId: someId() } }).exec(),
      isDeviceWriteProtectionError,
    );
    await assert.rejects(
      DeviceModel.updateOne(filter, [{ $set: { lastSeenAt: '$$NOW' } }], {
        updatePipeline: true,
      }).exec(),
      isDeviceWriteProtectionError,
      'pipelines are rejected even on unprotected paths',
    );
    await assert.rejects(
      DeviceModel.updateOne(filter, neutral, { upsert: true }).exec(),
      isDeviceWriteProtectionError,
    );
    await assert.rejects(
      DeviceModel.findOneAndUpdate(filter, neutral, { upsert: true }).exec(),
      isDeviceWriteProtectionError,
    );
    await assert.rejects(
      DeviceModel.updateOne(filter, neutral, { overwriteImmutable: true }).exec(),
      isDeviceWriteProtectionError,
    );
    await assert.rejects(
      DeviceModel.replaceOne(filter, { ...before } as never).exec(),
      isDeviceWriteProtectionError,
    );
    await assert.rejects(
      DeviceModel.findOneAndReplace(filter, { ...before } as never).exec(),
      isDeviceWriteProtectionError,
    );
    await assert.rejects(
      DeviceModel.bulkWrite([{ updateOne: { filter, update: neutral } }]),
      isDeviceWriteProtectionError,
    );
    await assert.rejects(
      DeviceModel.bulkWrite([{ updateOne: { filter, update: { $set: { status: 'ACTIVE' } } } }]),
      isDeviceWriteProtectionError,
    );
    const loaded = await DeviceModel.findById(device.deviceId);
    assert.ok(loaded);
    await assert.rejects(
      loaded.updateOne({ $set: { status: 'PENDING' } }).exec(),
      isDeviceWriteProtectionError,
    );
    loaded.set('lastSeenAt', new Date());
    await assert.rejects(DeviceModel.bulkSave([loaded]), isDeviceWriteProtectionError);

    const saveMutations: Array<[string, (doc: NonNullable<typeof loaded>) => void]> = [
      ['status', (doc) => doc.set('status', doc.status === 'ACTIVE' ? 'PENDING' : 'ACTIVE')],
      ['linkedByUserId', (doc) => doc.set('linkedByUserId', someId())],
      ['linkedAt', (doc) => doc.set('linkedAt', doc.linkedAt ? null : new Date())],
      ['revokedAt', (doc) => doc.set('revokedAt', new Date())],
      ['revocationId', (doc) => doc.set('revocationId', doc.revocationId ? null : someId())],
      [
        'full link through save',
        (doc) => {
          doc.set('status', 'ACTIVE');
          doc.set('linkedByUserId', doc.requestedByUserId);
          doc.set('linkedAt', new Date());
        },
      ],
    ];
    for (const [label, mutate] of saveMutations) {
      const doc = await DeviceModel.findById(device.deviceId);
      assert.ok(doc);
      mutate(doc);
      await assert.rejects(
        doc.save(),
        (error: unknown) => error instanceof Error,
        `save: ${label}`,
      );
      const unvalidated = await DeviceModel.findById(device.deviceId);
      assert.ok(unvalidated);
      mutate(unvalidated);
      await assert.rejects(
        unvalidated.save({ validateBeforeSave: false }),
        isDeviceWriteProtectionError,
        `save without validation: ${label}`,
      );
    }

    const immutable = await DeviceModel.findById(device.deviceId);
    assert.ok(immutable);
    immutable.set('vehicleId', someId());
    immutable.set('identifier', 'hijacked-identifier');
    immutable.set('requestedByUserId', someId());
    immutable.set('requestedByMembershipId', someId());
    assert.ok(immutable.vehicleId?.equals(before.vehicleId));
    await immutable.save();

    assert.deepEqual(await rawDevice(device.deviceId), before, 'raw document is unchanged');
  }

  const revokedDoc = await DeviceModel.findById(revoked.deviceId);
  assert.ok(revokedDoc);
  revokedDoc.set('metadata.name', 'after revocation');
  await assert.rejects(revokedDoc.save(), /REVOKED devices are terminal/);
  const revokedMetadata = await DeviceModel.updateOne(
    { _id: revoked.deviceId },
    { $set: { 'metadata.name': 'after revocation' } },
  );
  assert.equal(revokedMetadata.matchedCount, 0, 'metadata never matches a REVOKED device');
  assert.equal((await rawDevice(revoked.deviceId))?.metadata?.name ?? null, null);

  for (const device of [pending, active]) {
    const doc = await DeviceModel.findById(device.deviceId);
    assert.ok(doc);
    doc.set('metadata.name', 'saved name');
    await doc.save();
    assert.equal((await rawDevice(device.deviceId))?.metadata?.name, 'saved name');
  }

  const forged = new DeviceModel({
    identifier: 'forged-active-device',
    vehicleId: someId(),
    requestedByUserId: someId(),
    status: 'ACTIVE',
    linkedByUserId: someId(),
    linkedAt: new Date(),
  });
  await assert.rejects(forged.save({ validateBeforeSave: false }), isDeviceWriteProtectionError);
  await assert.rejects(
    DeviceModel.insertMany([
      { identifier: 'bulk-inserted-device', vehicleId: someId(), requestedByUserId: someId() },
    ]),
    isDeviceWriteProtectionError,
  );
  assert.equal(
    await db()
      .collection('devices')
      .countDocuments({ identifier: { $in: ['forged-active-device', 'bulk-inserted-device'] } }),
    0,
  );
});

test('Mongoose never deletes devices, so their identity, credentials and revocation audit survive', async () => {
  const pending = await register();
  const active = await linkedDevice();
  const revoked = await linkedDevice();
  await revokeDevice({
    deviceId: String(revoked.deviceId),
    reason: 'REPLACED',
    actor: systemRevocationActor(),
    requestId: 'req-no-delete',
  });
  const snapshotAll = async () => ({
    devices: await db().collection('devices').find({}).sort({ _id: 1 }).toArray(),
    credentials: await db().collection('device_credentials').find({}).sort({ _id: 1 }).toArray(),
    revocations: await db().collection('device_revocations').find({}).sort({ _id: 1 }).toArray(),
  });
  const before = await snapshotAll();
  assert.equal(before.devices.length, 3);

  await assert.rejects(DeviceModel.deleteMany({}).exec(), isDeviceWriteProtectionError);
  for (const device of [pending, active, revoked]) {
    const filter = { _id: device.deviceId };
    await assert.rejects(DeviceModel.deleteOne(filter).exec(), isDeviceWriteProtectionError);
    await assert.rejects(DeviceModel.deleteMany(filter).exec(), isDeviceWriteProtectionError);
    await assert.rejects(DeviceModel.findOneAndDelete(filter).exec(), isDeviceWriteProtectionError);
    await assert.rejects(
      DeviceModel.findByIdAndDelete(device.deviceId).exec(),
      isDeviceWriteProtectionError,
    );
    await assert.rejects(
      DeviceModel.bulkWrite([{ deleteOne: { filter } }]),
      isDeviceWriteProtectionError,
    );
    const loaded = await DeviceModel.findById(device.deviceId);
    assert.ok(loaded);
    await assert.rejects(loaded.deleteOne(), isDeviceWriteProtectionError);
  }
  assert.deepEqual(await snapshotAll(), before);

  for (const device of [pending, active, revoked]) {
    await rejectsWithCode(
      registerDevice({
        identifier: device.input.identifier,
        publicKey: keyPair().pem,
        vehicleId: String(new Types.ObjectId()),
        requestedByUserId: String(new Types.ObjectId()),
        requestedByMembershipId: String(new Types.ObjectId()),
      }),
      'DEVICE_ALREADY_REGISTERED',
    );
  }
  assert.deepEqual(await snapshotAll(), before, 'identifiers stay globally reserved');
});

test('link and revocation transitions are atomic on persisted state and preserve audit', async () => {
  const pending = await register();
  const linkShape = (actor: string | Types.ObjectId) => ({
    $set: {
      status: 'ACTIVE' as const,
      linkedByUserId: new Types.ObjectId(String(actor)),
      linkedAt: new Date(),
    },
  });

  const otherActor = await DeviceModel.updateOne(
    { _id: pending.deviceId },
    linkShape(new Types.ObjectId()),
  );
  assert.equal(otherActor.matchedCount, 0, 'only the original requester can be the link actor');
  await assert.rejects(
    DeviceModel.updateMany(
      { _id: pending.deviceId },
      linkShape(pending.input.requestedByUserId),
    ).exec(),
    isDeviceWriteProtectionError,
    'transitions apply to a single document',
  );
  const pendingRaw = await rawDevice(pending.deviceId);
  assert.equal(pendingRaw?.status, 'PENDING');
  assert.equal(pendingRaw?.linkedByUserId, null);
  assert.equal(pendingRaw?.linkedAt, null);

  const active = await linkedDevice();
  const activeBefore = await rawDevice(active.deviceId);
  assert.ok(activeBefore);
  assert.ok(activeBefore.linkedAt instanceof Date);
  const relink = await DeviceModel.updateOne(
    { _id: active.deviceId },
    linkShape(active.input.requestedByUserId),
  );
  assert.equal(relink.matchedCount, 0, 'established link audit is never overwritten');
  assert.deepEqual(await rawDevice(active.deviceId), activeBefore);

  await revokeDevice({
    deviceId: String(active.deviceId),
    reason: 'SECURITY_COMPROMISE',
    actor: systemRevocationActor(),
    requestId: 'req-preserve-link',
  });
  const revokedRaw = await rawDevice(active.deviceId);
  assert.equal(revokedRaw?.status, 'REVOKED');
  assert.ok(revokedRaw?.linkedByUserId.equals(activeBefore.linkedByUserId));
  assert.equal(revokedRaw?.linkedAt.getTime(), activeBefore.linkedAt.getTime());
  assert.ok(revokedRaw?.vehicleId.equals(activeBefore.vehicleId));

  const secondRevocation = await DeviceModel.updateOne(
    { _id: active.deviceId },
    { $set: { status: 'REVOKED', revokedAt: new Date(), revocationId: new Types.ObjectId() } },
  );
  assert.equal(secondRevocation.matchedCount, 0, 'revocation audit is never rewritten');
  assert.deepEqual(await rawDevice(active.deviceId), revokedRaw);
});

test('a document loaded before a concurrent revocation cannot persist stale or protected changes', async () => {
  const device = await linkedDevice();
  const staleMetadata = await DeviceModel.findById(device.deviceId);
  const staleStatus = await DeviceModel.findById(device.deviceId);
  const staleLink = await DeviceModel.findById(device.deviceId);
  assert.ok(staleMetadata && staleStatus && staleLink);
  assert.equal(staleMetadata.status, 'ACTIVE');

  await revokeDevice({
    deviceId: String(device.deviceId),
    reason: 'LOST',
    actor: userActor(device.input.requestedByUserId),
    requestId: 'req-concurrent-save',
  });
  const revokedRaw = await rawDevice(device.deviceId);
  assert.equal(revokedRaw?.status, 'REVOKED');

  staleMetadata.set('metadata.name', 'stale write');
  await assert.rejects(
    staleMetadata.save(),
    (error: unknown) => error instanceof mongoose.Error.DocumentNotFoundError,
  );
  staleStatus.set('status', 'PENDING');
  await assert.rejects(
    staleStatus.save({ validateBeforeSave: false }),
    isDeviceWriteProtectionError,
  );
  staleLink.set('linkedAt', null);
  staleLink.set('linkedByUserId', null);
  await assert.rejects(staleLink.save({ validateBeforeSave: false }), isDeviceWriteProtectionError);

  assert.deepEqual(await rawDevice(device.deviceId), revokedRaw);
});

test('after a lost link response the persisted state is recovered by query, never by reusing challenges', async () => {
  const device = await register();
  const challengeInput = {
    deviceId: device.deviceId,
    vehicleId: device.input.vehicleId,
    requestedByUserId: device.input.requestedByUserId,
    requestedByMembershipId: device.input.requestedByMembershipId!,
  };

  const abandoned = await createDeviceChallenge(challengeInput);
  assert.equal(abandoned.ok, true);
  assert.equal((await getInternalDeviceById(String(device.deviceId)))?.status, 'PENDING');
  const fresh = await createDeviceChallenge(challengeInput);
  assert.equal(fresh.ok, true);
  const linkInput = (issued: typeof fresh) => {
    assert.equal(issued.ok, true);
    return {
      deviceId: String(device.deviceId),
      vehicleId: device.input.vehicleId,
      challengeId: issued.challengeId,
      challenge: issued.challenge,
      signature: signCanonicalChallenge(device.key.privateKey, issued.data),
      actorUserId: device.input.requestedByUserId,
      actorMembershipId: device.input.requestedByMembershipId!,
    };
  };
  assert.deepEqual(await completeDeviceLink(linkInput(abandoned)), {
    linked: false,
    reason: 'INVALID_CHALLENGE',
  });

  const delivered = await completeDeviceLink(linkInput(fresh));
  assert.equal(delivered.linked, true);
  const linkedRaw = await rawDevice(device.deviceId);

  const observed = await getInternalDeviceById(String(device.deviceId));
  assert.equal(observed?.status, 'ACTIVE');
  assert.equal(observed?.operational, true);
  assert.equal(observed?.linkedAt, linkedRaw?.linkedAt.toISOString());

  const replay = await completeDeviceLink(linkInput(fresh));
  assert.equal(replay.linked, false, 'a consumed challenge never links again');
  assert.deepEqual(await createDeviceChallenge(challengeInput), {
    ok: false,
    reason: 'DEVICE_NOT_LINKABLE',
  });
  assert.deepEqual(await rawDevice(device.deviceId), linkedRaw);
  assert.equal(
    await db()
      .collection(DeviceLinkChallengeModel.collection.name)
      .countDocuments({ deviceId: device.deviceId, usedAt: null }),
    0,
  );
});

test('findEffectiveDeviceBinding denies inconsistent states and unusable credentials', async () => {
  const baseline = await linkedDevice();
  const binding = await findEffectiveDeviceBinding(String(baseline.deviceId));
  assert.equal(binding?.credentialId, String(baseline.credentialId));
  assert.ok(Object.isFrozen(binding));
  assert.equal(await findEffectiveDeviceBinding('not-an-object-id'), null);
  assert.equal(await findEffectiveDeviceBinding(String(new Types.ObjectId())), null);
  assert.equal(await findEffectiveDeviceBinding(String((await register()).deviceId)), null);

  const cases: Array<[string, (device: Awaited<ReturnType<typeof register>>) => Promise<unknown>]> =
    [
      [
        'ACTIVE device carrying revokedAt',
        (device) =>
          db()
            .collection('devices')
            .updateOne({ _id: device.deviceId }, { $set: { revokedAt: new Date() } }),
      ],
      [
        'ACTIVE device carrying revocationId',
        (device) =>
          db()
            .collection('devices')
            .updateOne({ _id: device.deviceId }, { $set: { revocationId: new Types.ObjectId() } }),
      ],
      [
        'ACTIVE device without vehicle',
        (device) =>
          db()
            .collection('devices')
            .updateOne({ _id: device.deviceId }, { $set: { vehicleId: null } }),
      ],
      [
        'ACTIVE device without link actor',
        (device) =>
          db()
            .collection('devices')
            .updateOne({ _id: device.deviceId }, { $set: { linkedByUserId: null } }),
      ],
      [
        'unknown device status',
        (device) =>
          db()
            .collection('devices')
            .updateOne({ _id: device.deviceId }, { $set: { status: 'LINKED' } }),
      ],
      [
        'expired credential',
        (device) =>
          db()
            .collection('device_credentials')
            .updateOne(
              { _id: device.credentialId },
              { $set: { expiresAt: new Date(Date.now() - 1) } },
            ),
      ],
      [
        'credential not yet activated',
        (device) =>
          db()
            .collection('device_credentials')
            .updateOne(
              { _id: device.credentialId },
              { $set: { activatedAt: new Date(Date.now() + 60_000) } },
            ),
      ],
      [
        'ACTIVE credential carrying revocation fields',
        (device) =>
          db()
            .collection('device_credentials')
            .updateOne(
              { _id: device.credentialId },
              { $set: { revokedAt: new Date(), revocationId: new Types.ObjectId() } },
            ),
      ],
      [
        'credential with an unexpected algorithm',
        (device) =>
          db()
            .collection('device_credentials')
            .updateOne({ _id: device.credentialId }, { $set: { algorithm: 'RSA' } }),
      ],
      [
        'credential owned by another device',
        (device) =>
          db()
            .collection('device_credentials')
            .updateOne({ _id: device.credentialId }, { $set: { deviceId: new Types.ObjectId() } }),
      ],
      [
        'two ACTIVE credentials without the unique partial index',
        async (device) => {
          await db()
            .collection('device_credentials')
            .dropIndex('device_credential_active_device_unique');
          const extra = parseDevicePublicKey(keyPair().pem);
          await db()
            .collection('device_credentials')
            .insertOne({
              deviceId: device.deviceId,
              keyId: 'dk_SECONDACTIVExxxxxxxxx',
              algorithm: 'Ed25519',
              publicKey: extra.publicKeyPem,
              fingerprint: extra.fingerprint,
              status: 'ACTIVE',
              activatedAt: new Date(Date.now() - 1_000),
              expiresAt: null,
              revokedAt: null,
              revocationId: null,
            });
        },
      ],
    ];
  try {
    for (const [label, mutate] of cases) {
      const device = await linkedDevice();
      assert.ok(await findEffectiveDeviceBinding(String(device.deviceId)), label);
      await mutate(device);
      assert.equal(await findEffectiveDeviceBinding(String(device.deviceId)), null, label);
    }
  } finally {
    await db().collection('device_credentials').deleteMany({});
    await DeviceCredentialModel.createIndexes();
  }
  await assertCriticalDeviceIndexes(db());
});

async function insertLegacyDevice(fields: Record<string, unknown>) {
  const _id = new Types.ObjectId();
  await db()
    .collection('devices')
    .insertOne({
      _id,
      identifier: `legacy-${_id}`,
      algorithm: 'Ed25519',
      vehicleId: new Types.ObjectId(),
      linkedByUserId: null,
      status: 'PENDING',
      lastSeenAt: null,
      createdAt: new Date('2026-01-01T00:00:00.000Z'),
      updatedAt: new Date('2026-01-01T00:00:00.000Z'),
      ...fields,
    });
  return _id;
}

test('migration is explicit, idempotent, never invents history and leaves legacy keys untouched', async () => {
  const pendingKey = keyPair();
  const activeKey = keyPair();
  const revokedKey = keyPair();
  const pendingId = await insertLegacyDevice({ publicKey: pendingKey.pem });
  const activeId = await insertLegacyDevice({
    publicKey: activeKey.pem,
    status: 'ACTIVE',
    linkedByUserId: new Types.ObjectId(),
  });
  const revocationId = new Types.ObjectId();
  const revokedAt = new Date('2026-02-01T00:00:00.000Z');
  const revokedId = await insertLegacyDevice({
    publicKey: revokedKey.pem,
    status: 'REVOKED',
    revokedAt,
    revocationId,
  });
  await db()
    .collection('device_revocations')
    .insertOne({
      _id: revocationId,
      targetType: 'DEVICE',
      deviceId: revokedId,
      credentialId: null,
      fingerprint: null,
      vehicleId: null,
      reason: 'ADMINISTRATIVE',
      actor: { type: 'SYSTEM', userId: null, service: null },
      requestId: 'legacy-evidence',
      revokedAt,
      createdAt: revokedAt,
    });

  const preflight = await inspectDeviceMigrationPreflight(db());
  assert.equal(preflight.canMigrateSafely, true);
  assert.equal(preflight.legacyDevicesPendingCredential.length, 3);
  assert.deepEqual(
    preflight.insufficientLinkHistoryDeviceIds.sort(),
    [String(activeId), String(pendingId)].sort(),
  );
  assert.equal(JSON.stringify(preflight).includes('BEGIN'), false);
  assert.equal((await counts()).credentials, 0, 'preflight is read-only');
  await assert.rejects(() => assertDeviceDatabaseReady(), /migration has not been applied/);

  const report = await applyDeviceFoundationMigration(db());
  assert.equal(report.migrationRecorded, true);
  assert.equal(report.legacyDevicesAlreadyMigrated.length, 3);
  assertNoKeyMaterial(JSON.stringify(report), [pendingKey.pem, activeKey.pem, revokedKey.pem]);
  await assertDeviceDatabaseReady();
  assert.equal((await counts()).revocations, 1, 'no audit record is invented');
  const revokedRaw = await db().collection('devices').findOne({ _id: revokedId });
  assert.equal(revokedRaw?.status, 'REVOKED');
  assert.equal(revokedRaw?.linkedByUserId, null, 'no actor is invented');
  assert.equal(
    await findEffectiveDeviceBinding(String(revokedId)),
    null,
    'revoked devices never gain a usable credential',
  );
  assert.equal(
    await DeviceCredentialModel.countDocuments({ deviceId: revokedId, status: 'ACTIVE' }),
    0,
  );
  const legacyBinding = await findEffectiveDeviceBinding(String(activeId));
  assert.equal(legacyBinding?.linkedAt, null, 'missing link date stays null, never invented');

  const credentials = await db().collection('device_credentials').find().toArray();
  const byDevice = new Map(
    credentials.map((credential) => [String(credential.deviceId), credential]),
  );
  assert.equal(byDevice.get(String(pendingId))?.status, 'ACTIVE');
  assert.equal(
    byDevice.get(String(pendingId))?.fingerprint,
    parseDevicePublicKey(pendingKey.pem).fingerprint,
  );
  assert.deepEqual(
    byDevice.get(String(pendingId))?.activatedAt,
    new Date('2026-01-01T00:00:00.000Z'),
  );
  assert.equal(byDevice.get(String(revokedId))?.status, 'REVOKED');
  assert.deepEqual(byDevice.get(String(revokedId))?.revokedAt, revokedAt);
  assert.equal(String(byDevice.get(String(revokedId))?.revocationId), String(revocationId));

  const legacy = await db().collection('devices').findOne({ _id: pendingId });
  assert.equal(legacy?.publicKey, pendingKey.pem);
  assert.equal(legacy?.requestedByUserId, undefined, 'requester is not invented');
  const active = await db().collection('devices').findOne({ _id: activeId });
  assert.equal(active?.linkedAt, undefined, 'link date is not invented');

  await revokeDeviceCredential({
    deviceId: String(activeId),
    credentialId: String(byDevice.get(String(activeId))?._id),
    reason: 'SECURITY_COMPROMISE',
    actor: userActor(),
    requestId: 'req-post-migration',
  });
  const keyIdsBefore = credentials.map((credential) => credential.keyId).sort();
  const storedBefore = await db()
    .collection('device_credentials')
    .find()
    .sort({ _id: 1 })
    .toArray();
  await applyDeviceFoundationMigration(db(), {
    now: new Date('2030-01-01T00:00:00.000Z'),
    generateKeyId: () => 'dk_MUSTNOTBEWRITTENxxxx',
  });
  const after = await db().collection('device_credentials').find().sort({ _id: 1 }).toArray();
  assert.deepEqual(after, storedBefore, 'a repeated migration never rewrites credentials');
  assert.deepEqual(after.map((credential) => credential.keyId).sort(), keyIdsBefore);
  assert.equal(
    after.find((credential) => String(credential.deviceId) === String(activeId))?.status,
    'REVOKED',
    'revoked credentials are not resurrected',
  );
  const pendingRaw = await db().collection('devices').findOne({ _id: pendingId });
  assert.deepEqual(
    await createDeviceChallenge({
      deviceId: pendingId,
      vehicleId: String(pendingRaw?.vehicleId),
      requestedByUserId: new Types.ObjectId(),
      requestedByMembershipId: new Types.ObjectId(),
    }),
    { ok: false, reason: 'UNVERIFIABLE_ENROLLMENT_CONTEXT' },
    'legacy PENDING devices without requester/membership context cannot request a challenge',
  );
});

test('an interrupted migration resumes without duplicating credentials', async () => {
  await insertLegacyDevice({ publicKey: keyPair().pem });
  await insertLegacyDevice({ publicKey: keyPair().pem });
  let created = 0;
  await assert.rejects(
    applyDeviceFoundationMigration(db(), {
      onStep: (step) => {
        if (step === 'after_credential' && (created += 1) === 1) throw new Error('crash');
      },
    }),
    /crash/,
  );
  assert.equal((await counts()).credentials, 1);
  assert.equal(
    await db()
      .collection(DEVICE_MIGRATION_COLLECTION)
      .countDocuments({
        _id: DEVICE_FOUNDATION_MIGRATION_ID as never,
      }),
    0,
  );
  await assert.rejects(() => assertDeviceDatabaseReady(), /migration has not been applied/);
  assert.equal(
    await recordDeviceMigrationIfNothingToMigrate(db()),
    false,
    'the development bootstrap cannot shortcut an interrupted migration',
  );
  await assert.rejects(() => assertDeviceDatabaseReady(), /migration has not been applied/);
  const partial = await inspectDeviceMigrationPreflight(db());
  assert.equal(partial.legacyDevicesAlreadyMigrated.length, 1);
  assert.equal(partial.legacyDevicesPendingCredential.length, 1);

  const firstCredential = await db().collection('device_credentials').findOne({});
  const resumed = await applyDeviceFoundationMigration(db());
  assert.equal(resumed.legacyDevicesAlreadyMigrated.length, 2);
  assert.equal((await counts()).credentials, 2);
  assert.deepEqual(
    await db().collection('device_credentials').findOne({ _id: firstCredential?._id }),
    firstCredential,
    'the credential created before the interruption is not rewritten',
  );
  await assertDeviceDatabaseReady();
});

test('the migration marker is recorded only after a successful postflight', async () => {
  await insertLegacyDevice({ publicKey: keyPair().pem });
  await assert.rejects(
    applyDeviceFoundationMigration(db(), {
      onStep: async (step) => {
        if (step !== 'after_credential') return;
        await db()
          .collection('device_credentials')
          .insertOne({
            deviceId: new Types.ObjectId(),
            keyId: 'dk_ORPHANxxxxxxxxxxxxxxx',
            fingerprint: `sha256:${'0'.repeat(64)}`,
            status: 'REVOKED',
          });
      },
    }),
    (error: unknown) =>
      error instanceof DeviceMigrationBlockedError &&
      /postflight failed/.test(error.message) &&
      error.report.orphanCredentialIds.length === 1 &&
      error.report.migrationRecorded === false,
  );
  assert.equal(await db().collection(DEVICE_MIGRATION_COLLECTION).countDocuments(), 0);
  await assert.rejects(() => assertDeviceDatabaseReady(), /migration has not been applied/);

  await db().collection('device_credentials').deleteMany({ keyId: 'dk_ORPHANxxxxxxxxxxxxxxx' });
  await assert.rejects(
    applyDeviceFoundationMigration(db(), {
      onStep: async (step) => {
        if (step === 'after_indexes') {
          await db()
            .collection('device_revocations')
            .dropIndex('device_revocation_device_history_idx');
        }
      },
    }),
    DeviceSchemaNotReadyError,
  );
  assert.equal(await db().collection(DEVICE_MIGRATION_COLLECTION).countDocuments(), 0);
  await assert.rejects(() => assertDeviceDatabaseReady(), DeviceSchemaNotReadyError);

  const completed = await applyDeviceFoundationMigration(db());
  assert.equal(completed.migrationRecorded, true);
  await assertDeviceDatabaseReady();
});

test('migration blocks without mutations on unverifiable or inconsistent data', async () => {
  const blockedBy = async (
    field: keyof Awaited<ReturnType<typeof inspectDeviceMigrationPreflight>>,
    setup: () => Promise<void>,
  ) => {
    for (const name of ['devices', 'device_credentials', 'device_revocations']) {
      await db().collection(name).deleteMany({});
    }
    await setup();
    const before = await counts();
    const storedKeys = (await db().collection('devices').find().toArray())
      .map((device) => device.publicKey)
      .filter((value): value is string => typeof value === 'string');
    const error = await applyDeviceFoundationMigration(db()).then(
      () => assert.fail(`migration should block on ${String(field)}`),
      (failure: unknown) => failure,
    );
    assert.ok(error instanceof DeviceMigrationBlockedError, String(field));
    const value = error.report[field];
    assert.ok(Array.isArray(value) && value.length > 0, String(field));
    assertNoKeyMaterial(`${error.message}${JSON.stringify(error.report)}`, storedKeys);
    assertNoKeyMaterial(JSON.stringify(await inspectDeviceMigrationPreflight(db())), storedKeys);
    assert.deepEqual(await counts(), before);
    assert.equal(error.report.migrationRecorded, false);
    assert.equal(
      await recordDeviceMigrationIfNothingToMigrate(db()),
      false,
      `bootstrap must not enable the service with ${String(field)}`,
    );
    await assert.rejects(() => assertDeviceFoundationMigrationRecorded(db()));
    await assert.rejects(() => assertDeviceDatabaseReady(), /migration has not been applied/);
  };

  const key = keyPair();
  await blockedBy('suspectedPrivateKeyDeviceIds', async () => {
    await insertLegacyDevice({
      publicKey: key.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
    });
  });
  await blockedBy('invalidLegacyKeyDeviceIds', async () => {
    await insertLegacyDevice({ publicKey: 'not-a-key' });
  });
  await blockedBy('duplicateLegacyFingerprintDeviceIds', async () => {
    await insertLegacyDevice({ publicKey: key.pem });
    await insertLegacyDevice({ publicKey: `${key.pem}\n` });
  });
  await blockedBy('legacyFingerprintConflictDeviceIds', async () => {
    const owner = await register();
    await insertLegacyDevice({ publicKey: owner.key.pem });
  });
  await blockedBy('partiallyMigratedMismatchDeviceIds', async () => {
    const device = await register();
    await db()
      .collection('devices')
      .updateOne({ _id: device.deviceId }, { $set: { publicKey: keyPair().pem } });
  });
  await blockedBy('orphanCredentialIds', async () => {
    const device = await register();
    await db().collection('devices').deleteOne({ _id: device.deviceId });
  });
  await blockedBy('devicesWithoutCredentialIds', async () => {
    await insertLegacyDevice({});
  });
  await blockedBy('inconsistentStateDeviceIds', async () => {
    await insertLegacyDevice({ publicKey: keyPair().pem, status: 'ACTIVE' });
  });
  await blockedBy('inconsistentStateDeviceIds', async () => {
    await insertLegacyDevice({ publicKey: keyPair().pem, status: 'REVOKED' });
  });
  await blockedBy('inconsistentStateDeviceIds', async () => {
    await insertLegacyDevice({ publicKey: keyPair().pem, status: 'LINKED' });
  });
  await blockedBy('legacyDevicesMissingCreatedAtIds', async () => {
    await insertLegacyDevice({ publicKey: keyPair().pem, createdAt: undefined });
  });
});

test('legacy Device key fields never participate in challenges, proofs or bindings', async () => {
  const legacy = keyPair();
  const requester = new Types.ObjectId();
  const pendingId = await insertLegacyDevice({
    publicKey: legacy.pem,
    requestedByUserId: requester,
  });
  const activeId = await insertLegacyDevice({
    publicKey: legacy.pem,
    status: 'ACTIVE',
    linkedByUserId: new Types.ObjectId(),
    linkedAt: new Date('2026-01-02T00:00:00.000Z'),
  });
  const pendingLegacyRaw = await db().collection('devices').findOne({ _id: pendingId });
  assert.deepEqual(
    await createDeviceChallenge({
      deviceId: pendingId,
      vehicleId: String(pendingLegacyRaw?.vehicleId),
      requestedByUserId: requester,
      requestedByMembershipId: new Types.ObjectId(),
    }),
    { ok: false, reason: 'UNVERIFIABLE_ENROLLMENT_CONTEXT' },
    'a legacy key without verifiable enrollment context cannot obtain a challenge',
  );
  assert.equal(
    await findEffectiveDeviceBinding(String(activeId)),
    null,
    'a legacy ACTIVE device without DeviceCredential is never operational',
  );
});

test('a new empty database is initialized by the documented explicit procedure', async () => {
  const cluster = mongoCluster;
  assert.ok(cluster);
  const domainCollections = [
    DeviceModel.collection.name,
    DeviceCredentialModel.collection.name,
    DeviceRevocationModel.collection.name,
    DeviceLinkChallengeModel.collection.name,
    DEVICE_MIGRATION_COLLECTION,
  ];
  for (const name of domainCollections) {
    await db()
      .collection(name)
      .drop()
      .catch(() => undefined);
  }
  const existing = async () =>
    (
      await db()
        .listCollections({ name: { $in: domainCollections } })
        .toArray()
    ).length;
  assert.equal(await existing(), 0);
  await assert.rejects(() => assertDeviceDatabaseReady(), DeviceSchemaNotReadyError);

  const serviceRoot = fileURLToPath(new URL('../../', import.meta.url));
  const runMigrationCli = async (mode: '--preflight' | '--apply') => {
    const { stdout, stderr } = await execFileAsync(
      process.execPath,
      ['--import', 'tsx', 'src/scripts/device-foundation-migration.ts', mode],
      {
        cwd: serviceRoot,
        timeout: 60_000,
        env: {
          ...process.env,
          NODE_ENV: 'test',
          INTERNAL_AUTH_ENVIRONMENT: 'test',
          INTERNAL_AUTH_KEYRING_JSON: '[]',
          DATABASE_URL: cluster.uri('device'),
        },
      },
    );
    const output = `${stdout}${stderr}`;
    assert.equal(output.includes(cluster.users.device.password), false);
    assert.equal(/BEGIN|PRIVATE KEY/.test(output), false);
    return JSON.parse(stdout.slice(stdout.indexOf('{'))) as {
      mode: string;
      report: Awaited<ReturnType<typeof inspectDeviceMigrationPreflight>>;
    };
  };

  const preflight = await runMigrationCli('--preflight');
  assert.equal(preflight.report.canMigrateSafely, true);
  assert.equal(preflight.report.totalDevices, 0);
  assert.equal(preflight.report.migrationRecorded, false);
  assert.ok(preflight.report.missingOrInvalidIndexIssues.length > 0);
  assert.equal(await existing(), 0, 'preflight is read-only');

  const applied = await runMigrationCli('--apply');
  assert.equal(applied.report.migrationRecorded, true);
  assert.deepEqual(applied.report.blockingReasons, []);
  // The production startup gates are satisfied without starting the HTTP service first.
  await assertCriticalDeviceIndexes(db());
  await assertDeviceFoundationMigrationRecorded(db());
  await assertDeviceDatabaseReady();

  const repeated = await runMigrationCli('--apply');
  assert.equal(repeated.report.migrationRecorded, true);
  const device = await register();
  assert.equal(device.status, 'PENDING');
  await assertDeviceDatabaseReady();
});

test('concurrent challenge issuances serialize on Device write barrier and leave at most one unused challenge', async () => {
  await ensureDevelopmentDatabaseSchema(() => undefined);
  for (let round = 0; round < 5; round += 1) {
    const device = await register();
    const outcomes = await Promise.all(
      Array.from({ length: 6 }, () =>
        createDeviceChallenge({
          deviceId: device.deviceId,
          vehicleId: device.input.vehicleId,
          requestedByUserId: device.input.requestedByUserId,
          requestedByMembershipId: device.input.requestedByMembershipId!,
        }),
      ),
    );
    assert.ok(outcomes.every((outcome) => outcome.ok));
    const unused = await db()
      .collection(DeviceLinkChallengeModel.collection.name)
      .find({ deviceId: device.deviceId, usedAt: null })
      .toArray();
    assert.equal(
      unused.length,
      1,
      'write barrier guarantees at most one active pending challenge per device',
    );
    const total = await db()
      .collection(DeviceLinkChallengeModel.collection.name)
      .countDocuments({ deviceId: device.deviceId });
    assert.equal(total, 6);

    // Only the single remaining unused challenge can complete linking; invalidated ones fail
    const winningId = String(unused[0]!._id);
    const losingOutcome = outcomes.find((o) => o.ok && o.challengeId !== winningId);
    assert.ok(losingOutcome && losingOutcome.ok);
    assert.deepEqual(
      await completeDeviceLink({
        deviceId: String(device.deviceId),
        vehicleId: device.input.vehicleId,
        challengeId: losingOutcome.challengeId,
        challenge: losingOutcome.challenge,
        signature: signCanonicalChallenge(device.key.privateKey, losingOutcome.data),
        actorUserId: device.input.requestedByUserId,
        actorMembershipId: device.input.requestedByMembershipId!,
      }),
      { linked: false, reason: 'INVALID_CHALLENGE' },
    );

    const winningOutcome = outcomes.find((o) => o.ok && o.challengeId === winningId);
    assert.ok(winningOutcome && winningOutcome.ok);
    const linked = await completeDeviceLink({
      deviceId: String(device.deviceId),
      vehicleId: device.input.vehicleId,
      challengeId: winningOutcome.challengeId,
      challenge: winningOutcome.challenge,
      signature: signCanonicalChallenge(device.key.privateKey, winningOutcome.data),
      actorUserId: device.input.requestedByUserId,
      actorMembershipId: device.input.requestedByMembershipId!,
    });
    assert.equal(linked.linked, true);
  }
});

test('wrong-context signatures, mismatched deviceId/vehicleId and historical PENDING records without membership fail closed', async () => {
  await ensureDevelopmentDatabaseSchema(() => undefined);
  const device = await register();
  const otherDevice = await register({
    vehicleId: device.input.vehicleId,
    requestedByUserId: device.input.requestedByUserId,
    requestedByMembershipId: device.input.requestedByMembershipId,
  });
  const issued = await createDeviceChallenge({
    deviceId: device.deviceId,
    vehicleId: device.input.vehicleId,
    requestedByUserId: device.input.requestedByUserId,
    requestedByMembershipId: device.input.requestedByMembershipId!,
  });
  assert.equal(issued.ok, true);

  // Valid signature over wrong context fields must be rejected without consuming the challenge
  for (const badFields of [
    { ...issued.data, vehicleId: String(new Types.ObjectId()) },
    { ...issued.data, deviceId: String(otherDevice.deviceId) },
    { ...issued.data, credentialId: String(new Types.ObjectId()) },
    { ...issued.data, requestedByUserId: String(new Types.ObjectId()) },
  ]) {
    const result = await completeDeviceLink({
      deviceId: String(device.deviceId),
      vehicleId: device.input.vehicleId,
      challengeId: issued.challengeId,
      challenge: issued.challenge,
      signature: signCanonicalChallenge(device.key.privateKey, badFields),
      actorUserId: device.input.requestedByUserId,
      actorMembershipId: device.input.requestedByMembershipId!,
    });
    assert.deepEqual(result, { linked: false, reason: 'INVALID_PROOF' });
  }

  // Supplying expectedDeviceId / expectedVehicleId that disagrees with challenge fails closed
  assert.deepEqual(
    await completeDeviceLink({
      deviceId: String(otherDevice.deviceId),
      vehicleId: device.input.vehicleId,
      challengeId: issued.challengeId,
      challenge: issued.challenge,
      signature: signCanonicalChallenge(device.key.privateKey, issued.data),
      actorUserId: device.input.requestedByUserId,
      actorMembershipId: device.input.requestedByMembershipId!,
    }),
    { linked: false, reason: 'INVALID_CHALLENGE' },
  );
  assert.deepEqual(
    await completeDeviceLink({
      deviceId: String(device.deviceId),
      vehicleId: String(new Types.ObjectId()),
      challengeId: issued.challengeId,
      challenge: issued.challenge,
      signature: signCanonicalChallenge(device.key.privateKey, issued.data),
      actorUserId: device.input.requestedByUserId,
      actorMembershipId: device.input.requestedByMembershipId!,
    }),
    { linked: false, reason: 'DEVICE_NOT_FOUND' },
  );

  // Historical pre-TKT-015 PENDING device lacking requestedByMembershipId fails closed for link,
  // yet remains administratively revocable without inventing enrollment context.
  const preTkt015 = await registerDevice({
    identifier: 'pre-tkt015-pending',
    publicKey: keyPair().pem,
    vehicleId: String(new Types.ObjectId()),
    requestedByUserId: String(new Types.ObjectId()),
    requestedByMembershipId: null,
  });
  assert.deepEqual(
    await createDeviceChallenge({
      deviceId: preTkt015.deviceId,
      vehicleId: preTkt015.record.vehicleId,
      requestedByUserId: preTkt015.record.requestedByUserId!,
      requestedByMembershipId: String(new Types.ObjectId()),
    }),
    { ok: false, reason: 'UNVERIFIABLE_ENROLLMENT_CONTEXT' },
  );
  const adminRevoked = await revokeDevice({
    deviceId: String(preTkt015.deviceId),
    expectedVehicleId: preTkt015.record.vehicleId,
    reason: 'ADMINISTRATIVE',
    actor: userActor(),
    requestId: 'req-pre015-admin',
  });
  assert.equal(adminRevoked.created, true);
  assert.equal(adminRevoked.record?.status, 'REVOKED');
});

test('REGISTRATION_CANCELLED is rejected on ACTIVE devices, allowed on PENDING, and metadata PATCH races safely with revocation', async () => {
  await ensureDevelopmentDatabaseSchema(() => undefined);
  const active = await linkedDevice();
  await rejectsWithCode(
    revokeDevice({
      deviceId: String(active.deviceId),
      expectedVehicleId: active.input.vehicleId,
      reason: 'REGISTRATION_CANCELLED',
      actor: userActor(active.input.requestedByUserId),
      requestId: 'req-bad-cancel',
    }),
    'INVALID_REVOCATION_STATE',
  );
  assert.equal((await DeviceModel.findById(active.deviceId))?.status, 'ACTIVE');

  // Partial metadata update: trims, preserves omitted fields, clears null fields
  const patched = await updateDeviceMetadata({
    deviceId: String(active.deviceId),
    vehicleId: active.input.vehicleId,
    metadata: {
      name: '  Mazda Sunroof  ',
      manufacturer: 'Espressif',
      firmwareVersion: '1.0.0',
    },
  });
  assert.equal(patched.metadata.name, 'Mazda Sunroof');
  assert.equal(patched.metadata.manufacturer, 'Espressif');
  assert.equal(patched.metadata.hardwareModel, null);

  const cleared = await updateDeviceMetadata({
    deviceId: String(active.deviceId),
    vehicleId: active.input.vehicleId,
    metadata: { manufacturer: null, serialNumber: 'SN-2026' },
  });
  assert.equal(cleared.metadata.name, 'Mazda Sunroof');
  assert.equal(cleared.metadata.manufacturer, null);
  assert.equal(cleared.metadata.serialNumber, 'SN-2026');

  // Concurrent PATCH and revokeDevice: always ends REVOKED and rejects any subsequent PATCH
  for (let round = 0; round < 6; round += 1) {
    const target = await linkedDevice();
    const [patchOutcome, revokeOutcome] = await Promise.allSettled([
      updateDeviceMetadata({
        deviceId: String(target.deviceId),
        vehicleId: target.input.vehicleId,
        metadata: { name: `Race-${round}` },
      }),
      revokeDevice({
        deviceId: String(target.deviceId),
        expectedVehicleId: target.input.vehicleId,
        reason: 'LOST',
        actor: userActor(),
        requestId: `req-patch-race-${round}`,
      }),
    ]);
    assert.equal(revokeOutcome.status, 'fulfilled');
    if (patchOutcome.status === 'rejected') {
      assert.ok(
        patchOutcome.reason instanceof DeviceServiceError &&
          patchOutcome.reason.code === 'DEVICE_REVOKED',
      );
    }
    const finalDetail = await getInternalDeviceById(String(target.deviceId));
    assert.equal(finalDetail?.status, 'REVOKED');
    assert.equal(finalDetail?.operational, false);
    await rejectsWithCode(
      updateDeviceMetadata({
        deviceId: String(target.deviceId),
        vehicleId: target.input.vehicleId,
        metadata: { name: 'After-Revoke' },
      }),
      'DEVICE_REVOKED',
    );
  }
});

test('listInternalVehicleDevices orders stably by (createdAt ASC, _id ASC) and handles legacy documents without metadata', async () => {
  await ensureDevelopmentDatabaseSchema(() => undefined);
  const vehicleId = String(new Types.ObjectId());
  const sameTime = new Date('2026-11-10T12:00:00.000Z');
  const laterTime = new Date('2026-11-10T12:01:00.000Z');

  const d1 = await register({ vehicleId, metadata: { name: 'Node A' } });
  const d2 = await register({ vehicleId, metadata: { name: 'Node B' } });
  const d3 = await register({ vehicleId });

  // Force identical createdAt on d1 and d2 plus strip metadata from d3 to simulate historical doc
  await db()
    .collection('devices')
    .updateMany({ _id: { $in: [d1.deviceId, d2.deviceId] } }, { $set: { createdAt: sameTime } });
  await db()
    .collection('devices')
    .updateOne({ _id: d3.deviceId }, { $set: { createdAt: laterTime }, $unset: { metadata: '' } });

  const expectedTieOrder = [String(d1.deviceId), String(d2.deviceId)].sort();
  const page1 = await listInternalVehicleDevices({ vehicleId, limit: 2 });
  assert.equal(page1.hasMore, true);
  assert.deepEqual(
    page1.devices.map((d) => d.deviceId),
    expectedTieOrder,
  );

  const cursor = page1.devices[1]!;
  const page2 = await listInternalVehicleDevices({
    vehicleId,
    limit: 2,
    afterCreatedAt: cursor.createdAt,
    afterId: cursor.deviceId,
  });
  assert.equal(page2.hasMore, false);
  assert.equal(page2.devices.length, 1);
  assert.equal(page2.devices[0]!.deviceId, String(d3.deviceId));
  assert.equal(page2.devices[0]!.metadata.name, null);
});

test('upgrades a valid TKT-014 database non-destructively to TKT-015 indexes while preserving historical records, credentials, and revocations', async () => {
  assert.ok(mongoCluster);
  const currentDb = db();

  // Recreate exact TKT-014 index set (all TKT-014 critical indexes EXCEPT TKT-015's device_vehicle_created_id_idx)
  await currentDb
    .collection('devices')
    .dropIndex('device_vehicle_created_id_idx')
    .catch(() => undefined);

  await currentDb
    .collection('devices')
    .createIndex({ identifier: 1 }, { name: 'identifier_1', unique: true });
  await currentDb
    .collection('devices')
    .createIndex({ vehicleId: 1, status: 1 }, { name: 'device_vehicle_status_idx' });
  await currentDb
    .collection('device_credentials')
    .createIndex(
      { fingerprint: 1 },
      { name: 'device_credential_fingerprint_unique', unique: true },
    );
  await currentDb
    .collection('device_credentials')
    .createIndex({ keyId: 1 }, { name: 'device_credential_key_id_unique', unique: true });
  await currentDb.collection('device_credentials').createIndex(
    { deviceId: 1 },
    {
      name: 'device_credential_active_device_unique',
      unique: true,
      partialFilterExpression: { status: 'ACTIVE' },
    },
  );
  await currentDb
    .collection('device_credentials')
    .createIndex({ deviceId: 1, status: 1 }, { name: 'device_credential_device_status_idx' });
  await currentDb.collection('device_revocations').createIndex(
    { deviceId: 1 },
    {
      name: 'device_revocation_device_target_unique',
      unique: true,
      partialFilterExpression: { targetType: 'DEVICE' },
    },
  );
  await currentDb.collection('device_revocations').createIndex(
    { credentialId: 1 },
    {
      name: 'device_revocation_credential_target_unique',
      unique: true,
      partialFilterExpression: { targetType: 'CREDENTIAL' },
    },
  );
  await currentDb
    .collection('device_revocations')
    .createIndex({ deviceId: 1, revokedAt: -1 }, { name: 'device_revocation_device_history_idx' });
  await currentDb
    .collection('device_revocations')
    .createIndex(
      { vehicleId: 1, revokedAt: -1 },
      { name: 'device_revocation_vehicle_history_idx' },
    );
  await currentDb
    .collection(DeviceLinkChallengeModel.collection.name)
    .createIndex({ challengeHash: 1 }, { name: 'challengeHash_1', unique: true });
  await currentDb.collection(DEVICE_MIGRATION_COLLECTION).insertOne({
    _id: DEVICE_FOUNDATION_MIGRATION_ID as never,
    appliedAt: new Date('2026-11-20T00:00:00.000Z'),
    mode: 'tkt-014-seed',
  });

  // Seed historical TKT-014 documents without `metadata` or `requestedByMembershipId`
  const vehicleId = new Types.ObjectId();
  const ownerUserId = new Types.ObjectId();
  const requesterUserId = new Types.ObjectId();
  const t1 = new Date('2026-11-20T10:00:00.000Z');
  const t2 = new Date('2026-11-20T10:05:00.000Z');
  const t3 = new Date('2026-11-20T10:10:00.000Z');

  const histPendingId = new Types.ObjectId();
  const histActiveId = new Types.ObjectId();
  const histRevokedId = new Types.ObjectId();
  const credPendingId = new Types.ObjectId();
  const credActiveId = new Types.ObjectId();
  const credRevokedId = new Types.ObjectId();
  const revocationId = new Types.ObjectId();

  const k1 = parseDevicePublicKey(keyPair().pem);
  const k2 = parseDevicePublicKey(keyPair().pem);
  const k3 = parseDevicePublicKey(keyPair().pem);

  await currentDb.collection('devices').insertMany([
    {
      _id: histPendingId,
      vehicleId,
      identifier: 'tkt014-legacy-pending',
      status: 'PENDING',
      requestedByUserId: requesterUserId,
      linkedByUserId: null,
      linkedAt: null,
      revokedAt: null,
      revocationId: null,
      lastSeenAt: null,
      createdAt: t1,
      updatedAt: t1,
    },
    {
      _id: histActiveId,
      vehicleId,
      identifier: 'tkt014-legacy-active',
      status: 'ACTIVE',
      requestedByUserId: ownerUserId,
      linkedByUserId: ownerUserId,
      linkedAt: t2,
      revokedAt: null,
      revocationId: null,
      lastSeenAt: t2,
      createdAt: t2,
      updatedAt: t2,
    },
    {
      _id: histRevokedId,
      vehicleId,
      identifier: 'tkt014-legacy-revoked',
      status: 'REVOKED',
      requestedByUserId: ownerUserId,
      linkedByUserId: ownerUserId,
      linkedAt: t3,
      revokedAt: new Date(t3.getTime() + 60_000),
      revocationId,
      lastSeenAt: null,
      createdAt: t3,
      updatedAt: new Date(t3.getTime() + 60_000),
    },
  ]);

  await currentDb.collection('device_credentials').insertMany([
    {
      _id: credPendingId,
      deviceId: histPendingId,
      vehicleId,
      keyId: `dk_${'P'.repeat(22)}`,
      algorithm: 'Ed25519',
      publicKey: k1.publicKeyPem,
      fingerprint: k1.fingerprint,
      status: 'ACTIVE',
      activatedAt: t1,
      expiresAt: null,
      revokedAt: null,
      revocationId: null,
      createdAt: t1,
      updatedAt: t1,
    },
    {
      _id: credActiveId,
      deviceId: histActiveId,
      vehicleId,
      keyId: `dk_${'A'.repeat(22)}`,
      algorithm: 'Ed25519',
      publicKey: k2.publicKeyPem,
      fingerprint: k2.fingerprint,
      status: 'ACTIVE',
      activatedAt: t2,
      expiresAt: null,
      revokedAt: null,
      revocationId: null,
      createdAt: t2,
      updatedAt: t2,
    },
    {
      _id: credRevokedId,
      deviceId: histRevokedId,
      vehicleId,
      keyId: `dk_${'R'.repeat(22)}`,
      algorithm: 'Ed25519',
      publicKey: k3.publicKeyPem,
      fingerprint: k3.fingerprint,
      status: 'REVOKED',
      activatedAt: t3,
      expiresAt: null,
      revokedAt: new Date(t3.getTime() + 60_000),
      revocationId,
      createdAt: t3,
      updatedAt: new Date(t3.getTime() + 60_000),
    },
  ]);

  await currentDb.collection('device_revocations').insertOne({
    _id: revocationId,
    targetType: 'DEVICE',
    deviceId: histRevokedId,
    credentialId: null,
    fingerprint: k3.fingerprint,
    vehicleId,
    reason: 'ADMINISTRATIVE',
    actor: {
      type: 'USER',
      userId: ownerUserId,
      service: null,
    },
    requestId: 'tkt014-legacy-revoke',
    revokedAt: new Date(t3.getTime() + 60_000),
    createdAt: new Date(t3.getTime() + 60_000),
  });

  const beforeIndexes = {
    devices: (await currentDb.collection('devices').indexes()).map((i) => i.name).sort(),
    device_credentials: (await currentDb.collection('device_credentials').indexes())
      .map((i) => i.name)
      .sort(),
    device_revocations: (await currentDb.collection('device_revocations').indexes())
      .map((i) => i.name)
      .sort(),
  };
  assert.equal(beforeIndexes.devices.includes('device_vehicle_created_id_idx'), false);

  const snapshotRawDocs = async () => ({
    devices: await currentDb.collection('devices').find({}).sort({ _id: 1 }).toArray(),
    credentials: await currentDb
      .collection('device_credentials')
      .find({})
      .sort({ _id: 1 })
      .toArray(),
    revocations: await currentDb
      .collection('device_revocations')
      .find({})
      .sort({ _id: 1 })
      .toArray(),
  });
  const beforeDocs = await snapshotRawDocs();

  // Readiness BEFORE upgrade must fail strictly due to missing TKT-015 index
  const preIssues = await findCriticalDeviceIndexIssues(currentDb);
  assert.deepEqual(preIssues, ['Missing or invalid index devices.device_vehicle_created_id_idx']);
  await assert.rejects(() => assertDeviceDatabaseReady(), DeviceSchemaNotReadyError);

  const serviceRoot = fileURLToPath(new URL('../../', import.meta.url));
  const runCli = async (mode: '--preflight' | '--apply') => {
    const { stdout } = await execFileAsync(
      process.execPath,
      ['--import', 'tsx', 'src/scripts/device-foundation-migration.ts', mode],
      {
        cwd: serviceRoot,
        timeout: 60_000,
        env: {
          ...process.env,
          NODE_ENV: 'test',
          INTERNAL_AUTH_ENVIRONMENT: 'test',
          INTERNAL_AUTH_KEYRING_JSON: '[]',
          DATABASE_URL: mongoCluster!.uri('device'),
        },
      },
    );
    return JSON.parse(stdout.slice(stdout.indexOf('{'))) as {
      mode: string;
      report: Awaited<ReturnType<typeof inspectDeviceMigrationPreflight>>;
    };
  };

  // Preflight is strictly read-only and preserves indexes and historical docs
  const preflight = await runCli('--preflight');
  assert.equal(preflight.report.canMigrateSafely, true);
  assert.equal(preflight.report.migrationRecorded, true);
  assert.deepEqual(preflight.report.blockingReasons, []);
  assert.deepEqual(preflight.report.missingOrInvalidIndexIssues, [
    'Missing or invalid index devices.device_vehicle_created_id_idx',
  ]);
  assert.deepEqual(
    (await currentDb.collection('devices').indexes()).map((i) => i.name).sort(),
    beforeIndexes.devices,
  );
  assert.deepEqual(await snapshotRawDocs(), beforeDocs);

  // Apply upgrades indexes non-destructively while preserving all prior indexes and docs
  const applied = await runCli('--apply');
  assert.equal(applied.report.migrationRecorded, true);
  assert.deepEqual(applied.report.blockingReasons, []);
  assert.deepEqual(applied.report.missingOrInvalidIndexIssues, []);

  // Readiness AFTER upgrade passes
  await assertCriticalDeviceIndexes(currentDb);
  await assertDeviceFoundationMigrationRecorded(currentDb);
  await assertDeviceDatabaseReady();

  const afterIndexes = {
    devices: (await currentDb.collection('devices').indexes()).map((i) => i.name).sort(),
    device_credentials: (await currentDb.collection('device_credentials').indexes())
      .map((i) => i.name)
      .sort(),
    device_revocations: (await currentDb.collection('device_revocations').indexes())
      .map((i) => i.name)
      .sort(),
  };
  for (const name of beforeIndexes.devices) {
    assert.ok(afterIndexes.devices.includes(name), `existing index ${name} must be preserved`);
  }
  assert.ok(afterIndexes.devices.includes('device_vehicle_created_id_idx'));
  assert.deepEqual(afterIndexes.device_credentials, beforeIndexes.device_credentials);
  assert.deepEqual(afterIndexes.device_revocations, beforeIndexes.device_revocations);

  // All historical documents, credentials, and revocations remain bit-identical in MongoDB
  assert.deepEqual(await snapshotRawDocs(), beforeDocs);

  // Queries & effective binding behave safely on upgraded historical records
  const listed = await listInternalVehicleDevices({ vehicleId: String(vehicleId), limit: 10 });
  assert.equal(listed.hasMore, false);
  assert.deepEqual(
    listed.devices.map((d) => String(d.deviceId)),
    [String(histPendingId), String(histActiveId), String(histRevokedId)],
  );
  for (const entry of listed.devices) {
    assert.equal(entry.requestedByMembershipId, null);
    assert.deepEqual(entry.metadata, {
      name: null,
      manufacturer: null,
      hardwareModel: null,
      hardwareRevision: null,
      firmwareVersion: null,
      serialNumber: null,
    });
  }

  const activeBinding = await findEffectiveDeviceBinding(String(histActiveId));
  assert.ok(activeBinding, 'historical ACTIVE device retains effective runtime binding');
  assert.equal(activeBinding.vehicleId, String(vehicleId));
  assert.equal(activeBinding.credentialId, String(credActiveId));

  const activeDetail = await getInternalDeviceById(String(histActiveId));
  assert.ok(activeDetail);
  assert.equal(activeDetail.operational, true);

  const pendingDetail = await getInternalDeviceById(String(histPendingId));
  assert.ok(pendingDetail);
  assert.equal(pendingDetail.requestedByMembershipId, null);

  // Historical PENDING without requestedByMembershipId fails closed on enrollment challenge
  assert.deepEqual(
    await createDeviceChallenge({
      deviceId: String(histPendingId),
      vehicleId: String(vehicleId),
      requestedByUserId: String(requesterUserId),
      requestedByMembershipId: String(new Types.ObjectId()),
    }),
    { ok: false, reason: 'UNVERIFIABLE_ENROLLMENT_CONTEXT' },
  );

  // Historical records keep their legitimate writes under the protected-path guard
  const pendingMetadata = await updateDeviceMetadata({
    deviceId: String(histPendingId),
    vehicleId: String(vehicleId),
    metadata: { name: 'Historical pending' },
  });
  assert.equal(pendingMetadata.metadata.name, 'Historical pending');
  await rejectsWithCode(
    updateDeviceMetadata({
      deviceId: String(histRevokedId),
      vehicleId: String(vehicleId),
      metadata: { name: 'Historical revoked' },
    }),
    'DEVICE_REVOKED',
  );

  const systemRevocation = await revokeDevice({
    deviceId: String(histActiveId),
    expectedVehicleId: String(vehicleId),
    reason: 'ADMINISTRATIVE',
    actor: systemRevocationActor(),
    requestId: 'tkt016-hist-active',
  });
  assert.equal(systemRevocation.record?.status, 'REVOKED');
  assert.equal(systemRevocation.record?.revokedByUserId, null);
  const histActiveRaw = await currentDb.collection('devices').findOne({ _id: histActiveId });
  assert.ok(histActiveRaw?.linkedByUserId.equals(ownerUserId), 'historical link actor is kept');
  assert.equal(histActiveRaw?.linkedAt.getTime(), t2.getTime());

  const serviceRevocation = await revokeDevice({
    deviceId: String(histPendingId),
    expectedVehicleId: String(vehicleId),
    reason: 'ADMINISTRATIVE',
    actor: revocationActorFromInternalPrincipal(principal()),
    requestId: 'tkt016-hist-pending',
  });
  assert.equal(serviceRevocation.record?.status, 'REVOKED');
  assert.equal(serviceRevocation.record?.revokedByUserId, null);
  assert.equal(serviceRevocation.record?.requestedByMembershipId, null);
});

function signRotationProofs(params: {
  previousPrivateKey: KeyObject;
  newPrivateKey: KeyObject;
  previousPem: string;
  newPem: string;
  deviceId: string;
  vehicleId: string;
  actorUserId: string;
  actorMembershipId: string;
  previousCredentialId: string;
  challengeId: string;
  challenge: string;
}) {
  const prevParsed = parseDevicePublicKey(params.previousPem);
  const newParsed = parseDevicePublicKey(params.newPem);
  const shared = {
    deviceId: params.deviceId,
    vehicleId: params.vehicleId,
    actorUserId: params.actorUserId,
    actorMembershipId: params.actorMembershipId,
    previousCredentialId: params.previousCredentialId,
    previousFingerprint: prevParsed.fingerprint,
    newFingerprint: newParsed.fingerprint,
    challengeId: params.challengeId,
    challenge: params.challenge,
  };
  return {
    previousSignature: sign(
      null,
      buildDeviceCredentialRotationProofMessage({
        ...shared,
        proofRole: 'continuity-previous-credential',
      }),
      params.previousPrivateKey,
    ).toString('base64url'),
    newSignature: sign(
      null,
      buildDeviceCredentialRotationProofMessage({
        ...shared,
        proofRole: 'possession-new-credential',
      }),
      params.newPrivateKey,
    ).toString('base64url'),
  };
}

let idemReqSeq = 0;
function idempotentPrincipal(
  operationId: string,
  idempotencyKey: string,
  sender: InternalPrincipal['sender'] = 'vehicle-service',
): InternalPrincipal {
  return Object.freeze({
    environment: 'test',
    sender,
    audience: 'device-service',
    keyId: 'k',
    operationId,
    requestId: `req-idem-${(idemReqSeq += 1)}`,
    nonce: `nonce-idem-${idemReqSeq}`,
    timestamp: Date.now(),
    deadline: Date.now() + 5_000,
    idempotencyKey,
  });
}

test('TKT-017 MongoDB 8 partial unique index allows single-transaction rotation and rolls back cleanly on mid-transaction failure', async () => {
  const serverBuild = await db().admin().command({ buildInfo: 1 });
  assert.match(String(serverBuild.version), /^8\./, 'Integration suite must run on MongoDB 8');

  const dev = await linkedDevice();
  const deviceId = String(dev.deviceId);
  const credAId = String(dev.credentialId);
  const { input, key: keyA } = dev;
  const keyB = keyPair();

  const challenge1 = await createDeviceCredentialRotationChallenge({
    deviceId,
    vehicleId: input.vehicleId,
    actorUserId: input.requestedByUserId,
    actorMembershipId: input.requestedByMembershipId,
    expectedPreviousCredentialId: credAId,
    newPublicKey: keyB.pem,
  });
  const proofs1 = signRotationProofs({
    previousPrivateKey: keyA.privateKey,
    newPrivateKey: keyB.privateKey,
    previousPem: keyA.pem,
    newPem: keyB.pem,
    deviceId,
    vehicleId: input.vehicleId,
    actorUserId: input.requestedByUserId,
    actorMembershipId: input.requestedByMembershipId,
    previousCredentialId: credAId,
    challengeId: challenge1.challengeId,
    challenge: challenge1.challenge,
  });

  // Force abort AFTER revoking credential A inside the snapshot transaction
  await assert.rejects(
    completeDeviceCredentialRotation(
      {
        principal: idempotentPrincipal('deviceCredentialRotate', 'idem-rollback-01'),
        deviceId,
        vehicleId: input.vehicleId,
        actorUserId: input.requestedByUserId,
        actorMembershipId: input.requestedByMembershipId,
        challengeId: challenge1.challengeId,
        challenge: challenge1.challenge,
        newPublicKey: keyB.pem,
        previousSignature: proofs1.previousSignature,
        newSignature: proofs1.newSignature,
      },
      {
        afterPreviousRevokedInTransaction: async () => {
          throw new Error('simulated failure after revoking previous credential');
        },
      },
    ),
    /simulated failure after revoking previous credential/,
  );

  // Full atomic rollback: A remains ACTIVE, 0 revocations, 0 new credentials, 0 idempotency records, challenge unconsumed
  const credAAfterRollback = await DeviceCredentialModel.findById(credAId).lean().exec();
  assert.equal(credAAfterRollback?.status, 'ACTIVE');
  assert.equal(credAAfterRollback?.revokedAt, null);
  assert.equal(credAAfterRollback?.revocationId, null);
  assert.equal(await DeviceCredentialModel.countDocuments({ deviceId }), 1);
  assert.equal(await DeviceRevocationModel.countDocuments({ deviceId }), 0);
  assert.equal(await DeviceIdempotencyRecordModel.countDocuments({}), 0);
  const unconsumedChallenge = await DeviceRotationChallengeModel.findOne({ deviceId })
    .lean()
    .exec();
  assert.equal(unconsumedChallenge?.usedAt, null);

  // Now complete rotation A -> B in a single transaction using the exact same unconsumed challenge
  const rotatedAB = await completeDeviceCredentialRotation({
    principal: idempotentPrincipal('deviceCredentialRotate', 'idem-rotate-ab-01'),
    deviceId,
    vehicleId: input.vehicleId,
    actorUserId: input.requestedByUserId,
    actorMembershipId: input.requestedByMembershipId,
    challengeId: challenge1.challengeId,
    challenge: challenge1.challenge,
    newPublicKey: keyB.pem,
    previousSignature: proofs1.previousSignature,
    newSignature: proofs1.newSignature,
  });

  assert.equal(rotatedAB.replayed, false);
  assert.equal(rotatedAB.receipt.previousCredentialId, credAId);
  assert.equal(rotatedAB.receipt.revocationReason, 'CREDENTIAL_ROTATED');
  assert.equal(rotatedAB.currentDevice.status, 'ACTIVE');
  assert.equal(rotatedAB.currentDevice.operational, true);
  assert.equal(rotatedAB.currentDevice.credential?.credentialId, rotatedAB.receipt.newCredentialId);
  assert.equal(rotatedAB.currentDevice.credential?.expiresAt, null);

  const credAAfterCommit = await DeviceCredentialModel.findById(credAId).lean().exec();
  const credBAfterCommit = await DeviceCredentialModel.findById(rotatedAB.receipt.newCredentialId)
    .lean()
    .exec();
  assert.equal(credAAfterCommit?.status, 'REVOKED');
  assert.equal(credBAfterCommit?.status, 'ACTIVE');
  assert.equal(credBAfterCommit?.expiresAt, null);

  const bindingB = await findEffectiveDeviceBinding(deviceId);
  assert.equal(bindingB?.credentialId, rotatedAB.receipt.newCredentialId);

  // Role-swapped signatures are rejected strictly
  const keyC = keyPair();
  const challengeBC = await createDeviceCredentialRotationChallenge({
    deviceId,
    vehicleId: input.vehicleId,
    actorUserId: input.requestedByUserId,
    actorMembershipId: input.requestedByMembershipId,
    expectedPreviousCredentialId: rotatedAB.receipt.newCredentialId,
    newPublicKey: keyC.pem,
  });
  const proofsBC = signRotationProofs({
    previousPrivateKey: keyB.privateKey,
    newPrivateKey: keyC.privateKey,
    previousPem: keyB.pem,
    newPem: keyC.pem,
    deviceId,
    vehicleId: input.vehicleId,
    actorUserId: input.requestedByUserId,
    actorMembershipId: input.requestedByMembershipId,
    previousCredentialId: rotatedAB.receipt.newCredentialId,
    challengeId: challengeBC.challengeId,
    challenge: challengeBC.challenge,
  });
  await rejectsWithCode(
    completeDeviceCredentialRotation({
      principal: idempotentPrincipal('deviceCredentialRotate', 'idem-role-swap'),
      deviceId,
      vehicleId: input.vehicleId,
      actorUserId: input.requestedByUserId,
      actorMembershipId: input.requestedByMembershipId,
      challengeId: challengeBC.challengeId,
      challenge: challengeBC.challenge,
      newPublicKey: keyC.pem,
      previousSignature: proofsBC.newSignature,
      newSignature: proofsBC.previousSignature,
    }),
    'INVALID_PROOF',
  );
});

test('TKT-017 transactional clock refresh rejects challenges that expire during a retry on both link and rotation', async () => {
  // 1. Enrollment link challenge expiry across transactional retry
  const reg = await register();
  const tIssue = new Date(Date.now() + 60_000);
  const linkChallenge = await createDeviceChallenge(
    {
      deviceId: reg.deviceId,
      vehicleId: reg.input.vehicleId,
      requestedByUserId: reg.input.requestedByUserId,
      requestedByMembershipId: reg.input.requestedByMembershipId,
    },
    { clock: () => tIssue },
  );
  assert.equal(linkChallenge.ok, true);
  if (!linkChallenge.ok) throw new Error('unreachable');

  const linkSig = signCanonicalChallenge(reg.key.privateKey, linkChallenge.data);

  // Hold an uncommitted write lock on devices during attempt 1 so attempt 1 deterministically hits WriteConflict (112),
  // then release the lock on attempt 2 when clock advances past expiresAt!
  let linkAttempt = 0;
  let linkBlockerCleanup: Promise<unknown> | undefined;
  const blockerSession = await mongoose.startSession();
  blockerSession.startTransaction({ readConcern: { level: 'snapshot' } });
  await db()
    .collection('devices')
    .updateOne(
      { _id: reg.deviceId },
      { $set: { lastSeenAt: tIssue } },
      { session: blockerSession },
    );

  const linkResult = await completeDeviceLink(
    {
      deviceId: String(reg.deviceId),
      vehicleId: reg.input.vehicleId,
      challengeId: linkChallenge.challengeId,
      challenge: linkChallenge.challenge,
      signature: linkSig,
      actorUserId: reg.input.requestedByUserId,
      actorMembershipId: reg.input.requestedByMembershipId,
    },
    {
      clock: () => {
        linkAttempt += 1;
        if (linkAttempt === 1) {
          return new Date(tIssue.getTime() + 10_000);
        }
        linkBlockerCleanup ??= blockerSession
          .abortTransaction()
          .finally(() => blockerSession.endSession());
        return new Date(linkChallenge.expiresAt.getTime() + 1_000);
      },
    },
  );
  await linkBlockerCleanup;
  assert.deepEqual(linkResult, { linked: false, reason: 'INVALID_CHALLENGE' });
  assert.ok(linkAttempt >= 2, 'link transaction must retry and re-read clock');

  // 2. Rotation challenge expiry across transactional retry
  const active = await linkedDevice();
  const activeDeviceId = String(active.deviceId);
  const activeCredId = String(active.credentialId);
  const nextKey = keyPair();
  const rotChallenge = await createDeviceCredentialRotationChallenge(
    {
      deviceId: activeDeviceId,
      vehicleId: active.input.vehicleId,
      actorUserId: active.input.requestedByUserId,
      actorMembershipId: active.input.requestedByMembershipId,
      expectedPreviousCredentialId: activeCredId,
      newPublicKey: nextKey.pem,
    },
    { clock: () => tIssue },
  );
  const rotProofs = signRotationProofs({
    previousPrivateKey: active.key.privateKey,
    newPrivateKey: nextKey.privateKey,
    previousPem: active.key.pem,
    newPem: nextKey.pem,
    deviceId: activeDeviceId,
    vehicleId: active.input.vehicleId,
    actorUserId: active.input.requestedByUserId,
    actorMembershipId: active.input.requestedByMembershipId,
    previousCredentialId: activeCredId,
    challengeId: rotChallenge.challengeId,
    challenge: rotChallenge.challenge,
  });

  let rotAttempt = 0;
  let rotBlockerCleanup: Promise<unknown> | undefined;
  const rotBlocker = await mongoose.startSession();
  rotBlocker.startTransaction({ readConcern: { level: 'snapshot' } });
  await db()
    .collection('device_credentials')
    .updateOne(
      { _id: active.credentialId },
      { $set: { updatedAt: tIssue } },
      { session: rotBlocker },
    );

  await rejectsWithCode(
    completeDeviceCredentialRotation(
      {
        principal: idempotentPrincipal('deviceCredentialRotate', 'idem-rot-expire-retry'),
        deviceId: activeDeviceId,
        vehicleId: active.input.vehicleId,
        actorUserId: active.input.requestedByUserId,
        actorMembershipId: active.input.requestedByMembershipId,
        challengeId: rotChallenge.challengeId,
        challenge: rotChallenge.challenge,
        newPublicKey: nextKey.pem,
        previousSignature: rotProofs.previousSignature,
        newSignature: rotProofs.newSignature,
      },
      {
        clock: () => {
          rotAttempt += 1;
          if (rotAttempt === 1) {
            return new Date(tIssue.getTime() + 10_000);
          }
          rotBlockerCleanup ??= rotBlocker
            .abortTransaction()
            .finally(() => rotBlocker.endSession());
          return new Date(new Date(rotChallenge.expiresAt).getTime() + 1_000);
        },
      },
    ),
    'INVALID_CHALLENGE',
  );
  await rotBlockerCleanup;
  assert.ok(rotAttempt >= 2, 'rotation transaction must retry and re-read clock');
});

test('TKT-017 historical receipts remain immutable while currentDevice reflects subsequent B->C rotation, COMPROMISED, or REVOKED without stale binding', async () => {
  // Scenario 1: A -> B, then B -> C, then retry A -> B
  const s1 = await linkedDevice();
  const s1DeviceId = String(s1.deviceId);
  const s1CredAId = String(s1.credentialId);
  const keyB1 = keyPair();
  const chAB1 = await createDeviceCredentialRotationChallenge({
    deviceId: s1DeviceId,
    vehicleId: s1.input.vehicleId,
    actorUserId: s1.input.requestedByUserId,
    actorMembershipId: s1.input.requestedByMembershipId,
    expectedPreviousCredentialId: s1CredAId,
    newPublicKey: keyB1.pem,
  });
  const proofsAB1 = signRotationProofs({
    previousPrivateKey: s1.key.privateKey,
    newPrivateKey: keyB1.privateKey,
    previousPem: s1.key.pem,
    newPem: keyB1.pem,
    deviceId: s1DeviceId,
    vehicleId: s1.input.vehicleId,
    actorUserId: s1.input.requestedByUserId,
    actorMembershipId: s1.input.requestedByMembershipId,
    previousCredentialId: s1CredAId,
    challengeId: chAB1.challengeId,
    challenge: chAB1.challenge,
  });
  const rotAB1 = await completeDeviceCredentialRotation({
    principal: idempotentPrincipal('deviceCredentialRotate', 'idem-s1-ab'),
    deviceId: s1DeviceId,
    vehicleId: s1.input.vehicleId,
    actorUserId: s1.input.requestedByUserId,
    actorMembershipId: s1.input.requestedByMembershipId,
    challengeId: chAB1.challengeId,
    challenge: chAB1.challenge,
    newPublicKey: keyB1.pem,
    previousSignature: proofsAB1.previousSignature,
    newSignature: proofsAB1.newSignature,
  });

  const keyC1 = keyPair();
  const chBC1 = await createDeviceCredentialRotationChallenge({
    deviceId: s1DeviceId,
    vehicleId: s1.input.vehicleId,
    actorUserId: s1.input.requestedByUserId,
    actorMembershipId: s1.input.requestedByMembershipId,
    expectedPreviousCredentialId: rotAB1.receipt.newCredentialId,
    newPublicKey: keyC1.pem,
  });
  const proofsBC1 = signRotationProofs({
    previousPrivateKey: keyB1.privateKey,
    newPrivateKey: keyC1.privateKey,
    previousPem: keyB1.pem,
    newPem: keyC1.pem,
    deviceId: s1DeviceId,
    vehicleId: s1.input.vehicleId,
    actorUserId: s1.input.requestedByUserId,
    actorMembershipId: s1.input.requestedByMembershipId,
    previousCredentialId: rotAB1.receipt.newCredentialId,
    challengeId: chBC1.challengeId,
    challenge: chBC1.challenge,
  });
  const rotBC1 = await completeDeviceCredentialRotation({
    principal: idempotentPrincipal('deviceCredentialRotate', 'idem-s1-bc'),
    deviceId: s1DeviceId,
    vehicleId: s1.input.vehicleId,
    actorUserId: s1.input.requestedByUserId,
    actorMembershipId: s1.input.requestedByMembershipId,
    challengeId: chBC1.challengeId,
    challenge: chBC1.challenge,
    newPublicKey: keyC1.pem,
    previousSignature: proofsBC1.previousSignature,
    newSignature: proofsBC1.newSignature,
  });

  const replayABAfterBC = await completeDeviceCredentialRotation({
    principal: idempotentPrincipal('deviceCredentialRotate', 'idem-s1-ab'),
    deviceId: s1DeviceId,
    vehicleId: s1.input.vehicleId,
    actorUserId: s1.input.requestedByUserId,
    actorMembershipId: s1.input.requestedByMembershipId,
    challengeId: chAB1.challengeId,
    challenge: chAB1.challenge,
    newPublicKey: keyB1.pem,
    previousSignature: proofsAB1.previousSignature,
    newSignature: proofsAB1.newSignature,
  });
  assert.equal(replayABAfterBC.replayed, true);
  assert.deepEqual(replayABAfterBC.receipt, rotAB1.receipt);
  assert.equal(
    replayABAfterBC.currentDevice.credential?.credentialId,
    rotBC1.receipt.newCredentialId,
  );

  // Scenario 2 & 3: A -> B, then COMPROMISED (replay A->B), then REVOKED (replay A->B again)
  const s2 = await linkedDevice();
  const s2DeviceId = String(s2.deviceId);
  const s2CredAId = String(s2.credentialId);
  const keyB2 = keyPair();
  const chAB2 = await createDeviceCredentialRotationChallenge({
    deviceId: s2DeviceId,
    vehicleId: s2.input.vehicleId,
    actorUserId: s2.input.requestedByUserId,
    actorMembershipId: s2.input.requestedByMembershipId,
    expectedPreviousCredentialId: s2CredAId,
    newPublicKey: keyB2.pem,
  });
  const proofsAB2 = signRotationProofs({
    previousPrivateKey: s2.key.privateKey,
    newPrivateKey: keyB2.privateKey,
    previousPem: s2.key.pem,
    newPem: keyB2.pem,
    deviceId: s2DeviceId,
    vehicleId: s2.input.vehicleId,
    actorUserId: s2.input.requestedByUserId,
    actorMembershipId: s2.input.requestedByMembershipId,
    previousCredentialId: s2CredAId,
    challengeId: chAB2.challengeId,
    challenge: chAB2.challenge,
  });
  const rotAB2 = await completeDeviceCredentialRotation({
    principal: idempotentPrincipal('deviceCredentialRotate', 'idem-s2-ab'),
    deviceId: s2DeviceId,
    vehicleId: s2.input.vehicleId,
    actorUserId: s2.input.requestedByUserId,
    actorMembershipId: s2.input.requestedByMembershipId,
    challengeId: chAB2.challengeId,
    challenge: chAB2.challenge,
    newPublicKey: keyB2.pem,
    previousSignature: proofsAB2.previousSignature,
    newSignature: proofsAB2.newSignature,
  });

  const compromised = await compromiseDeviceWithIdempotency({
    principal: idempotentPrincipal('deviceCompromise', 'idem-s2-comp'),
    deviceId: s2DeviceId,
    vehicleId: s2.input.vehicleId,
    actorUserId: s2.input.requestedByUserId,
    actorMembershipId: s2.input.requestedByMembershipId,
  });
  assert.equal(compromised.currentDevice.status, 'COMPROMISED');
  assert.equal(await findEffectiveDeviceBinding(s2DeviceId), null);

  const replayAfterCompromise = await completeDeviceCredentialRotation({
    principal: idempotentPrincipal('deviceCredentialRotate', 'idem-s2-ab'),
    deviceId: s2DeviceId,
    vehicleId: s2.input.vehicleId,
    actorUserId: s2.input.requestedByUserId,
    actorMembershipId: s2.input.requestedByMembershipId,
    challengeId: chAB2.challengeId,
    challenge: chAB2.challenge,
    newPublicKey: keyB2.pem,
    previousSignature: proofsAB2.previousSignature,
    newSignature: proofsAB2.newSignature,
  });
  assert.equal(replayAfterCompromise.replayed, true);
  assert.deepEqual(replayAfterCompromise.receipt, rotAB2.receipt);
  assert.equal(replayAfterCompromise.currentDevice.status, 'COMPROMISED');
  assert.equal(replayAfterCompromise.currentDevice.operational, false);
  assert.equal(await findEffectiveDeviceBinding(s2DeviceId), null);

  await revokeDevice({
    deviceId: s2DeviceId,
    expectedVehicleId: s2.input.vehicleId,
    reason: 'SECURITY_COMPROMISE',
    actor: userActor(s2.input.requestedByUserId),
    requestId: 'req-s2-final-revoke',
  });

  const replayAfterRevoke = await completeDeviceCredentialRotation({
    principal: idempotentPrincipal('deviceCredentialRotate', 'idem-s2-ab'),
    deviceId: s2DeviceId,
    vehicleId: s2.input.vehicleId,
    actorUserId: s2.input.requestedByUserId,
    actorMembershipId: s2.input.requestedByMembershipId,
    challengeId: chAB2.challengeId,
    challenge: chAB2.challenge,
    newPublicKey: keyB2.pem,
    previousSignature: proofsAB2.previousSignature,
    newSignature: proofsAB2.newSignature,
  });
  assert.equal(replayAfterRevoke.replayed, true);
  assert.deepEqual(replayAfterRevoke.receipt, rotAB2.receipt);
  assert.equal(replayAfterRevoke.currentDevice.status, 'REVOKED');
  assert.equal(replayAfterRevoke.currentDevice.operational, false);
  assert.equal(await findEffectiveDeviceBinding(s2DeviceId), null);
});

test('TKT-017 repeating historical credential revocation preserves A audit without revoking B or invalidating B challenges', async () => {
  const dev = await linkedDevice();
  const deviceId = String(dev.deviceId);
  const credAId = String(dev.credentialId);
  const keyB = keyPair();
  const chAB = await createDeviceCredentialRotationChallenge({
    deviceId,
    vehicleId: dev.input.vehicleId,
    actorUserId: dev.input.requestedByUserId,
    actorMembershipId: dev.input.requestedByMembershipId,
    expectedPreviousCredentialId: credAId,
    newPublicKey: keyB.pem,
  });
  const proofsAB = signRotationProofs({
    previousPrivateKey: dev.key.privateKey,
    newPrivateKey: keyB.privateKey,
    previousPem: dev.key.pem,
    newPem: keyB.pem,
    deviceId,
    vehicleId: dev.input.vehicleId,
    actorUserId: dev.input.requestedByUserId,
    actorMembershipId: dev.input.requestedByMembershipId,
    previousCredentialId: credAId,
    challengeId: chAB.challengeId,
    challenge: chAB.challenge,
  });
  const rotAB = await completeDeviceCredentialRotation({
    principal: idempotentPrincipal('deviceCredentialRotate', 'idem-hist-ab'),
    deviceId,
    vehicleId: dev.input.vehicleId,
    actorUserId: dev.input.requestedByUserId,
    actorMembershipId: dev.input.requestedByMembershipId,
    challengeId: chAB.challengeId,
    challenge: chAB.challenge,
    newPublicKey: keyB.pem,
    previousSignature: proofsAB.previousSignature,
    newSignature: proofsAB.newSignature,
  });

  // Issue a fresh rotation challenge on active credential B (B -> C) BEFORE revoking historical A
  const keyC = keyPair();
  const chBC = await createDeviceCredentialRotationChallenge({
    deviceId,
    vehicleId: dev.input.vehicleId,
    actorUserId: dev.input.requestedByUserId,
    actorMembershipId: dev.input.requestedByMembershipId,
    expectedPreviousCredentialId: rotAB.receipt.newCredentialId,
    newPublicKey: keyC.pem,
  });

  // Attempt individual revocation of historical credential A with a DIFFERENT administrative reason
  const repeatRevokeA = await revokeDeviceCredentialWithIdempotency({
    principal: idempotentPrincipal('deviceCredentialRevoke', 'idem-revoke-hist-a'),
    deviceId,
    credentialId: credAId,
    vehicleId: dev.input.vehicleId,
    actorUserId: dev.input.requestedByUserId,
    actorMembershipId: dev.input.requestedByMembershipId,
    reason: 'LOST',
  });

  assert.equal(repeatRevokeA.replayed, false);
  assert.equal(repeatRevokeA.receipt.created, false);
  assert.equal(repeatRevokeA.receipt.credentialId, credAId);
  assert.equal(repeatRevokeA.receipt.revocationId, rotAB.receipt.revocationId);
  assert.equal(repeatRevokeA.receipt.reason, 'CREDENTIAL_ROTATED');
  assert.equal(repeatRevokeA.currentDevice.operational, true);
  assert.equal(repeatRevokeA.currentDevice.credential?.credentialId, rotAB.receipt.newCredentialId);
  assert.equal(await DeviceRevocationModel.countDocuments({ deviceId: dev.deviceId }), 1);

  // Active B's in-flight rotation challenge B -> C was NOT invalidated and completes cleanly!
  const proofsBC = signRotationProofs({
    previousPrivateKey: keyB.privateKey,
    newPrivateKey: keyC.privateKey,
    previousPem: keyB.pem,
    newPem: keyC.pem,
    deviceId,
    vehicleId: dev.input.vehicleId,
    actorUserId: dev.input.requestedByUserId,
    actorMembershipId: dev.input.requestedByMembershipId,
    previousCredentialId: rotAB.receipt.newCredentialId,
    challengeId: chBC.challengeId,
    challenge: chBC.challenge,
  });
  const rotBC = await completeDeviceCredentialRotation({
    principal: idempotentPrincipal('deviceCredentialRotate', 'idem-hist-bc'),
    deviceId,
    vehicleId: dev.input.vehicleId,
    actorUserId: dev.input.requestedByUserId,
    actorMembershipId: dev.input.requestedByMembershipId,
    challengeId: chBC.challengeId,
    challenge: chBC.challenge,
    newPublicKey: keyC.pem,
    previousSignature: proofsBC.previousSignature,
    newSignature: proofsBC.newSignature,
  });
  assert.equal(rotBC.currentDevice.credential?.credentialId, rotBC.receipt.newCredentialId);

  // Revoking the LIVE credential C invalidates C's pending challenges and removes operational status
  const keyD = keyPair();
  await createDeviceCredentialRotationChallenge({
    deviceId,
    vehicleId: dev.input.vehicleId,
    actorUserId: dev.input.requestedByUserId,
    actorMembershipId: dev.input.requestedByMembershipId,
    expectedPreviousCredentialId: rotBC.receipt.newCredentialId,
    newPublicKey: keyD.pem,
  });
  const revokeLiveC = await revokeDeviceCredentialWithIdempotency({
    principal: idempotentPrincipal('deviceCredentialRevoke', 'idem-revoke-live-c'),
    deviceId,
    credentialId: rotBC.receipt.newCredentialId,
    vehicleId: dev.input.vehicleId,
    actorUserId: dev.input.requestedByUserId,
    actorMembershipId: dev.input.requestedByMembershipId,
    reason: 'SECURITY_COMPROMISE',
  });
  assert.equal(revokeLiveC.receipt.created, true);
  assert.equal(revokeLiveC.receipt.reason, 'SECURITY_COMPROMISE');
  assert.equal(revokeLiveC.currentDevice.status, 'ACTIVE');
  assert.equal(revokeLiveC.currentDevice.operational, false);
  assert.equal(await findEffectiveDeviceBinding(deviceId), null);
  const invalidatedD = await DeviceRotationChallengeModel.findOne({
    previousCredentialId: rotBC.receipt.newCredentialId,
  })
    .lean()
    .exec();
  assert.ok(invalidatedD?.usedAt instanceof Date);
});

test('TKT-017 COMPROMISED handles expired ACTIVE credentials, zero-active-credential devices, repeat audit stability, and COMPROMISED -> REVOKED', async () => {
  // 1. ACTIVE device whose persisted ACTIVE credential is already expired in wall-clock time
  const expDev = await linkedDevice();
  const expDeviceId = String(expDev.deviceId);
  const expCredId = String(expDev.credentialId);
  await db()
    .collection('device_credentials')
    .updateOne(
      { _id: expDev.credentialId },
      { $set: { expiresAt: new Date('2020-01-01T00:00:00.000Z') } },
    );

  // Normal rotation must reject expired previous credential
  await rejectsWithCode(
    createDeviceCredentialRotationChallenge({
      deviceId: expDeviceId,
      vehicleId: expDev.input.vehicleId,
      actorUserId: expDev.input.requestedByUserId,
      actorMembershipId: expDev.input.requestedByMembershipId,
      expectedPreviousCredentialId: expCredId,
      newPublicKey: keyPair().pem,
    }),
    'CREDENTIAL_UNAVAILABLE',
  );

  // Compromising revokes the persisted ACTIVE credential even though it was expired
  const compExp = await compromiseDeviceWithIdempotency({
    principal: idempotentPrincipal('deviceCompromise', 'idem-comp-expired'),
    deviceId: expDeviceId,
    vehicleId: expDev.input.vehicleId,
    actorUserId: expDev.input.requestedByUserId,
    actorMembershipId: expDev.input.requestedByMembershipId,
  });
  assert.equal(compExp.receipt.created, true);
  assert.equal(compExp.receipt.revokedCredentialId, expCredId);
  assert.ok(compExp.receipt.credentialRevocationId);
  const credAfterComp = await DeviceCredentialModel.findById(expCredId).lean().exec();
  assert.equal(credAfterComp?.status, 'REVOKED');

  // 2. ACTIVE device with NO active credential (credential already individually revoked)
  const noCredDev = await linkedDevice();
  const noCredDeviceId = String(noCredDev.deviceId);
  await revokeDeviceCredential({
    deviceId: noCredDeviceId,
    credentialId: String(noCredDev.credentialId),
    expectedVehicleId: noCredDev.input.vehicleId,
    reason: 'LOST',
    actor: userActor(noCredDev.input.requestedByUserId),
    requestId: 'req-pre-revoke-cred',
  });

  const firstComp = await compromiseDeviceWithIdempotency({
    principal: idempotentPrincipal('deviceCompromise', 'idem-comp-nocred-1'),
    deviceId: noCredDeviceId,
    vehicleId: noCredDev.input.vehicleId,
    actorUserId: noCredDev.input.requestedByUserId,
    actorMembershipId: noCredDev.input.requestedByMembershipId,
  });
  assert.equal(firstComp.receipt.created, true);
  assert.equal(firstComp.receipt.revokedCredentialId, null);
  assert.equal(firstComp.receipt.credentialRevocationId, null);
  assert.equal(firstComp.currentDevice.status, 'COMPROMISED');
  assert.ok(firstComp.currentDevice.compromisedAt);
  assert.equal(firstComp.currentDevice.compromisedByUserId, noCredDev.input.requestedByUserId);

  // Repeated compromise with a DIFFERENT idempotency key and user preserves original audit & creates no duplicate events
  const secondOwnerId = String(new Types.ObjectId());
  const repeatComp = await compromiseDeviceWithIdempotency({
    principal: idempotentPrincipal('deviceCompromise', 'idem-comp-nocred-2'),
    deviceId: noCredDeviceId,
    vehicleId: noCredDev.input.vehicleId,
    actorUserId: secondOwnerId,
    actorMembershipId: String(new Types.ObjectId()),
  });
  assert.equal(repeatComp.replayed, false);
  assert.equal(repeatComp.receipt.created, false);
  assert.equal(repeatComp.receipt.compromisedAt, firstComp.receipt.compromisedAt);
  assert.equal(repeatComp.currentDevice.compromisedByUserId, noCredDev.input.requestedByUserId);
  assert.equal(
    await DeviceRevocationModel.countDocuments({
      deviceId: noCredDev.deviceId,
      targetType: 'DEVICE',
    }),
    0,
    'COMPROMISED must not consume the terminal DEVICE revocation slot',
  );

  // Metadata is frozen in COMPROMISED
  await rejectsWithCode(
    updateDeviceMetadata({
      deviceId: noCredDeviceId,
      vehicleId: noCredDev.input.vehicleId,
      metadata: { name: 'Mutated while compromised' },
    }),
    'DEVICE_COMPROMISED',
  );

  // Subsequent COMPROMISED -> REVOKED succeeds and preserves compromise audit
  const terminalRevoke = await revokeDevice({
    deviceId: noCredDeviceId,
    expectedVehicleId: noCredDev.input.vehicleId,
    reason: 'SECURITY_COMPROMISE',
    actor: userActor(secondOwnerId),
    requestId: 'req-comp-to-revoked',
  });
  assert.equal(terminalRevoke.created, true);
  assert.equal(terminalRevoke.record?.status, 'REVOKED');
  assert.equal(terminalRevoke.record?.compromisedAt, firstComp.receipt.compromisedAt);
  assert.equal(terminalRevoke.record?.compromisedByUserId, noCredDev.input.requestedByUserId);
});

test('TKT-017 concurrent idempotency races, non-idempotency E11000 preservation, user key isolation, and HTTP v2 header propagation', async () => {
  const dev = await linkedDevice();
  const deviceId = String(dev.deviceId);
  const [raceA, raceB] = await Promise.all([
    compromiseDeviceWithIdempotency({
      principal: idempotentPrincipal('deviceCompromise', 'idem-concurrent-comp'),
      deviceId,
      vehicleId: dev.input.vehicleId,
      actorUserId: dev.input.requestedByUserId,
      actorMembershipId: dev.input.requestedByMembershipId,
    }),
    compromiseDeviceWithIdempotency({
      principal: idempotentPrincipal('deviceCompromise', 'idem-concurrent-comp'),
      deviceId,
      vehicleId: dev.input.vehicleId,
      actorUserId: dev.input.requestedByUserId,
      actorMembershipId: dev.input.requestedByMembershipId,
    }),
  ]);
  assert.deepEqual(raceA.receipt, raceB.receipt);
  assert.ok(
    [raceA.replayed, raceB.replayed].includes(false) &&
      [raceA.replayed, raceB.replayed].includes(true),
    'one racer commits and the sibling recovers via E11000 replay',
  );

  // Same user + same key + different target device -> 409 IDEMPOTENCY_KEY_CONFLICT
  const dev2Reg = await register({
    vehicleId: dev.input.vehicleId,
    requestedByUserId: dev.input.requestedByUserId,
    requestedByMembershipId: dev.input.requestedByMembershipId,
  });
  const dev2Id = String(dev2Reg.deviceId);
  await rejectsWithCode(
    compromiseDeviceWithIdempotency({
      principal: idempotentPrincipal('deviceCompromise', 'idem-concurrent-comp'),
      deviceId: dev2Id,
      vehicleId: dev.input.vehicleId,
      actorUserId: dev.input.requestedByUserId,
      actorMembershipId: dev.input.requestedByMembershipId,
    }),
    'IDEMPOTENCY_KEY_CONFLICT',
  );

  // Different user has an isolated idempotency key namespace (also exercises PENDING -> COMPROMISED!)
  const otherUserId = String(new Types.ObjectId());
  const otherComp = await compromiseDeviceWithIdempotency({
    principal: idempotentPrincipal('deviceCompromise', 'idem-concurrent-comp'),
    deviceId: dev2Id,
    vehicleId: dev.input.vehicleId,
    actorUserId: otherUserId,
    actorMembershipId: String(new Types.ObjectId()),
  });
  assert.equal(otherComp.replayed, false);
  assert.equal(otherComp.currentDevice.status, 'COMPROMISED');

  // Non-idempotency E11000 (duplicate credential fingerprint race) is NOT masked as idempotency
  const dev3 = await linkedDevice();
  const dev3Id = String(dev3.deviceId);
  const dev3CredId = String(dev3.credentialId);
  const collidedKey = keyPair();
  const ch3 = await createDeviceCredentialRotationChallenge({
    deviceId: dev3Id,
    vehicleId: dev3.input.vehicleId,
    actorUserId: dev3.input.requestedByUserId,
    actorMembershipId: dev3.input.requestedByMembershipId,
    expectedPreviousCredentialId: dev3CredId,
    newPublicKey: collidedKey.pem,
  });
  // Register another device claiming collidedKey AFTER ch3 was issued
  await register({ publicKey: collidedKey.pem });
  const proofs3 = signRotationProofs({
    previousPrivateKey: dev3.key.privateKey,
    newPrivateKey: collidedKey.privateKey,
    previousPem: dev3.key.pem,
    newPem: collidedKey.pem,
    deviceId: dev3Id,
    vehicleId: dev3.input.vehicleId,
    actorUserId: dev3.input.requestedByUserId,
    actorMembershipId: dev3.input.requestedByMembershipId,
    previousCredentialId: dev3CredId,
    challengeId: ch3.challengeId,
    challenge: ch3.challenge,
  });
  await rejectsWithCode(
    completeDeviceCredentialRotation({
      principal: idempotentPrincipal('deviceCredentialRotate', 'idem-dup-fp-race'),
      deviceId: dev3Id,
      vehicleId: dev3.input.vehicleId,
      actorUserId: dev3.input.requestedByUserId,
      actorMembershipId: dev3.input.requestedByMembershipId,
      challengeId: ch3.challengeId,
      challenge: ch3.challenge,
      newPublicKey: collidedKey.pem,
      previousSignature: proofs3.previousSignature,
      newSignature: proofs3.newSignature,
    }),
    'CREDENTIAL_ALREADY_REGISTERED',
  );

  // Unique index device_credential_revocation_id_unique blocks sharing a revocationId across two credentials
  const sharedRevId = new Types.ObjectId();
  await rejectsWithCode(
    (async () => {
      const dA = await linkedDevice();
      const dB = await linkedDevice();
      await db()
        .collection('device_credentials')
        .updateOne(
          { _id: dA.credentialId },
          { $set: { status: 'REVOKED', revokedAt: new Date(), revocationId: sharedRevId } },
        );
      try {
        await db()
          .collection('device_credentials')
          .updateOne(
            { _id: dB.credentialId },
            { $set: { status: 'REVOKED', revokedAt: new Date(), revocationId: sharedRevId } },
          );
      } catch (err) {
        if ((err as { code?: number }).code === 11000) {
          throw new DeviceServiceError('IDEMPOTENCY_KEY_CONFLICT', 'duplicate revocationId');
        }
        throw err;
      }
    })(),
    'IDEMPOTENCY_KEY_CONFLICT',
  );

  // HTTP internal endpoints enforce signed idempotency-key & CREDENTIAL_ROTATED rejection
  const deps = setupDeviceTestAuth();
  const app = createApp({
    internalAuth: {
      ...deps.internalAuth!,
      nonces: new MongoNonceStore(db()),
    },
  });
  await app.ready();
  try {
    const devHttp = await linkedDevice();
    const devHttpId = String(devHttp.deviceId);
    const devHttpCredId = String(devHttp.credentialId);
    const compBodyObj = {
      vehicleId: devHttp.input.vehicleId,
      userId: devHttp.input.requestedByUserId,
      membershipId: devHttp.input.requestedByMembershipId,
    };
    const compBodyBuf = Buffer.from(JSON.stringify(compBodyObj), 'utf8');
    const compPath = `/internal/devices/${devHttpId}/compromise`;

    const missingIdemRes = await app.inject({
      method: 'POST',
      url: compPath,
      headers: v2Headers(compBodyBuf, 'POST', compPath, 'vehicle-service'),
      payload: compBodyBuf,
    });
    assert.equal(missingIdemRes.statusCode, 400);

    // Reject CREDENTIAL_ROTATED on administrative credential revoke endpoint
    const badReasonBuf = Buffer.from(
      JSON.stringify({
        vehicleId: devHttp.input.vehicleId,
        userId: devHttp.input.requestedByUserId,
        membershipId: devHttp.input.requestedByMembershipId,
        reason: 'CREDENTIAL_ROTATED',
      }),
      'utf8',
    );
    const badReasonPath = `/internal/devices/${devHttpId}/credentials/${devHttpCredId}/revoke`;
    const badReasonRes = await app.inject({
      method: 'POST',
      url: badReasonPath,
      headers: v2Headers(badReasonBuf, 'POST', badReasonPath, 'vehicle-service', 'idem-bad-reason'),
      payload: badReasonBuf,
    });
    assert.equal(badReasonRes.statusCode, 400);

    // Commit compromise via HTTP, then replay with a NEW x-nonce and the SAME Idempotency-Key
    const compRes1 = await app.inject({
      method: 'POST',
      url: compPath,
      headers: v2Headers(compBodyBuf, 'POST', compPath, 'vehicle-service', 'idem-http-comp-01'),
      payload: compBodyBuf,
    });
    assert.equal(compRes1.statusCode, 200);
    assert.equal(compRes1.json().replayed, false);

    const compRes2 = await app.inject({
      method: 'POST',
      url: compPath,
      headers: v2Headers(compBodyBuf, 'POST', compPath, 'vehicle-service', 'idem-http-comp-01'),
      payload: compBodyBuf,
    });
    assert.equal(compRes2.statusCode, 200);
    assert.equal(compRes2.json().replayed, true);
    assert.deepEqual(compRes2.json().receipt, compRes1.json().receipt);
  } finally {
    await app.close();
  }
});

test('TKT-017 revocation history paginates deterministically by (revokedAt DESC, _id DESC) using index scan without SORT', async () => {
  const dev = await linkedDevice();
  const deviceId = String(dev.deviceId);
  const credAId = String(dev.credentialId);
  const tiedTime = new Date(Date.now() + 60_000);

  // Rotate A -> B and B -> C at the EXACT same timestamp to force a tie on revokedAt
  const keyB = keyPair();
  const chAB = await createDeviceCredentialRotationChallenge(
    {
      deviceId,
      vehicleId: dev.input.vehicleId,
      actorUserId: dev.input.requestedByUserId,
      actorMembershipId: dev.input.requestedByMembershipId,
      expectedPreviousCredentialId: credAId,
      newPublicKey: keyB.pem,
    },
    { clock: () => tiedTime },
  );
  const proofsAB = signRotationProofs({
    previousPrivateKey: dev.key.privateKey,
    newPrivateKey: keyB.privateKey,
    previousPem: dev.key.pem,
    newPem: keyB.pem,
    deviceId,
    vehicleId: dev.input.vehicleId,
    actorUserId: dev.input.requestedByUserId,
    actorMembershipId: dev.input.requestedByMembershipId,
    previousCredentialId: credAId,
    challengeId: chAB.challengeId,
    challenge: chAB.challenge,
  });
  const rotAB = await completeDeviceCredentialRotation(
    {
      principal: idempotentPrincipal('deviceCredentialRotate', 'idem-hist-tie-1'),
      deviceId,
      vehicleId: dev.input.vehicleId,
      actorUserId: dev.input.requestedByUserId,
      actorMembershipId: dev.input.requestedByMembershipId,
      challengeId: chAB.challengeId,
      challenge: chAB.challenge,
      newPublicKey: keyB.pem,
      previousSignature: proofsAB.previousSignature,
      newSignature: proofsAB.newSignature,
    },
    { clock: () => tiedTime },
  );

  const keyC = keyPair();
  const chBC = await createDeviceCredentialRotationChallenge(
    {
      deviceId,
      vehicleId: dev.input.vehicleId,
      actorUserId: dev.input.requestedByUserId,
      actorMembershipId: dev.input.requestedByMembershipId,
      expectedPreviousCredentialId: rotAB.receipt.newCredentialId,
      newPublicKey: keyC.pem,
    },
    { clock: () => tiedTime },
  );
  const proofsBC = signRotationProofs({
    previousPrivateKey: keyB.privateKey,
    newPrivateKey: keyC.privateKey,
    previousPem: keyB.pem,
    newPem: keyC.pem,
    deviceId,
    vehicleId: dev.input.vehicleId,
    actorUserId: dev.input.requestedByUserId,
    actorMembershipId: dev.input.requestedByMembershipId,
    previousCredentialId: rotAB.receipt.newCredentialId,
    challengeId: chBC.challengeId,
    challenge: chBC.challenge,
  });
  await completeDeviceCredentialRotation(
    {
      principal: idempotentPrincipal('deviceCredentialRotate', 'idem-hist-tie-2'),
      deviceId,
      vehicleId: dev.input.vehicleId,
      actorUserId: dev.input.requestedByUserId,
      actorMembershipId: dev.input.requestedByMembershipId,
      challengeId: chBC.challengeId,
      challenge: chBC.challenge,
      newPublicKey: keyC.pem,
      previousSignature: proofsBC.previousSignature,
      newSignature: proofsBC.newSignature,
    },
    { clock: () => tiedTime },
  );

  // Later terminal device revocation
  await revokeDevice(
    {
      deviceId,
      expectedVehicleId: dev.input.vehicleId,
      reason: 'REPLACED',
      actor: userActor(dev.input.requestedByUserId),
      requestId: 'req-hist-tie-3',
    },
    { clock: () => new Date(tiedTime.getTime() + 5_000) },
  );

  // Page 1 (limit 2) + Page 2 (limit 2) covers all 3 revocation events (device + tied cred B + tied cred A) without duplicates
  const page1 = await listInternalDeviceRevocations({
    deviceId,
    vehicleId: dev.input.vehicleId,
    limit: 2,
  });
  assert.equal(page1.hasMore, true);
  assert.equal(page1.revocations.length, 2);

  const lastP1 = page1.revocations[1]!;
  const page2 = await listInternalDeviceRevocations({
    deviceId,
    vehicleId: dev.input.vehicleId,
    limit: 2,
    afterRevokedAt: lastP1.revokedAt,
    afterId: lastP1.revocationId,
  });
  assert.equal(page2.hasMore, false);
  assert.equal(page2.revocations.length, 1);

  const allIds = [...page1.revocations, ...page2.revocations].map((r) => r.revocationId);
  assert.equal(new Set(allIds).size, 3);
  // Tied revokedAt events (cred B created after cred A) sort deterministically by _id DESC
  assert.equal(page1.revocations[0]!.targetType, 'DEVICE');
  assert.equal(page1.revocations[1]!.credentialId, rotAB.receipt.newCredentialId);
  assert.equal(page2.revocations[0]!.credentialId, credAId);

  // Verify MongoDB 8 winning query plan uses IXSCAN on device_revocation_device_history_cursor_idx with zero SORT stage
  const explain = await db()
    .collection('device_revocations')
    .find({ deviceId: dev.deviceId })
    .sort({ revokedAt: -1, _id: -1 })
    .limit(3)
    .explain('executionStats');
  const winningPlanJson = JSON.stringify(explain.queryPlanner.winningPlan);
  assert.ok(winningPlanJson.includes('device_revocation_device_history_cursor_idx'));
  assert.equal(winningPlanJson.includes('"stage":"SORT"'), false);
});

test('TKT-016 -> TKT-017 upgrade fails closed before migration and upgrades indexes/collections without touching historical documents', async () => {
  const currentDb = db();
  await currentDb
    .collection('device_credentials')
    .dropIndex('device_credential_revocation_id_unique')
    .catch(() => undefined);
  await currentDb
    .collection('device_revocations')
    .dropIndex('device_revocation_device_history_cursor_idx')
    .catch(() => undefined);
  await currentDb
    .collection(DeviceRotationChallengeModel.collection.name)
    .drop()
    .catch(() => undefined);
  await currentDb
    .collection(DeviceIdempotencyRecordModel.collection.name)
    .drop()
    .catch(() => undefined);
  await currentDb.collection(DEVICE_MIGRATION_COLLECTION).insertOne({
    _id: DEVICE_FOUNDATION_MIGRATION_ID as never,
    appliedAt: new Date('2026-11-25T00:00:00.000Z'),
    mode: 'tkt-016-seed',
  });

  // Seed historical TKT-016 device (without compromisedAt / compromisedByUserId fields in raw BSON)
  const histDevId = new Types.ObjectId();
  const histCredId = new Types.ObjectId();
  const histVehId = new Types.ObjectId();
  const histUserId = new Types.ObjectId();
  const histMemId = new Types.ObjectId();
  const parsedHistKey = parseDevicePublicKey(keyPair().pem);
  const t0 = new Date('2026-11-25T10:00:00.000Z');

  await currentDb.collection('devices').insertOne({
    _id: histDevId,
    vehicleId: histVehId,
    identifier: 'tkt016-historical-active',
    status: 'ACTIVE',
    metadata: {
      name: 'Mazda Module',
      manufacturer: null,
      hardwareModel: null,
      hardwareRevision: null,
      firmwareVersion: null,
      serialNumber: null,
    },
    requestedByUserId: histUserId,
    requestedByMembershipId: histMemId,
    linkedByUserId: histUserId,
    linkedAt: t0,
    revokedAt: null,
    revocationId: null,
    lastSeenAt: t0,
    createdAt: t0,
    updatedAt: t0,
  });
  await currentDb.collection('device_credentials').insertOne({
    _id: histCredId,
    deviceId: histDevId,
    keyId: 'dk_hist016xxxxxxxxxxxxxxx',
    algorithm: 'Ed25519',
    publicKey: parsedHistKey.publicKeyPem,
    fingerprint: parsedHistKey.fingerprint,
    status: 'ACTIVE',
    activatedAt: t0,
    expiresAt: null,
    revokedAt: null,
    revocationId: null,
    createdAt: t0,
    updatedAt: t0,
  });

  const beforeDeviceRaw = await currentDb.collection('devices').findOne({ _id: histDevId });
  const beforeCredRaw = await currentDb
    .collection('device_credentials')
    .findOne({ _id: histCredId });

  // Readiness fails closed before TKT-017 migration
  const issuesBefore = await findCriticalDeviceIndexIssues(currentDb);
  assert.ok(
    issuesBefore.includes(
      'Missing or invalid index device_credentials.device_credential_revocation_id_unique',
    ),
  );
  assert.ok(
    issuesBefore.includes(
      'Missing or invalid index device_revocations.device_revocation_device_history_cursor_idx',
    ),
  );
  assert.ok(
    issuesBefore.includes(
      'Missing or invalid index device_rotation_challenges.rotation_challenge_hash_unique',
    ),
  );
  assert.ok(
    issuesBefore.includes(
      'Missing or invalid index device_idempotency_records.device_idempotency_key_unique',
    ),
  );
  await assert.rejects(() => assertDeviceDatabaseReady(), DeviceSchemaNotReadyError);
  await assert.rejects(
    () => inspectDeviceMigrationPostflight(currentDb),
    DeviceSchemaNotReadyError,
  );

  const preflight = await inspectDeviceMigrationPreflight(currentDb);
  assert.equal(preflight.canMigrateSafely, true);
  assert.deepEqual(preflight.blockingReasons, []);

  const applied = await applyDeviceFoundationMigration(currentDb);
  assert.deepEqual(applied.missingOrInvalidIndexIssues, []);
  const postflight = await inspectDeviceMigrationPostflight(currentDb);
  assert.equal(postflight.migrationRecorded, true);
  assert.deepEqual(postflight.missingOrInvalidIndexIssues, []);
  await assertDeviceDatabaseReady();

  // Historical documents remain bit-for-bit untouched
  assert.deepEqual(
    await currentDb.collection('devices').findOne({ _id: histDevId }),
    beforeDeviceRaw,
  );
  assert.deepEqual(
    await currentDb.collection('device_credentials').findOne({ _id: histCredId }),
    beforeCredRaw,
  );

  // Projections map missing compromisedAt / compromisedByUserId to null cleanly
  const detail = await getInternalDeviceById(String(histDevId));
  assert.equal(detail?.compromisedAt, null);
  assert.equal(detail?.compromisedByUserId, null);
});

test('TKT-017 idempotency expiration: before expiresAt, expired record still physically present before TTL sweep, and post-sweep domain semantics', async () => {
  const t0 = new Date(Date.now() + 60_000);
  const beforeExpiry = new Date(t0.getTime() + 24 * 60 * 60 * 1000 - 1_000);
  const atExpiry = new Date(t0.getTime() + 24 * 60 * 60 * 1000);
  const afterSweep = new Date(t0.getTime() + 24 * 60 * 60 * 1000 + 60_000);

  // 1) Rotation: before expiresAt -> replayed; expired physically present -> 409 IDEMPOTENCY_KEY_CONFLICT;
  //    after physical TTL removal -> 409 INVALID_CHALLENGE (consumed challenge prevents re-execution)
  const rotDev = await linkedDevice();
  const rotDevId = String(rotDev.deviceId);
  const rotCredAId = String(rotDev.credentialId);
  const keyB = keyPair();
  const ch = await createDeviceCredentialRotationChallenge(
    {
      deviceId: rotDevId,
      vehicleId: rotDev.input.vehicleId,
      actorUserId: rotDev.input.requestedByUserId,
      actorMembershipId: rotDev.input.requestedByMembershipId,
      expectedPreviousCredentialId: rotCredAId,
      newPublicKey: keyB.pem,
    },
    { clock: () => t0 },
  );
  const proofs = signRotationProofs({
    previousPrivateKey: rotDev.key.privateKey,
    newPrivateKey: keyB.privateKey,
    previousPem: rotDev.key.pem,
    newPem: keyB.pem,
    deviceId: rotDevId,
    vehicleId: rotDev.input.vehicleId,
    actorUserId: rotDev.input.requestedByUserId,
    actorMembershipId: rotDev.input.requestedByMembershipId,
    previousCredentialId: rotCredAId,
    challengeId: ch.challengeId,
    challenge: ch.challenge,
  });
  const rotCall = (clockAt: Date) =>
    completeDeviceCredentialRotation(
      {
        principal: idempotentPrincipal('deviceCredentialRotate', 'idem-exp-rot'),
        deviceId: rotDevId,
        vehicleId: rotDev.input.vehicleId,
        actorUserId: rotDev.input.requestedByUserId,
        actorMembershipId: rotDev.input.requestedByMembershipId,
        challengeId: ch.challengeId,
        challenge: ch.challenge,
        newPublicKey: keyB.pem,
        previousSignature: proofs.previousSignature,
        newSignature: proofs.newSignature,
      },
      { clock: () => clockAt },
    );

  const initialRot = await rotCall(t0);
  assert.equal(initialRot.replayed, false);

  const validReplayRot = await rotCall(beforeExpiry);
  assert.equal(validReplayRot.replayed, true);
  assert.deepEqual(validReplayRot.receipt, initialRot.receipt);

  // Expired record still physically stored in MongoDB (TTL monitor has not swept yet):
  // 24h window enforced deterministically without relying on TTL monitor punctuality!
  const storedRotIdem = await DeviceIdempotencyRecordModel.findOne({
    idempotencyKey: 'idem-exp-rot',
  })
    .lean()
    .exec();
  assert.ok(storedRotIdem, 'expired idempotency record still exists physically');
  await rejectsWithCode(rotCall(atExpiry), 'IDEMPOTENCY_KEY_CONFLICT');
  assert.ok(
    await DeviceIdempotencyRecordModel.findOne({ idempotencyKey: 'idem-exp-rot' }).lean().exec(),
    'expired record is NOT unsafely deleted by application code',
  );

  // Simulate MongoDB TTL background sweep deleting the expired document
  await db().collection('device_idempotency_records').deleteOne({ _id: storedRotIdem._id });
  await rejectsWithCode(rotCall(afterSweep), 'INVALID_CHALLENGE');

  // 2) Individual credential revocation after TTL sweep: domain admits historical idempotent 200 (created: false)!
  const revCall = (clockAt: Date) =>
    revokeDeviceCredentialWithIdempotency(
      {
        principal: idempotentPrincipal('deviceCredentialRevoke', 'idem-exp-cred-rev'),
        deviceId: rotDevId,
        credentialId: initialRot.receipt.newCredentialId,
        vehicleId: rotDev.input.vehicleId,
        actorUserId: rotDev.input.requestedByUserId,
        actorMembershipId: rotDev.input.requestedByMembershipId,
        reason: 'LOST',
      },
      { clock: () => clockAt },
    );

  const initialCredRev = await revCall(t0);
  assert.equal(initialCredRev.replayed, false);
  assert.equal(initialCredRev.receipt.created, true);

  await rejectsWithCode(revCall(atExpiry), 'IDEMPOTENCY_KEY_CONFLICT');
  await db()
    .collection('device_idempotency_records')
    .deleteOne({ idempotencyKey: 'idem-exp-cred-rev' });

  const postSweepCredRev = await revCall(afterSweep);
  assert.equal(postSweepCredRev.replayed, false);
  assert.equal(postSweepCredRev.receipt.created, false);
  assert.equal(postSweepCredRev.receipt.revocationId, initialCredRev.receipt.revocationId);
  assert.equal(postSweepCredRev.receipt.reason, 'LOST');

  // 3) Compromise after TTL sweep: while COMPROMISED -> domain returns historical 200 (created: false);
  //    once transitioned COMPROMISED -> REVOKED -> domain rejects with 409 DEVICE_REVOKED!
  const compCall = (clockAt: Date) =>
    compromiseDeviceWithIdempotency(
      {
        principal: idempotentPrincipal('deviceCompromise', 'idem-exp-comp'),
        deviceId: rotDevId,
        vehicleId: rotDev.input.vehicleId,
        actorUserId: rotDev.input.requestedByUserId,
        actorMembershipId: rotDev.input.requestedByMembershipId,
      },
      { clock: () => clockAt },
    );

  const initialComp = await compCall(t0);
  assert.equal(initialComp.receipt.created, true);
  await rejectsWithCode(compCall(atExpiry), 'IDEMPOTENCY_KEY_CONFLICT');
  await db()
    .collection('device_idempotency_records')
    .deleteOne({ idempotencyKey: 'idem-exp-comp' });

  const postSweepCompWhileCompromised = await compCall(afterSweep);
  assert.equal(postSweepCompWhileCompromised.replayed, false);
  assert.equal(postSweepCompWhileCompromised.receipt.created, false);
  assert.equal(
    postSweepCompWhileCompromised.receipt.compromisedAt,
    initialComp.receipt.compromisedAt,
  );

  await db()
    .collection('device_idempotency_records')
    .deleteOne({ idempotencyKey: 'idem-exp-comp' });
  await revokeDevice({
    deviceId: rotDevId,
    expectedVehicleId: rotDev.input.vehicleId,
    reason: 'SECURITY_COMPROMISE',
    actor: userActor(rotDev.input.requestedByUserId),
    requestId: 'req-exp-comp-final-revoke',
  });
  await rejectsWithCode(compCall(afterSweep), 'DEVICE_REVOKED');
});

test('TKT-017 concurrent rotation races (vs individual cred revoke, vs compromise, concurrent confirmations) and lost post-commit HTTP response recovery', async () => {
  // 1) Concurrent rotation confirmations with SAME Idempotency-Key -> one commits, one replays, 1 B created
  const dSame = await linkedDevice();
  const dSameId = String(dSame.deviceId);
  const dSameCredA = String(dSame.credentialId);
  const keyBSame = keyPair();
  const chSame = await createDeviceCredentialRotationChallenge({
    deviceId: dSameId,
    vehicleId: dSame.input.vehicleId,
    actorUserId: dSame.input.requestedByUserId,
    actorMembershipId: dSame.input.requestedByMembershipId,
    expectedPreviousCredentialId: dSameCredA,
    newPublicKey: keyBSame.pem,
  });
  const proofsSame = signRotationProofs({
    previousPrivateKey: dSame.key.privateKey,
    newPrivateKey: keyBSame.privateKey,
    previousPem: dSame.key.pem,
    newPem: keyBSame.pem,
    deviceId: dSameId,
    vehicleId: dSame.input.vehicleId,
    actorUserId: dSame.input.requestedByUserId,
    actorMembershipId: dSame.input.requestedByMembershipId,
    previousCredentialId: dSameCredA,
    challengeId: chSame.challengeId,
    challenge: chSame.challenge,
  });
  const [same1, same2] = await Promise.all([
    completeDeviceCredentialRotation({
      principal: idempotentPrincipal('deviceCredentialRotate', 'idem-rot-same-race'),
      deviceId: dSameId,
      vehicleId: dSame.input.vehicleId,
      actorUserId: dSame.input.requestedByUserId,
      actorMembershipId: dSame.input.requestedByMembershipId,
      challengeId: chSame.challengeId,
      challenge: chSame.challenge,
      newPublicKey: keyBSame.pem,
      previousSignature: proofsSame.previousSignature,
      newSignature: proofsSame.newSignature,
    }),
    completeDeviceCredentialRotation({
      principal: idempotentPrincipal('deviceCredentialRotate', 'idem-rot-same-race'),
      deviceId: dSameId,
      vehicleId: dSame.input.vehicleId,
      actorUserId: dSame.input.requestedByUserId,
      actorMembershipId: dSame.input.requestedByMembershipId,
      challengeId: chSame.challengeId,
      challenge: chSame.challenge,
      newPublicKey: keyBSame.pem,
      previousSignature: proofsSame.previousSignature,
      newSignature: proofsSame.newSignature,
    }),
  ]);
  assert.deepEqual(same1.receipt, same2.receipt);
  assert.ok([same1.replayed, same2.replayed].includes(false));
  assert.ok([same1.replayed, same2.replayed].includes(true));
  assert.equal(await DeviceCredentialModel.countDocuments({ deviceId: dSame.deviceId }), 2);

  // 2) Concurrent rotation confirmations with DIFFERENT Idempotency-Keys -> exactly 1 succeeds, 1 rejects
  const dDiff = await linkedDevice();
  const dDiffId = String(dDiff.deviceId);
  const dDiffCredA = String(dDiff.credentialId);
  const keyBDiff = keyPair();
  const chDiff = await createDeviceCredentialRotationChallenge({
    deviceId: dDiffId,
    vehicleId: dDiff.input.vehicleId,
    actorUserId: dDiff.input.requestedByUserId,
    actorMembershipId: dDiff.input.requestedByMembershipId,
    expectedPreviousCredentialId: dDiffCredA,
    newPublicKey: keyBDiff.pem,
  });
  const proofsDiff = signRotationProofs({
    previousPrivateKey: dDiff.key.privateKey,
    newPrivateKey: keyBDiff.privateKey,
    previousPem: dDiff.key.pem,
    newPem: keyBDiff.pem,
    deviceId: dDiffId,
    vehicleId: dDiff.input.vehicleId,
    actorUserId: dDiff.input.requestedByUserId,
    actorMembershipId: dDiff.input.requestedByMembershipId,
    previousCredentialId: dDiffCredA,
    challengeId: chDiff.challengeId,
    challenge: chDiff.challenge,
  });
  const diffSettled = await Promise.allSettled([
    completeDeviceCredentialRotation({
      principal: idempotentPrincipal('deviceCredentialRotate', 'idem-rot-diff-1'),
      deviceId: dDiffId,
      vehicleId: dDiff.input.vehicleId,
      actorUserId: dDiff.input.requestedByUserId,
      actorMembershipId: dDiff.input.requestedByMembershipId,
      challengeId: chDiff.challengeId,
      challenge: chDiff.challenge,
      newPublicKey: keyBDiff.pem,
      previousSignature: proofsDiff.previousSignature,
      newSignature: proofsDiff.newSignature,
    }),
    completeDeviceCredentialRotation({
      principal: idempotentPrincipal('deviceCredentialRotate', 'idem-rot-diff-2'),
      deviceId: dDiffId,
      vehicleId: dDiff.input.vehicleId,
      actorUserId: dDiff.input.requestedByUserId,
      actorMembershipId: dDiff.input.requestedByMembershipId,
      challengeId: chDiff.challengeId,
      challenge: chDiff.challenge,
      newPublicKey: keyBDiff.pem,
      previousSignature: proofsDiff.previousSignature,
      newSignature: proofsDiff.newSignature,
    }),
  ]);
  assert.equal(diffSettled.filter((r) => r.status === 'fulfilled').length, 1);
  assert.equal(diffSettled.filter((r) => r.status === 'rejected').length, 1);
  assert.equal(await DeviceCredentialModel.countDocuments({ deviceId: dDiff.deviceId }), 2);

  // 3) Rotation concurrent with individual credential revocation of A: coherent outcome (either B active or A revoked with 0 active, never >1 active)
  const dRaceRev = await linkedDevice();
  const dRaceRevId = String(dRaceRev.deviceId);
  const dRaceRevCredA = String(dRaceRev.credentialId);
  const keyBRaceRev = keyPair();
  const chRaceRev = await createDeviceCredentialRotationChallenge({
    deviceId: dRaceRevId,
    vehicleId: dRaceRev.input.vehicleId,
    actorUserId: dRaceRev.input.requestedByUserId,
    actorMembershipId: dRaceRev.input.requestedByMembershipId,
    expectedPreviousCredentialId: dRaceRevCredA,
    newPublicKey: keyBRaceRev.pem,
  });
  const proofsRaceRev = signRotationProofs({
    previousPrivateKey: dRaceRev.key.privateKey,
    newPrivateKey: keyBRaceRev.privateKey,
    previousPem: dRaceRev.key.pem,
    newPem: keyBRaceRev.pem,
    deviceId: dRaceRevId,
    vehicleId: dRaceRev.input.vehicleId,
    actorUserId: dRaceRev.input.requestedByUserId,
    actorMembershipId: dRaceRev.input.requestedByMembershipId,
    previousCredentialId: dRaceRevCredA,
    challengeId: chRaceRev.challengeId,
    challenge: chRaceRev.challenge,
  });
  const [rotVsCredRev, credRevVsRot] = await Promise.allSettled([
    completeDeviceCredentialRotation({
      principal: idempotentPrincipal('deviceCredentialRotate', 'idem-race-rot-vs-cred'),
      deviceId: dRaceRevId,
      vehicleId: dRaceRev.input.vehicleId,
      actorUserId: dRaceRev.input.requestedByUserId,
      actorMembershipId: dRaceRev.input.requestedByMembershipId,
      challengeId: chRaceRev.challengeId,
      challenge: chRaceRev.challenge,
      newPublicKey: keyBRaceRev.pem,
      previousSignature: proofsRaceRev.previousSignature,
      newSignature: proofsRaceRev.newSignature,
    }),
    revokeDeviceCredentialWithIdempotency({
      principal: idempotentPrincipal('deviceCredentialRevoke', 'idem-race-cred-vs-rot'),
      deviceId: dRaceRevId,
      credentialId: dRaceRevCredA,
      vehicleId: dRaceRev.input.vehicleId,
      actorUserId: dRaceRev.input.requestedByUserId,
      actorMembershipId: dRaceRev.input.requestedByMembershipId,
      reason: 'LOST',
    }),
  ]);
  assert.equal(credRevVsRot.status, 'fulfilled');
  const postRaceRevState = await getInternalDeviceById(dRaceRevId);
  assert.ok(postRaceRevState);
  if (rotVsCredRev.status === 'fulfilled') {
    // Rotation committed first -> credRevVsRot ran on historical A without revoking B!
    assert.equal(postRaceRevState.operational, true);
    assert.equal(
      postRaceRevState.credential?.credentialId,
      rotVsCredRev.value.receipt.newCredentialId,
    );
    assert.equal(credRevVsRot.value.receipt.reason, 'CREDENTIAL_ROTATED');
  } else {
    // Individual revocation committed first -> rotation rejected cleanly and device is non-operational!
    assert.equal(postRaceRevState.operational, false);
    assert.equal(await findEffectiveDeviceBinding(dRaceRevId), null);
  }

  // 4) Rotation concurrent with device COMPROMISED declaration -> always ends COMPROMISED with zero active credentials and zero binding!
  const dRaceComp = await linkedDevice();
  const dRaceCompId = String(dRaceComp.deviceId);
  const dRaceCompCredA = String(dRaceComp.credentialId);
  const keyBRaceComp = keyPair();
  const chRaceComp = await createDeviceCredentialRotationChallenge({
    deviceId: dRaceCompId,
    vehicleId: dRaceComp.input.vehicleId,
    actorUserId: dRaceComp.input.requestedByUserId,
    actorMembershipId: dRaceComp.input.requestedByMembershipId,
    expectedPreviousCredentialId: dRaceCompCredA,
    newPublicKey: keyBRaceComp.pem,
  });
  const proofsRaceComp = signRotationProofs({
    previousPrivateKey: dRaceComp.key.privateKey,
    newPrivateKey: keyBRaceComp.privateKey,
    previousPem: dRaceComp.key.pem,
    newPem: keyBRaceComp.pem,
    deviceId: dRaceCompId,
    vehicleId: dRaceComp.input.vehicleId,
    actorUserId: dRaceComp.input.requestedByUserId,
    actorMembershipId: dRaceComp.input.requestedByMembershipId,
    previousCredentialId: dRaceCompCredA,
    challengeId: chRaceComp.challengeId,
    challenge: chRaceComp.challenge,
  });
  const [, compVsRot] = await Promise.allSettled([
    completeDeviceCredentialRotation({
      principal: idempotentPrincipal('deviceCredentialRotate', 'idem-race-rot-vs-comp'),
      deviceId: dRaceCompId,
      vehicleId: dRaceComp.input.vehicleId,
      actorUserId: dRaceComp.input.requestedByUserId,
      actorMembershipId: dRaceComp.input.requestedByMembershipId,
      challengeId: chRaceComp.challengeId,
      challenge: chRaceComp.challenge,
      newPublicKey: keyBRaceComp.pem,
      previousSignature: proofsRaceComp.previousSignature,
      newSignature: proofsRaceComp.newSignature,
    }),
    compromiseDeviceWithIdempotency({
      principal: idempotentPrincipal('deviceCompromise', 'idem-race-comp-vs-rot'),
      deviceId: dRaceCompId,
      vehicleId: dRaceComp.input.vehicleId,
      actorUserId: dRaceComp.input.requestedByUserId,
      actorMembershipId: dRaceComp.input.requestedByMembershipId,
    }),
  ]);
  assert.equal(compVsRot.status, 'fulfilled');
  const postRaceCompState = await getInternalDeviceById(dRaceCompId);
  assert.equal(postRaceCompState?.status, 'COMPROMISED');
  assert.equal(postRaceCompState?.operational, false);
  assert.equal(
    await DeviceCredentialModel.countDocuments({ deviceId: dRaceComp.deviceId, status: 'ACTIVE' }),
    0,
  );
  assert.equal(await findEffectiveDeviceBinding(dRaceCompId), null);

  // 5) Lost HTTP response post-commit on credential rotation: explicit retry with fresh x-nonce + same Idempotency-Key recovers exact receipt
  const deps = setupDeviceTestAuth();
  const app = createApp({
    internalAuth: {
      ...deps.internalAuth!,
      nonces: new MongoNonceStore(db()),
    },
  });
  await app.ready();
  try {
    const dLost = await linkedDevice();
    const dLostId = String(dLost.deviceId);
    const dLostCredA = String(dLost.credentialId);
    const keyBLost = keyPair();
    const chLost = await createDeviceCredentialRotationChallenge({
      deviceId: dLostId,
      vehicleId: dLost.input.vehicleId,
      actorUserId: dLost.input.requestedByUserId,
      actorMembershipId: dLost.input.requestedByMembershipId,
      expectedPreviousCredentialId: dLostCredA,
      newPublicKey: keyBLost.pem,
    });
    const proofsLost = signRotationProofs({
      previousPrivateKey: dLost.key.privateKey,
      newPrivateKey: keyBLost.privateKey,
      previousPem: dLost.key.pem,
      newPem: keyBLost.pem,
      deviceId: dLostId,
      vehicleId: dLost.input.vehicleId,
      actorUserId: dLost.input.requestedByUserId,
      actorMembershipId: dLost.input.requestedByMembershipId,
      previousCredentialId: dLostCredA,
      challengeId: chLost.challengeId,
      challenge: chLost.challenge,
    });
    const rotPath = `/internal/devices/${dLostId}/credentials/rotate`;
    const rotBuf = Buffer.from(
      JSON.stringify({
        vehicleId: dLost.input.vehicleId,
        userId: dLost.input.requestedByUserId,
        membershipId: dLost.input.requestedByMembershipId,
        challengeId: chLost.challengeId,
        challenge: chLost.challenge,
        newPublicKey: keyBLost.pem,
        previousSignature: proofsLost.previousSignature,
        newSignature: proofsLost.newSignature,
      }),
      'utf8',
    );
    // First call commits in MongoDB, caller "drops" the response payload
    const firstHttpRot = await app.inject({
      method: 'POST',
      url: rotPath,
      headers: v2Headers(rotBuf, 'POST', rotPath, 'vehicle-service', 'idem-lost-http-rot'),
      payload: rotBuf,
    });
    assert.equal(firstHttpRot.statusCode, 200);
    // Explicit retry with NEW transport nonce and SAME Idempotency-Key recovers the committed receipt
    const recoveredHttpRot = await app.inject({
      method: 'POST',
      url: rotPath,
      headers: v2Headers(rotBuf, 'POST', rotPath, 'vehicle-service', 'idem-lost-http-rot'),
      payload: rotBuf,
    });
    assert.equal(recoveredHttpRot.statusCode, 200);
    assert.equal(recoveredHttpRot.json().replayed, true);
    assert.deepEqual(recoveredHttpRot.json().receipt, firstHttpRot.json().receipt);
  } finally {
    await app.close();
  }
});

test('TKT-017 revocation referential integrity: service, preflight, and postflight fail closed on missing, duplicated, or cross-referenced revocationIds without mutating records', async () => {
  const currentDb = db();
  const d1 = await linkedDevice();
  const d2 = await linkedDevice();

  // Rotate d1 A -> B so d1 has a legitimately revoked credential A
  const d1Id = String(d1.deviceId);
  const d1CredA = String(d1.credentialId);
  const keyB = keyPair();
  const ch = await createDeviceCredentialRotationChallenge({
    deviceId: d1Id,
    vehicleId: d1.input.vehicleId,
    actorUserId: d1.input.requestedByUserId,
    actorMembershipId: d1.input.requestedByMembershipId,
    expectedPreviousCredentialId: d1CredA,
    newPublicKey: keyB.pem,
  });
  const proofs = signRotationProofs({
    previousPrivateKey: d1.key.privateKey,
    newPrivateKey: keyB.privateKey,
    previousPem: d1.key.pem,
    newPem: keyB.pem,
    deviceId: d1Id,
    vehicleId: d1.input.vehicleId,
    actorUserId: d1.input.requestedByUserId,
    actorMembershipId: d1.input.requestedByMembershipId,
    previousCredentialId: d1CredA,
    challengeId: ch.challengeId,
    challenge: ch.challenge,
  });
  const rot = await completeDeviceCredentialRotation({
    principal: idempotentPrincipal('deviceCredentialRotate', 'idem-ref-integrity'),
    deviceId: d1Id,
    vehicleId: d1.input.vehicleId,
    actorUserId: d1.input.requestedByUserId,
    actorMembershipId: d1.input.requestedByMembershipId,
    challengeId: ch.challengeId,
    challenge: ch.challenge,
    newPublicKey: keyB.pem,
    previousSignature: proofs.previousSignature,
    newSignature: proofs.newSignature,
  });
  const validRevId = new Types.ObjectId(rot.receipt.revocationId);

  // Case 1: Credential references a non-existent revocationId
  const missingRevId = new Types.ObjectId();
  await currentDb
    .collection('device_credentials')
    .updateOne({ _id: d1.credentialId }, { $set: { revocationId: missingRevId } });

  const preflightMissing = await inspectDeviceMigrationPreflight(currentDb);
  assert.equal(preflightMissing.canMigrateSafely, false);
  assert.ok(preflightMissing.inconsistentStateDeviceIds.includes(d1Id));
  assert.ok(preflightMissing.inconsistentRevocationIds.includes(String(missingRevId)));
  await assert.rejects(
    () => inspectDeviceMigrationPostflight(currentDb),
    DeviceMigrationBlockedError,
  );
  await rejectsWithCode(getInternalDeviceById(d1Id), 'INCONSISTENT_DEVICE_STATE');
  await rejectsWithCode(
    revokeDeviceCredentialWithIdempotency({
      principal: idempotentPrincipal('deviceCredentialRevoke', 'idem-ref-missing'),
      deviceId: d1Id,
      credentialId: d1CredA,
      vehicleId: d1.input.vehicleId,
      actorUserId: d1.input.requestedByUserId,
      actorMembershipId: d1.input.requestedByMembershipId,
      reason: 'LOST',
    }),
    'INCONSISTENT_DEVICE_STATE',
  );

  // Case 2: Credential references an existing revocation event belonging to ANOTHER credentialId / deviceId
  const d2CredRev = await revokeDeviceCredential({
    deviceId: String(d2.deviceId),
    credentialId: String(d2.credentialId),
    expectedVehicleId: d2.input.vehicleId,
    reason: 'LOST',
    actor: userActor(d2.input.requestedByUserId),
    requestId: 'req-d2-cred-rev',
  });
  // Drop unique index temporarily only to simulate legacy/corrupted duplicate or cross-reference on disk
  await currentDb
    .collection('device_credentials')
    .dropIndex('device_credential_revocation_id_unique');
  await currentDb
    .collection('device_credentials')
    .updateOne({ _id: d1.credentialId }, { $set: { revocationId: d2CredRev.revocation._id } });

  const snapshotCorruptedCred = await currentDb
    .collection('device_credentials')
    .findOne({ _id: d1.credentialId });

  const preflightCross = await inspectDeviceMigrationPreflight(currentDb);
  assert.equal(preflightCross.canMigrateSafely, false);
  assert.ok(preflightCross.inconsistentStateDeviceIds.includes(d1Id));
  assert.ok(preflightCross.inconsistentStateDeviceIds.includes(String(d2.deviceId)));
  await assert.rejects(
    () => applyDeviceFoundationMigration(currentDb),
    DeviceMigrationBlockedError,
  );
  await assert.rejects(
    () => inspectDeviceMigrationPostflight(currentDb),
    DeviceMigrationBlockedError,
  );
  // Neither preflight, apply, nor postflight invented or auto-repaired the corrupted document
  assert.deepEqual(
    await currentDb.collection('device_credentials').findOne({ _id: d1.credentialId }),
    snapshotCorruptedCred,
  );

  // Restore clean reference and index so database state is healthy again
  await currentDb
    .collection('device_credentials')
    .updateOne({ _id: d1.credentialId }, { $set: { revocationId: validRevId } });
  await applyDeviceFoundationMigration(currentDb);
  const restoredPostflight = await inspectDeviceMigrationPostflight(currentDb);
  assert.equal(restoredPostflight.canMigrateSafely, true);
});
