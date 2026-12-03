import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign, type KeyObject } from 'node:crypto';
import { after, before, beforeEach, test } from 'node:test';
import mongoose, { Types } from 'mongoose';
import { generateNonce, signRequest, type KeyEntry } from '@pichu/internal-auth';
import type {
  DeviceCapabilityManifest,
  DeviceStateReportSignedFields,
  InternalDeviceStateReportVerifyRequest,
  InternalUnsignedHeadersV2,
} from '@pichu/contracts';
import { createNonceIndexes } from '@pichu/internal-auth-adapters/mongodb';
import type { InternalPrincipal } from '@pichu/internal-auth-adapters/types';
import { startAuthenticatedMongo } from '../../../../scripts/helpers/authenticated-mongo.js';
import { createApp } from '../../src/app.js';
import {
  DEVICE_MIGRATION_COLLECTION,
  ensureDevelopmentDatabaseSchema,
} from '../../src/database/bootstrap.js';
import { closeDatabase, connectDatabase } from '../../src/database/connection.js';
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
import { buildDeviceStateReportMessage } from '../../src/security/device-state-report.js';
import {
  confirmDeviceCapabilityManifest,
  createDeviceCapabilityChallenge,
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
import { verifyDeviceStateReport } from '../../src/services/device-state-report.service.js';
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
  await ensureDevelopmentDatabaseSchema(() => undefined);
  await createNonceIndexes(db());
});

after(async () => {
  await closeDatabase().catch(() => undefined);
  await mongoCluster?.cleanup().catch(() => undefined);
});

beforeEach(async () => {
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
let requestSequence = 0;

function principal(operationId: string, idempotencyKey?: string): InternalPrincipal {
  return Object.freeze({
    environment: 'test',
    sender: 'vehicle-service',
    audience: 'device-service',
    keyId: 'k',
    operationId,
    requestId: `req-sr-${(requestSequence += 1)}`,
    nonce: `nonce-sr-${requestSequence}`,
    timestamp: Date.now(),
    deadline: Date.now() + 5_000,
    ...(idempotencyKey !== undefined ? { idempotencyKey } : {}),
  });
}

function userActor(userId: string) {
  return revocationActorFromInternalPrincipal(principal('deviceRevoke'), userId);
}

async function registeredDevice(vehicleId = String(new Types.ObjectId())) {
  const key = keyPair();
  const input = {
    identifier: `esp32-sr-${(identifierSequence += 1)}`,
    publicKey: key.pem,
    vehicleId,
    requestedByUserId: String(new Types.ObjectId()),
    requestedByMembershipId: String(new Types.ObjectId()),
  };
  const registered = await registerDevice(input);
  return {
    deviceId: String(registered.deviceId),
    vehicleId,
    userId: input.requestedByUserId,
    membershipId: input.requestedByMembershipId,
    credentialId: String(registered.credentialId),
    key,
  };
}
type Device = Awaited<ReturnType<typeof registeredDevice>>;

async function linkedDevice(vehicleId?: string): Promise<Device> {
  const device = await registeredDevice(vehicleId);
  const challenge = await createDeviceChallenge({
    deviceId: device.deviceId,
    vehicleId: device.vehicleId,
    requestedByUserId: device.userId,
    requestedByMembershipId: device.membershipId,
  });
  assert.equal(challenge.ok, true);
  if (!challenge.ok) throw new Error('unreachable');
  const linked = await completeDeviceLink({
    deviceId: device.deviceId,
    vehicleId: device.vehicleId,
    challengeId: challenge.challengeId,
    challenge: challenge.challenge,
    signature: sign(
      null,
      buildDeviceLinkProofMessage(challenge.data),
      device.key.privateKey,
    ).toString('base64url'),
    actorUserId: device.userId,
    actorMembershipId: device.membershipId,
  });
  assert.equal(linked.linked, true);
  return device;
}

const sunroof = {
  capabilityKey: 'sunroof.main',
  kind: 'SUNROOF' as const,
  capabilityVersion: 1,
  supportedConfigSchemaVersions: [1],
  supportedActions: ['CLOSE' as const, 'OPEN' as const, 'STOP' as const],
};

async function attest(device: Device, idempotencyKey: string) {
  const challenge = await createDeviceCapabilityChallenge({
    deviceId: device.deviceId,
    vehicleId: device.vehicleId,
    actorUserId: device.userId,
    actorMembershipId: device.membershipId,
    expectedCredentialId: device.credentialId,
  });
  const manifest: DeviceCapabilityManifest = {
    manifestSequence: challenge.manifestSequence,
    protocolVersion: 1,
    firmwareVersion: '1.0.0',
    capabilities: [sunroof],
  };
  const signature = sign(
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
    device.key.privateKey,
  ).toString('base64url');
  return confirmDeviceCapabilityManifest({
    principal: principal('deviceCapabilityManifestConfirm', idempotencyKey),
    deviceId: device.deviceId,
    vehicleId: device.vehicleId,
    actorUserId: device.userId,
    actorMembershipId: device.membershipId,
    challengeId: challenge.challengeId,
    challenge: challenge.challenge,
    manifest,
    signature,
  });
}

async function rotate(device: Device, idempotencyKey: string): Promise<Device> {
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
  const rotated = await completeDeviceCredentialRotation({
    principal: principal('deviceCredentialRotate', idempotencyKey),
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
  });
  return { ...device, credentialId: rotated.receipt.newCredentialId, key: newKey };
}

/** An attested, linked, ACTIVE device: the only state in which a report can verify. */
async function reportingDevice(vehicleId?: string): Promise<Device> {
  const device = await linkedDevice(vehicleId);
  await attest(device, `sr-attest-${(identifierSequence += 1)}`);
  return device;
}

const moduleId = String(new Types.ObjectId());
let reportSequence = 0;

function fieldsFor(device: Device, overrides: Partial<DeviceStateReportSignedFields> = {}) {
  const fields: DeviceStateReportSignedFields = {
    deviceId: device.deviceId,
    vehicleId: device.vehicleId,
    moduleId,
    credentialId: device.credentialId,
    credentialFingerprint: parseDevicePublicKey(device.key.pem).fingerprint,
    reportId: `rep_${(reportSequence += 1)}`,
    bootId: 'boot_one',
    bootCounter: 1,
    sequence: reportSequence,
    schemaKind: 'SUNROOF_POSITION',
    schemaVersion: 1,
    quality: 'MEASURED',
    observationSource: 'DEVICE_SENSOR',
    observationTimeTrust: 'TRUSTED',
    observedAt: '2026-12-02T20:03:04.005Z',
    appliedConfigurationVersion: null,
    commandId: null,
    value: { position: 'CLOSED', tilt: false },
    ...overrides,
  };
  return fields;
}

function request(
  device: Device,
  overrides: Partial<DeviceStateReportSignedFields> = {},
  signer: KeyObject = device.key.privateKey,
  capability: { capabilityKey: string; kind: 'SUNROOF' } = {
    capabilityKey: 'sunroof.main',
    kind: 'SUNROOF',
  },
): InternalDeviceStateReportVerifyRequest {
  const fields = fieldsFor(device, overrides);
  const signature = sign(null, buildDeviceStateReportMessage(fields), signer).toString('base64url');
  return { envelope: { ...fields, signature }, expectedCapability: capability };
}

function verifyFor(
  device: Device,
  body: unknown,
  options: Parameters<typeof verifyDeviceStateReport>[1] = {},
  path: { vehicleId?: string; deviceId?: string } = {},
) {
  return verifyDeviceStateReport(
    {
      vehicleId: path.vehicleId ?? device.vehicleId,
      deviceId: path.deviceId ?? device.deviceId,
      request: body,
    },
    options,
  );
}

async function rejectsWithCode(promise: Promise<unknown>, code: DeviceServiceError['code']) {
  await assert.rejects(
    promise,
    (error: unknown) => error instanceof DeviceServiceError && error.code === code,
    code,
  );
}

async function snapshotDeviceState(device: Device) {
  const deviceDoc = await db()
    .collection('devices')
    .findOne({ _id: new Types.ObjectId(device.deviceId) });
  const credentials = await db()
    .collection('device_credentials')
    .find({ deviceId: new Types.ObjectId(device.deviceId) })
    .sort({ _id: 1 })
    .toArray();
  const manifests = await db()
    .collection(DeviceCapabilityManifestModel.collection.name)
    .find({ deviceId: new Types.ObjectId(device.deviceId) })
    .sort({ _id: 1 })
    .toArray();
  const challenges = await db()
    .collection(DeviceCapabilityChallengeModel.collection.name)
    .countDocuments({});
  const idempotency = await db()
    .collection(DeviceIdempotencyRecordModel.collection.name)
    .countDocuments({});
  return JSON.stringify({ deviceDoc, credentials, manifests, challenges, idempotency });
}

test('MongoDB 8: a signed report verifies with full context, hash of the rebuilt message, and writes nothing', async () => {
  const device = await reportingDevice();
  const before = await snapshotDeviceState(device);
  const body = request(device);

  const result = await verifyFor(device, body, { now: new Date() });
  const expectedMessage = buildDeviceStateReportMessage(
    (({ signature, ...fields }) => {
      void signature;
      return fields;
    })(body.envelope),
  );
  assert.equal(
    result.messageHash,
    `sha256:${createHash('sha256').update(expectedMessage).digest('hex')}`,
  );
  assert.equal(result.verified, true);
  assert.equal(result.protocol, 'pichu-device-state-report-v1');
  assert.equal(result.deviceId, device.deviceId);
  assert.equal(result.vehicleId, device.vehicleId);
  assert.equal(result.moduleId, moduleId);
  assert.equal(result.credentialId, device.credentialId);
  assert.equal(result.fingerprint, parseDevicePublicKey(device.key.pem).fingerprint);
  assert.equal(result.credentialStatus, 'ACTIVE');
  assert.equal(result.deviceStatus, 'ACTIVE');
  assert.equal(result.capabilityEvidenceStatus, 'VERIFIED');
  assert.equal(result.capabilityKey, 'sunroof.main');
  assert.equal(result.capabilityVersion, 1);
  const serialized = JSON.stringify(result);
  for (const secret of [
    body.envelope.signature,
    'BEGIN PUBLIC KEY',
    device.key.pem.split('\n')[1] ?? device.key.pem,
  ]) {
    assert.equal(serialized.includes(secret), false);
  }

  // Verification is read-only: lastSeenAt, updatedAt, credentials, manifests and challenges stay.
  assert.equal(await snapshotDeviceState(device), before);
  const stored = await db()
    .collection('devices')
    .findOne({ _id: new Types.ObjectId(device.deviceId) });
  assert.equal(stored?.lastSeenAt ?? null, null);

  // Repeating the very same report is stateless on the Device side (replay is Automation's job).
  const again = await verifyFor(device, body);
  assert.equal(again.messageHash, result.messageHash);
  assert.equal(await snapshotDeviceState(device), before);

  // UNKNOWN reports (value null, source NONE, no observation time) verify as well.
  const unknown = await verifyFor(
    device,
    request(device, {
      quality: 'UNKNOWN',
      observationSource: 'NONE',
      observationTimeTrust: 'UNAVAILABLE',
      observedAt: null,
      value: null,
    }),
  );
  assert.match(unknown.messageHash, /^sha256:[0-9a-f]{64}$/);
  assert.notEqual(unknown.messageHash, result.messageHash);
});

test('forged, tampered and cross-domain signatures are rejected as INVALID_PROOF', async () => {
  const device = await reportingDevice();
  const stranger = keyPair();
  const good = request(device);

  await rejectsWithCode(
    verifyFor(device, request(device, {}, stranger.privateKey)),
    'INVALID_PROOF',
  );

  // Any change after signing breaks the proof (message is rebuilt from the fields).
  const tamperedValue = {
    ...good,
    envelope: { ...good.envelope, value: { position: 'OPEN', tilt: false } },
  };
  await rejectsWithCode(verifyFor(device, tamperedValue), 'INVALID_PROOF');
  const tamperedSequence = {
    ...good,
    envelope: { ...good.envelope, sequence: good.envelope.sequence + 1 },
  };
  await rejectsWithCode(verifyFor(device, tamperedSequence), 'INVALID_PROOF');
  const tamperedModule = {
    ...good,
    envelope: { ...good.envelope, moduleId: String(new Types.ObjectId()) },
  };
  await rejectsWithCode(verifyFor(device, tamperedModule), 'INVALID_PROOF');
  const flipped = good.envelope.signature.startsWith('A') ? 'B' : 'A';
  await rejectsWithCode(
    verifyFor(device, {
      ...good,
      envelope: { ...good.envelope, signature: `${flipped}${good.envelope.signature.slice(1)}` },
    }),
    'INVALID_PROOF',
  );

  // Cross-domain: the same bytes under another protocol domain, signed by the genuine key.
  const fields = fieldsFor(device);
  const genuine = buildDeviceStateReportMessage(fields).toString('utf8');
  for (const domain of [
    'pichu-device-capabilities-v1',
    'pichu-device-link-v1',
    'pichu-device-cred-rotate-v1',
  ]) {
    const crossDomain = sign(
      null,
      Buffer.from(genuine.replace('pichu-device-state-report-v1', domain)),
      device.key.privateKey,
    ).toString('base64url');
    await rejectsWithCode(
      verifyFor(device, { ...good, envelope: { ...fields, signature: crossDomain } }),
      'INVALID_PROOF',
    );
  }
  // A genuine proof of a different domain (link) never authenticates a report.
  const linkProof = sign(
    null,
    Buffer.from(genuine.replace('pichu-device-state-report-v1', 'pichu-device-link-v1')),
    device.key.privateKey,
  ).toString('base64url');
  await rejectsWithCode(
    verifyFor(device, { ...good, envelope: { ...fields, signature: linkProof } }),
    'INVALID_PROOF',
  );

  // Fixed-width but non-canonical signature encodings are invalid requests, never accepted.
  await rejectsWithCode(
    verifyFor(device, { ...good, envelope: { ...good.envelope, signature: 'AAAA' } }),
    'INVALID_STATE_REPORT',
  );
});

test('path identities must equal the signed ones; foreign vehicles are indistinguishable from missing devices', async () => {
  const vehicleId = String(new Types.ObjectId());
  const device = await reportingDevice(vehicleId);
  const other = await reportingDevice(vehicleId);
  const foreign = await reportingDevice();
  const body = request(device);

  await rejectsWithCode(
    verifyFor(device, body, {}, { deviceId: other.deviceId }),
    'INVALID_STATE_REPORT',
  );
  await rejectsWithCode(
    verifyFor(device, body, {}, { vehicleId: String(new Types.ObjectId()) }),
    'INVALID_STATE_REPORT',
  );
  await rejectsWithCode(
    verifyFor(device, body, {}, { deviceId: 'not-an-object-id' }),
    'DEVICE_NOT_FOUND',
  );
  // A report claiming another vehicle's identity, signed by that device's real key, still fails
  // when it is submitted under this vehicle's path.
  const foreignBody = request(foreign);
  await rejectsWithCode(
    verifyFor(foreign, foreignBody, {}, { vehicleId, deviceId: foreign.deviceId }),
    'INVALID_STATE_REPORT',
  );
  // Consistent but foreign path/body pair that does not exist under that vehicle.
  const phantom = { ...foreign, vehicleId: String(new Types.ObjectId()) };
  await rejectsWithCode(verifyFor(phantom, request(phantom)), 'DEVICE_NOT_FOUND');
  const unknownDevice = { ...device, deviceId: String(new Types.ObjectId()) };
  await rejectsWithCode(verifyFor(unknownDevice, request(unknownDevice)), 'DEVICE_NOT_FOUND');
  // A signed credentialId or fingerprint of another device never verifies.
  await rejectsWithCode(
    verifyFor(device, request(device, { credentialId: other.credentialId })),
    'CREDENTIAL_UNAVAILABLE',
  );
  await rejectsWithCode(
    verifyFor(
      device,
      request(device, { credentialFingerprint: parseDevicePublicKey(other.key.pem).fingerprint }),
    ),
    'CREDENTIAL_UNAVAILABLE',
  );
  assert.equal((await verifyFor(device, body)).deviceId, device.deviceId);
});

test('revoked, rotated, compromised, revoked-device, pending and unattested devices never verify', async () => {
  // Individually revoked credential
  const credRevoked = await reportingDevice();
  const beforeRevocation = request(credRevoked);
  await verifyFor(credRevoked, beforeRevocation);
  await revokeDeviceCredential({
    deviceId: credRevoked.deviceId,
    credentialId: credRevoked.credentialId,
    reason: 'LOST',
    actor: userActor(credRevoked.userId),
    requestId: 'sr-cred-revoke',
  });
  await rejectsWithCode(verifyFor(credRevoked, beforeRevocation), 'CREDENTIAL_UNAVAILABLE');
  await rejectsWithCode(verifyFor(credRevoked, request(credRevoked)), 'CREDENTIAL_UNAVAILABLE');

  // Rotation: the retired credential is unusable; the new one needs fresh attestation.
  const rotating = await reportingDevice();
  const oldReport = request(rotating);
  const rotated = await rotate(rotating, 'sr-rotate');
  await rejectsWithCode(verifyFor(rotated, oldReport), 'CREDENTIAL_UNAVAILABLE');
  // New credential id with the retired fingerprint is a credential mismatch.
  await rejectsWithCode(
    verifyFor(rotated, request(rotating, { credentialId: rotated.credentialId })),
    'CREDENTIAL_UNAVAILABLE',
  );
  // New identity signed with the retired private key fails the proof before evidence is trusted.
  await rejectsWithCode(
    verifyFor(rotated, request(rotated, {}, rotating.key.privateKey)),
    'INVALID_PROOF',
  );
  await rejectsWithCode(verifyFor(rotated, request(rotated)), 'CAPABILITY_EVIDENCE_UNAVAILABLE');
  await attest(rotated, 'sr-reattest');
  assert.equal((await verifyFor(rotated, request(rotated))).credentialId, rotated.credentialId);

  // Compromised device
  const compromised = await reportingDevice();
  const compromisedReport = request(compromised);
  await compromiseDeviceWithIdempotency({
    principal: principal('deviceCompromise', 'sr-compromise'),
    deviceId: compromised.deviceId,
    vehicleId: compromised.vehicleId,
    actorUserId: compromised.userId,
    actorMembershipId: compromised.membershipId,
  });
  await rejectsWithCode(verifyFor(compromised, compromisedReport), 'DEVICE_COMPROMISED');

  // Revoked device
  const revoked = await reportingDevice();
  const revokedReport = request(revoked);
  await revokeDevice({
    deviceId: revoked.deviceId,
    reason: 'LOST',
    actor: userActor(revoked.userId),
    requestId: 'sr-revoke',
  });
  await rejectsWithCode(verifyFor(revoked, revokedReport), 'DEVICE_REVOKED');

  // PENDING device (registered, never linked)
  const pending = await registeredDevice();
  await rejectsWithCode(verifyFor(pending, request(pending)), 'DEVICE_NOT_OPERATIONAL');

  // Linked but never attested
  const unattested = await linkedDevice();
  await rejectsWithCode(
    verifyFor(unattested, request(unattested)),
    'CAPABILITY_EVIDENCE_UNAVAILABLE',
  );
});

test('capability evidence must be VERIFIED, unexpired and declare the module capability', async () => {
  const device = await reportingDevice();
  const body = request(device);
  const verifiedAt = Date.now();

  await rejectsWithCode(
    verifyFor(
      device,
      request(device, {}, device.key.privateKey, {
        capabilityKey: 'sunroof.rear',
        kind: 'SUNROOF',
      }),
    ),
    'CAPABILITY_EVIDENCE_UNAVAILABLE',
  );
  // Boundary: just inside the 30-day evidence validity verifies; at/after the boundary it does not.
  const day = 24 * 60 * 60 * 1000;
  await verifyFor(device, body, { now: new Date(verifiedAt + 29 * day) });
  await rejectsWithCode(
    verifyFor(device, body, { now: new Date(verifiedAt + 31 * day) }),
    'CAPABILITY_EVIDENCE_UNAVAILABLE',
  );
});

// --- HTTP surface -------------------------------------------------------------------------

const automationKey: KeyEntry = {
  ...deviceKey,
  sender: 'automation-service',
  keyId: 'automation-key',
};

function signedHeaders(key: KeyEntry, body: Buffer, method: string, target: string) {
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
    ...(body.length ? { 'content-type': 'application/json' as const } : {}),
  };
  return {
    ...unsigned,
    'x-signature': signRequest({ ...key, keyring: [key], now }, unsigned, { method, target, body }),
  };
}

test('HTTP: only automation-service may verify; strict validation and stable error mapping, no PEM or signature leaks', async (context) => {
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

  const device = await reportingDevice();
  const url = `/internal/vehicles/${device.vehicleId}/devices/${device.deviceId}/state-reports/verify`;
  const send = (key: KeyEntry, body: unknown, target = url) => {
    const payload = Buffer.from(JSON.stringify(body));
    return app.inject({
      method: 'POST',
      url: target,
      payload,
      headers: signedHeaders(key, payload, 'POST', target),
    });
  };
  const body = request(device);
  const before = await snapshotDeviceState(device);

  await app.ready();
  assert.equal(
    app.hasRoute({
      method: 'POST',
      url: '/internal/vehicles/:vehicleId/devices/:deviceId/state-reports/verify',
    }),
    true,
  );
  assert.equal((await send(vehicleKey, body)).statusCode, 403, 'vehicle-service');
  assert.equal((await send(deviceKey, body)).statusCode, 403, 'api-gateway');
  const unsigned = await app.inject({
    method: 'POST',
    url,
    payload: Buffer.from(JSON.stringify(body)),
    headers: { 'content-type': 'application/json' },
  });
  assert.equal(unsigned.statusCode, 401);

  const ok = await send(automationKey, body);
  assert.equal(ok.statusCode, 200);
  const parsed = ok.json();
  assert.equal(parsed.verified, true);
  assert.equal(parsed.credentialStatus, 'ACTIVE');
  assert.equal(parsed.deviceStatus, 'ACTIVE');
  assert.equal(parsed.capabilityEvidenceStatus, 'VERIFIED');
  assert.match(parsed.messageHash, /^sha256:[0-9a-f]{64}$/);
  for (const secret of [body.envelope.signature, 'PUBLIC KEY', 'publicKey']) {
    assert.equal(ok.body.includes(secret), false, secret);
  }
  assert.equal(await snapshotDeviceState(device), before, 'HTTP verification is read-only');

  // Strict validation: unknown fields, message bytes, missing parts, query, non-canonical shape.
  const invalid: unknown[] = [
    { ...body, userId: String(new Types.ObjectId()) },
    { ...body, message: 'raw bytes' },
    { envelope: body.envelope },
    { ...body, envelope: { ...body.envelope, extra: 1 } },
    { ...body, envelope: { ...body.envelope, quality: 'UNKNOWN' } },
    { ...body, envelope: { ...body.envelope, value: { a: 1.5 } } },
    {},
  ];
  for (const candidate of invalid) {
    const response = await send(automationKey, candidate);
    assert.equal(response.statusCode, 400, JSON.stringify(candidate).slice(0, 80));
    assert.equal(response.json().error, 'VALIDATION_ERROR');
  }
  assert.equal((await send(automationKey, body, `${url}?x=1`)).statusCode, 400);

  // Path/body mismatch is a client error; error bodies carry no identifiers or crypto detail.
  const other = await reportingDevice(device.vehicleId);
  const mismatch = await send(
    automationKey,
    body,
    `/internal/vehicles/${device.vehicleId}/devices/${other.deviceId}/state-reports/verify`,
  );
  assert.equal(mismatch.statusCode, 400);
  assert.equal(mismatch.json().error, 'INVALID_STATE_REPORT');

  const forged = await send(automationKey, request(device, {}, keyPair().privateKey));
  assert.equal(forged.statusCode, 400);
  assert.equal(forged.json().error, 'INVALID_PROOF');

  const missing = await linkedDevice();
  const missingUrl = `/internal/vehicles/${missing.vehicleId}/devices/${missing.deviceId}/state-reports/verify`;
  const unattested = await send(automationKey, request(missing), missingUrl);
  assert.equal(unattested.statusCode, 409);
  assert.equal(unattested.json().error, 'CAPABILITY_EVIDENCE_UNAVAILABLE');

  const ghost = { ...device, deviceId: String(new Types.ObjectId()) };
  const notFound = await send(
    automationKey,
    request(ghost),
    `/internal/vehicles/${ghost.vehicleId}/devices/${ghost.deviceId}/state-reports/verify`,
  );
  assert.equal(notFound.statusCode, 404);
  assert.equal(notFound.json().error, 'DEVICE_NOT_FOUND');

  await revokeDevice({
    deviceId: device.deviceId,
    reason: 'LOST',
    actor: userActor(device.userId),
    requestId: 'sr-http-revoke',
  });
  const revoked = await send(automationKey, body);
  assert.equal(revoked.statusCode, 409);
  assert.equal(revoked.json().error, 'DEVICE_REVOKED');
});
