import assert from 'node:assert/strict';
import test, { type TestContext } from 'node:test';
import { Types } from 'mongoose';
import type { DeviceCapabilitiesRecord, DeviceCapabilityManifest } from '@pichu/contracts';
import {
  createDeviceServiceClient,
  DeviceUpstreamDomainError,
  DeviceUpstreamUnavailableError,
  toPublicDeviceDetail,
  type DeviceServiceClient,
  type VerifiedDeviceSnapshot,
} from '../src/services/device-client.service.js';
import { resourceAuthorization } from '../src/services/resource-authorization.service.js';
import {
  confirmVehicleDeviceCapabilityManifest,
  getVehicleDeviceCapabilities,
  issueVehicleDeviceCapabilityChallenge,
} from '../src/services/vehicle-device.service.js';
import { VehicleServiceError } from '../src/services/vehicle-errors.js';
import { createVehicleTestApp, v2Headers } from './v2-fixture.js';

type InternalRecord = Parameters<typeof toPublicDeviceDetail>[0];

const NOW_ISO = '2026-11-30T10:00:00.000Z';
const CHALLENGE = 'ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8';
const SIGNATURE = `${'A'.repeat(85)}A`;

function makeRecord(ids: { deviceId: string; vehicleId: string }): InternalRecord {
  return {
    deviceId: ids.deviceId,
    vehicleId: ids.vehicleId,
    identifier: 'esp32-sunroof',
    status: 'ACTIVE',
    operational: true,
    credential: {
      credentialId: String(new Types.ObjectId()),
      keyId: `dk_${'A'.repeat(22)}`,
      algorithm: 'Ed25519',
      fingerprint: `sha256:${'a'.repeat(64)}`,
      status: 'ACTIVE',
      usable: true,
      activatedAt: NOW_ISO,
      expiresAt: null,
      revokedAt: null,
    },
    connectivity: { lastSeenAt: null },
    metadata: {
      name: 'Sunroof',
      manufacturer: 'Espressif',
      hardwareModel: 'ESP32-S3',
      hardwareRevision: 'rev-1',
      firmwareVersion: '1.0.0',
      serialNumber: 'SN-1',
    },
    createdAt: NOW_ISO,
    updatedAt: NOW_ISO,
    linkedAt: NOW_ISO,
    compromisedAt: null,
    revokedAt: null,
    revocationReason: null,
    requestedByUserId: String(new Types.ObjectId()),
    requestedByMembershipId: String(new Types.ObjectId()),
    compromisedByUserId: null,
    revokedByUserId: null,
  };
}

function revokedRecord(record: InternalRecord): InternalRecord {
  return {
    ...record,
    status: 'REVOKED',
    operational: false,
    revokedAt: NOW_ISO,
    revocationReason: 'LOST',
    credential: { ...record.credential, status: 'REVOKED', usable: false, revokedAt: NOW_ISO },
  };
}

const manifest: DeviceCapabilityManifest = {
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
};

function verifiedCapabilities(
  record: InternalRecord,
  manifestId: string,
): DeviceCapabilitiesRecord {
  return {
    deviceId: record.deviceId,
    vehicleId: record.vehicleId,
    deviceStatus: 'ACTIVE',
    deviceOperational: true,
    credential: {
      credentialId: record.credential.credentialId,
      fingerprint: record.credential.fingerprint,
      status: 'ACTIVE',
      usable: true,
    },
    evidence: {
      assurance: 'AUTHENTICATED_DEVICE_DECLARATION',
      status: 'VERIFIED',
      operational: true,
      manifest: {
        manifestId,
        ...manifest,
        credentialId: record.credential.credentialId,
        credentialFingerprint: record.credential.fingerprint,
        verifiedAt: NOW_ISO,
        expiresAt: '2026-12-30T10:00:00.000Z',
      },
      invalidationReason: null,
      invalidatedAt: null,
      evaluatedAt: NOW_ISO,
    },
  };
}

function invalidatedCapabilities(
  record: InternalRecord,
  manifestId = String(new Types.ObjectId()),
): DeviceCapabilitiesRecord {
  const invalidatedManifest = verifiedCapabilities(record, manifestId).evidence.manifest;
  return {
    deviceId: record.deviceId,
    vehicleId: record.vehicleId,
    deviceStatus: record.status,
    deviceOperational: record.operational,
    credential: {
      credentialId: record.credential.credentialId,
      fingerprint: record.credential.fingerprint,
      status: record.credential.status,
      usable: record.credential.usable,
    },
    evidence: {
      assurance: 'AUTHENTICATED_DEVICE_DECLARATION',
      status: 'INVALIDATED',
      operational: false,
      manifest: invalidatedManifest,
      invalidationReason: 'DEVICE_REVOKED',
      invalidatedAt: NOW_ISO,
      evaluatedAt: NOW_ISO,
    },
  };
}

function receiptFor(record: InternalRecord, challengeId: string, manifestId: string) {
  return {
    operation: 'CAPABILITY_MANIFEST_ATTESTATION' as const,
    deviceId: record.deviceId,
    vehicleId: record.vehicleId,
    manifestId,
    challengeId,
    ...manifest,
    credentialId: record.credential.credentialId,
    credentialFingerprint: record.credential.fingerprint,
    supersededManifestId: null,
    verifiedAt: NOW_ISO,
    expiresAt: '2026-12-30T10:00:00.000Z',
  };
}

type ProbeClient = ReturnType<typeof createDeviceServiceClient>;

function createProbe(t: TestContext) {
  const ids = {
    vehicleId: String(new Types.ObjectId()),
    deviceId: String(new Types.ObjectId()),
    userId: String(new Types.ObjectId()),
    membershipId: String(new Types.ObjectId()),
  };
  let responses: Array<{ status: number; body: unknown }> = [];
  const calls: string[] = [];

  t.mock.method(globalThis, 'fetch', async (url: string | URL | Request, init?: RequestInit) => {
    const target = new URL(String(url instanceof Request ? url.url : url));
    calls.push(`${init?.method ?? 'GET'} ${target.pathname}`);
    const next = (responses.length > 1 ? responses.shift() : responses[0]) ?? {
      status: 500,
      body: {},
    };
    return new Response(JSON.stringify(next.body), {
      status: next.status,
      headers: { 'content-type': 'application/json' },
    });
  });

  const app = createVehicleTestApp();
  t.after(async () => app.close());
  let runner: ((client: ProbeClient) => Promise<void>) | undefined;
  let captured: unknown;
  app.addHook('preHandler', async (request, reply) => {
    if (request.headers['x-unit-device-client-probe'] !== '1' || !runner) return;
    const client = createDeviceServiceClient(
      request,
      {
        environment: 'test',
        sender: 'vehicle-service',
        keyring: [
          {
            environment: 'test',
            sender: 'vehicle-service',
            audience: 'device-service',
            keyId: 'veh-dev',
            secret: Buffer.alloc(32, 9),
            state: 'active',
            notBefore: 0,
            notAfter: 9_000_000_000_000_000,
          },
        ],
      },
      'http://device-unit.local',
    );
    try {
      await runner(client);
    } catch (error) {
      captured = error;
    }
    return reply.code(200).send({ ok: true });
  });

  async function run(
    upstream: Array<{ status: number; body: unknown }>,
    fn: (client: ProbeClient) => Promise<void>,
  ): Promise<unknown> {
    responses = [...upstream];
    calls.length = 0;
    captured = undefined;
    runner = fn;
    const url = `/devices/${ids.deviceId}?userId=${ids.userId}`;
    const res = await app.inject({
      method: 'GET',
      url,
      headers: { ...v2Headers(Buffer.alloc(0), 'GET', url), 'x-unit-device-client-probe': '1' },
    });
    assert.equal(res.statusCode, 200);
    return captured;
  }

  return { ids, calls, run };
}

function isProtocolError(error: unknown): boolean {
  return error instanceof DeviceUpstreamUnavailableError && error.reason === 'PROTOCOL_ERROR';
}

test('DeviceServiceClient binds capability challenges to device, vehicle, actor, membership and credential', async (t) => {
  const probe = createProbe(t);
  const record = makeRecord(probe.ids);
  const challenge = {
    protocol: 'pichu-device-capabilities-v1',
    challengeId: String(new Types.ObjectId()),
    deviceId: probe.ids.deviceId,
    vehicleId: probe.ids.vehicleId,
    actorUserId: probe.ids.userId,
    actorMembershipId: probe.ids.membershipId,
    credentialId: record.credential.credentialId,
    credentialFingerprint: record.credential.fingerprint,
    manifestSequence: 3,
    challenge: CHALLENGE,
    expiresAt: '2026-11-30T10:05:00.000Z',
  };
  const input = {
    deviceId: probe.ids.deviceId,
    vehicleId: probe.ids.vehicleId,
    userId: probe.ids.userId,
    membershipId: probe.ids.membershipId,
    expectedCredentialId: record.credential.credentialId,
    expectedFingerprint: record.credential.fingerprint,
  };

  assert.equal(
    await probe.run([{ status: 201, body: { data: challenge } }], async (client) => {
      const issued = await client.createCapabilityChallenge(input);
      assert.equal(issued.manifestSequence, 3);
    }),
    undefined,
  );
  assert.deepEqual(probe.calls, [
    `POST /internal/devices/${probe.ids.deviceId}/capabilities/challenge`,
  ]);

  for (const [label, mutated] of [
    ['foreign device', { ...challenge, deviceId: String(new Types.ObjectId()) }],
    ['foreign vehicle', { ...challenge, vehicleId: String(new Types.ObjectId()) }],
    ['different actor', { ...challenge, actorUserId: String(new Types.ObjectId()) }],
    ['different membership', { ...challenge, actorMembershipId: String(new Types.ObjectId()) }],
    ['different credential', { ...challenge, credentialId: String(new Types.ObjectId()) }],
    ['different fingerprint', { ...challenge, credentialFingerprint: `sha256:${'f'.repeat(64)}` }],
    ['other protocol', { ...challenge, protocol: 'pichu-device-link-v1' }],
    ['zero sequence', { ...challenge, manifestSequence: 0 }],
    ['extra field', { ...challenge, privateKey: 'x' }],
  ] as const) {
    const err = await probe.run([{ status: 201, body: { data: mutated } }], async (client) => {
      await client.createCapabilityChallenge(input);
    });
    assert.ok(isProtocolError(err), `capability challenge contrast: ${label}`);
  }

  const conflict = await probe.run(
    [{ status: 409, body: { error: 'INVALID_MANIFEST_SEQUENCE', message: 'x' } }],
    async (client) => {
      await client.createCapabilityChallenge(input);
    },
  );
  assert.ok(conflict instanceof DeviceUpstreamDomainError);
  assert.equal(conflict.code, 'INVALID_MANIFEST_SEQUENCE');
});

test('DeviceServiceClient validates capability receipts against the request and fresh evidence against the live snapshot', async (t) => {
  const probe = createProbe(t);
  const record = makeRecord(probe.ids);
  const challengeId = String(new Types.ObjectId());
  const manifestId = String(new Types.ObjectId());
  const receipt = receiptFor(record, challengeId, manifestId);
  const input = {
    deviceId: probe.ids.deviceId,
    vehicleId: probe.ids.vehicleId,
    userId: probe.ids.userId,
    membershipId: probe.ids.membershipId,
    challengeId,
    challenge: CHALLENGE,
    manifest,
    signature: SIGNATURE,
    idempotencyKey: 'idem-capability-1',
  };
  const fresh = {
    replayed: false,
    receipt,
    currentDevice: record,
    currentCapabilities: verifiedCapabilities(record, manifestId),
  };

  assert.equal(
    await probe.run([{ status: 200, body: fresh }], async (client) => {
      const outcome = await client.confirmCapabilityManifest(input);
      assert.equal(outcome.replayed, false);
      assert.equal(outcome.currentCapabilities.evidence.status, 'VERIFIED');
      assert.equal(outcome.currentSnapshot.record.status, 'ACTIVE');
    }),
    undefined,
  );

  const otherCapabilities = [
    { ...manifest.capabilities[0]!, supportedActions: ['CLOSE', 'OPEN'] as const },
  ];
  for (const [label, body] of [
    [
      'receipt for another challenge',
      { ...fresh, receipt: { ...receipt, challengeId: manifestId } },
    ],
    ['receipt with another sequence', { ...fresh, receipt: { ...receipt, manifestSequence: 2 } }],
    [
      'receipt with other firmware',
      { ...fresh, receipt: { ...receipt, firmwareVersion: '9.9.9' } },
    ],
    [
      'receipt with other capabilities',
      { ...fresh, receipt: { ...receipt, capabilities: otherCapabilities } },
    ],
    [
      'receipt for another vehicle',
      { ...fresh, receipt: { ...receipt, vehicleId: String(new Types.ObjectId()) } },
    ],
    [
      'receipt for another device',
      { ...fresh, receipt: { ...receipt, deviceId: String(new Types.ObjectId()) } },
    ],
    [
      'receipt signed by another credential',
      { ...fresh, receipt: { ...receipt, credentialId: String(new Types.ObjectId()) } },
    ],
    [
      'receipt with another fingerprint',
      { ...fresh, receipt: { ...receipt, credentialFingerprint: `sha256:${'e'.repeat(64)}` } },
    ],
    ...(
      [
        ['capabilities', otherCapabilities],
        ['firmwareVersion', '9.9.9'],
        ['verifiedAt', '2026-12-01T10:00:00.000Z'],
      ] as const
    ).map(
      ([field, value]) =>
        [
          `fresh evidence manifest differs from receipt (${field})`,
          {
            ...fresh,
            currentCapabilities: {
              ...fresh.currentCapabilities,
              evidence: {
                ...fresh.currentCapabilities.evidence,
                manifest: { ...fresh.currentCapabilities.evidence.manifest!, [field]: value },
              },
            },
          },
        ] as const,
    ),
    [
      'fresh evidence not VERIFIED',
      { ...fresh, currentCapabilities: invalidatedCapabilities(record) },
    ],
    [
      'fresh evidence for another manifest',
      {
        ...fresh,
        currentCapabilities: verifiedCapabilities(record, String(new Types.ObjectId())),
      },
    ],
    [
      'evidence credential differs from live snapshot',
      {
        ...fresh,
        currentCapabilities: {
          ...fresh.currentCapabilities,
          credential: {
            ...fresh.currentCapabilities.credential,
            credentialId: String(new Types.ObjectId()),
          },
        },
      },
    ],
    ['fresh outcome on REVOKED device', { ...fresh, currentDevice: revokedRecord(record) }],
    ['unknown field', { ...fresh, signature: SIGNATURE }],
  ] as const) {
    const err = await probe.run([{ status: 200, body }], async (client) => {
      await client.confirmCapabilityManifest(input);
    });
    assert.ok(isProtocolError(err), `capability receipt contrast: ${label}`);
  }

  const revoked = revokedRecord(record);
  assert.equal(
    await probe.run(
      [
        {
          status: 200,
          body: {
            replayed: true,
            receipt,
            currentDevice: revoked,
            currentCapabilities: invalidatedCapabilities(revoked),
          },
        },
      ],
      async (client) => {
        const outcome = await client.confirmCapabilityManifest(input);
        assert.equal(outcome.replayed, true);
        assert.equal(outcome.currentSnapshot.activeBinding, null);
        assert.equal(outcome.currentCapabilities.evidence.status, 'INVALIDATED');
        assert.equal(outcome.currentCapabilities.evidence.operational, false);
      },
    ),
    undefined,
  );
});

test('DeviceServiceClient reads capability evidence scoped to the requested vehicle and fails closed', async (t) => {
  const probe = createProbe(t);
  const record = makeRecord(probe.ids);
  const data = verifiedCapabilities(record, String(new Types.ObjectId()));
  const input = { deviceId: probe.ids.deviceId, vehicleId: probe.ids.vehicleId };

  assert.equal(
    await probe.run([{ status: 200, body: { data } }], async (client) => {
      const result = await client.getDeviceCapabilities(input);
      assert.equal(result?.evidence.status, 'VERIFIED');
    }),
    undefined,
  );
  assert.deepEqual(probe.calls, [
    `GET /internal/vehicles/${probe.ids.vehicleId}/devices/${probe.ids.deviceId}/capabilities`,
  ]);

  assert.equal(
    await probe.run(
      [{ status: 404, body: { error: 'DEVICE_NOT_FOUND', message: 'x' } }],
      async (client) => {
        assert.equal(await client.getDeviceCapabilities(input), null);
      },
    ),
    undefined,
  );

  for (const [label, body] of [
    ['foreign vehicle', { data: { ...data, vehicleId: String(new Types.ObjectId()) } }],
    ['foreign device', { data: { ...data, deviceId: String(new Types.ObjectId()) } }],
    [
      'VERIFIED claimed with unusable credential',
      { data: { ...data, credential: { ...data.credential, usable: false } } },
    ],
    [
      'VERIFIED claimed after expiry',
      {
        data: { ...data, evidence: { ...data.evidence, evaluatedAt: '2027-01-30T10:00:00.000Z' } },
      },
    ],
    [
      'operational flag without VERIFIED',
      { data: { ...data, evidence: { ...data.evidence, status: 'EXPIRED' } } },
    ],
  ] as const) {
    const err = await probe.run([{ status: 200, body }], async (client) => {
      await client.getDeviceCapabilities(input);
    });
    assert.ok(isProtocolError(err), `capability read contrast: ${label}`);
  }
});

test('Vehicle restricts capability challenge and attestation to the canonical OWNER, reauthorizes replays, and scopes reads like device detail', async (t) => {
  const vehicleId = new Types.ObjectId();
  const ownerUserId = new Types.ObjectId();
  const ownerMembershipId = new Types.ObjectId();
  const memberUserId = new Types.ObjectId();
  const memberMembershipId = new Types.ObjectId();
  const deviceId = new Types.ObjectId();
  const now = new Date(NOW_ISO);

  let vehicleArchived = false;
  let ownerDemoted = false;
  let memberPermissions: string[] = ['vehicle:manage'];

  const vehicle = {
    _id: vehicleId,
    name: 'Mazda 3',
    make: 'Mazda',
    model: '3',
    generation: 'BL',
    trim: '2.0',
    year: 2011,
    bodyStyle: 'sedan',
    ownerUserId,
    archivedAt: null,
  };
  t.mock.method(
    resourceAuthorization,
    'resolveSubject',
    async (_vehId: Types.ObjectId, actorId: Types.ObjectId) => {
      if (vehicleArchived) return { resolved: false, reason: 'VEHICLE_ARCHIVED' } as never;
      if (ownerDemoted && actorId.equals(ownerUserId)) {
        return {
          resolved: true,
          subject: {
            vehicle: { ...vehicle, ownerUserId: new Types.ObjectId() },
            membership: {
              _id: ownerMembershipId,
              vehicleId,
              userId: ownerUserId,
              role: 'MEMBER',
              permissions: ['vehicle:manage'],
              status: 'ACTIVE',
              revokedAt: null,
            },
          },
        } as never;
      }
      if (actorId.equals(ownerUserId)) {
        return {
          resolved: true,
          subject: {
            vehicle,
            membership: {
              _id: ownerMembershipId,
              vehicleId,
              userId: ownerUserId,
              role: 'OWNER',
              permissions: [],
              status: 'ACTIVE',
              revokedAt: null,
            },
          },
        } as never;
      }
      if (actorId.equals(memberUserId)) {
        return {
          resolved: true,
          subject: {
            vehicle,
            membership: {
              _id: memberMembershipId,
              vehicleId,
              userId: memberUserId,
              role: 'MEMBER',
              permissions: memberPermissions,
              status: 'ACTIVE',
              revokedAt: null,
            },
          },
        } as never;
      }
      return { resolved: false, reason: 'NO_MEMBERSHIP' } as never;
    },
  );

  let record = makeRecord({ deviceId: String(deviceId), vehicleId: String(vehicleId) });
  const snapshotOf = (r: InternalRecord): VerifiedDeviceSnapshot => ({
    record: r,
    publicDetail: toPublicDeviceDetail(r),
    activeBinding: null,
  });
  const manifestId = String(new Types.ObjectId());
  const challengeId = String(new Types.ObjectId());

  const upstream: string[] = [];
  const capabilityCalls: Array<Record<string, unknown>> = [];
  const unused = async (): Promise<never> => {
    throw new Error('unused');
  };
  const stubClient: DeviceServiceClient = {
    registerDevice: unused,
    async getDeviceById() {
      return snapshotOf(record);
    },
    listVehicleDevicesBatch: unused,
    updateDeviceMetadata: unused,
    createChallenge: unused,
    completeLink: unused,
    revokeDevice: unused,
    revokeDeviceCredential: unused,
    createRotationChallenge: unused,
    completeCredentialRotation: unused,
    compromiseDevice: unused,
    listDeviceRevocationsBatch: unused,
    async createCapabilityChallenge(input) {
      upstream.push('challenge');
      capabilityCalls.push({ ...input });
      return {
        protocol: 'pichu-device-capabilities-v1',
        challengeId,
        deviceId: input.deviceId,
        vehicleId: input.vehicleId,
        actorUserId: input.userId,
        actorMembershipId: input.membershipId,
        credentialId: input.expectedCredentialId,
        credentialFingerprint: input.expectedFingerprint,
        manifestSequence: 1,
        challenge: CHALLENGE,
        expiresAt: '2026-11-30T10:05:00.000Z',
      };
    },
    async confirmCapabilityManifest(input) {
      upstream.push('confirm');
      capabilityCalls.push({ ...input });
      if (input.idempotencyKey === 'idem-conflict') {
        throw new DeviceUpstreamDomainError(409, 'IDEMPOTENCY_KEY_CONFLICT');
      }
      if (input.idempotencyKey === 'idem-sequence') {
        throw new DeviceUpstreamDomainError(409, 'INVALID_MANIFEST_SEQUENCE');
      }
      if (input.idempotencyKey === 'idem-manifest') {
        throw new DeviceUpstreamDomainError(400, 'INVALID_CAPABILITY_MANIFEST');
      }
      return {
        replayed: record.status !== 'ACTIVE',
        receipt: receiptFor(record, challengeId, manifestId),
        currentSnapshot: snapshotOf(record),
        currentCapabilities:
          record.status === 'ACTIVE'
            ? verifiedCapabilities(record, manifestId)
            : invalidatedCapabilities(record),
      };
    },
    async getDeviceCapabilities() {
      upstream.push('read');
      return record.status === 'ACTIVE'
        ? verifiedCapabilities(record, manifestId)
        : invalidatedCapabilities(record);
    },
  };
  const ctx = { deviceClient: stubClient, now };
  const confirmInput = (idempotencyKey: string) => ({
    challengeId,
    challenge: CHALLENGE,
    manifest,
    signature: SIGNATURE,
    idempotencyKey,
  });
  const rejectsWith = async (op: () => Promise<unknown>, code: string) =>
    assert.rejects(op, (err: unknown) => err instanceof VehicleServiceError && err.code === code);

  // OWNER: challenge carries the owner membership and the live credential binding
  const issued = await issueVehicleDeviceCapabilityChallenge(vehicleId, deviceId, ownerUserId, ctx);
  assert.equal(issued.actorMembershipId, String(ownerMembershipId));
  assert.equal(capabilityCalls[0]?.membershipId, String(ownerMembershipId));
  assert.equal(capabilityCalls[0]?.expectedCredentialId, record.credential.credentialId);
  assert.equal(capabilityCalls[0]?.expectedFingerprint, record.credential.fingerprint);

  const confirmed = await confirmVehicleDeviceCapabilityManifest(
    vehicleId,
    deviceId,
    ownerUserId,
    confirmInput('idem-1'),
    ctx,
  );
  assert.equal(confirmed.replayed, false);
  assert.equal(confirmed.currentCapabilities.evidence.status, 'VERIFIED');
  assert.equal('requestedByUserId' in confirmed.currentDevice, false);

  // MEMBER with vehicle:manage sees the device: reads evidence, but cannot attest (403, no upstream mutation)
  upstream.length = 0;
  const read = await getVehicleDeviceCapabilities(vehicleId, deviceId, memberUserId, ctx);
  assert.equal(read.evidence.status, 'VERIFIED');
  await rejectsWith(
    () => issueVehicleDeviceCapabilityChallenge(vehicleId, deviceId, memberUserId, ctx),
    'FORBIDDEN',
  );
  await rejectsWith(
    () =>
      confirmVehicleDeviceCapabilityManifest(
        vehicleId,
        deviceId,
        memberUserId,
        confirmInput('idem-1'),
        ctx,
      ),
    'FORBIDDEN',
  );
  assert.deepEqual(upstream, ['read']);

  // MEMBER without visibility of a REVOKED device: uniform 404 on read and mutations
  record = revokedRecord(record);
  memberPermissions = ['device:read'];
  upstream.length = 0;
  await rejectsWith(
    () => getVehicleDeviceCapabilities(vehicleId, deviceId, memberUserId, ctx),
    'NOT_FOUND',
  );
  await rejectsWith(
    () => issueVehicleDeviceCapabilityChallenge(vehicleId, deviceId, memberUserId, ctx),
    'NOT_FOUND',
  );
  assert.deepEqual(upstream, []);

  // OWNER cannot obtain a new challenge for a REVOKED device, but recovers the historical
  // receipt through an idempotent replay together with live INVALIDATED evidence
  await rejectsWith(
    () => issueVehicleDeviceCapabilityChallenge(vehicleId, deviceId, ownerUserId, ctx),
    'CONFLICT',
  );
  assert.deepEqual(upstream, []);
  const replay = await confirmVehicleDeviceCapabilityManifest(
    vehicleId,
    deviceId,
    ownerUserId,
    confirmInput('idem-1'),
    ctx,
  );
  assert.equal(replay.replayed, true);
  assert.equal(replay.currentCapabilities.evidence.status, 'INVALIDATED');
  assert.equal(replay.currentCapabilities.evidence.operational, false);

  // Domain errors map to coherent Vehicle errors
  await rejectsWith(
    () =>
      confirmVehicleDeviceCapabilityManifest(
        vehicleId,
        deviceId,
        ownerUserId,
        confirmInput('idem-conflict'),
        ctx,
      ),
    'IDEMPOTENCY_KEY_CONFLICT',
  );
  await rejectsWith(
    () =>
      confirmVehicleDeviceCapabilityManifest(
        vehicleId,
        deviceId,
        ownerUserId,
        confirmInput('idem-sequence'),
        ctx,
      ),
    'CONFLICT',
  );
  await rejectsWith(
    () =>
      confirmVehicleDeviceCapabilityManifest(
        vehicleId,
        deviceId,
        ownerUserId,
        confirmInput('idem-manifest'),
        ctx,
      ),
    'VALIDATION_ERROR',
  );

  // Former OWNER (ownership transferred, now MEMBER): replay of an accepted key is refused
  upstream.length = 0;
  ownerDemoted = true;
  await rejectsWith(
    () =>
      confirmVehicleDeviceCapabilityManifest(
        vehicleId,
        deviceId,
        ownerUserId,
        confirmInput('idem-1'),
        ctx,
      ),
    'FORBIDDEN',
  );
  await rejectsWith(
    () => issueVehicleDeviceCapabilityChallenge(vehicleId, deviceId, ownerUserId, ctx),
    'FORBIDDEN',
  );
  assert.deepEqual(upstream, []);
  ownerDemoted = false;

  // Foreign user and lost authorization (archived vehicle): 404 before any Device call
  upstream.length = 0;
  await rejectsWith(
    () => getVehicleDeviceCapabilities(vehicleId, deviceId, new Types.ObjectId(), ctx),
    'NOT_FOUND',
  );
  vehicleArchived = true;
  await rejectsWith(
    () =>
      confirmVehicleDeviceCapabilityManifest(
        vehicleId,
        deviceId,
        ownerUserId,
        confirmInput('idem-1'),
        ctx,
      ),
    'NOT_FOUND',
  );
  await rejectsWith(
    () => issueVehicleDeviceCapabilityChallenge(vehicleId, deviceId, ownerUserId, ctx),
    'NOT_FOUND',
  );
  assert.deepEqual(upstream, []);

  // Device from another vehicle is invisible
  vehicleArchived = false;
  record = makeRecord({ deviceId: String(deviceId), vehicleId: String(new Types.ObjectId()) });
  await rejectsWith(
    () => getVehicleDeviceCapabilities(vehicleId, deviceId, ownerUserId, ctx),
    'NOT_FOUND',
  );
  await rejectsWith(
    () => issueVehicleDeviceCapabilityChallenge(vehicleId, deviceId, ownerUserId, ctx),
    'NOT_FOUND',
  );
  assert.deepEqual(upstream, []);
});

test('Vehicle capability routes require Idempotency-Key and strict bodies, and reject unsigned requests', async (t) => {
  const app = createVehicleTestApp();
  t.after(async () => app.close());
  const vehicleId = String(new Types.ObjectId());
  const deviceId = String(new Types.ObjectId());
  const userId = String(new Types.ObjectId());
  const confirmPath = `/vehicles/${vehicleId}/devices/${deviceId}/capabilities`;
  const challengePath = `${confirmPath}/challenge`;
  const confirmBody = Buffer.from(
    JSON.stringify({
      userId,
      challengeId: String(new Types.ObjectId()),
      challenge: CHALLENGE,
      manifest,
      signature: SIGNATURE,
    }),
  );

  const missingKey = await app.inject({
    method: 'POST',
    url: confirmPath,
    headers: v2Headers(confirmBody, 'POST', confirmPath),
    payload: confirmBody,
  });
  assert.equal(missingKey.statusCode, 400);
  assert.equal(missingKey.json().error, 'VALIDATION_ERROR');

  const extraField = Buffer.from(JSON.stringify({ userId, membershipId: userId }));
  const strictChallenge = await app.inject({
    method: 'POST',
    url: challengePath,
    headers: v2Headers(extraField, 'POST', challengePath),
    payload: extraField,
  });
  assert.equal(strictChallenge.statusCode, 400);

  const inferred = Buffer.from(
    JSON.stringify({
      ...JSON.parse(confirmBody.toString('utf8')),
      manifest: {
        ...manifest,
        capabilities: [{ ...manifest.capabilities[0]!, supportedActions: ['OPEN', 'TILT'] }],
      },
    }),
  );
  const badManifest = await app.inject({
    method: 'POST',
    url: confirmPath,
    headers: v2Headers(inferred, 'POST', confirmPath, { idempotencyKey: 'idem-route-1' }),
    payload: inferred,
  });
  assert.equal(badManifest.statusCode, 400);

  const unsigned = await app.inject({
    method: 'GET',
    url: `${confirmPath}?userId=${userId}`,
  });
  assert.equal(unsigned.statusCode, 401);
});
