import assert from 'node:assert/strict';
import test from 'node:test';
import type {
  AutomationModuleDescriptor,
  InternalModulePermissionEvaluationRequest,
} from '@pichu/contracts';
import { internalModulePermissionEvaluationRequestSchema } from '@pichu/contracts';
import { Types } from 'mongoose';
import {
  createResourceAuthorizationService,
  type AuthorizationPersistence,
  type EffectiveGrantRequest,
  type GrantBindingKey,
  type MembershipRecord,
  type VehicleRecord,
} from '../src/services/resource-authorization.service.js';
import { createAutomationAuthorizationService } from '../src/services/automation-authorization.service.js';

const NOW = new Date('2026-12-01T12:00:00.000Z');

function membership(
  vehicleId: Types.ObjectId,
  userId: Types.ObjectId,
  role: 'OWNER' | 'MEMBER',
  permissions: string[],
): MembershipRecord {
  return {
    _id: new Types.ObjectId(),
    vehicleId,
    userId,
    role,
    permissions,
    status: 'ACTIVE',
    sourceInvitationId: null,
    grantedByUserId: userId,
    updatedByUserId: null,
    suspendedAt: null,
    suspendedByUserId: null,
    suspensionReason: null,
    revokedAt: null,
    revokedByUserId: null,
    revokeReason: null,
    createdAt: NOW,
    updatedAt: NOW,
  };
}

function createWorld() {
  const vehicleId = new Types.ObjectId();
  const ownerId = new Types.ObjectId();
  const memberId = new Types.ObjectId();
  const owner = membership(vehicleId, ownerId, 'OWNER', ['vehicle:manage']);
  const member = membership(vehicleId, memberId, 'MEMBER', [
    'vehicle:read',
    'module:read',
    'vehicle:manage',
  ]);
  const vehicle: VehicleRecord = {
    _id: vehicleId,
    name: 'Automation Sedan',
    make: null,
    model: null,
    generation: null,
    trim: null,
    year: null,
    bodyStyle: null,
    engine: null,
    transmission: null,
    fuelType: null,
    ownerUserId: ownerId,
    status: 'ACTIVE',
    createdByUserId: ownerId,
    updatedByUserId: null,
    archivedAt: null,
    archivedByUserId: null,
    archiveReason: null,
    createdAt: NOW,
    updatedAt: NOW,
  };
  let grantExpiresAt: Date | null = null;
  let batchGrantQueries = 0;
  let singleGrantQueries = 0;
  let grantEverything = false;
  const persistence: AuthorizationPersistence = {
    async findVehicle(id, status) {
      return vehicle._id.equals(id) && (!status || vehicle.status === status) ? vehicle : null;
    },
    async findUnrevokedOwnerMemberships(ids) {
      return ids.some((id) => id.equals(vehicleId)) ? [owner] : [];
    },
    async findActiveMembership(id, userId) {
      if (!id.equals(vehicleId)) return null;
      return [owner, member].find((candidate) => candidate.userId.equals(userId)) ?? null;
    },
    async findEffectiveGrantId(_key: GrantBindingKey, request: EffectiveGrantRequest, now: Date) {
      singleGrantQueries += 1;
      // A hostile persistence that "grants" every permission still cannot mint OWNER_ROLE.
      if (grantEverything) return new Types.ObjectId();
      return request.permissions.includes('module:configure') &&
        grantExpiresAt !== null &&
        grantExpiresAt > now
        ? new Types.ObjectId()
        : null;
    },
    async findEffectiveModuleGrantResourceIds(_key, request, resourceIds, now) {
      batchGrantQueries += 1;
      return request.permissions.includes('module:configure') &&
        grantExpiresAt !== null &&
        grantExpiresAt > now
        ? [...resourceIds]
        : [];
    },
    async findEffectiveGrantKeys() {
      return [];
    },
  };
  const service = createAutomationAuthorizationService(
    createResourceAuthorizationService(persistence),
  );
  const moduleId = new Types.ObjectId();
  const descriptor: AutomationModuleDescriptor = {
    moduleId: moduleId.toHexString(),
    vehicleId: vehicleId.toHexString(),
    deviceId: new Types.ObjectId().toHexString(),
    kind: 'SUNROOF',
    capabilityKey: 'sunroof.main',
    status: 'ENABLED',
  };
  const request = (
    userId: Types.ObjectId,
    permission: 'module:read' | 'module:configure',
    isActive = true,
  ): InternalModulePermissionEvaluationRequest => ({
    vehicleId: vehicleId.toHexString(),
    userId: userId.toHexString(),
    permission,
    channel: 'ONLINE',
    resource: { type: 'MODULE', moduleId: moduleId.toHexString(), isActive },
  });
  return {
    vehicle,
    vehicleId,
    ownerId,
    memberId,
    member,
    descriptor,
    request,
    service,
    setGrantExpiry(value: Date | null) {
      grantExpiresAt = value;
    },
    batchGrantQueries() {
      return batchGrantQueries;
    },
    owner,
    singleGrantQueries() {
      return singleGrantQueries;
    },
    grantEverything(value: boolean) {
      grantEverything = value;
    },
  };
}

test('OWNER can read and configure a verified active module', async () => {
  const world = createWorld();
  for (const permission of ['module:read', 'module:configure'] as const) {
    const decision = await world.service.evaluate({
      pathVehicleId: world.vehicleId,
      request: world.request(world.ownerId, permission),
      moduleDescriptor: world.descriptor,
    });
    assert.equal(decision.allowed, true, permission);
  }
});

test('MEMBER is allowed by a base permission and denied without one', async () => {
  const world = createWorld();
  const allowed = await world.service.evaluate({
    pathVehicleId: world.vehicleId,
    request: world.request(world.memberId, 'module:read'),
    moduleDescriptor: world.descriptor,
  });
  const denied = await world.service.evaluate({
    pathVehicleId: world.vehicleId,
    request: world.request(world.memberId, 'module:configure'),
    moduleDescriptor: world.descriptor,
  });
  assert.equal(allowed.allowed, true);
  assert.deepEqual(denied, { allowed: false, reason: 'PERMISSION_NOT_GRANTED' });
});

test('an expired module grant does not authorize the member', async () => {
  const world = createWorld();
  world.setGrantExpiry(new Date(NOW.getTime() - 1));
  const decision = await world.service.evaluate({
    pathVehicleId: world.vehicleId,
    request: world.request(world.memberId, 'module:configure'),
    moduleDescriptor: world.descriptor,
  });
  assert.deepEqual(decision, { allowed: false, reason: 'PERMISSION_NOT_GRANTED' });
});

test('an archived vehicle fails closed', async () => {
  const world = createWorld();
  world.vehicle.status = 'ARCHIVED';
  const decision = await world.service.evaluate({
    pathVehicleId: world.vehicleId,
    request: world.request(world.ownerId, 'module:read'),
    moduleDescriptor: world.descriptor,
  });
  assert.deepEqual(decision, {
    allowed: false,
    reason: 'VEHICLE_UNAVAILABLE_OR_INCONSISTENT',
  });
});

test('inactive or incoherent module evidence is denied before membership authorization', async () => {
  const world = createWorld();
  const inactive = await world.service.evaluate({
    pathVehicleId: world.vehicleId,
    request: world.request(world.ownerId, 'module:read', false),
    moduleDescriptor: world.descriptor,
  });
  const mismatched = await world.service.evaluate({
    pathVehicleId: world.vehicleId,
    request: world.request(world.ownerId, 'module:read'),
    moduleDescriptor: { ...world.descriptor, vehicleId: new Types.ObjectId().toHexString() },
  });
  assert.deepEqual(inactive, { allowed: false, reason: 'UNVERIFIED_EXTERNAL_RESOURCE' });
  assert.deepEqual(mismatched, { allowed: false, reason: 'UNVERIFIED_EXTERNAL_RESOURCE' });
});

test('vehicle:manage evaluates the VEHICLE resource without a module binding', async () => {
  const world = createWorld();
  const decision = await world.service.evaluate({
    pathVehicleId: world.vehicleId,
    request: {
      vehicleId: world.vehicleId.toHexString(),
      userId: world.ownerId.toHexString(),
      permission: 'vehicle:manage',
      channel: 'ONLINE',
      resource: { type: 'VEHICLE' },
    },
  });
  assert.equal(decision.allowed, true);

  const memberDecision = await world.service.evaluate({
    pathVehicleId: world.vehicleId,
    request: {
      vehicleId: world.vehicleId.toHexString(),
      userId: world.memberId.toHexString(),
      permission: 'vehicle:manage',
      channel: 'ONLINE',
      resource: { type: 'VEHICLE' },
    },
  });
  assert.deepEqual(memberDecision, {
    allowed: false,
    reason: 'OWNER_PERMISSION_FORBIDDEN',
  });
});

test('vehicle:read evaluates VEHICLE visibility for OWNER and MEMBER', async () => {
  const world = createWorld();
  for (const userId of [world.ownerId, world.memberId]) {
    const decision = await world.service.evaluate({
      pathVehicleId: world.vehicleId,
      request: {
        vehicleId: world.vehicleId.toHexString(),
        userId: userId.toHexString(),
        permission: 'vehicle:read',
        channel: 'ONLINE',
        resource: { type: 'VEHICLE' },
      },
    });
    assert.equal(decision.allowed, true);
  }
});

test('batch decisions match individual decisions for owner, base permission, grant and expiry', async () => {
  const world = createWorld();
  const evaluatePair = async (
    userId: Types.ObjectId,
    permission: 'module:read' | 'module:configure',
  ) => {
    const individual = await world.service.evaluate({
      pathVehicleId: world.vehicleId,
      request: world.request(userId, permission),
      moduleDescriptor: world.descriptor,
    });
    const batch = await world.service.evaluateBatch({
      pathVehicleId: world.vehicleId,
      request: {
        vehicleId: world.vehicleId.toHexString(),
        userId: userId.toHexString(),
        permission,
        channel: 'ONLINE',
        modules: [
          {
            moduleId: world.descriptor.moduleId,
            isActive: true,
            moduleDescriptor: world.descriptor,
          },
        ],
      },
    });
    assert.deepEqual(batch.results[0]?.decision, individual);
  };

  await evaluatePair(world.ownerId, 'module:read');
  await evaluatePair(world.memberId, 'module:read');
  world.setGrantExpiry(new Date('2099-01-01T00:00:00.000Z'));
  await evaluatePair(world.memberId, 'module:configure');
  world.setGrantExpiry(new Date(NOW.getTime() - 1));
  await evaluatePair(world.memberId, 'module:configure');
  assert.equal(world.batchGrantQueries(), 2);
});

test('batch fails closed for inactive membership and archived vehicle', async () => {
  const world = createWorld();
  const request = {
    vehicleId: world.vehicleId.toHexString(),
    userId: world.memberId.toHexString(),
    permission: 'module:read' as const,
    channel: 'ONLINE' as const,
    modules: [
      {
        moduleId: world.descriptor.moduleId,
        isActive: true,
        moduleDescriptor: world.descriptor,
      },
    ],
  };
  world.member.status = 'SUSPENDED';
  world.member.suspendedAt = NOW;
  assert.deepEqual(
    (await world.service.evaluateBatch({ pathVehicleId: world.vehicleId, request })).results[0]
      ?.decision,
    { allowed: false, reason: 'MEMBERSHIP_INACTIVE_OR_MISSING' },
  );
  world.member.status = 'ACTIVE';
  world.member.suspendedAt = null;
  world.vehicle.status = 'ARCHIVED';
  assert.deepEqual(
    (await world.service.evaluateBatch({ pathVehicleId: world.vehicleId, request })).results[0]
      ?.decision,
    { allowed: false, reason: 'VEHICLE_UNAVAILABLE_OR_INCONSISTENT' },
  );
});

// ---------------------------------------------------------------------------------------------
// TKT-020: `vehicle:manage` over the Automation boundary is OWNER_ROLE only. The HTTP mock used by
// services/automation-service/test/integration/rules.integration.test.ts replicates exactly these
// decisions; grant semantics for ONLINE / ANY / BLE_OFFLINE live in resource-authorization.test.ts
// ("grant criteria pin exact subject, scope, resource, channel, window, and expiry-by-channel
// semantics") and test/integration/vehicle.integration.test.ts (TKT-013 tests 29 and 30).
// ---------------------------------------------------------------------------------------------

function manageRequest(
  world: ReturnType<typeof createWorld>,
  userId: Types.ObjectId,
  overrides: Record<string, unknown> = {},
): InternalModulePermissionEvaluationRequest {
  return {
    vehicleId: world.vehicleId.toHexString(),
    userId: userId.toHexString(),
    permission: 'vehicle:manage',
    channel: 'ONLINE',
    resource: { type: 'VEHICLE' },
    ...overrides,
  } as InternalModulePermissionEvaluationRequest;
}

test('vehicle:manage is granted only by OWNER_ROLE; membership permission and grants never replace it', async () => {
  const world = createWorld();
  const ownerDecision = await world.service.evaluate({
    pathVehicleId: world.vehicleId,
    request: manageRequest(world, world.ownerId),
  });
  assert.equal(ownerDecision.allowed, true);
  assert.equal(
    ownerDecision.allowed && ownerDecision.membershipId,
    world.owner._id.toHexString(),
    'the OWNER membership is the decision source',
  );

  // MEMBER carrying vehicle:manage in the membership: allowed by Vehicle's base check, then
  // downgraded by the Automation gate because the source is not OWNER_ROLE.
  assert.deepEqual(
    await world.service.evaluate({
      pathVehicleId: world.vehicleId,
      request: manageRequest(world, world.memberId),
    }),
    { allowed: false, reason: 'OWNER_PERMISSION_FORBIDDEN' },
  );

  // MEMBER without vehicle:manage: not grantable, so no grant is even looked up and a persistence
  // that would grant everything cannot escalate.
  world.member.permissions = ['vehicle:read', 'module:read'];
  world.setGrantExpiry(new Date('2099-01-01T00:00:00.000Z'));
  world.grantEverything(true);
  assert.deepEqual(
    await world.service.evaluate({
      pathVehicleId: world.vehicleId,
      request: manageRequest(world, world.memberId),
    }),
    { allowed: false, reason: 'PERMISSION_NOT_GRANTED' },
  );
  assert.equal(world.singleGrantQueries(), 0, 'vehicle:manage never consults AccessGrants');
});

test('vehicle:manage is denied for inactive memberships, strangers, archived vehicles and mismatched context', async () => {
  const world = createWorld();
  const evaluate = (request: InternalModulePermissionEvaluationRequest, path = world.vehicleId) =>
    world.service.evaluate({ pathVehicleId: path, request });

  // Suspended and revoked memberships (OWNER included) fail closed.
  world.member.status = 'SUSPENDED';
  world.member.suspendedAt = NOW;
  assert.deepEqual(await evaluate(manageRequest(world, world.memberId)), {
    allowed: false,
    reason: 'MEMBERSHIP_INACTIVE_OR_MISSING',
  });
  world.member.status = 'ACTIVE';
  world.member.suspendedAt = null;
  // A suspended or revoked OWNER membership leaves the vehicle without a verifiable canonical
  // owner, so the whole vehicle is reported unavailable/inconsistent (HTTP 404 in Automation).
  world.owner.status = 'SUSPENDED';
  world.owner.suspendedAt = NOW;
  assert.deepEqual(await evaluate(manageRequest(world, world.ownerId)), {
    allowed: false,
    reason: 'VEHICLE_UNAVAILABLE_OR_INCONSISTENT',
  });
  world.owner.status = 'ACTIVE';
  world.owner.suspendedAt = null;
  world.owner.status = 'REVOKED';
  world.owner.revokedAt = NOW;
  assert.deepEqual(await evaluate(manageRequest(world, world.ownerId)), {
    allowed: false,
    reason: 'VEHICLE_UNAVAILABLE_OR_INCONSISTENT',
  });
  world.owner.status = 'ACTIVE';
  world.owner.revokedAt = null;
  assert.equal((await evaluate(manageRequest(world, world.ownerId))).allowed, true);

  // A user with no membership on the vehicle.
  assert.deepEqual(await evaluate(manageRequest(world, new Types.ObjectId())), {
    allowed: false,
    reason: 'MEMBERSHIP_INACTIVE_OR_MISSING',
  });

  // Cross-vehicle: the path and the body must name the same vehicle, and an unknown vehicle fails.
  const foreign = new Types.ObjectId();
  assert.deepEqual(await evaluate(manageRequest(world, world.ownerId), foreign), {
    allowed: false,
    reason: 'INVALID_CONTEXT',
  });
  assert.deepEqual(
    await evaluate(
      manageRequest(world, world.ownerId, { vehicleId: foreign.toHexString() }),
      foreign,
    ),
    { allowed: false, reason: 'VEHICLE_UNAVAILABLE_OR_INCONSISTENT' },
  );

  // Archived vehicle: even the canonical OWNER is denied.
  world.vehicle.status = 'ARCHIVED';
  assert.deepEqual(await evaluate(manageRequest(world, world.ownerId)), {
    allowed: false,
    reason: 'VEHICLE_UNAVAILABLE_OR_INCONSISTENT',
  });
  world.vehicle.status = 'ACTIVE';

  // VEHICLE scope never carries a module descriptor.
  assert.deepEqual(
    await world.service.evaluate({
      pathVehicleId: world.vehicleId,
      request: manageRequest(world, world.ownerId),
      moduleDescriptor: world.descriptor,
    }),
    { allowed: false, reason: 'INVALID_SCOPE' },
  );
});

test('Automation authorization is ONLINE only: BLE_OFFLINE and ANY never evaluate vehicle:manage', async () => {
  const world = createWorld();
  world.grantEverything(true);
  world.setGrantExpiry(new Date('2099-01-01T00:00:00.000Z'));
  for (const channel of ['BLE_OFFLINE', 'ANY']) {
    for (const userId of [world.ownerId, world.memberId]) {
      assert.deepEqual(
        await world.service.evaluate({
          pathVehicleId: world.vehicleId,
          request: manageRequest(world, userId, { channel }),
        }),
        { allowed: false, reason: 'INVALID_CONTEXT' },
        `${channel} ${userId.toHexString() === world.ownerId.toHexString() ? 'OWNER' : 'MEMBER'}`,
      );
    }
    assert.equal(
      internalModulePermissionEvaluationRequestSchema.safeParse(
        manageRequest(world, world.ownerId, { channel }),
      ).success,
      false,
      `the transport contract already rejects ${channel}`,
    );
  }
  assert.equal(world.singleGrantQueries(), 0);

  // The contract also pins which resource each permission may target.
  for (const request of [
    manageRequest(world, world.ownerId, {
      resource: { type: 'MODULE', moduleId: world.descriptor.moduleId, isActive: true },
    }),
    manageRequest(world, world.ownerId, { permission: 'module:configure' }),
    manageRequest(world, world.ownerId, { permission: 'module:actuate' }),
  ]) {
    assert.equal(internalModulePermissionEvaluationRequestSchema.safeParse(request).success, false);
  }
  assert.equal(
    internalModulePermissionEvaluationRequestSchema.safeParse(manageRequest(world, world.ownerId))
      .success,
    true,
  );
});
