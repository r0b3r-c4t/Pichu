import assert from 'node:assert/strict';
import test from 'node:test';
import {
  automationModuleDescriptorSchema,
  internalModulePermissionBatchEvaluationRequestSchema,
  internalModulePermissionBatchEvaluationResponseSchema,
  internalModulePermissionEvaluationEnvelopeSchema,
  internalModulePermissionEvaluationRequestSchema,
  internalModulePermissionEvaluationResponseSchema,
  moduleConfigurationCreateRequestSchema,
  moduleConfigurationSchema,
  moduleCreateRequestSchema,
  moduleMetadataUpdateRequestSchema,
  moduleRetireRequestSchema,
  vehicleModuleSchema,
} from '../src/index.js';

const id = '507f1f77bcf86cd799439011';
const laterId = '507f1f77bcf86cd799439012';
const now = '2026-12-01T18:00:00.000Z';

function draftModule() {
  return {
    moduleId: id,
    vehicleId: laterId,
    deviceId: '507f1f77bcf86cd799439013',
    kind: 'SUNROOF',
    capabilityKey: 'sunroof.main',
    administrativeStatus: 'DRAFT',
    revision: 0,
    metadata: { displayName: null },
    desiredConfigurationVersion: null,
    appliedConfiguration: null,
    desiredOperationalState: null,
    capabilityVerification: {
      status: 'UNVERIFIED',
      capabilityVersion: null,
      firmwareVersion: null,
      verifiedAt: null,
      expiresAt: null,
      source: null,
    },
    effectiveAvailability: {
      status: 'CAPABILITY_UNVERIFIED',
      reason: 'Capability evidence has not been verified',
      evaluatedAt: now,
    },
    createdAt: now,
    updatedAt: now,
  } as const;
}

test('module public DTO accepts the bounded canonical shape and rejects unknown fields', () => {
  assert.equal(vehicleModuleSchema.safeParse(draftModule()).success, true);
  assert.equal(
    vehicleModuleSchema.safeParse({ ...draftModule(), secret: 'must-not-leak' }).success,
    false,
  );
  assert.equal(
    vehicleModuleSchema.safeParse({
      ...draftModule(),
      capabilityVerification: {
        ...draftModule().capabilityVerification,
        signature: 'must-not-leak',
      },
    }).success,
    false,
  );
});

test('module creation and metadata mutation are strict and bounded', () => {
  assert.equal(
    moduleCreateRequestSchema.safeParse({
      deviceId: id,
      capabilityKey: 'sunroof.main',
      kind: 'SUNROOF',
      metadata: { displayName: 'Main sunroof' },
    }).success,
    true,
  );
  assert.equal(
    moduleCreateRequestSchema.safeParse({
      deviceId: id,
      capabilityKey: 'Sunroof Main',
    }).success,
    false,
  );
  assert.equal(
    moduleMetadataUpdateRequestSchema.safeParse({
      expectedRevision: 0,
      metadata: {},
    }).success,
    false,
  );
  assert.equal(
    moduleMetadataUpdateRequestSchema.safeParse({
      expectedRevision: 0,
      metadata: { displayName: 'x'.repeat(81) },
    }).success,
    false,
  );
  assert.equal(
    moduleRetireRequestSchema.safeParse({
      expectedRevision: 2,
      reason: 'DEVICE_REPLACED',
      actorUserId: id,
    }).success,
    false,
  );
});

test('SUNROOF v1 configuration accepts only empty strict parameters', () => {
  assert.equal(
    moduleConfigurationCreateRequestSchema.safeParse({
      expectedRevision: 1,
      schemaVersion: 1,
      parameters: {},
    }).success,
    true,
  );
  assert.equal(
    moduleConfigurationCreateRequestSchema.safeParse({
      expectedRevision: 1,
      schemaVersion: 1,
      parameters: { relayPin: 4 },
    }).success,
    false,
  );
  assert.equal(
    moduleConfigurationSchema.safeParse({
      moduleId: id,
      vehicleId: laterId,
      capabilityKey: 'sunroof.main',
      version: 2,
      schemaVersion: 1,
      parameters: {},
      parametersHash: 'a'.repeat(64),
      supersedesVersion: 1,
      createdAt: now,
    }).success,
    true,
  );
  assert.equal(
    moduleConfigurationSchema.safeParse({
      moduleId: id,
      vehicleId: laterId,
      capabilityKey: 'sunroof.main',
      version: 2,
      schemaVersion: 1,
      parameters: {},
      parametersHash: 'A'.repeat(64),
      supersedesVersion: 2,
      createdAt: now,
    }).success,
    false,
  );
});

test('effective availability stays coherent with administrative status', () => {
  assert.equal(
    vehicleModuleSchema.safeParse({
      ...draftModule(),
      administrativeStatus: 'DISABLED',
      effectiveAvailability: {
        status: 'CAPABILITY_UNVERIFIED',
        reason: 'Wrong precedence',
        evaluatedAt: now,
      },
    }).success,
    false,
  );
  assert.equal(
    vehicleModuleSchema.safeParse({
      ...draftModule(),
      administrativeStatus: 'RETIRED',
      effectiveAvailability: {
        status: 'RETIRED',
        reason: 'Device replaced',
        evaluatedAt: now,
      },
    }).success,
    true,
  );
});

test('Automation to Vehicle authorization contracts enforce resource matching', () => {
  assert.equal(
    internalModulePermissionEvaluationRequestSchema.safeParse({
      vehicleId: laterId,
      userId: id,
      permission: 'vehicle:read',
      channel: 'ONLINE',
      resource: { type: 'VEHICLE' },
    }).success,
    true,
  );
  assert.equal(
    internalModulePermissionEvaluationRequestSchema.safeParse({
      vehicleId: laterId,
      userId: id,
      permission: 'vehicle:manage',
      channel: 'ONLINE',
      resource: { type: 'VEHICLE' },
    }).success,
    true,
  );
  assert.equal(
    internalModulePermissionEvaluationRequestSchema.safeParse({
      vehicleId: laterId,
      userId: id,
      permission: 'module:configure',
      channel: 'ONLINE',
      resource: { type: 'VEHICLE' },
    }).success,
    false,
  );
  assert.equal(
    internalModulePermissionEvaluationResponseSchema.safeParse({
      allowed: true,
      membershipId: id,
      reason: 'ALLOWED',
    }).success,
    false,
  );
  assert.equal(
    internalModulePermissionEvaluationResponseSchema.safeParse({
      allowed: false,
      reason: 'PERMISSION_NOT_GRANTED',
    }).success,
    true,
  );
});

test('Automation module descriptor is strict and carries no actor identity', () => {
  const descriptor = {
    moduleId: id,
    vehicleId: laterId,
    deviceId: '507f1f77bcf86cd799439013',
    kind: 'SUNROOF',
    capabilityKey: 'sunroof.main',
    status: 'ENABLED',
  };
  assert.equal(automationModuleDescriptorSchema.safeParse(descriptor).success, true);
  assert.equal(
    internalModulePermissionEvaluationEnvelopeSchema.safeParse({
      vehicleId: laterId,
      userId: id,
      permission: 'module:read',
      channel: 'ONLINE',
      resource: { type: 'MODULE', moduleId: id, isActive: true },
      moduleDescriptor: descriptor,
    }).success,
    true,
  );
  assert.equal(
    internalModulePermissionEvaluationEnvelopeSchema.safeParse({
      vehicleId: laterId,
      userId: id,
      permission: 'module:read',
      channel: 'ONLINE',
      resource: { type: 'MODULE', moduleId: id, isActive: true },
    }).success,
    false,
  );
  assert.equal(
    automationModuleDescriptorSchema.safeParse({ ...descriptor, createdByUserId: id }).success,
    false,
  );
});

test('batch module authorization rejects duplicate and incoherent descriptors', () => {
  const descriptor = {
    moduleId: id,
    vehicleId: laterId,
    deviceId: '507f1f77bcf86cd799439013',
    kind: 'SUNROOF' as const,
    capabilityKey: 'sunroof.main',
    status: 'ENABLED' as const,
  };
  const request = {
    vehicleId: laterId,
    userId: id,
    permission: 'module:read',
    channel: 'ONLINE',
    modules: [{ moduleId: id, isActive: true, moduleDescriptor: descriptor }],
  };
  assert.equal(
    internalModulePermissionBatchEvaluationRequestSchema.safeParse(request).success,
    true,
  );
  assert.equal(
    internalModulePermissionBatchEvaluationRequestSchema.safeParse({
      ...request,
      modules: [...request.modules, request.modules[0]],
    }).success,
    false,
  );
  assert.equal(
    internalModulePermissionBatchEvaluationRequestSchema.safeParse({
      ...request,
      modules: [
        {
          ...request.modules[0],
          moduleDescriptor: { ...descriptor, vehicleId: id },
        },
      ],
    }).success,
    false,
  );
  assert.equal(
    internalModulePermissionBatchEvaluationResponseSchema.safeParse({
      results: [
        {
          moduleId: id,
          decision: { allowed: false, reason: 'PERMISSION_NOT_GRANTED' },
        },
      ],
    }).success,
    true,
  );
});
