import assert from 'node:assert/strict';
import { test } from 'node:test';
import { Types } from 'mongoose';
import { automationHttpErrorStatus } from '../src/routes/modules.js';
import {
  hasRequiredSunroofActions,
  toVehicleModuleResponse,
} from '../src/services/module-http-mapping.service.js';
import { AutomationServiceError } from '../src/services/automation-errors.js';
import { DeviceClientUnavailableError } from '../src/services/device-client.service.js';

function module(status: 'ENABLED' | 'DISABLED') {
  const now = new Date('2026-12-01T12:00:00.000Z');
  return {
    _id: new Types.ObjectId(),
    vehicleId: new Types.ObjectId(),
    deviceId: new Types.ObjectId(),
    kind: 'SUNROOF' as const,
    capabilityKey: 'sunroof.main',
    capabilityVerification: {
      status: 'VERIFIED' as const,
      capabilityVersion: 1,
      firmwareVersion: '1.0.0',
      verifiedAt: new Date(now.getTime() - 1_000),
      expiresAt: new Date(now.getTime() + 60_000),
      source: 'device-service' as const,
    },
    metadata: { displayName: null },
    status,
    desiredConfigurationVersion: 1,
    appliedConfiguration: null,
    desiredOperationalState: null,
    revision: 1,
    createdByUserId: new Types.ObjectId(),
    retiredAt: null,
    retiredByUserId: null,
    retirementReason: null,
    createdAt: now,
    updatedAt: now,
  };
}

test('HTTP mapping distinguishes visibility, conflict and upstream timeout', () => {
  assert.equal(automationHttpErrorStatus(new AutomationServiceError('FORBIDDEN', 'no')), 403);
  assert.equal(automationHttpErrorStatus(new AutomationServiceError('NOT_FOUND', 'no')), 404);
  assert.equal(
    automationHttpErrorStatus(new AutomationServiceError('REVISION_CONFLICT', 'changed')),
    409,
  );
  assert.equal(automationHttpErrorStatus(new DeviceClientUnavailableError(true)), 504);
});

test('availability mapping preserves administrative precedence and upstream failure', () => {
  const now = new Date('2026-12-01T12:00:00.000Z');
  assert.equal(
    toVehicleModuleResponse(module('DISABLED'), new Error('device down'), now).effectiveAvailability
      .status,
    'ADMINISTRATIVELY_DISABLED',
  );
  assert.equal(
    toVehicleModuleResponse(module('ENABLED'), new Error('device down'), now).effectiveAvailability
      .status,
    'UPSTREAM_UNAVAILABLE',
  );
  assert.equal(hasRequiredSunroofActions(['CLOSE', 'OPEN', 'STOP']), true);
  assert.equal(hasRequiredSunroofActions(['OPEN', 'STOP']), false);
});
