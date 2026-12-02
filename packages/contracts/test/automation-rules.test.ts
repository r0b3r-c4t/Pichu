import assert from 'node:assert/strict';
import test from 'node:test';
import {
  automationRuleCreateRequestSchema,
  automationRuleListQuerySchema,
  automationRuleSchema,
  sunroofScheduledActionV1SpecSchema,
} from '../src/automation.js';

const definition = {
  kind: 'SUNROOF_SCHEDULED_ACTION',
  schemaVersion: 1,
  spec: {
    trigger: { kind: 'DAILY_TIME', localTime: '23:59', timeZone: 'America/Mexico_City' },
    action: { kind: 'MODULE_ACTION', action: 'CLOSE' },
  },
} as const;

test('accepts the closed SUNROOF_SCHEDULED_ACTION v1 contract', () => {
  assert.deepEqual(automationRuleCreateRequestSchema.parse({ definition }), { definition });
});

test('rejects invalid local times and unknown rule fields', () => {
  for (const localTime of ['24:00', '12:60', '7:30', '12:30:00', 'noon']) {
    assert.equal(
      sunroofScheduledActionV1SpecSchema.safeParse({
        ...definition.spec,
        trigger: { ...definition.spec.trigger, localTime },
      }).success,
      false,
      localTime,
    );
  }
  assert.equal(
    automationRuleCreateRequestSchema.safeParse({ definition, ignored: true }).success,
    false,
  );
  assert.equal(
    automationRuleCreateRequestSchema.safeParse({
      definition: {
        ...definition,
        spec: { ...definition.spec, action: { ...definition.spec.action, duration: 5 } },
      },
    }).success,
    false,
  );
  assert.equal(
    sunroofScheduledActionV1SpecSchema.safeParse({
      ...definition.spec,
      trigger: { ...definition.spec.trigger, timeZone: 'UTC+06:00' },
    }).success,
    false,
  );
});

test('list query defaults to current rules and validates its cursor', () => {
  assert.deepEqual(automationRuleListQuerySchema.parse({}), {
    limit: 20,
    includeArchived: 'false',
  });
  assert.equal(automationRuleListQuerySchema.safeParse({ cursor: 'not valid!' }).success, false);
});

test('public rule archive metadata is status-consistent and strict', () => {
  const rule = {
    ruleId: '507f1f77bcf86cd799439011',
    ruleFamilyId: '507f1f77bcf86cd799439011',
    vehicleId: '507f1f77bcf86cd799439012',
    moduleId: '507f1f77bcf86cd799439013',
    definitionVersion: 1,
    definition,
    definitionHash: `sha256:${'a'.repeat(64)}`,
    supersedesRuleId: null,
    administrativeStatus: 'DRAFT',
    revision: 0,
    effectiveEligibility: {
      status: 'COMPATIBLE_BUT_UNSUPPORTED',
      reason: 'Execution is not available in the production catalog',
      evaluatedAt: '2026-12-01T12:00:00.000Z',
    },
    executionSupport: 'UNSUPPORTED',
    createdAt: '2026-12-01T12:00:00.000Z',
    updatedAt: '2026-12-01T12:00:00.000Z',
    archivedAt: null,
    archiveReason: null,
  } as const;
  assert.equal(automationRuleSchema.safeParse(rule).success, true);
  assert.equal(
    automationRuleSchema.safeParse({ ...rule, administrativeStatus: 'ARCHIVED' }).success,
    false,
  );
  assert.equal(
    automationRuleSchema.safeParse({ ...rule, createdByUserId: rule.ruleId }).success,
    false,
  );
});
