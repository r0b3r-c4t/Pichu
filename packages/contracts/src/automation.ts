import { z } from 'zod';
import { objectIdSchema } from './common.js';
import {
  addDeviceStateReportObservationIssues,
  deviceCapabilityEvidenceStatusSchema,
  deviceCredentialEffectiveStatusSchema,
  deviceFingerprintSchema,
  deviceIdempotencyKeySchema,
  deviceStateReportCommandIdSchema,
  deviceStateReportEnvelopeSchema,
  deviceStateReportInstantSchema,
  deviceStateReportObservationSourceSchema,
  deviceStateReportObservationTimeTrustSchema,
  deviceStateReportOpaqueIdSchema,
  deviceStateReportQualitySchema,
  deviceStateReportSchemaKindSchema,
  deviceStateReportTransportChannelSchema,
  deviceStateReportValueSchema,
  deviceStatusSchema,
} from './device.js';
import { internalRequestHeadersV2Schema } from './internal.js';

export const DISPLAY_NAME_MAX_LENGTH = 80;
export const MODULE_LIST_LIMIT_MAX = 100;
export const CAPABILITY_KEY_PATTERN = /^[a-z][a-z0-9_.-]{0,63}$/;
export const FIRMWARE_VERSION_PATTERN = /^[0-9A-Za-z][0-9A-Za-z.+_-]{0,63}$/;
export const SHA256_HEX_PATTERN = /^[a-f0-9]{64}$/;

const positiveSafeIntegerSchema = z.number().int().min(1).max(Number.MAX_SAFE_INTEGER);
const nonNegativeSafeIntegerSchema = z.number().int().min(0).max(Number.MAX_SAFE_INTEGER);
const dateTimeSchema = z.string().datetime({ offset: true });

export const moduleKindSchema = z.enum(['SUNROOF']);
/** Backward-compatible alias for the former generic module type. */
export const moduleTypeSchema = moduleKindSchema;
export type ModuleKind = z.infer<typeof moduleKindSchema>;

export const moduleStatusSchema = z.enum(['DRAFT', 'ENABLED', 'DISABLED', 'RETIRED']);
export type ModuleStatus = z.infer<typeof moduleStatusSchema>;

export const moduleCapabilityKeySchema = z
  .string()
  .regex(CAPABILITY_KEY_PATTERN, 'Invalid canonical capability key');
export type ModuleCapabilityKey = z.infer<typeof moduleCapabilityKeySchema>;

export const moduleMetadataSchema = z.strictObject({
  displayName: z.string().trim().min(1).max(DISPLAY_NAME_MAX_LENGTH).nullable(),
});
export type ModuleMetadata = z.infer<typeof moduleMetadataSchema>;

export const moduleMetadataPatchSchema = z
  .strictObject({
    displayName: z.string().trim().min(1).max(DISPLAY_NAME_MAX_LENGTH).nullable().optional(),
  })
  .refine((metadata) => metadata.displayName !== undefined, {
    message: 'At least one metadata field must be provided',
  });
export type ModuleMetadataPatch = z.infer<typeof moduleMetadataPatchSchema>;

export const capabilityVerificationStatusSchema = z.enum(['UNVERIFIED', 'VERIFIED', 'REJECTED']);
export const capabilityEvidenceSourceSchema = z.literal('device-service');

/** Public capability evidence summary. It intentionally contains no signatures or key material. */
export const moduleCapabilityVerificationSchema = z
  .strictObject({
    status: capabilityVerificationStatusSchema,
    capabilityVersion: positiveSafeIntegerSchema.nullable(),
    firmwareVersion: z.string().regex(FIRMWARE_VERSION_PATTERN).nullable(),
    verifiedAt: dateTimeSchema.nullable(),
    expiresAt: dateTimeSchema.nullable(),
    source: capabilityEvidenceSourceSchema.nullable(),
  })
  .superRefine((verification, context) => {
    if (
      verification.status === 'UNVERIFIED' &&
      (verification.capabilityVersion !== null ||
        verification.firmwareVersion !== null ||
        verification.verifiedAt !== null ||
        verification.expiresAt !== null ||
        verification.source !== null)
    ) {
      context.addIssue({
        code: 'custom',
        message: 'UNVERIFIED capabilities cannot expose evidence',
      });
    }

    if (
      verification.status === 'VERIFIED' &&
      (verification.capabilityVersion === null ||
        verification.firmwareVersion === null ||
        verification.verifiedAt === null ||
        verification.expiresAt === null ||
        verification.source === null)
    ) {
      context.addIssue({
        code: 'custom',
        message: 'VERIFIED capabilities require complete evidence',
      });
    }

    if (
      verification.status === 'VERIFIED' &&
      verification.verifiedAt !== null &&
      verification.expiresAt !== null &&
      Date.parse(verification.expiresAt) <= Date.parse(verification.verifiedAt)
    ) {
      context.addIssue({
        code: 'custom',
        path: ['expiresAt'],
        message: 'expiresAt must be later than verifiedAt',
      });
    }

    if (
      verification.status === 'REJECTED' &&
      (verification.capabilityVersion !== null ||
        verification.verifiedAt === null ||
        verification.expiresAt !== null ||
        verification.source === null)
    ) {
      context.addIssue({
        code: 'custom',
        message: 'REJECTED capabilities require a dated authority decision',
      });
    }
  });
export type ModuleCapabilityVerification = z.infer<typeof moduleCapabilityVerificationSchema>;

export const effectiveAvailabilityStatusSchema = z.enum([
  'AVAILABLE',
  'ADMINISTRATIVELY_DISABLED',
  'RETIRED',
  'CAPABILITY_UNVERIFIED',
  'CAPABILITY_EXPIRED',
  'CAPABILITY_INVALIDATED',
  'CAPABILITY_WITHDRAWN',
  'DEVICE_NOT_OPERATIONAL',
  'CREDENTIAL_UNUSABLE',
  'CONFIGURATION_MISSING',
  'CONFIGURATION_INCOMPATIBLE',
  'PROTOCOL_INCOMPATIBLE',
  'UPSTREAM_UNAVAILABLE',
]);
export type EffectiveAvailabilityStatus = z.infer<typeof effectiveAvailabilityStatusSchema>;

export const moduleEffectiveAvailabilitySchema = z.strictObject({
  status: effectiveAvailabilityStatusSchema,
  reason: z.string().trim().min(1).max(256).nullable(),
  evaluatedAt: dateTimeSchema,
});
export type ModuleEffectiveAvailability = z.infer<typeof moduleEffectiveAvailabilitySchema>;

export const vehicleModuleSchema = z
  .strictObject({
    moduleId: objectIdSchema,
    vehicleId: objectIdSchema,
    deviceId: objectIdSchema,
    kind: moduleKindSchema,
    capabilityKey: moduleCapabilityKeySchema,
    administrativeStatus: moduleStatusSchema,
    revision: nonNegativeSafeIntegerSchema,
    metadata: moduleMetadataSchema,
    desiredConfigurationVersion: positiveSafeIntegerSchema.nullable(),
    /** Device acknowledgements are not public until their verification flow is implemented. */
    appliedConfiguration: z.null(),
    desiredOperationalState: z.null(),
    capabilityVerification: moduleCapabilityVerificationSchema,
    effectiveAvailability: moduleEffectiveAvailabilitySchema,
    createdAt: dateTimeSchema,
    updatedAt: dateTimeSchema,
  })
  .superRefine((module, context) => {
    const availability = module.effectiveAvailability.status;
    if ((module.administrativeStatus === 'RETIRED') !== (availability === 'RETIRED')) {
      context.addIssue({
        code: 'custom',
        path: ['effectiveAvailability', 'status'],
        message: 'RETIRED availability must match the administrative status',
      });
    }
    if (
      (module.administrativeStatus === 'DISABLED') !==
      (availability === 'ADMINISTRATIVELY_DISABLED')
    ) {
      context.addIssue({
        code: 'custom',
        path: ['effectiveAvailability', 'status'],
        message: 'Administrative disablement must match effective availability',
      });
    }
  });
export type VehicleModule = z.infer<typeof vehicleModuleSchema>;

export const sunroofV1ParametersSchema = z.strictObject({});
export type SunroofV1Parameters = z.infer<typeof sunroofV1ParametersSchema>;

export const moduleConfigurationSchema = z
  .strictObject({
    moduleId: objectIdSchema,
    vehicleId: objectIdSchema,
    capabilityKey: moduleCapabilityKeySchema,
    version: positiveSafeIntegerSchema,
    schemaVersion: z.literal(1),
    parameters: sunroofV1ParametersSchema,
    parametersHash: z.string().regex(SHA256_HEX_PATTERN, 'Invalid SHA-256 digest'),
    supersedesVersion: positiveSafeIntegerSchema.nullable(),
    createdAt: dateTimeSchema,
  })
  .refine(
    (configuration) =>
      configuration.supersedesVersion === null ||
      configuration.supersedesVersion < configuration.version,
    {
      path: ['supersedesVersion'],
      message: 'supersedesVersion must refer to an earlier version',
    },
  );
export type ModuleConfiguration = z.infer<typeof moduleConfigurationSchema>;

export const moduleRetirementReasonSchema = z.enum([
  'HARDWARE_REMOVED',
  'DEVICE_REPLACED',
  'DEVICE_REVOKED',
  'ADMINISTRATIVE',
]);
export type ModuleRetirementReason = z.infer<typeof moduleRetirementReasonSchema>;

export const automationIdempotencyKeySchema = deviceIdempotencyKeySchema;
export type AutomationIdempotencyKey = z.infer<typeof automationIdempotencyKeySchema>;

export const moduleParamsSchema = z.strictObject({
  vehicleId: objectIdSchema,
  moduleId: objectIdSchema,
});
export type ModuleParams = z.infer<typeof moduleParamsSchema>;

export const moduleConfigurationParamsSchema = z.strictObject({
  vehicleId: objectIdSchema,
  moduleId: objectIdSchema,
  version: z.coerce.number().int().min(1).max(Number.MAX_SAFE_INTEGER),
});
export type ModuleConfigurationParams = z.infer<typeof moduleConfigurationParamsSchema>;

export const moduleCreateRequestSchema = z.strictObject({
  deviceId: objectIdSchema,
  capabilityKey: moduleCapabilityKeySchema,
  kind: moduleKindSchema.optional(),
  metadata: moduleMetadataSchema.optional(),
});
export type ModuleCreateRequest = z.infer<typeof moduleCreateRequestSchema>;

export const internalModuleCreateRequestSchema = moduleCreateRequestSchema.extend({
  userId: objectIdSchema,
});
export type InternalModuleCreateRequest = z.infer<typeof internalModuleCreateRequestSchema>;

export const moduleMetadataUpdateRequestSchema = z.strictObject({
  expectedRevision: nonNegativeSafeIntegerSchema,
  metadata: moduleMetadataPatchSchema,
});
export type ModuleMetadataUpdateRequest = z.infer<typeof moduleMetadataUpdateRequestSchema>;

export const internalModuleMetadataUpdateRequestSchema = moduleMetadataUpdateRequestSchema.extend({
  userId: objectIdSchema,
});
export type InternalModuleMetadataUpdateRequest = z.infer<
  typeof internalModuleMetadataUpdateRequestSchema
>;

export const moduleStatusTransitionRequestSchema = z.strictObject({
  expectedRevision: nonNegativeSafeIntegerSchema,
});
export type ModuleStatusTransitionRequest = z.infer<typeof moduleStatusTransitionRequestSchema>;

export const moduleEnableRequestSchema = moduleStatusTransitionRequestSchema;
export type ModuleEnableRequest = z.infer<typeof moduleEnableRequestSchema>;
export const moduleDisableRequestSchema = moduleStatusTransitionRequestSchema;
export type ModuleDisableRequest = z.infer<typeof moduleDisableRequestSchema>;

export const internalModuleEnableRequestSchema = moduleEnableRequestSchema.extend({
  userId: objectIdSchema,
});
export type InternalModuleEnableRequest = z.infer<typeof internalModuleEnableRequestSchema>;
export const internalModuleDisableRequestSchema = moduleDisableRequestSchema.extend({
  userId: objectIdSchema,
});
export type InternalModuleDisableRequest = z.infer<typeof internalModuleDisableRequestSchema>;

export const moduleRetireRequestSchema = z.strictObject({
  expectedRevision: nonNegativeSafeIntegerSchema,
  reason: moduleRetirementReasonSchema,
});
export type ModuleRetireRequest = z.infer<typeof moduleRetireRequestSchema>;

export const internalModuleRetireRequestSchema = moduleRetireRequestSchema.extend({
  userId: objectIdSchema,
});
export type InternalModuleRetireRequest = z.infer<typeof internalModuleRetireRequestSchema>;

export const moduleConfigurationCreateRequestSchema = z.strictObject({
  expectedRevision: nonNegativeSafeIntegerSchema,
  schemaVersion: z.literal(1),
  parameters: sunroofV1ParametersSchema,
});
export type ModuleConfigurationCreateRequest = z.infer<
  typeof moduleConfigurationCreateRequestSchema
>;

export const internalModuleConfigurationCreateRequestSchema =
  moduleConfigurationCreateRequestSchema.extend({
    userId: objectIdSchema,
  });
export type InternalModuleConfigurationCreateRequest = z.infer<
  typeof internalModuleConfigurationCreateRequestSchema
>;

export const moduleListCursorSchema = z
  .string()
  .min(1)
  .max(256)
  .regex(/^[A-Za-z0-9_-]+$/, 'Invalid module cursor');

export const moduleListQuerySchema = z.strictObject({
  cursor: moduleListCursorSchema.optional(),
  limit: z.coerce.number().int().min(1).max(MODULE_LIST_LIMIT_MAX).default(20),
});
export type ModuleListQuery = z.infer<typeof moduleListQuerySchema>;

export const internalModuleListQuerySchema = moduleListQuerySchema.extend({
  userId: objectIdSchema,
});
export type InternalModuleListQuery = z.infer<typeof internalModuleListQuerySchema>;

export const moduleListResponseSchema = z.strictObject({
  modules: z.array(vehicleModuleSchema).max(MODULE_LIST_LIMIT_MAX),
  nextCursor: moduleListCursorSchema.nullable(),
});
export type ModuleListResponse = z.infer<typeof moduleListResponseSchema>;

export const modulePermissionSchema = z.enum([
  'vehicle:read',
  'module:read',
  'module:configure',
  'vehicle:manage',
]);
export type ModulePermission = z.infer<typeof modulePermissionSchema>;

export const modulePermissionResourceSchema = z.discriminatedUnion('type', [
  z.strictObject({ type: z.literal('VEHICLE') }),
  z.strictObject({
    type: z.literal('MODULE'),
    moduleId: objectIdSchema,
    isActive: z.boolean(),
  }),
]);
export type ModulePermissionResource = z.infer<typeof modulePermissionResourceSchema>;

/** Internal Automation -> Vehicle authorization request. */
export const internalModulePermissionEvaluationRequestSchema = z
  .strictObject({
    vehicleId: objectIdSchema,
    userId: objectIdSchema,
    permission: modulePermissionSchema,
    channel: z.literal('ONLINE'),
    resource: modulePermissionResourceSchema,
  })
  .superRefine((request, context) => {
    const vehiclePermission = ['vehicle:read', 'vehicle:manage'].includes(request.permission);
    if (vehiclePermission !== (request.resource.type === 'VEHICLE')) {
      context.addIssue({
        code: 'custom',
        path: ['resource'],
        message: 'vehicle permissions target VEHICLE; module permissions target MODULE',
      });
    }
  });
export type InternalModulePermissionEvaluationRequest = z.infer<
  typeof internalModulePermissionEvaluationRequestSchema
>;

export const modulePermissionDenialReasonSchema = z.enum([
  'INVALID_CONTEXT',
  'UNKNOWN_OR_INVALID_PERMISSION',
  'INVALID_SCOPE',
  'PERMISSION_RESOURCE_MISMATCH',
  'UNVERIFIED_EXTERNAL_RESOURCE',
  'VEHICLE_UNAVAILABLE_OR_INCONSISTENT',
  'MEMBERSHIP_INACTIVE_OR_MISSING',
  'OWNERSHIP_MISMATCH',
  'OWNER_PERMISSION_FORBIDDEN',
  'BLE_OWNER_GRANT_REQUIRED',
  'PERMISSION_NOT_GRANTED',
]);
export type ModulePermissionDenialReason = z.infer<typeof modulePermissionDenialReasonSchema>;

export const internalModulePermissionEvaluationResponseSchema = z.discriminatedUnion('allowed', [
  z.strictObject({
    allowed: z.literal(true),
    membershipId: objectIdSchema,
  }),
  z.strictObject({
    allowed: z.literal(false),
    reason: modulePermissionDenialReasonSchema,
  }),
]);
export type InternalModulePermissionEvaluationResponse = z.infer<
  typeof internalModulePermissionEvaluationResponseSchema
>;

/** Descriptor issued by Automation and checked by Vehicle before trusting a MODULE binding. */
export const automationModuleDescriptorSchema = z.strictObject({
  moduleId: objectIdSchema,
  vehicleId: objectIdSchema,
  deviceId: objectIdSchema,
  kind: moduleKindSchema,
  capabilityKey: moduleCapabilityKeySchema,
  status: moduleStatusSchema,
});
export type AutomationModuleDescriptor = z.infer<typeof automationModuleDescriptorSchema>;

/** Internal Automation -> Vehicle batched MODULE authorization request. */
export const internalModulePermissionBatchEvaluationRequestSchema = z
  .strictObject({
    vehicleId: objectIdSchema,
    userId: objectIdSchema,
    permission: z.enum(['module:read', 'module:configure']),
    channel: z.literal('ONLINE'),
    modules: z
      .array(
        z.strictObject({
          moduleId: objectIdSchema,
          isActive: z.boolean(),
          moduleDescriptor: automationModuleDescriptorSchema,
        }),
      )
      .min(1)
      .max(MODULE_LIST_LIMIT_MAX),
  })
  .superRefine((request, context) => {
    const moduleIds = new Set<string>();
    for (const [index, module] of request.modules.entries()) {
      if (moduleIds.has(module.moduleId)) {
        context.addIssue({
          code: 'custom',
          path: ['modules', index, 'moduleId'],
          message: 'moduleId values must be unique',
        });
      }
      moduleIds.add(module.moduleId);
      if (module.moduleDescriptor.moduleId !== module.moduleId) {
        context.addIssue({
          code: 'custom',
          path: ['modules', index, 'moduleDescriptor', 'moduleId'],
          message: 'moduleDescriptor.moduleId must match moduleId',
        });
      }
      if (module.moduleDescriptor.vehicleId !== request.vehicleId) {
        context.addIssue({
          code: 'custom',
          path: ['modules', index, 'moduleDescriptor', 'vehicleId'],
          message: 'moduleDescriptor.vehicleId must match vehicleId',
        });
      }
    }
  });
export type InternalModulePermissionBatchEvaluationRequest = z.infer<
  typeof internalModulePermissionBatchEvaluationRequestSchema
>;

export const internalModulePermissionBatchEvaluationResponseSchema = z.strictObject({
  results: z
    .array(
      z.strictObject({
        moduleId: objectIdSchema,
        decision: internalModulePermissionEvaluationResponseSchema,
      }),
    )
    .min(1),
});
export type InternalModulePermissionBatchEvaluationResponse = z.infer<
  typeof internalModulePermissionBatchEvaluationResponseSchema
>;

/** Signed Automation -> Vehicle envelope, including authoritative MODULE binding evidence. */
export const internalModulePermissionEvaluationEnvelopeSchema =
  internalModulePermissionEvaluationRequestSchema
    .safeExtend({
      moduleDescriptor: automationModuleDescriptorSchema.optional(),
    })
    .superRefine((envelope, context) => {
      const requiresDescriptor = envelope.resource.type === 'MODULE';
      if (requiresDescriptor !== (envelope.moduleDescriptor !== undefined)) {
        context.addIssue({
          code: 'custom',
          path: ['moduleDescriptor'],
          message: 'MODULE resources require a descriptor; VEHICLE resources forbid it',
        });
      }
    });
export type InternalModulePermissionEvaluationEnvelope = z.infer<
  typeof internalModulePermissionEvaluationEnvelopeSchema
>;

/**
 * Header shape for Automation -> Vehicle calls. Parsing does not replace cryptographic service
 * authentication; Vehicle must verify the signature, audience, freshness and replay protections.
 */
export const automationToVehicleInternalHeadersSchema = internalRequestHeadersV2Schema.extend({
  'x-service-name': z.literal('automation-service'),
  'x-service-audience': z.literal('vehicle-service'),
});
export type AutomationToVehicleInternalHeaders = z.infer<
  typeof automationToVehicleInternalHeadersSchema
>;

export const RULE_LIST_LIMIT_MAX = 100;
export const LOCAL_TIME_PATTERN = /^(?:[01]\d|2[0-3]):[0-5]\d$/;

/** Closed for TKT-020; new kinds require an explicit versioned catalog entry. */
export const ruleKindSchema = z.literal('SUNROOF_SCHEDULED_ACTION');
export type RuleKind = z.infer<typeof ruleKindSchema>;

export const sunroofScheduledActionV1SpecSchema = z.strictObject({
  trigger: z.strictObject({
    kind: z.literal('DAILY_TIME'),
    localTime: z.string().regex(LOCAL_TIME_PATTERN, 'localTime must use 24-hour HH:mm format'),
    timeZone: z
      .string()
      .max(64)
      .refine((value) => Intl.supportedValuesOf('timeZone').includes(value), {
        message: 'timeZone must be a canonical IANA time zone',
      }),
  }),
  action: z.strictObject({
    kind: z.literal('MODULE_ACTION'),
    action: z.literal('CLOSE'),
  }),
});
export type SunroofScheduledActionV1Spec = z.infer<typeof sunroofScheduledActionV1SpecSchema>;

export const automationRuleDefinitionSchema = z.strictObject({
  kind: ruleKindSchema,
  schemaVersion: z.literal(1),
  spec: sunroofScheduledActionV1SpecSchema,
});
export type AutomationRuleDefinition = z.infer<typeof automationRuleDefinitionSchema>;

export const automationRuleStatusSchema = z.enum(['DRAFT', 'ENABLED', 'DISABLED', 'ARCHIVED']);
export type AutomationRuleStatus = z.infer<typeof automationRuleStatusSchema>;

/**
 * Administrative compatibility only. None of these values promise scheduling, delivery or a
 * physical actuator result.
 */
export const effectiveEligibilityStatusSchema = z.enum([
  'COMPATIBLE_BUT_UNSUPPORTED',
  'MODULE_INCOMPATIBLE',
  'CAPABILITY_UNVERIFIED',
  'CAPABILITY_EXPIRED',
  'CAPABILITY_INVALIDATED',
  'CAPABILITY_WITHDRAWN',
  'MODULE_RETIRED',
  'MODULE_ADMINISTRATIVELY_DISABLED',
  'DEVICE_NOT_OPERATIONAL',
  'CREDENTIAL_UNUSABLE',
  'PROTOCOL_INCOMPATIBLE',
  'CAPABILITY_VERSION_INCOMPATIBLE',
  'ACTION_UNSUPPORTED',
  'UPSTREAM_UNAVAILABLE',
]);
export type EffectiveEligibilityStatus = z.infer<typeof effectiveEligibilityStatusSchema>;

export const automationRuleEffectiveEligibilitySchema = z.strictObject({
  status: effectiveEligibilityStatusSchema,
  reason: z.string().trim().min(1).max(256).nullable(),
  evaluatedAt: dateTimeSchema,
});
export type AutomationRuleEffectiveEligibility = z.infer<
  typeof automationRuleEffectiveEligibilitySchema
>;

export const automationRuleExecutionSupportSchema = z.enum(['UNSUPPORTED', 'SUPPORTED']);
export type AutomationRuleExecutionSupport = z.infer<typeof automationRuleExecutionSupportSchema>;

export const automationRuleArchiveReasonSchema = z.enum([
  'ADMINISTRATIVE',
  'SUPERSEDED',
  'MODULE_RETIRED',
]);

export const automationRuleSchema = z
  .strictObject({
    ruleId: objectIdSchema,
    ruleFamilyId: objectIdSchema,
    vehicleId: objectIdSchema,
    moduleId: objectIdSchema,
    definitionVersion: positiveSafeIntegerSchema,
    definition: automationRuleDefinitionSchema,
    definitionHash: z
      .string()
      .regex(/^sha256:[a-f0-9]{64}$/, 'Invalid domain-separated SHA-256 digest'),
    supersedesRuleId: objectIdSchema.nullable(),
    administrativeStatus: automationRuleStatusSchema,
    revision: nonNegativeSafeIntegerSchema,
    effectiveEligibility: automationRuleEffectiveEligibilitySchema,
    executionSupport: automationRuleExecutionSupportSchema,
    createdAt: dateTimeSchema,
    updatedAt: dateTimeSchema,
    archivedAt: dateTimeSchema.nullable(),
    archiveReason: automationRuleArchiveReasonSchema.nullable(),
  })
  .superRefine((rule, context) => {
    const archived = rule.administrativeStatus === 'ARCHIVED';
    if (archived !== (rule.archivedAt !== null && rule.archiveReason !== null)) {
      context.addIssue({
        code: 'custom',
        path: ['archivedAt'],
        message: 'Archive metadata must be present exactly when the rule is ARCHIVED',
      });
    }
  });
export type AutomationRule = z.infer<typeof automationRuleSchema>;

export const automationRuleParamsSchema = z.strictObject({
  vehicleId: objectIdSchema,
  moduleId: objectIdSchema,
  ruleId: objectIdSchema,
});
export type AutomationRuleParams = z.infer<typeof automationRuleParamsSchema>;

export const automationRuleHistoryParamsSchema = z.strictObject({
  vehicleId: objectIdSchema,
  moduleId: objectIdSchema,
  ruleFamilyId: objectIdSchema,
});
export type AutomationRuleHistoryParams = z.infer<typeof automationRuleHistoryParamsSchema>;

export const automationRuleCreateRequestSchema = z.strictObject({
  definition: automationRuleDefinitionSchema,
});
export type AutomationRuleCreateRequest = z.infer<typeof automationRuleCreateRequestSchema>;

export const internalAutomationRuleCreateRequestSchema = automationRuleCreateRequestSchema.extend({
  userId: objectIdSchema,
});
export type InternalAutomationRuleCreateRequest = z.infer<
  typeof internalAutomationRuleCreateRequestSchema
>;

export const automationRuleSupersedeRequestSchema = z.strictObject({
  expectedRevision: nonNegativeSafeIntegerSchema,
  definition: automationRuleDefinitionSchema,
});
export type AutomationRuleSupersedeRequest = z.infer<typeof automationRuleSupersedeRequestSchema>;

export const internalAutomationRuleSupersedeRequestSchema =
  automationRuleSupersedeRequestSchema.extend({
    userId: objectIdSchema,
  });
export type InternalAutomationRuleSupersedeRequest = z.infer<
  typeof internalAutomationRuleSupersedeRequestSchema
>;

export const automationRuleStatusTransitionRequestSchema = z.strictObject({
  expectedRevision: nonNegativeSafeIntegerSchema,
});
export const automationRuleEnableRequestSchema = automationRuleStatusTransitionRequestSchema;
export const automationRuleDisableRequestSchema = automationRuleStatusTransitionRequestSchema;
export const automationRuleArchiveRequestSchema = automationRuleStatusTransitionRequestSchema;
export type AutomationRuleEnableRequest = z.infer<typeof automationRuleEnableRequestSchema>;
export type AutomationRuleDisableRequest = z.infer<typeof automationRuleDisableRequestSchema>;
export type AutomationRuleArchiveRequest = z.infer<typeof automationRuleArchiveRequestSchema>;

export const internalAutomationRuleEnableRequestSchema = automationRuleEnableRequestSchema.extend({
  userId: objectIdSchema,
});
export const internalAutomationRuleDisableRequestSchema = automationRuleDisableRequestSchema.extend(
  { userId: objectIdSchema },
);
export const internalAutomationRuleArchiveRequestSchema = automationRuleArchiveRequestSchema.extend(
  { userId: objectIdSchema },
);

export const automationRuleListCursorSchema = moduleListCursorSchema;
export const automationRuleListQuerySchema = z.strictObject({
  cursor: automationRuleListCursorSchema.optional(),
  limit: z.coerce.number().int().min(1).max(RULE_LIST_LIMIT_MAX).default(20),
  status: automationRuleStatusSchema.optional(),
  includeArchived: z.enum(['true', 'false']).optional().default('false'),
});
export type AutomationRuleListQuery = z.infer<typeof automationRuleListQuerySchema>;

export const internalAutomationRuleListQuerySchema = automationRuleListQuerySchema.extend({
  userId: objectIdSchema,
});
export type InternalAutomationRuleListQuery = z.infer<typeof internalAutomationRuleListQuerySchema>;

export const automationRuleListResponseSchema = z.strictObject({
  rules: z.array(automationRuleSchema).max(RULE_LIST_LIMIT_MAX),
  nextCursor: automationRuleListCursorSchema.nullable(),
});
export type AutomationRuleListResponse = z.infer<typeof automationRuleListResponseSchema>;

export const automationRuleHistoryQuerySchema = z.strictObject({
  cursor: automationRuleListCursorSchema.optional(),
  limit: z.coerce.number().int().min(1).max(RULE_LIST_LIMIT_MAX).default(20),
});
export type AutomationRuleHistoryQuery = z.infer<typeof automationRuleHistoryQuerySchema>;

export const internalAutomationRuleHistoryQuerySchema = automationRuleHistoryQuerySchema.extend({
  userId: objectIdSchema,
});

/**
 * Reported operational state (TKT-018 model + TKT-021 protocol). It is the *last accepted
 * declaration* signed by the module's device; it never says the physical state is currently
 * confirmed. Freshness and current validity are derived at read time and live in separate objects
 * (`reportedStateFreshnessSchema`, `reportedStateValidityContextSchema`).
 */
export const reportedStateEmitterSchema = z.strictObject({
  type: z.literal('DEVICE'),
  deviceId: objectIdSchema,
  /** Credential that signed the report, as verified when the report was accepted. */
  credentialId: objectIdSchema,
  credentialFingerprint: deviceFingerprintSchema,
});
export type ReportedStateEmitter = z.infer<typeof reportedStateEmitterSchema>;

/** The phone is a relay only; the relaying user is internal and never part of the projection. */
export const reportedStateTransportSchema = z.strictObject({
  channel: deviceStateReportTransportChannelSchema,
});
export type ReportedStateTransport = z.infer<typeof reportedStateTransportSchema>;

export const reportedStateSchema = z
  .strictObject({
    moduleId: objectIdSchema,
    vehicleId: objectIdSchema,
    deviceId: objectIdSchema,
    schemaKind: deviceStateReportSchemaKindSchema,
    schemaVersion: positiveSafeIntegerSchema,
    quality: deviceStateReportQualitySchema,
    value: deviceStateReportValueSchema.nullable(),
    observationSource: deviceStateReportObservationSourceSchema,
    observedAt: deviceStateReportInstantSchema.nullable(),
    observationTimeTrust: deviceStateReportObservationTimeTrustSchema,
    receivedAt: dateTimeSchema,
    emitter: reportedStateEmitterSchema,
    transport: reportedStateTransportSchema,
    reportId: deviceStateReportOpaqueIdSchema,
    /** Opaque boot identifier: compared only for equality, never ordered. */
    bootId: deviceStateReportOpaqueIdSchema,
    bootCounter: positiveSafeIntegerSchema,
    sequence: nonNegativeSafeIntegerSchema,
    commandId: deviceStateReportCommandIdSchema.nullable(),
    appliedConfigurationVersion: positiveSafeIntegerSchema.nullable(),
    revision: nonNegativeSafeIntegerSchema,
  })
  .superRefine((state, context) => {
    addDeviceStateReportObservationIssues(state, context);
    if (state.emitter.deviceId !== state.deviceId) {
      context.addIssue({
        code: 'custom',
        path: ['emitter', 'deviceId'],
        message: 'The emitter must be the module device',
      });
    }
  });
export type ReportedState = z.infer<typeof reportedStateSchema>;

/** Public submission (`POST /api/vehicles/:vehicleId/modules/:moduleId/reported-state`). */
export const reportedStateSubmitRequestSchema = z.strictObject({
  /** Signed fields plus Ed25519 signature; `userId` is never part of it. */
  envelope: deviceStateReportEnvelopeSchema,
  /** Unsigned: describes how the phone relayed the report, not who observed it. */
  transport: reportedStateTransportSchema,
});
export type ReportedStateSubmitRequest = z.infer<typeof reportedStateSubmitRequestSchema>;

/** Gateway -> Automation submission; `userId` is derived from the verified authentication context. */
export const internalReportedStateSubmitRequestSchema = reportedStateSubmitRequestSchema.extend({
  userId: objectIdSchema,
});
export type InternalReportedStateSubmitRequest = z.infer<
  typeof internalReportedStateSubmitRequestSchema
>;

/**
 * `ACCEPTED`: stored as the new last state of the module. `REPLAY`: the same `reportId` with the
 * same signed content was already recorded; nothing is written. `NO_CHANGE`: valid, newer for the
 * module and re-declaring the stored observation; its identity and position are recorded but the
 * projection is untouched. `STALE_REPORT`: authenticated but older than the device's current boot
 * or than the module's position in the current boot; its identity is recorded and the projection
 * is never replaced.
 */
export const REPORTED_STATE_SUBMIT_OUTCOMES = [
  'ACCEPTED',
  'REPLAY',
  'NO_CHANGE',
  'STALE_REPORT',
] as const;
export const reportedStateSubmitOutcomeSchema = z.enum(REPORTED_STATE_SUBMIT_OUTCOMES);
export type ReportedStateSubmitOutcome = z.infer<typeof reportedStateSubmitOutcomeSchema>;

export const reportedStateSubmitResponseSchema = z
  .strictObject({
    outcome: reportedStateSubmitOutcomeSchema,
    reportId: deviceStateReportOpaqueIdSchema,
    /**
     * Current stored state of the module after evaluating the report, whatever the outcome. It is
     * `null` only when the module has no projection yet and the report was `STALE_REPORT` (older
     * than a boot already recorded for the device) or a `REPLAY` of such a report.
     */
    reportedState: reportedStateSchema.nullable(),
  })
  .superRefine((response, context) => {
    if (
      response.reportedState === null &&
      response.outcome !== 'STALE_REPORT' &&
      response.outcome !== 'REPLAY'
    ) {
      context.addIssue({
        code: 'custom',
        path: ['reportedState'],
        message: 'Only STALE_REPORT and REPLAY may carry no stored state',
      });
      return;
    }
    if (
      response.outcome === 'ACCEPTED' &&
      response.reportedState !== null &&
      response.reportedState.reportId !== response.reportId
    ) {
      context.addIssue({
        code: 'custom',
        path: ['reportedState', 'reportId'],
        message: 'An ACCEPTED report must be the stored state',
      });
    }
  });
export type ReportedStateSubmitResponse = z.infer<typeof reportedStateSubmitResponseSchema>;

export const reportedStateParamsSchema = moduleParamsSchema;
export type ReportedStateParams = z.infer<typeof reportedStateParamsSchema>;

export const reportedStateReadQuerySchema = z.strictObject({});
export type ReportedStateReadQuery = z.infer<typeof reportedStateReadQuerySchema>;

export const internalReportedStateReadQuerySchema = z.strictObject({ userId: objectIdSchema });
export type InternalReportedStateReadQuery = z.infer<typeof internalReportedStateReadQuerySchema>;

/**
 * Freshness derived at read time and never persisted. `FRESH`/`STALE` require a trusted,
 * plausible `observedAt`; it is never inferred from `receivedAt`. Only a fresh `MEASURED`
 * observation confirms the physical state.
 */
export const reportedStateFreshnessSchema = z
  .strictObject({
    evaluatedAt: dateTimeSchema,
    receptionAgeMs: nonNegativeSafeIntegerSchema.nullable(),
    observationAgeMs: nonNegativeSafeIntegerSchema.nullable(),
    observationTimeTrust: deviceStateReportObservationTimeTrustSchema,
    temporalFreshness: z.enum(['FRESH', 'STALE', 'UNKNOWN']),
    quality: deviceStateReportQualitySchema,
    confirmsPhysicalState: z.boolean(),
  })
  .superRefine((freshness, context) => {
    const temporal = freshness.temporalFreshness;
    if (temporal === 'UNKNOWN') {
      if (freshness.observationAgeMs !== null || freshness.confirmsPhysicalState) {
        context.addIssue({
          code: 'custom',
          path: ['temporalFreshness'],
          message: 'UNKNOWN freshness has no observation age and confirms nothing',
        });
      }
    } else if (
      freshness.observationAgeMs === null ||
      freshness.observationTimeTrust !== 'TRUSTED'
    ) {
      context.addIssue({
        code: 'custom',
        path: ['temporalFreshness'],
        message: 'FRESH and STALE require a trusted observation time and age',
      });
    }
    if (
      freshness.confirmsPhysicalState !== (freshness.quality === 'MEASURED' && temporal === 'FRESH')
    ) {
      context.addIssue({
        code: 'custom',
        path: ['confirmsPhysicalState'],
        message: 'Only a fresh MEASURED observation confirms the physical state',
      });
    }
  });
export type ReportedStateFreshness = z.infer<typeof reportedStateFreshnessSchema>;

/**
 * Evidence evaluated *now*, deliberately separate from the evidence verified when the report was
 * accepted (`reportedState.emitter`). `UNVERIFIABLE` means upstream services could not be
 * consulted; no current evidence is then asserted. A stored report never becomes valid again
 * because the evidence of another credential is current.
 */
export const REPORTED_STATE_VALIDITY_VALUES = [
  'VALID',
  'EVIDENCE_NOT_CURRENT',
  'UNVERIFIABLE',
] as const;
export const reportedStateValidityContextSchema = z
  .strictObject({
    evaluatedAt: dateTimeSchema,
    upstreamStatus: z.enum(['AVAILABLE', 'UNAVAILABLE']),
    moduleStatus: moduleStatusSchema,
    effectiveAvailability: moduleEffectiveAvailabilitySchema,
    deviceStatus: deviceStatusSchema.nullable(),
    credentialStatus: deviceCredentialEffectiveStatusSchema.nullable(),
    /** Whether the credential that signed the stored report is still the device's current one. */
    emitterCredentialCurrent: z.boolean().nullable(),
    capabilityEvidenceStatus: deviceCapabilityEvidenceStatusSchema.nullable(),
    validity: z.enum(REPORTED_STATE_VALIDITY_VALUES),
  })
  .superRefine((value, context) => {
    const unavailable = value.upstreamStatus === 'UNAVAILABLE';
    const currentEvidence = [
      value.deviceStatus,
      value.credentialStatus,
      value.emitterCredentialCurrent,
      value.capabilityEvidenceStatus,
    ];
    if (
      unavailable &&
      (currentEvidence.some((item) => item !== null) || value.validity !== 'UNVERIFIABLE')
    ) {
      context.addIssue({
        code: 'custom',
        path: ['upstreamStatus'],
        message: 'Unavailable upstream services assert no current evidence and are UNVERIFIABLE',
      });
    }
    if (!unavailable && currentEvidence.some((item) => item === null)) {
      context.addIssue({
        code: 'custom',
        path: ['upstreamStatus'],
        message: 'Available upstream services must provide the full current evidence',
      });
    }
    if (!unavailable && value.validity === 'UNVERIFIABLE') {
      context.addIssue({
        code: 'custom',
        path: ['validity'],
        message: 'UNVERIFIABLE is reserved for unavailable upstream services',
      });
    }
    if (
      value.validity === 'VALID' &&
      (value.deviceStatus !== 'ACTIVE' ||
        value.credentialStatus !== 'ACTIVE' ||
        value.emitterCredentialCurrent !== true ||
        value.capabilityEvidenceStatus !== 'VERIFIED')
    ) {
      context.addIssue({
        code: 'custom',
        path: ['validity'],
        message:
          'VALID requires current ACTIVE device and credential, the emitter credential and VERIFIED capabilities',
      });
    }
  });
export type ReportedStateValidityContext = z.infer<typeof reportedStateValidityContextSchema>;

/** GET response: projection + derived freshness + current validity context, kept separate. */
export const reportedStateReadResponseSchema = z
  .strictObject({
    moduleId: objectIdSchema,
    vehicleId: objectIdSchema,
    /** `null` when the module has never accepted a report; nothing is inferred in that case. */
    reportedState: reportedStateSchema.nullable(),
    freshness: reportedStateFreshnessSchema.nullable(),
    validity: reportedStateValidityContextSchema,
  })
  .superRefine((response, context) => {
    const state = response.reportedState;
    if ((state === null) !== (response.freshness === null)) {
      context.addIssue({
        code: 'custom',
        path: ['freshness'],
        message: 'Freshness must be present exactly when a reported state exists',
      });
    }
    if (state === null) return;
    if (state.moduleId !== response.moduleId || state.vehicleId !== response.vehicleId) {
      context.addIssue({
        code: 'custom',
        path: ['reportedState'],
        message: 'The reported state must belong to the requested module and vehicle',
      });
    }
    const freshness = response.freshness;
    if (
      freshness !== null &&
      (freshness.quality !== state.quality ||
        freshness.observationTimeTrust !== state.observationTimeTrust)
    ) {
      context.addIssue({
        code: 'custom',
        path: ['freshness'],
        message: 'Freshness must describe the returned reported state',
      });
    }
  });
export type ReportedStateReadResponse = z.infer<typeof reportedStateReadResponseSchema>;
