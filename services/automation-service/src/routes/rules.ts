import type { FastifyPluginAsync, FastifyReply, FastifyRequest } from 'fastify';
import { Types } from 'mongoose';
import {
  automationRuleHistoryParamsSchema,
  automationRuleListResponseSchema,
  automationRuleParamsSchema,
  automationRuleSchema,
  internalAutomationRuleArchiveRequestSchema,
  internalAutomationRuleCreateRequestSchema,
  internalAutomationRuleDisableRequestSchema,
  internalAutomationRuleEnableRequestSchema,
  internalAutomationRuleHistoryQuerySchema,
  internalAutomationRuleListQuerySchema,
  internalAutomationRuleSupersedeRequestSchema,
  moduleParamsSchema,
  type AutomationModuleDescriptor,
  type AutomationRule,
  type DeviceCapabilitiesRecord,
  type EffectiveEligibilityStatus,
  type InternalModulePermissionEvaluationRequest,
} from '@pichu/contracts';
import { getInternalPrincipal } from '@pichu/internal-auth-adapters/fastify';
import { guardedAutomationRead } from '../database/transaction.js';
import { AutomationRuleModel } from '../models/automation-rule.model.js';
import { VehicleModuleModel } from '../models/vehicle-module.model.js';
import type { AutomationInternalClientConfig } from '../security/internal-v2.js';
import {
  automationRequestHash,
  executeIdempotentAutomationMutation,
} from '../services/automation-idempotency.service.js';
import {
  createAutomationDeviceClient,
  DeviceClientUnavailableError,
  type AutomationDeviceClient,
} from '../services/device-client.service.js';
import { AutomationServiceError } from '../services/automation-errors.js';
import {
  archiveAutomationRule,
  createDraftAutomationRule,
  disableAutomationRule,
  supersedeAutomationRule,
  type AutomationRuleRecord,
} from '../services/automation-rule.service.js';
import {
  createAutomationVehicleClient,
  VehicleClientUnavailableError,
  type AutomationVehicleClient,
} from '../services/vehicle-client.service.js';

export interface RuleRoutesOptions {
  clientConfig: AutomationInternalClientConfig;
  vehicleServiceUrl: string;
  deviceServiceUrl: string;
  vehicleClientFactory?: (request: FastifyRequest) => AutomationVehicleClient;
  deviceClientFactory?: (request: FastifyRequest) => AutomationDeviceClient;
}

type ModuleRecord = NonNullable<Awaited<ReturnType<typeof loadModule>>>;
type RuleRecord = AutomationRuleRecord;
type Eligibility = AutomationRule['effectiveEligibility'];

function httpStatus(error: unknown): number {
  if (
    error instanceof VehicleClientUnavailableError ||
    error instanceof DeviceClientUnavailableError
  ) {
    return error.timeout ? 504 : 503;
  }
  if (!(error instanceof AutomationServiceError)) return 503;
  if (error.code === 'FORBIDDEN') return 403;
  if (['MODULE_NOT_FOUND', 'RULE_NOT_FOUND', 'NOT_FOUND'].includes(error.code)) return 404;
  if (['DATABASE_UNAVAILABLE', 'UPSTREAM_UNAVAILABLE'].includes(error.code)) return 503;
  if (
    [
      'REVISION_CONFLICT',
      'RULE_ARCHIVED',
      'RULE_ALREADY_SUPERSEDED',
      'DUPLICATE_RULE_DEFINITION',
      'IDEMPOTENCY_CONFLICT',
      'IDEMPOTENCY_KEY_REUSED',
    ].includes(error.code)
  ) {
    return 409;
  }
  if (error.code === 'EXECUTION_UNAVAILABLE') return 422;
  return 400;
}

function sendError(reply: FastifyReply, error: unknown) {
  const status = httpStatus(error);
  if (
    error instanceof VehicleClientUnavailableError ||
    error instanceof DeviceClientUnavailableError
  ) {
    return reply.code(status).send({ error: 'UPSTREAM_UNAVAILABLE' });
  }
  if (error instanceof AutomationServiceError) {
    return reply.code(status).send({ error: error.code, message: error.message });
  }
  return reply.code(503).send({ error: 'SERVICE_UNAVAILABLE' });
}

async function loadModule(vehicleId: string, moduleId: string) {
  const module = await guardedAutomationRead(() =>
    VehicleModuleModel.findOne({ _id: moduleId, vehicleId }).lean(),
  );
  if (!module) throw new AutomationServiceError('MODULE_NOT_FOUND', 'Module not found');
  return module;
}

async function loadRule(vehicleId: string, moduleId: string, ruleId: string) {
  const rule = await guardedAutomationRead(() =>
    AutomationRuleModel.findOne({ _id: ruleId, vehicleId, moduleId }).lean(),
  );
  if (!rule) throw new AutomationServiceError('RULE_NOT_FOUND', 'Rule not found');
  return rule as RuleRecord;
}

function descriptor(module: ModuleRecord): AutomationModuleDescriptor {
  return {
    moduleId: String(module._id),
    vehicleId: String(module.vehicleId),
    deviceId: String(module.deviceId),
    kind: module.kind,
    capabilityKey: module.capabilityKey,
    status: module.status,
  };
}

function permission(
  vehicleId: string,
  userId: string,
  name: 'module:read' | 'module:configure' | 'vehicle:manage',
  module: ModuleRecord,
): InternalModulePermissionEvaluationRequest {
  return {
    vehicleId,
    userId,
    permission: name,
    channel: 'ONLINE',
    resource:
      name === 'vehicle:manage'
        ? { type: 'VEHICLE' }
        : { type: 'MODULE', moduleId: String(module._id), isActive: module.status !== 'RETIRED' },
  };
}

async function authorize(
  client: AutomationVehicleClient,
  input: InternalModulePermissionEvaluationRequest,
  module: ModuleRecord,
): Promise<void> {
  const decision = await client.evaluateModulePermission(
    input,
    input.resource.type === 'MODULE' ? descriptor(module) : undefined,
  );
  if (decision.allowed) return;
  if (decision.reason === 'VEHICLE_UNAVAILABLE_OR_INCONSISTENT') {
    throw new AutomationServiceError('NOT_FOUND', 'Vehicle not found');
  }
  throw new AutomationServiceError('FORBIDDEN', 'Permission denied');
}

function eligibility(
  module: ModuleRecord,
  live: DeviceCapabilitiesRecord | null | Error,
  now = new Date(),
): Eligibility {
  const result = (status: EffectiveEligibilityStatus, reason: string): Eligibility => ({
    status,
    reason,
    evaluatedAt: now.toISOString(),
  });
  if (module.status === 'RETIRED') return result('MODULE_RETIRED', 'Module is retired');
  if (module.status === 'DISABLED') {
    return result('MODULE_ADMINISTRATIVELY_DISABLED', 'Module is administratively disabled');
  }
  if (module.kind !== 'SUNROOF')
    return result('MODULE_INCOMPATIBLE', 'Module kind is incompatible');
  if (live instanceof Error)
    return result('UPSTREAM_UNAVAILABLE', 'Capability authority unavailable');
  if (!live || live.evidence.status === 'UNATTESTED') {
    return result('CAPABILITY_UNVERIFIED', 'Capability evidence is not verified');
  }
  if (live.evidence.status === 'EXPIRED') {
    return result('CAPABILITY_EXPIRED', 'Capability evidence has expired');
  }
  if (live.evidence.status === 'INVALIDATED') {
    return result('CAPABILITY_INVALIDATED', 'Capability evidence was invalidated');
  }
  if (live.evidence.status !== 'VERIFIED' || !live.evidence.manifest) {
    return result('CAPABILITY_UNVERIFIED', 'Capability evidence is not currently verified');
  }
  if (!live.deviceOperational) return result('DEVICE_NOT_OPERATIONAL', 'Device is not operational');
  if (!live.credential.usable)
    return result('CREDENTIAL_UNUSABLE', 'Device credential is unusable');
  if (live.evidence.manifest.protocolVersion !== 1) {
    return result('PROTOCOL_INCOMPATIBLE', 'Device protocol version is incompatible');
  }
  const capability = live.evidence.manifest.capabilities.find(
    (candidate) => candidate.capabilityKey === module.capabilityKey && candidate.kind === 'SUNROOF',
  );
  if (!capability) return result('CAPABILITY_WITHDRAWN', 'SUNROOF capability is not declared');
  if (capability.capabilityVersion !== 1) {
    return result('CAPABILITY_VERSION_INCOMPATIBLE', 'Capability version is incompatible');
  }
  if (!capability.supportedActions.includes('CLOSE')) {
    return result('ACTION_UNSUPPORTED', 'CLOSE is not declared by the device');
  }
  return result(
    'COMPATIBLE_BUT_UNSUPPORTED',
    'Definition is compatible, but physical execution is not implemented',
  );
}

function requireCompatible(value: Eligibility): void {
  if (value.status === 'COMPATIBLE_BUT_UNSUPPORTED') return;
  const code =
    value.status === 'MODULE_RETIRED'
      ? 'MODULE_RETIRED'
      : value.status === 'CAPABILITY_UNVERIFIED' ||
          value.status === 'CAPABILITY_EXPIRED' ||
          value.status === 'CAPABILITY_INVALIDATED' ||
          value.status === 'CAPABILITY_WITHDRAWN'
        ? 'CAPABILITY_NOT_VERIFIED'
        : value.status === 'ACTION_UNSUPPORTED'
          ? 'CAPABILITY_ACTIONS_MISSING'
          : value.status === 'UPSTREAM_UNAVAILABLE'
            ? 'UPSTREAM_UNAVAILABLE'
            : 'CAPABILITY_INCOMPATIBLE';
  throw new AutomationServiceError(code, value.reason ?? 'Rule is incompatible');
}

function response(rule: RuleRecord, effectiveEligibility: Eligibility): AutomationRule {
  return automationRuleSchema.parse({
    ruleId: String(rule._id),
    ruleFamilyId: String(rule.ruleFamilyId),
    vehicleId: String(rule.vehicleId),
    moduleId: String(rule.moduleId),
    definitionVersion: rule.definitionVersion,
    definition: rule.definition,
    definitionHash: rule.definitionHash,
    supersedesRuleId: rule.supersedesRuleId ? String(rule.supersedesRuleId) : null,
    administrativeStatus: rule.status,
    revision: rule.revision,
    effectiveEligibility,
    executionSupport: 'UNSUPPORTED',
    createdAt: rule.createdAt.toISOString(),
    updatedAt: rule.updatedAt.toISOString(),
    archivedAt: rule.archivedAt?.toISOString() ?? null,
    archiveReason: rule.archiveReason ?? null,
  });
}

interface CursorValue {
  createdAt: string;
  id: string;
}

function decodeCursor(value: string | undefined): CursorValue | null {
  if (!value) return null;
  try {
    const parsed = JSON.parse(Buffer.from(value, 'base64url').toString('utf8')) as CursorValue;
    return Date.parse(parsed.createdAt) && Types.ObjectId.isValid(parsed.id) ? parsed : null;
  } catch {
    return null;
  }
}

function encodeCursor(rule: RuleRecord): string {
  return Buffer.from(
    JSON.stringify({ createdAt: rule.createdAt.toISOString(), id: String(rule._id) }),
  ).toString('base64url');
}

interface HistoryCursorValue {
  definitionVersion: number;
  id: string;
}

function decodeHistoryCursor(value: string | undefined): HistoryCursorValue | null {
  if (!value) return null;
  try {
    const parsed = JSON.parse(
      Buffer.from(value, 'base64url').toString('utf8'),
    ) as HistoryCursorValue;
    return Number.isSafeInteger(parsed.definitionVersion) &&
      parsed.definitionVersion > 0 &&
      Types.ObjectId.isValid(parsed.id)
      ? parsed
      : null;
  } catch {
    return null;
  }
}

function encodeHistoryCursor(rule: RuleRecord): string {
  return Buffer.from(
    JSON.stringify({ definitionVersion: rule.definitionVersion, id: String(rule._id) }),
  ).toString('base64url');
}

export const ruleRoutes: FastifyPluginAsync<RuleRoutesOptions> = async (scope, options) => {
  const clients = (request: FastifyRequest) => ({
    vehicle:
      options.vehicleClientFactory?.(request) ??
      createAutomationVehicleClient(request, options.clientConfig, options.vehicleServiceUrl),
    device:
      options.deviceClientFactory?.(request) ??
      createAutomationDeviceClient(request, options.clientConfig, options.deviceServiceUrl),
  });
  const base = '/vehicles/:vehicleId/modules/:moduleId/rules';

  scope.post(base, { config: { internalOperation: 'ruleCreate' } }, async (request, reply) => {
    const params = moduleParamsSchema.safeParse(request.params);
    const body = internalAutomationRuleCreateRequestSchema.safeParse(request.body);
    if (!params.success || !body.success)
      return reply.code(400).send({ error: 'VALIDATION_ERROR' });
    const { vehicle, device } = clients(request);
    try {
      const module = await loadModule(params.data.vehicleId, params.data.moduleId);
      await authorize(
        vehicle,
        permission(params.data.vehicleId, body.data.userId, 'module:configure', module),
        module,
      );
      const live = await device.getCapabilities(params.data.vehicleId, String(module.deviceId));
      const currentEligibility = eligibility(module, live);
      requireCompatible(currentEligibility);
      const outcome = await executeIdempotentAutomationMutation({
        principal: getInternalPrincipal(request),
        actorUserId: body.data.userId,
        operationId: 'ruleCreate',
        requestHash: automationRequestHash('ruleCreate', { ...params.data, ...body.data }),
        mutate: (session) =>
          createDraftAutomationRule(
            {
              ...params.data,
              definition: body.data.definition,
              actorUserId: body.data.userId,
            },
            session,
          ),
      });
      return reply
        .code(outcome.replayed ? 200 : 201)
        .send(response(outcome.receipt, currentEligibility));
    } catch (error) {
      return sendError(reply, error);
    }
  });

  scope.get(base, { config: { internalOperation: 'ruleList' } }, async (request, reply) => {
    const params = moduleParamsSchema.safeParse(request.params);
    const query = internalAutomationRuleListQuerySchema.safeParse(request.query);
    if (!params.success || !query.success)
      return reply.code(400).send({ error: 'VALIDATION_ERROR' });
    const { vehicle, device } = clients(request);
    try {
      const module = await loadModule(params.data.vehicleId, params.data.moduleId);
      await authorize(
        vehicle,
        permission(params.data.vehicleId, query.data.userId, 'module:read', module),
        module,
      );
      const cursor = decodeCursor(query.data.cursor);
      if (query.data.cursor && !cursor) return reply.code(400).send({ error: 'VALIDATION_ERROR' });
      const filter: Record<string, unknown> = {
        vehicleId: params.data.vehicleId,
        moduleId: params.data.moduleId,
        ...(query.data.includeArchived !== 'true' && !query.data.status
          ? { status: { $ne: 'ARCHIVED' } }
          : query.data.status
            ? { status: query.data.status }
            : {}),
      };
      if (cursor) {
        filter.$or = [
          { createdAt: { $lt: new Date(cursor.createdAt) } },
          { createdAt: new Date(cursor.createdAt), _id: { $lt: cursor.id } },
        ];
      }
      const rows = (await guardedAutomationRead(() =>
        AutomationRuleModel.find(filter)
          .sort({ createdAt: -1, _id: -1 })
          .limit(query.data.limit + 1)
          .lean(),
      )) as RuleRecord[];
      let live: DeviceCapabilitiesRecord | null | Error;
      try {
        live = await device.getCapabilities(params.data.vehicleId, String(module.deviceId));
      } catch (error) {
        live = error instanceof Error ? error : new Error('upstream');
      }
      const hasMore = rows.length > query.data.limit;
      const page = rows.slice(0, query.data.limit);
      return automationRuleListResponseSchema.parse({
        rules: page.map((rule) => response(rule, eligibility(module, live))),
        nextCursor: hasMore && page.length ? encodeCursor(page[page.length - 1]!) : null,
      });
    } catch (error) {
      return sendError(reply, error);
    }
  });

  scope.get(
    `${base}/families/:ruleFamilyId/history`,
    { config: { internalOperation: 'ruleHistory' } },
    async (request, reply) => {
      const params = automationRuleHistoryParamsSchema.safeParse(request.params);
      const query = internalAutomationRuleHistoryQuerySchema.safeParse(request.query);
      if (!params.success || !query.success)
        return reply.code(400).send({ error: 'VALIDATION_ERROR' });
      const { vehicle, device } = clients(request);
      try {
        const module = await loadModule(params.data.vehicleId, params.data.moduleId);
        await authorize(
          vehicle,
          permission(params.data.vehicleId, query.data.userId, 'module:read', module),
          module,
        );
        const cursor = decodeHistoryCursor(query.data.cursor);
        if (query.data.cursor && !cursor) {
          return reply.code(400).send({ error: 'VALIDATION_ERROR' });
        }
        const familyFilter: Record<string, unknown> = {
          vehicleId: params.data.vehicleId,
          moduleId: params.data.moduleId,
          ruleFamilyId: params.data.ruleFamilyId,
        };
        if (cursor) {
          familyFilter.$or = [
            { definitionVersion: { $lt: cursor.definitionVersion } },
            { definitionVersion: cursor.definitionVersion, _id: { $lt: cursor.id } },
          ];
        }
        const rows = (await guardedAutomationRead(() =>
          AutomationRuleModel.find(familyFilter)
            .sort({ definitionVersion: -1, _id: -1 })
            .limit(query.data.limit + 1)
            .lean(),
        )) as RuleRecord[];
        let live: DeviceCapabilitiesRecord | null | Error;
        try {
          live = await device.getCapabilities(params.data.vehicleId, String(module.deviceId));
        } catch (error) {
          live = error instanceof Error ? error : new Error('upstream');
        }
        const hasMore = rows.length > query.data.limit;
        const page = rows.slice(0, query.data.limit);
        return automationRuleListResponseSchema.parse({
          rules: page.map((rule) => response(rule, eligibility(module, live))),
          nextCursor: hasMore && page.length ? encodeHistoryCursor(page[page.length - 1]!) : null,
        });
      } catch (error) {
        return sendError(reply, error);
      }
    },
  );

  scope.get(
    `${base}/:ruleId`,
    { config: { internalOperation: 'ruleGet' } },
    async (request, reply) => {
      const params = automationRuleParamsSchema.safeParse(request.params);
      const query = internalAutomationRuleHistoryQuerySchema
        .pick({ userId: true })
        .safeParse(request.query);
      if (!params.success || !query.success)
        return reply.code(400).send({ error: 'VALIDATION_ERROR' });
      const { vehicle, device } = clients(request);
      try {
        const module = await loadModule(params.data.vehicleId, params.data.moduleId);
        await authorize(
          vehicle,
          permission(params.data.vehicleId, query.data.userId, 'module:read', module),
          module,
        );
        const rule = await loadRule(
          params.data.vehicleId,
          params.data.moduleId,
          params.data.ruleId,
        );
        let live: DeviceCapabilitiesRecord | null | Error;
        try {
          live = await device.getCapabilities(params.data.vehicleId, String(module.deviceId));
        } catch (error) {
          live = error instanceof Error ? error : new Error('upstream');
        }
        return response(rule, eligibility(module, live));
      } catch (error) {
        return sendError(reply, error);
      }
    },
  );

  scope.post(
    `${base}/:ruleId/supersede`,
    { config: { internalOperation: 'ruleSupersede' } },
    async (request, reply) => {
      const params = automationRuleParamsSchema.safeParse(request.params);
      const body = internalAutomationRuleSupersedeRequestSchema.safeParse(request.body);
      if (!params.success || !body.success)
        return reply.code(400).send({ error: 'VALIDATION_ERROR' });
      const { vehicle, device } = clients(request);
      try {
        const module = await loadModule(params.data.vehicleId, params.data.moduleId);
        const current = await loadRule(
          params.data.vehicleId,
          params.data.moduleId,
          params.data.ruleId,
        );
        await authorize(
          vehicle,
          permission(
            params.data.vehicleId,
            body.data.userId,
            current.status === 'ENABLED' ? 'vehicle:manage' : 'module:configure',
            module,
          ),
          module,
        );
        const live = await device.getCapabilities(params.data.vehicleId, String(module.deviceId));
        const currentEligibility = eligibility(module, live);
        requireCompatible(currentEligibility);
        const outcome = await executeIdempotentAutomationMutation({
          principal: getInternalPrincipal(request),
          actorUserId: body.data.userId,
          operationId: 'ruleSupersede',
          requestHash: automationRequestHash('ruleSupersede', { ...params.data, ...body.data }),
          mutate: (session) =>
            supersedeAutomationRule(
              {
                ruleId: params.data.ruleId,
                expectedRevision: body.data.expectedRevision,
                definition: body.data.definition,
                actorUserId: body.data.userId,
              },
              session,
            ),
        });
        const result =
          outcome.receipt.outcome === 'NO_CHANGE'
            ? outcome.receipt.predecessor
            : outcome.receipt.successor;
        return reply.code(outcome.replayed ? 200 : 201).send(response(result, currentEligibility));
      } catch (error) {
        return sendError(reply, error);
      }
    },
  );

  const statusMutation = (
    action: 'enable' | 'disable',
    bodySchema:
      | typeof internalAutomationRuleEnableRequestSchema
      | typeof internalAutomationRuleDisableRequestSchema,
  ) => {
    const operationId = action === 'enable' ? 'ruleEnable' : 'ruleDisable';
    scope.post(
      `${base}/:ruleId/${action}`,
      { config: { internalOperation: operationId } },
      async (request, reply) => {
        const params = automationRuleParamsSchema.safeParse(request.params);
        const body = bodySchema.safeParse(request.body);
        if (!params.success || !body.success)
          return reply.code(400).send({ error: 'VALIDATION_ERROR' });
        const { vehicle } = clients(request);
        try {
          const module = await loadModule(params.data.vehicleId, params.data.moduleId);
          await loadRule(params.data.vehicleId, params.data.moduleId, params.data.ruleId);
          await authorize(
            vehicle,
            permission(params.data.vehicleId, body.data.userId, 'vehicle:manage', module),
            module,
          );
          if (action === 'enable') {
            throw new AutomationServiceError(
              'EXECUTION_UNAVAILABLE',
              'Execution is unavailable for the production rule catalog',
            );
          }
          const outcome = await executeIdempotentAutomationMutation({
            principal: getInternalPrincipal(request),
            actorUserId: body.data.userId,
            operationId,
            requestHash: automationRequestHash(operationId, { ...params.data, ...body.data }),
            mutate: (session) =>
              disableAutomationRule(
                {
                  ruleId: params.data.ruleId,
                  expectedRevision: body.data.expectedRevision,
                },
                session,
              ),
          });
          return response(
            outcome.receipt,
            eligibility(module, new Error('Not queried for administrative mutation')),
          );
        } catch (error) {
          return sendError(reply, error);
        }
      },
    );
  };
  statusMutation('enable', internalAutomationRuleEnableRequestSchema);
  statusMutation('disable', internalAutomationRuleDisableRequestSchema);

  scope.delete(
    `${base}/:ruleId`,
    { config: { internalOperation: 'ruleArchive' } },
    async (request, reply) => {
      const params = automationRuleParamsSchema.safeParse(request.params);
      const body = internalAutomationRuleArchiveRequestSchema.safeParse(request.body);
      if (!params.success || !body.success)
        return reply.code(400).send({ error: 'VALIDATION_ERROR' });
      const { vehicle } = clients(request);
      try {
        const module = await loadModule(params.data.vehicleId, params.data.moduleId);
        await loadRule(params.data.vehicleId, params.data.moduleId, params.data.ruleId);
        await authorize(
          vehicle,
          permission(params.data.vehicleId, body.data.userId, 'vehicle:manage', module),
          module,
        );
        const outcome = await executeIdempotentAutomationMutation({
          principal: getInternalPrincipal(request),
          actorUserId: body.data.userId,
          operationId: 'ruleArchive',
          requestHash: automationRequestHash('ruleArchive', { ...params.data, ...body.data }),
          mutate: (session) =>
            archiveAutomationRule(
              {
                ruleId: params.data.ruleId,
                expectedRevision: body.data.expectedRevision,
                actorUserId: body.data.userId,
              },
              session,
            ),
        });
        return response(
          outcome.receipt,
          eligibility(module, new Error('Not queried for administrative mutation')),
        );
      } catch (error) {
        return sendError(reply, error);
      }
    },
  );
};
