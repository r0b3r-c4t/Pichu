import type { FastifyPluginAsync, FastifyReply, FastifyRequest } from 'fastify';
import { z } from 'zod';
import {
  internalModuleConfigurationCreateRequestSchema,
  internalModuleCreateRequestSchema,
  internalModuleDisableRequestSchema,
  internalModuleEnableRequestSchema,
  internalModuleListQuerySchema,
  internalModuleMetadataUpdateRequestSchema,
  internalModuleRetireRequestSchema,
  moduleConfigurationParamsSchema,
  moduleParamsSchema,
  vehicleModuleSchema,
  type AutomationModuleDescriptor,
  type InternalModulePermissionEvaluationRequest,
} from '@pichu/contracts';
import { getInternalPrincipal } from '@pichu/internal-auth-adapters/fastify';
import { PRODUCTION_CONFIGURATION_CATALOG } from '../domain/catalogs.js';
import { guardedAutomationRead } from '../database/transaction.js';
import { ModuleConfigurationModel } from '../models/module-configuration.model.js';
import { VehicleModuleModel } from '../models/vehicle-module.model.js';
import { appendModuleConfigurationVersion } from '../services/module-configuration.service.js';
import {
  createVehicleModule,
  disableVehicleModule,
  enableVehicleModule,
  retireVehicleModule,
  updateVehicleModuleMetadata,
} from '../services/vehicle-module.service.js';
import {
  automationRequestHash,
  executeIdempotentAutomationMutation,
} from '../services/automation-idempotency.service.js';
import {
  createAutomationDeviceClient,
  DeviceClientUnavailableError,
  type AutomationDeviceClient,
} from '../services/device-client.service.js';
import {
  findCompatibleCapability,
  hasRequiredSunroofActions,
  toVehicleModuleResponse,
} from '../services/module-http-mapping.service.js';
import {
  createAutomationVehicleClient,
  VehicleClientUnavailableError,
  type AutomationVehicleClient,
} from '../services/vehicle-client.service.js';
import { AutomationServiceError } from '../services/automation-errors.js';
import type { AutomationInternalClientConfig } from '../security/internal-v2.js';

export interface ModuleRoutesOptions {
  clientConfig: AutomationInternalClientConfig;
  vehicleServiceUrl: string;
  deviceServiceUrl: string;
  vehicleClientFactory?: (request: FastifyRequest) => AutomationVehicleClient;
  deviceClientFactory?: (request: FastifyRequest) => AutomationDeviceClient;
}

const userQuerySchema = z.strictObject({ userId: z.string().regex(/^[a-f0-9]{24}$/) });

export function automationHttpErrorStatus(error: unknown): number {
  if (
    error instanceof VehicleClientUnavailableError ||
    error instanceof DeviceClientUnavailableError
  ) {
    return error.timeout ? 504 : 503;
  }
  if (error instanceof AutomationServiceError) {
    return error.code === 'FORBIDDEN'
      ? 403
      : ['MODULE_NOT_FOUND', 'NOT_FOUND'].includes(error.code)
        ? 404
        : error.code === 'DATABASE_UNAVAILABLE' || error.code === 'UPSTREAM_UNAVAILABLE'
          ? 503
          : [
                'DUPLICATE_MODULE',
                'REVISION_CONFLICT',
                'MODULE_RETIRED',
                'IDEMPOTENCY_CONFLICT',
                'IDEMPOTENCY_KEY_REUSED',
              ].includes(error.code)
            ? 409
            : 400;
  }
  return 503;
}

function errorResponse(reply: FastifyReply, error: unknown) {
  const status = automationHttpErrorStatus(error);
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

async function authorize(
  client: AutomationVehicleClient,
  input: InternalModulePermissionEvaluationRequest,
  moduleDescriptor?: AutomationModuleDescriptor,
): Promise<void> {
  const result = await client.evaluateModulePermission(input, moduleDescriptor);
  if (result.allowed) return;
  if (result.reason === 'VEHICLE_UNAVAILABLE_OR_INCONSISTENT') {
    throw new AutomationServiceError('NOT_FOUND', 'Vehicle not found');
  }
  throw new AutomationServiceError('FORBIDDEN', 'Permission denied');
}

async function loadModule(vehicleId: string, moduleId: string) {
  const module = await guardedAutomationRead(() =>
    VehicleModuleModel.findOne({ _id: moduleId, vehicleId }).lean(),
  );
  if (!module) throw new AutomationServiceError('MODULE_NOT_FOUND', 'Module not found');
  return module;
}

function permission(
  vehicleId: string,
  userId: string,
  name: 'vehicle:read' | 'vehicle:manage' | 'module:read' | 'module:configure',
  module?: Awaited<ReturnType<typeof loadModule>>,
): InternalModulePermissionEvaluationRequest {
  return {
    vehicleId,
    userId,
    permission: name,
    channel: 'ONLINE',
    resource:
      name === 'vehicle:manage' || name === 'vehicle:read'
        ? { type: 'VEHICLE' }
        : {
            type: 'MODULE',
            moduleId: String(module!._id),
            isActive: module!.status !== 'RETIRED',
          },
  };
}

function moduleDescriptor(
  module: Awaited<ReturnType<typeof loadModule>>,
): AutomationModuleDescriptor {
  return {
    moduleId: String(module._id),
    vehicleId: String(module.vehicleId),
    deviceId: String(module.deviceId),
    kind: module.kind,
    capabilityKey: module.capabilityKey,
    status: module.status,
  };
}

interface ModuleCursor {
  createdAt: string;
  id: string;
}

function decodeModuleCursor(value: string | undefined): ModuleCursor | null {
  if (!value) return null;
  try {
    const parsed = JSON.parse(Buffer.from(value, 'base64url').toString('utf8')) as unknown;
    if (
      typeof parsed !== 'object' ||
      parsed === null ||
      !Object.hasOwn(parsed, 'createdAt') ||
      !Object.hasOwn(parsed, 'id')
    ) {
      return null;
    }
    const cursor = parsed as Record<string, unknown>;
    if (
      typeof cursor.createdAt !== 'string' ||
      Number.isNaN(Date.parse(cursor.createdAt)) ||
      typeof cursor.id !== 'string' ||
      !/^[a-f0-9]{24}$/.test(cursor.id)
    ) {
      return null;
    }
    return { createdAt: cursor.createdAt, id: cursor.id };
  } catch {
    return null;
  }
}

function encodeModuleCursor(module: Awaited<ReturnType<typeof loadModule>>): string {
  return Buffer.from(
    JSON.stringify({ createdAt: module.createdAt.toISOString(), id: String(module._id) }),
  ).toString('base64url');
}

async function liveResponse(
  devices: AutomationDeviceClient,
  module: Awaited<ReturnType<typeof loadModule>>,
) {
  let live;
  try {
    live = await devices.getCapabilities(String(module.vehicleId), String(module.deviceId));
  } catch (error) {
    live = error instanceof Error ? error : new Error('upstream');
  }
  return vehicleModuleSchema.parse(toVehicleModuleResponse(module, live));
}

export const moduleRoutes: FastifyPluginAsync<ModuleRoutesOptions> = async (scope, options) => {
  const clients = (request: FastifyRequest) => ({
    vehicle:
      options.vehicleClientFactory?.(request) ??
      createAutomationVehicleClient(request, options.clientConfig, options.vehicleServiceUrl),
    device:
      options.deviceClientFactory?.(request) ??
      createAutomationDeviceClient(request, options.clientConfig, options.deviceServiceUrl),
  });

  scope.post<{ Params: { vehicleId: string } }>(
    '/vehicles/:vehicleId/modules',
    { config: { internalOperation: 'moduleCreate' } },
    async (request, reply) => {
      const params = z
        .object({ vehicleId: z.string().regex(/^[a-f0-9]{24}$/) })
        .safeParse(request.params);
      const body = internalModuleCreateRequestSchema.safeParse(request.body);
      if (!params.success || !body.success)
        return reply.code(400).send({ error: 'VALIDATION_ERROR' });
      const { vehicle, device } = clients(request);
      try {
        await authorize(
          vehicle,
          permission(params.data.vehicleId, body.data.userId, 'vehicle:manage'),
        );
        const kind = body.data.kind ?? 'SUNROOF';
        const principal = getInternalPrincipal(request);
        const requestHash = automationRequestHash('moduleCreate', {
          vehicleId: params.data.vehicleId,
          ...body.data,
        });
        const outcome = await executeIdempotentAutomationMutation({
          principal,
          actorUserId: body.data.userId,
          operationId: 'moduleCreate',
          requestHash,
          validateReplay: async (receipt, session) => {
            const historical = vehicleModuleSchema.parse(receipt);
            const query = VehicleModuleModel.findById(historical.moduleId).select({ status: 1 });
            if (session) query.session(session);
            const current = await query.lean();
            if (!current || current.status === 'RETIRED') {
              throw new AutomationServiceError(
                'IDEMPOTENCY_CONFLICT',
                'A retired module cannot be recreated by replay',
              );
            }
          },
          mutate: async (session) => {
            const evidence = await device.getCapabilities(
              params.data.vehicleId,
              body.data.deviceId,
            );
            const declaration =
              evidence &&
              findCompatibleCapability(evidence, {
                capabilityKey: body.data.capabilityKey,
                kind,
                desiredConfigurationVersion: null,
              });
            if (
              !evidence ||
              evidence.evidence.status !== 'VERIFIED' ||
              !declaration ||
              !PRODUCTION_CONFIGURATION_CATALOG.find(
                { kind, capabilityKey: body.data.capabilityKey },
                1,
              )
            ) {
              throw new AutomationServiceError(
                'CAPABILITY_INCOMPATIBLE',
                'Capability is not compatible',
              );
            }
            const module = await createVehicleModule(
              {
                vehicleId: params.data.vehicleId,
                deviceId: body.data.deviceId,
                kind,
                capabilityKey: body.data.capabilityKey,
                actorUserId: body.data.userId,
                metadata: body.data.metadata,
              },
              session,
            );
            return vehicleModuleSchema.parse(toVehicleModuleResponse(module, evidence));
          },
        });
        return reply.code(outcome.replayed ? 200 : 201).send(outcome.receipt);
      } catch (error) {
        return errorResponse(reply, error);
      }
    },
  );

  scope.get<{ Params: { vehicleId: string } }>(
    '/vehicles/:vehicleId/modules',
    { config: { internalOperation: 'moduleList' } },
    async (request, reply) => {
      const params = z
        .object({ vehicleId: z.string().regex(/^[a-f0-9]{24}$/) })
        .safeParse(request.params);
      const query = internalModuleListQuerySchema.safeParse(request.query);
      if (!params.success || !query.success)
        return reply.code(400).send({ error: 'VALIDATION_ERROR' });
      const { vehicle, device } = clients(request);
      try {
        await authorize(
          vehicle,
          permission(params.data.vehicleId, query.data.userId, 'vehicle:read'),
        );
        const cursor = decodeModuleCursor(query.data.cursor);
        if (query.data.cursor && !cursor) {
          return reply.code(400).send({ error: 'VALIDATION_ERROR' });
        }
        const batchSize = Math.min(query.data.limit * 2, 100);
        const page: Awaited<ReturnType<typeof loadModule>>[] = [];
        let scanCursor = cursor;
        let hasUnscannedCandidates = false;
        while (page.length < query.data.limit) {
          const cursorFilter = scanCursor
            ? {
                $or: [
                  { createdAt: { $gt: new Date(scanCursor.createdAt) } },
                  { createdAt: new Date(scanCursor.createdAt), _id: { $gt: scanCursor.id } },
                ],
              }
            : {};
          const candidatesWithLookahead = await guardedAutomationRead(() =>
            VehicleModuleModel.find({ vehicleId: params.data.vehicleId, ...cursorFilter })
              .sort({ createdAt: 1, _id: 1 })
              .limit(batchSize + 1)
              .lean(),
          );
          hasUnscannedCandidates = candidatesWithLookahead.length > batchSize;
          const candidates = hasUnscannedCandidates
            ? candidatesWithLookahead.slice(0, batchSize)
            : candidatesWithLookahead;
          if (candidates.length === 0) break;

          const evaluation = await vehicle.evaluateModulePermissionsBatch({
            vehicleId: params.data.vehicleId,
            userId: query.data.userId,
            permission: 'module:read',
            channel: 'ONLINE',
            modules: candidates.map((module) => ({
              moduleId: String(module._id),
              isActive: module.status !== 'RETIRED',
              moduleDescriptor: moduleDescriptor(module),
            })),
          });
          for (const [index, result] of evaluation.results.entries()) {
            if (result.decision.allowed && page.length < query.data.limit) {
              page.push(candidates[index]!);
              if (page.length === query.data.limit && index < candidates.length - 1) {
                hasUnscannedCandidates = true;
              }
            }
          }

          const lastCandidate = candidates.at(-1)!;
          scanCursor = {
            createdAt: lastCandidate.createdAt.toISOString(),
            id: String(lastCandidate._id),
          };
          if (!hasUnscannedCandidates) break;
        }
        const ids = [...new Set(page.map((module) => String(module.deviceId)))];
        let records: Map<string, Awaited<ReturnType<AutomationDeviceClient['getCapabilities']>>>;
        try {
          records = ids.length
            ? await device.getCapabilitiesBatch(params.data.vehicleId, ids)
            : new Map();
        } catch {
          records = new Map();
        }
        return {
          modules: page.map((module) =>
            toVehicleModuleResponse(
              module,
              records.has(String(module.deviceId))
                ? (records.get(String(module.deviceId)) ?? null)
                : new Error('upstream'),
            ),
          ),
          nextCursor:
            page.length > 0 && hasUnscannedCandidates ? encodeModuleCursor(page.at(-1)!) : null,
        };
      } catch (error) {
        return errorResponse(reply, error);
      }
    },
  );

  scope.get<{ Params: { vehicleId: string; moduleId: string } }>(
    '/vehicles/:vehicleId/modules/:moduleId',
    { config: { internalOperation: 'moduleGet' } },
    async (request, reply) => {
      const params = moduleParamsSchema.safeParse(request.params);
      const query = userQuerySchema.safeParse(request.query);
      if (!params.success || !query.success)
        return reply.code(400).send({ error: 'VALIDATION_ERROR' });
      const { vehicle, device } = clients(request);
      try {
        const module = await loadModule(params.data.vehicleId, params.data.moduleId);
        await authorize(
          vehicle,
          permission(params.data.vehicleId, query.data.userId, 'module:read', module),
          moduleDescriptor(module),
        );
        return await liveResponse(device, module);
      } catch (error) {
        return errorResponse(reply, error);
      }
    },
  );

  const mutateModule = (
    operationId: 'moduleMetadataUpdate' | 'moduleEnable' | 'moduleDisable' | 'moduleRetire',
    route: string,
    method: 'PATCH' | 'POST' | 'DELETE',
    schema:
      | typeof internalModuleMetadataUpdateRequestSchema
      | typeof internalModuleEnableRequestSchema
      | typeof internalModuleDisableRequestSchema
      | typeof internalModuleRetireRequestSchema,
  ) => {
    scope.route<{ Params: { vehicleId: string; moduleId: string } }>({
      method,
      url: route,
      config: { internalOperation: operationId },
      handler: async (request, reply) => {
        const params = moduleParamsSchema.safeParse(request.params);
        const body = schema.safeParse(request.body);
        if (!params.success || !body.success)
          return reply.code(400).send({ error: 'VALIDATION_ERROR' });
        const { vehicle, device } = clients(request);
        try {
          const module = await loadModule(params.data.vehicleId, params.data.moduleId);
          await authorize(
            vehicle,
            permission(
              params.data.vehicleId,
              body.data.userId,
              operationId === 'moduleMetadataUpdate' ? 'module:configure' : 'vehicle:manage',
              module,
            ),
            operationId === 'moduleMetadataUpdate' ? moduleDescriptor(module) : undefined,
          );
          const outcome = await executeIdempotentAutomationMutation({
            principal: getInternalPrincipal(request),
            actorUserId: body.data.userId,
            operationId,
            requestHash: automationRequestHash(operationId, { ...params.data, ...body.data }),
            validateReplay:
              operationId === 'moduleEnable'
                ? async () => {
                    const live = await device.getCapabilities(
                      params.data.vehicleId,
                      String(module.deviceId),
                    );
                    const declaration = live && findCompatibleCapability(live, module);
                    if (
                      !live ||
                      live.evidence.status !== 'VERIFIED' ||
                      !declaration ||
                      live.evidence.manifest?.protocolVersion !== 1 ||
                      declaration.capabilityVersion !== 1 ||
                      !declaration.supportedConfigSchemaVersions.includes(1) ||
                      !hasRequiredSunroofActions(declaration.supportedActions)
                    ) {
                      throw new AutomationServiceError(
                        'MODULE_ENABLEMENT_UNAVAILABLE',
                        'Current verified capability evidence is required for replay',
                      );
                    }
                  }
                : undefined,
            mutate: async (session) => {
              let changed;
              let live: Awaited<ReturnType<AutomationDeviceClient['getCapabilities']>> = null;
              if (operationId === 'moduleMetadataUpdate') {
                const typed = body.data as z.infer<
                  typeof internalModuleMetadataUpdateRequestSchema
                >;
                changed = await updateVehicleModuleMetadata(
                  {
                    moduleId: params.data.moduleId,
                    expectedRevision: typed.expectedRevision,
                    metadata: {
                      displayName:
                        typed.metadata.displayName === undefined
                          ? (module.metadata.displayName ?? null)
                          : typed.metadata.displayName,
                    },
                    actorUserId: typed.userId,
                  },
                  session,
                );
              } else if (operationId === 'moduleEnable') {
                const typed = body.data as z.infer<typeof internalModuleEnableRequestSchema>;
                live = await device.getCapabilities(params.data.vehicleId, String(module.deviceId));
                const declaration = live && findCompatibleCapability(live, module);
                if (
                  !live ||
                  live.evidence.status !== 'VERIFIED' ||
                  !declaration ||
                  live.evidence.manifest?.protocolVersion !== 1 ||
                  declaration.capabilityVersion !== 1 ||
                  !declaration.supportedConfigSchemaVersions.includes(1) ||
                  !hasRequiredSunroofActions(declaration.supportedActions) ||
                  module.desiredConfigurationVersion === null
                ) {
                  throw new AutomationServiceError(
                    'MODULE_ENABLEMENT_UNAVAILABLE',
                    'Current verified capability evidence is required',
                  );
                }
                const manifest = live.evidence.manifest!;
                changed = await enableVehicleModule(
                  {
                    moduleId: params.data.moduleId,
                    expectedRevision: typed.expectedRevision,
                    actorUserId: typed.userId,
                    evidence: {
                      capabilityVersion: declaration.capabilityVersion,
                      firmwareVersion: manifest.firmwareVersion,
                      verifiedAt: new Date(manifest.verifiedAt),
                      expiresAt: new Date(manifest.expiresAt),
                      source: 'device-service',
                    },
                  },
                  session,
                );
              } else if (operationId === 'moduleDisable') {
                const typed = body.data as z.infer<typeof internalModuleDisableRequestSchema>;
                changed = await disableVehicleModule(
                  {
                    moduleId: params.data.moduleId,
                    expectedRevision: typed.expectedRevision,
                    actorUserId: typed.userId,
                  },
                  session,
                );
              } else {
                const typed = body.data as z.infer<typeof internalModuleRetireRequestSchema>;
                changed = (
                  await retireVehicleModule(
                    {
                      moduleId: params.data.moduleId,
                      expectedRevision: typed.expectedRevision,
                      actorUserId: typed.userId,
                      reason: typed.reason,
                    },
                    session,
                  )
                ).module;
              }
              return vehicleModuleSchema.parse(toVehicleModuleResponse(changed, live));
            },
          });
          return reply.code(200).send(outcome.receipt);
        } catch (error) {
          return errorResponse(reply, error);
        }
      },
    });
  };

  mutateModule(
    'moduleMetadataUpdate',
    '/vehicles/:vehicleId/modules/:moduleId',
    'PATCH',
    internalModuleMetadataUpdateRequestSchema,
  );
  mutateModule(
    'moduleEnable',
    '/vehicles/:vehicleId/modules/:moduleId/enable',
    'POST',
    internalModuleEnableRequestSchema,
  );
  mutateModule(
    'moduleDisable',
    '/vehicles/:vehicleId/modules/:moduleId/disable',
    'POST',
    internalModuleDisableRequestSchema,
  );
  mutateModule(
    'moduleRetire',
    '/vehicles/:vehicleId/modules/:moduleId',
    'DELETE',
    internalModuleRetireRequestSchema,
  );

  scope.post<{ Params: { vehicleId: string; moduleId: string } }>(
    '/vehicles/:vehicleId/modules/:moduleId/configurations',
    { config: { internalOperation: 'moduleConfigurationCreate' } },
    async (request, reply) => {
      const params = moduleParamsSchema.safeParse(request.params);
      const body = internalModuleConfigurationCreateRequestSchema.safeParse(request.body);
      if (!params.success || !body.success)
        return reply.code(400).send({ error: 'VALIDATION_ERROR' });
      const { vehicle } = clients(request);
      try {
        const module = await loadModule(params.data.vehicleId, params.data.moduleId);
        await authorize(
          vehicle,
          permission(params.data.vehicleId, body.data.userId, 'module:configure', module),
          moduleDescriptor(module),
        );
        const outcome = await executeIdempotentAutomationMutation({
          principal: getInternalPrincipal(request),
          actorUserId: body.data.userId,
          operationId: 'moduleConfigurationCreate',
          requestHash: automationRequestHash('moduleConfigurationCreate', {
            ...params.data,
            ...body.data,
          }),
          mutate: async (session) => {
            const result = await appendModuleConfigurationVersion(
              {
                moduleId: params.data.moduleId,
                actorUserId: body.data.userId,
                expectedRevision: body.data.expectedRevision,
                schemaVersion: body.data.schemaVersion,
                parameters: body.data.parameters,
              },
              session,
            );
            return {
              outcome: result.outcome,
              moduleRevision: result.moduleRevision,
              configuration: {
                moduleId: String(result.configuration.moduleId),
                vehicleId: String(result.configuration.vehicleId),
                capabilityKey: result.configuration.capabilityKey,
                version: result.configuration.version,
                schemaVersion: 1 as const,
                parameters: result.configuration.parameters,
                parametersHash: result.configuration.parametersHash,
                supersedesVersion: result.configuration.supersedesVersion,
                createdAt: result.configuration.createdAt.toISOString(),
              },
            };
          },
        });
        return reply
          .code(outcome.replayed || outcome.receipt.outcome === 'NO_CHANGE' ? 200 : 201)
          .send(outcome.receipt);
      } catch (error) {
        return errorResponse(reply, error);
      }
    },
  );

  scope.get<{ Params: { vehicleId: string; moduleId: string } }>(
    '/vehicles/:vehicleId/modules/:moduleId/configurations',
    { config: { internalOperation: 'moduleConfigurationList' } },
    async (request, reply) => {
      const params = moduleParamsSchema.safeParse(request.params);
      const query = userQuerySchema.safeParse(request.query);
      if (!params.success || !query.success)
        return reply.code(400).send({ error: 'VALIDATION_ERROR' });
      const { vehicle } = clients(request);
      try {
        const module = await loadModule(params.data.vehicleId, params.data.moduleId);
        await authorize(
          vehicle,
          permission(params.data.vehicleId, query.data.userId, 'module:read', module),
          moduleDescriptor(module),
        );
        const configurations = await guardedAutomationRead(() =>
          ModuleConfigurationModel.find({ moduleId: module._id }).sort({ version: 1 }).lean(),
        );
        return {
          configurations: configurations.map((item) => ({
            moduleId: String(item.moduleId),
            vehicleId: String(item.vehicleId),
            capabilityKey: item.capabilityKey,
            version: item.version,
            schemaVersion: item.schemaVersion,
            parameters: item.parameters,
            parametersHash: item.parametersHash,
            supersedesVersion: item.supersedesVersion,
            createdAt: item.createdAt.toISOString(),
          })),
        };
      } catch (error) {
        return errorResponse(reply, error);
      }
    },
  );

  scope.get<{ Params: { vehicleId: string; moduleId: string; version: number } }>(
    '/vehicles/:vehicleId/modules/:moduleId/configurations/:version',
    { config: { internalOperation: 'moduleConfigurationGet' } },
    async (request, reply) => {
      const params = moduleConfigurationParamsSchema.safeParse(request.params);
      const query = userQuerySchema.safeParse(request.query);
      if (!params.success || !query.success)
        return reply.code(400).send({ error: 'VALIDATION_ERROR' });
      const { vehicle } = clients(request);
      try {
        const module = await loadModule(params.data.vehicleId, params.data.moduleId);
        await authorize(
          vehicle,
          permission(params.data.vehicleId, query.data.userId, 'module:read', module),
          moduleDescriptor(module),
        );
        const item = await guardedAutomationRead(() =>
          ModuleConfigurationModel.findOne({
            moduleId: module._id,
            version: params.data.version,
          }).lean(),
        );
        if (!item) throw new AutomationServiceError('NOT_FOUND', 'Configuration not found');
        return {
          moduleId: String(item.moduleId),
          vehicleId: String(item.vehicleId),
          capabilityKey: item.capabilityKey,
          version: item.version,
          schemaVersion: item.schemaVersion,
          parameters: item.parameters,
          parametersHash: item.parametersHash,
          supersedesVersion: item.supersedesVersion,
          createdAt: item.createdAt.toISOString(),
        };
      } catch (error) {
        return errorResponse(reply, error);
      }
    },
  );
};
