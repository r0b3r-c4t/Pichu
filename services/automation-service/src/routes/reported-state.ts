import type { FastifyPluginAsync, FastifyReply, FastifyRequest } from 'fastify';
import {
  automationIdempotencyKeySchema,
  internalReportedStateReadQuerySchema,
  internalReportedStateSubmitRequestSchema,
  reportedStateParamsSchema,
  reportedStateSubmitResponseSchema,
  type AutomationModuleDescriptor,
  type DeviceCapabilitiesRecord,
  type InternalModulePermissionEvaluationRequest,
  type ReportedStateSubmitResponse,
} from '@pichu/contracts';
import { getInternalPrincipal } from '@pichu/internal-auth-adapters/fastify';
import { guardedAutomationRead } from '../database/transaction.js';
import {
  PRODUCTION_REPORTED_STATE_CATALOG,
  validateReportedStateAgainstCatalog,
  type ReportedStateCatalog,
} from '../domain/reported-state-catalog.js';
import type { FreshnessPolicy } from '../domain/reported-state-freshness.js';
import {
  buildStateReportMessage,
  hashStateReportMessage,
  StateReportMessageError,
} from '../domain/state-report-message.js';
import { VehicleModuleModel } from '../models/vehicle-module.model.js';
import type { AutomationInternalClientConfig } from '../security/internal-v2.js';
import {
  automationRequestHash,
  executeIdempotentAutomationMutation,
} from '../services/automation-idempotency.service.js';
import { AutomationServiceError } from '../services/automation-errors.js';
import {
  assertStateReportVerificationMatches,
  createAutomationDeviceClient,
  DeviceClientUnavailableError,
  DeviceStateReportRejectedError,
  type AutomationDeviceClient,
} from '../services/device-client.service.js';
import {
  acceptReportedState,
  assertAppliedConfigurationVersionExists,
  buildReportedStateReadResponse,
  loadReportedStateProjection,
} from '../services/reported-state.service.js';
import {
  createAutomationVehicleClient,
  VehicleClientUnavailableError,
  type AutomationVehicleClient,
} from '../services/vehicle-client.service.js';
import { automationHttpErrorStatus } from './modules.js';

export interface ReportedStateRoutesOptions {
  clientConfig: AutomationInternalClientConfig;
  vehicleServiceUrl: string;
  deviceServiceUrl: string;
  vehicleClientFactory?: (request: FastifyRequest) => AutomationVehicleClient;
  deviceClientFactory?: (request: FastifyRequest) => AutomationDeviceClient;
  /** Closed catalog of accepted state schemas; the production catalog unless a test overrides it. */
  reportedStateCatalog?: ReportedStateCatalog;
  freshnessPolicy?: FreshnessPolicy;
  now?: () => Date;
}

type ModuleRecord = NonNullable<Awaited<ReturnType<typeof loadModule>>>;

const REJECTION_STATUS = {
  INVALID_STATE_REPORT: 400,
  INVALID_PROOF: 400,
  DEVICE_NOT_FOUND: 409,
  DEVICE_REVOKED: 409,
  DEVICE_COMPROMISED: 409,
  DEVICE_NOT_OPERATIONAL: 409,
  CREDENTIAL_UNAVAILABLE: 409,
  CAPABILITY_EVIDENCE_UNAVAILABLE: 409,
} as const;

export function reportedStateHttpStatus(error: unknown): number {
  if (error instanceof DeviceStateReportRejectedError) return REJECTION_STATUS[error.rejection];
  if (error instanceof AutomationServiceError) {
    if (['REPORT_ID_CONFLICT', 'BOOT_CONFLICT', 'SEQUENCE_CONFLICT'].includes(error.code)) {
      return 409;
    }
    if (['UNSUPPORTED_REPORTED_STATE', 'UNKNOWN_CONFIGURATION_VERSION'].includes(error.code)) {
      return 422;
    }
    if (error.code === 'INVALID_REPORTED_STATE') return 400;
  }
  return automationHttpErrorStatus(error);
}

function sendError(reply: FastifyReply, error: unknown) {
  const status = reportedStateHttpStatus(error);
  if (
    error instanceof VehicleClientUnavailableError ||
    error instanceof DeviceClientUnavailableError
  ) {
    return reply.code(status).send({ error: 'UPSTREAM_UNAVAILABLE' });
  }
  if (error instanceof DeviceStateReportRejectedError) {
    return reply.code(status).send({ error: error.rejection, message: error.message });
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

/**
 * Posting a report requires `module:configure` (OWNER included, decided by Vehicle) and reading
 * requires `module:read`. `module:actuate` grants neither: reporting is not actuation.
 */
async function authorize(
  client: AutomationVehicleClient,
  vehicleId: string,
  userId: string,
  name: 'module:read' | 'module:configure',
  module: ModuleRecord,
): Promise<void> {
  const input: InternalModulePermissionEvaluationRequest = {
    vehicleId,
    userId,
    permission: name,
    channel: 'ONLINE',
    resource: {
      type: 'MODULE',
      moduleId: String(module._id),
      isActive: module.status !== 'RETIRED',
    },
  };
  const decision = await client.evaluateModulePermission(input, descriptor(module));
  if (decision.allowed) return;
  if (decision.reason === 'VEHICLE_UNAVAILABLE_OR_INCONSISTENT') {
    throw new AutomationServiceError('NOT_FOUND', 'Vehicle not found');
  }
  throw new AutomationServiceError('FORBIDDEN', 'Permission denied');
}

export const reportedStateRoutes: FastifyPluginAsync<ReportedStateRoutesOptions> = async (
  scope,
  options,
) => {
  const catalog = options.reportedStateCatalog ?? PRODUCTION_REPORTED_STATE_CATALOG;
  const clock = options.now ?? (() => new Date());
  const clients = (request: FastifyRequest) => ({
    vehicle:
      options.vehicleClientFactory?.(request) ??
      createAutomationVehicleClient(request, options.clientConfig, options.vehicleServiceUrl),
    device:
      options.deviceClientFactory?.(request) ??
      createAutomationDeviceClient(request, options.clientConfig, options.deviceServiceUrl),
  });

  scope.post<{ Params: { vehicleId: string; moduleId: string } }>(
    '/vehicles/:vehicleId/modules/:moduleId/reported-state',
    { config: { internalOperation: 'reportedStateAccept' } },
    async (request, reply) => {
      const params = reportedStateParamsSchema.safeParse(request.params);
      const body = internalReportedStateSubmitRequestSchema.safeParse(request.body);
      if (!params.success || !body.success) {
        return reply.code(400).send({ error: 'VALIDATION_ERROR' });
      }
      const { vehicle, device } = clients(request);
      try {
        // Fail before any upstream call: the outcome is recorded under this key.
        const principal = getInternalPrincipal(request);
        if (!automationIdempotencyKeySchema.safeParse(principal.idempotencyKey).success) {
          throw new AutomationServiceError(
            'IDEMPOTENCY_KEY_REQUIRED',
            'Idempotency-Key is required',
          );
        }
        const module = await loadModule(params.data.vehicleId, params.data.moduleId);
        await authorize(
          vehicle,
          params.data.vehicleId,
          body.data.userId,
          'module:configure',
          module,
        );
        const { envelope, transport, userId } = body.data;
        if (
          envelope.vehicleId !== params.data.vehicleId ||
          envelope.moduleId !== params.data.moduleId ||
          envelope.deviceId !== String(module.deviceId)
        ) {
          throw new AutomationServiceError(
            'INVALID_REPORTED_STATE',
            'The signed report does not identify this module and its device',
          );
        }
        if (module.status === 'RETIRED') {
          throw new AutomationServiceError('MODULE_RETIRED', 'Module is retired');
        }
        validateReportedStateAgainstCatalog(catalog, {
          moduleKind: module.kind,
          schemaKind: envelope.schemaKind,
          schemaVersion: envelope.schemaVersion,
          quality: envelope.quality,
          observationTimeTrust: envelope.observationTimeTrust,
          value: envelope.value,
        });
        await assertAppliedConfigurationVersionExists(
          params.data.moduleId,
          envelope.appliedConfigurationVersion,
        );

        // The server rebuilds the canonical message; client bytes are never accepted. Its digest
        // must be the one Device reports having verified.
        const { signature, ...signedFields } = envelope;
        let messageHash: string;
        try {
          messageHash = hashStateReportMessage(buildStateReportMessage(signedFields));
        } catch (error) {
          if (error instanceof StateReportMessageError) {
            throw new AutomationServiceError('INVALID_REPORTED_STATE', 'Invalid state report');
          }
          throw error;
        }

        // Device verification happens OUTSIDE the transaction: it is a point-in-time statement
        // from another service and database (see docs/device-state-report-v1.md, TOCTOU).
        const verification = await device.verifyStateReport(
          params.data.vehicleId,
          String(module.deviceId),
          {
            envelope,
            expectedCapability: { capabilityKey: module.capabilityKey, kind: module.kind },
          },
        );
        // Device vouching for anything other than exactly what was submitted (incomplete or
        // inconsistent response, other hash, vehicle, device, module, credential, capability) is
        // never stored: it is an outage.
        assertStateReportVerificationMatches(verification, {
          vehicleId: params.data.vehicleId,
          deviceId: String(module.deviceId),
          moduleId: String(module._id),
          credentialId: envelope.credentialId,
          credentialFingerprint: envelope.credentialFingerprint,
          capabilityKey: module.capabilityKey,
          capabilityKind: module.kind,
          messageHash,
        });

        const outcome = await executeIdempotentAutomationMutation<ReportedStateSubmitResponse>({
          principal,
          actorUserId: userId,
          operationId: 'reportedStateAccept',
          requestHash: automationRequestHash('reportedStateAccept', {
            vehicleId: params.data.vehicleId,
            moduleId: params.data.moduleId,
            userId,
            messageHash,
            signature,
            channel: transport.channel,
          }),
          validateReplay: async (receipt, session) => {
            reportedStateSubmitResponseSchema.parse(receipt);
            const query = VehicleModuleModel.findById(params.data.moduleId).select({ status: 1 });
            if (session) query.session(session);
            const current = await query.lean();
            if (!current || current.status === 'RETIRED') {
              throw new AutomationServiceError(
                'IDEMPOTENCY_CONFLICT',
                'A retired module cannot replay a reported state receipt',
              );
            }
          },
          mutate: (session) =>
            acceptReportedState(
              { envelope, messageHash, transport, relayUserId: userId, now: clock },
              session,
            ),
        });
        return reply
          .code(!outcome.replayed && outcome.receipt.outcome === 'ACCEPTED' ? 201 : 200)
          .send(outcome.receipt);
      } catch (error) {
        return sendError(reply, error);
      }
    },
  );

  scope.get<{ Params: { vehicleId: string; moduleId: string } }>(
    '/vehicles/:vehicleId/modules/:moduleId/reported-state',
    { config: { internalOperation: 'reportedStateGet' } },
    async (request, reply) => {
      const params = reportedStateParamsSchema.safeParse(request.params);
      const query = internalReportedStateReadQuerySchema.safeParse(request.query);
      if (!params.success || !query.success) {
        return reply.code(400).send({ error: 'VALIDATION_ERROR' });
      }
      const { vehicle, device } = clients(request);
      try {
        const module = await loadModule(params.data.vehicleId, params.data.moduleId);
        await authorize(vehicle, params.data.vehicleId, query.data.userId, 'module:read', module);
        let live: DeviceCapabilitiesRecord | null | Error;
        try {
          live = await device.getCapabilities(params.data.vehicleId, String(module.deviceId));
        } catch (error) {
          live = error instanceof Error ? error : new Error('upstream');
        }
        const projection = await loadReportedStateProjection(module._id);
        return buildReportedStateReadResponse({
          module,
          projection,
          live,
          now: clock(),
          ...(options.freshnessPolicy ? { policy: options.freshnessPolicy } : {}),
        });
      } catch (error) {
        return sendError(reply, error);
      }
    },
  );
};
