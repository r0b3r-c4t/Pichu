import type { FastifyRequest } from 'fastify';
import {
  internalModulePermissionBatchEvaluationRequestSchema,
  internalModulePermissionBatchEvaluationResponseSchema,
  internalModulePermissionEvaluationEnvelopeSchema,
  internalModulePermissionEvaluationResponseSchema,
  type AutomationModuleDescriptor,
  type InternalModulePermissionBatchEvaluationRequest,
  type InternalModulePermissionBatchEvaluationResponse,
  type InternalModulePermissionEvaluationRequest,
  type InternalModulePermissionEvaluationResponse,
} from '@pichu/contracts';
import {
  executeSignedInternalRequest,
  OutboundDeadlineExceededError,
  type AutomationInternalClientConfig,
} from '../security/internal-v2.js';

export class VehicleClientUnavailableError extends Error {
  override name = 'VehicleClientUnavailableError';
  constructor(readonly timeout = false) {
    super(timeout ? 'Vehicle service timed out' : 'Vehicle service unavailable');
  }
}

export function createAutomationVehicleClient(
  request: FastifyRequest,
  config: AutomationInternalClientConfig,
  baseUrl: string,
) {
  return {
    async evaluateModulePermission(
      input: InternalModulePermissionEvaluationRequest,
      moduleDescriptor?: AutomationModuleDescriptor,
    ): Promise<InternalModulePermissionEvaluationResponse> {
      const payload = internalModulePermissionEvaluationEnvelopeSchema.parse({
        ...input,
        ...(input.resource.type === 'MODULE' ? { moduleDescriptor } : {}),
      });
      let response;
      try {
        response = await executeSignedInternalRequest(request, config, {
          audience: 'vehicle-service',
          baseUrl,
          method: 'POST',
          path: `/vehicles/${input.vehicleId}/automation/authorization/evaluate`,
          body: Buffer.from(JSON.stringify(payload)),
        });
      } catch (error) {
        throw new VehicleClientUnavailableError(error instanceof OutboundDeadlineExceededError);
      }
      if ([502, 503, 504].includes(response.status)) {
        throw new VehicleClientUnavailableError(response.status === 504);
      }
      if (response.status !== 200) throw new VehicleClientUnavailableError();
      const parsed = internalModulePermissionEvaluationResponseSchema.safeParse(response.body);
      if (!parsed.success) throw new VehicleClientUnavailableError();
      return parsed.data;
    },
    async evaluateModulePermissionsBatch(
      input: InternalModulePermissionBatchEvaluationRequest,
    ): Promise<InternalModulePermissionBatchEvaluationResponse> {
      const payload = internalModulePermissionBatchEvaluationRequestSchema.parse(input);
      let response;
      try {
        response = await executeSignedInternalRequest(request, config, {
          audience: 'vehicle-service',
          baseUrl,
          method: 'POST',
          path: `/vehicles/${input.vehicleId}/automation/authorization/evaluate-batch`,
          body: Buffer.from(JSON.stringify(payload)),
        });
      } catch (error) {
        throw new VehicleClientUnavailableError(error instanceof OutboundDeadlineExceededError);
      }
      if ([502, 503, 504].includes(response.status)) {
        throw new VehicleClientUnavailableError(response.status === 504);
      }
      if (response.status !== 200) throw new VehicleClientUnavailableError();
      const parsed = internalModulePermissionBatchEvaluationResponseSchema.safeParse(response.body);
      if (
        !parsed.success ||
        parsed.data.results.length !== input.modules.length ||
        parsed.data.results.some(
          (result, index) => result.moduleId !== input.modules[index]?.moduleId,
        )
      ) {
        throw new VehicleClientUnavailableError();
      }
      return parsed.data;
    },
  };
}

export type AutomationVehicleClient = ReturnType<typeof createAutomationVehicleClient>;
