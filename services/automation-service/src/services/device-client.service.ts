import type { FastifyRequest } from 'fastify';
import {
  internalDeviceCapabilitiesBatchRequestSchema,
  internalDeviceCapabilitiesBatchResponseSchema,
  internalDeviceCapabilitiesResponseSchema,
  type DeviceCapabilitiesRecord,
} from '@pichu/contracts';
import {
  executeSignedInternalRequest,
  OutboundDeadlineExceededError,
  type AutomationInternalClientConfig,
} from '../security/internal-v2.js';

export class DeviceClientUnavailableError extends Error {
  override name = 'DeviceClientUnavailableError';
  constructor(readonly timeout = false) {
    super(timeout ? 'Device service timed out' : 'Device service unavailable');
  }
}

function unavailable(status: number): boolean {
  return status === 502 || status === 503 || status === 504;
}

export function createAutomationDeviceClient(
  request: FastifyRequest,
  config: AutomationInternalClientConfig,
  baseUrl: string,
) {
  async function call(method: 'GET' | 'POST', path: string, payload?: unknown) {
    try {
      return await executeSignedInternalRequest(request, config, {
        audience: 'device-service',
        baseUrl,
        method,
        path,
        ...(payload === undefined ? {} : { body: Buffer.from(JSON.stringify(payload)) }),
      });
    } catch (error) {
      throw new DeviceClientUnavailableError(error instanceof OutboundDeadlineExceededError);
    }
  }

  return {
    async getCapabilities(
      vehicleId: string,
      deviceId: string,
    ): Promise<DeviceCapabilitiesRecord | null> {
      const response = await call(
        'GET',
        `/internal/vehicles/${vehicleId}/devices/${deviceId}/capabilities`,
      );
      if (response.status === 404) return null;
      if (unavailable(response.status))
        throw new DeviceClientUnavailableError(response.status === 504);
      if (response.status !== 200) throw new DeviceClientUnavailableError();
      const parsed = internalDeviceCapabilitiesResponseSchema.safeParse(response.body);
      if (
        !parsed.success ||
        parsed.data.data.vehicleId !== vehicleId ||
        parsed.data.data.deviceId !== deviceId
      ) {
        throw new DeviceClientUnavailableError();
      }
      return parsed.data.data;
    },

    async getCapabilitiesBatch(
      vehicleId: string,
      deviceIds: string[],
    ): Promise<Map<string, DeviceCapabilitiesRecord | null>> {
      const payload = internalDeviceCapabilitiesBatchRequestSchema.parse({ deviceIds });
      const response = await call(
        'POST',
        `/internal/vehicles/${vehicleId}/devices/capabilities-batch`,
        payload,
      );
      if (unavailable(response.status))
        throw new DeviceClientUnavailableError(response.status === 504);
      if (response.status !== 200) throw new DeviceClientUnavailableError();
      const parsed = internalDeviceCapabilitiesBatchResponseSchema.safeParse(response.body);
      if (
        !parsed.success ||
        parsed.data.results.length !== deviceIds.length ||
        parsed.data.results.some((item, index) => item.deviceId !== deviceIds[index])
      ) {
        throw new DeviceClientUnavailableError();
      }
      return new Map(
        parsed.data.results.map((item) => [item.deviceId, item.found ? item.data : null]),
      );
    },
  };
}

export type AutomationDeviceClient = ReturnType<typeof createAutomationDeviceClient>;
