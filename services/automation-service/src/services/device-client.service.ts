import type { FastifyRequest } from 'fastify';
import {
  DEVICE_STATE_REPORT_PROTOCOL_VERSION,
  internalDeviceCapabilitiesBatchRequestSchema,
  internalDeviceCapabilitiesBatchResponseSchema,
  internalDeviceCapabilitiesResponseSchema,
  internalDeviceStateReportVerifyRequestSchema,
  internalDeviceStateReportVerifyResponseSchema,
  type DeviceCapabilitiesRecord,
  type InternalDeviceStateReportVerifyRequest,
  type InternalDeviceStateReportVerifyResponse,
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

/** Device refusals of a state report that the caller may act on; anything else is an outage. */
export const DEVICE_STATE_REPORT_REJECTION_CODES = [
  'INVALID_STATE_REPORT',
  'INVALID_PROOF',
  'DEVICE_NOT_FOUND',
  'DEVICE_REVOKED',
  'DEVICE_COMPROMISED',
  'DEVICE_NOT_OPERATIONAL',
  'CREDENTIAL_UNAVAILABLE',
  'CAPABILITY_EVIDENCE_UNAVAILABLE',
] as const;
export type DeviceStateReportRejectionCode = (typeof DEVICE_STATE_REPORT_REJECTION_CODES)[number];

/**
 * Device authoritatively refused to verify a report (signature, identity, device, credential or
 * capability evidence). It is never `verified: false`: the report must not be stored.
 */
export class DeviceStateReportRejectedError extends Error {
  override name = 'DeviceStateReportRejectedError';
  constructor(readonly rejection: DeviceStateReportRejectionCode) {
    super(`Device rejected the state report: ${rejection}`);
  }
}

/** What Automation itself derived and expects Device to have verified. */
export interface ExpectedStateReportVerification {
  vehicleId: string;
  deviceId: string;
  moduleId: string;
  credentialId: string;
  credentialFingerprint: string;
  capabilityKey: string;
  capabilityKind: string;
  /** `sha256:` digest of the canonical message Automation rebuilt from the validated envelope. */
  messageHash: string;
}

/**
 * Strictly cross-checks Device's verification against what Automation derived. The response must
 * parse completely (no missing, extra or malformed fields), state `verified: true` with the
 * current protocol, ACTIVE device and credential and VERIFIED evidence, and describe exactly the
 * submitted report: message digest, vehicle, device, module, credential, fingerprint and
 * capability. Anything else is Device vouching for something other than what was submitted, which
 * is treated as an outage (never stored, never a success-shaped answer).
 */
export function assertStateReportVerificationMatches(
  verification: unknown,
  expected: ExpectedStateReportVerification,
): InternalDeviceStateReportVerifyResponse {
  const parsed = internalDeviceStateReportVerifyResponseSchema.safeParse(verification);
  if (!parsed.success) throw new DeviceClientUnavailableError();
  const response = parsed.data;
  if (
    response.verified !== true ||
    response.protocol !== DEVICE_STATE_REPORT_PROTOCOL_VERSION ||
    response.credentialStatus !== 'ACTIVE' ||
    response.deviceStatus !== 'ACTIVE' ||
    response.capabilityEvidenceStatus !== 'VERIFIED' ||
    response.messageHash !== expected.messageHash ||
    response.vehicleId !== expected.vehicleId ||
    response.deviceId !== expected.deviceId ||
    response.moduleId !== expected.moduleId ||
    response.credentialId !== expected.credentialId ||
    response.fingerprint !== expected.credentialFingerprint ||
    response.capabilityKey !== expected.capabilityKey ||
    response.capabilityKind !== expected.capabilityKind
  ) {
    throw new DeviceClientUnavailableError();
  }
  return response;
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

    /**
     * Read-only, point-in-time verification of a device-signed state report. Device refusals map
     * to `DeviceStateReportRejectedError`; transport failures, unexpected statuses and responses
     * that do not parse or that answer for another device are an outage, never a verification.
     */
    async verifyStateReport(
      vehicleId: string,
      deviceId: string,
      input: InternalDeviceStateReportVerifyRequest,
    ): Promise<InternalDeviceStateReportVerifyResponse> {
      const payload = internalDeviceStateReportVerifyRequestSchema.parse(input);
      const response = await call(
        'POST',
        `/internal/vehicles/${vehicleId}/devices/${deviceId}/state-reports/verify`,
        payload,
      );
      if (unavailable(response.status)) {
        throw new DeviceClientUnavailableError(response.status === 504);
      }
      if (response.status === 200) {
        const parsed = internalDeviceStateReportVerifyResponseSchema.safeParse(response.body);
        if (
          !parsed.success ||
          parsed.data.vehicleId !== vehicleId ||
          parsed.data.deviceId !== deviceId
        ) {
          throw new DeviceClientUnavailableError();
        }
        return parsed.data;
      }
      if ([400, 404, 409].includes(response.status)) {
        const code =
          typeof response.body === 'object' && response.body !== null
            ? (response.body as { error?: unknown }).error
            : undefined;
        const rejection = DEVICE_STATE_REPORT_REJECTION_CODES.find((item) => item === code);
        if (rejection) throw new DeviceStateReportRejectedError(rejection);
      }
      throw new DeviceClientUnavailableError();
    },
  };
}

export type AutomationDeviceClient = ReturnType<typeof createAutomationDeviceClient>;
