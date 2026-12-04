import type { FastifyRequest } from 'fastify';
import { Types } from 'mongoose';
import {
  internalMobileUsableCredentialResponseSchema,
  type InternalMobileUsableCredentialResponse,
} from '@pichu/contracts';
import {
  executeSignedInternalRequest,
  OutboundDeadlineExceededError,
  type InternalClientConfig,
} from '../security/internal-v2.js';

export type MobileIdentityClientErrorReason =
  | 'INVALID_IDENTIFIER'
  | 'UNAUTHENTICATED'
  | 'FORBIDDEN'
  | 'TIMEOUT'
  | 'UNAVAILABLE'
  | 'PROTOCOL_ERROR';

/** Deliberately carries no upstream payload: nothing sensitive can leak through it. */
export class MobileIdentityClientError extends Error {
  constructor(readonly reason: MobileIdentityClientErrorReason) {
    super(`Mobile identity lookup failed: ${reason}`);
    this.name = 'MobileIdentityClientError';
  }
}

export interface MobileIdentityServiceClient {
  /**
   * Reads the mobile device's usable credential from Identity (the owner of mobile identity).
   * Resolves `null` when Identity does not know the device for that user. A non-usable device
   * resolves with `usable: false`; callers must treat it as a hard denial, never as a hint to
   * retry. Throws `MobileIdentityClientError` for every other failure (fail closed).
   *
   * The inbound request must carry the caller's access token: Identity requires the token to
   * belong to the user in the path. Vehicle never derives identity from client-supplied fields.
   */
  getUsableCredential(
    userId: string,
    mobileDeviceId: string,
  ): Promise<InternalMobileUsableCredentialResponse | null>;
}

const OBJECT_ID = /^[a-f0-9]{24}$/;

export function createMobileIdentityClient(
  request: FastifyRequest,
  clientConfig: InternalClientConfig,
  identityBaseUrl: string = clientConfig.identityServiceUrl ??
    process.env.IDENTITY_SERVICE_URL ??
    'http://127.0.0.1:3001',
): MobileIdentityServiceClient {
  return {
    async getUsableCredential(userId, mobileDeviceId) {
      if (
        !OBJECT_ID.test(userId) ||
        !OBJECT_ID.test(mobileDeviceId) ||
        !Types.ObjectId.isValid(userId) ||
        !Types.ObjectId.isValid(mobileDeviceId)
      ) {
        throw new MobileIdentityClientError('INVALID_IDENTIFIER');
      }
      const path = `/internal/users/${userId}/mobile-devices/${mobileDeviceId}/usable-credential`;
      let response;
      try {
        response = await executeSignedInternalRequest(request, clientConfig, {
          audience: 'identity-service',
          baseUrl: identityBaseUrl,
          method: 'GET',
          path,
        });
      } catch (error) {
        if (error instanceof OutboundDeadlineExceededError) {
          throw new MobileIdentityClientError('TIMEOUT');
        }
        throw new MobileIdentityClientError('UNAVAILABLE');
      }
      if (response.status === 404) return null;
      if (response.status === 401) throw new MobileIdentityClientError('UNAUTHENTICATED');
      if (response.status === 403) throw new MobileIdentityClientError('FORBIDDEN');
      if (response.status === 504) throw new MobileIdentityClientError('TIMEOUT');
      if (response.status !== 200) throw new MobileIdentityClientError('UNAVAILABLE');
      const parsed = internalMobileUsableCredentialResponseSchema.safeParse(response.body);
      if (
        !parsed.success ||
        parsed.data.userId !== userId ||
        parsed.data.mobileDeviceId !== mobileDeviceId
      ) {
        throw new MobileIdentityClientError('PROTOCOL_ERROR');
      }
      return parsed.data;
    },
  };
}
