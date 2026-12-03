import type { SunroofAction } from './limits.js';

export type AuthorizationMode = 'OFFLINE';

export interface OfflineGrant {
  readonly moduleId: string;
  readonly moduleKind: 'SUNROOF';
  readonly capabilityKey: string;
  readonly capabilityVersion: number;
  readonly configurationVersion: number;
  readonly actions: readonly SunroofAction[];
}

export interface OfflineAuthorizationPayload {
  readonly protocolVersion: 'pichu-offline-authz-v1';
  readonly authorizationId: string;
  readonly issuerId: string;
  readonly issuerKeyId: string;
  readonly authorizationMode: AuthorizationMode;
  readonly userId: string;
  readonly membershipId: string;
  readonly mobileDeviceId: string;
  readonly phoneKeyId: string;
  readonly phonePublicKey: string;
  readonly phoneKeyFingerprint: string;
  readonly vehicleId: string;
  readonly deviceId: string;
  readonly deviceCredentialId: string;
  readonly deviceCredentialFingerprint: string;
  readonly securityEpoch: number;
  readonly grants: readonly OfflineGrant[];
  readonly issuedAt: number;
  readonly notBefore: number;
  readonly expiresAt: number;
}

export interface SignedOfflineAuthorization {
  readonly payload: OfflineAuthorizationPayload;
  readonly signature: string;
}

export interface TrustedIssuer {
  readonly issuerId: string;
  readonly issuerKeyId: string;
  readonly publicKeySpkiDerBase64Url: string;
}

export interface LocalDeviceIdentity {
  readonly vehicleId: string;
  readonly deviceId: string;
  readonly deviceCredentialId: string;
  readonly deviceCredentialFingerprint: string;
  readonly devicePublicKeySpkiDerBase64Url: string;
  readonly securityEpoch: number;
}

export interface TrustedPhoneIdentity {
  readonly phoneKeyId: string;
  readonly phoneKeyFingerprint: string;
  readonly phonePublicKeySpkiDerBase64Url: string;
  readonly mobileDeviceId: string;
}

export interface LocalModuleContext {
  readonly moduleId: string;
  readonly moduleKind: 'SUNROOF';
  readonly capabilityKey: string;
  readonly capabilityVersion: number;
  readonly configurationVersion: number;
  readonly enabled: boolean;
}

export interface TemporalEvidence {
  /**
   * Inclusive lower bound of the verifier's trusted current-time interval (Unix seconds UTC).
   * Must come from a trusted clock/anchor — never from the phone envelope alone.
   */
  readonly earliestTrustedSeconds: number;
  /**
   * Inclusive upper bound of the verifier's trusted current-time interval (Unix seconds UTC).
   */
  readonly latestTrustedSeconds: number;
}

export interface DeviceChallengePayload {
  readonly protocolVersion: 'pichu-offline-device-challenge-v1';
  readonly authorizationHash: string;
  readonly authorizationId: string;
  readonly vehicleId: string;
  readonly deviceId: string;
  readonly deviceCredentialId: string;
  readonly deviceCredentialFingerprint: string;
  readonly phoneKeyId: string;
  readonly phoneKeyFingerprint: string;
  readonly phoneNonce: string;
  readonly challenge: string;
  readonly sessionId: string;
  readonly securityEpoch: number;
  readonly challengeIssuedAt: number;
  readonly challengeNotAfter: number;
  readonly sessionNotAfter: number;
}

export interface SignedDeviceChallenge {
  readonly payload: DeviceChallengePayload;
  readonly signature: string;
}

export interface ProofOfPossessionPayload {
  readonly protocolVersion: 'pichu-offline-pop-v1';
  readonly transcriptHash: string;
  readonly authorizationHash: string;
  readonly authorizationId: string;
  readonly vehicleId: string;
  readonly deviceId: string;
  readonly deviceCredentialId: string;
  readonly deviceCredentialFingerprint: string;
  readonly phoneKeyId: string;
  readonly phoneKeyFingerprint: string;
  readonly phoneNonce: string;
  readonly challenge: string;
  readonly sessionId: string;
  readonly securityEpoch: number;
  readonly sessionNotAfter: number;
}

export interface SignedProofOfPossession {
  readonly payload: ProofOfPossessionPayload;
  readonly signature: string;
}

export interface OfflineCommandPayload {
  readonly protocolVersion: 'pichu-offline-command-v1';
  readonly transcriptHash: string;
  readonly authorizationHash: string;
  readonly authorizationId: string;
  readonly sessionId: string;
  readonly vehicleId: string;
  readonly deviceId: string;
  readonly phoneKeyId: string;
  readonly commandId: string;
  readonly sequence: number;
  readonly moduleId: string;
  readonly action: SunroofAction;
  readonly capabilityKey: string;
  readonly capabilityVersion: number;
  readonly configurationVersion: number;
}

export interface SignedOfflineCommand {
  readonly payload: OfflineCommandPayload;
  readonly signature: string;
}

export type ChallengeAdmission =
  | { readonly status: 'ACCEPT'; readonly nextConsumedChallenges: ReadonlySet<string> }
  | { readonly status: 'REJECT'; readonly reason: 'REPLAY' | 'EXPIRED' };

export type CommandAdmission =
  | {
      readonly status: 'ACCEPT_NEW';
      readonly nextSequence: number;
      /** Device-scoped registry after admission (keys from deviceCommandDedupKey). */
      readonly nextCommandIds: ReadonlyMap<string, string>;
    }
  | { readonly status: 'REJECT'; readonly reason: 'REPLAY' | 'SEQUENCE' | 'COMMAND_CONFLICT' }
  | {
      readonly status: 'IDEMPOTENT_REPLAY';
      readonly note: 'Exact commandId and content seen before; do not re-actuate';
    };

/**
 * Sealed offline session produced only by `establishOfflineSession`.
 * Fabricating a structurally similar object does not pass runtime admission checks.
 */
export interface EstablishedOfflineSession {
  readonly authorization: OfflineAuthorizationPayload;
  readonly authorizationHash: string;
  readonly challenge: DeviceChallengePayload;
  readonly transcriptHash: string;
  readonly phone: TrustedPhoneIdentity;
  readonly localDevice: LocalDeviceIdentity;
}
