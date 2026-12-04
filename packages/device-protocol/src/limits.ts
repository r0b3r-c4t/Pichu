/** Normative limits for `pichu-offline-*-v1` (TKT-022). */
export const OFFLINE_PROTOCOL_LIMITS = {
  canonicalMessageBytes: 8192,
  envelopeBytes: 16_384,
  maxModulesPerAuthorization: 8,
  maxActionsPerGrant: 8,
  opaqueIdMin: 1,
  opaqueIdMax: 128,
  capabilityKeyMax: 64,
  challengeBytes: 32,
  phoneNonceBytes: 32,
  sessionIdBytes: 16,
  commandIdMax: 128,
  ed25519SignatureBytes: 64,
  ed25519SpkiDerBytes: 44,
  p256SignatureBytes: 64,
  p256SpkiDerBytes: 91,
  maxAuthorizationLifetimeSeconds: 86_400,
  challengeTtlSeconds: 30,
  sessionTtlSeconds: 300,
  temporalSkewSeconds: 5,
  maxSecurityEpoch: Number.MAX_SAFE_INTEGER,
} as const;

export const OFFLINE_AUTHZ_PROTOCOL_VERSION = 'pichu-offline-authz-v1' as const;
export const OFFLINE_DEVICE_CHALLENGE_PROTOCOL_VERSION =
  'pichu-offline-device-challenge-v1' as const;
export const OFFLINE_POP_PROTOCOL_VERSION = 'pichu-offline-pop-v1' as const;
export const OFFLINE_COMMAND_PROTOCOL_VERSION = 'pichu-offline-command-v1' as const;

export const SUNROOF_MODULE_KIND = 'SUNROOF' as const;
export const SUNROOF_ACTIONS = ['CLOSE', 'OPEN', 'STOP'] as const;
export type SunroofAction = (typeof SUNROOF_ACTIONS)[number];
