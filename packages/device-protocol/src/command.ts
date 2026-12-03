import type { KeyObject } from 'node:crypto';
import { grantAllowsAction } from './authz.js';
import { hashSessionTranscript } from './challenge.js';
import {
  assertCapabilityKey,
  assertFingerprint,
  assertObjectId,
  assertOpaqueId,
  assertSafeNonNegativeInteger,
  assertSafePositiveInteger,
  buildCanonicalMessage,
} from './encoding.js';
import { OfflineProtocolError } from './errors.js';
import { parseP256PublicKeyBase64Url } from './keys.js';
import { OFFLINE_COMMAND_PROTOCOL_VERSION, SUNROOF_ACTIONS, type SunroofAction } from './limits.js';
import { signP256Sha256IeeeP1363LowS, verifyP256Sha256IeeeP1363LowS } from './p256.js';
import { offlineCommandPayloadSchema } from './schemas.js';
import { assertIntervalWithinValidity } from './time.js';
import type {
  DeviceChallengePayload,
  LocalModuleContext,
  OfflineAuthorizationPayload,
  OfflineCommandPayload,
  SignedOfflineCommand,
  TemporalEvidence,
  TrustedPhoneIdentity,
} from './types.js';

export function normalizeOfflineCommandPayload(
  input: OfflineCommandPayload,
): OfflineCommandPayload {
  const parsed = offlineCommandPayloadSchema.parse(input);
  if (parsed.protocolVersion !== OFFLINE_COMMAND_PROTOCOL_VERSION) {
    throw new OfflineProtocolError('VALIDATION_ERROR', 'Unsupported command protocolVersion');
  }
  if (!(SUNROOF_ACTIONS as readonly string[]).includes(parsed.action)) {
    throw new OfflineProtocolError('VALIDATION_ERROR', 'Forbidden action');
  }
  return {
    protocolVersion: OFFLINE_COMMAND_PROTOCOL_VERSION,
    transcriptHash: assertFingerprint(parsed.transcriptHash, 'transcriptHash'),
    authorizationHash: assertFingerprint(parsed.authorizationHash, 'authorizationHash'),
    authorizationId: assertOpaqueId(parsed.authorizationId, 'authorizationId'),
    sessionId: parsed.sessionId,
    vehicleId: assertObjectId(parsed.vehicleId, 'vehicleId'),
    deviceId: assertObjectId(parsed.deviceId, 'deviceId'),
    phoneKeyId: assertOpaqueId(parsed.phoneKeyId, 'phoneKeyId'),
    commandId: assertOpaqueId(parsed.commandId, 'commandId'),
    sequence: assertSafeNonNegativeInteger(parsed.sequence, 'sequence'),
    moduleId: assertObjectId(parsed.moduleId, 'moduleId'),
    action: parsed.action,
    capabilityKey: assertCapabilityKey(parsed.capabilityKey),
    capabilityVersion: assertSafePositiveInteger(parsed.capabilityVersion, 'capabilityVersion'),
    configurationVersion: assertSafePositiveInteger(
      parsed.configurationVersion,
      'configurationVersion',
    ),
  };
}

export function buildOfflineCommandCanonicalMessage(payload: OfflineCommandPayload): Buffer {
  const normalized = normalizeOfflineCommandPayload(payload);
  return buildCanonicalMessage([
    normalized.protocolVersion,
    normalized.transcriptHash,
    normalized.authorizationHash,
    normalized.authorizationId,
    normalized.sessionId,
    normalized.vehicleId,
    normalized.deviceId,
    normalized.phoneKeyId,
    normalized.commandId,
    String(normalized.sequence),
    normalized.moduleId,
    normalized.action,
    normalized.capabilityKey,
    String(normalized.capabilityVersion),
    String(normalized.configurationVersion),
  ]);
}

export function createSignedOfflineCommand(input: {
  readonly authorization: OfflineAuthorizationPayload;
  readonly challenge: DeviceChallengePayload;
  readonly commandId: string;
  readonly sequence: number;
  readonly moduleId: string;
  readonly action: SunroofAction;
  readonly phonePrivateKey: KeyObject;
}): SignedOfflineCommand {
  const { transcriptHash } = hashSessionTranscript(input.challenge);
  const grant = grantAllowsAction(input.authorization, input.moduleId, input.action);
  if (!grant) {
    throw new OfflineProtocolError('SCOPE_DENIED', 'Action is not granted for this module');
  }
  const payload = normalizeOfflineCommandPayload({
    protocolVersion: OFFLINE_COMMAND_PROTOCOL_VERSION,
    transcriptHash,
    authorizationHash: input.challenge.authorizationHash,
    authorizationId: input.challenge.authorizationId,
    sessionId: input.challenge.sessionId,
    vehicleId: input.challenge.vehicleId,
    deviceId: input.challenge.deviceId,
    phoneKeyId: input.challenge.phoneKeyId,
    commandId: input.commandId,
    sequence: input.sequence,
    moduleId: input.moduleId,
    action: input.action,
    capabilityKey: grant.capabilityKey,
    capabilityVersion: grant.capabilityVersion,
    configurationVersion: grant.configurationVersion,
  });
  const message = buildOfflineCommandCanonicalMessage(payload);
  return { payload, signature: signP256Sha256IeeeP1363LowS(message, input.phonePrivateKey) };
}

/**
 * Low-level cryptographic verification of a command against caller-supplied authz/challenge/phone.
 *
 * This is NOT a complete admission boundary: it does not prove the challenge was device-signed,
 * does not prove PoP occurred, and does not perform anti-replay. Prefer
 * `establishOfflineSession` + `verifyAndAdmitOfflineCommand` for the reference flow.
 */
export function verifyOfflineCommand(input: {
  readonly signed: SignedOfflineCommand;
  readonly authorization: OfflineAuthorizationPayload;
  readonly challenge: DeviceChallengePayload;
  readonly phone: TrustedPhoneIdentity;
  readonly localModule: LocalModuleContext;
  readonly temporal: TemporalEvidence;
}): OfflineCommandPayload {
  const payload = normalizeOfflineCommandPayload(input.signed.payload);
  const { transcriptHash } = hashSessionTranscript(input.challenge);
  if (payload.transcriptHash !== transcriptHash) {
    throw new OfflineProtocolError('TRUST_CONTEXT_MISMATCH', 'Command transcriptHash mismatch');
  }
  if (
    payload.authorizationHash !== input.challenge.authorizationHash ||
    payload.authorizationId !== input.challenge.authorizationId ||
    payload.sessionId !== input.challenge.sessionId ||
    payload.vehicleId !== input.challenge.vehicleId ||
    payload.deviceId !== input.challenge.deviceId ||
    payload.phoneKeyId !== input.challenge.phoneKeyId
  ) {
    throw new OfflineProtocolError('TRUST_CONTEXT_MISMATCH', 'Command session binding mismatch');
  }
  if (payload.phoneKeyId !== input.phone.phoneKeyId) {
    throw new OfflineProtocolError('TRUST_CONTEXT_MISMATCH', 'Command phoneKeyId mismatch');
  }

  const grant = grantAllowsAction(input.authorization, payload.moduleId, payload.action);
  if (!grant) {
    throw new OfflineProtocolError('SCOPE_DENIED', 'Action is not authorized by grants');
  }
  if (
    !input.localModule.enabled ||
    input.localModule.moduleId !== payload.moduleId ||
    input.localModule.moduleKind !== 'SUNROOF' ||
    input.localModule.capabilityKey !== payload.capabilityKey ||
    input.localModule.capabilityVersion !== payload.capabilityVersion ||
    input.localModule.configurationVersion !== payload.configurationVersion ||
    grant.capabilityKey !== payload.capabilityKey ||
    grant.capabilityVersion !== payload.capabilityVersion ||
    grant.configurationVersion !== payload.configurationVersion
  ) {
    throw new OfflineProtocolError(
      'LOCAL_CONTEXT_INCOMPATIBLE',
      'Local module/capability/configuration context is incompatible',
    );
  }

  assertIntervalWithinValidity(
    {
      notBefore: input.challenge.challengeIssuedAt,
      expiresAt: Math.min(input.challenge.sessionNotAfter, input.authorization.expiresAt),
    },
    input.temporal,
  );

  const phoneKey = parseP256PublicKeyBase64Url(input.phone.phonePublicKeySpkiDerBase64Url);
  if (phoneKey.fingerprint !== input.phone.phoneKeyFingerprint) {
    throw new OfflineProtocolError(
      'FINGERPRINT_MISMATCH',
      'Trusted phone key fingerprint mismatch',
    );
  }
  const message = buildOfflineCommandCanonicalMessage(payload);
  verifyP256Sha256IeeeP1363LowS(message, input.signed.signature, phoneKey.keyObject);
  return payload;
}
