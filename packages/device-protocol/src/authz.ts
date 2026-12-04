import type { KeyObject } from 'node:crypto';
import {
  assertCapabilityKey,
  assertFingerprint,
  assertObjectId,
  assertOpaqueId,
  assertSafeNonNegativeInteger,
  assertSafePositiveInteger,
  assertUnixSeconds,
  buildCanonicalMessage,
  sha256DigestLine,
} from './encoding.js';
import { signEd25519, verifyEd25519 } from './ed25519.js';
import { OfflineProtocolError } from './errors.js';
import {
  assertFingerprintMatches,
  parseEd25519PublicKeyBase64Url,
  parseP256PublicKeyBase64Url,
} from './keys.js';
import {
  OFFLINE_AUTHZ_PROTOCOL_VERSION,
  OFFLINE_PROTOCOL_LIMITS,
  SUNROOF_ACTIONS,
  type SunroofAction,
} from './limits.js';
import { offlineAuthorizationPayloadSchema } from './schemas.js';
import type {
  LocalDeviceIdentity,
  OfflineAuthorizationPayload,
  OfflineGrant,
  SignedOfflineAuthorization,
  TemporalEvidence,
  TrustedIssuer,
} from './types.js';
import { assertAuthorizationTemporallyValid } from './time.js';

const ACTION_ORDER: Record<SunroofAction, number> = { CLOSE: 0, OPEN: 1, STOP: 2 };

function assertSortedUniqueActions(actions: readonly SunroofAction[]): SunroofAction[] {
  if (actions.length === 0 || actions.length > OFFLINE_PROTOCOL_LIMITS.maxActionsPerGrant) {
    throw new OfflineProtocolError('VALIDATION_ERROR', 'Invalid actions list size');
  }
  const seen = new Set<string>();
  let previous = -1;
  const normalized: SunroofAction[] = [];
  for (const action of actions) {
    if (!(SUNROOF_ACTIONS as readonly string[]).includes(action)) {
      throw new OfflineProtocolError('VALIDATION_ERROR', 'Unknown or forbidden action');
    }
    if (seen.has(action)) {
      throw new OfflineProtocolError('VALIDATION_ERROR', 'Duplicate action in grant');
    }
    const order = ACTION_ORDER[action];
    if (order < previous) {
      throw new OfflineProtocolError('VALIDATION_ERROR', 'Actions must be sorted uniquely');
    }
    seen.add(action);
    previous = order;
    normalized.push(action);
  }
  return normalized;
}

function assertSortedUniqueGrants(grants: readonly OfflineGrant[]): OfflineGrant[] {
  if (grants.length === 0 || grants.length > OFFLINE_PROTOCOL_LIMITS.maxModulesPerAuthorization) {
    throw new OfflineProtocolError('VALIDATION_ERROR', 'Invalid grants list size');
  }
  const normalized: OfflineGrant[] = [];
  let previousModuleId: string | undefined;
  for (const grant of grants) {
    const moduleId = assertObjectId(grant.moduleId, 'moduleId');
    if (previousModuleId !== undefined && moduleId <= previousModuleId) {
      throw new OfflineProtocolError(
        'VALIDATION_ERROR',
        'Grants must be uniquely sorted by moduleId ascending',
      );
    }
    if (grant.moduleKind !== 'SUNROOF') {
      throw new OfflineProtocolError(
        'VALIDATION_ERROR',
        'Only SUNROOF moduleKind is allowed in v1',
      );
    }
    normalized.push({
      moduleId,
      moduleKind: 'SUNROOF',
      capabilityKey: assertCapabilityKey(grant.capabilityKey),
      capabilityVersion: assertSafePositiveInteger(grant.capabilityVersion, 'capabilityVersion'),
      configurationVersion: assertSafePositiveInteger(
        grant.configurationVersion,
        'configurationVersion',
      ),
      actions: assertSortedUniqueActions(grant.actions),
    });
    previousModuleId = moduleId;
  }
  return normalized;
}

function parseAuthzPayload(input: OfflineAuthorizationPayload): OfflineAuthorizationPayload {
  const parsed = offlineAuthorizationPayloadSchema.safeParse(input);
  if (!parsed.success) {
    throw new OfflineProtocolError(
      'VALIDATION_ERROR',
      'Authorization payload failed schema validation',
    );
  }
  return parsed.data;
}

export function normalizeOfflineAuthorizationPayload(
  input: OfflineAuthorizationPayload,
): OfflineAuthorizationPayload {
  const parsed = parseAuthzPayload(input);
  if (parsed.protocolVersion !== OFFLINE_AUTHZ_PROTOCOL_VERSION) {
    throw new OfflineProtocolError('VALIDATION_ERROR', 'Unsupported authorization protocolVersion');
  }
  if (parsed.authorizationMode !== 'OFFLINE') {
    throw new OfflineProtocolError('VALIDATION_ERROR', 'authorizationMode must be OFFLINE');
  }
  const issuedAt = assertUnixSeconds(parsed.issuedAt, 'issuedAt');
  const notBefore = assertUnixSeconds(parsed.notBefore, 'notBefore');
  const expiresAt = assertUnixSeconds(parsed.expiresAt, 'expiresAt');
  if (!(issuedAt <= notBefore && notBefore < expiresAt)) {
    throw new OfflineProtocolError('VALIDATION_ERROR', 'Require issuedAt <= notBefore < expiresAt');
  }
  if (expiresAt - issuedAt > OFFLINE_PROTOCOL_LIMITS.maxAuthorizationLifetimeSeconds) {
    throw new OfflineProtocolError(
      'VALIDATION_ERROR',
      'Authorization lifetime exceeds 86400 seconds',
    );
  }
  const phoneKey = parseP256PublicKeyBase64Url(parsed.phonePublicKey);
  assertFingerprintMatches(
    phoneKey,
    assertFingerprint(parsed.phoneKeyFingerprint, 'phoneKeyFingerprint'),
  );

  return {
    protocolVersion: OFFLINE_AUTHZ_PROTOCOL_VERSION,
    authorizationId: assertOpaqueId(parsed.authorizationId, 'authorizationId'),
    issuerId: assertOpaqueId(parsed.issuerId, 'issuerId'),
    issuerKeyId: assertOpaqueId(parsed.issuerKeyId, 'issuerKeyId'),
    authorizationMode: 'OFFLINE',
    userId: assertObjectId(parsed.userId, 'userId'),
    membershipId: assertObjectId(parsed.membershipId, 'membershipId'),
    mobileDeviceId: assertOpaqueId(parsed.mobileDeviceId, 'mobileDeviceId'),
    phoneKeyId: assertOpaqueId(parsed.phoneKeyId, 'phoneKeyId'),
    phonePublicKey: phoneKey.spkiDerBase64Url,
    phoneKeyFingerprint: phoneKey.fingerprint,
    vehicleId: assertObjectId(parsed.vehicleId, 'vehicleId'),
    deviceId: assertObjectId(parsed.deviceId, 'deviceId'),
    deviceCredentialId: assertObjectId(parsed.deviceCredentialId, 'deviceCredentialId'),
    deviceCredentialFingerprint: assertFingerprint(
      parsed.deviceCredentialFingerprint,
      'deviceCredentialFingerprint',
    ),
    securityEpoch: assertSafeNonNegativeInteger(parsed.securityEpoch, 'securityEpoch'),
    grants: assertSortedUniqueGrants(parsed.grants),
    issuedAt,
    notBefore,
    expiresAt,
  };
}

export function buildOfflineAuthorizationCanonicalMessage(
  payload: OfflineAuthorizationPayload,
): Buffer {
  const normalized = normalizeOfflineAuthorizationPayload(payload);
  const lines: string[] = [
    normalized.protocolVersion,
    normalized.authorizationId,
    normalized.issuerId,
    normalized.issuerKeyId,
    normalized.authorizationMode,
    normalized.userId,
    normalized.membershipId,
    normalized.mobileDeviceId,
    normalized.phoneKeyId,
    normalized.phonePublicKey,
    normalized.phoneKeyFingerprint,
    normalized.vehicleId,
    normalized.deviceId,
    normalized.deviceCredentialId,
    normalized.deviceCredentialFingerprint,
    String(normalized.securityEpoch),
    String(normalized.grants.length),
  ];
  for (const grant of normalized.grants) {
    lines.push(
      grant.moduleId,
      grant.moduleKind,
      grant.capabilityKey,
      String(grant.capabilityVersion),
      String(grant.configurationVersion),
      String(grant.actions.length),
      ...grant.actions,
    );
  }
  lines.push(
    String(normalized.issuedAt),
    String(normalized.notBefore),
    String(normalized.expiresAt),
  );
  return buildCanonicalMessage(lines);
}

export function hashOfflineAuthorization(payload: OfflineAuthorizationPayload): string {
  return sha256DigestLine(buildOfflineAuthorizationCanonicalMessage(payload));
}

export function signOfflineAuthorization(
  payload: OfflineAuthorizationPayload,
  issuerPrivateKey: KeyObject,
): SignedOfflineAuthorization {
  const normalized = normalizeOfflineAuthorizationPayload(payload);
  const message = buildOfflineAuthorizationCanonicalMessage(normalized);
  return { payload: normalized, signature: signEd25519(message, issuerPrivateKey) };
}

export interface VerifyOfflineAuthorizationInput {
  readonly signed: SignedOfflineAuthorization;
  readonly trustedIssuer: TrustedIssuer;
  readonly localDevice: LocalDeviceIdentity;
  readonly temporal: TemporalEvidence;
}

export interface VerifiedOfflineAuthorization {
  readonly payload: OfflineAuthorizationPayload;
  readonly authorizationHash: string;
  readonly canonicalMessage: Buffer;
}

/**
 * Verifies an offline authorization against an independent trust context.
 * Issuer keys and local device identity MUST come from the verifier, not solely from the envelope.
 */
export function verifyOfflineAuthorization(
  input: VerifyOfflineAuthorizationInput,
): VerifiedOfflineAuthorization {
  const payload = normalizeOfflineAuthorizationPayload(input.signed.payload);
  if (
    payload.issuerId !== input.trustedIssuer.issuerId ||
    payload.issuerKeyId !== input.trustedIssuer.issuerKeyId
  ) {
    throw new OfflineProtocolError('TRUST_CONTEXT_MISMATCH', 'Issuer identity mismatch');
  }
  if (payload.securityEpoch !== input.localDevice.securityEpoch) {
    throw new OfflineProtocolError(
      'EPOCH_REJECTED',
      'Authorization securityEpoch does not match the local reconciled epoch',
    );
  }
  if (
    payload.vehicleId !== input.localDevice.vehicleId ||
    payload.deviceId !== input.localDevice.deviceId ||
    payload.deviceCredentialId !== input.localDevice.deviceCredentialId ||
    payload.deviceCredentialFingerprint !== input.localDevice.deviceCredentialFingerprint
  ) {
    throw new OfflineProtocolError(
      'TRUST_CONTEXT_MISMATCH',
      'Authorization is not bound to this device credential',
    );
  }

  const issuerKey = parseEd25519PublicKeyBase64Url(input.trustedIssuer.publicKeySpkiDerBase64Url);
  const message = buildOfflineAuthorizationCanonicalMessage(payload);
  verifyEd25519(message, input.signed.signature, issuerKey.keyObject);
  assertAuthorizationTemporallyValid(payload, input.temporal);

  return {
    payload,
    authorizationHash: sha256DigestLine(message),
    canonicalMessage: message,
  };
}

export function grantAllowsAction(
  payload: OfflineAuthorizationPayload,
  moduleId: string,
  action: SunroofAction,
): OfflineGrant | null {
  const grant = payload.grants.find((entry) => entry.moduleId === moduleId);
  if (!grant) return null;
  return grant.actions.includes(action) ? grant : null;
}
