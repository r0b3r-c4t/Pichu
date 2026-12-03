import { assertSafeNonNegativeInteger, assertUnixSeconds } from './encoding.js';
import { OfflineProtocolError } from './errors.js';
import { OFFLINE_PROTOCOL_LIMITS } from './limits.js';
import type { OfflineAuthorizationPayload, TemporalEvidence } from './types.js';

export function normalizeTemporalEvidence(evidence: TemporalEvidence): TemporalEvidence {
  const earliest = assertUnixSeconds(evidence.earliestTrustedSeconds, 'earliestTrustedSeconds');
  const latest = assertUnixSeconds(evidence.latestTrustedSeconds, 'latestTrustedSeconds');
  if (earliest > latest) {
    throw new OfflineProtocolError('TEMPORAL_UNCERTAINTY', 'Trusted time interval is inverted');
  }
  if (latest - earliest > OFFLINE_PROTOCOL_LIMITS.temporalSkewSeconds) {
    throw new OfflineProtocolError(
      'TEMPORAL_UNCERTAINTY',
      'Trusted time uncertainty exceeds the 5 second maximum skew',
    );
  }
  return { earliestTrustedSeconds: earliest, latestTrustedSeconds: latest };
}

/**
 * Pure temporal check. Never uses Date.now or envelope-declared "now".
 *
 * Rules:
 * - The entire trusted interval must lie within [notBefore, expiresAt).
 * - Skew never extends expiresAt and never permits execution before notBefore.
 * - Missing/invalid evidence fails closed (caller must not invoke without evidence).
 */
export function assertIntervalWithinValidity(
  validity: { readonly notBefore: number; readonly expiresAt: number },
  evidence: TemporalEvidence,
): void {
  const temporal = normalizeTemporalEvidence(evidence);
  const notBefore = assertUnixSeconds(validity.notBefore, 'notBefore');
  const expiresAt = assertUnixSeconds(validity.expiresAt, 'expiresAt');
  if (!(notBefore < expiresAt)) {
    throw new OfflineProtocolError('VALIDATION_ERROR', 'Invalid validity window');
  }
  if (temporal.earliestTrustedSeconds < notBefore) {
    throw new OfflineProtocolError(
      'AUTHORIZATION_NOT_YET_VALID',
      'Trusted time interval starts before notBefore',
    );
  }
  if (temporal.latestTrustedSeconds >= expiresAt) {
    throw new OfflineProtocolError(
      'AUTHORIZATION_EXPIRED',
      'Trusted time interval reaches or passes expiresAt',
    );
  }
}

export function assertAuthorizationTemporallyValid(
  payload: OfflineAuthorizationPayload,
  evidence: TemporalEvidence,
): void {
  assertIntervalWithinValidity(
    { notBefore: payload.notBefore, expiresAt: payload.expiresAt },
    evidence,
  );
}

export function assertChallengeTemporallyValid(
  challenge: { readonly challengeIssuedAt: number; readonly challengeNotAfter: number },
  evidence: TemporalEvidence,
): void {
  const issuedAt = assertUnixSeconds(challenge.challengeIssuedAt, 'challengeIssuedAt');
  const notAfter = assertUnixSeconds(challenge.challengeNotAfter, 'challengeNotAfter');
  if (notAfter - issuedAt > OFFLINE_PROTOCOL_LIMITS.challengeTtlSeconds) {
    throw new OfflineProtocolError('VALIDATION_ERROR', 'Challenge TTL exceeds 30 seconds');
  }
  assertIntervalWithinValidity({ notBefore: issuedAt, expiresAt: notAfter }, evidence);
}

export function assertSessionNotAfterBound(
  sessionNotAfter: number,
  authorizationExpiresAt: number,
): void {
  const sessionEnd = assertSafeNonNegativeInteger(sessionNotAfter, 'sessionNotAfter');
  const authExp = assertSafeNonNegativeInteger(authorizationExpiresAt, 'expiresAt');
  if (sessionEnd > authExp) {
    throw new OfflineProtocolError('SESSION_EXPIRED', 'Session must not outlive the authorization');
  }
}
