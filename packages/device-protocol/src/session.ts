import {
  hashOfflineAuthorization,
  verifyOfflineAuthorization,
  type VerifiedOfflineAuthorization,
} from './authz.js';
import { hashSessionTranscript, verifyDeviceChallenge } from './challenge.js';
import { verifyOfflineCommand } from './command.js';
import { OfflineProtocolError } from './errors.js';
import { deepFreeze } from './freeze.js';
import { verifyProofOfPossession } from './pop.js';
import {
  admitChallengeOnce,
  admitCommand,
  assertNotReActuate,
  deviceCommandDedupKey,
  type PhysicalOutcome,
} from './replay.js';
import type {
  CommandAdmission,
  EstablishedOfflineSession,
  LocalDeviceIdentity,
  LocalModuleContext,
  SignedDeviceChallenge,
  SignedOfflineAuthorization,
  SignedOfflineCommand,
  SignedProofOfPossession,
  TemporalEvidence,
  TrustedIssuer,
  TrustedPhoneIdentity,
} from './types.js';

/**
 * Runtime registry of sessions created only by `establishOfflineSession`.
 * TypeScript brands are not a security boundary; this WeakSet is.
 */
const establishedSessions = new WeakSet<object>();

function assertSealedSession(session: EstablishedOfflineSession): void {
  if (!establishedSessions.has(session as object)) {
    throw new OfflineProtocolError(
      'TRUST_CONTEXT_MISMATCH',
      'Offline session was not established by establishOfflineSession; fabricated sessions are rejected',
    );
  }
}

/**
 * Completes the reference mutual-authentication flow:
 * verify authz → verify device challenge → consume challenge → verify PoP → seal session.
 *
 * An unverified authorization cannot become an effective session. A handcrafted challenge/session
 * object cannot skip challenge+PoP. Transcript hashes are derived here, never trusted from the
 * caller as an independent input.
 */
export function establishOfflineSession(input: {
  readonly signedAuthorization: SignedOfflineAuthorization;
  readonly trustedIssuer: TrustedIssuer;
  readonly localDevice: LocalDeviceIdentity;
  readonly phone: TrustedPhoneIdentity;
  readonly signedChallenge: SignedDeviceChallenge;
  readonly signedPop: SignedProofOfPossession;
  readonly temporal: TemporalEvidence;
  readonly consumedChallenges: ReadonlySet<string>;
}): {
  readonly session: EstablishedOfflineSession;
  readonly verifiedAuthorization: VerifiedOfflineAuthorization;
  readonly nextConsumedChallenges: ReadonlySet<string>;
} {
  const verifiedAuthorization = verifyOfflineAuthorization({
    signed: input.signedAuthorization,
    trustedIssuer: input.trustedIssuer,
    localDevice: input.localDevice,
    temporal: input.temporal,
  });

  // Phone identity in the signed authorization must match the verifier's expected phone binding.
  if (
    verifiedAuthorization.payload.phoneKeyId !== input.phone.phoneKeyId ||
    verifiedAuthorization.payload.phoneKeyFingerprint !== input.phone.phoneKeyFingerprint ||
    verifiedAuthorization.payload.phonePublicKey !== input.phone.phonePublicKeySpkiDerBase64Url ||
    verifiedAuthorization.payload.mobileDeviceId !== input.phone.mobileDeviceId
  ) {
    throw new OfflineProtocolError(
      'TRUST_CONTEXT_MISMATCH',
      'Authorization phone binding does not match the expected trusted phone context',
    );
  }

  const challengePayload = verifyDeviceChallenge({
    signed: input.signedChallenge,
    expectedAuthorizationHash: verifiedAuthorization.authorizationHash,
    expectedAuthorizationId: verifiedAuthorization.payload.authorizationId,
    localDevice: input.localDevice,
    phone: input.phone,
    authorizationExpiresAt: verifiedAuthorization.payload.expiresAt,
    temporal: input.temporal,
  });

  if (challengePayload.phoneNonce !== input.signedChallenge.payload.phoneNonce) {
    throw new OfflineProtocolError('TRUST_CONTEXT_MISMATCH', 'Challenge phoneNonce mismatch');
  }

  const challengeAdmission = admitChallengeOnce({
    challenge: challengePayload.challenge,
    consumedChallenges: input.consumedChallenges,
    challengeNotAfter: challengePayload.challengeNotAfter,
    latestTrustedSeconds: input.temporal.latestTrustedSeconds,
  });
  if (challengeAdmission.status !== 'ACCEPT') {
    throw new OfflineProtocolError(
      'REPLAY_REJECTED',
      `Challenge not admitted: ${challengeAdmission.reason}`,
    );
  }

  verifyProofOfPossession({
    signed: input.signedPop,
    challenge: challengePayload,
    phone: input.phone,
    temporal: input.temporal,
  });

  const { transcriptHash } = hashSessionTranscript(challengePayload);
  if (input.signedPop.payload.transcriptHash !== transcriptHash) {
    throw new OfflineProtocolError(
      'TRUST_CONTEXT_MISMATCH',
      'PoP transcriptHash does not match the reconstructed session transcript',
    );
  }

  const session = deepFreeze({
    authorization: verifiedAuthorization.payload,
    authorizationHash: verifiedAuthorization.authorizationHash,
    challenge: challengePayload,
    transcriptHash,
    phone: {
      phoneKeyId: input.phone.phoneKeyId,
      phoneKeyFingerprint: input.phone.phoneKeyFingerprint,
      phonePublicKeySpkiDerBase64Url: input.phone.phonePublicKeySpkiDerBase64Url,
      mobileDeviceId: input.phone.mobileDeviceId,
    },
    localDevice: {
      vehicleId: input.localDevice.vehicleId,
      deviceId: input.localDevice.deviceId,
      deviceCredentialId: input.localDevice.deviceCredentialId,
      deviceCredentialFingerprint: input.localDevice.deviceCredentialFingerprint,
      devicePublicKeySpkiDerBase64Url: input.localDevice.devicePublicKeySpkiDerBase64Url,
      securityEpoch: input.localDevice.securityEpoch,
    },
  }) as EstablishedOfflineSession;

  establishedSessions.add(session as object);
  return {
    session,
    verifiedAuthorization,
    nextConsumedChallenges: challengeAdmission.nextConsumedChallenges,
  };
}

export function isEstablishedOfflineSession(value: unknown): value is EstablishedOfflineSession {
  return typeof value === 'object' && value !== null && establishedSessions.has(value);
}

/**
 * Reference command path: sealed session + current trusted context + crypto verify + admission.
 * Re-validates temporal evidence, local epoch/credential, and module context on every command.
 * Does not update trusted context from authorization/session contents.
 */
export function verifyAndAdmitOfflineCommand(input: {
  readonly session: EstablishedOfflineSession;
  readonly signedCommand: SignedOfflineCommand;
  /** Fresh local device view (epoch/credential may have changed since session establish). */
  readonly localDevice: LocalDeviceIdentity;
  readonly localModule: LocalModuleContext;
  readonly temporal: TemporalEvidence;
  /** Per-session monotonic sequence cursor (not cleared by authz rotation alone). */
  readonly nextExpectedSequence: number;
  /** Device-scoped durable registry; key = deviceCommandDedupKey(deviceId, commandId). */
  readonly commandRegistry: ReadonlyMap<string, string>;
}): {
  readonly admission: CommandAdmission;
  readonly nextExpectedSequence: number;
  readonly physicalGuidance: PhysicalOutcome | 'DO_NOT_ACTUATE';
} {
  assertSealedSession(input.session);

  if (
    input.localDevice.deviceId !== input.session.localDevice.deviceId ||
    input.localDevice.vehicleId !== input.session.localDevice.vehicleId ||
    input.localDevice.deviceCredentialId !== input.session.localDevice.deviceCredentialId ||
    input.localDevice.deviceCredentialFingerprint !==
      input.session.localDevice.deviceCredentialFingerprint ||
    input.localDevice.securityEpoch !== input.session.localDevice.securityEpoch ||
    input.localDevice.securityEpoch !== input.session.authorization.securityEpoch
  ) {
    throw new OfflineProtocolError(
      'EPOCH_REJECTED',
      'Local device credential/epoch no longer matches the established session',
    );
  }

  // authorizationHash must still match the sealed payload (detect mutation attempts on thawed copies)
  const liveHash = hashOfflineAuthorization(input.session.authorization);
  if (liveHash !== input.session.authorizationHash) {
    throw new OfflineProtocolError(
      'TRUST_CONTEXT_MISMATCH',
      'Authorization object diverged from the hash sealed at session establishment',
    );
  }

  const payload = verifyOfflineCommand({
    signed: input.signedCommand,
    authorization: input.session.authorization,
    challenge: input.session.challenge,
    phone: input.session.phone,
    localModule: input.localModule,
    temporal: input.temporal,
  });

  if (
    payload.transcriptHash !== input.session.transcriptHash ||
    payload.sessionId !== input.session.challenge.sessionId ||
    payload.authorizationId !== input.session.authorization.authorizationId ||
    payload.authorizationHash !== input.session.authorizationHash
  ) {
    throw new OfflineProtocolError(
      'TRUST_CONTEXT_MISMATCH',
      'Command does not bind the sealed session transcript',
    );
  }

  const admission = admitCommand({
    payload,
    nextExpectedSequence: input.nextExpectedSequence,
    commandRegistry: input.commandRegistry,
  });

  if (admission.status === 'ACCEPT_NEW') {
    return {
      admission,
      nextExpectedSequence: admission.nextSequence,
      // Actuation outcome is known only after durable consume+actuate; power loss ⇒ UNCERTAIN.
      physicalGuidance: 'UNCERTAIN',
    };
  }
  if (admission.status === 'IDEMPOTENT_REPLAY') {
    return {
      admission,
      nextExpectedSequence: input.nextExpectedSequence,
      physicalGuidance: 'DO_NOT_ACTUATE',
    };
  }
  assertNotReActuate(admission);
  return {
    admission,
    nextExpectedSequence: input.nextExpectedSequence,
    physicalGuidance: 'DO_NOT_ACTUATE',
  };
}

export { deviceCommandDedupKey };
