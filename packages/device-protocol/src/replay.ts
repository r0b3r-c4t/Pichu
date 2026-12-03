import { createHash } from 'node:crypto';
import { buildOfflineCommandCanonicalMessage } from './command.js';
import { assertObjectId, assertOpaqueId } from './encoding.js';
import { OfflineProtocolError } from './errors.js';
import type { ChallengeAdmission, CommandAdmission, OfflineCommandPayload } from './types.js';

/**
 * Pure reference transitions for anti-replay. These in-memory structures are NOT durable
 * protection. Firmware must persist challenge consumption and command admission atomically
 * (or with well-defined crash semantics) before actuation. Power loss between consume, actuate,
 * and confirm can leave physical outcome uncertain — represented explicitly, never hidden.
 *
 * Domains are independent from ReportedState bootCounter/sequence.
 *
 * ## Dedup namespaces (reference)
 *
 * | State | Key | Scope | Retention (future firmware) |
 * | --- | --- | --- | --- |
 * | Challenge consume | challenge (32 B nonce) | device-local | until challengeNotAfter (+ skew) |
 * | Session | sessionId | binds transcript; not a command dedup key | until sessionNotAfter |
 * | Sequence | nextExpectedSequence | **per established session** | session lifetime |
 * | CommandId | `deviceCommandDedupKey(deviceId, commandId)` | **device-wide** across sessions/authz | ≥ max authz lifetime (86400s) minimum; preferably until reboot epoch change policy |
 * | AuthorizationId | sealed in session; not a command dedup dimension | session bind | — |
 * | Command content hash | value stored under command key | detects same id / different body | with commandId entry |
 *
 * Changing session or authorization MUST NOT clear the device command registry. Otherwise a new
 * session would silently re-admit an already consumed commandId.
 */

export function deviceCommandDedupKey(deviceId: string, commandId: string): string {
  return `device:${assertObjectId(deviceId, 'deviceId')}:command:${assertOpaqueId(commandId, 'commandId')}`;
}

export function admitChallengeOnce(input: {
  readonly challenge: string;
  readonly consumedChallenges: ReadonlySet<string>;
  readonly challengeNotAfter: number;
  readonly latestTrustedSeconds: number;
}): ChallengeAdmission {
  if (input.latestTrustedSeconds >= input.challengeNotAfter) {
    return { status: 'REJECT', reason: 'EXPIRED' };
  }
  if (input.consumedChallenges.has(input.challenge)) {
    return { status: 'REJECT', reason: 'REPLAY' };
  }
  const next = new Set(input.consumedChallenges);
  next.add(input.challenge);
  return { status: 'ACCEPT', nextConsumedChallenges: next };
}

export function commandContentHash(payload: OfflineCommandPayload): string {
  return `sha256:${createHash('sha256')
    .update(buildOfflineCommandCanonicalMessage(payload))
    .digest('hex')}`;
}

/**
 * Admits a command against a per-session sequence cursor and a **device-scoped** commandId registry.
 *
 * - New commandId with sequence == nextExpected: ACCEPT_NEW
 * - Same device+commandId and identical content hash: IDEMPOTENT_REPLAY (do not re-actuate)
 * - Same device+commandId different content: REJECT COMMAND_CONFLICT
 * - Wrong sequence for a new commandId: REJECT SEQUENCE
 *
 * Exact replay must not re-admit actuation. Loss of a response does not authorize an automatic
 * additional execution. If physical outcome is uncertain after a crash, callers must record
 * `UNCERTAIN` rather than invent success.
 */
export function admitCommand(input: {
  readonly payload: OfflineCommandPayload;
  readonly nextExpectedSequence: number;
  /** Device-scoped registry: key = deviceCommandDedupKey(deviceId, commandId) → content hash */
  readonly commandRegistry: ReadonlyMap<string, string>;
}): CommandAdmission {
  const contentHash = commandContentHash(input.payload);
  const key = deviceCommandDedupKey(input.payload.deviceId, input.payload.commandId);
  const previous = input.commandRegistry.get(key);
  if (previous !== undefined) {
    if (previous === contentHash) {
      return {
        status: 'IDEMPOTENT_REPLAY',
        note: 'Exact commandId and content seen before; do not re-actuate',
      };
    }
    return { status: 'REJECT', reason: 'COMMAND_CONFLICT' };
  }
  if (input.payload.sequence !== input.nextExpectedSequence) {
    return { status: 'REJECT', reason: 'SEQUENCE' };
  }
  const nextCommandIds = new Map(input.commandRegistry);
  nextCommandIds.set(key, contentHash);
  return {
    status: 'ACCEPT_NEW',
    nextSequence: input.nextExpectedSequence + 1,
    nextCommandIds,
  };
}

export type PhysicalOutcome = 'SUCCESS' | 'FAILURE' | 'UNCERTAIN';

export function assertNotReActuate(admission: CommandAdmission): void {
  if (admission.status === 'IDEMPOTENT_REPLAY') {
    throw new OfflineProtocolError(
      'REPLAY_REJECTED',
      'Exact command replay must not re-actuate; at most return the prior uncertain/known outcome',
    );
  }
  if (admission.status === 'REJECT') {
    throw new OfflineProtocolError('REPLAY_REJECTED', `Command rejected: ${admission.reason}`);
  }
}
