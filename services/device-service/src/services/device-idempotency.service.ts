import { createHash, timingSafeEqual } from 'node:crypto';
import { Types, type ClientSession } from 'mongoose';
import type { z } from 'zod';
import {
  deviceIdempotencyKeySchema,
  type DeviceCredentialRevocationReason,
  type InternalDeviceRecord,
} from '@pichu/contracts';
import type { InternalPrincipal } from '@pichu/internal-auth-adapters/types';
import { runInDeviceTransaction } from '../database/transaction.js';
import {
  DEVICE_IDEMPOTENCY_HASH_VERSION,
  DEVICE_IDEMPOTENCY_TTL_MS,
  DeviceIdempotencyRecordModel,
  type DeviceIdempotencyOperation,
  type DeviceIdempotencyReceipt,
  type DeviceIdempotencyRecord,
} from '../models/device-idempotency.model.js';
import {
  DeviceServiceError,
  duplicateKeyIndexName,
  isDuplicateKeyError,
  resolveAttemptNow,
  type DeviceClockOptions,
} from './device-errors.js';
import { loadInternalDeviceInSession } from './device-query.service.js';

function sha256Hex(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex');
}

export type CanonicalIdempotencyInput =
  | {
      readonly operationId: 'deviceCredentialRevoke';
      readonly vehicleId: string;
      readonly deviceId: string;
      readonly credentialId: string;
      readonly actorUserId: string;
      readonly actorMembershipId: string;
      readonly reason: DeviceCredentialRevocationReason;
    }
  | {
      readonly operationId: 'deviceCredentialRotate';
      readonly vehicleId: string;
      readonly deviceId: string;
      readonly actorUserId: string;
      readonly actorMembershipId: string;
      readonly challengeId: string;
      readonly challenge: string;
      readonly newFingerprint: string;
      readonly previousSignature: string;
      readonly newSignature: string;
    }
  | {
      readonly operationId: 'deviceCompromise';
      readonly vehicleId: string;
      readonly deviceId: string;
      readonly actorUserId: string;
      readonly actorMembershipId: string;
    }
  | {
      readonly operationId: 'deviceCapabilityManifestConfirm';
      readonly vehicleId: string;
      readonly deviceId: string;
      readonly actorUserId: string;
      readonly actorMembershipId: string;
      readonly challengeId: string;
      readonly challenge: string;
      /** Canonical manifest lines (`buildDeviceCapabilityManifestLines`), never raw JSON. */
      readonly manifestLines: readonly string[];
      readonly signature: string;
    };

/**
 * Computes a versioned, property-order-independent SHA-256 request digest over fixed canonical
 * tuples. Sensitive protocol artifacts (challenge nonces, Ed25519 signatures) are pre-hashed as
 * individual fixed-width digests and never persisted in cleartext.
 */
export function computeCanonicalIdempotencyRequestHash(input: CanonicalIdempotencyInput): string {
  let tuple: readonly string[];
  switch (input.operationId) {
    case 'deviceCredentialRevoke':
      tuple = [
        DEVICE_IDEMPOTENCY_HASH_VERSION,
        input.operationId,
        input.vehicleId,
        input.deviceId,
        input.credentialId,
        input.actorUserId,
        input.actorMembershipId,
        input.reason,
      ];
      break;
    case 'deviceCredentialRotate':
      tuple = [
        DEVICE_IDEMPOTENCY_HASH_VERSION,
        input.operationId,
        input.vehicleId,
        input.deviceId,
        input.actorUserId,
        input.actorMembershipId,
        input.challengeId,
        sha256Hex(input.challenge),
        input.newFingerprint,
        sha256Hex(input.previousSignature),
        sha256Hex(input.newSignature),
      ];
      break;
    case 'deviceCompromise':
      tuple = [
        DEVICE_IDEMPOTENCY_HASH_VERSION,
        input.operationId,
        input.vehicleId,
        input.deviceId,
        input.actorUserId,
        input.actorMembershipId,
      ];
      break;
    case 'deviceCapabilityManifestConfirm':
      tuple = [
        DEVICE_IDEMPOTENCY_HASH_VERSION,
        input.operationId,
        input.vehicleId,
        input.deviceId,
        input.actorUserId,
        input.actorMembershipId,
        input.challengeId,
        sha256Hex(input.challenge),
        sha256Hex(input.manifestLines.join('\n')),
        sha256Hex(input.signature),
      ];
      break;
  }
  return `sha256:${sha256Hex(JSON.stringify(tuple))}`;
}

function hashesMatchConstantTime(left: string, right: string): boolean {
  const leftBuf = Buffer.from(left, 'utf8');
  const rightBuf = Buffer.from(right, 'utf8');
  return leftBuf.length === rightBuf.length && timingSafeEqual(leftBuf, rightBuf);
}

function sameOptionalObjectId(left: Types.ObjectId | null, right: Types.ObjectId | null): boolean {
  if (left === null && right === null) return true;
  if (left === null || right === null) return false;
  return left.equals(right);
}

function conflict(message: string): DeviceServiceError {
  return new DeviceServiceError('IDEMPOTENCY_KEY_CONFLICT', message);
}

export function requireAuthenticatedIdempotencyKey(principal: InternalPrincipal): string {
  if (principal.sender !== 'vehicle-service') {
    throw new DeviceServiceError('UNTRUSTED_REVOCATION_ACTOR', 'Untrusted internal caller');
  }
  const parsed = deviceIdempotencyKeySchema.safeParse(principal.idempotencyKey);
  if (!parsed.success) {
    throw new DeviceServiceError(
      'INVALID_IDEMPOTENCY_KEY',
      'Idempotency-Key header is required and must be canonical',
    );
  }
  return parsed.data;
}

export interface IdempotentMutationContext<TReceipt extends DeviceIdempotencyReceipt> {
  readonly principal: InternalPrincipal;
  readonly operationId: DeviceIdempotencyOperation;
  readonly actorUserId: Types.ObjectId;
  readonly actorMembershipId: Types.ObjectId;
  readonly vehicleId: Types.ObjectId;
  readonly deviceId: Types.ObjectId;
  readonly targetCredentialId: Types.ObjectId | null;
  readonly requestHash: string;
  readonly receiptSchema: z.ZodType<TReceipt>;
}

export interface IdempotentMutationResult<TReceipt extends DeviceIdempotencyReceipt> {
  readonly replayed: boolean;
  readonly receipt: TReceipt;
  readonly currentDevice: InternalDeviceRecord;
}

export interface IdempotentMutationResultWithState<
  TReceipt extends DeviceIdempotencyReceipt,
  TState,
> extends IdempotentMutationResult<TReceipt> {
  readonly currentState: TState;
}

/** Loads additional LIVE state in the same transaction snapshot as `currentDevice`. */
export type LoadCurrentState<TState> = (
  session: ClientSession,
  now: Date,
  currentDevice: InternalDeviceRecord,
) => Promise<TState>;

async function resolveExistingIdempotentResult<TReceipt extends DeviceIdempotencyReceipt, TState>(
  existing: DeviceIdempotencyRecord,
  context: IdempotentMutationContext<TReceipt>,
  session: ClientSession,
  now: Date,
  loadCurrentState: LoadCurrentState<TState>,
): Promise<IdempotentMutationResultWithState<TReceipt, TState>> {
  if (existing.expiresAt.getTime() <= now.getTime()) {
    throw conflict('Idempotency-Key retention window has expired');
  }
  if (
    existing.operationId !== context.operationId ||
    !existing.actorMembershipId.equals(context.actorMembershipId) ||
    !existing.vehicleId.equals(context.vehicleId) ||
    !existing.deviceId.equals(context.deviceId) ||
    !sameOptionalObjectId(existing.targetCredentialId, context.targetCredentialId) ||
    existing.requestHashVersion !== DEVICE_IDEMPOTENCY_HASH_VERSION ||
    !hashesMatchConstantTime(existing.requestHash, context.requestHash)
  ) {
    throw conflict('Idempotency-Key was already used with a different request or context');
  }

  const parsedReceipt = context.receiptSchema.safeParse(existing.receipt);
  if (!parsedReceipt.success) {
    throw new DeviceServiceError(
      'INCONSISTENT_DEVICE_STATE',
      'Persisted idempotency receipt failed schema validation',
    );
  }

  const currentDevice = await loadInternalDeviceInSession(context.deviceId, session, now);
  if (!currentDevice || currentDevice.vehicleId !== String(context.vehicleId)) {
    throw new DeviceServiceError('DEVICE_NOT_FOUND', 'Device not found');
  }

  return {
    replayed: true,
    receipt: parsedReceipt.data,
    currentDevice,
    currentState: await loadCurrentState(session, now, currentDevice),
  };
}

/**
 * Executes a credential/security mutation idempotently inside a single `snapshot` transaction:
 * 1. Checks `(environment, sender, actorUserId, idempotencyKey)` FIRST.
 * 2. When a valid 24h receipt exists, verifies exact context + `requestHash`, then loads the LIVE
 *    `currentDevice` state (never returning a frozen historical `InternalDeviceRecord`).
 * 3. Otherwise runs `mutate(session, now)` and commits the mutation and immutable receipt atomically.
 * 4. Recovers cleanly from concurrent `E11000` collisions ONLY on `device_idempotency_key_unique`
 *    without masking `E11000` errors from any other collection or index.
 */
export async function executeIdempotentDeviceMutation<TReceipt extends DeviceIdempotencyReceipt>(
  context: IdempotentMutationContext<TReceipt>,
  mutate: (session: ClientSession, now: Date) => Promise<TReceipt>,
  options?: DeviceClockOptions,
): Promise<IdempotentMutationResult<TReceipt>> {
  const { replayed, receipt, currentDevice } = await executeIdempotentDeviceMutationWithState(
    context,
    mutate,
    async () => undefined,
    options,
  );
  return { replayed, receipt, currentDevice };
}

/** Same as `executeIdempotentDeviceMutation`, also returning live `currentState`. */
export async function executeIdempotentDeviceMutationWithState<
  TReceipt extends DeviceIdempotencyReceipt,
  TState,
>(
  context: IdempotentMutationContext<TReceipt>,
  mutate: (session: ClientSession, now: Date) => Promise<TReceipt>,
  loadCurrentState: LoadCurrentState<TState>,
  options?: DeviceClockOptions,
): Promise<IdempotentMutationResultWithState<TReceipt, TState>> {
  const idempotencyKey = requireAuthenticatedIdempotencyKey(context.principal);
  const keyFilter = {
    environment: context.principal.environment,
    sender: 'vehicle-service' as const,
    actorUserId: context.actorUserId,
    idempotencyKey,
  };

  try {
    return await runInDeviceTransaction(async (session) => {
      const now = resolveAttemptNow(options);
      const existing = await DeviceIdempotencyRecordModel.findOne(keyFilter)
        .session(session)
        .lean<DeviceIdempotencyRecord>();
      if (existing) {
        return resolveExistingIdempotentResult(existing, context, session, now, loadCurrentState);
      }

      const receipt = await mutate(session, now);
      const validatedReceipt = context.receiptSchema.parse(receipt);
      const expiresAt = new Date(now.getTime() + DEVICE_IDEMPOTENCY_TTL_MS);

      await DeviceIdempotencyRecordModel.create(
        [
          {
            ...keyFilter,
            operationId: context.operationId,
            actorMembershipId: context.actorMembershipId,
            vehicleId: context.vehicleId,
            deviceId: context.deviceId,
            targetCredentialId: context.targetCredentialId,
            requestHashVersion: DEVICE_IDEMPOTENCY_HASH_VERSION,
            requestHash: context.requestHash,
            receipt: validatedReceipt,
            createdAt: now,
            expiresAt,
          },
        ],
        { session },
      );

      const currentDevice = await loadInternalDeviceInSession(context.deviceId, session, now);
      if (!currentDevice || currentDevice.vehicleId !== String(context.vehicleId)) {
        throw new DeviceServiceError(
          'INCONSISTENT_DEVICE_STATE',
          'Mutated device missing or rebound inside transaction',
        );
      }

      return {
        replayed: false,
        receipt: validatedReceipt,
        currentDevice,
        currentState: await loadCurrentState(session, now, currentDevice),
      };
    });
  } catch (error) {
    if (
      isDuplicateKeyError(error) &&
      duplicateKeyIndexName(error) === 'device_idempotency_key_unique'
    ) {
      return runInDeviceTransaction(async (session) => {
        const now = resolveAttemptNow(options);
        const existing = await DeviceIdempotencyRecordModel.findOne(keyFilter)
          .session(session)
          .lean<DeviceIdempotencyRecord>();
        if (!existing) throw error;
        return resolveExistingIdempotentResult(existing, context, session, now, loadCurrentState);
      });
    }
    throw error;
  }
}
