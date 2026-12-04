import { Types, type ClientSession } from 'mongoose';
import type {
  MobileDeviceCurrent,
  MobileDeviceDetail,
  MobileDeviceSummary,
  MobileRecordedRevokeReason,
  MobileSecurityEvent,
  MobileSecurityEventType,
} from '@pichu/contracts';
import { MobileCredentialChallengeModel } from '../models/mobile-credential-challenge.model.js';
import {
  MobileCredentialEventModel,
  type MobileCredentialEvent,
  type MobileEventMetadata,
} from '../models/mobile-credential-event.model.js';
import { MobileCredentialModel, type MobileCredential } from '../models/mobile-credential.model.js';
import type { MobileDevice } from '../models/mobile-device.model.js';

export type DeviceRecord = MobileDevice & { _id: Types.ObjectId };
export type CredentialRecord = MobileCredential & { _id: Types.ObjectId };
export type EventRecord = MobileCredentialEvent & { _id: Types.ObjectId };

export function toSummary(device: DeviceRecord, credential: CredentialRecord): MobileDeviceSummary {
  return {
    mobileDeviceId: device._id.toHexString(),
    displayName: device.displayName,
    platform: device.platform,
    status: device.status,
    keyId: credential.keyId,
    fingerprint: credential.fingerprint,
    revision: device.revision,
    createdAt: device.createdAt.toISOString(),
    updatedAt: device.updatedAt.toISOString(),
    revokedAt: device.revokedAt ? device.revokedAt.toISOString() : null,
    revokedReason: device.revokeReason,
  };
}

/** `credential.publicKey` must have been selected. Public key material only; never private. */
export function toDetail(device: DeviceRecord, credential: CredentialRecord): MobileDeviceDetail {
  return {
    ...toSummary(device, credential),
    credentialId: credential._id.toHexString(),
    credentialStatus: credential.status,
    publicKey: credential.publicKey,
    securityGeneration: device.securityGeneration,
  };
}

/** Live authorization projection. Never includes public key material. */
export function toCurrent(
  device: DeviceRecord,
  credential: CredentialRecord | null,
): MobileDeviceCurrent {
  const usable = device.status === 'ACTIVE' && credential?.status === 'ACTIVE';
  return {
    usable,
    status: device.status,
    credentialStatus: credential?.status ?? null,
    credentialId: credential?._id.toHexString() ?? null,
    keyId: credential?.keyId ?? null,
    fingerprint: credential?.fingerprint ?? null,
    securityGeneration: device.securityGeneration,
    revision: device.revision,
  };
}

export function toSecurityEvent(event: EventRecord): MobileSecurityEvent {
  return {
    eventId: event._id.toHexString(),
    mobileDeviceId: event.mobileDeviceId.toHexString(),
    type: event.type,
    actorType: event.actorType,
    reason: event.reason,
    keyId: event.keyId,
    createdAt: event.createdAt.toISOString(),
  };
}

export interface AppendEventInput {
  readonly eventId: Types.ObjectId;
  readonly type: MobileSecurityEventType;
  readonly userId: Types.ObjectId;
  readonly mobileDeviceId: Types.ObjectId;
  readonly credentialId: Types.ObjectId | null;
  readonly keyId: string | null;
  readonly reason: MobileRecordedRevokeReason | null;
  /** `null` records a SYSTEM actor (no user session). */
  readonly actorSessionId: Types.ObjectId | null;
  readonly securityGeneration: number;
  readonly metadata?: MobileEventMetadata;
}

/** Appends one audit event inside the caller's transaction. Never record secrets in metadata. */
export async function appendMobileEvent(
  session: ClientSession,
  input: AppendEventInput,
): Promise<void> {
  await new MobileCredentialEventModel({
    _id: input.eventId,
    type: input.type,
    userId: input.userId,
    mobileDeviceId: input.mobileDeviceId,
    credentialId: input.credentialId,
    keyId: input.keyId,
    reason: input.reason,
    actorSessionId: input.actorSessionId,
    actorType: input.actorSessionId ? 'USER' : 'SYSTEM',
    securityGeneration: input.securityGeneration,
    metadata: { ...(input.metadata ?? {}) },
  }).save({ session });
}

/** Atomically revokes an ACTIVE credential. Returns whether this call performed the revocation. */
export async function revokeActiveCredential(
  session: ClientSession,
  credentialId: Types.ObjectId,
  now: Date,
  revocationEventId: Types.ObjectId,
): Promise<boolean> {
  const result = await MobileCredentialModel.updateOne(
    { _id: credentialId },
    { $set: { status: 'REVOKED', revokedAt: now, revocationEventId } },
    { session },
  );
  return result.matchedCount === 1;
}

/** Marks pending (unconsumed, not yet invalidated) challenges matching `filter` as invalid. */
export async function invalidatePendingChallenges(
  session: ClientSession,
  filter: Record<string, unknown>,
  now: Date,
): Promise<void> {
  await MobileCredentialChallengeModel.updateMany(
    { ...filter, consumedAt: null, invalidatedAt: null },
    { $set: { invalidatedAt: now } },
    { session },
  );
}

/* -------------------------------- Keyset cursors -------------------------------- */

const CURSOR_PATTERN = /^(\d{1,16}):([a-f0-9]{24})$/;

export function encodeCursor(createdAt: Date, id: Types.ObjectId): string {
  return Buffer.from(`${createdAt.getTime()}:${id.toHexString()}`, 'utf8').toString('base64url');
}

/** Returns `null` for anything that is not a cursor produced by `encodeCursor`. */
export function decodeCursor(cursor: string): { createdAt: Date; id: Types.ObjectId } | null {
  if (!/^[A-Za-z0-9_-]+$/.test(cursor)) return null;
  const match = CURSOR_PATTERN.exec(Buffer.from(cursor, 'base64url').toString('utf8'));
  if (!match) return null;
  const createdAt = new Date(Number(match[1]));
  if (Number.isNaN(createdAt.getTime())) return null;
  return { createdAt, id: new Types.ObjectId(match[2]!) };
}

/** Keyset condition for `sort({ createdAt: -1, _id: -1 })`. */
export function keysetFilter(cursor: { createdAt: Date; id: Types.ObjectId }) {
  return {
    $or: [
      { createdAt: { $lt: cursor.createdAt } },
      { createdAt: cursor.createdAt, _id: { $lt: cursor.id } },
    ],
  };
}
