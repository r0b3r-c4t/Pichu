import type { ClientSession, Types } from 'mongoose';
import type { DeviceCapabilityInvalidationReason } from '@pichu/contracts';
import { DeviceCapabilityChallengeModel } from '../models/device-capability-challenge.model.js';
import { DeviceCapabilityManifestModel } from '../models/device-capability-manifest.model.js';

/**
 * Invalidates capability evidence inside the caller's lifecycle transaction. With
 * `signingCredentialId`, only the CURRENT manifest signed by that credential and the pending
 * challenges bound to it are affected, so revoking a historical credential never disturbs
 * evidence signed by the current one. Already terminal manifests are never rewritten.
 */
export async function invalidateDeviceCapabilityEvidenceInSession(
  params: {
    readonly deviceId: Types.ObjectId;
    readonly reason: DeviceCapabilityInvalidationReason;
    readonly signingCredentialId?: Types.ObjectId;
  },
  session: ClientSession,
  now: Date,
): Promise<void> {
  const credentialScope =
    params.signingCredentialId === undefined ? {} : { credentialId: params.signingCredentialId };
  await Promise.all([
    DeviceCapabilityManifestModel.updateMany(
      { deviceId: params.deviceId, status: 'CURRENT', ...credentialScope },
      { $set: { status: 'INVALIDATED', invalidatedAt: now, invalidationReason: params.reason } },
      { session },
    ),
    DeviceCapabilityChallengeModel.updateMany(
      { deviceId: params.deviceId, usedAt: null, ...credentialScope },
      { $set: { usedAt: now } },
      { session },
    ),
  ]);
}
