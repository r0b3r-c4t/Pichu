import { Types } from 'mongoose';
import {
  DEVICE_STATE_REPORT_PROTOCOL_VERSION,
  internalDeviceStateReportVerifyRequestSchema,
  internalDeviceStateReportVerifyResponseSchema,
  type InternalDeviceStateReportVerifyResponse,
} from '@pichu/contracts';
import { runInDeviceTransaction } from '../database/transaction.js';
import { DeviceCredentialModel, isCredentialUsable } from '../models/device-credential.model.js';
import { verifyDeviceSignature } from '../security/device-public-key.js';
import {
  buildDeviceStateReportMessage,
  DeviceStateReportError,
  hashDeviceStateReportMessage,
} from '../security/device-state-report.js';
import { loadCapabilitiesForDeviceInSession } from './device-capability.service.js';
import { DeviceServiceError, resolveAttemptNow, type DeviceClockOptions } from './device-errors.js';
import { loadInternalDeviceInSession } from './device-query.service.js';

const OBJECT_ID_PATTERN = /^[a-f0-9]{24}$/;

function invalidReport(detail: string): DeviceServiceError {
  return new DeviceServiceError('INVALID_STATE_REPORT', detail);
}

/**
 * Verifies a device-signed `pichu-device-state-report-v1` envelope on behalf of Automation.
 *
 * Device checks, in one read-only `snapshot` transaction: the path identities equal the signed
 * ones; the device is a linked ACTIVE device of the vehicle; the signing credential is the
 * device's CURRENT ACTIVE credential (not revoked, not expired) and its fingerprint matches the
 * signed one; the Ed25519 signature verifies over the canonical message rebuilt here from the
 * parsed fields (never from client bytes); and the device's capability evidence is VERIFIED,
 * operational and declares the module's expected capability.
 *
 * This operation never writes: it does not touch `lastSeenAt`, `updatedAt`, challenges or
 * manifests, so a verification can neither refresh connectivity telemetry nor be replayed to
 * mutate Device state. It also does not de-duplicate reports; replay and ordering belong to the
 * owner of the reported state (Automation).
 *
 * TOCTOU: the result is a point-in-time statement valid at `evaluatedAt`. A revocation,
 * credential rotation or compromise committed after this snapshot but before Automation commits
 * the report cannot be observed by this call. That window is accepted by design (Device and
 * Automation own separate databases and cannot share a transaction); consequently an accepted
 * report only asserts "authentic as of its verification", never current validity. Consumers must
 * re-evaluate current device, credential and capability evidence at read time and must not treat
 * a stored report as proof that the device is still trusted.
 */
export async function verifyDeviceStateReport(
  input: { vehicleId: string; deviceId: string; request: unknown },
  options: DeviceClockOptions = {},
): Promise<InternalDeviceStateReportVerifyResponse> {
  if (!OBJECT_ID_PATTERN.test(input.vehicleId) || !OBJECT_ID_PATTERN.test(input.deviceId)) {
    throw new DeviceServiceError('DEVICE_NOT_FOUND', 'Invalid identifier');
  }
  const parsedRequest = internalDeviceStateReportVerifyRequestSchema.safeParse(input.request);
  if (!parsedRequest.success) throw invalidReport('Invalid state report verification request');
  const { envelope, expectedCapability } = parsedRequest.data;
  if (envelope.vehicleId !== input.vehicleId || envelope.deviceId !== input.deviceId) {
    throw invalidReport('Report identity does not match the requested device');
  }

  const { signature, ...signedFields } = envelope;
  let message: Buffer;
  try {
    message = buildDeviceStateReportMessage(signedFields);
  } catch (error) {
    if (error instanceof DeviceStateReportError) {
      throw invalidReport('Invalid canonical state report');
    }
    throw error;
  }
  const messageHash = hashDeviceStateReportMessage(message);
  const deviceId = new Types.ObjectId(input.deviceId);
  const credentialId = new Types.ObjectId(envelope.credentialId);

  return runInDeviceTransaction(async (session) => {
    const now = resolveAttemptNow(options);
    const device = await loadInternalDeviceInSession(deviceId, session, now);
    if (!device || device.vehicleId !== input.vehicleId) {
      throw new DeviceServiceError('DEVICE_NOT_FOUND', 'Device not found');
    }
    if (device.status === 'REVOKED') {
      throw new DeviceServiceError('DEVICE_REVOKED', 'Revoked devices cannot report state');
    }
    if (device.status === 'COMPROMISED') {
      throw new DeviceServiceError('DEVICE_COMPROMISED', 'Compromised devices cannot report state');
    }
    if (device.status !== 'ACTIVE') {
      throw new DeviceServiceError(
        'DEVICE_NOT_OPERATIONAL',
        'Only linked ACTIVE devices can report state',
      );
    }

    const selected = device.credential;
    const unavailable = () =>
      new DeviceServiceError(
        'CREDENTIAL_UNAVAILABLE',
        'Signing credential is not the current usable device credential',
      );
    if (
      selected.credentialId !== envelope.credentialId ||
      selected.fingerprint !== envelope.credentialFingerprint ||
      selected.status !== 'ACTIVE' ||
      !selected.usable
    ) {
      throw unavailable();
    }
    // The public key is read only here; it is never copied into the response or logs.
    const credential = await DeviceCredentialModel.findOne({
      _id: credentialId,
      deviceId,
      status: 'ACTIVE',
      revokedAt: null,
      revocationId: null,
    })
      .select('+publicKey')
      .session(session);
    if (
      !credential ||
      !isCredentialUsable(credential, now) ||
      credential.fingerprint !== envelope.credentialFingerprint
    ) {
      throw unavailable();
    }
    if (!verifyDeviceSignature(credential.publicKey, message, signature)) {
      throw new DeviceServiceError('INVALID_PROOF', 'Invalid device state report signature');
    }

    const capabilities = await loadCapabilitiesForDeviceInSession(device, session, now);
    const evidence = capabilities.evidence;
    const manifest = evidence.manifest;
    const capability = manifest?.capabilities.find(
      (item) =>
        item.capabilityKey === expectedCapability.capabilityKey &&
        item.kind === expectedCapability.kind,
    );
    if (
      evidence.status !== 'VERIFIED' ||
      !evidence.operational ||
      manifest === null ||
      capability === undefined ||
      manifest.credentialId !== envelope.credentialId ||
      manifest.credentialFingerprint !== envelope.credentialFingerprint
    ) {
      throw new DeviceServiceError(
        'CAPABILITY_EVIDENCE_UNAVAILABLE',
        'Device lacks current verified evidence for the expected capability',
      );
    }

    const response = internalDeviceStateReportVerifyResponseSchema.safeParse({
      verified: true,
      protocol: DEVICE_STATE_REPORT_PROTOCOL_VERSION,
      messageHash,
      deviceId: device.deviceId,
      vehicleId: device.vehicleId,
      moduleId: envelope.moduleId,
      credentialId: selected.credentialId,
      fingerprint: selected.fingerprint,
      credentialStatus: selected.status,
      deviceStatus: device.status,
      capabilityEvidenceStatus: evidence.status,
      capabilityKey: capability.capabilityKey,
      capabilityKind: capability.kind,
      capabilityVersion: capability.capabilityVersion,
      capabilityManifestId: manifest.manifestId,
      evaluatedAt: now.toISOString(),
    });
    if (!response.success) {
      throw new DeviceServiceError(
        'INCONSISTENT_DEVICE_STATE',
        'State report verification failed canonical output validation',
      );
    }
    return response.data;
  });
}
