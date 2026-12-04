import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import {
  loadPkcs8PrivateKeyPem,
  parseEd25519PublicKeyBase64Url,
  parseP256PublicKeyBase64Url,
  type LocalDeviceIdentity,
  type OfflineAuthorizationPayload,
  type TrustedIssuer,
  type TrustedPhoneIdentity,
} from '../src/index.js';

const keysPath = fileURLToPath(new URL('../vectors/keys.json', import.meta.url));
const keysJson = JSON.parse(readFileSync(keysPath, 'utf8')) as {
  issuer: { privatePem: string; publicSpkiDerB64url: string; fingerprint: string };
  device: { privatePem: string; publicSpkiDerB64url: string; fingerprint: string };
  phone: { privatePem: string; publicSpkiDerB64url: string; fingerprint: string };
};

export const testKeys = {
  issuerPrivate: loadPkcs8PrivateKeyPem(keysJson.issuer.privatePem),
  devicePrivate: loadPkcs8PrivateKeyPem(keysJson.device.privatePem),
  phonePrivate: loadPkcs8PrivateKeyPem(keysJson.phone.privatePem),
  issuerPublic: parseEd25519PublicKeyBase64Url(keysJson.issuer.publicSpkiDerB64url),
  devicePublic: parseEd25519PublicKeyBase64Url(keysJson.device.publicSpkiDerB64url),
  phonePublic: parseP256PublicKeyBase64Url(keysJson.phone.publicSpkiDerB64url),
  raw: keysJson,
};

export const IDS = {
  issuerId: 'issuer-pichu-test-1',
  issuerKeyId: 'issuer-key-ed25519-1',
  authorizationId: 'authz-test-0001',
  userId: '507f1f77bcf86cd799439011',
  membershipId: '507f1f77bcf86cd799439012',
  mobileDeviceId: 'mobile-device-test-1',
  phoneKeyId: 'phone-key-p256-1',
  vehicleId: '507f1f77bcf86cd799439013',
  deviceId: '507f1f77bcf86cd799439014',
  deviceCredentialId: '507f1f77bcf86cd799439015',
  moduleId: '507f1f77bcf86cd799439016',
} as const;

export function baseAuthorization(
  overrides: Partial<OfflineAuthorizationPayload> = {},
): OfflineAuthorizationPayload {
  const issuedAt = 1_700_000_000;
  return {
    protocolVersion: 'pichu-offline-authz-v1',
    authorizationId: IDS.authorizationId,
    issuerId: IDS.issuerId,
    issuerKeyId: IDS.issuerKeyId,
    authorizationMode: 'OFFLINE',
    userId: IDS.userId,
    membershipId: IDS.membershipId,
    mobileDeviceId: IDS.mobileDeviceId,
    phoneKeyId: IDS.phoneKeyId,
    phonePublicKey: testKeys.phonePublic.spkiDerBase64Url,
    phoneKeyFingerprint: testKeys.phonePublic.fingerprint,
    vehicleId: IDS.vehicleId,
    deviceId: IDS.deviceId,
    deviceCredentialId: IDS.deviceCredentialId,
    deviceCredentialFingerprint: testKeys.devicePublic.fingerprint,
    securityEpoch: 7,
    grants: [
      {
        moduleId: IDS.moduleId,
        moduleKind: 'SUNROOF',
        capabilityKey: 'sunroof.main',
        capabilityVersion: 1,
        configurationVersion: 1,
        actions: ['CLOSE', 'OPEN', 'STOP'],
      },
    ],
    issuedAt,
    notBefore: issuedAt,
    expiresAt: issuedAt + 28_800,
    ...overrides,
  };
}

export function trustedIssuer(): TrustedIssuer {
  return {
    issuerId: IDS.issuerId,
    issuerKeyId: IDS.issuerKeyId,
    publicKeySpkiDerBase64Url: testKeys.issuerPublic.spkiDerBase64Url,
  };
}

export function localDevice(): LocalDeviceIdentity {
  return {
    vehicleId: IDS.vehicleId,
    deviceId: IDS.deviceId,
    deviceCredentialId: IDS.deviceCredentialId,
    deviceCredentialFingerprint: testKeys.devicePublic.fingerprint,
    devicePublicKeySpkiDerBase64Url: testKeys.devicePublic.spkiDerBase64Url,
    securityEpoch: 7,
  };
}

export function trustedPhone(): TrustedPhoneIdentity {
  return {
    phoneKeyId: IDS.phoneKeyId,
    phoneKeyFingerprint: testKeys.phonePublic.fingerprint,
    phonePublicKeySpkiDerBase64Url: testKeys.phonePublic.spkiDerBase64Url,
    mobileDeviceId: IDS.mobileDeviceId,
  };
}

export function temporalAt(seconds: number) {
  return { earliestTrustedSeconds: seconds, latestTrustedSeconds: seconds };
}
