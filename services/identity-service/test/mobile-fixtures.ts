import { createPublicKey, generateKeyPairSync, randomBytes, type KeyObject } from 'node:crypto';
import { encodeBase64Url, signP256Sha256IeeeP1363LowS } from '@pichu/device-protocol';
import { parseMobilePublicKey } from '../src/security/mobile-crypto.js';

/** Test-only phone key pair. The private key never leaves the test process. */
export interface TestPhoneKey {
  readonly privateKey: KeyObject;
  /** Canonical unpadded base64url SPKI DER (what a phone sends). */
  readonly publicKey: string;
  readonly fingerprint: string;
  sign(message: Buffer): string;
}

export function createTestPhoneKey(): TestPhoneKey {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const spki = encodeBase64Url(publicKey.export({ type: 'spki', format: 'der' }));
  const parsed = parseMobilePublicKey(spki);
  return {
    privateKey,
    publicKey: parsed.publicKey,
    fingerprint: parsed.fingerprint,
    sign: (message) => signP256Sha256IeeeP1363LowS(message, privateKey),
  };
}

export function publicKeyObject(publicKeyBase64Url: string): KeyObject {
  return createPublicKey({
    key: Buffer.from(publicKeyBase64Url, 'base64url'),
    format: 'der',
    type: 'spki',
  });
}

export function randomObjectIdHex(): string {
  return randomBytes(12).toString('hex');
}
