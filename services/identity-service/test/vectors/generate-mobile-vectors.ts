/**
 * Regenerates `mobile-register-v1.json` and `mobile-rotate-v1.json`.
 *
 *   pnpm --filter @pichu/identity-service exec tsx test/vectors/generate-mobile-vectors.ts
 *
 * The vectors pin the normative TKT-023 canonical messages: any change to
 * `src/security/mobile-crypto.ts` that alters a line or the signed bytes breaks
 * `mobile-crypto.test.ts`. The private keys are throwaway test keys.
 */
import { createHash, generateKeyPairSync } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { encodeBase64Url, signP256Sha256IeeeP1363LowS } from '@pichu/device-protocol';
import {
  buildMobileRegisterMessage,
  buildMobileRotateMessage,
  parseMobilePublicKey,
} from '../../src/security/mobile-crypto.js';

const here = dirname(fileURLToPath(import.meta.url));

function key() {
  const pair = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const spki = encodeBase64Url(pair.publicKey.export({ type: 'spki', format: 'der' }));
  const parsed = parseMobilePublicKey(spki);
  return {
    pair,
    publicKey: parsed.publicKey,
    fingerprint: parsed.fingerprint,
    privatePkcs8: encodeBase64Url(pair.privateKey.export({ type: 'pkcs8', format: 'der' })),
  };
}

const userId = '0123456789abcdef01234567';
const sessionId = '1123456789abcdef01234567';
const challengeId = '2123456789abcdef01234567';
const mobileDeviceId = '3123456789abcdef01234567';
const previousCredentialId = '4123456789abcdef01234567';
const nonce = 'A'.repeat(43);
const issuedAt = new Date(1_800_000_000_000);
const notAfter = new Date(issuedAt.getTime() + 300_000);

const phone = key();
const registerKeyId = `mk_${'B'.repeat(22)}`;
const registerMessage = buildMobileRegisterMessage({
  userId,
  sessionId,
  challengeId,
  challenge: nonce,
  keyId: registerKeyId,
  phonePublicKey: phone.publicKey,
  phoneKeyFingerprint: phone.fingerprint,
  issuedAt,
  notAfter,
});
writeFileSync(
  join(here, 'mobile-register-v1.json'),
  `${JSON.stringify(
    {
      description: 'TKT-023 register proof of possession (pichu-mobile-register-v1)',
      phonePrivateKeyPkcs8B64Url: phone.privatePkcs8,
      input: {
        userId,
        sessionId,
        challengeId,
        challenge: nonce,
        keyId: registerKeyId,
        phonePublicKey: phone.publicKey,
        phoneKeyFingerprint: phone.fingerprint,
        issuedAtUnix: issuedAt.getTime() / 1000,
        notAfterUnix: notAfter.getTime() / 1000,
      },
      messageUtf8: registerMessage.toString('utf8'),
      messageSha256Hex: createHash('sha256').update(registerMessage).digest('hex'),
      signature: signP256Sha256IeeeP1363LowS(registerMessage, phone.pair.privateKey),
    },
    null,
    2,
  )}\n`,
);

const previous = key();
const next = key();
const newKeyId = `mk_${'C'.repeat(22)}`;
const rotateInput = {
  userId,
  sessionId,
  mobileDeviceId,
  previousCredentialId,
  previousFingerprint: previous.fingerprint,
  newKeyId,
  newPublicKey: next.publicKey,
  newFingerprint: next.fingerprint,
  challengeId,
  challenge: nonce,
  issuedAt,
  notAfter,
};
const continuity = buildMobileRotateMessage(rotateInput, 'continuity-previous-credential');
const possession = buildMobileRotateMessage(rotateInput, 'possession-new-credential');
writeFileSync(
  join(here, 'mobile-rotate-v1.json'),
  `${JSON.stringify(
    {
      description: 'TKT-023 dual proof of possession (pichu-mobile-credential-rotate-v1)',
      previousPrivateKeyPkcs8B64Url: previous.privatePkcs8,
      newPrivateKeyPkcs8B64Url: next.privatePkcs8,
      input: {
        userId,
        sessionId,
        mobileDeviceId,
        previousCredentialId,
        previousPublicKey: previous.publicKey,
        previousFingerprint: previous.fingerprint,
        newKeyId,
        newPublicKey: next.publicKey,
        newFingerprint: next.fingerprint,
        challengeId,
        challenge: nonce,
        issuedAtUnix: issuedAt.getTime() / 1000,
        notAfterUnix: notAfter.getTime() / 1000,
      },
      continuity: {
        messageUtf8: continuity.toString('utf8'),
        signature: signP256Sha256IeeeP1363LowS(continuity, previous.pair.privateKey),
      },
      possession: {
        messageUtf8: possession.toString('utf8'),
        signature: signP256Sha256IeeeP1363LowS(possession, next.pair.privateKey),
      },
    },
    null,
    2,
  )}\n`,
);
console.info('Vectors written');
