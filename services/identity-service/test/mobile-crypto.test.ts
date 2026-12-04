import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign, verify } from 'node:crypto';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { P256_CURVE_ORDER } from '@pichu/device-protocol';
import {
  buildMobileRegisterMessage,
  buildMobileRotateMessage,
  generateChallengeNonce,
  generateMobileKeyId,
  hashChallenge,
  parseMobilePublicKey,
  verifyMobileSignature,
} from '../src/security/mobile-crypto.js';
import { MobileIdentityError } from '../src/services/mobile-errors.js';
import { createTestPhoneKey, publicKeyObject } from './mobile-fixtures.js';

const userId = '0123456789abcdef01234567';
const sessionId = '1123456789abcdef01234567';
const challengeId = '2123456789abcdef01234567';
const mobileDeviceId = '3123456789abcdef01234567';
const previousCredentialId = '4123456789abcdef01234567';
const nonce = 'A'.repeat(43);
const keyId = `mk_${'B'.repeat(22)}`;
const newKeyId = `mk_${'C'.repeat(22)}`;
const issuedAt = new Date(1_800_000_000_000);
const notAfter = new Date(1_800_000_300_000);

function vector<T>(name: string): T {
  return JSON.parse(readFileSync(new URL(`./vectors/${name}`, import.meta.url), 'utf8')) as T;
}

function expectCode(action: () => unknown, code: string): void {
  assert.throws(action, (error) => error instanceof MobileIdentityError && error.code === code);
}

test('register message has exactly the normative lines, LF-joined, no trailing LF', () => {
  const phone = createTestPhoneKey();
  const message = buildMobileRegisterMessage({
    userId,
    sessionId,
    challengeId,
    challenge: nonce,
    keyId,
    phonePublicKey: phone.publicKey,
    phoneKeyFingerprint: phone.fingerprint,
    issuedAt,
    notAfter,
  });
  assert.equal(
    message.toString('utf8'),
    [
      'pichu-mobile-register-v1',
      'REGISTER',
      userId,
      sessionId,
      challengeId,
      nonce,
      keyId,
      phone.publicKey,
      phone.fingerprint,
      '1800000000',
      '1800000300',
    ].join('\n'),
  );
  assert.notEqual(message.at(-1), 0x0a);
});

test('rotation messages differ only by the proof role line', () => {
  const previous = createTestPhoneKey();
  const next = createTestPhoneKey();
  const input = {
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
  const lines = (role: string) => [
    'pichu-mobile-credential-rotate-v1',
    role,
    userId,
    sessionId,
    mobileDeviceId,
    previousCredentialId,
    previous.fingerprint,
    newKeyId,
    next.publicKey,
    next.fingerprint,
    challengeId,
    nonce,
    '1800000000',
    '1800000300',
  ];
  const continuity = buildMobileRotateMessage(input, 'continuity-previous-credential');
  const possession = buildMobileRotateMessage(input, 'possession-new-credential');
  assert.equal(continuity.toString('utf8'), lines('continuity-previous-credential').join('\n'));
  assert.equal(possession.toString('utf8'), lines('possession-new-credential').join('\n'));
  assert.notDeepEqual(continuity, possession);
});

test('messages reject malformed identifiers, nonces, key ids and mismatched fingerprints', () => {
  const phone = createTestPhoneKey();
  const base = {
    userId,
    sessionId,
    challengeId,
    challenge: nonce,
    keyId,
    phonePublicKey: phone.publicKey,
    phoneKeyFingerprint: phone.fingerprint,
    issuedAt,
    notAfter,
  };
  for (const override of [
    { userId: 'not-an-object-id' },
    { sessionId: `${sessionId}\n` },
    { challengeId: challengeId.toUpperCase() },
    { challenge: 'short' },
    { keyId: 'mk_short' },
    { keyId: `${keyId}\nINJECT` },
    { phoneKeyFingerprint: `sha256:${'0'.repeat(64)}` },
    { phoneKeyFingerprint: 'sha256:xyz' },
    { issuedAt: new Date(Number.NaN) },
  ]) {
    assert.throws(
      () => buildMobileRegisterMessage({ ...base, ...override }),
      MobileIdentityError,
      JSON.stringify(Object.keys(override)),
    );
  }
});

test('register and rotate vectors match the builder bit for bit and verify via OpenSSL', () => {
  const register = vector<{
    phonePrivateKeyPkcs8B64Url: string;
    input: Record<string, string | number>;
    messageUtf8: string;
    messageSha256Hex: string;
    signature: string;
  }>('mobile-register-v1.json');
  const built = buildMobileRegisterMessage({
    userId: register.input.userId as string,
    sessionId: register.input.sessionId as string,
    challengeId: register.input.challengeId as string,
    challenge: register.input.challenge as string,
    keyId: register.input.keyId as string,
    phonePublicKey: register.input.phonePublicKey as string,
    phoneKeyFingerprint: register.input.phoneKeyFingerprint as string,
    issuedAt: new Date((register.input.issuedAtUnix as number) * 1000),
    notAfter: new Date((register.input.notAfterUnix as number) * 1000),
  });
  assert.equal(built.toString('utf8'), register.messageUtf8);
  assert.equal(createHash('sha256').update(built).digest('hex'), register.messageSha256Hex);
  const publicKey = publicKeyObject(register.input.phonePublicKey as string);
  verifyMobileSignature(built, register.signature, publicKey);
  assert.equal(
    verify(
      'sha256',
      built,
      { key: publicKey, dsaEncoding: 'ieee-p1363' },
      Buffer.from(register.signature, 'base64url'),
    ),
    true,
  );

  const rotate = vector<{
    input: Record<string, string | number>;
    continuity: { messageUtf8: string; signature: string };
    possession: { messageUtf8: string; signature: string };
  }>('mobile-rotate-v1.json');
  const input = {
    userId: rotate.input.userId as string,
    sessionId: rotate.input.sessionId as string,
    mobileDeviceId: rotate.input.mobileDeviceId as string,
    previousCredentialId: rotate.input.previousCredentialId as string,
    previousFingerprint: rotate.input.previousFingerprint as string,
    newKeyId: rotate.input.newKeyId as string,
    newPublicKey: rotate.input.newPublicKey as string,
    newFingerprint: rotate.input.newFingerprint as string,
    challengeId: rotate.input.challengeId as string,
    challenge: rotate.input.challenge as string,
    issuedAt: new Date((rotate.input.issuedAtUnix as number) * 1000),
    notAfter: new Date((rotate.input.notAfterUnix as number) * 1000),
  };
  const continuity = buildMobileRotateMessage(input, 'continuity-previous-credential');
  const possession = buildMobileRotateMessage(input, 'possession-new-credential');
  assert.equal(continuity.toString('utf8'), rotate.continuity.messageUtf8);
  assert.equal(possession.toString('utf8'), rotate.possession.messageUtf8);
  verifyMobileSignature(
    continuity,
    rotate.continuity.signature,
    publicKeyObject(rotate.input.previousPublicKey as string),
  );
  verifyMobileSignature(
    possession,
    rotate.possession.signature,
    publicKeyObject(rotate.input.newPublicKey as string),
  );
  // A signature for one role never verifies for the other role (no cross-role replay).
  expectCode(
    () =>
      verifyMobileSignature(
        possession,
        rotate.continuity.signature,
        publicKeyObject(rotate.input.previousPublicKey as string),
      ),
    'INVALID_PROOF',
  );
});

test('signature verification rejects high-S, DER, wrong key, wrong message and malformed input', () => {
  const phone = createTestPhoneKey();
  const other = createTestPhoneKey();
  const message = Buffer.from('mobile proof message');
  const signature = phone.sign(message);
  const key = publicKeyObject(phone.publicKey);
  verifyMobileSignature(message, signature, key);

  // high-S twin: (r, n - s) verifies mathematically but must be rejected on the wire.
  const rs = Buffer.from(signature, 'base64url');
  const n = BigInt(`0x${P256_CURVE_ORDER.toString('hex')}`);
  const highS = n - BigInt(`0x${rs.subarray(32).toString('hex')}`);
  const highSig = Buffer.concat([
    rs.subarray(0, 32),
    Buffer.from(highS.toString(16).padStart(64, '0'), 'hex'),
  ]);
  assert.equal(
    verify('sha256', message, { key, dsaEncoding: 'ieee-p1363' }, highSig),
    true,
    'precondition: the high-S twin is mathematically valid',
  );
  expectCode(
    () => verifyMobileSignature(message, highSig.toString('base64url'), key),
    'INVALID_PROOF',
  );

  const der = sign('sha256', message, { key: phone.privateKey, dsaEncoding: 'der' });
  expectCode(() => verifyMobileSignature(message, der.toString('base64url'), key), 'INVALID_PROOF');

  expectCode(
    () => verifyMobileSignature(message, signature, publicKeyObject(other.publicKey)),
    'INVALID_PROOF',
  );
  expectCode(
    () => verifyMobileSignature(Buffer.from('other message'), signature, key),
    'INVALID_PROOF',
  );
  for (const malformed of ['', 'AAAA', `${signature}A`, `${signature}=`, '!!!']) {
    expectCode(() => verifyMobileSignature(message, malformed, key), 'INVALID_PROOF');
  }
  // r = 0 is out of range.
  const zeroR = Buffer.concat([Buffer.alloc(32), rs.subarray(32)]);
  expectCode(
    () => verifyMobileSignature(message, zeroR.toString('base64url'), key),
    'INVALID_PROOF',
  );
});

test('public keys must be canonical uncompressed P-256 SPKI', () => {
  const phone = createTestPhoneKey();
  const parsed = parseMobilePublicKey(phone.publicKey);
  assert.equal(parsed.publicKey, phone.publicKey);
  assert.match(parsed.fingerprint, /^sha256:[a-f0-9]{64}$/);
  const raw = Buffer.from(phone.publicKey, 'base64url');
  for (const invalid of [
    '',
    'not a key',
    `${phone.publicKey}=`,
    raw.subarray(0, 90).toString('base64url'),
    Buffer.concat([raw, Buffer.from([0])]).toString('base64url'),
  ]) {
    expectCode(() => parseMobilePublicKey(invalid), 'INVALID_PUBLIC_KEY');
  }
  // secp256k1 (non-P-256) keys are rejected.
  const k1 = generateKeyPairSync('ec', { namedCurve: 'secp256k1' });
  expectCode(
    () =>
      parseMobilePublicKey(
        k1.publicKey.export({ type: 'spki', format: 'der' }).toString('base64url'),
      ),
    'INVALID_PUBLIC_KEY',
  );
  const ed = generateKeyPairSync('ed25519');
  expectCode(
    () =>
      parseMobilePublicKey(
        ed.publicKey.export({ type: 'spki', format: 'der' }).toString('base64url'),
      ),
    'INVALID_PUBLIC_KEY',
  );
});

test('challenge nonces, hashes and key ids use the documented formats', () => {
  const nonceA = generateChallengeNonce();
  assert.match(nonceA, /^[A-Za-z0-9_-]{43}$/);
  assert.notEqual(nonceA, generateChallengeNonce());
  assert.equal(hashChallenge(nonceA), createHash('sha256').update(nonceA, 'utf8').digest('hex'));
  expectCode(() => hashChallenge('short'), 'INVALID_CHALLENGE');
  assert.match(generateMobileKeyId(), /^mk_[A-Za-z0-9_-]{22}$/);
});
