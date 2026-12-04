import assert from 'node:assert/strict';
import test from 'node:test';
import {
  MOBILE_SECURITY_EVENT_TYPES,
  internalMobileUsableCredentialResponseSchema,
  mobileCompromiseRequestSchema,
  mobileDevicePatchRequestSchema,
  mobileDeviceResponseSchema,
  mobileIdempotencyHeadersSchema,
  mobileRegistrationChallengeRequestSchema,
  mobileRegistrationConfirmRequestSchema,
  mobileRevokeReasonSchema,
  mobileRevokeRequestSchema,
  mobileRotationChallengeRequestSchema,
  mobileSecurityEventSchema,
  mobileSecurityEventTypeSchema,
} from '../src/index.js';

const publicKey = 'A'.repeat(121);
const objectId = '507f1f77bcf86cd799439011';
const nonce = 'A'.repeat(43);
const signature = 'B'.repeat(86);

test('security event types are exactly REGISTERED, ROTATED, REVOKED, COMPROMISED', () => {
  assert.deepEqual(
    [...MOBILE_SECURITY_EVENT_TYPES],
    ['REGISTERED', 'ROTATED', 'REVOKED', 'COMPROMISED'],
  );
  for (const type of ['LINKED', 'ACTIVATED', 'ACCOUNT_RECOVERY', 'registered', '']) {
    assert.equal(mobileSecurityEventTypeSchema.safeParse(type).success, false, type);
  }
  assert.equal(
    mobileSecurityEventSchema.safeParse({
      eventId: objectId,
      mobileDeviceId: objectId,
      type: 'REVOKED',
      actorType: 'SYSTEM',
      reason: 'ACCOUNT_RECOVERY',
      keyId: null,
      createdAt: new Date().toISOString(),
    }).success,
    true,
    'system reasons may be returned',
  );
});

test('public revoke and compromise requests reject system-only reasons', () => {
  for (const reason of ['ACCOUNT_RECOVERY', 'CREDENTIAL_ROTATION', 'lost', '']) {
    assert.equal(mobileRevokeReasonSchema.safeParse(reason).success, false, reason);
    for (const schema of [mobileRevokeRequestSchema, mobileCompromiseRequestSchema]) {
      assert.equal(schema.safeParse({ reason, currentPassword: 'password' }).success, false);
    }
  }
  for (const reason of ['LOST', 'STOLEN', 'SECURITY_COMPROMISE', 'REPLACED', 'USER_REQUESTED']) {
    assert.equal(
      mobileRevokeRequestSchema.safeParse({ reason, currentPassword: 'password' }).success,
      true,
      reason,
    );
  }
});

test('step-up (currentPassword) is mandatory on challenge, revoke and compromise requests', () => {
  assert.equal(
    mobileRegistrationChallengeRequestSchema.safeParse({ publicKey, platform: 'ANDROID' }).success,
    false,
  );
  assert.equal(
    mobileRegistrationChallengeRequestSchema.safeParse({
      publicKey,
      currentPassword: '',
      platform: 'ANDROID',
    }).success,
    false,
  );
  assert.equal(
    mobileRegistrationChallengeRequestSchema.safeParse({
      publicKey,
      currentPassword: 'x'.repeat(257),
      platform: 'ANDROID',
    }).success,
    false,
  );
  assert.equal(
    mobileRegistrationChallengeRequestSchema.safeParse({
      publicKey,
      currentPassword: 'secret',
      platform: 'ANDROID',
    }).success,
    true,
  );
  assert.equal(
    mobileRotationChallengeRequestSchema.safeParse({ newPublicKey: publicKey }).success,
    false,
  );
  assert.equal(
    mobileRevokeRequestSchema.safeParse({ reason: 'LOST' }).success,
    false,
    'revoke without password',
  );
  assert.equal(mobileCompromiseRequestSchema.safeParse({ reason: 'LOST' }).success, false);
});

test('requests are strict: no client-supplied userId, status or unknown fields', () => {
  assert.equal(
    mobileRegistrationChallengeRequestSchema.safeParse({
      publicKey,
      currentPassword: 'secret',
      platform: 'ANDROID',
      userId: objectId,
    }).success,
    false,
  );
  assert.equal(
    mobileRegistrationConfirmRequestSchema.safeParse({
      challengeId: objectId,
      challenge: nonce,
      signature,
      status: 'ACTIVE',
    }).success,
    false,
  );
});

test('registration challenge requires platform; confirm rejects platform/displayName', () => {
  const challenge = (extra: Record<string, unknown>) =>
    mobileRegistrationChallengeRequestSchema.safeParse({
      publicKey,
      currentPassword: 'secret',
      ...extra,
    });
  assert.equal(challenge({}).success, false, 'platform is required');
  for (const platform of ['ANDROID', 'IOS', 'OTHER']) {
    assert.equal(challenge({ platform }).success, true, platform);
  }
  for (const platform of ['android', 'WINDOWS', '', null, 1]) {
    assert.equal(challenge({ platform }).success, false, String(platform));
  }
  assert.equal(challenge({ platform: 'IOS', displayName: null }).success, true);
  const withName = challenge({ platform: 'IOS', displayName: 'Pixel 9' });
  assert.equal(withName.success && withName.data.displayName, 'Pixel 9');

  const confirm = { challengeId: objectId, challenge: nonce, signature };
  assert.equal(mobileRegistrationConfirmRequestSchema.safeParse(confirm).success, true);
  assert.equal(
    mobileRegistrationConfirmRequestSchema.safeParse({ ...confirm, platform: 'ANDROID' }).success,
    false,
  );
  assert.equal(
    mobileRegistrationConfirmRequestSchema.safeParse({ ...confirm, displayName: 'Pixel' }).success,
    false,
  );
});

test('displayName is trimmed, non-empty, control-free and at most 64 characters', () => {
  const confirm = (displayName: unknown) =>
    mobileRegistrationChallengeRequestSchema.safeParse({
      publicKey,
      currentPassword: 'secret',
      platform: 'ANDROID',
      displayName,
    });
  assert.equal(confirm('a'.repeat(64)).success, true);
  assert.equal(confirm('a'.repeat(65)).success, false);
  assert.equal(confirm('').success, false);
  assert.equal(confirm('   ').success, false);
  assert.equal(confirm(null).success, true);
  assert.equal(confirm('bad\u0000name').success, false);
  assert.equal(confirm('line\nbreak').success, false);
  const trimmed = confirm('  Pixel 9  ');
  assert.equal(trimmed.success && trimmed.data.displayName, 'Pixel 9');
  assert.equal(
    mobileDevicePatchRequestSchema.safeParse({ displayName: 'a'.repeat(65), expectedRevision: 0 })
      .success,
    false,
  );
  assert.equal(
    mobileDevicePatchRequestSchema.safeParse({ displayName: 'ok', expectedRevision: -1 }).success,
    false,
  );
});

test('Idempotency-Key header is 1..128 URL-safe characters', () => {
  const parse = (key: unknown) =>
    mobileIdempotencyHeadersSchema.safeParse({ 'idempotency-key': key });
  assert.equal(parse('a'.repeat(128)).success, true);
  assert.equal(parse('a'.repeat(129)).success, false);
  assert.equal(parse('').success, false);
  assert.equal(parse('has space').success, false);
  assert.equal(parse('line\nbreak').success, false);
  assert.equal(parse(undefined).success, false);
});

test('mobile device responses separate historical device from live current authorization', () => {
  const timestamp = '2026-12-04T12:00:00.000Z';
  const device = {
    mobileDeviceId: objectId,
    displayName: null,
    platform: 'ANDROID',
    status: 'ACTIVE',
    keyId: `mk_${'A'.repeat(22)}`,
    fingerprint: `sha256:${'a'.repeat(64)}`,
    revision: 0,
    createdAt: timestamp,
    updatedAt: timestamp,
    revokedAt: null,
    revokedReason: null,
    credentialId: objectId,
    credentialStatus: 'ACTIVE',
    publicKey,
    securityGeneration: 1,
  };
  assert.equal(
    mobileDeviceResponseSchema.safeParse({ device }).success,
    false,
    'current is required so clients cannot treat device alone as live authz',
  );
  assert.equal(
    mobileDeviceResponseSchema.safeParse({
      device,
      current: {
        usable: false,
        status: 'REVOKED',
        credentialStatus: 'REVOKED',
        credentialId: objectId,
        keyId: device.keyId,
        fingerprint: device.fingerprint,
        securityGeneration: 2,
        revision: 1,
      },
    }).success,
    true,
    'historical ACTIVE device may accompany non-usable current state',
  );
});

test('internal usable-credential response is a strict discriminated union', () => {
  const base = { userId: objectId, mobileDeviceId: objectId, securityGeneration: 1 };
  assert.equal(
    internalMobileUsableCredentialResponseSchema.safeParse({
      ...base,
      usable: true,
      status: 'ACTIVE',
      credentialId: objectId,
      keyId: `mk_${'A'.repeat(22)}`,
      fingerprint: `sha256:${'a'.repeat(64)}`,
      publicKey,
    }).success,
    true,
  );
  assert.equal(
    internalMobileUsableCredentialResponseSchema.safeParse({
      ...base,
      usable: false,
      status: 'REVOKED',
      credentialId: null,
      keyId: null,
      fingerprint: null,
      publicKey: null,
    }).success,
    true,
  );
  assert.equal(
    internalMobileUsableCredentialResponseSchema.safeParse({
      ...base,
      usable: true,
      status: 'REVOKED',
      credentialId: objectId,
      keyId: `mk_${'A'.repeat(22)}`,
      fingerprint: `sha256:${'a'.repeat(64)}`,
      publicKey,
    }).success,
    false,
    'a revoked device can never be usable',
  );
});
