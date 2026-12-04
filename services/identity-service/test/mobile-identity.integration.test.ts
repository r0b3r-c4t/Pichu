import assert from 'node:assert/strict';
import { after, test } from 'node:test';
import mongoose, { Types } from 'mongoose';
import type {
  MobileRegistrationChallengeResponse,
  MobileRotationChallengeResponse,
} from '@pichu/contracts';
import { applyMobileIdentityMigration } from '../src/database/migrations/tkt023-mobile-identity.js';
import { EmailTokenModel } from '../src/models/email-token.model.js';
import { MobileCredentialChallengeModel } from '../src/models/mobile-credential-challenge.model.js';
import { MobileCredentialEventModel } from '../src/models/mobile-credential-event.model.js';
import { MobileCredentialModel } from '../src/models/mobile-credential.model.js';
import { MobileDeviceModel } from '../src/models/mobile-device.model.js';
import { MobileIdempotencyRecordModel } from '../src/models/mobile-idempotency.model.js';
import { RefreshTokenModel } from '../src/models/refresh-token.model.js';
import { SessionModel } from '../src/models/session.model.js';
import { UserModel } from '../src/models/user.model.js';
import { generateOpaqueToken, hashToken } from '../src/security/crypto.js';
import {
  buildMobileRegisterMessage,
  buildMobileRotateMessage,
} from '../src/security/mobile-crypto.js';
import { hashPassword } from '../src/security/password.js';
import { MobileIdentityError } from '../src/services/mobile-errors.js';
import {
  CHALLENGE_TTL_MS,
  MAX_NON_TERMINAL_DEVICES,
  MobileIdentityService,
  type MobileActor,
} from '../src/services/mobile-identity.service.js';
import {
  createMongoosePasswordRecoveryRepository,
  PasswordRecoveryService,
} from '../src/services/password-recovery.service.js';
import { SessionService } from '../src/services/session.service.js';
import { createTestPhoneKey, type TestPhoneKey } from './mobile-fixtures.js';

const databaseUrl = process.env.IDENTITY_TEST_DATABASE_URL;
const expectedDatabaseName = 'identity_test_db';
const PASSWORD = 'correct horse battery staple';
let initialization: Promise<void> | undefined;

async function connect(): Promise<void> {
  assert.ok(databaseUrl, 'IDENTITY_TEST_DATABASE_URL is required');
  const databaseName = decodeURIComponent(new URL(databaseUrl).pathname.replace(/^\/+/, ''));
  assert.equal(databaseName, expectedDatabaseName);
  initialization ??= mongoose
    .connect(databaseUrl, { serverSelectionTimeoutMS: 5_000, autoIndex: false })
    .then(async () => {
      const db = mongoose.connection.db;
      assert.ok(db);
      const hello = await db.admin().command({ hello: 1 });
      assert.equal(hello.setName, 'pichu-rs');
      assert.equal(hello.isWritablePrimary, true);
      await Promise.all([
        UserModel.createIndexes(),
        EmailTokenModel.createIndexes(),
        SessionModel.createIndexes(),
        RefreshTokenModel.createIndexes(),
      ]);
      await applyMobileIdentityMigration(db);
    });
  await initialization;
}

after(async () => mongoose.disconnect());

const options = { skip: !databaseUrl };

async function expectMobileError(promise: Promise<unknown>, code: string): Promise<void> {
  await assert.rejects(
    promise,
    (error) => error instanceof MobileIdentityError && error.code === code,
    `expected ${code}`,
  );
}

interface Fixture {
  readonly userId: Types.ObjectId;
  readonly actor: MobileActor;
  readonly sessionService: SessionService;
  readonly service: MobileIdentityService;
  readonly sessionId: Types.ObjectId;
  newSession(): Promise<MobileActor>;
  cleanup(): Promise<void>;
}

async function createFixture(verified = true): Promise<Fixture> {
  const userId = new Types.ObjectId();
  await UserModel.create({
    _id: userId,
    name: 'Ada',
    username: `u_${userId.toHexString()}`,
    email: `${userId.toHexString()}@example.com`,
    normalizedEmail: `${userId.toHexString()}@example.com`,
    passwordHash: await hashPassword(PASSWORD),
    emailVerifiedAt: verified ? new Date() : null,
    passwordRecoverySequence: 1,
    passwordRecoveryGeneration: 1,
  });
  const sessionService = new SessionService();
  const created = await sessionService.createSession(userId, 'mobile integration');
  const service = new MobileIdentityService({ sessionService, environment: 'test' });
  const sessionIds = [created.session._id];
  return {
    userId,
    sessionId: created.session._id,
    actor: { userId: userId.toHexString(), sessionId: created.session._id.toHexString() },
    sessionService,
    service,
    async newSession() {
      const next = await sessionService.createSession(userId, 'second session');
      sessionIds.push(next.session._id);
      return { userId: userId.toHexString(), sessionId: next.session._id.toHexString() };
    },
    async cleanup() {
      const db = mongoose.connection.db!;
      // Mobile collections are append-only through the ODM; tests clean through the driver.
      for (const model of [
        MobileDeviceModel,
        MobileCredentialModel,
        MobileCredentialChallengeModel,
        MobileCredentialEventModel,
      ]) {
        await db.collection(model.collection.name).deleteMany({ userId });
      }
      await db
        .collection(MobileIdempotencyRecordModel.collection.name)
        .deleteMany({ actorUserId: userId });
      await Promise.all([
        EmailTokenModel.deleteMany({ userId }).exec(),
        RefreshTokenModel.deleteMany({ sessionId: { $in: sessionIds } }).exec(),
        SessionModel.deleteMany({ userId }).exec(),
        UserModel.deleteOne({ _id: userId }).exec(),
      ]);
    },
  };
}

function registerSignature(
  actor: MobileActor,
  challenge: MobileRegistrationChallengeResponse,
  phone: TestPhoneKey,
  signer: TestPhoneKey = phone,
): string {
  const notAfter = new Date(challenge.expiresAt);
  return signer.sign(
    buildMobileRegisterMessage({
      userId: actor.userId,
      sessionId: actor.sessionId,
      challengeId: challenge.challengeId,
      challenge: challenge.challenge,
      keyId: challenge.keyId,
      phonePublicKey: phone.publicKey,
      phoneKeyFingerprint: challenge.fingerprint,
      issuedAt: new Date(notAfter.getTime() - CHALLENGE_TTL_MS),
      notAfter,
    }),
  );
}

async function registerDevice(
  fixture: Fixture,
  phone = createTestPhoneKey(),
  extra: { platform?: 'ANDROID' | 'IOS' | 'OTHER'; displayName?: string } = {},
  actor: MobileActor = fixture.actor,
) {
  const challenge = await fixture.service.createRegistrationChallenge(actor, {
    publicKey: phone.publicKey,
    currentPassword: PASSWORD,
    platform: extra.platform ?? 'OTHER',
    ...(extra.displayName === undefined ? {} : { displayName: extra.displayName }),
  });
  const response = await fixture.service.confirmRegistration(
    actor,
    `reg-${challenge.challengeId}`,
    {
      challengeId: challenge.challengeId,
      challenge: challenge.challenge,
      signature: registerSignature(actor, challenge, phone),
    },
  );
  return { phone, challenge, response };
}

async function rotationProofs(
  fixture: Fixture,
  deviceId: string,
  previous: TestPhoneKey,
  next: TestPhoneKey,
  challenge: MobileRotationChallengeResponse,
  actor: MobileActor = fixture.actor,
) {
  const detail = await fixture.service.getDevice(actor, deviceId);
  const notAfter = new Date(challenge.expiresAt);
  const input = {
    userId: actor.userId,
    sessionId: actor.sessionId,
    mobileDeviceId: deviceId,
    previousCredentialId: detail.device.credentialId,
    previousFingerprint: challenge.previousFingerprint,
    newKeyId: challenge.newKeyId,
    newPublicKey: next.publicKey,
    newFingerprint: challenge.newFingerprint,
    challengeId: challenge.challengeId,
    challenge: challenge.challenge,
    issuedAt: new Date(notAfter.getTime() - CHALLENGE_TTL_MS),
    notAfter,
  };
  return {
    previousSignature: previous.sign(
      buildMobileRotateMessage(input, 'continuity-previous-credential'),
    ),
    newSignature: next.sign(buildMobileRotateMessage(input, 'possession-new-credential')),
  };
}

test(
  'registration happy path persists device, credential, event and idempotency receipt',
  options,
  async () => {
    await connect();
    const fixture = await createFixture();
    try {
      const phone = createTestPhoneKey();
      const challenge = await fixture.service.createRegistrationChallenge(fixture.actor, {
        publicKey: phone.publicKey,
        currentPassword: PASSWORD,
        platform: 'ANDROID',
        displayName: 'Pixel 9',
      });
      assert.equal(challenge.fingerprint, phone.fingerprint);
      assert.match(challenge.challenge, /^[A-Za-z0-9_-]{43}$/);
      const stored = await MobileCredentialChallengeModel.findById(challenge.challengeId)
        .select('+challengeHash')
        .lean();
      assert.ok(stored);
      assert.notEqual(stored.challengeHash, challenge.challenge, 'only the hash is stored');
      assert.equal(stored.stepUpVerifiedAt instanceof Date, true);
      assert.equal(stored.accountSecurityGeneration, 1);
      assert.equal(stored.platform, 'ANDROID', 'platform is persisted with the challenge');
      assert.equal(stored.displayName, 'Pixel 9');

      const body = {
        challengeId: challenge.challengeId,
        challenge: challenge.challenge,
        signature: registerSignature(fixture.actor, challenge, phone),
      };
      const first = await fixture.service.confirmRegistration(fixture.actor, 'key-1', body);
      assert.equal(first.device.status, 'ACTIVE');
      assert.equal(first.device.revision, 0);
      assert.equal(first.device.securityGeneration, 1);
      assert.equal(first.device.platform, 'ANDROID');
      assert.equal(first.device.displayName, 'Pixel 9');
      assert.equal(first.device.keyId, challenge.keyId);
      assert.equal(first.device.fingerprint, phone.fingerprint);
      assert.equal(first.device.publicKey, phone.publicKey);
      assert.equal(first.device.credentialStatus, 'ACTIVE');

      const deviceId = new Types.ObjectId(first.device.mobileDeviceId);
      const [device, credentials, events, challengeAfter] = await Promise.all([
        MobileDeviceModel.findById(deviceId).lean(),
        MobileCredentialModel.find({ mobileDeviceId: deviceId }).lean(),
        MobileCredentialEventModel.find({ mobileDeviceId: deviceId }).lean(),
        MobileCredentialChallengeModel.findById(challenge.challengeId).lean(),
      ]);
      assert.equal(device?.currentCredentialId?.toHexString(), first.device.credentialId);
      assert.equal(credentials.length, 1);
      assert.equal(credentials[0]?.status, 'ACTIVE');
      assert.deepEqual(
        events.map((event) => [event.type, event.actorType, event.reason]),
        [['REGISTERED', 'USER', null]],
      );
      assert.ok(challengeAfter?.consumedAt instanceof Date);

      // Same key + same request: identical receipt, nothing new persisted.
      const replay = await fixture.service.confirmRegistration(fixture.actor, 'key-1', body);
      assert.deepEqual(replay, first);
      assert.equal(await MobileDeviceModel.countDocuments({ userId: fixture.userId }), 1);
      assert.equal(await MobileCredentialEventModel.countDocuments({ userId: fixture.userId }), 1);

      // Same key, different request => conflict; fresh key on a consumed challenge => invalid.
      await expectMobileError(
        fixture.service.confirmRegistration(fixture.actor, 'key-1', {
          ...body,
          signature: 'C'.repeat(86),
        }),
        'IDEMPOTENCY_KEY_CONFLICT',
      );
      await expectMobileError(
        fixture.service.confirmRegistration(fixture.actor, 'key-2', body),
        'INVALID_CHALLENGE',
      );
      // Reusing the same public key (any state) is refused.
      await expectMobileError(
        fixture.service.createRegistrationChallenge(fixture.actor, {
          publicKey: phone.publicKey,
          currentPassword: PASSWORD,
          platform: 'OTHER',
        }),
        'MOBILE_CREDENTIAL_ALREADY_REGISTERED',
      );
    } finally {
      await fixture.cleanup();
    }
  },
);

test(
  'step-up, email verification, session and proof failures are rejected without side effects',
  options,
  async () => {
    await connect();
    const fixture = await createFixture();
    const unverified = await createFixture(false);
    try {
      const phone = createTestPhoneKey();
      await expectMobileError(
        fixture.service.createRegistrationChallenge(fixture.actor, {
          publicKey: phone.publicKey,
          currentPassword: 'wrong password',
          platform: 'OTHER',
        }),
        'STEP_UP_REQUIRED',
      );
      await expectMobileError(
        unverified.service.createRegistrationChallenge(unverified.actor, {
          publicKey: phone.publicKey,
          currentPassword: PASSWORD,
          platform: 'OTHER',
        }),
        'EMAIL_NOT_VERIFIED',
      );
      await expectMobileError(
        fixture.service.createRegistrationChallenge(fixture.actor, {
          publicKey: 'A'.repeat(100),
          currentPassword: PASSWORD,
          platform: 'OTHER',
        }),
        'INVALID_PUBLIC_KEY',
      );
      assert.equal(
        await MobileCredentialChallengeModel.countDocuments({ userId: fixture.userId }),
        0,
      );

      const challenge = await fixture.service.createRegistrationChallenge(fixture.actor, {
        publicKey: phone.publicKey,
        currentPassword: PASSWORD,
        platform: 'OTHER',
      });
      const impostor = createTestPhoneKey();
      await expectMobileError(
        fixture.service.confirmRegistration(fixture.actor, 'bad-proof', {
          challengeId: challenge.challengeId,
          challenge: challenge.challenge,
          signature: registerSignature(fixture.actor, challenge, phone, impostor),
        }),
        'INVALID_PROOF',
      );
      await expectMobileError(
        fixture.service.confirmRegistration(fixture.actor, 'bad-nonce', {
          challengeId: challenge.challengeId,
          challenge: 'B'.repeat(43),
          signature: registerSignature(fixture.actor, challenge, phone),
        }),
        'INVALID_CHALLENGE',
      );
      // Another session of the same user cannot use the challenge.
      const other = await fixture.newSession();
      await expectMobileError(
        fixture.service.confirmRegistration(other, 'other-session', {
          challengeId: challenge.challengeId,
          challenge: challenge.challenge,
          signature: registerSignature(fixture.actor, challenge, phone),
        }),
        'INVALID_CHALLENGE',
      );
      // A failed proof does not consume the challenge: the legitimate phone can still finish.
      const ok = await fixture.service.confirmRegistration(fixture.actor, 'good', {
        challengeId: challenge.challengeId,
        challenge: challenge.challenge,
        signature: registerSignature(fixture.actor, challenge, phone),
      });
      assert.equal(ok.device.status, 'ACTIVE');
      assert.equal(ok.device.platform, 'OTHER');
      assert.equal(ok.device.displayName, null);

      // A revoked session cannot start a registration.
      await fixture.sessionService.revokeSession(new Types.ObjectId(other.sessionId));
      await expectMobileError(
        fixture.service.createRegistrationChallenge(other, {
          publicKey: createTestPhoneKey().publicKey,
          currentPassword: PASSWORD,
          platform: 'OTHER',
        }),
        'SESSION_NOT_ACTIVE',
      );
    } finally {
      await Promise.all([fixture.cleanup(), unverified.cleanup()]);
    }
  },
);

test('concurrent confirmations consume the challenge exactly once', options, async () => {
  await connect();
  const fixture = await createFixture();
  try {
    const phone = createTestPhoneKey();
    const challenge = await fixture.service.createRegistrationChallenge(fixture.actor, {
      publicKey: phone.publicKey,
      currentPassword: PASSWORD,
      platform: 'OTHER',
    });
    const body = {
      challengeId: challenge.challengeId,
      challenge: challenge.challenge,
      signature: registerSignature(fixture.actor, challenge, phone),
    };
    const results = await Promise.allSettled([
      fixture.service.confirmRegistration(fixture.actor, 'race-a', body),
      fixture.service.confirmRegistration(fixture.actor, 'race-b', body),
    ]);
    assert.equal(results.filter((result) => result.status === 'fulfilled').length, 1);
    assert.equal(await MobileDeviceModel.countDocuments({ userId: fixture.userId }), 1);
    assert.equal(await MobileCredentialModel.countDocuments({ userId: fixture.userId }), 1);

    // Same key concurrently: both callers observe the same single outcome.
    const second = createTestPhoneKey();
    const challengeTwo = await fixture.service.createRegistrationChallenge(fixture.actor, {
      publicKey: second.publicKey,
      currentPassword: PASSWORD,
      platform: 'OTHER',
    });
    const bodyTwo = {
      challengeId: challengeTwo.challengeId,
      challenge: challengeTwo.challenge,
      signature: registerSignature(fixture.actor, challengeTwo, second),
    };
    const same = await Promise.all([
      fixture.service.confirmRegistration(fixture.actor, 'same-key', bodyTwo),
      fixture.service.confirmRegistration(fixture.actor, 'same-key', bodyTwo),
    ]);
    assert.deepEqual(same[0], same[1]);
    assert.equal(await MobileDeviceModel.countDocuments({ userId: fixture.userId }), 2);
  } finally {
    await fixture.cleanup();
  }
});

test('device and pending-challenge limits are enforced', options, async () => {
  await connect();
  const fixture = await createFixture();
  try {
    const pending = [];
    for (let index = 0; index < 3; index += 1) {
      // Distinct sessions: a new challenge from the same session replaces the previous one.
      const actor = index === 0 ? fixture.actor : await fixture.newSession();
      pending.push(
        await fixture.service.createRegistrationChallenge(actor, {
          publicKey: createTestPhoneKey().publicKey,
          currentPassword: PASSWORD,
          platform: 'OTHER',
        }),
      );
    }
    await expectMobileError(
      (async () =>
        fixture.service.createRegistrationChallenge(await fixture.newSession(), {
          publicKey: createTestPhoneKey().publicKey,
          currentPassword: PASSWORD,
          platform: 'OTHER',
        }))(),
      'TOO_MANY_PENDING_CHALLENGES',
    );
    // Re-requesting from the same session invalidates its previous challenge instead of piling up.
    const phone = createTestPhoneKey();
    const replacement = await fixture.service.createRegistrationChallenge(fixture.actor, {
      publicKey: phone.publicKey,
      currentPassword: PASSWORD,
      platform: 'OTHER',
    });
    const replaced = await MobileCredentialChallengeModel.findById(pending[0]!.challengeId).lean();
    assert.ok(replaced?.invalidatedAt instanceof Date);
    assert.notEqual(replacement.challengeId, pending[0]!.challengeId);

    await MobileCredentialChallengeModel.updateMany(
      { userId: fixture.userId },
      { $set: { invalidatedAt: new Date() } },
    );
    for (let index = 0; index < MAX_NON_TERMINAL_DEVICES; index += 1) {
      await registerDevice(fixture);
    }
    await expectMobileError(
      fixture.service.createRegistrationChallenge(fixture.actor, {
        publicKey: createTestPhoneKey().publicKey,
        currentPassword: PASSWORD,
        platform: 'OTHER',
      }),
      'DEVICE_LIMIT_REACHED',
    );
    // Revoked devices are terminal and free their slot.
    const list = await fixture.service.listDevices(fixture.actor, { limit: 20 });
    await fixture.service.revokeDevice(
      fixture.actor,
      list.devices[0]!.mobileDeviceId,
      'free-slot',
      {
        reason: 'REPLACED',
        currentPassword: PASSWORD,
      },
    );
    await registerDevice(fixture);
  } finally {
    await fixture.cleanup();
  }
});

test(
  'rotation: dual proof, revokes the old credential, bumps generation and revision',
  options,
  async () => {
    await connect();
    const fixture = await createFixture();
    try {
      const { phone: previous, response } = await registerDevice(fixture);
      const deviceId = response.device.mobileDeviceId;
      const next = createTestPhoneKey();
      const challenge = await fixture.service.createRotationChallenge(fixture.actor, deviceId, {
        newPublicKey: next.publicKey,
        currentPassword: PASSWORD,
      });
      assert.equal(challenge.previousFingerprint, previous.fingerprint);
      assert.equal(challenge.newFingerprint, next.fingerprint);
      const proofs = await rotationProofs(fixture, deviceId, previous, next, challenge);

      // Both proofs are required: swapping or reusing a single key fails.
      await expectMobileError(
        fixture.service.confirmRotation(fixture.actor, deviceId, 'rot-bad-1', {
          challengeId: challenge.challengeId,
          challenge: challenge.challenge,
          previousSignature: proofs.newSignature,
          newSignature: proofs.newSignature,
        }),
        'INVALID_PROOF',
      );
      await expectMobileError(
        fixture.service.confirmRotation(fixture.actor, deviceId, 'rot-bad-2', {
          challengeId: challenge.challengeId,
          challenge: challenge.challenge,
          previousSignature: proofs.previousSignature,
          newSignature: proofs.previousSignature,
        }),
        'INVALID_PROOF',
      );

      const rotated = await fixture.service.confirmRotation(fixture.actor, deviceId, 'rot-ok', {
        challengeId: challenge.challengeId,
        challenge: challenge.challenge,
        ...proofs,
      });
      assert.equal(rotated.device.keyId, challenge.newKeyId);
      assert.equal(rotated.device.fingerprint, next.fingerprint);
      assert.equal(rotated.device.publicKey, next.publicKey);
      assert.equal(rotated.device.securityGeneration, 2);
      assert.equal(rotated.device.revision, 1);
      assert.equal(rotated.device.status, 'ACTIVE');
      assert.notEqual(rotated.device.credentialId, response.device.credentialId);

      const credentials = await MobileCredentialModel.find({
        mobileDeviceId: new Types.ObjectId(deviceId),
      }).lean();
      assert.deepEqual(credentials.map((credential) => credential.status).sort(), [
        'ACTIVE',
        'REVOKED',
      ]);
      const events = await MobileCredentialEventModel.find({
        mobileDeviceId: new Types.ObjectId(deviceId),
      })
        .sort({ _id: 1 })
        .lean();
      assert.deepEqual(
        events.map((event) => event.type),
        ['REGISTERED', 'ROTATED'],
      );
      assert.equal(events[1]?.reason, 'CREDENTIAL_ROTATION');
      const revoked = credentials.find((credential) => credential.status === 'REVOKED');
      assert.equal(revoked?.revocationEventId?.toHexString(), events[1]?._id.toHexString());

      // Idempotent replay and single-use challenge.
      assert.deepEqual(
        await fixture.service.confirmRotation(fixture.actor, deviceId, 'rot-ok', {
          challengeId: challenge.challengeId,
          challenge: challenge.challenge,
          ...proofs,
        }),
        rotated,
      );
      await expectMobileError(
        fixture.service.confirmRotation(fixture.actor, deviceId, 'rot-again', {
          challengeId: challenge.challengeId,
          challenge: challenge.challenge,
          ...proofs,
        }),
        'INVALID_CHALLENGE',
      );
      // The retired key can no longer be rotated to, nor re-registered.
      await expectMobileError(
        fixture.service.createRegistrationChallenge(fixture.actor, {
          publicKey: previous.publicKey,
          currentPassword: PASSWORD,
          platform: 'OTHER',
        }),
        'MOBILE_CREDENTIAL_ALREADY_REGISTERED',
      );
      const usable = await fixture.service.getUsableCredentialForInternal(
        fixture.actor.userId,
        deviceId,
      );
      assert.equal(usable?.usable, true);
      assert.equal(usable?.publicKey, next.publicKey);
      assert.equal(usable?.securityGeneration, 2);
    } finally {
      await fixture.cleanup();
    }
  },
);

test('rotation challenges are invalidated by revocation', options, async () => {
  await connect();
  const fixture = await createFixture();
  try {
    const { phone: previous, response } = await registerDevice(fixture);
    const deviceId = response.device.mobileDeviceId;
    const next = createTestPhoneKey();
    const challenge = await fixture.service.createRotationChallenge(fixture.actor, deviceId, {
      newPublicKey: next.publicKey,
      currentPassword: PASSWORD,
    });
    const proofs = await rotationProofs(fixture, deviceId, previous, next, challenge);
    await fixture.service.revokeDevice(fixture.actor, deviceId, 'revoke-before-rotate', {
      reason: 'LOST',
      currentPassword: PASSWORD,
    });
    await expectMobileError(
      fixture.service.confirmRotation(fixture.actor, deviceId, 'rotate-after-revoke', {
        challengeId: challenge.challengeId,
        challenge: challenge.challenge,
        ...proofs,
      }),
      'INVALID_CHALLENGE',
    );
    await expectMobileError(
      fixture.service.createRotationChallenge(fixture.actor, deviceId, {
        newPublicKey: createTestPhoneKey().publicKey,
        currentPassword: PASSWORD,
      }),
      'MOBILE_DEVICE_REVOKED',
    );
  } finally {
    await fixture.cleanup();
  }
});

test(
  'revoke and compromise follow the ticket transitions and keep usable=false',
  options,
  async () => {
    await connect();
    const fixture = await createFixture();
    try {
      const compromised = (await registerDevice(fixture)).response.device;
      const revoked = (await registerDevice(fixture)).response.device;
      const untouched = (await registerDevice(fixture)).response.device;

      const afterCompromise = await fixture.service.compromiseDevice(
        fixture.actor,
        compromised.mobileDeviceId,
        'comp-1',
        { reason: 'STOLEN', currentPassword: PASSWORD },
      );
      assert.equal(afterCompromise.device.status, 'COMPROMISED');
      assert.equal(afterCompromise.device.credentialStatus, 'REVOKED');
      assert.equal(afterCompromise.device.securityGeneration, 2);
      assert.equal(afterCompromise.device.revokedReason, 'STOLEN');
      await expectMobileError(
        fixture.service.compromiseDevice(fixture.actor, compromised.mobileDeviceId, 'comp-2', {
          reason: 'STOLEN',
          currentPassword: PASSWORD,
        }),
        'MOBILE_DEVICE_COMPROMISED',
      );
      // COMPROMISED -> REVOKED is allowed; REVOKED is terminal.
      const afterRevoke = await fixture.service.revokeDevice(
        fixture.actor,
        compromised.mobileDeviceId,
        'rev-1',
        { reason: 'USER_REQUESTED', currentPassword: PASSWORD },
      );
      assert.equal(afterRevoke.device.status, 'REVOKED');
      assert.equal(afterRevoke.device.securityGeneration, 3);
      assert.ok(afterRevoke.device.revokedAt);
      await expectMobileError(
        fixture.service.revokeDevice(fixture.actor, compromised.mobileDeviceId, 'rev-2', {
          reason: 'USER_REQUESTED',
          currentPassword: PASSWORD,
        }),
        'MOBILE_DEVICE_REVOKED',
      );
      const direct = await fixture.service.revokeDevice(
        fixture.actor,
        revoked.mobileDeviceId,
        'rev-3',
        {
          reason: 'LOST',
          currentPassword: PASSWORD,
        },
      );
      assert.equal(direct.device.status, 'REVOKED');
      assert.equal(direct.device.revokedReason, 'LOST');
      // Wrong password and unknown device.
      await expectMobileError(
        fixture.service.revokeDevice(fixture.actor, untouched.mobileDeviceId, 'rev-4', {
          reason: 'LOST',
          currentPassword: 'nope',
        }),
        'STEP_UP_REQUIRED',
      );
      await expectMobileError(
        fixture.service.revokeDevice(fixture.actor, new Types.ObjectId().toHexString(), 'rev-5', {
          reason: 'LOST',
          currentPassword: PASSWORD,
        }),
        'MOBILE_DEVICE_NOT_FOUND',
      );
      // System-only reasons are refused even if a caller bypasses the transport schema.
      await expectMobileError(
        fixture.service.revokeDevice(fixture.actor, untouched.mobileDeviceId, 'rev-6', {
          reason: 'ACCOUNT_RECOVERY' as never,
          currentPassword: PASSWORD,
        }),
        'INVALID_REVOCATION_REQUEST',
      );
      for (const device of [compromised, revoked]) {
        const usable = await fixture.service.getUsableCredentialForInternal(
          fixture.actor.userId,
          device.mobileDeviceId,
        );
        assert.equal(usable?.usable, false);
        assert.equal(usable?.publicKey, null);
      }
      assert.equal(
        (
          await fixture.service.getUsableCredentialForInternal(
            fixture.actor.userId,
            untouched.mobileDeviceId,
          )
        )?.usable,
        true,
      );
      // Another user's device is indistinguishable from a missing one.
      assert.equal(
        await fixture.service.getUsableCredentialForInternal(
          new Types.ObjectId().toHexString(),
          untouched.mobileDeviceId,
        ),
        null,
      );
      // No ACTIVE credential survives on a non-ACTIVE device.
      const orphans = await MobileCredentialModel.find({
        userId: fixture.userId,
        status: 'ACTIVE',
        mobileDeviceId: {
          $in: [compromised.mobileDeviceId, revoked.mobileDeviceId].map(
            (id) => new Types.ObjectId(id),
          ),
        },
      }).lean();
      assert.deepEqual(orphans, []);

      const events = await fixture.service.listSecurityEvents(
        fixture.actor,
        compromised.mobileDeviceId,
        { limit: 20 },
      );
      assert.deepEqual(
        events.events.map((event) => event.type),
        ['REVOKED', 'COMPROMISED', 'REGISTERED'],
      );
      assert.equal(events.page.nextCursor, null);
    } finally {
      await fixture.cleanup();
    }
  },
);

test(
  'list, get, patch and security-event pagination are scoped to the owner',
  options,
  async () => {
    await connect();
    const fixture = await createFixture();
    const stranger = await createFixture();
    try {
      const ids: string[] = [];
      for (const displayName of ['A', 'B', 'C']) {
        ids.push(
          (await registerDevice(fixture, undefined, { displayName })).response.device
            .mobileDeviceId,
        );
      }
      const pageOne = await fixture.service.listDevices(fixture.actor, { limit: 2 });
      assert.equal(pageOne.devices.length, 2);
      assert.ok(pageOne.page.nextCursor);
      const pageTwo = await fixture.service.listDevices(fixture.actor, {
        limit: 2,
        cursor: pageOne.page.nextCursor,
      });
      assert.equal(pageTwo.devices.length, 1);
      assert.equal(pageTwo.page.nextCursor, null);
      assert.deepEqual(
        [...pageOne.devices, ...pageTwo.devices].map((device) => device.mobileDeviceId).sort(),
        [...ids].sort(),
      );
      assert.equal(
        JSON.stringify(pageOne).includes('publicKey'),
        false,
        'list summaries never expose public keys',
      );
      await expectMobileError(
        fixture.service.listDevices(fixture.actor, { limit: 2, cursor: 'bogus' }),
        'INVALID_CURSOR',
      );
      assert.equal(
        (await fixture.service.listDevices(fixture.actor, { limit: 20, status: 'REVOKED' })).devices
          .length,
        0,
      );

      // Ownership: a different user can neither read nor change the device.
      await expectMobileError(
        stranger.service.getDevice(stranger.actor, ids[0]!),
        'MOBILE_DEVICE_NOT_FOUND',
      );
      await expectMobileError(
        stranger.service.listSecurityEvents(stranger.actor, ids[0]!, { limit: 20 }),
        'MOBILE_DEVICE_NOT_FOUND',
      );
      await expectMobileError(
        stranger.service.patchDevice(stranger.actor, ids[0]!, 'stranger-patch', {
          displayName: 'Hijack',
          expectedRevision: 0,
        }),
        'MOBILE_DEVICE_NOT_FOUND',
      );

      const patched = await fixture.service.patchDevice(fixture.actor, ids[0]!, 'patch-1', {
        displayName: 'Renamed',
        expectedRevision: 0,
      });
      assert.equal(patched.device.displayName, 'Renamed');
      assert.equal(patched.device.revision, 1);
      assert.equal(patched.device.securityGeneration, 1, 'metadata does not change security state');
      await expectMobileError(
        fixture.service.patchDevice(fixture.actor, ids[0]!, 'patch-2', {
          displayName: 'Stale',
          expectedRevision: 0,
        }),
        'REVISION_CONFLICT',
      );
      assert.deepEqual(
        await fixture.service.patchDevice(fixture.actor, ids[0]!, 'patch-1', {
          displayName: 'Renamed',
          expectedRevision: 0,
        }),
        patched,
      );
    } finally {
      await Promise.all([fixture.cleanup(), stranger.cleanup()]);
    }
  },
);

test(
  'an account security change after step-up invalidates the pending proof',
  options,
  async () => {
    await connect();
    const fixture = await createFixture();
    try {
      const phone = createTestPhoneKey();
      const challenge = await fixture.service.createRegistrationChallenge(fixture.actor, {
        publicKey: phone.publicKey,
        currentPassword: PASSWORD,
        platform: 'OTHER',
      });
      await UserModel.updateOne(
        { _id: fixture.userId },
        { $inc: { accountSecurityGeneration: 1 } },
      );
      await expectMobileError(
        fixture.service.confirmRegistration(fixture.actor, 'stale-step-up', {
          challengeId: challenge.challengeId,
          challenge: challenge.challenge,
          signature: registerSignature(fixture.actor, challenge, phone),
        }),
        'ACCOUNT_STATE_CHANGED',
      );
      assert.equal(await MobileDeviceModel.countDocuments({ userId: fixture.userId }), 0);
      const pending = await MobileCredentialChallengeModel.findById(challenge.challengeId).lean();
      assert.equal(pending?.consumedAt, null, 'the failed transaction rolled the consumption back');
    } finally {
      await fixture.cleanup();
    }
  },
);

async function recoveryFixture(fixture: Fixture) {
  const rawToken = generateOpaqueToken();
  await EmailTokenModel.create({
    userId: fixture.userId,
    type: 'PASSWORD_RESET',
    tokenHash: hashToken(rawToken),
    generation: 1,
    status: 'ACTIVE',
    expiresAt: new Date(Date.now() + 60_000),
    usedAt: null,
  });
  return rawToken;
}

test(
  'password recovery revokes every mobile identity in the same transaction',
  options,
  async () => {
    await connect();
    const fixture = await createFixture();
    try {
      const active = (await registerDevice(fixture)).response.device;
      const compromised = (await registerDevice(fixture)).response.device;
      await fixture.service.compromiseDevice(
        fixture.actor,
        compromised.mobileDeviceId,
        'recover-comp',
        {
          reason: 'LOST',
          currentPassword: PASSWORD,
        },
      );
      const pendingPhone = createTestPhoneKey();
      const pendingChallenge = await fixture.service.createRegistrationChallenge(fixture.actor, {
        publicKey: pendingPhone.publicKey,
        currentPassword: PASSWORD,
        platform: 'OTHER',
      });
      const before = await UserModel.findById(fixture.userId).lean();
      const rawToken = await recoveryFixture(fixture);
      const recovery = new PasswordRecoveryService({
        repository: createMongoosePasswordRecoveryRepository({
          sessionService: fixture.sessionService,
        }),
        resetUrl: 'https://app.example.test/reset-password',
        emailProvider: { send: async () => ({ id: 'unused' }) },
      });
      assert.equal(await recovery.confirmRecovery(rawToken, 'a brand new password'), true);

      const after = await UserModel.findById(fixture.userId).lean();
      assert.equal(after?.accountSecurityGeneration, (before?.accountSecurityGeneration ?? 0) + 1);
      assert.ok((after?.mobileOpsRevision ?? 0) > (before?.mobileOpsRevision ?? 0));

      for (const id of [active.mobileDeviceId, compromised.mobileDeviceId]) {
        const device = await MobileDeviceModel.findById(id).lean();
        assert.equal(device?.status, 'REVOKED');
        assert.equal(device?.revokeReason, 'ACCOUNT_RECOVERY');
        assert.equal(device?.revokedBySessionId, null);
        assert.ok(device?.revokedAt instanceof Date);
        assert.equal(
          await MobileCredentialModel.countDocuments({
            mobileDeviceId: new Types.ObjectId(id),
            status: 'ACTIVE',
          }),
          0,
        );
        const usable = await fixture.service.getUsableCredentialForInternal(
          fixture.actor.userId,
          id,
        );
        assert.equal(usable?.usable, false);
        assert.equal(usable?.status, 'REVOKED');
      }
      assert.equal(
        (await MobileDeviceModel.findById(active.mobileDeviceId).lean())?.securityGeneration,
        2,
      );
      assert.equal(
        (await MobileDeviceModel.findById(compromised.mobileDeviceId).lean())?.securityGeneration,
        3,
      );
      const systemEvents = await MobileCredentialEventModel.find({
        userId: fixture.userId,
        type: 'REVOKED',
      }).lean();
      assert.equal(systemEvents.length, 2);
      for (const event of systemEvents) {
        assert.equal(event.actorType, 'SYSTEM');
        assert.equal(event.actorSessionId, null);
        assert.equal(event.reason, 'ACCOUNT_RECOVERY');
      }
      const challengeAfter = await MobileCredentialChallengeModel.findById(
        pendingChallenge.challengeId,
      ).lean();
      assert.ok(challengeAfter?.invalidatedAt instanceof Date);

      // Pre-recovery proofs are dead: recovery revokes sessions, so confirm fails closed on
      // SESSION_NOT_ACTIVE before challenge evaluation (TKT-023-R1).
      await expectMobileError(
        fixture.service.confirmRegistration(fixture.actor, 'after-recovery', {
          challengeId: pendingChallenge.challengeId,
          challenge: pendingChallenge.challenge,
          signature: registerSignature(fixture.actor, pendingChallenge, pendingPhone),
        }),
        'SESSION_NOT_ACTIVE',
      );
    } finally {
      await fixture.cleanup();
    }
  },
);

test(
  'password recovery rolls back mobile revocation when the transaction fails',
  options,
  async () => {
    await connect();
    const fixture = await createFixture();
    try {
      const active = (await registerDevice(fixture)).response.device;
      const before = await UserModel.findById(fixture.userId).select('+passwordHash').lean();
      const rawToken = await recoveryFixture(fixture);
      const { revokeAllMobileIdentitiesForAccountRecovery } =
        await import('../src/services/mobile-recovery.js');
      const failing = createMongoosePasswordRecoveryRepository({
        sessionService: fixture.sessionService,
        revokeMobileIdentities: async (userId, session, options) => {
          await revokeAllMobileIdentitiesForAccountRecovery(userId, session, options);
          throw new Error('forced rollback');
        },
      });
      const service = new PasswordRecoveryService({
        repository: failing,
        resetUrl: 'https://app.example.test/reset-password',
        emailProvider: { send: async () => ({ id: 'unused' }) },
      });
      await assert.rejects(service.confirmRecovery(rawToken, 'another new password'));
      const after = await UserModel.findById(fixture.userId).select('+passwordHash').lean();
      assert.equal(after?.passwordHash, before?.passwordHash);
      assert.equal(after?.accountSecurityGeneration, before?.accountSecurityGeneration);
      const device = await MobileDeviceModel.findById(active.mobileDeviceId).lean();
      assert.equal(device?.status, 'ACTIVE');
      assert.equal(
        await MobileCredentialModel.countDocuments({
          mobileDeviceId: new Types.ObjectId(active.mobileDeviceId),
          status: 'ACTIVE',
        }),
        1,
      );
      assert.equal(
        (await SessionModel.findById(fixture.sessionId).lean())?.revokedAt,
        null,
        'sessions were rolled back too',
      );
    } finally {
      await fixture.cleanup();
    }
  },
);
test(
  'readiness endpoint requires the mobile identity schema and fails closed otherwise',
  options,
  async () => {
    await connect();
    const { createApp } = await import('../src/app.js');
    const { assertMobileIdentityReady } = await import('../src/database/mobile-readiness.js');
    const db = mongoose.connection.db;
    assert.ok(db);
    const ready = createApp({ readinessCheck: () => assertMobileIdentityReady(db) });
    const failing = createApp({
      readinessCheck: async () => {
        throw new Error('mobile identity schema not ready: secret detail');
      },
    });
    try {
      const ok = await ready.inject({ method: 'GET', url: '/health/ready' });
      assert.equal(ok.statusCode, 200);
      const unready = await failing.inject({ method: 'GET', url: '/health/ready' });
      assert.equal(unready.statusCode, 503);
      assert.equal(unready.body.includes('secret'), false);
      const live = await failing.inject({ method: 'GET', url: '/health' });
      assert.equal(live.statusCode, 200, 'liveness does not depend on the readiness check');
    } finally {
      await Promise.all([ready.close(), failing.close()]);
    }
  },
);

test(
  'TKT-023-R1: idempotent replay requires an active session and rejects revoked sessions',
  options,
  async () => {
    await connect();
    const fixture = await createFixture();
    try {
      const phone = createTestPhoneKey();
      const challenge = await fixture.service.createRegistrationChallenge(fixture.actor, {
        publicKey: phone.publicKey,
        currentPassword: PASSWORD,
        platform: 'OTHER',
      });
      const body = {
        challengeId: challenge.challengeId,
        challenge: challenge.challenge,
        signature: registerSignature(fixture.actor, challenge, phone),
      };
      const committed = await fixture.service.confirmRegistration(fixture.actor, 'r1-key', body);
      assert.equal(committed.current.usable, true);

      const replayActive = await fixture.service.confirmRegistration(fixture.actor, 'r1-key', body);
      assert.deepEqual(replayActive.device, committed.device);
      assert.equal(replayActive.current.usable, true);

      await fixture.sessionService.revokeSession(fixture.sessionId, 'logout');
      await expectMobileError(
        fixture.service.confirmRegistration(fixture.actor, 'r1-key', body),
        'SESSION_NOT_ACTIVE',
      );
    } finally {
      await fixture.cleanup();
    }
  },
);

test(
  'TKT-023-R2: replay after revoke/compromise/second rotation keeps history but not live usability',
  options,
  async () => {
    await connect();
    const fixture = await createFixture();
    try {
      const phone = createTestPhoneKey();
      const challenge = await fixture.service.createRegistrationChallenge(fixture.actor, {
        publicKey: phone.publicKey,
        currentPassword: PASSWORD,
        platform: 'OTHER',
      });
      const regBody = {
        challengeId: challenge.challengeId,
        challenge: challenge.challenge,
        signature: registerSignature(fixture.actor, challenge, phone),
      };
      const registered = await fixture.service.confirmRegistration(
        fixture.actor,
        'r2-reg-1',
        regBody,
      );
      assert.equal(registered.current.usable, true);

      await fixture.service.revokeDevice(
        fixture.actor,
        registered.device.mobileDeviceId,
        'r2-revoke',
        { reason: 'USER_REQUESTED', currentPassword: PASSWORD },
      );
      const afterRevoke = await fixture.service.confirmRegistration(
        fixture.actor,
        'r2-reg-1',
        regBody,
      );
      assert.equal(afterRevoke.device.status, 'ACTIVE', 'historical commit outcome preserved');
      assert.equal(afterRevoke.device.credentialStatus, 'ACTIVE');
      assert.equal(afterRevoke.current.usable, false);
      assert.equal(afterRevoke.current.status, 'REVOKED');
      assert.equal(afterRevoke.current.credentialStatus, 'REVOKED');

      const phone2 = createTestPhoneKey();
      const challenge2 = await fixture.service.createRegistrationChallenge(fixture.actor, {
        publicKey: phone2.publicKey,
        currentPassword: PASSWORD,
        platform: 'OTHER',
      });
      const regBody2 = {
        challengeId: challenge2.challengeId,
        challenge: challenge2.challenge,
        signature: registerSignature(fixture.actor, challenge2, phone2),
      };
      const second = await fixture.service.confirmRegistration(fixture.actor, 'r2-reg-2', regBody2);
      await fixture.service.compromiseDevice(
        fixture.actor,
        second.device.mobileDeviceId,
        'r2-comp',
        { reason: 'LOST', currentPassword: PASSWORD },
      );
      const afterCompromise = await fixture.service.confirmRegistration(
        fixture.actor,
        'r2-reg-2',
        regBody2,
      );
      assert.equal(afterCompromise.device.credentialStatus, 'ACTIVE');
      assert.equal(afterCompromise.current.usable, false);
      assert.equal(afterCompromise.current.status, 'COMPROMISED');

      const phone3 = createTestPhoneKey();
      const third = await registerDevice(fixture, phone3);
      const next = createTestPhoneKey();
      const rotChallenge = await fixture.service.createRotationChallenge(
        fixture.actor,
        third.response.device.mobileDeviceId,
        { newPublicKey: next.publicKey, currentPassword: PASSWORD },
      );
      const rotBody = await rotationProofs(
        fixture,
        third.response.device.mobileDeviceId,
        phone3,
        next,
        rotChallenge,
      );
      const rotConfirm = {
        challengeId: rotChallenge.challengeId,
        challenge: rotChallenge.challenge,
        ...rotBody,
      };
      const rotated = await fixture.service.confirmRotation(
        fixture.actor,
        third.response.device.mobileDeviceId,
        'r2-rot-1',
        rotConfirm,
      );
      const thirdKey = createTestPhoneKey();
      const rot2 = await fixture.service.createRotationChallenge(
        fixture.actor,
        third.response.device.mobileDeviceId,
        { newPublicKey: thirdKey.publicKey, currentPassword: PASSWORD },
      );
      const rot2Body = await rotationProofs(
        fixture,
        third.response.device.mobileDeviceId,
        next,
        thirdKey,
        rot2,
      );
      await fixture.service.confirmRotation(
        fixture.actor,
        third.response.device.mobileDeviceId,
        'r2-rot-2',
        { challengeId: rot2.challengeId, challenge: rot2.challenge, ...rot2Body },
      );
      const replayFirstRot = await fixture.service.confirmRotation(
        fixture.actor,
        third.response.device.mobileDeviceId,
        'r2-rot-1',
        rotConfirm,
      );
      assert.equal(replayFirstRot.device.fingerprint, rotated.device.fingerprint);
      assert.equal(replayFirstRot.current.fingerprint, thirdKey.fingerprint);
      assert.equal(replayFirstRot.current.usable, true);
      assert.notEqual(replayFirstRot.device.fingerprint, replayFirstRot.current.fingerprint);
    } finally {
      await fixture.cleanup();
    }
  },
);

test(
  'TKT-023-R3: register confirm and session revoke share a Session write-set (both orders)',
  options,
  async () => {
    await connect();
    // Order A: revoke wins before confirm commits.
    {
      const fixture = await createFixture();
      try {
        const phone = createTestPhoneKey();
        const challenge = await fixture.service.createRegistrationChallenge(fixture.actor, {
          publicKey: phone.publicKey,
          currentPassword: PASSWORD,
          platform: 'OTHER',
        });
        const body = {
          challengeId: challenge.challengeId,
          challenge: challenge.challenge,
          signature: registerSignature(fixture.actor, challenge, phone),
        };
        await fixture.sessionService.revokeSession(fixture.sessionId, 'logout');
        await expectMobileError(
          fixture.service.confirmRegistration(fixture.actor, 'r3-a', body),
          'SESSION_NOT_ACTIVE',
        );
        assert.equal(await MobileDeviceModel.countDocuments({ userId: fixture.userId }), 0);
      } finally {
        await fixture.cleanup();
      }
    }

    // Order B: confirm wins; later logout still revokes the session without undoing the device.
    {
      const fixture = await createFixture();
      try {
        const phone = createTestPhoneKey();
        const challenge = await fixture.service.createRegistrationChallenge(fixture.actor, {
          publicKey: phone.publicKey,
          currentPassword: PASSWORD,
          platform: 'OTHER',
        });
        const body = {
          challengeId: challenge.challengeId,
          challenge: challenge.challenge,
          signature: registerSignature(fixture.actor, challenge, phone),
        };
        const confirmed = await fixture.service.confirmRegistration(fixture.actor, 'r3-b', body);
        assert.equal(confirmed.current.usable, true);
        await fixture.sessionService.revokeSession(fixture.sessionId, 'logout');
        const session = await SessionModel.findById(fixture.sessionId).lean();
        assert.ok(session?.revokedAt instanceof Date);
        assert.equal(
          await MobileDeviceModel.countDocuments({
            userId: fixture.userId,
            status: 'ACTIVE',
          }),
          1,
        );
      } finally {
        await fixture.cleanup();
      }
    }

    // Concurrent races: Session claim must leave a consistent outcome (no ACTIVE + revoked session
    // that completed confirm, and no silent success after revoke).
    let toctou = 0;
    for (let i = 0; i < 24; i += 1) {
      const fixture = await createFixture();
      try {
        const phone = createTestPhoneKey();
        const challenge = await fixture.service.createRegistrationChallenge(fixture.actor, {
          publicKey: phone.publicKey,
          currentPassword: PASSWORD,
          platform: 'OTHER',
        });
        const body = {
          challengeId: challenge.challengeId,
          challenge: challenge.challenge,
          signature: registerSignature(fixture.actor, challenge, phone),
        };
        let release!: () => void;
        const gate = new Promise<void>((resolve) => {
          release = resolve;
        });
        const confirmP = gate.then(() =>
          fixture.service.confirmRegistration(fixture.actor, `r3-race-${i}`, body),
        );
        const revokeP = gate.then(() =>
          fixture.sessionService.revokeOwnedSession(fixture.sessionId, fixture.userId, 'logout'),
        );
        release();
        const settled = await Promise.allSettled([confirmP, revokeP]);
        const session = await SessionModel.findById(fixture.sessionId).lean();
        const active = await MobileDeviceModel.countDocuments({
          userId: fixture.userId,
          status: 'ACTIVE',
        });
        const confirmOk = settled[0].status === 'fulfilled';
        const sessionRevoked = session?.revokedAt != null;
        // Forbidden: confirm succeeded while the session was already revoked at observation —
        // with the Session write-set, either confirm failed or confirm committed before revoke.
        if (confirmOk && sessionRevoked && active === 1) {
          // Legal: confirm won, then revoke completed. Not a TOCTOU.
        } else if (!confirmOk && sessionRevoked && active === 0) {
          // Legal: revoke won.
        } else if (confirmOk && !sessionRevoked && active === 1) {
          // Legal: confirm won; revoke lost/no-op (owned revoke may return false).
        } else if (confirmOk && sessionRevoked && active === 0) {
          toctou += 1;
        }
        if (confirmOk) {
          assert.equal(
            (settled[0] as PromiseFulfilledResult<{ current: { usable: boolean } }>).value.current
              .usable,
            true,
          );
        } else {
          assert.equal((settled[0] as PromiseRejectedResult).reason?.code, 'SESSION_NOT_ACTIVE');
        }
      } finally {
        await fixture.cleanup();
      }
    }
    assert.equal(
      toctou,
      0,
      'Session write-set must prevent confirm+empty-device under revoked session',
    );
  },
);

test('TKT-023-R3: rotation confirm loses to prior session revocation', options, async () => {
  await connect();
  const fixture = await createFixture();
  try {
    const { phone, response } = await registerDevice(fixture);
    const next = createTestPhoneKey();
    const challenge = await fixture.service.createRotationChallenge(
      fixture.actor,
      response.device.mobileDeviceId,
      { newPublicKey: next.publicKey, currentPassword: PASSWORD },
    );
    const proofs = await rotationProofs(
      fixture,
      response.device.mobileDeviceId,
      phone,
      next,
      challenge,
    );
    await fixture.sessionService.revokeSession(fixture.sessionId, 'logout');
    await expectMobileError(
      fixture.service.confirmRotation(fixture.actor, response.device.mobileDeviceId, 'r3-rot', {
        challengeId: challenge.challengeId,
        challenge: challenge.challenge,
        ...proofs,
      }),
      'SESSION_NOT_ACTIVE',
    );
    const live = await MobileDeviceModel.findById(response.device.mobileDeviceId).lean();
    assert.equal(live?.securityGeneration, 1, 'rotation did not advance after revoke');
  } finally {
    await fixture.cleanup();
  }
});
