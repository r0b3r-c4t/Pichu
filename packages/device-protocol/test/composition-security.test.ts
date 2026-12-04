import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  createSignedDeviceChallenge,
  createSignedOfflineCommand,
  createSignedProofOfPossession,
  establishOfflineSession,
  generateCsprngBase64Url32,
  isEstablishedOfflineSession,
  OfflineProtocolError,
  signOfflineAuthorization,
  verifyAndAdmitOfflineCommand,
  verifyOfflineAuthorization,
  verifyOfflineCommand,
  type EstablishedOfflineSession,
} from '../src/index.js';
import {
  baseAuthorization,
  IDS,
  localDevice,
  temporalAt,
  testKeys,
  trustedIssuer,
  trustedPhone,
} from './fixtures.js';

const moduleContext = {
  moduleId: IDS.moduleId,
  moduleKind: 'SUNROOF' as const,
  capabilityKey: 'sunroof.main',
  capabilityVersion: 1,
  configurationVersion: 1,
  enabled: true,
};

function expectCode(code: string, fn: () => unknown) {
  assert.throws(fn, (error: unknown) => {
    assert.ok(error instanceof OfflineProtocolError);
    assert.equal(error.code, code);
    return true;
  });
}

function signFlow(at = baseAuthorization().notBefore + 10) {
  const payload = baseAuthorization();
  const signedAuthorization = signOfflineAuthorization(payload, testKeys.issuerPrivate);
  const phoneNonce = generateCsprngBase64Url32();
  const signedChallenge = createSignedDeviceChallenge({
    authorization: payload,
    localDevice: localDevice(),
    phone: trustedPhone(),
    phoneNonce,
    challengeIssuedAt: at,
    devicePrivateKey: testKeys.devicePrivate,
  });
  const signedPop = createSignedProofOfPossession({
    challenge: signedChallenge.payload,
    phonePrivateKey: testKeys.phonePrivate,
  });
  return { payload, signedAuthorization, signedChallenge, signedPop, at };
}

test('composition: unverified authorization cannot become a sealed session', () => {
  const { signedAuthorization, signedChallenge, signedPop, at } = signFlow();
  expectCode('INVALID_SIGNATURE', () =>
    establishOfflineSession({
      signedAuthorization,
      trustedIssuer: {
        ...trustedIssuer(),
        publicKeySpkiDerBase64Url: testKeys.devicePublic.spkiDerBase64Url,
      },
      localDevice: localDevice(),
      phone: trustedPhone(),
      signedChallenge,
      signedPop,
      temporal: temporalAt(at),
      consumedChallenges: new Set(),
    }),
  );
});

test('composition: fabricated session cannot skip challenge and PoP for command admission', () => {
  const { payload, signedAuthorization, signedChallenge, signedPop, at } = signFlow();
  const established = establishOfflineSession({
    signedAuthorization,
    trustedIssuer: trustedIssuer(),
    localDevice: localDevice(),
    phone: trustedPhone(),
    signedChallenge,
    signedPop,
    temporal: temporalAt(at),
    consumedChallenges: new Set(),
  });
  assert.equal(isEstablishedOfflineSession(established.session), true);

  const forged = {
    authorization: payload,
    authorizationHash: established.session.authorizationHash,
    challenge: signedChallenge.payload,
    transcriptHash: established.session.transcriptHash,
    phone: trustedPhone(),
    localDevice: localDevice(),
  } as EstablishedOfflineSession;
  assert.equal(isEstablishedOfflineSession(forged), false);

  const command = createSignedOfflineCommand({
    authorization: payload,
    challenge: signedChallenge.payload,
    commandId: 'cmd-forge',
    sequence: 0,
    moduleId: IDS.moduleId,
    action: 'OPEN',
    phonePrivateKey: testKeys.phonePrivate,
  });
  expectCode('TRUST_CONTEXT_MISMATCH', () =>
    verifyAndAdmitOfflineCommand({
      session: forged,
      signedCommand: command,
      localDevice: localDevice(),
      localModule: moduleContext,
      temporal: temporalAt(at),
      nextExpectedSequence: 0,
      commandRegistry: new Map(),
    }),
  );
});

test('composition: ESP32 key verified against trusted local context; arbitrary transcript rejected', () => {
  const { signedAuthorization, signedChallenge, signedPop, at, payload } = signFlow();
  expectCode('FINGERPRINT_MISMATCH', () =>
    establishOfflineSession({
      signedAuthorization,
      trustedIssuer: trustedIssuer(),
      localDevice: {
        ...localDevice(),
        devicePublicKeySpkiDerBase64Url: testKeys.issuerPublic.spkiDerBase64Url,
      },
      phone: trustedPhone(),
      signedChallenge,
      signedPop,
      temporal: temporalAt(at),
      consumedChallenges: new Set(),
    }),
  );

  const tampered = {
    payload: {
      ...createSignedOfflineCommand({
        authorization: payload,
        challenge: signedChallenge.payload,
        commandId: 'cmd-bad-transcript',
        sequence: 0,
        moduleId: IDS.moduleId,
        action: 'CLOSE',
        phonePrivateKey: testKeys.phonePrivate,
      }).payload,
      transcriptHash: `sha256:${'11'.repeat(32)}`,
    },
    signature: 'ignored',
  };
  expectCode('TRUST_CONTEXT_MISMATCH', () =>
    verifyOfflineCommand({
      signed: tampered as never,
      authorization: payload,
      challenge: signedChallenge.payload,
      phone: trustedPhone(),
      localModule: moduleContext,
      temporal: temporalAt(at),
    }),
  );

  const established = establishOfflineSession({
    signedAuthorization,
    trustedIssuer: trustedIssuer(),
    localDevice: localDevice(),
    phone: trustedPhone(),
    signedChallenge,
    signedPop,
    temporal: temporalAt(at),
    consumedChallenges: new Set(),
  });
  assert.throws(() => {
    const grant = established.session.authorization.grants[0] as unknown as {
      actions: string[];
    };
    grant.actions.push('OPEN');
  });
});

test('composition: command admission revalidates epoch and local module; session does not update trust', () => {
  const { signedAuthorization, signedChallenge, signedPop, at, payload } = signFlow();
  const established = establishOfflineSession({
    signedAuthorization,
    trustedIssuer: trustedIssuer(),
    localDevice: localDevice(),
    phone: trustedPhone(),
    signedChallenge,
    signedPop,
    temporal: temporalAt(at),
    consumedChallenges: new Set(),
  });
  const command = createSignedOfflineCommand({
    authorization: payload,
    challenge: signedChallenge.payload,
    commandId: 'cmd-epoch',
    sequence: 0,
    moduleId: IDS.moduleId,
    action: 'STOP',
    phonePrivateKey: testKeys.phonePrivate,
  });
  expectCode('EPOCH_REJECTED', () =>
    verifyAndAdmitOfflineCommand({
      session: established.session,
      signedCommand: command,
      localDevice: { ...localDevice(), securityEpoch: 99 },
      localModule: moduleContext,
      temporal: temporalAt(at),
      nextExpectedSequence: 0,
      commandRegistry: new Map(),
    }),
  );
  expectCode('LOCAL_CONTEXT_INCOMPATIBLE', () =>
    verifyAndAdmitOfflineCommand({
      session: established.session,
      signedCommand: command,
      localDevice: localDevice(),
      localModule: { ...moduleContext, configurationVersion: 9 },
      temporal: temporalAt(at),
      nextExpectedSequence: 0,
      commandRegistry: new Map(),
    }),
  );
});

test('replay: device-scoped commandId survives session/authz change; sequence and UNCERTAIN guidance', () => {
  const first = signFlow();
  const established = establishOfflineSession({
    signedAuthorization: first.signedAuthorization,
    trustedIssuer: trustedIssuer(),
    localDevice: localDevice(),
    phone: trustedPhone(),
    signedChallenge: first.signedChallenge,
    signedPop: first.signedPop,
    temporal: temporalAt(first.at),
    consumedChallenges: new Set(),
  });
  const command = createSignedOfflineCommand({
    authorization: first.payload,
    challenge: first.signedChallenge.payload,
    commandId: 'cmd-shared',
    sequence: 0,
    moduleId: IDS.moduleId,
    action: 'OPEN',
    phonePrivateKey: testKeys.phonePrivate,
  });
  const admitted = verifyAndAdmitOfflineCommand({
    session: established.session,
    signedCommand: command,
    localDevice: localDevice(),
    localModule: moduleContext,
    temporal: temporalAt(first.at),
    nextExpectedSequence: 0,
    commandRegistry: new Map(),
  });
  assert.equal(admitted.admission.status, 'ACCEPT_NEW');
  assert.equal(admitted.physicalGuidance, 'UNCERTAIN');
  const registry =
    admitted.admission.status === 'ACCEPT_NEW' ? admitted.admission.nextCommandIds : new Map();

  const exactReplay = verifyAndAdmitOfflineCommand({
    session: established.session,
    signedCommand: command,
    localDevice: localDevice(),
    localModule: moduleContext,
    temporal: temporalAt(first.at),
    nextExpectedSequence: admitted.nextExpectedSequence,
    commandRegistry: registry,
  });
  assert.equal(exactReplay.admission.status, 'IDEMPOTENT_REPLAY');
  assert.equal(exactReplay.physicalGuidance, 'DO_NOT_ACTUATE');

  const payload2 = baseAuthorization({
    authorizationId: 'authz-test-0002',
  });
  const signedAuthorization2 = signOfflineAuthorization(payload2, testKeys.issuerPrivate);
  const signedChallenge2 = createSignedDeviceChallenge({
    authorization: payload2,
    localDevice: localDevice(),
    phone: trustedPhone(),
    phoneNonce: generateCsprngBase64Url32(),
    challengeIssuedAt: first.at + 1,
    devicePrivateKey: testKeys.devicePrivate,
  });
  const signedPop2 = createSignedProofOfPossession({
    challenge: signedChallenge2.payload,
    phonePrivateKey: testKeys.phonePrivate,
  });
  const established2 = establishOfflineSession({
    signedAuthorization: signedAuthorization2,
    trustedIssuer: trustedIssuer(),
    localDevice: localDevice(),
    phone: trustedPhone(),
    signedChallenge: signedChallenge2,
    signedPop: signedPop2,
    temporal: temporalAt(first.at + 1),
    consumedChallenges: established.nextConsumedChallenges,
  });
  const command2 = createSignedOfflineCommand({
    authorization: payload2,
    challenge: signedChallenge2.payload,
    commandId: 'cmd-shared',
    sequence: 0,
    moduleId: IDS.moduleId,
    action: 'OPEN',
    phonePrivateKey: testKeys.phonePrivate,
  });
  // Same commandId, different content under a new session/authz ⇒ conflict, no silent re-admit.
  expectCode('REPLAY_REJECTED', () =>
    verifyAndAdmitOfflineCommand({
      session: established2.session,
      signedCommand: command2,
      localDevice: localDevice(),
      localModule: moduleContext,
      temporal: temporalAt(first.at + 1),
      nextExpectedSequence: 0,
      commandRegistry: registry,
    }),
  );

  const seqBad = createSignedOfflineCommand({
    authorization: payload2,
    challenge: signedChallenge2.payload,
    commandId: 'cmd-seq-bad',
    sequence: 5,
    moduleId: IDS.moduleId,
    action: 'CLOSE',
    phonePrivateKey: testKeys.phonePrivate,
  });
  expectCode('REPLAY_REJECTED', () =>
    verifyAndAdmitOfflineCommand({
      session: established2.session,
      signedCommand: seqBad,
      localDevice: localDevice(),
      localModule: moduleContext,
      temporal: temporalAt(first.at + 1),
      nextExpectedSequence: 0,
      commandRegistry: registry,
    }),
  );
});

test('time: inclusive notBefore, exclusive expiresAt, max lifetime, skew and challenge TTL edges', () => {
  const issuedAt = 1_700_000_000;
  const maxLifetime = baseAuthorization({
    issuedAt,
    notBefore: issuedAt,
    expiresAt: issuedAt + 86_400,
  });
  assert.ok(signOfflineAuthorization(maxLifetime, testKeys.issuerPrivate));
  expectCode('VALIDATION_ERROR', () =>
    signOfflineAuthorization(
      baseAuthorization({
        issuedAt,
        notBefore: issuedAt,
        expiresAt: issuedAt + 86_401,
      }),
      testKeys.issuerPrivate,
    ),
  );

  const payload = baseAuthorization({
    issuedAt,
    notBefore: issuedAt + 10,
    expiresAt: issuedAt + 10 + 3_600,
  });
  const signed = signOfflineAuthorization(payload, testKeys.issuerPrivate);
  expectCode('AUTHORIZATION_NOT_YET_VALID', () =>
    verifyOfflineAuthorization({
      signed,
      trustedIssuer: trustedIssuer(),
      localDevice: localDevice(),
      temporal: temporalAt(payload.notBefore - 1),
    }),
  );
  assert.ok(
    verifyOfflineAuthorization({
      signed,
      trustedIssuer: trustedIssuer(),
      localDevice: localDevice(),
      temporal: temporalAt(payload.notBefore),
    }),
  );
  assert.ok(
    verifyOfflineAuthorization({
      signed,
      trustedIssuer: trustedIssuer(),
      localDevice: localDevice(),
      temporal: temporalAt(payload.expiresAt - 1),
    }),
  );
  expectCode('AUTHORIZATION_EXPIRED', () =>
    verifyOfflineAuthorization({
      signed,
      trustedIssuer: trustedIssuer(),
      localDevice: localDevice(),
      temporal: temporalAt(payload.expiresAt),
    }),
  );
  assert.ok(
    verifyOfflineAuthorization({
      signed,
      trustedIssuer: trustedIssuer(),
      localDevice: localDevice(),
      temporal: {
        earliestTrustedSeconds: payload.notBefore,
        latestTrustedSeconds: payload.notBefore + 5,
      },
    }),
  );
  expectCode('TEMPORAL_UNCERTAINTY', () =>
    verifyOfflineAuthorization({
      signed,
      trustedIssuer: trustedIssuer(),
      localDevice: localDevice(),
      temporal: {
        earliestTrustedSeconds: payload.notBefore,
        latestTrustedSeconds: payload.notBefore + 6,
      },
    }),
  );

  const verified = verifyOfflineAuthorization({
    signed,
    trustedIssuer: trustedIssuer(),
    localDevice: localDevice(),
    temporal: temporalAt(payload.notBefore),
  });
  const challenge = createSignedDeviceChallenge({
    authorization: verified.payload,
    localDevice: localDevice(),
    phone: trustedPhone(),
    phoneNonce: generateCsprngBase64Url32(),
    challengeIssuedAt: payload.notBefore,
    devicePrivateKey: testKeys.devicePrivate,
  });
  assert.equal(challenge.payload.challengeNotAfter - challenge.payload.challengeIssuedAt, 30);
  assert.equal(challenge.payload.sessionNotAfter - challenge.payload.challengeIssuedAt, 300);
});
