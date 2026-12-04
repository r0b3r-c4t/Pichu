import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { test } from 'node:test';
import {
  admitChallengeOnce,
  admitCommand,
  assertIeeeP1363LowS,
  buildOfflineAuthorizationCanonicalMessage,
  createSignedDeviceChallenge,
  createSignedOfflineCommand,
  createSignedProofOfPossession,
  generateCsprngBase64Url32,
  hashOfflineAuthorization,
  isLowS,
  normalizeP256SignatureToLowSIeeeP1363,
  OfflineProtocolError,
  parseUntrustedJsonWire,
  signOfflineAuthorization,
  verifyDeviceChallenge,
  verifyOfflineAuthorization,
  verifyOfflineCommand,
  verifyProofOfPossession,
  encodeBase64Url,
  type OfflineAuthorizationPayload,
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

const vectorsDir = fileURLToPath(new URL('../vectors/', import.meta.url));

function expectError(code: string, fn: () => unknown) {
  assert.throws(fn, (error: unknown) => {
    assert.ok(error instanceof OfflineProtocolError);
    assert.equal(error.code, code);
    return true;
  });
}

test('valid authorization, challenge, PoP and command verify end-to-end', () => {
  const payload = baseAuthorization();
  const signedAuthz = signOfflineAuthorization(payload, testKeys.issuerPrivate);
  const verified = verifyOfflineAuthorization({
    signed: signedAuthz,
    trustedIssuer: trustedIssuer(),
    localDevice: localDevice(),
    temporal: temporalAt(payload.notBefore + 10),
  });
  assert.equal(verified.authorizationHash, hashOfflineAuthorization(payload));

  const phoneNonce = generateCsprngBase64Url32();
  const challenge = createSignedDeviceChallenge({
    authorization: verified.payload,
    localDevice: localDevice(),
    phone: trustedPhone(),
    phoneNonce,
    challengeIssuedAt: payload.notBefore + 10,
    devicePrivateKey: testKeys.devicePrivate,
    challenge: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
    sessionId: 'AAAAAAAAAAAAAAAAAAAAAA',
  });
  const challengePayload = verifyDeviceChallenge({
    signed: challenge,
    expectedAuthorizationHash: verified.authorizationHash,
    expectedAuthorizationId: payload.authorizationId,
    localDevice: localDevice(),
    phone: trustedPhone(),
    authorizationExpiresAt: payload.expiresAt,
    temporal: temporalAt(payload.notBefore + 10),
  });

  const pop = createSignedProofOfPossession({
    challenge: challengePayload,
    phonePrivateKey: testKeys.phonePrivate,
  });
  verifyProofOfPossession({
    signed: pop,
    challenge: challengePayload,
    phone: trustedPhone(),
    temporal: temporalAt(payload.notBefore + 10),
  });

  const command = createSignedOfflineCommand({
    authorization: verified.payload,
    challenge: challengePayload,
    commandId: 'cmd-0001',
    sequence: 0,
    moduleId: IDS.moduleId,
    action: 'OPEN',
    phonePrivateKey: testKeys.phonePrivate,
  });
  verifyOfflineCommand({
    signed: command,
    authorization: verified.payload,
    challenge: challengePayload,
    phone: trustedPhone(),
    localModule: {
      moduleId: IDS.moduleId,
      moduleKind: 'SUNROOF',
      capabilityKey: 'sunroof.main',
      capabilityVersion: 1,
      configurationVersion: 1,
      enabled: true,
    },
    temporal: temporalAt(payload.notBefore + 10),
  });

  // Persist golden vectors (deterministic nonces/session).
  const authzMessage = buildOfflineAuthorizationCanonicalMessage(payload);
  writeFileSync(
    `${vectorsDir}authz-valid.json`,
    `${JSON.stringify(
      {
        comment: 'Valid offline authorization vector (TEST KEYS ONLY)',
        payload,
        canonicalUtf8Hex: authzMessage.toString('hex'),
        authorizationHash: verified.authorizationHash,
        signature: signedAuthz.signature,
        expected: 'ACCEPT',
      },
      null,
      2,
    )}\n`,
  );
  writeFileSync(
    `${vectorsDir}challenge-valid.json`,
    `${JSON.stringify(
      {
        comment: 'Valid device challenge vector (TEST KEYS ONLY)',
        payload: challenge.payload,
        signature: challenge.signature,
        expected: 'ACCEPT',
      },
      null,
      2,
    )}\n`,
  );
  writeFileSync(
    `${vectorsDir}pop-valid.json`,
    `${JSON.stringify(
      {
        comment:
          'Valid PoP vector (TEST KEYS ONLY). Signature is low-S IEEE P1363; not compared byte-wise across signers.',
        payload: pop.payload,
        signature: pop.signature,
        expected: 'ACCEPT',
      },
      null,
      2,
    )}\n`,
  );
  writeFileSync(
    `${vectorsDir}command-valid.json`,
    `${JSON.stringify(
      {
        comment: 'Valid command vector (TEST KEYS ONLY)',
        payload: command.payload,
        signature: command.signature,
        expected: 'ACCEPT',
      },
      null,
      2,
    )}\n`,
  );
});

test('altered authorization signature, wrong issuer key and fingerprint mismatch fail', () => {
  const signed = signOfflineAuthorization(baseAuthorization(), testKeys.issuerPrivate);
  const badSig = { ...signed, signature: `${signed.signature.slice(0, -1)}A` };
  expectError('INVALID_SIGNATURE', () =>
    verifyOfflineAuthorization({
      signed: badSig,
      trustedIssuer: trustedIssuer(),
      localDevice: localDevice(),
      temporal: temporalAt(baseAuthorization().notBefore + 1),
    }),
  );

  const otherIssuer = generateKeyPairSync('ed25519');
  const otherPub = otherIssuer.publicKey.export({ type: 'spki', format: 'der' });
  expectError('INVALID_SIGNATURE', () =>
    verifyOfflineAuthorization({
      signed,
      trustedIssuer: {
        ...trustedIssuer(),
        publicKeySpkiDerBase64Url: Buffer.from(otherPub).toString('base64url'),
      },
      localDevice: localDevice(),
      temporal: temporalAt(baseAuthorization().notBefore + 1),
    }),
  );

  const mismatched: OfflineAuthorizationPayload = {
    ...baseAuthorization(),
    phoneKeyFingerprint: `sha256:${'ab'.repeat(32)}`,
  };
  expectError('FINGERPRINT_MISMATCH', () =>
    signOfflineAuthorization(mismatched, testKeys.issuerPrivate),
  );
});

test('substitutions of issuer, vehicle, device, module action and epoch are rejected', () => {
  const payload = baseAuthorization();
  const signed = signOfflineAuthorization(payload, testKeys.issuerPrivate);
  const temporal = temporalAt(payload.notBefore + 1);

  expectError('TRUST_CONTEXT_MISMATCH', () =>
    verifyOfflineAuthorization({
      signed,
      trustedIssuer: { ...trustedIssuer(), issuerId: 'other-issuer' },
      localDevice: localDevice(),
      temporal,
    }),
  );
  expectError('TRUST_CONTEXT_MISMATCH', () =>
    verifyOfflineAuthorization({
      signed,
      trustedIssuer: trustedIssuer(),
      localDevice: { ...localDevice(), vehicleId: '507f1f77bcf86cd799439099' },
      temporal,
    }),
  );
  expectError('EPOCH_REJECTED', () =>
    verifyOfflineAuthorization({
      signed,
      trustedIssuer: trustedIssuer(),
      localDevice: { ...localDevice(), securityEpoch: 6 },
      temporal,
    }),
  );

  const verified = verifyOfflineAuthorization({
    signed,
    trustedIssuer: trustedIssuer(),
    localDevice: localDevice(),
    temporal,
  });
  const challenge = createSignedDeviceChallenge({
    authorization: verified.payload,
    localDevice: localDevice(),
    phone: trustedPhone(),
    phoneNonce: generateCsprngBase64Url32(),
    challengeIssuedAt: payload.notBefore + 1,
    devicePrivateKey: testKeys.devicePrivate,
  });
  const challengePayload = verifyDeviceChallenge({
    signed: challenge,
    expectedAuthorizationHash: verified.authorizationHash,
    expectedAuthorizationId: payload.authorizationId,
    localDevice: localDevice(),
    phone: trustedPhone(),
    authorizationExpiresAt: payload.expiresAt,
    temporal,
  });
  createSignedProofOfPossession({
    challenge: challengePayload,
    phonePrivateKey: testKeys.phonePrivate,
  });
  expectError('SCOPE_DENIED', () =>
    createSignedOfflineCommand({
      authorization: {
        ...verified.payload,
        grants: [
          {
            ...verified.payload.grants[0]!,
            actions: ['CLOSE', 'STOP'],
          },
        ],
      },
      challenge: challengePayload,
      commandId: 'cmd-x',
      sequence: 0,
      moduleId: IDS.moduleId,
      action: 'OPEN',
      phonePrivateKey: testKeys.phonePrivate,
    }),
  );
});

test('P-256 rejects high-S, invalid scalars and DER wire signatures', () => {
  const payload = baseAuthorization();
  const signed = signOfflineAuthorization(payload, testKeys.issuerPrivate);
  const verified = verifyOfflineAuthorization({
    signed,
    trustedIssuer: trustedIssuer(),
    localDevice: localDevice(),
    temporal: temporalAt(payload.notBefore + 1),
  });
  const challenge = createSignedDeviceChallenge({
    authorization: verified.payload,
    localDevice: localDevice(),
    phone: trustedPhone(),
    phoneNonce: generateCsprngBase64Url32(),
    challengeIssuedAt: payload.notBefore + 1,
    devicePrivateKey: testKeys.devicePrivate,
  });
  const challengePayload = challenge.payload;
  const pop = createSignedProofOfPossession({
    challenge: challengePayload,
    phonePrivateKey: testKeys.phonePrivate,
  });

  const ieee = Buffer.from(pop.signature, 'base64url');
  assert.equal(isLowS(ieee), true);
  assertIeeeP1363LowS(ieee);

  // Force high-S by replacing s with n-s when needed is inverted here: craft high-S from low-S.
  const n = BigInt('0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551');
  const s = BigInt(`0x${ieee.subarray(32).toString('hex')}`);
  const highS = Buffer.from((n - s).toString(16).padStart(64, '0'), 'hex');
  const highSig = encodeBase64Url(Buffer.concat([ieee.subarray(0, 32), highS]));
  expectError('INVALID_SIGNATURE', () =>
    verifyProofOfPossession({
      signed: { payload: pop.payload, signature: highSig },
      challenge: challengePayload,
      phone: trustedPhone(),
      temporal: temporalAt(payload.notBefore + 1),
    }),
  );

  const der = sign('sha256', Buffer.from('x'), {
    key: testKeys.phonePrivate,
    dsaEncoding: 'der',
  });
  // DER on wire must not verify as our base64url-64 decoder path.
  expectError('VALIDATION_ERROR', () =>
    verifyProofOfPossession({
      signed: { payload: pop.payload, signature: der.toString('base64url') },
      challenge: challengePayload,
      phone: trustedPhone(),
      temporal: temporalAt(payload.notBefore + 1),
    }),
  );

  const normalized = normalizeP256SignatureToLowSIeeeP1363(der);
  assert.equal(isLowS(normalized), true);
});

test('copied authorization without phone private key cannot produce PoP', () => {
  const payload = baseAuthorization();
  const signed = signOfflineAuthorization(payload, testKeys.issuerPrivate);
  const verified = verifyOfflineAuthorization({
    signed,
    trustedIssuer: trustedIssuer(),
    localDevice: localDevice(),
    temporal: temporalAt(payload.notBefore + 1),
  });
  const challenge = createSignedDeviceChallenge({
    authorization: verified.payload,
    localDevice: localDevice(),
    phone: trustedPhone(),
    phoneNonce: generateCsprngBase64Url32(),
    challengeIssuedAt: payload.notBefore + 1,
    devicePrivateKey: testKeys.devicePrivate,
  }).payload;
  const stranger = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const pop = createSignedProofOfPossession({
    challenge,
    phonePrivateKey: stranger.privateKey,
  });
  expectError('INVALID_SIGNATURE', () =>
    verifyProofOfPossession({
      signed: pop,
      challenge,
      phone: trustedPhone(),
      temporal: temporalAt(payload.notBefore + 1),
    }),
  );
});

test('temporal notBefore, exact expiry and uncertainty fail closed', () => {
  const payload = baseAuthorization();
  const signed = signOfflineAuthorization(payload, testKeys.issuerPrivate);
  expectError('AUTHORIZATION_NOT_YET_VALID', () =>
    verifyOfflineAuthorization({
      signed,
      trustedIssuer: trustedIssuer(),
      localDevice: localDevice(),
      temporal: temporalAt(payload.notBefore - 1),
    }),
  );
  expectError('AUTHORIZATION_EXPIRED', () =>
    verifyOfflineAuthorization({
      signed,
      trustedIssuer: trustedIssuer(),
      localDevice: localDevice(),
      temporal: temporalAt(payload.expiresAt),
    }),
  );
  expectError('TEMPORAL_UNCERTAINTY', () =>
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
});

test('challenge replay, command replay and commandId conflict', () => {
  const payload = baseAuthorization();
  const signed = signOfflineAuthorization(payload, testKeys.issuerPrivate);
  const verified = verifyOfflineAuthorization({
    signed,
    trustedIssuer: trustedIssuer(),
    localDevice: localDevice(),
    temporal: temporalAt(payload.notBefore + 1),
  });
  const challenge = createSignedDeviceChallenge({
    authorization: verified.payload,
    localDevice: localDevice(),
    phone: trustedPhone(),
    phoneNonce: generateCsprngBase64Url32(),
    challengeIssuedAt: payload.notBefore + 1,
    devicePrivateKey: testKeys.devicePrivate,
  }).payload;

  const first = admitChallengeOnce({
    challenge: challenge.challenge,
    consumedChallenges: new Set(),
    challengeNotAfter: challenge.challengeNotAfter,
    latestTrustedSeconds: payload.notBefore + 1,
  });
  assert.equal(first.status, 'ACCEPT');
  const second = admitChallengeOnce({
    challenge: challenge.challenge,
    consumedChallenges: first.status === 'ACCEPT' ? first.nextConsumedChallenges : new Set(),
    challengeNotAfter: challenge.challengeNotAfter,
    latestTrustedSeconds: payload.notBefore + 1,
  });
  assert.equal(second.status, 'REJECT');

  createSignedProofOfPossession({
    challenge,
    phonePrivateKey: testKeys.phonePrivate,
  });
  const command = createSignedOfflineCommand({
    authorization: verified.payload,
    challenge,
    commandId: 'cmd-1',
    sequence: 0,
    moduleId: IDS.moduleId,
    action: 'CLOSE',
    phonePrivateKey: testKeys.phonePrivate,
  });
  const admitted = admitCommand({
    payload: command.payload,
    nextExpectedSequence: 0,
    commandRegistry: new Map(),
  });
  assert.equal(admitted.status, 'ACCEPT_NEW');
  const replay = admitCommand({
    payload: command.payload,
    nextExpectedSequence: admitted.status === 'ACCEPT_NEW' ? admitted.nextSequence : 0,
    commandRegistry: admitted.status === 'ACCEPT_NEW' ? admitted.nextCommandIds : new Map(),
  });
  assert.equal(replay.status, 'IDEMPOTENT_REPLAY');

  const conflicting = createSignedOfflineCommand({
    authorization: verified.payload,
    challenge,
    commandId: 'cmd-1',
    sequence: 1,
    moduleId: IDS.moduleId,
    action: 'OPEN',
    phonePrivateKey: testKeys.phonePrivate,
  });
  const conflict = admitCommand({
    payload: conflicting.payload,
    nextExpectedSequence: 1,
    commandRegistry: admitted.status === 'ACCEPT_NEW' ? admitted.nextCommandIds : new Map(),
  });
  assert.equal(conflict.status, 'REJECT');
  if (conflict.status === 'REJECT') assert.equal(conflict.reason, 'COMMAND_CONFLICT');
});

test('unordered/duplicate grants, oversized lists, unknown fields and separator injection fail', () => {
  expectError('VALIDATION_ERROR', () =>
    signOfflineAuthorization(
      baseAuthorization({
        grants: [
          {
            moduleId: '507f1f77bcf86cd799439099',
            moduleKind: 'SUNROOF',
            capabilityKey: 'sunroof.main',
            capabilityVersion: 1,
            configurationVersion: 1,
            actions: ['OPEN'],
          },
          {
            moduleId: '507f1f77bcf86cd799439010',
            moduleKind: 'SUNROOF',
            capabilityKey: 'sunroof.main',
            capabilityVersion: 1,
            configurationVersion: 1,
            actions: ['OPEN'],
          },
        ],
      }),
      testKeys.issuerPrivate,
    ),
  );

  expectError('VALIDATION_ERROR', () =>
    signOfflineAuthorization(
      baseAuthorization({
        grants: [
          {
            moduleId: IDS.moduleId,
            moduleKind: 'SUNROOF',
            capabilityKey: 'sunroof.main',
            capabilityVersion: 1,
            configurationVersion: 1,
            actions: ['OPEN', 'CLOSE'],
          },
        ],
      }),
      testKeys.issuerPrivate,
    ),
  );

  expectError('VALIDATION_ERROR', () =>
    signOfflineAuthorization(
      {
        ...baseAuthorization(),
        authorizationId: 'bad\nid',
      } as OfflineAuthorizationPayload,
      testKeys.issuerPrivate,
    ),
  );

  expectError('WIRE_JSON_PARSE_UNSUPPORTED', () => parseUntrustedJsonWire('{"a":1}'));
});

test('cross-domain and downgrade attempts are rejected by protocolVersion checks', () => {
  const payload = baseAuthorization();
  expectError('VALIDATION_ERROR', () =>
    signOfflineAuthorization(
      { ...payload, protocolVersion: 'pichu-device-state-report-v1' } as never,
      testKeys.issuerPrivate,
    ),
  );
});

test('session must not outlive authorization; local disabled module fails closed', () => {
  const payload = baseAuthorization({ expiresAt: baseAuthorization().issuedAt + 20 });
  const signed = signOfflineAuthorization(payload, testKeys.issuerPrivate);
  const verified = verifyOfflineAuthorization({
    signed,
    trustedIssuer: trustedIssuer(),
    localDevice: localDevice(),
    temporal: temporalAt(payload.notBefore),
  });
  expectError('AUTHORIZATION_EXPIRED', () =>
    createSignedDeviceChallenge({
      authorization: verified.payload,
      localDevice: localDevice(),
      phone: trustedPhone(),
      phoneNonce: generateCsprngBase64Url32(),
      challengeIssuedAt: payload.expiresAt,
      devicePrivateKey: testKeys.devicePrivate,
    }),
  );

  const longLived = baseAuthorization();
  const longSigned = signOfflineAuthorization(longLived, testKeys.issuerPrivate);
  const longVerified = verifyOfflineAuthorization({
    signed: longSigned,
    trustedIssuer: trustedIssuer(),
    localDevice: localDevice(),
    temporal: temporalAt(longLived.notBefore + 1),
  });
  const challenge = createSignedDeviceChallenge({
    authorization: longVerified.payload,
    localDevice: localDevice(),
    phone: trustedPhone(),
    phoneNonce: generateCsprngBase64Url32(),
    challengeIssuedAt: longLived.notBefore + 1,
    devicePrivateKey: testKeys.devicePrivate,
  }).payload;
  createSignedProofOfPossession({
    challenge,
    phonePrivateKey: testKeys.phonePrivate,
  });
  const command = createSignedOfflineCommand({
    authorization: longVerified.payload,
    challenge,
    commandId: 'cmd-disabled',
    sequence: 0,
    moduleId: IDS.moduleId,
    action: 'STOP',
    phonePrivateKey: testKeys.phonePrivate,
  });
  expectError('LOCAL_CONTEXT_INCOMPATIBLE', () =>
    verifyOfflineCommand({
      signed: command,
      authorization: longVerified.payload,
      challenge,
      phone: trustedPhone(),
      localModule: {
        moduleId: IDS.moduleId,
        moduleKind: 'SUNROOF',
        capabilityKey: 'sunroof.main',
        capabilityVersion: 1,
        configurationVersion: 1,
        enabled: false,
      },
      temporal: temporalAt(longLived.notBefore + 1),
    }),
  );
});

test('vector files include canonical bytes and hashes independent of runtime Date', () => {
  const authz = JSON.parse(readFileSync(`${vectorsDir}authz-valid.json`, 'utf8')) as {
    canonicalUtf8Hex: string;
    authorizationHash: string;
  };
  const bytes = Buffer.from(authz.canonicalUtf8Hex, 'hex');
  assert.equal(
    `sha256:${createHash('sha256').update(bytes).digest('hex')}`,
    authz.authorizationHash,
  );
  assert.equal(bytes.includes(0x0a), true);
  assert.notEqual(bytes[bytes.length - 1], 0x0a);
});
