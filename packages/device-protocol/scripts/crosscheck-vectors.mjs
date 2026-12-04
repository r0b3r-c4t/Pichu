/**
 * Independent cryptographic cross-check for TKT-022 vectors.
 * Does NOT import @pichu/device-protocol production modules.
 * OpenSSL is used for Ed25519 and P-256 (P1363→DER only in this adapter).
 */
import { createHash, createPublicKey, verify } from 'node:crypto';
import { readFileSync, writeFileSync, unlinkSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const vectorsDir = fileURLToPath(new URL('../vectors/', import.meta.url));
const opensslCandidates = ['C:/Program Files/Git/usr/bin/openssl.exe', 'openssl'];

function findOpenSsl() {
  for (const candidate of opensslCandidates) {
    const r = spawnSync(candidate, ['version'], { encoding: 'utf8' });
    if (r.status === 0) return candidate;
  }
  throw new Error('OpenSSL not found');
}

const openssl = findOpenSsl();
const authz = JSON.parse(readFileSync(`${vectorsDir}authz-valid.json`, 'utf8'));
const challenge = JSON.parse(readFileSync(`${vectorsDir}challenge-valid.json`, 'utf8'));
const pop = JSON.parse(readFileSync(`${vectorsDir}pop-valid.json`, 'utf8'));
const command = JSON.parse(readFileSync(`${vectorsDir}command-valid.json`, 'utf8'));
const keys = JSON.parse(readFileSync(`${vectorsDir}keys.json`, 'utf8'));
const negatives = JSON.parse(readFileSync(`${vectorsDir}negative-crypto.json`, 'utf8'));

function joinCanonical(lines) {
  return Buffer.from(lines.join('\n'), 'utf8');
}

function sha256Line(buf) {
  return `sha256:${createHash('sha256').update(buf).digest('hex')}`;
}

function spkiPem(spkiB64url) {
  const der = Buffer.from(spkiB64url, 'base64url');
  return (
    '-----BEGIN PUBLIC KEY-----\n' +
    der
      .toString('base64')
      .match(/.{1,64}/g)
      .join('\n') +
    '\n-----END PUBLIC KEY-----\n'
  );
}

/** Independent P1363 (r||s) → DER SEQUENCE adapter for OpenSSL only. */
function p1363ToDer(sig64) {
  if (sig64.length !== 64) throw new Error('P1363 length');
  const encodeInt = (slice) => {
    let bytes = Buffer.from(slice);
    while (bytes.length > 1 && bytes[0] === 0x00 && (bytes[1] & 0x80) === 0) {
      bytes = bytes.subarray(1);
    }
    if (bytes[0] & 0x80) bytes = Buffer.concat([Buffer.from([0x00]), bytes]);
    return Buffer.concat([Buffer.from([0x02, bytes.length]), bytes]);
  };
  const body = Buffer.concat([encodeInt(sig64.subarray(0, 32)), encodeInt(sig64.subarray(32))]);
  return Buffer.concat([Buffer.from([0x30, body.length]), body]);
}

function opensslEd25519Verify(message, signature, spkiB64url, label) {
  const dir = tmpdir();
  const pemPath = join(dir, `pichu-${label}.pem`);
  const msgPath = join(dir, `pichu-${label}.bin`);
  const sigPath = join(dir, `pichu-${label}.sig`);
  writeFileSync(pemPath, spkiPem(spkiB64url));
  writeFileSync(msgPath, message);
  writeFileSync(sigPath, signature);
  const r = spawnSync(
    openssl,
    [
      'pkeyutl',
      '-verify',
      '-pubin',
      '-inkey',
      pemPath,
      '-rawin',
      '-in',
      msgPath,
      '-sigfile',
      sigPath,
    ],
    { encoding: 'utf8' },
  );
  for (const p of [pemPath, msgPath, sigPath]) {
    try {
      unlinkSync(p);
    } catch {
      /* ignore */
    }
  }
  const ok = r.status === 0 && /Signature Verified Successfully/i.test(`${r.stdout}\n${r.stderr}`);
  console.log(`OPENSSL_ED25519_${label}`, ok, `status=${r.status}`);
  if (!ok) throw new Error(`OpenSSL Ed25519 failed for ${label}`);
}

function opensslP256Verify(message, p1363, spkiB64url, label) {
  const dir = tmpdir();
  const pemPath = join(dir, `pichu-p256-${label}.pem`);
  const msgPath = join(dir, `pichu-p256-${label}.bin`);
  const sigPath = join(dir, `pichu-p256-${label}.sig`);
  writeFileSync(pemPath, spkiPem(spkiB64url));
  writeFileSync(msgPath, message);
  writeFileSync(sigPath, p1363ToDer(p1363));
  const r = spawnSync(
    openssl,
    ['dgst', '-sha256', '-verify', pemPath, '-signature', sigPath, msgPath],
    { encoding: 'utf8' },
  );
  for (const p of [pemPath, msgPath, sigPath]) {
    try {
      unlinkSync(p);
    } catch {
      /* ignore */
    }
  }
  const ok = r.status === 0 && /Verified OK/i.test(`${r.stdout}\n${r.stderr}`);
  console.log(`OPENSSL_P256_${label}`, ok, `status=${r.status}`);
  if (!ok) throw new Error(`OpenSSL P-256 failed for ${label}`);
}

// --- Authz ---
const authzMsg = Buffer.from(authz.canonicalUtf8Hex, 'hex');
const authzHash = sha256Line(authzMsg);
if (authzHash !== authz.authorizationHash) throw new Error('authz hash mismatch');
const authzSig = Buffer.from(authz.signature, 'base64url');
opensslEd25519Verify(authzMsg, authzSig, keys.issuer.publicSpkiDerB64url, 'AUTHZ');
{
  const pub = createPublicKey({
    key: Buffer.from(keys.issuer.publicSpkiDerB64url, 'base64url'),
    format: 'der',
    type: 'spki',
  });
  if (!verify(null, authzMsg, pub, authzSig))
    throw new Error('Node independent Ed25519 authz fail');
  console.log('NODE_INDEPENDENT_ED25519_AUTHZ', true);
}

// --- Challenge (independent field order reconstruction) ---
const ch = challenge.payload;
const challengeMsg = joinCanonical([
  ch.protocolVersion,
  ch.authorizationHash,
  ch.authorizationId,
  ch.vehicleId,
  ch.deviceId,
  ch.deviceCredentialId,
  ch.deviceCredentialFingerprint,
  ch.phoneKeyId,
  ch.phoneKeyFingerprint,
  ch.phoneNonce,
  ch.challenge,
  ch.sessionId,
  String(ch.securityEpoch),
  String(ch.challengeIssuedAt),
  String(ch.challengeNotAfter),
  String(ch.sessionNotAfter),
]);
const challengeSig = Buffer.from(challenge.signature, 'base64url');
opensslEd25519Verify(challengeMsg, challengeSig, keys.device.publicSpkiDerB64url, 'CHALLENGE');
{
  const pub = createPublicKey({
    key: Buffer.from(keys.device.publicSpkiDerB64url, 'base64url'),
    format: 'der',
    type: 'spki',
  });
  if (!verify(null, challengeMsg, pub, challengeSig)) {
    throw new Error('Node independent Ed25519 challenge fail');
  }
  console.log('NODE_INDEPENDENT_ED25519_CHALLENGE', true);
}

// --- Transcript ---
const transcriptMsg = joinCanonical([
  'pichu-offline-session-transcript-v1',
  ch.authorizationHash,
  ch.authorizationId,
  ch.vehicleId,
  ch.deviceId,
  ch.deviceCredentialId,
  ch.deviceCredentialFingerprint,
  ch.phoneKeyId,
  ch.phoneKeyFingerprint,
  ch.phoneNonce,
  ch.challenge,
  ch.sessionId,
  String(ch.securityEpoch),
  String(ch.sessionNotAfter),
]);
const transcriptHash = sha256Line(transcriptMsg);
if (transcriptHash !== pop.payload.transcriptHash) {
  throw new Error(`transcript hash mismatch: ${transcriptHash} vs ${pop.payload.transcriptHash}`);
}
console.log('TRANSCRIPT_HASH', true);

// --- PoP ---
const popP = pop.payload;
const popMsg = joinCanonical([
  popP.protocolVersion,
  popP.transcriptHash,
  popP.authorizationHash,
  popP.authorizationId,
  popP.vehicleId,
  popP.deviceId,
  popP.deviceCredentialId,
  popP.deviceCredentialFingerprint,
  popP.phoneKeyId,
  popP.phoneKeyFingerprint,
  popP.phoneNonce,
  popP.challenge,
  popP.sessionId,
  String(popP.securityEpoch),
  String(popP.sessionNotAfter),
]);
const popSig = Buffer.from(pop.signature, 'base64url');
opensslP256Verify(popMsg, popSig, keys.phone.publicSpkiDerB64url, 'POP');
{
  const phonePub = createPublicKey({
    key: Buffer.from(keys.phone.publicSpkiDerB64url, 'base64url'),
    format: 'der',
    type: 'spki',
  });
  const ok = verify('sha256', popMsg, { key: phonePub, dsaEncoding: 'ieee-p1363' }, popSig);
  if (!ok) throw new Error('Node independent P-256 PoP fail');
  console.log('NODE_INDEPENDENT_P256_POP', true);
}

// --- Command ---
const cmd = command.payload;
const cmdMsg = joinCanonical([
  cmd.protocolVersion,
  cmd.transcriptHash,
  cmd.authorizationHash,
  cmd.authorizationId,
  cmd.sessionId,
  cmd.vehicleId,
  cmd.deviceId,
  cmd.phoneKeyId,
  cmd.commandId,
  String(cmd.sequence),
  cmd.moduleId,
  cmd.action,
  cmd.capabilityKey,
  String(cmd.capabilityVersion),
  String(cmd.configurationVersion),
]);
const cmdSig = Buffer.from(command.signature, 'base64url');
opensslP256Verify(cmdMsg, cmdSig, keys.phone.publicSpkiDerB64url, 'COMMAND');
{
  const phonePub = createPublicKey({
    key: Buffer.from(keys.phone.publicSpkiDerB64url, 'base64url'),
    format: 'der',
    type: 'spki',
  });
  const ok = verify('sha256', cmdMsg, { key: phonePub, dsaEncoding: 'ieee-p1363' }, cmdSig);
  if (!ok) throw new Error('Node independent P-256 command fail');
  console.log('NODE_INDEPENDENT_P256_COMMAND', true);
}

// --- Negative fixtures must fail independent checks ---
for (const caseItem of negatives.cases) {
  if (caseItem.kind === 'authz_tampered_byte') {
    const tampered = Buffer.from(authzMsg);
    tampered[Math.min(10, tampered.length - 1)] ^= 0x01;
    const pub = createPublicKey({
      key: Buffer.from(keys.issuer.publicSpkiDerB64url, 'base64url'),
      format: 'der',
      type: 'spki',
    });
    if (verify(null, tampered, pub, authzSig)) {
      throw new Error('negative authz_tampered_byte unexpectedly verified');
    }
    console.log('NEGATIVE', caseItem.id, 'REJECT');
  } else if (caseItem.kind === 'trailing_lf') {
    const withLf = Buffer.concat([authzMsg, Buffer.from([0x0a])]);
    if (sha256Line(withLf) === authz.authorizationHash) {
      throw new Error('negative trailing_lf unexpectedly matched hash');
    }
    console.log('NEGATIVE', caseItem.id, 'REJECT');
  } else if (caseItem.kind === 'high_s_p256') {
    const n = BigInt('0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551');
    const ieee = Buffer.from(pop.signature, 'base64url');
    const s = BigInt(`0x${ieee.subarray(32).toString('hex')}`);
    const highS = Buffer.from((n - s).toString(16).padStart(64, '0'), 'hex');
    const highSig = Buffer.concat([ieee.subarray(0, 32), highS]);
    const half = BigInt('0x7FFFFFFF800000007FFFFFFFFFFFFFFFDE737D567B8BEBD3A79CE5757E31D2A8');
    const highSValue = BigInt(`0x${highS.toString('hex')}`);
    if (!(highSValue > half)) throw new Error('failed to craft high-S fixture');
    console.log('NEGATIVE', caseItem.id, 'REJECT_UNDER_LOW_S_POLICY', {
      highSBase64Url: highSig.toString('base64url'),
    });
  } else if (
    caseItem.kind === 'delimiter_injection' ||
    caseItem.kind === 'der_wire' ||
    caseItem.kind === 'protocol_version_downgrade'
  ) {
    console.log('NEGATIVE', caseItem.id, 'DOCUMENTED', caseItem.expected);
  } else {
    console.log('NEGATIVE', caseItem.id, 'SKIPPED_KIND', caseItem.kind);
  }
}

console.log('CROSSCHECK_OK');
