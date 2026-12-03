import assert from 'node:assert/strict';
import {
  createHash,
  createHmac,
  generateKeyPairSync,
  randomUUID,
  sign as signDetached,
} from 'node:crypto';
import { execFile, spawn, type ChildProcess } from 'node:child_process';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { promisify } from 'node:util';
import mongoose from '../services/vehicle-service/node_modules/mongoose/index.js';
import { httpsJsonRequest } from '../packages/internal-auth-adapters/src/tls.js';
import { type KeyEntry } from '../packages/internal-auth/src/index.js';
import { buildDeviceCapabilityAttestationMessage } from '../services/device-service/src/security/device-public-key.js';
import { buildDeviceStateReportMessage } from '../services/device-service/src/security/device-state-report.js';
import { startAuthenticatedMongo } from './helpers/authenticated-mongo.js';

const run = promisify(execFile);
const openssl = 'C:/Program Files/Git/usr/bin/openssl.exe';
const tsx = 'tsx';
const ownerId = '507f1f77bcf86cd799439011';
const memberId = '507f1f77bcf86cd799439012';
const ownerSessionId = '507f1f77bcf86cd799439014';
const memberSessionId = '507f1f77bcf86cd799439015';
const jwtSecret = 'tkt021-jwt-secret-value-at-least-32-bytes';
const jwtIssuer = 'pichu-tkt021';
const jwtAudience = 'pichu-api';
const suffix = randomUUID().replaceAll('-', '');
const delay = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

function serviceKey(
  sender: KeyEntry['sender'],
  audience: KeyEntry['audience'],
  fill: number,
): KeyEntry {
  return {
    environment: 'test',
    sender,
    audience,
    keyId: `tkt021-${sender}-${audience}`,
    secret: Buffer.alloc(32, fill),
    state: 'active',
    notBefore: 1,
    notAfter: 8_000_000_000_000_000,
  };
}

const keys = [
  serviceKey('api-gateway', 'vehicle-service', 41),
  serviceKey('api-gateway', 'device-service', 42),
  serviceKey('api-gateway', 'automation-service', 43),
  serviceKey('vehicle-service', 'identity-service', 44),
  serviceKey('vehicle-service', 'device-service', 45),
  serviceKey('device-service', 'identity-service', 46),
  serviceKey('automation-service', 'vehicle-service', 47),
  serviceKey('automation-service', 'device-service', 48),
];

function serializedKeyring(selected = keys): string {
  return JSON.stringify(
    selected.map(({ secret, ...entry }) => ({
      ...entry,
      secretBase64Url: Buffer.from(secret).toString('base64url'),
    })),
  );
}

function jwt(userId: string, sessionId: string): string {
  const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
  const payload = Buffer.from(
    JSON.stringify({
      sub: userId,
      sid: sessionId,
      iss: jwtIssuer,
      aud: jwtAudience,
      iat: Math.floor(Date.now() / 1_000),
      exp: Math.floor(Date.now() / 1_000) + 1_800,
    }),
  ).toString('base64url');
  return `${header}.${payload}.${createHmac('sha256', jwtSecret)
    .update(`${header}.${payload}`)
    .digest('base64url')}`;
}

const ownerJwt = jwt(ownerId, ownerSessionId);
const memberJwt = jwt(memberId, memberSessionId);

async function freePort(): Promise<number> {
  const server = await import('node:net').then((module) => module.createServer());
  await new Promise<void>((resolve) => server.listen({ host: '127.0.0.1', port: 0 }, resolve));
  const port = (server.address() as { port: number }).port;
  await new Promise<void>((resolve, reject) =>
    server.close((error) => (error ? reject(error) : resolve())),
  );
  return port;
}

const outputs = new WeakMap<ChildProcess, { name: string; stdout: string; stderr: string }>();

function startProcess(name: string, cwd: string, env: NodeJS.ProcessEnv): ChildProcess {
  const child = spawn(process.execPath, ['--import', tsx, 'src/server.ts'], {
    cwd,
    env,
    stdio: ['ignore', 'pipe', 'pipe'],
    windowsHide: true,
  });
  const output = { name, stdout: '', stderr: '' };
  outputs.set(child, output);
  child.stdout?.on('data', (chunk: Buffer) => {
    output.stdout = (output.stdout + chunk.toString()).slice(-16_384);
  });
  child.stderr?.on('data', (chunk: Buffer) => {
    output.stderr = (output.stderr + chunk.toString()).slice(-16_384);
  });
  return child;
}

function redacted(value: string): string {
  return value
    .replace(/(mongodb(?:\+srv)?:\/\/)[^@\s]+@/gi, '$1***@')
    .replace(/Bearer\s+\S+/gi, 'Bearer ***');
}

async function stop(child?: ChildProcess): Promise<void> {
  if (!child || child.exitCode !== null) return;
  child.kill('SIGTERM');
  await Promise.race([
    new Promise<void>((resolve) => child.once('exit', () => resolve())),
    delay(3_000),
  ]);
  if (child.exitCode === null) child.kill('SIGKILL');
}

async function readinessStatus(url: string, caPath: string): Promise<number> {
  try {
    return (
      await httpsJsonRequest({
        url,
        timeoutMs: 2_000,
        tls: { caPath, servername: 'localhost' },
      })
    ).status;
  } catch {
    return 0;
  }
}

async function waitHttps(url: string, child: ChildProcess, caPath: string): Promise<void> {
  for (let attempt = 0; attempt < 120; attempt += 1) {
    if (child.exitCode !== null) break;
    try {
      const response = await httpsJsonRequest({
        url,
        timeoutMs: 500,
        tls: { caPath, servername: 'localhost' },
      });
      if (response.status === 200) return;
    } catch {
      // Service is still starting.
    }
    await delay(200);
  }
  const output = outputs.get(child);
  throw new Error(
    `Readiness failed for ${url}\n${redacted(output?.stdout ?? '')}\n${redacted(output?.stderr ?? '')}`,
  );
}

async function waitHttp(url: string, child: ChildProcess): Promise<void> {
  for (let attempt = 0; attempt < 120; attempt += 1) {
    if (child.exitCode !== null) break;
    try {
      if ((await fetch(url)).ok) return;
    } catch {
      // Gateway is still starting.
    }
    await delay(200);
  }
  const output = outputs.get(child);
  throw new Error(
    `Readiness failed for ${url}\n${redacted(output?.stdout ?? '')}\n${redacted(output?.stderr ?? '')}`,
  );
}

async function fetchJson<T>(
  url: string,
  token: string,
  options: {
    method?: string;
    body?: unknown;
    idempotencyKey?: string;
  } = {},
): Promise<{ status: number; body: T; text: string }> {
  const response = await fetch(url, {
    method: options.method ?? 'GET',
    headers: {
      authorization: `Bearer ${token}`,
      'x-request-id': randomUUID(),
      ...(options.body === undefined ? {} : { 'content-type': 'application/json' }),
      ...(options.idempotencyKey ? { 'idempotency-key': options.idempotencyKey } : {}),
    },
    ...(options.body === undefined ? {} : { body: JSON.stringify(options.body) }),
  });
  const text = await response.text();
  const body = (text ? JSON.parse(text) : null) as T;
  return { status: response.status, body, text };
}

async function jsonRequest<T>(
  url: string,
  token: string,
  options: {
    method?: string;
    body?: unknown;
    idempotencyKey?: string;
    expected?: number | number[];
  } = {},
): Promise<{ status: number; body: T }> {
  const { status, body, text } = await fetchJson<T>(url, token, options);
  const expected = Array.isArray(options.expected) ? options.expected : [options.expected ?? 200];
  assert.ok(
    expected.includes(status),
    `${options.method ?? 'GET'} ${url} returned ${status}: ${text}`,
  );
  return { status, body };
}

async function runMigration(
  cwd: string,
  script: string,
  flag: '--preflight' | '--apply' | '--postflight',
  env: NodeJS.ProcessEnv,
): Promise<void> {
  await run(process.execPath, ['--import', tsx, script, flag], {
    cwd,
    env,
    timeout: 60_000,
    maxBuffer: 1_048_576,
  });
}

async function main(): Promise<void> {
  const tempDirectory = await mkdtemp(`${tmpdir()}\\pichu-tkt021-`);
  const caKey = `${tempDirectory}\\ca.key`;
  const caCert = `${tempDirectory}\\ca.crt`;
  const serverKey = `${tempDirectory}\\server.key`;
  const csr = `${tempDirectory}\\server.csr`;
  const serverCert = `${tempDirectory}\\server.crt`;
  const extensions = `${tempDirectory}\\server.ext`;
  const children: ChildProcess[] = [];
  let mongo: Awaited<ReturnType<typeof startAuthenticatedMongo>> | undefined;
  let mongoClient: mongoose.mongo.MongoClient | undefined;

  try {
    await run(openssl, [
      'req',
      '-x509',
      '-newkey',
      'rsa:2048',
      '-nodes',
      '-keyout',
      caKey,
      '-out',
      caCert,
      '-subj',
      '/CN=PICHU TKT-021 CA',
      '-days',
      '1',
    ]);
    await run(openssl, [
      'req',
      '-newkey',
      'rsa:2048',
      '-nodes',
      '-keyout',
      serverKey,
      '-out',
      csr,
      '-subj',
      '/CN=localhost',
    ]);
    await writeFile(
      extensions,
      'subjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n',
    );
    await run(openssl, [
      'x509',
      '-req',
      '-in',
      csr,
      '-CA',
      caCert,
      '-CAkey',
      caKey,
      '-CAcreateserial',
      '-out',
      serverCert,
      '-days',
      '1',
      '-extfile',
      extensions,
    ]);

    mongo = await startAuthenticatedMongo();
    mongoClient = new mongoose.mongo.MongoClient(mongo.rootUri, {
      serverSelectionTimeoutMS: 3_000,
    });
    await mongoClient.connect();
    const identityDb = mongoClient.db('identity_db');
    const vehicleDb = mongoClient.db('vehicle_db');
    const automationDb = mongoClient.db('automation_db');
    const now = new Date();
    await identityDb.collection('users').insertMany([
      {
        _id: new mongoose.Types.ObjectId(ownerId),
        name: 'TKT Owner',
        username: `tkt_owner_${suffix.slice(0, 8)}`,
        normalizedUsername: `tkt_owner_${suffix.slice(0, 8)}`,
        email: `owner-${suffix}@example.com`,
        normalizedEmail: `owner-${suffix}@example.com`,
        passwordHash: 'unused',
        emailVerifiedAt: now,
        passwordRecoverySequence: 0,
        passwordRecoveryGeneration: null,
        createdAt: now,
        updatedAt: now,
      },
      {
        _id: new mongoose.Types.ObjectId(memberId),
        name: 'TKT Member',
        username: `tkt_member_${suffix.slice(0, 8)}`,
        normalizedUsername: `tkt_member_${suffix.slice(0, 8)}`,
        email: `member-${suffix}@example.com`,
        normalizedEmail: `member-${suffix}@example.com`,
        passwordHash: 'unused',
        emailVerifiedAt: now,
        passwordRecoverySequence: 0,
        passwordRecoveryGeneration: null,
        createdAt: now,
        updatedAt: now,
      },
    ]);
    await identityDb.collection('sessions').insertMany(
      [
        [ownerSessionId, ownerId],
        [memberSessionId, memberId],
      ].map(([sessionId, userId]) => ({
        _id: new mongoose.Types.ObjectId(sessionId),
        userId: new mongoose.Types.ObjectId(userId),
        familyId: randomUUID(),
        createdAt: now,
        lastActivityAt: now,
        expiresAt: new Date(Date.now() + 1_800_000),
        revokedAt: null,
        revokeReason: null,
        userAgent: 'tkt021-real-integration',
      })),
    );

    const ports = {
      gateway: await freePort(),
      identity: await freePort(),
      vehicle: await freePort(),
      device: await freePort(),
      automation: await freePort(),
    };
    const common = {
      ...process.env,
      NODE_ENV: 'development',
      HOST: '127.0.0.1',
      INTERNAL_AUTH_ENVIRONMENT: 'test',
      INTERNAL_AUTH_KEYRING_JSON: serializedKeyring(),
      INTERNAL_AUTH_BODY_LIMIT: '1048576',
      TLS_CERT_PATH: serverCert,
      TLS_KEY_PATH: serverKey,
      TLS_CA_PATH: caCert,
    };
    const identityEnv = {
      ...common,
      PORT: String(ports.identity),
      DATABASE_URL: mongo.uri('identity'),
      DOCUMENTATION_URL: `https://localhost:${ports.identity}/docs`,
      RESEND_API_KEY: 'integration-only',
      RESEND_FROM_EMAIL: 'integration@example.com',
      RESEND_FROM_NAME: 'PICHU',
      EMAIL_VERIFICATION_URL: 'https://localhost/verify',
      EMAIL_VERIFICATION_TOKEN_TTL_SECONDS: '3600',
      PASSWORD_RESET_URL: 'https://localhost/reset',
      PASSWORD_RESET_TOKEN_TTL_SECONDS: '3600',
      JWT_SECRET: jwtSecret,
      JWT_ISSUER: jwtIssuer,
      JWT_AUDIENCE: jwtAudience,
      ACCESS_TOKEN_TTL_SECONDS: '1800',
      REFRESH_TOKEN_TTL_SECONDS: '3600',
      AUTH_COOKIE_ORIGIN: 'https://localhost',
    };
    const vehicleEnv = {
      ...common,
      PORT: String(ports.vehicle),
      DATABASE_URL: mongo.uri('vehicle'),
      IDENTITY_SERVICE_URL: `https://localhost:${ports.identity}`,
      DEVICE_SERVICE_URL: `https://localhost:${ports.device}`,
      INVITATION_TTL_SECONDS: '604800',
    };
    const deviceEnv = {
      ...common,
      PORT: String(ports.device),
      DATABASE_URL: mongo.uri('device'),
      IDENTITY_SERVICE_URL: `https://localhost:${ports.identity}`,
    };
    const automationEnv = {
      ...common,
      PORT: String(ports.automation),
      DATABASE_URL: mongo.uri('automation'),
      VEHICLE_SERVICE_URL: `https://localhost:${ports.vehicle}`,
      DEVICE_SERVICE_URL: `https://localhost:${ports.device}`,
      AUTOMATION_INTERNAL_TLS_CA_PATH: caCert,
    };

    const automationCwd = `${process.cwd()}\\services\\automation-service`;
    await runMigration(
      automationCwd,
      'src/scripts/automation-foundation-migration.ts',
      '--apply',
      automationEnv,
    );
    await runMigration(
      automationCwd,
      'src/scripts/automation-foundation-migration.ts',
      '--postflight',
      automationEnv,
    );
    await runMigration(
      automationCwd,
      'src/scripts/automation-http-migration.ts',
      '--preflight',
      automationEnv,
    );
    await runMigration(
      automationCwd,
      'src/scripts/automation-http-migration.ts',
      '--apply',
      automationEnv,
    );
    await runMigration(
      automationCwd,
      'src/scripts/automation-http-migration.ts',
      '--postflight',
      automationEnv,
    );

    const identityChild = startProcess(
      'identity-service',
      `${process.cwd()}\\services\\identity-service`,
      identityEnv,
    );
    children.push(identityChild);
    await waitHttps(`https://localhost:${ports.identity}/health`, identityChild, caCert);

    const vehicleChild = startProcess(
      'vehicle-service',
      `${process.cwd()}\\services\\vehicle-service`,
      vehicleEnv,
    );
    children.push(vehicleChild);
    const deviceChild = startProcess(
      'device-service',
      `${process.cwd()}\\services\\device-service`,
      deviceEnv,
    );
    children.push(deviceChild);
    await waitHttps(`https://localhost:${ports.vehicle}/health/ready`, vehicleChild, caCert);
    await waitHttps(`https://localhost:${ports.device}/health/ready`, deviceChild, caCert);

    const automationChild = startProcess('automation-service', automationCwd, automationEnv);
    children.push(automationChild);
    const readyUrl = `https://localhost:${ports.automation}/health/ready`;
    let preMigrationReady = 0;
    for (let attempt = 0; attempt < 120; attempt += 1) {
      if (automationChild.exitCode !== null) break;
      preMigrationReady = await readinessStatus(readyUrl, caCert);
      if (preMigrationReady === 503) break;
      await delay(200);
    }
    assert.equal(
      preMigrationReady,
      503,
      'Automation must stay unready until rules migration is applied',
    );

    await runMigration(
      automationCwd,
      'src/scripts/automation-rule-migration.ts',
      '--preflight',
      automationEnv,
    );
    await runMigration(
      automationCwd,
      'src/scripts/automation-rule-migration.ts',
      '--apply',
      automationEnv,
    );
    await runMigration(
      automationCwd,
      'src/scripts/automation-rule-migration.ts',
      '--postflight',
      automationEnv,
    );
    // Rules alone no longer make Automation ready: TKT-021 reported-state migration is required.
    assert.equal(
      await readinessStatus(readyUrl, caCert),
      503,
      'Automation must stay unready until the reported-state migration is applied',
    );
    for (const flag of ['--preflight', '--apply', '--postflight'] as const) {
      await runMigration(
        automationCwd,
        'src/scripts/automation-reported-state-migration.ts',
        flag,
        automationEnv,
      );
    }
    await waitHttps(readyUrl, automationChild, caCert);

    const gatewayEnv = {
      ...process.env,
      NODE_ENV: 'test',
      HOST: '127.0.0.1',
      PORT: String(ports.gateway),
      INTERNAL_AUTH_ENVIRONMENT: 'test',
      INTERNAL_AUTH_KEYRING_JSON: serializedKeyring(
        keys.filter((entry) => entry.sender === 'api-gateway'),
      ),
      JWT_SECRET: jwtSecret,
      JWT_ISSUER: jwtIssuer,
      JWT_AUDIENCE: jwtAudience,
      IDENTITY_SERVICE_URL: `https://localhost:${ports.identity}`,
      VEHICLE_SERVICE_URL: `https://localhost:${ports.vehicle}`,
      DEVICE_SERVICE_URL: `https://localhost:${ports.device}`,
      AUTOMATION_SERVICE_URL: `https://localhost:${ports.automation}`,
      TLS_CA_PATH: caCert,
      PROXY_TIMEOUT_MS: '1500',
      CORS_ORIGINS: 'http://localhost:3000',
      MAX_PAYLOAD_BYTES: '1048576',
      RATE_LIMIT_MAX: '1000',
      RATE_LIMIT_WINDOW_SECONDS: '60',
      SENSITIVE_RATE_LIMIT_MAX: '1000',
      INVITATION_RATE_LIMIT_MAX: '100',
      INVITATION_RATE_LIMIT_WINDOW_SECONDS: '60',
      INVITATION_IP_RATE_LIMIT_MAX: '100',
    };
    const gatewayChild = startProcess(
      'api-gateway',
      `${process.cwd()}\\apps\\api-gateway`,
      gatewayEnv,
    );
    children.push(gatewayChild);
    await waitHttp(`http://127.0.0.1:${ports.gateway}/health`, gatewayChild);
    const gateway = `http://127.0.0.1:${ports.gateway}`;

    const createdVehicle = await jsonRequest<{ vehicleId: string }>(
      `${gateway}/api/vehicles`,
      ownerJwt,
      { method: 'POST', body: { name: 'TKT-021 Real Vehicle' }, expected: 201 },
    );
    const vehicleId = createdVehicle.body.vehicleId;
    const secondVehicle = await jsonRequest<{ vehicleId: string }>(
      `${gateway}/api/vehicles`,
      ownerJwt,
      {
        method: 'POST',
        body: { name: 'TKT-021 Isolated Vehicle' },
        expected: 201,
      },
    );

    const invitation = await jsonRequest<{ invitationId: string }>(
      `${gateway}/api/vehicles/${vehicleId}/invitations`,
      ownerJwt,
      {
        method: 'POST',
        body: { inviteeUserId: memberId, permissions: ['vehicle:read'] },
        expected: 201,
      },
    );
    await jsonRequest(
      `${gateway}/api/invitations/${invitation.body.invitationId}/accept`,
      memberJwt,
      { method: 'POST', body: {} },
    );

    const deviceKeys = generateKeyPairSync('ed25519');
    const publicKey = deviceKeys.publicKey.export({ type: 'spki', format: 'pem' }).toString();
    const registration = await jsonRequest<{
      deviceId: string;
      data: { credential: { credentialId: string } };
    }>(`${gateway}/api/vehicles/${vehicleId}/devices`, ownerJwt, {
      method: 'POST',
      body: {
        identifier: `tkt021-device-${suffix}`,
        publicKey,
        metadata: { name: 'TKT-021 Sunroof', firmwareVersion: '1.0.0' },
      },
      expected: 201,
    });
    const deviceId = registration.body.deviceId;

    const linkChallenge = await jsonRequest<{
      data: {
        protocol: string;
        challengeId: string;
        deviceId: string;
        vehicleId: string;
        credentialId: string;
        requestedByUserId: string;
        challenge: string;
      };
    }>(`${gateway}/api/vehicles/${vehicleId}/devices/${deviceId}/challenge`, ownerJwt, {
      method: 'POST',
      body: {},
      expected: 201,
    });
    const link = linkChallenge.body.data;
    const linkMessage = [
      link.protocol,
      link.deviceId,
      link.vehicleId,
      link.credentialId,
      link.requestedByUserId,
      link.challengeId,
      link.challenge,
    ].join('\n');
    await jsonRequest(`${gateway}/api/vehicles/${vehicleId}/devices/${deviceId}/link`, ownerJwt, {
      method: 'POST',
      body: {
        challengeId: link.challengeId,
        challenge: link.challenge,
        signature: signDetached(null, Buffer.from(linkMessage), deviceKeys.privateKey).toString(
          'base64url',
        ),
      },
    });

    const attest = async (idempotencyKey: string) => {
      const challengeResponse = await jsonRequest<{
        data: {
          challengeId: string;
          deviceId: string;
          vehicleId: string;
          actorUserId: string;
          actorMembershipId: string;
          credentialId: string;
          credentialFingerprint: string;
          manifestSequence: number;
          challenge: string;
        };
      }>(
        `${gateway}/api/vehicles/${vehicleId}/devices/${deviceId}/capabilities/challenge`,
        ownerJwt,
        { method: 'POST', body: {}, expected: 201 },
      );
      const challenge = challengeResponse.body.data;
      const manifest = {
        manifestSequence: challenge.manifestSequence,
        protocolVersion: 1,
        firmwareVersion: '1.0.0',
        capabilities: [
          {
            capabilityKey: 'sunroof.main',
            kind: 'SUNROOF' as const,
            capabilityVersion: 1,
            supportedConfigSchemaVersions: [1],
            supportedActions: ['CLOSE', 'OPEN', 'STOP'] as ('CLOSE' | 'OPEN' | 'STOP')[],
          },
        ],
      };
      const message = buildDeviceCapabilityAttestationMessage({ ...challenge, manifest });
      return jsonRequest<{ currentCapabilities: { evidence: { status: string } } }>(
        `${gateway}/api/vehicles/${vehicleId}/devices/${deviceId}/capabilities`,
        ownerJwt,
        {
          method: 'POST',
          idempotencyKey,
          body: {
            challengeId: challenge.challengeId,
            challenge: challenge.challenge,
            manifest,
            signature: signDetached(null, message, deviceKeys.privateKey).toString('base64url'),
          },
        },
      );
    };
    assert.equal(
      (await attest('tkt021-attest')).body.currentCapabilities.evidence.status,
      'VERIFIED',
    );

    const moduleBase = `${gateway}/api/vehicles/${vehicleId}/modules`;
    const createdModule = await jsonRequest<{ moduleId: string }>(moduleBase, ownerJwt, {
      method: 'POST',
      body: { deviceId, capabilityKey: 'sunroof.main' },
      idempotencyKey: 'tkt021-module-create',
      expected: 201,
    });
    const moduleId = createdModule.body.moduleId;
    const moduleObjectId = new mongoose.Types.ObjectId(moduleId);
    const stateUrl = `${moduleBase}/${moduleId}/reported-state`;
    const reportedStates = automationDb.collection('reported_states');
    const reportDedupe = automationDb.collection('automation_report_dedupe');

    // The device credential is the one registered and linked above; the report is signed with its
    // private key exactly as the firmware would (domain-separated Ed25519 over the canonical message).
    const credentialId = registration.body.data.credential.credentialId;
    const credentialFingerprint = `sha256:${createHash('sha256')
      .update(deviceKeys.publicKey.export({ type: 'spki', format: 'der' }))
      .digest('hex')}`;
    const observedAt = (offsetMs: number) => new Date(Date.UTC(2026, 11, 2, 12, 0, 0) + offsetMs);

    type SignedFields = {
      deviceId: string;
      vehicleId: string;
      moduleId: string;
      credentialId: string;
      credentialFingerprint: string;
      reportId: string;
      bootId: string;
      bootCounter: number;
      sequence: number;
      schemaKind: string;
      schemaVersion: number;
      quality: 'MEASURED' | 'ESTIMATED' | 'UNKNOWN';
      observationSource: 'DEVICE_SENSOR' | 'DEVICE_INFERENCE' | 'NONE';
      observationTimeTrust: 'TRUSTED' | 'UNTRUSTED' | 'UNAVAILABLE';
      observedAt: string | null;
      appliedConfigurationVersion: number | null;
      commandId: string | null;
      value: Record<string, unknown> | null;
    };
    const estimatedReport = (
      reportId: string,
      bootCounter: number,
      sequence: number,
      motion: 'STOPPED' | 'OPENING' | 'CLOSING' | 'FAULT',
      instant = observedAt(sequence * 1_000),
    ): SignedFields => ({
      deviceId,
      vehicleId,
      moduleId,
      credentialId,
      credentialFingerprint,
      reportId,
      bootId: `boot-${bootCounter}`,
      bootCounter,
      sequence,
      schemaKind: 'SUNROOF_STATE',
      schemaVersion: 1,
      quality: 'ESTIMATED',
      observationSource: 'DEVICE_INFERENCE',
      observationTimeTrust: 'UNTRUSTED',
      observedAt: instant.toISOString(),
      appliedConfigurationVersion: null,
      commandId: null,
      value: { motion, position: 'UNKNOWN', faultCode: 'NONE' },
    });
    const unknownReport = (
      reportId: string,
      bootCounter: number,
      sequence: number,
    ): SignedFields => ({
      ...estimatedReport(reportId, bootCounter, sequence, 'STOPPED'),
      quality: 'UNKNOWN',
      observationSource: 'NONE',
      observationTimeTrust: 'UNAVAILABLE',
      observedAt: null,
      value: null,
    });
    const signReport = (fields: SignedFields, privateKey = deviceKeys.privateKey) => ({
      ...fields,
      signature: signDetached(null, buildDeviceStateReportMessage(fields), privateKey).toString(
        'base64url',
      ),
    });
    const submitBody = (fields: SignedFields, privateKey = deviceKeys.privateKey) => ({
      envelope: signReport(fields, privateKey),
      transport: { channel: 'PHONE_RELAY_BLE' },
    });

    type ReportedStateDto = {
      reportId: string;
      bootCounter: number;
      sequence: number;
      quality: string;
      value: unknown;
      revision: number;
      emitter: { credentialId: string; credentialFingerprint: string };
    };
    type SubmitResponse = { outcome: string; reportId: string; reportedState: ReportedStateDto };
    type ReadResponse = {
      reportedState: ReportedStateDto | null;
      freshness: {
        temporalFreshness: string;
        confirmsPhysicalState: boolean;
        quality: string;
      } | null;
      validity: {
        validity: string;
        emitterCredentialCurrent: boolean | null;
        upstreamStatus: string;
      };
    };
    const submit = (
      token: string,
      key: string,
      fields: SignedFields,
      expected: number | number[],
      privateKey = deviceKeys.privateKey,
    ) =>
      jsonRequest<SubmitResponse & { error?: string }>(stateUrl, token, {
        method: 'POST',
        idempotencyKey: key,
        body: submitBody(fields, privateKey),
        expected,
      });

    // --- Before any report nothing is inferred --------------------------------------------------
    const empty = await jsonRequest<ReadResponse>(stateUrl, ownerJwt);
    assert.equal(empty.body.reportedState, null);
    assert.equal(empty.body.freshness, null);
    assert.equal(
      empty.body.validity.emitterCredentialCurrent,
      false,
      'no report, no current emitter',
    );
    assert.equal(empty.body.validity.upstreamStatus, 'AVAILABLE');
    assert.equal(await reportedStates.countDocuments({ moduleId: moduleObjectId }), 0);

    // --- Gateway: authentication, Idempotency-Key and validation --------------------------------
    const unauthenticated = await fetch(stateUrl);
    assert.equal(unauthenticated.status, 401);
    const first = estimatedReport('rep-0001', 1, 1, 'OPENING');
    const missingIdempotency = await fetchJson(stateUrl, ownerJwt, {
      method: 'POST',
      body: submitBody(first),
    });
    assert.equal(missingIdempotency.status, 400);
    const malformed = await fetchJson(stateUrl, ownerJwt, {
      method: 'POST',
      idempotencyKey: 'tkt021-malformed',
      body: {
        envelope: { ...signReport(first), extra: true },
        transport: { channel: 'PHONE_RELAY_BLE' },
      },
    });
    assert.equal(malformed.status, 400);
    assert.equal(await reportedStates.countDocuments({ moduleId: moduleObjectId }), 0);

    // --- ACCEPTED, idempotent replay and report REPLAY ------------------------------------------
    const accepted = await submit(ownerJwt, 'tkt021-accept-1', first, 201);
    assert.equal(accepted.body.outcome, 'ACCEPTED');
    assert.equal(accepted.body.reportedState.reportId, 'rep-0001');
    assert.equal(accepted.body.reportedState.quality, 'ESTIMATED');
    assert.equal(accepted.body.reportedState.emitter.credentialId, credentialId);
    assert.equal(accepted.body.reportedState.emitter.credentialFingerprint, credentialFingerprint);
    assert.equal(await reportedStates.countDocuments({ moduleId: moduleObjectId }), 1);
    assert.equal(await reportDedupe.countDocuments({ moduleId: moduleObjectId }), 1);

    const httpReplay = await submit(ownerJwt, 'tkt021-accept-1', first, 200);
    assert.equal(httpReplay.body.outcome, 'ACCEPTED');
    assert.equal(httpReplay.body.reportedState.revision, accepted.body.reportedState.revision);
    const reportReplay = await submit(ownerJwt, 'tkt021-accept-1-again', first, 200);
    assert.equal(reportReplay.body.outcome, 'REPLAY');
    assert.equal(reportReplay.body.reportedState.revision, accepted.body.reportedState.revision);
    assert.equal(await reportDedupe.countDocuments({ moduleId: moduleObjectId }), 1);

    // --- Signature and identity are enforced by Device ------------------------------------------
    const tamperedValue = signReport(estimatedReport('rep-tampered', 1, 2, 'CLOSING'));
    const tampered = await jsonRequest<{ error: string }>(stateUrl, ownerJwt, {
      method: 'POST',
      idempotencyKey: 'tkt021-tampered',
      body: {
        envelope: {
          ...tamperedValue,
          value: { motion: 'OPENING', position: 'UNKNOWN', faultCode: 'NONE' },
        },
        transport: { channel: 'PHONE_RELAY_BLE' },
      },
      expected: 400,
    });
    assert.equal(tampered.body.error, 'INVALID_PROOF');
    const foreignKey = generateKeyPairSync('ed25519');
    const forged = await submit(
      ownerJwt,
      'tkt021-forged',
      estimatedReport('rep-forged', 1, 2, 'CLOSING'),
      400,
      foreignKey.privateKey,
    );
    assert.equal(forged.body.error, 'INVALID_PROOF');
    const otherModule = await jsonRequest<{ error: string }>(
      `${moduleBase}/${new mongoose.Types.ObjectId().toHexString()}/reported-state`,
      ownerJwt,
      {
        method: 'POST',
        idempotencyKey: 'tkt021-other-module',
        body: submitBody(estimatedReport('rep-other-module', 1, 2, 'CLOSING')),
        expected: 404,
      },
    );
    assert.equal(otherModule.body.error, 'MODULE_NOT_FOUND');
    const mismatchedModule = await jsonRequest<{ error: string }>(stateUrl, ownerJwt, {
      method: 'POST',
      idempotencyKey: 'tkt021-mismatched-module',
      body: submitBody({
        ...estimatedReport('rep-mismatched', 1, 2, 'CLOSING'),
        moduleId: new mongoose.Types.ObjectId().toHexString(),
      }),
      expected: 400,
    });
    assert.equal(mismatchedModule.body.error, 'INVALID_REPORTED_STATE');

    // --- Closed catalog: nothing beyond ESTIMATED/UNKNOWN with an untrusted clock ----------------
    const measured: SignedFields = {
      ...estimatedReport('rep-measured', 1, 2, 'STOPPED'),
      quality: 'MEASURED',
      observationSource: 'DEVICE_SENSOR',
    };
    const measuredAttempt = await submit(ownerJwt, 'tkt021-measured', measured, 422);
    assert.equal(measuredAttempt.body.error, 'UNSUPPORTED_REPORTED_STATE');
    const trusted: SignedFields = {
      ...estimatedReport('rep-trusted', 1, 2, 'STOPPED'),
      observationTimeTrust: 'TRUSTED',
    };
    assert.equal(
      (await submit(ownerJwt, 'tkt021-trusted', trusted, 422)).body.error,
      'UNSUPPORTED_REPORTED_STATE',
    );
    const unknownSchema: SignedFields = {
      ...estimatedReport('rep-unknown-schema', 1, 2, 'STOPPED'),
      schemaKind: 'SUNROOF_POSITION',
    };
    assert.equal(
      (await submit(ownerJwt, 'tkt021-unknown-schema', unknownSchema, 422)).body.error,
      'UNSUPPORTED_REPORTED_STATE',
    );
    const invalidValue: SignedFields = {
      ...estimatedReport('rep-invalid-value', 1, 2, 'STOPPED'),
      value: { motion: 'STOPPED', position: 'CLOSED', faultCode: 'NONE' },
    };
    assert.equal(
      (await submit(ownerJwt, 'tkt021-invalid-value', invalidValue, 400)).body.error,
      'INVALID_REPORTED_STATE',
    );
    const futureConfiguration: SignedFields = {
      ...estimatedReport('rep-config', 1, 2, 'STOPPED'),
      appliedConfigurationVersion: 7,
    };
    assert.equal(
      (await submit(ownerJwt, 'tkt021-config', futureConfiguration, 422)).body.error,
      'UNKNOWN_CONFIGURATION_VERSION',
    );
    assert.equal(await reportDedupe.countDocuments({ moduleId: moduleObjectId }), 1);

    // --- Order by (bootCounter, sequence): ACCEPTED, STALE, NO_CHANGE, conflicts -----------------
    const second = estimatedReport('rep-0002', 1, 5, 'CLOSING');
    const acceptedSecond = await submit(ownerJwt, 'tkt021-accept-2', second, 201);
    assert.equal(acceptedSecond.body.outcome, 'ACCEPTED');
    assert.equal(acceptedSecond.body.reportedState.sequence, 5);

    const stale = await submit(
      ownerJwt,
      'tkt021-stale',
      estimatedReport('rep-stale', 1, 3, 'OPENING'),
      200,
    );
    assert.equal(stale.body.outcome, 'STALE_REPORT');
    assert.equal(stale.body.reportedState.reportId, 'rep-0002');
    assert.equal(stale.body.reportedState.sequence, 5);
    const staleRecord = await reportDedupe.findOne({
      moduleId: moduleObjectId,
      reportId: 'rep-stale',
    });
    assert.equal(staleRecord?.outcome, 'STALE_REPORT', 'stale reports are recorded, not applied');

    const noChange = await submit(
      ownerJwt,
      'tkt021-no-change',
      { ...second, reportId: 'rep-0003', sequence: 6 },
      200,
    );
    assert.equal(noChange.body.outcome, 'NO_CHANGE');
    assert.equal(noChange.body.reportedState.reportId, 'rep-0002');
    assert.equal(noChange.body.reportedState.revision, acceptedSecond.body.reportedState.revision);

    const sequenceConflict = await submit(
      ownerJwt,
      'tkt021-sequence-conflict',
      estimatedReport('rep-dup-position', 1, 6, 'OPENING'),
      409,
    );
    assert.equal(sequenceConflict.body.error, 'SEQUENCE_CONFLICT');
    const reportIdConflict = await submit(
      ownerJwt,
      'tkt021-report-id-conflict',
      estimatedReport('rep-0002', 1, 7, 'OPENING'),
      409,
    );
    assert.equal(reportIdConflict.body.error, 'REPORT_ID_CONFLICT');
    const bootConflict = await submit(
      ownerJwt,
      'tkt021-boot-conflict',
      { ...estimatedReport('rep-boot', 1, 8, 'OPENING'), bootId: 'boot-forged' },
      409,
    );
    assert.equal(bootConflict.body.error, 'BOOT_CONFLICT');

    const reboot = await submit(
      ownerJwt,
      'tkt021-reboot',
      estimatedReport('rep-reboot', 2, 0, 'STOPPED'),
      201,
    );
    assert.equal(reboot.body.outcome, 'ACCEPTED');
    const staleBoot = await submit(
      ownerJwt,
      'tkt021-stale-boot',
      estimatedReport('rep-stale-boot', 1, 99, 'OPENING'),
      200,
    );
    assert.equal(staleBoot.body.outcome, 'STALE_REPORT');
    assert.equal(staleBoot.body.reportedState.bootCounter, 2);

    // --- GET: freshness is derived, an estimate never confirms the physical state ----------------
    const afterEstimate = await jsonRequest<ReadResponse>(stateUrl, ownerJwt);
    assert.equal(afterEstimate.body.reportedState?.reportId, 'rep-reboot');
    assert.equal(afterEstimate.body.freshness?.quality, 'ESTIMATED');
    assert.equal(afterEstimate.body.freshness?.temporalFreshness, 'UNKNOWN');
    assert.equal(afterEstimate.body.freshness?.confirmsPhysicalState, false);
    assert.equal(afterEstimate.body.validity.validity, 'VALID');
    assert.equal(afterEstimate.body.validity.emitterCredentialCurrent, true);
    assert.equal(afterEstimate.body.validity.upstreamStatus, 'AVAILABLE');

    const unknown = await submit(
      ownerJwt,
      'tkt021-unknown',
      unknownReport('rep-unknown', 2, 1),
      201,
    );
    assert.equal(unknown.body.outcome, 'ACCEPTED');
    const afterUnknown = await fetchJson<ReadResponse>(stateUrl, ownerJwt);
    assert.equal(afterUnknown.status, 200);
    assert.equal(afterUnknown.body.reportedState?.quality, 'UNKNOWN');
    assert.equal(afterUnknown.body.reportedState?.value, null);
    assert.equal(afterUnknown.body.freshness?.temporalFreshness, 'UNKNOWN');
    assert.equal(afterUnknown.body.freshness?.confirmsPhysicalState, false);
    assert.ok(!afterUnknown.text.includes('relayUserId'), 'the relaying user is never exposed');
    assert.ok(!afterUnknown.text.includes(ownerId), 'the relaying user is never exposed');

    // --- Authorization: MEMBER configure vs actuate, revocation, isolation -----------------------
    await jsonRequest(stateUrl, memberJwt, { expected: [403, 404] });
    await jsonRequest(stateUrl, memberJwt, {
      method: 'POST',
      idempotencyKey: 'tkt021-member-no-grant',
      body: submitBody(estimatedReport('rep-member-0', 2, 2, 'STOPPED')),
      expected: [403, 404],
    });

    const membership = await vehicleDb.collection('memberships').findOne({
      vehicleId: new mongoose.Types.ObjectId(vehicleId),
      userId: new mongoose.Types.ObjectId(memberId),
      status: 'ACTIVE',
    });
    assert.ok(membership);
    const grants = vehicleDb.collection('access_grants');
    const grantFilter = {
      membershipId: membership._id,
      scopeResourceId: moduleObjectId,
    };
    await grants.insertOne({
      vehicleId: new mongoose.Types.ObjectId(vehicleId),
      membershipId: membership._id,
      subjectUserId: new mongoose.Types.ObjectId(memberId),
      scopeType: 'MODULE',
      scopeResourceId: moduleObjectId,
      channel: 'ONLINE',
      permissions: ['module:read', 'module:actuate'],
      status: 'ACTIVE',
      startsAt: new Date(Date.now() - 1_000),
      expiresAt: null,
      grantedByUserId: new mongoose.Types.ObjectId(ownerId),
      updatedByUserId: null,
      revokedAt: null,
      revokedByUserId: null,
      revokeReason: null,
      expiredAt: null,
      createdAt: new Date(),
      updatedAt: new Date(),
    });

    // module:read reads; module:actuate alone neither reports nor actuates through this flow.
    const memberRead = await jsonRequest<ReadResponse>(stateUrl, memberJwt);
    assert.equal(memberRead.body.reportedState?.reportId, 'rep-unknown');
    const actuateOnly = await jsonRequest<{ error: string }>(stateUrl, memberJwt, {
      method: 'POST',
      idempotencyKey: 'tkt021-member-actuate',
      body: submitBody(estimatedReport('rep-member-1', 2, 2, 'STOPPED')),
      expected: 403,
    });
    assert.equal(actuateOnly.body.error, 'FORBIDDEN');

    await grants.updateOne(grantFilter, {
      $set: { permissions: ['module:read', 'module:configure'], updatedAt: new Date() },
    });
    const memberReport = await submit(
      memberJwt,
      'tkt021-member-configure',
      estimatedReport('rep-member-2', 2, 3, 'CLOSING'),
      201,
    );
    assert.equal(memberReport.body.outcome, 'ACCEPTED');
    assert.equal(memberReport.body.reportedState.reportId, 'rep-member-2');

    await grants.updateMany(grantFilter, { $set: { status: 'REVOKED', revokedAt: new Date() } });
    const replayAfterRevoke = await fetchJson(stateUrl, memberJwt, {
      method: 'POST',
      idempotencyKey: 'tkt021-member-configure',
      body: submitBody(estimatedReport('rep-member-2', 2, 3, 'CLOSING')),
    });
    assert.equal(replayAfterRevoke.status, 403);
    await jsonRequest(stateUrl, memberJwt, { expected: [403, 404] });

    // A module is only reachable through its own vehicle.
    const foreignUrl = `${gateway}/api/vehicles/${secondVehicle.body.vehicleId}/modules/${moduleId}/reported-state`;
    await jsonRequest(foreignUrl, ownerJwt, { expected: 404 });
    await jsonRequest(foreignUrl, ownerJwt, {
      method: 'POST',
      idempotencyKey: 'tkt021-cross-vehicle',
      body: submitBody(estimatedReport('rep-cross-vehicle', 2, 4, 'STOPPED')),
      expected: 404,
    });

    // --- Reporting never configures, commands or schedules anything -------------------------------
    const moduleAfter = await automationDb.collection('vehicle_modules').findOne({
      _id: moduleObjectId,
    });
    assert.equal(moduleAfter?.appliedConfiguration, null);
    assert.equal(moduleAfter?.desiredOperationalState, null);
    assert.equal(await automationDb.collection('module_configurations').countDocuments({}), 0);
    assert.equal(await automationDb.collection('automation_rules').countDocuments({}), 0);
    assert.equal(await reportedStates.countDocuments({}), 1, 'one projection per module');
    assert.equal(
      await reportDedupe.countDocuments({ moduleId: moduleObjectId }),
      8,
      'ledger: rep-0001, rep-0002, rep-stale (STALE_REPORT), rep-0003 (NO_CHANGE), rep-reboot, ' +
        'rep-stale-boot (STALE_REPORT), rep-unknown, rep-member-2',
    );
    assert.equal(
      await reportDedupe.countDocuments({ recordKind: 'BOOT_BINDING' }),
      2,
      'one boot binding per boot of the device: boot-1 and boot-2 (the reboot)',
    );

    console.log(
      'TKT-021 real services: PASS (Identity, Vehicle, Device, Automation y Gateway reales; MongoDB 8 autenticado replica set; TLS/HMAC v2; JWT; migraciones foundation/http/rules/reported-state; reporte SUNROOF_STATE ESTIMATED firmado Ed25519 vía Gateway; ACCEPTED/replay/NO_CHANGE/STALE/conflictos; frescura UNKNOWN sin confirmar estado físico; MEMBER configure vs actuate; aislamiento por vehículo; sin appliedConfiguration ni desiredOperationalState ni reglas)',
    );
  } finally {
    await mongoClient?.close().catch(() => undefined);
    for (const child of children.reverse()) await stop(child);
    await mongo?.cleanup();
    await rm(tempDirectory, { recursive: true, force: true });
  }
}

await main();
