import assert from 'node:assert/strict';
import { createHmac, generateKeyPairSync, randomUUID, sign as signDetached } from 'node:crypto';
import { execFile, spawn, type ChildProcess } from 'node:child_process';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { promisify } from 'node:util';
import mongoose from '../services/vehicle-service/node_modules/mongoose/index.js';
import { httpsJsonRequest } from '../packages/internal-auth-adapters/src/tls.js';
import { generateNonce, signRequest, type KeyEntry } from '../packages/internal-auth/src/index.js';
import { buildDeviceCapabilityAttestationMessage } from '../services/device-service/src/security/device-public-key.js';
import { startAuthenticatedMongo } from './helpers/authenticated-mongo.js';

const run = promisify(execFile);
const openssl = 'C:/Program Files/Git/usr/bin/openssl.exe';
const tsx = 'tsx';
const ownerId = '507f1f77bcf86cd799439011';
const memberId = '507f1f77bcf86cd799439012';
const ownerSessionId = '507f1f77bcf86cd799439014';
const memberSessionId = '507f1f77bcf86cd799439015';
const jwtSecret = 'tkt0192-jwt-secret-value-at-least-32-bytes';
const jwtIssuer = 'pichu-tkt0192';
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
    keyId: `tkt0192-${sender}-${audience}`,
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
  const expected = Array.isArray(options.expected) ? options.expected : [options.expected ?? 200];
  assert.ok(
    expected.includes(response.status),
    `${options.method ?? 'GET'} ${url} returned ${response.status}: ${text}`,
  );
  return { status: response.status, body };
}

function signedHeaders(
  entry: KeyEntry,
  method: string,
  target: string,
  body: Buffer,
): Record<string, string> {
  const now = Date.now();
  const headers = {
    'x-internal-auth-version': '2' as const,
    'x-service-name': entry.sender,
    'x-service-audience': entry.audience,
    'x-service-key-id': entry.keyId,
    'x-contract-version': 'v1' as const,
    'x-timestamp': String(now),
    'x-nonce': generateNonce(),
    'x-request-id': randomUUID(),
    'x-internal-deadline': String(now + 5_000),
    ...(body.length ? { 'content-type': 'application/json' as const } : {}),
  };
  return {
    ...headers,
    'x-signature': signRequest(
      {
        environment: 'test',
        sender: entry.sender,
        audience: entry.audience,
        keyring: [entry],
        now,
      },
      headers,
      { method, target, body },
    ),
  };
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
  const tempDirectory = await mkdtemp(`${tmpdir()}\\pichu-tkt0192-`);
  const caKey = `${tempDirectory}\\ca.key`;
  const caCert = `${tempDirectory}\\ca.crt`;
  const serverKey = `${tempDirectory}\\server.key`;
  const csr = `${tempDirectory}\\server.csr`;
  const serverCert = `${tempDirectory}\\server.crt`;
  const extensions = `${tempDirectory}\\server.ext`;
  const children: ChildProcess[] = [];
  let mongo: Awaited<ReturnType<typeof startAuthenticatedMongo>> | undefined;
  let mongoClient: mongoose.mongo.MongoClient | undefined;
  let deviceChild: ChildProcess | undefined;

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
      '/CN=PICHU TKT-019.2 CA',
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
        userAgent: 'tkt0192-real-integration',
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
    // Automation readiness also requires the TKT-021 reported-state migration marker.
    for (const flag of ['--preflight', '--apply', '--postflight'] as const) {
      await runMigration(
        automationCwd,
        'src/scripts/automation-reported-state-migration.ts',
        flag,
        automationEnv,
      );
    }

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
    deviceChild = startProcess(
      'device-service',
      `${process.cwd()}\\services\\device-service`,
      deviceEnv,
    );
    children.push(deviceChild);
    await waitHttps(`https://localhost:${ports.vehicle}/health/ready`, vehicleChild, caCert);
    await waitHttps(`https://localhost:${ports.device}/health/ready`, deviceChild, caCert);

    const automationChild = startProcess('automation-service', automationCwd, automationEnv);
    children.push(automationChild);
    await waitHttps(`https://localhost:${ports.automation}/health/ready`, automationChild, caCert);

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
      {
        method: 'POST',
        body: { name: 'TKT-019.2 Real Vehicle' },
        expected: 201,
      },
    );
    const vehicleId = createdVehicle.body.vehicleId;
    const secondVehicle = await jsonRequest<{ vehicleId: string }>(
      `${gateway}/api/vehicles`,
      ownerJwt,
      {
        method: 'POST',
        body: { name: 'TKT-019.2 Isolated Vehicle' },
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
      {
        method: 'POST',
        body: {},
      },
    );

    const deviceKeys = generateKeyPairSync('ed25519');
    const publicKey = deviceKeys.publicKey.export({ type: 'spki', format: 'pem' }).toString();
    const registration = await jsonRequest<{
      deviceId: string;
      data: { credential: { credentialId: string } };
    }>(`${gateway}/api/vehicles/${vehicleId}/devices`, ownerJwt, {
      method: 'POST',
      body: {
        identifier: `tkt0192-device-${suffix}`,
        publicKey,
        metadata: { name: 'TKT-019.2 Sunroof', firmwareVersion: '1.0.0' },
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

    const attest = async (
      signingKey: typeof deviceKeys.privateKey,
      capabilityKey: string,
      idempotencyKey: string,
    ) => {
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
            capabilityKey,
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
            signature: signDetached(null, message, signingKey).toString('base64url'),
          },
        },
      );
    };
    assert.equal(
      (await attest(deviceKeys.privateKey, 'sunroof.main', 'tkt0192-attest-1')).body
        .currentCapabilities.evidence.status,
      'VERIFIED',
    );

    const moduleBase = `${gateway}/api/vehicles/${vehicleId}/modules`;
    const createPayload = { deviceId, capabilityKey: 'sunroof.main' };
    const createdModule = await jsonRequest<{
      moduleId: string;
      revision: number;
      administrativeStatus: string;
    }>(moduleBase, ownerJwt, {
      method: 'POST',
      body: createPayload,
      idempotencyKey: 'tkt0192-module-create',
      expected: 201,
    });
    const moduleId = createdModule.body.moduleId;
    assert.equal(createdModule.body.administrativeStatus, 'DRAFT');
    assert.equal(
      (
        await jsonRequest<{ moduleId: string }>(moduleBase, ownerJwt, {
          method: 'POST',
          body: createPayload,
          idempotencyKey: 'tkt0192-module-create',
        })
      ).body.moduleId,
      moduleId,
    );
    const moduleUrl = `${moduleBase}/${moduleId}`;

    const configurationPayload = { expectedRevision: 0, schemaVersion: 1, parameters: {} };
    const configuration = await jsonRequest<{
      moduleRevision: number;
      configuration: { version: number };
    }>(`${moduleUrl}/configurations`, ownerJwt, {
      method: 'POST',
      body: configurationPayload,
      idempotencyKey: 'tkt0192-config-v1',
      expected: 201,
    });
    assert.equal(configuration.body.configuration.version, 1);
    assert.equal(
      (
        await jsonRequest<{ configuration: { version: number } }>(
          `${moduleUrl}/configurations`,
          ownerJwt,
          {
            method: 'POST',
            body: configurationPayload,
            idempotencyKey: 'tkt0192-config-v1',
          },
        )
      ).body.configuration.version,
      1,
    );

    const enablePayload = { expectedRevision: configuration.body.moduleRevision };
    const enabled = await jsonRequest<{
      revision: number;
      administrativeStatus: string;
      effectiveAvailability: { status: string };
    }>(`${moduleUrl}/enable`, ownerJwt, {
      method: 'POST',
      body: enablePayload,
      idempotencyKey: 'tkt0192-enable',
    });
    assert.equal(enabled.body.administrativeStatus, 'ENABLED');
    assert.equal(enabled.body.effectiveAvailability.status, 'AVAILABLE');
    assert.equal(
      (
        await jsonRequest<{ administrativeStatus: string }>(`${moduleUrl}/enable`, ownerJwt, {
          method: 'POST',
          body: enablePayload,
          idempotencyKey: 'tkt0192-enable',
        })
      ).body.administrativeStatus,
      'ENABLED',
    );

    const detail = await jsonRequest<{
      moduleId: string;
      administrativeStatus: string;
    }>(moduleUrl, ownerJwt);
    assert.equal(detail.body.moduleId, moduleId);
    assert.equal(detail.body.administrativeStatus, 'ENABLED');
    const history = await jsonRequest<{ configurations: Array<{ version: number }> }>(
      `${moduleUrl}/configurations`,
      ownerJwt,
    );
    assert.deepEqual(
      history.body.configurations.map((item) => item.version),
      [1],
    );
    assert.equal(
      (await jsonRequest<{ version: number }>(`${moduleUrl}/configurations/1`, ownerJwt)).body
        .version,
      1,
    );
    const listed = await jsonRequest<{ modules: Array<{ moduleId: string }> }>(
      `${moduleBase}?limit=20`,
      ownerJwt,
    );
    assert.ok(listed.body.modules.some((item) => item.moduleId === moduleId));

    await jsonRequest(moduleUrl, memberJwt, { expected: [403, 404] });
    await jsonRequest(`${moduleUrl}/configurations`, memberJwt, { expected: [403, 404] });
    await jsonRequest(moduleUrl, memberJwt, {
      method: 'PATCH',
      idempotencyKey: 'tkt0192-member-denied',
      body: { expectedRevision: enabled.body.revision, metadata: { displayName: 'Denied' } },
      expected: [403, 404],
    });

    const membership = await vehicleDb.collection('memberships').findOne({
      vehicleId: new mongoose.Types.ObjectId(vehicleId),
      userId: new mongoose.Types.ObjectId(memberId),
      status: 'ACTIVE',
    });
    assert.ok(membership);
    await vehicleDb.collection('access_grants').insertOne({
      vehicleId: new mongoose.Types.ObjectId(vehicleId),
      membershipId: membership._id,
      subjectUserId: new mongoose.Types.ObjectId(memberId),
      scopeType: 'MODULE',
      scopeResourceId: new mongoose.Types.ObjectId(moduleId),
      channel: 'ONLINE',
      permissions: ['module:read', 'module:configure'],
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
    const memberPatch = await jsonRequest<{ revision: number; metadata: { displayName: string } }>(
      moduleUrl,
      memberJwt,
      {
        method: 'PATCH',
        idempotencyKey: 'tkt0192-member-metadata',
        body: {
          expectedRevision: enabled.body.revision,
          metadata: { displayName: 'Member configured sunroof' },
        },
      },
    );
    assert.equal(memberPatch.body.metadata.displayName, 'Member configured sunroof');
    const memberConfig = await jsonRequest<{ outcome: string }>(
      `${moduleUrl}/configurations`,
      memberJwt,
      {
        method: 'POST',
        idempotencyKey: 'tkt0192-member-config',
        body: {
          expectedRevision: memberPatch.body.revision,
          schemaVersion: 1,
          parameters: {},
        },
      },
    );
    assert.equal(memberConfig.body.outcome, 'NO_CHANGE');

    await jsonRequest(
      `${gateway}/api/vehicles/${secondVehicle.body.vehicleId}/modules/${moduleId}`,
      ownerJwt,
      { expected: 404 },
    );
    await jsonRequest(`${gateway}/api/vehicles/${secondVehicle.body.vehicleId}/modules`, ownerJwt, {
      method: 'POST',
      idempotencyKey: 'tkt0192-cross-vehicle',
      body: createPayload,
      expected: [400, 403, 404],
    });

    await stop(deviceChild);
    const unavailable = await jsonRequest<{
      administrativeStatus: string;
      effectiveAvailability: { status: string };
    }>(moduleUrl, ownerJwt);
    assert.equal(unavailable.body.administrativeStatus, 'ENABLED');
    assert.equal(unavailable.body.effectiveAvailability.status, 'UPSTREAM_UNAVAILABLE');
    deviceChild = startProcess(
      'device-service-restarted',
      `${process.cwd()}\\services\\device-service`,
      deviceEnv,
    );
    children.push(deviceChild);
    await waitHttps(`https://localhost:${ports.device}/health/ready`, deviceChild, caCert);

    const internalTarget = `/vehicles/${vehicleId}/modules/${moduleId}?userId=${ownerId}`;
    const badHeaders = {
      ...signedHeaders(
        keys.find(
          (entry) => entry.sender === 'api-gateway' && entry.audience === 'automation-service',
        )!,
        'GET',
        internalTarget,
        Buffer.alloc(0),
      ),
      'x-signature': Buffer.alloc(32, 99).toString('base64url'),
    };
    const invalidInternalAuth = await httpsJsonRequest({
      url: `https://localhost:${ports.automation}${internalTarget}`,
      method: 'GET',
      headers: badHeaders,
      timeoutMs: 5_000,
      tls: { caPath: caCert, servername: 'localhost' },
    });
    assert.equal(invalidInternalAuth.status, 401);

    const rotatedKeys = generateKeyPairSync('ed25519');
    const rotatedPublicKey = rotatedKeys.publicKey
      .export({ type: 'spki', format: 'pem' })
      .toString();
    const rotationChallenge = await jsonRequest<{
      data: {
        protocol: string;
        challengeId: string;
        deviceId: string;
        vehicleId: string;
        actorUserId: string;
        actorMembershipId: string;
        previousCredentialId: string;
        previousFingerprint: string;
        newFingerprint: string;
        challenge: string;
      };
    }>(
      `${gateway}/api/vehicles/${vehicleId}/devices/${deviceId}/credentials/rotate/challenge`,
      ownerJwt,
      {
        method: 'POST',
        body: { newPublicKey: rotatedPublicKey },
        expected: 201,
      },
    );
    const rotation = rotationChallenge.body.data;
    const rotationMessage = (role: string) =>
      [
        rotation.protocol,
        role,
        rotation.deviceId,
        rotation.vehicleId,
        rotation.actorUserId,
        rotation.actorMembershipId,
        rotation.previousCredentialId,
        rotation.previousFingerprint,
        rotation.newFingerprint,
        rotation.challengeId,
        rotation.challenge,
      ].join('\n');
    await jsonRequest(
      `${gateway}/api/vehicles/${vehicleId}/devices/${deviceId}/credentials/rotate`,
      ownerJwt,
      {
        method: 'POST',
        idempotencyKey: 'tkt0192-rotate',
        body: {
          challengeId: rotation.challengeId,
          challenge: rotation.challenge,
          newPublicKey: rotatedPublicKey,
          previousSignature: signDetached(
            null,
            Buffer.from(rotationMessage('continuity-previous-credential')),
            deviceKeys.privateKey,
          ).toString('base64url'),
          newSignature: signDetached(
            null,
            Buffer.from(rotationMessage('possession-new-credential')),
            rotatedKeys.privateKey,
          ).toString('base64url'),
        },
      },
    );
    const invalidated = await jsonRequest<{
      administrativeStatus: string;
      effectiveAvailability: { status: string };
    }>(moduleUrl, ownerJwt);
    assert.equal(invalidated.body.administrativeStatus, 'ENABLED');
    assert.notEqual(invalidated.body.effectiveAvailability.status, 'AVAILABLE');

    await attest(rotatedKeys.privateKey, 'sunroof.main', 'tkt0192-attest-2');
    const recovered = await jsonRequest<{
      administrativeStatus: string;
      effectiveAvailability: { status: string };
      revision: number;
    }>(moduleUrl, ownerJwt);
    assert.equal(recovered.body.administrativeStatus, 'ENABLED');
    assert.equal(recovered.body.effectiveAvailability.status, 'AVAILABLE');

    const disabled = await jsonRequest<{ revision: number; administrativeStatus: string }>(
      `${moduleUrl}/disable`,
      ownerJwt,
      {
        method: 'POST',
        idempotencyKey: 'tkt0192-disable',
        body: { expectedRevision: recovered.body.revision },
      },
    );
    assert.equal(disabled.body.administrativeStatus, 'DISABLED');
    const retired = await jsonRequest<{ revision: number; administrativeStatus: string }>(
      moduleUrl,
      ownerJwt,
      {
        method: 'DELETE',
        idempotencyKey: 'tkt0192-retire',
        body: { expectedRevision: disabled.body.revision, reason: 'ADMINISTRATIVE' },
      },
    );
    assert.equal(retired.body.administrativeStatus, 'RETIRED');
    await jsonRequest(`${moduleUrl}/enable`, ownerJwt, {
      method: 'POST',
      idempotencyKey: 'tkt0192-enable-retired',
      body: { expectedRevision: retired.body.revision },
      expected: 409,
    });

    assert.equal(
      await automationDb.collection('vehicle_modules').countDocuments({
        _id: new mongoose.Types.ObjectId(moduleId),
        status: 'RETIRED',
      }),
      1,
    );
    console.log(
      'TKT-019.2 real services: PASS (Identity, Vehicle, Device, Automation y Gateway reales; MongoDB 8 autenticado replica set; TLS/HMAC; migraciones; JWT, Ed25519, módulos, idempotencia, autorización, aislamiento, upstream e invalidación/recuperación)',
    );
  } finally {
    await mongoClient?.close().catch(() => undefined);
    for (const child of children.reverse()) await stop(child);
    await mongo?.cleanup();
    await rm(tempDirectory, { recursive: true, force: true });
  }
}

await main();
