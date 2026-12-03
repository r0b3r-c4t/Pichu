import assert from 'node:assert/strict';
import { createHmac, generateKeyPairSync, randomUUID, sign as signDetached } from 'node:crypto';
import { execFile, spawn, type ChildProcess } from 'node:child_process';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { promisify } from 'node:util';
import mongoose from '../services/vehicle-service/node_modules/mongoose/index.js';
import { httpsJsonRequest } from '../packages/internal-auth-adapters/src/tls.js';
import { type KeyEntry } from '../packages/internal-auth/src/index.js';
import { buildDeviceCapabilityAttestationMessage } from '../services/device-service/src/security/device-public-key.js';
import { startAuthenticatedMongo } from './helpers/authenticated-mongo.js';

const run = promisify(execFile);
const openssl = 'C:/Program Files/Git/usr/bin/openssl.exe';
const tsx = 'tsx';
const ownerId = '507f1f77bcf86cd799439011';
const memberId = '507f1f77bcf86cd799439012';
const ownerSessionId = '507f1f77bcf86cd799439014';
const memberSessionId = '507f1f77bcf86cd799439015';
const jwtSecret = 'tkt020-jwt-secret-value-at-least-32-bytes';
const jwtIssuer = 'pichu-tkt020';
const jwtAudience = 'pichu-api';
const suffix = randomUUID().replaceAll('-', '');
const delay = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

type RuleDefinition = {
  kind: 'SUNROOF_SCHEDULED_ACTION';
  schemaVersion: 1;
  spec: {
    trigger: { kind: 'DAILY_TIME'; localTime: string; timeZone: string };
    action: { kind: 'MODULE_ACTION'; action: 'CLOSE' };
  };
};

function scheduledRuleDefinition(localTime: string): RuleDefinition {
  return {
    kind: 'SUNROOF_SCHEDULED_ACTION',
    schemaVersion: 1,
    spec: {
      trigger: { kind: 'DAILY_TIME', localTime, timeZone: 'America/Mexico_City' },
      action: { kind: 'MODULE_ACTION', action: 'CLOSE' },
    },
  };
}

function serviceKey(
  sender: KeyEntry['sender'],
  audience: KeyEntry['audience'],
  fill: number,
): KeyEntry {
  return {
    environment: 'test',
    sender,
    audience,
    keyId: `tkt020-${sender}-${audience}`,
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
  const tempDirectory = await mkdtemp(`${tmpdir()}\\pichu-tkt020-`);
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
      '/CN=PICHU TKT-020 CA',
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
    const reportedStatesBefore = await automationDb.collection('reported_states').countDocuments();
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
        userAgent: 'tkt020-real-integration',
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
      { method: 'POST', body: { name: 'TKT-020 Real Vehicle' }, expected: 201 },
    );
    const vehicleId = createdVehicle.body.vehicleId;
    const secondVehicle = await jsonRequest<{ vehicleId: string }>(
      `${gateway}/api/vehicles`,
      ownerJwt,
      {
        method: 'POST',
        body: { name: 'TKT-020 Isolated Vehicle' },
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
        identifier: `tkt020-device-${suffix}`,
        publicKey,
        metadata: { name: 'TKT-020 Sunroof', firmwareVersion: '1.0.0' },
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
      (await attest('tkt020-attest')).body.currentCapabilities.evidence.status,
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
      idempotencyKey: 'tkt020-module-create',
      expected: 201,
    });
    const moduleId = createdModule.body.moduleId;
    const moduleSnapshot = await automationDb.collection('vehicle_modules').findOne({
      _id: new mongoose.Types.ObjectId(moduleId),
    });
    assert.equal(moduleSnapshot?.appliedConfiguration, null);
    assert.equal(moduleSnapshot?.desiredOperationalState, null);

    const rulesBase = `${moduleBase}/${moduleId}/rules`;
    const missingIdempotency = await fetchJson(rulesBase, ownerJwt, {
      method: 'POST',
      body: { definition: scheduledRuleDefinition('08:30') },
    });
    assert.equal(missingIdempotency.status, 400);

    const definitionV1 = scheduledRuleDefinition('08:30');
    const createdRule = await jsonRequest<{
      ruleId: string;
      ruleFamilyId: string;
      revision: number;
      administrativeStatus: string;
      definition: RuleDefinition;
    }>(rulesBase, ownerJwt, {
      method: 'POST',
      body: { definition: definitionV1 },
      idempotencyKey: 'tkt020-rule-create',
      expected: 201,
    });
    const ruleId = createdRule.body.ruleId;
    const ruleFamilyId = createdRule.body.ruleFamilyId;
    assert.equal(createdRule.body.administrativeStatus, 'DRAFT');
    assert.deepEqual(createdRule.body.definition, definitionV1);

    const replayCreate = await jsonRequest<{ ruleId: string }>(rulesBase, ownerJwt, {
      method: 'POST',
      body: { definition: definitionV1 },
      idempotencyKey: 'tkt020-rule-create',
      expected: 200,
    });
    assert.equal(replayCreate.body.ruleId, ruleId);

    const listed = await jsonRequest<{
      rules: Array<{ ruleId: string; administrativeStatus: string }>;
      nextCursor: string | null;
    }>(`${rulesBase}?limit=20`, ownerJwt);
    assert.ok(listed.body.rules.some((item) => item.ruleId === ruleId));

    const fetched = await jsonRequest<{ ruleId: string; administrativeStatus: string }>(
      `${rulesBase}/${ruleId}`,
      ownerJwt,
    );
    assert.equal(fetched.body.ruleId, ruleId);
    assert.equal(fetched.body.administrativeStatus, 'DRAFT');

    const enableAttempt = await jsonRequest<{ error: string }>(
      `${rulesBase}/${ruleId}/enable`,
      ownerJwt,
      {
        method: 'POST',
        body: { expectedRevision: createdRule.body.revision },
        idempotencyKey: 'tkt020-rule-enable',
        expected: 422,
      },
    );
    assert.equal(enableAttempt.body.error, 'EXECUTION_UNAVAILABLE');

    const noChange = await jsonRequest<{ ruleId: string; revision: number }>(
      `${rulesBase}/${ruleId}/supersede`,
      ownerJwt,
      {
        method: 'POST',
        body: { expectedRevision: createdRule.body.revision, definition: definitionV1 },
        idempotencyKey: 'tkt020-rule-supersede-nochange',
        expected: 201,
      },
    );
    assert.equal(noChange.body.ruleId, ruleId);
    assert.equal(noChange.body.revision, createdRule.body.revision);
    assert.equal(await automationDb.collection('automation_rules').countDocuments({}), 1);

    const definitionV2 = scheduledRuleDefinition('21:15');
    const superseded = await jsonRequest<{
      ruleId: string;
      definitionVersion: number;
      revision: number;
      administrativeStatus: string;
    }>(`${rulesBase}/${ruleId}/supersede`, ownerJwt, {
      method: 'POST',
      body: { expectedRevision: createdRule.body.revision, definition: definitionV2 },
      idempotencyKey: 'tkt020-rule-supersede-v2',
      expected: 201,
    });
    const successorId = superseded.body.ruleId;
    assert.notEqual(successorId, ruleId);
    assert.equal(superseded.body.definitionVersion, 2);
    assert.equal(superseded.body.administrativeStatus, 'DRAFT');

    const historyPage1 = await jsonRequest<{
      rules: Array<{ ruleId: string; definitionVersion: number }>;
      nextCursor: string | null;
    }>(`${rulesBase}/families/${ruleFamilyId}/history?limit=1`, ownerJwt);
    assert.equal(historyPage1.body.rules.length, 1);
    assert.equal(historyPage1.body.rules[0]?.definitionVersion, 2);
    assert.ok(historyPage1.body.nextCursor);
    const historyPage2 = await jsonRequest<{
      rules: Array<{ ruleId: string; definitionVersion: number }>;
      nextCursor: string | null;
    }>(
      `${rulesBase}/families/${ruleFamilyId}/history?limit=1&cursor=${encodeURIComponent(historyPage1.body.nextCursor!)}`,
      ownerJwt,
    );
    assert.equal(historyPage2.body.rules.length, 1);
    assert.equal(historyPage2.body.rules[0]?.definitionVersion, 1);
    assert.equal(historyPage2.body.nextCursor, null);

    await jsonRequest(`${rulesBase}/${successorId}`, memberJwt, { expected: [403, 404] });
    await jsonRequest(rulesBase, memberJwt, { expected: [403, 404] });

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

    const memberRule = await jsonRequest<{ ruleId: string; administrativeStatus: string }>(
      rulesBase,
      memberJwt,
      {
        method: 'POST',
        body: { definition: scheduledRuleDefinition('07:45') },
        idempotencyKey: 'tkt020-member-rule',
        expected: 201,
      },
    );
    assert.equal(memberRule.body.administrativeStatus, 'DRAFT');
    await jsonRequest(`${rulesBase}/${memberRule.body.ruleId}/supersede`, memberJwt, {
      method: 'POST',
      body: {
        expectedRevision: 0,
        definition: scheduledRuleDefinition('07:50'),
      },
      idempotencyKey: 'tkt020-member-supersede-draft',
      expected: 201,
    });

    const enabledProbe = await jsonRequest<{ ruleId: string; revision: number }>(
      rulesBase,
      ownerJwt,
      {
        method: 'POST',
        body: { definition: scheduledRuleDefinition('06:00') },
        idempotencyKey: 'tkt020-enabled-probe',
        expected: 201,
      },
    );
    await automationDb
      .collection('automation_rules')
      .updateOne(
        { _id: new mongoose.Types.ObjectId(enabledProbe.body.ruleId) },
        { $set: { status: 'ENABLED' } },
      );
    await jsonRequest(`${rulesBase}/${enabledProbe.body.ruleId}/supersede`, memberJwt, {
      method: 'POST',
      body: {
        expectedRevision: enabledProbe.body.revision,
        definition: scheduledRuleDefinition('06:05'),
      },
      idempotencyKey: 'tkt020-member-supersede-enabled',
      expected: 403,
    });
    await jsonRequest(`${rulesBase}/${enabledProbe.body.ruleId}/enable`, memberJwt, {
      method: 'POST',
      body: { expectedRevision: enabledProbe.body.revision },
      idempotencyKey: 'tkt020-member-enable',
      expected: 403,
    });
    await jsonRequest(`${rulesBase}/${enabledProbe.body.ruleId}/disable`, memberJwt, {
      method: 'POST',
      body: { expectedRevision: enabledProbe.body.revision },
      idempotencyKey: 'tkt020-member-disable',
      expected: 403,
    });
    await jsonRequest(`${rulesBase}/${enabledProbe.body.ruleId}`, memberJwt, {
      method: 'DELETE',
      idempotencyKey: 'tkt020-member-archive',
      body: { expectedRevision: enabledProbe.body.revision },
      expected: 403,
    });

    const adminTarget = await jsonRequest<{ ruleId: string; revision: number }>(
      rulesBase,
      ownerJwt,
      {
        method: 'POST',
        body: { definition: scheduledRuleDefinition('22:00') },
        idempotencyKey: 'tkt020-owner-admin-rule',
        expected: 201,
      },
    );
    const disabled = await jsonRequest<{ administrativeStatus: string; revision: number }>(
      `${rulesBase}/${adminTarget.body.ruleId}/disable`,
      ownerJwt,
      {
        method: 'POST',
        body: { expectedRevision: adminTarget.body.revision },
        idempotencyKey: 'tkt020-owner-disable',
      },
    );
    assert.equal(disabled.body.administrativeStatus, 'DISABLED');
    const archived = await jsonRequest<{ administrativeStatus: string }>(
      `${rulesBase}/${adminTarget.body.ruleId}`,
      ownerJwt,
      {
        method: 'DELETE',
        idempotencyKey: 'tkt020-owner-archive',
        body: { expectedRevision: disabled.body.revision },
      },
    );
    assert.equal(archived.body.administrativeStatus, 'ARCHIVED');

    await vehicleDb.collection('access_grants').updateMany(
      {
        membershipId: membership._id,
        scopeResourceId: new mongoose.Types.ObjectId(moduleId),
      },
      { $set: { status: 'REVOKED', revokedAt: new Date() } },
    );
    const replayAfterRevoke = await fetchJson<{ error?: string }>(rulesBase, memberJwt, {
      method: 'POST',
      body: { definition: scheduledRuleDefinition('07:45') },
      idempotencyKey: 'tkt020-member-rule',
    });
    assert.equal(replayAfterRevoke.status, 403);

    await jsonRequest(
      `${gateway}/api/vehicles/${secondVehicle.body.vehicleId}/modules/${moduleId}/rules`,
      ownerJwt,
      { expected: 404 },
    );
    await jsonRequest(
      `${gateway}/api/vehicles/${secondVehicle.body.vehicleId}/modules/${moduleId}/rules`,
      ownerJwt,
      {
        method: 'POST',
        idempotencyKey: 'tkt020-cross-vehicle',
        body: { definition: definitionV1 },
        expected: [400, 403, 404],
      },
    );

    assert.equal(
      await automationDb.collection('reported_states').countDocuments(),
      reportedStatesBefore,
    );
    const moduleAfter = await automationDb.collection('vehicle_modules').findOne({
      _id: new mongoose.Types.ObjectId(moduleId),
    });
    assert.equal(moduleAfter?.appliedConfiguration, null);
    assert.equal(moduleAfter?.desiredOperationalState, null);

    console.log(
      'TKT-020 real services: PASS (Identity, Vehicle, Device, Automation y Gateway reales; MongoDB 8 autenticado replica set; TLS/HMAC v2; migraciones foundation/http/rules/reported-state; reglas SUNROOF_SCHEDULED_ACTION; idempotencia; autorización; aislamiento; historial; EXECUTION_UNAVAILABLE; sin ReportedState ni appliedConfiguration ni desiredOperationalState)',
    );
  } finally {
    await mongoClient?.close().catch(() => undefined);
    for (const child of children.reverse()) await stop(child);
    await mongo?.cleanup();
    await rm(tempDirectory, { recursive: true, force: true });
  }
}

await main();
