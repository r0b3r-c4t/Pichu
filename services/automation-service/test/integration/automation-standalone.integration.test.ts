import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createServer } from 'node:net';
import { after, before, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import mongoose, { Types } from 'mongoose';
import { createApp } from '../../src/app.js';
import {
  assertAutomationDatabaseReady,
  assertCriticalAutomationIndexes,
  AutomationSchemaNotReadyError,
  ensureDevelopmentDatabaseSchema,
} from '../../src/database/bootstrap.js';
import { closeDatabase, connectDatabase } from '../../src/database/connection.js';
import { recordAutomationMigrationIfNothingToMigrate } from '../../src/database/migration.js';
import { ModuleConfigurationModel } from '../../src/models/module-configuration.model.js';
import { VehicleModuleModel } from '../../src/models/vehicle-module.model.js';
import { appendModuleConfigurationVersion } from '../../src/services/module-configuration.service.js';
import {
  TEST_CAPABILITY_KEY,
  TEST_CONFIGURATION_CATALOG,
  VALID_PARAMETERS,
} from '../fixtures/catalogs.js';
import { startAutomationMongo, type AutomationMongo } from './automation-mongo.js';

const serviceRoot = fileURLToPath(new URL('../../', import.meta.url));
let mongo: AutomationMongo | undefined;

function db() {
  const current = mongoose.connection.db;
  assert.ok(current, 'Automation database must be connected');
  return current;
}

before(async () => {
  mongo = await startAutomationMongo({ replicaSet: false });
  await connectDatabase(mongo.uri);
  const hello = await db().admin().command({ hello: 1 });
  assert.equal(hello.setName, undefined, 'the deployment must be a standalone server');
});

after(async () => {
  await closeDatabase().catch(() => undefined);
  await mongo?.cleanup();
});

async function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const server = createServer();
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const address = server.address();
      server.close(() =>
        typeof address === 'object' && address ? resolve(address.port) : reject(new Error('port')),
      );
    });
  });
}

test('the real server fails closed on a standalone MongoDB before exposing HTTP', async () => {
  assert.ok(mongo);
  const port = await freePort();
  const child = spawn(process.execPath, ['--import', 'tsx', 'src/server.ts'], {
    cwd: serviceRoot,
    env: {
      ...process.env,
      NODE_ENV: 'test',
      HOST: '127.0.0.1',
      PORT: String(port),
      DATABASE_URL: mongo.uri,
      INTERNAL_AUTH_KEYRING_JSON: '[]',
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let output = '';
  child.stdout.on('data', (chunk: Buffer) => (output += chunk.toString()));
  child.stderr.on('data', (chunk: Buffer) => (output += chunk.toString()));
  const exited = new Promise<number | null>((resolve) => child.once('exit', resolve));

  let httpResponses = 0;
  let running = true;
  const probe = (async () => {
    while (running) {
      try {
        await fetch(`http://127.0.0.1:${port}/health`, { signal: AbortSignal.timeout(200) });
        httpResponses += 1;
      } catch {
        // Connection refused: no listener is bound.
      }
      await new Promise((resolve) => setTimeout(resolve, 50));
    }
  })();
  const timeout = setTimeout(() => child.kill(), 90_000);
  const code = await exited;
  clearTimeout(timeout);
  running = false;
  await probe;

  assert.equal(code, 1, output.slice(-2000));
  assert.match(output, /Failed during startup phase/);
  assert.match(output, /not a writable replica-set primary/);
  assert.equal(output.includes('"phase":"http-server","status":"ready"'), false);
  assert.equal(httpResponses, 0, 'liveness is never exposed when startup fails closed');
  assert.equal(output.includes(mongo.password), false);
  assert.equal(output.includes('mongodb://'), false);
});

test('readiness rejects a standalone deployment even with exact indexes and migration marker', async () => {
  await ensureDevelopmentDatabaseSchema(() => undefined);
  assert.equal(await recordAutomationMigrationIfNothingToMigrate(db()), true);
  await assertCriticalAutomationIndexes(db());
  await assert.rejects(
    () => assertAutomationDatabaseReady(),
    (error: unknown) =>
      error instanceof AutomationSchemaNotReadyError &&
      /not a writable replica-set primary/.test(error.message),
  );
  const app = createApp({ logger: false });
  try {
    const response = await app.inject({ method: 'GET', url: '/health/ready' });
    assert.equal(response.statusCode, 503);
  } finally {
    await app.close();
  }
});

test('transactional primitives are rejected on standalone without partial writes', async () => {
  const module = await VehicleModuleModel.create({
    vehicleId: new Types.ObjectId(),
    deviceId: new Types.ObjectId(),
    kind: 'SUNROOF',
    capabilityKey: TEST_CAPABILITY_KEY,
    createdByUserId: new Types.ObjectId(),
  });
  const before = await db().collection('vehicle_modules').findOne({ _id: module._id });
  await assert.rejects(
    appendModuleConfigurationVersion({
      moduleId: module._id,
      expectedRevision: 0,
      schemaVersion: 1,
      parameters: VALID_PARAMETERS,
      actorUserId: new Types.ObjectId(),
      catalog: TEST_CONFIGURATION_CATALOG,
    }),
    /replica set|Transaction numbers/i,
  );
  assert.equal(await ModuleConfigurationModel.countDocuments({}), 0);
  assert.deepEqual(await db().collection('vehicle_modules').findOne({ _id: module._id }), before);
});
