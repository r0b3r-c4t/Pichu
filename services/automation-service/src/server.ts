import mongoose from 'mongoose';
import { ZodError } from 'zod';
import { createApp } from './app.js';
import { describeEnvIssues, loadEnv, parseInternalKeyring } from './config/env.js';
import {
  assertAutomationDatabaseReady,
  assertAutomationFoundationMigrationRecorded,
  assertAutomationHttpMigrationRecorded,
  assertCriticalAutomationIndexes,
  assertWritableReplicaSetPrimary,
  ensureDevelopmentDatabaseSchema,
} from './database/bootstrap.js';
import { closeDatabase, connectDatabase } from './database/connection.js';
import {
  applyAutomationHttpMigration,
  recordAutomationMigrationIfNothingToMigrate,
} from './database/migration.js';
import { MongoNonceStore, createNonceIndexes } from '@pichu/internal-auth-adapters/mongodb';
import { readTlsServerOptions } from '@pichu/internal-auth-adapters/tls';

function loadStartupConfiguration() {
  try {
    const env = loadEnv();
    return { env, keyring: parseInternalKeyring(env) };
  } catch (error) {
    const issues = error instanceof ZodError ? describeEnvIssues(error) : [];
    console.error('Invalid service configuration', { issues });
    process.exitCode = 1;
    return undefined;
  }
}

const startup = loadStartupConfiguration();

if (!startup) {
  process.exit(1);
}

const { env, keyring } = startup;
const nonces = new MongoNonceStore(() => {
  if (!mongoose.connection.db) throw new Error('Automation database is not connected');
  return mongoose.connection.db;
});
const app = createApp({
  ...(env.TLS_CERT_PATH && env.TLS_KEY_PATH && env.TLS_CA_PATH
    ? {
        https: readTlsServerOptions({
          certPath: env.TLS_CERT_PATH,
          keyPath: env.TLS_KEY_PATH,
          caPath: env.TLS_CA_PATH,
        }),
      }
    : {}),
  internalAuth: {
    environment: env.INTERNAL_AUTH_ENVIRONMENT,
    keyring,
    nonces,
    bodyLimit: env.INTERNAL_AUTH_BODY_LIMIT,
  },
  runtimeConfig: {
    vehicleServiceUrl: env.VEHICLE_SERVICE_URL,
    deviceServiceUrl: env.DEVICE_SERVICE_URL,
    tlsCaPath: env.AUTOMATION_INTERNAL_TLS_CA_PATH,
    outboundKeyring: keyring,
  },
  readinessCheck: () => assertAutomationDatabaseReady(mongoose),
});

function sanitizedErrorMessage(error: unknown): string {
  const message = error instanceof Error ? error.message : 'Unknown startup error';
  return message.replace(/(mongodb(?:\+srv)?:\/\/)([^@\s]+)@/gi, '$1***@').slice(0, 300);
}

let shutdownPromise: Promise<void> | undefined;

function shutdown(signal: string): Promise<void> {
  if (shutdownPromise) {
    return shutdownPromise;
  }

  shutdownPromise = (async () => {
    app.log.info({ signal }, 'Closing server');

    try {
      await app.close();
      await closeDatabase();
      app.log.info({ signal }, 'Server closed');
    } catch (error) {
      app.log.error(
        { errorType: error instanceof Error ? error.name : 'UnknownError', signal },
        'Failed to close server',
      );
      process.exitCode = 1;
    }
  })();

  return shutdownPromise;
}

process.once('SIGINT', () => void shutdown('SIGINT'));
process.once('SIGTERM', () => void shutdown('SIGTERM'));

try {
  app.log.info({ phase: 'mongodb', status: 'connecting' }, 'Startup phase started');
  await connectDatabase(env.DATABASE_URL);
  app.log.info({ phase: 'mongodb', status: 'connected' }, 'Startup phase completed');

  const db = mongoose.connection.db;
  if (!db) throw new Error('Automation database is not connected');

  app.log.info({ phase: 'replica-set', status: 'verifying' }, 'Startup phase started');
  await assertWritableReplicaSetPrimary(db);
  app.log.info({ phase: 'replica-set', status: 'ready' }, 'Startup phase completed');

  if (env.NODE_ENV !== 'production') {
    app.log.info({ phase: 'database-schema', status: 'verifying' }, 'Startup phase started');
    await ensureDevelopmentDatabaseSchema((message) =>
      app.log.info({ phase: 'database-schema' }, message),
    );
    if (!(await recordAutomationMigrationIfNothingToMigrate(db))) {
      app.log.warn(
        { phase: 'database-migration' },
        'Existing automation data requires the explicit TKT-018 migration; readiness stays unready',
      );
    }
    await applyAutomationHttpMigration(db);
    app.log.info({ phase: 'database-schema', status: 'ready' }, 'Startup phase completed');
  }

  app.log.info({ phase: 'critical-indexes', status: 'verifying' }, 'Startup phase started');
  await assertCriticalAutomationIndexes(db);
  await createNonceIndexes(db);
  if (env.NODE_ENV === 'production') {
    await assertAutomationFoundationMigrationRecorded(db);
    await assertAutomationHttpMigrationRecorded(db);
  }
  app.log.info({ phase: 'critical-indexes', status: 'ready' }, 'Startup phase completed');

  app.log.info({ phase: 'http-server', status: 'starting' }, 'Startup phase started');
  await app.listen({
    host: env.HOST,
    port: env.PORT,
  });
  app.log.info({ phase: 'http-server', status: 'ready' }, 'Startup phase completed');
  console.log(
    [
      '========================================',
      'PICHU AUTOMATION',
      'Status: Running',
      `Host: ${env.HOST}`,
      `Port: ${env.PORT}`,
      'Database: MongoDB connected',
      `Swagger UI: ${env.TLS_CERT_PATH ? 'https' : 'http'}://${env.HOST}:${env.PORT}/docs`,
      '========================================',
    ].join('\n'),
  );
} catch (error) {
  const startupError =
    error instanceof Error ? (error as Error & { code?: string | number }) : undefined;
  app.log.error(
    {
      errorType: startupError?.name ?? 'UnknownError',
      errorCode: startupError?.code,
      message: sanitizedErrorMessage(error),
    },
    'Failed during startup phase',
  );
  process.exitCode = 1;
  await shutdown('startup failure');
}
