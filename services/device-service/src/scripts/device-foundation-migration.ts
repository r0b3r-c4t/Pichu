import mongoose from 'mongoose';
import { loadEnv } from '../config/env.js';
import { closeDatabase, connectDatabase } from '../database/connection.js';
import {
  applyDeviceFoundationMigration,
  DeviceCapabilitiesMigrationBlockedError,
  DeviceMigrationBlockedError,
  inspectDeviceMigrationPostflight,
  inspectDeviceMigrationPreflight,
} from '../database/migration.js';

/**
 * Operator entry point. `--preflight` and `--postflight` are read-only; `--apply` must be
 * requested explicitly. Reports contain identifiers and counts only, never key material or
 * connection strings.
 */
const selectedFlags = (['--preflight', '--apply', '--postflight'] as const).filter((flag) =>
  process.argv.includes(flag),
);
const mode =
  selectedFlags.length === 1
    ? selectedFlags[0] === '--apply'
      ? 'apply'
      : selectedFlags[0] === '--postflight'
        ? 'postflight'
        : 'preflight'
    : undefined;

if (!mode) {
  console.error('Usage: device-foundation-migration (--preflight | --apply | --postflight)');
  process.exit(2);
}

try {
  const env = loadEnv();
  await connectDatabase(env.DATABASE_URL);
  const db = mongoose.connection.db;
  if (!db) throw new Error('Device database is not connected');
  const report =
    mode === 'apply'
      ? await applyDeviceFoundationMigration(db, { log: (message) => console.info(message) })
      : mode === 'postflight'
        ? await inspectDeviceMigrationPostflight(db)
        : await inspectDeviceMigrationPreflight(db);
  console.info(JSON.stringify({ mode, report }, null, 2));
} catch (error) {
  if (error instanceof DeviceMigrationBlockedError) {
    console.error(JSON.stringify({ mode, blocked: true, report: error.report }, null, 2));
  } else if (error instanceof DeviceCapabilitiesMigrationBlockedError) {
    console.error(
      JSON.stringify({ mode, blocked: true, capabilitiesReport: error.report }, null, 2),
    );
  } else {
    console.error('Device migration failed', {
      errorType: error instanceof Error ? error.name : 'UnknownError',
    });
  }
  process.exitCode = 1;
} finally {
  await closeDatabase().catch(() => undefined);
}
