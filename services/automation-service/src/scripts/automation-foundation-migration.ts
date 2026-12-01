import mongoose from 'mongoose';
import { loadEnv } from '../config/env.js';
import { assertWritableReplicaSetPrimary } from '../database/bootstrap.js';
import { closeDatabase, connectDatabase } from '../database/connection.js';
import {
  applyAutomationMigration,
  AutomationMigrationBlockedError,
  postflightAutomationMigration,
  preflightAutomationMigration,
} from '../database/migration.js';

/**
 * Operator entry point. `--preflight` and `--postflight` are read-only; `--apply` must be
 * requested explicitly. Reports contain collection names, index names and counts only, never
 * documents or connection strings.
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
  console.error('Usage: automation-foundation-migration (--preflight | --apply | --postflight)');
  process.exit(2);
}

try {
  const env = loadEnv();
  await connectDatabase(env.DATABASE_URL);
  const db = mongoose.connection.db;
  if (!db) throw new Error('Automation database is not connected');
  await assertWritableReplicaSetPrimary(db);
  if (mode === 'apply') {
    console.info(JSON.stringify({ mode, ...(await applyAutomationMigration(db)) }, null, 2));
  } else if (mode === 'postflight') {
    const report = await postflightAutomationMigration(db);
    console.info(JSON.stringify({ mode, report }, null, 2));
    if (!report.ready) process.exitCode = 1;
  } else {
    const report = await preflightAutomationMigration(db);
    console.info(JSON.stringify({ mode, report }, null, 2));
    if (!report.canMigrateSafely) process.exitCode = 1;
  }
} catch (error) {
  if (error instanceof AutomationMigrationBlockedError) {
    console.error(JSON.stringify({ mode, blocked: true, conflicts: error.conflicts }, null, 2));
  } else {
    console.error('Automation migration failed', {
      errorType: error instanceof Error ? error.name : 'UnknownError',
    });
  }
  process.exitCode = 1;
} finally {
  await closeDatabase().catch(() => undefined);
}
