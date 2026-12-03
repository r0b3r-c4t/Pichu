import mongoose from 'mongoose';
import { loadEnv } from '../config/env.js';
import {
  applyAutomationRuleMigration,
  postflightAutomationRuleMigration,
  preflightAutomationRuleMigration,
} from '../database/automation-rule-migration.js';
import { assertWritableReplicaSetPrimary } from '../database/bootstrap.js';
import { closeDatabase, connectDatabase } from '../database/connection.js';
import { AutomationMigrationBlockedError } from '../database/migration.js';

const modes = ['--preflight', '--apply', '--postflight'].filter((flag) =>
  process.argv.includes(flag),
);
if (modes.length !== 1) {
  console.error('Usage: automation-rule-migration (--preflight | --apply | --postflight)');
  process.exit(2);
}

try {
  const env = loadEnv();
  await connectDatabase(env.DATABASE_URL);
  const db = mongoose.connection.db;
  if (!db) throw new Error('Automation database is not connected');
  await assertWritableReplicaSetPrimary(db);
  const mode = modes[0];
  if (mode === '--preflight') {
    const report = await preflightAutomationRuleMigration(db);
    console.info(JSON.stringify({ mode, report }, null, 2));
    if (!report.canMigrateSafely) process.exitCode = 1;
  } else if (mode === '--apply') {
    console.info(JSON.stringify({ mode, ...(await applyAutomationRuleMigration(db)) }, null, 2));
  } else {
    const report = await postflightAutomationRuleMigration(db);
    console.info(JSON.stringify({ mode, report }, null, 2));
    if (!report.ready) process.exitCode = 1;
  }
} catch (error) {
  if (error instanceof AutomationMigrationBlockedError) {
    console.error(JSON.stringify({ blocked: true, conflicts: error.conflicts }, null, 2));
  } else {
    console.error('Automation rule migration failed', {
      errorType: error instanceof Error ? error.name : 'UnknownError',
    });
  }
  process.exitCode = 1;
} finally {
  await closeDatabase().catch(() => undefined);
}
