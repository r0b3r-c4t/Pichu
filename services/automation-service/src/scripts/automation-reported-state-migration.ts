import mongoose from 'mongoose';
import { loadEnv } from '../config/env.js';
import { assertWritableReplicaSetPrimary } from '../database/bootstrap.js';
import { closeDatabase, connectDatabase } from '../database/connection.js';
import { AutomationMigrationBlockedError } from '../database/migration.js';
import {
  applyAutomationReportedStateMigration,
  postflightAutomationReportedStateMigration,
  preflightAutomationReportedStateMigration,
} from '../database/reported-state-migration.js';

const modes = ['--preflight', '--apply', '--postflight'].filter((flag) =>
  process.argv.includes(flag),
);
if (modes.length !== 1) {
  console.error(
    'Usage: automation-reported-state-migration (--preflight | --apply | --postflight)',
  );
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
    const report = await preflightAutomationReportedStateMigration(db);
    console.info(JSON.stringify({ mode, report }, null, 2));
    if (!report.canMigrateSafely) process.exitCode = 1;
  } else if (mode === '--apply') {
    console.info(
      JSON.stringify({ mode, ...(await applyAutomationReportedStateMigration(db)) }, null, 2),
    );
  } else {
    const report = await postflightAutomationReportedStateMigration(db);
    console.info(JSON.stringify({ mode, report }, null, 2));
    if (!report.ready) process.exitCode = 1;
  }
} catch (error) {
  if (error instanceof AutomationMigrationBlockedError) {
    console.error(JSON.stringify({ blocked: true, conflicts: error.conflicts }, null, 2));
  } else {
    console.error('Automation reported state migration failed', {
      errorType: error instanceof Error ? error.name : 'UnknownError',
    });
  }
  process.exitCode = 1;
} finally {
  await closeDatabase().catch(() => undefined);
}
