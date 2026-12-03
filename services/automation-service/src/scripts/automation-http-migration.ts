import mongoose from 'mongoose';
import { loadEnv } from '../config/env.js';
import {
  assertWritableReplicaSetPrimary,
  findCriticalAutomationIndexIssues,
  isAutomationHttpMigrationRecorded,
} from '../database/bootstrap.js';
import { closeDatabase, connectDatabase } from '../database/connection.js';
import { applyAutomationHttpMigration } from '../database/migration.js';

const modes = ['--preflight', '--apply', '--postflight'].filter((flag) =>
  process.argv.includes(flag),
);
if (modes.length !== 1) {
  console.error('Usage: automation-http-migration (--preflight | --apply | --postflight)');
  process.exit(2);
}

try {
  const env = loadEnv();
  await connectDatabase(env.DATABASE_URL);
  const db = mongoose.connection.db;
  if (!db) throw new Error('Automation database is not connected');
  await assertWritableReplicaSetPrimary(db);
  const mode = modes[0];
  if (mode === '--apply') {
    console.info(JSON.stringify({ applied: await applyAutomationHttpMigration(db) }));
  } else {
    const issues = (await findCriticalAutomationIndexIssues(db)).filter((issue) =>
      issue.includes('automation_idempotency_records'),
    );
    const migrationRecorded = await isAutomationHttpMigrationRecorded(db);
    const ready = migrationRecorded && issues.length === 0;
    console.info(JSON.stringify({ migrationRecorded, issues, ready }, null, 2));
    if (mode === '--postflight' && !ready) process.exitCode = 1;
  }
} catch (error) {
  console.error('Automation HTTP migration failed', {
    errorType: error instanceof Error ? error.name : 'UnknownError',
  });
  process.exitCode = 1;
} finally {
  await closeDatabase().catch(() => undefined);
}
