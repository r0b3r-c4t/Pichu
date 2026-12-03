import assert from 'node:assert/strict';
import { test } from 'node:test';
import { ZodError } from 'zod';
import { describeEnvIssues, loadEnv, parseInternalKeyring } from '../src/config/env.js';

const SECRET = 'S3cr3t-Value-Never-Logged';
const url = (database: string, query = '') =>
  `mongodb://automation_user:${SECRET}@127.0.0.1:27018/${database}?authSource=${database}${query}`;
const configured = (source: NodeJS.ProcessEnv): NodeJS.ProcessEnv => ({
  INTERNAL_AUTH_KEYRING_JSON: '[]',
  ...source,
});

function rejects(source: NodeJS.ProcessEnv, pattern: RegExp): void {
  assert.throws(
    () => loadEnv(configured(source)),
    (error: unknown) => {
      assert.ok(error instanceof ZodError);
      const described = describeEnvIssues(error).join('\n');
      assert.match(described, pattern);
      assert.equal(described.includes(SECRET), false, 'issues never echo configured values');
      return true;
    },
  );
}

test('development and production must target automation_db', () => {
  const env = loadEnv(configured({ DATABASE_URL: url('automation_db') }));
  assert.equal(env.NODE_ENV, 'development');
  assert.equal(env.PORT, 3004);
  assert.equal(env.HOST, '0.0.0.0');
  assert.equal(
    loadEnv(
      configured({
        NODE_ENV: 'production',
        DATABASE_URL: url('automation_db'),
        INTERNAL_AUTH_ENVIRONMENT: 'production',
        VEHICLE_SERVICE_URL: 'https://vehicle.example',
        DEVICE_SERVICE_URL: 'https://device.example',
        AUTOMATION_INTERNAL_TLS_CA_PATH: '/ca.pem',
      }),
    ).NODE_ENV,
    'production',
  );
  rejects({ DATABASE_URL: url('automation_test_db') }, /must target automation_db/);
  rejects({ NODE_ENV: 'production', DATABASE_URL: url('automation') }, /automation_db/);
});

test('administrative and other service databases are always forbidden', () => {
  for (const database of [
    'admin',
    'local',
    'config',
    'identity_db',
    'identity_test_db',
    'vehicle_db',
    'vehicle_test_db',
    'device_db',
    'device_test_db',
  ]) {
    for (const NODE_ENV of ['development', 'test', 'production']) {
      rejects({ NODE_ENV, DATABASE_URL: url(database) }, /another service or administrative/);
    }
  }
});

test('test mode only accepts isolated automation test databases', () => {
  for (const database of ['automation_test_db', 'automation_test_ci1_db']) {
    assert.equal(
      loadEnv(configured({ NODE_ENV: 'test', DATABASE_URL: url(database) })).NODE_ENV,
      'test',
    );
  }
  for (const database of ['automation_db', 'test', 'automation_x', 'automation_test_db2']) {
    rejects({ NODE_ENV: 'test', DATABASE_URL: url(database) }, /Test DATABASE_URL/);
  }
});

test('the URI must be MongoDB, name the database once and carry production credentials', () => {
  rejects({ DATABASE_URL: 'postgres://u:p@localhost/automation_db' }, /mongodb/);
  rejects({ DATABASE_URL: 'mongodb://' }, /mongodb/);
  rejects({ DATABASE_URL: 'mongodb://127.0.0.1:27018/' }, /name the Automation database/);
  rejects({ DATABASE_URL: url('automation_db', '&dbName=device_db') }, /conflicting dbName/);
  rejects(
    { NODE_ENV: 'production', DATABASE_URL: 'mongodb://127.0.0.1:27018/automation_db' },
    /explicit authentication credentials/,
  );
  assert.ok(
    loadEnv(configured({ DATABASE_URL: 'mongodb+srv://u:p@cluster.example/automation_db' })),
  );
  rejects({}, /DATABASE_URL/);
});

test('port and environment are validated', () => {
  rejects({ PORT: '70000', DATABASE_URL: url('automation_db') }, /PORT/);
  rejects({ PORT: '0', DATABASE_URL: url('automation_db') }, /PORT/);
  rejects({ NODE_ENV: 'staging', DATABASE_URL: url('automation_db') }, /NODE_ENV/);
  assert.equal(
    loadEnv(configured({ PORT: '65535', DATABASE_URL: url('automation_db') })).PORT,
    65535,
  );
});

test('internal service URLs and keyring JSON fail closed', () => {
  rejects(
    { DATABASE_URL: url('automation_db'), VEHICLE_SERVICE_URL: 'ftp://vehicle' },
    /VEHICLE_SERVICE_URL/,
  );
  const env = loadEnv(configured({ DATABASE_URL: url('automation_db') }));
  assert.deepEqual(parseInternalKeyring(env), []);
  assert.throws(
    () => parseInternalKeyring({ ...env, INTERNAL_AUTH_KEYRING_JSON: '{bad' }),
    /Invalid internal authentication configuration/,
  );
});
