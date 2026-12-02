import assert from 'node:assert/strict';
import test from 'node:test';
import {
  mongoshPasswordArg,
  sanitizeAutomationMongoError,
} from './integration/automation-mongo.js';

test('mongoshPasswordArg always uses the --password=value form', () => {
  assert.equal(
    mongoshPasswordArg('-Kw0w9ddoJNV_4EWkodwG-8ZUgIGMRmh'),
    '--password=-Kw0w9ddoJNV_4EWkodwG-8ZUgIGMRmh',
  );
  assert.equal(mongoshPasswordArg('plain'), '--password=plain');
});

test('sanitizeAutomationMongoError redacts passwords that begin with a hyphen', () => {
  const password = '-Kw0w9ddoJNV_4EWkodwG-8ZUgIGMRmh';
  const error = sanitizeAutomationMongoError(
    new Error(
      `Command failed: mongosh --password ${password} mongodb://automation_x:${password}@127.0.0.1:27017/automation_test_db`,
    ),
  );
  assert.equal(error.message.includes(password), false);
  assert.match(error.message, /--password=<redacted>|mongodb:\/\/<redacted>/);
});
