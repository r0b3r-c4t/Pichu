import assert from 'node:assert/strict';
import test from 'node:test';
import mongoose from 'mongoose';
import { startAutomationMongo } from './automation-mongo.js';

const HYPHEN_PASSWORD = '-Kw0w9ddoJNV_4EWkodwG-8ZUgIGMRmh';

test('authenticated MongoDB helper supports a password beginning with a hyphen', async () => {
  const mongo = await startAutomationMongo({
    replicaSet: false,
    password: HYPHEN_PASSWORD,
  });
  const connection = mongoose.createConnection();
  try {
    await connection.openUri(mongo.uri);
    assert.equal((await connection.db!.admin().command({ ping: 1 })).ok, 1);
    assert.equal(mongo.password, HYPHEN_PASSWORD);
  } finally {
    await connection.close().catch(() => undefined);
    await mongo.cleanup();
  }
});
