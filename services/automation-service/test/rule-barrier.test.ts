import assert from 'node:assert/strict';
import { readdir, readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { Types } from 'mongoose';
import {
  AUTOMATION_DOMAIN_MODELS,
  CRITICAL_INDEXES,
  NO_TTL_COLLECTIONS,
} from '../src/database/bootstrap.js';
import {
  AUTOMATION_CONCURRENCY_BARRIER_COLLECTION,
  AutomationConcurrencyBarrierModel,
  vehicleOpenRulesBarrierId,
} from '../src/models/automation-concurrency-barrier.model.js';

const sourceRoot = fileURLToPath(new URL('../src/', import.meta.url));

async function sources(): Promise<Map<string, string>> {
  const files = (await readdir(sourceRoot, { recursive: true })).filter((file) =>
    file.endsWith('.ts'),
  );
  assert.ok(files.length > 0);
  return new Map(
    await Promise.all(
      files.map(async (file) => [file, await readFile(join(sourceRoot, file), 'utf8')] as const),
    ),
  );
}

function body(source: string, signature: string): string {
  const start = source.indexOf(signature);
  assert.notEqual(start, -1, `missing ${signature}`);
  const next = source.indexOf('\nexport ', start + signature.length);
  const nextFunction = source.indexOf('\nasync function ', start + signature.length);
  const ends = [next, nextFunction].filter((index) => index !== -1);
  return source.slice(start, ends.length ? Math.min(...ends) : undefined);
}

test('barrier documents are exactly { _id: string, revision: number } with no timestamps or version key', () => {
  const schema = AutomationConcurrencyBarrierModel.schema;
  assert.equal(
    AutomationConcurrencyBarrierModel.collection.name,
    'automation_concurrency_barriers',
  );
  assert.equal(AUTOMATION_CONCURRENCY_BARRIER_COLLECTION, 'automation_concurrency_barriers');
  assert.deepEqual(Object.keys(schema.paths).sort(), ['_id', 'revision']);
  assert.equal(schema.path('_id').instance, 'String');
  assert.equal(schema.path('revision').instance, 'Number');
  assert.equal(schema.get('timestamps'), false);
  assert.equal(schema.get('versionKey'), false);
  assert.deepEqual(schema.indexes(), [], 'no secondary index: `_id_` is enough');
});

test('the vehicle barrier identity is scoped to one vehicle and the open-rule ceiling', () => {
  const vehicleId = new Types.ObjectId();
  assert.equal(
    vehicleOpenRulesBarrierId(vehicleId),
    `vehicle:${vehicleId.toHexString()}:open-rules`,
  );
  assert.notEqual(
    vehicleOpenRulesBarrierId(vehicleId),
    vehicleOpenRulesBarrierId(new Types.ObjectId()),
  );
});

test('the barrier collection is infrastructure: never a domain model, never TTL-eligible', () => {
  assert.equal(
    AUTOMATION_DOMAIN_MODELS.some(
      (model) => model.collection.name === AUTOMATION_CONCURRENCY_BARRIER_COLLECTION,
    ),
    false,
  );
  assert.equal(
    CRITICAL_INDEXES.some(
      ({ collection }) => collection === AUTOMATION_CONCURRENCY_BARRIER_COLLECTION,
    ),
    false,
  );
  assert.ok(NO_TTL_COLLECTIONS.includes(AUTOMATION_CONCURRENCY_BARRIER_COLLECTION));
});

test('every rule creation path takes the module CAS and then the vehicle barrier before counting', async () => {
  const all = await sources();
  // The only construction/insert site of automation rules is the shared insert primitive.
  const constructors = [...all].filter(([, source]) => /new AutomationRuleModel\(/.test(source));
  assert.deepEqual(
    constructors.map(([file]) => file.replaceAll('\\', '/')),
    ['services/automation-rule.service.ts'],
  );
  for (const [file, source] of all) {
    assert.doesNotMatch(source, /AutomationRuleModel\s*\.\s*(create|insertMany|insertOne)\b/, file);
  }

  const service = all.get(join('services', 'automation-rule.service.ts'));
  assert.ok(service);
  const insert = body(service, 'async function insertDraftRule(');
  const moduleCas = insert.indexOf('VehicleModuleModel.updateOne');
  const barrier = insert.indexOf('touchConcurrencyBarrier(vehicleOpenRulesBarrierId(');
  const firstCount = insert.indexOf('countDocuments');
  const save = insert.indexOf('rule.save({ session })');
  assert.ok(moduleCas !== -1 && barrier !== -1 && firstCount !== -1 && save !== -1);
  assert.ok(moduleCas < barrier, 'module barrier first, then vehicle barrier');
  assert.ok(barrier < firstCount, 'barriers are taken BEFORE any count');
  assert.ok(firstCount < save);
  assert.match(insert, /\$inc: \{ revision: 1 \}/);
  assert.match(insert, /\.session\(session\)/);
  assert.equal((service.match(/insertDraftRule\(/g) ?? []).length, 3, 'definition + 2 callers');

  // create and supersede both reach the insert primitive inside the caller/own transaction.
  assert.match(
    body(service, 'export async function createDraftAutomationRule('),
    /insertDraftRule\(input, catalog, activeSession\)/,
  );
  assert.match(
    body(service, 'export async function supersedeAutomationRule('),
    /await insertDraftRule\(/,
  );
});

test('module retirement serializes with rule creation through the module revision CAS', async () => {
  const all = await sources();
  const service = all.get(join('services', 'vehicle-module.service.ts'));
  assert.ok(service);
  const retire = body(service, 'export async function retireVehicleModule(');
  assert.match(
    retire,
    /VehicleModuleModel\.findOneAndUpdate\(\s*\{ _id: current\._id, revision: input\.expectedRevision \}/,
  );
  assert.match(retire, /\$inc: \{ revision: 1 \}/);
  assert.match(retire, /archiveReason: 'MODULE_RETIRED'/);
  assert.doesNotMatch(retire, /touchConcurrencyBarrier/, 'retirement only lowers counts');
});
