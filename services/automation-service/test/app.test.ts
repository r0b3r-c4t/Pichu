import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createApp } from '../src/app.js';
import {
  assertDatabaseConnected,
  automationDatabaseConnection,
  guardedAutomationRead,
  runInAutomationTransaction,
} from '../src/database/transaction.js';
import { AutomationServiceError } from '../src/services/automation-errors.js';

/** Rebuilds full paths from Fastify's indented route tree; only nodes with methods are routes. */
function registeredRoutes(tree: string): string[] {
  const stack: string[] = [];
  const routes: string[] = [];
  for (const line of tree.split('\n')) {
    const match = /^([\s│├└─]*)(\S.*?)(?: \(([A-Z, ]+)\))?$/.exec(line);
    if (!match) continue;
    const depth = Math.floor((match[1] ?? '').length / 4);
    stack.length = depth;
    stack[depth] = match[2] ?? '';
    if (match[3]) routes.push(stack.join(''));
  }
  return routes;
}

test('liveness answers without MongoDB', async () => {
  const app = createApp({ logger: false });
  try {
    const response = await app.inject({ method: 'GET', url: '/health' });
    assert.equal(response.statusCode, 200);
    assert.deepEqual(response.json(), { status: 'ok', service: 'automation-service' });
  } finally {
    await app.close();
  }
});

test('readiness fails closed by default when MongoDB is not connected', async () => {
  const app = createApp({ logger: false });
  try {
    const response = await app.inject({ method: 'GET', url: '/health/ready' });
    assert.equal(response.statusCode, 503);
    assert.deepEqual(response.json(), { status: 'unready', service: 'automation-service' });
  } finally {
    await app.close();
  }
});

test('readiness reflects the injected check and never leaks its error', async () => {
  const ready = createApp({ logger: false, readinessCheck: async () => undefined });
  const failing = createApp({
    logger: false,
    readinessCheck: async () => {
      throw new Error('mongodb://user:secret@host/automation_db unreachable');
    },
  });
  try {
    const ok = await ready.inject({ method: 'GET', url: '/health/ready' });
    assert.equal(ok.statusCode, 200);
    assert.deepEqual(ok.json(), { status: 'ready', service: 'automation-service' });
    const unready = await failing.inject({ method: 'GET', url: '/health/ready' });
    assert.equal(unready.statusCode, 503);
    assert.equal(unready.body.includes('secret'), false);
  } finally {
    await ready.close();
    await failing.close();
  }
});

test('Swagger documents module and rule surfaces while routes require internal-auth wiring', async () => {
  const app = createApp({ logger: false, readinessCheck: async () => undefined });
  try {
    const docs = await app.inject({ method: 'GET', url: '/docs/json' });
    assert.equal(docs.statusCode, 200);
    const document = docs.json<{ paths: Record<string, unknown>; info: { title: string } }>();
    assert.equal(document.info.title, 'PICHU Automation Service');
    assert.ok(Object.keys(document.paths).includes('/vehicles/{vehicleId}/modules'));
    assert.ok(
      Object.keys(document.paths).includes('/vehicles/{vehicleId}/modules/{moduleId}/rules'),
    );
    assert.ok(
      Object.keys(document.paths).includes(
        '/vehicles/{vehicleId}/modules/{moduleId}/rules/{ruleId}/enable',
      ),
    );
    const ui = await app.inject({ method: 'GET', url: '/docs/' });
    assert.equal(ui.statusCode, 200);

    await app.ready();
    const routes = registeredRoutes(app.printRoutes({ commonPrefix: false }));
    assert.ok(routes.includes('/health'));
    assert.ok(routes.includes('/health/ready'));
    const functional = routes.filter(
      (route) => !route.startsWith('/health') && !route.startsWith('/docs'),
    );
    assert.deepEqual(functional, []);
    for (const url of [
      '/modules',
      '/vehicles/abc/modules',
      '/automation/rules',
      '/internal/modules',
      '/reported-states',
    ]) {
      for (const method of ['GET', 'POST', 'PATCH', 'DELETE'] as const) {
        const response = await app.inject({ method, url });
        assert.equal(response.statusCode, 404, `${method} ${url}`);
      }
    }
  } finally {
    await app.close();
  }
});

test('database primitives report unavailability as DATABASE_UNAVAILABLE', async () => {
  const original = automationDatabaseConnection.isConnected;
  automationDatabaseConnection.isConnected = () => false;
  const unavailable = (error: unknown) =>
    error instanceof AutomationServiceError && error.code === 'DATABASE_UNAVAILABLE';
  try {
    assert.throws(() => assertDatabaseConnected(), unavailable);
    await assert.rejects(
      runInAutomationTransaction(async () => assert.fail('must not run')),
      unavailable,
    );
    await assert.rejects(
      guardedAutomationRead(async () => assert.fail('must not run')),
      unavailable,
    );
  } finally {
    automationDatabaseConnection.isConnected = original;
  }
});
