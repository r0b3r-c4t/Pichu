import Fastify, { type FastifyInstance } from 'fastify';
import { assertAutomationDatabaseReady } from './database/bootstrap.js';
import { docsRoutes } from './routes/docs.js';

export interface AutomationAppDependencies {
  readinessCheck?: () => Promise<void>;
  logger?: boolean;
}

export function createApp(dependencies: AutomationAppDependencies = {}): FastifyInstance {
  const app = Fastify({
    logger:
      dependencies.logger === false
        ? false
        : { redact: ['req.headers.authorization', 'req.headers.cookie'] },
  });
  const readinessCheck = dependencies.readinessCheck ?? (() => assertAutomationDatabaseReady());

  void app.register(docsRoutes);

  app.get('/health', async () => ({ status: 'ok', service: 'automation-service' }));
  app.get('/health/ready', async (_request, reply) => {
    try {
      await readinessCheck();
      return { status: 'ready', service: 'automation-service' };
    } catch {
      return reply.code(503).send({ status: 'unready', service: 'automation-service' });
    }
  });

  return app;
}
