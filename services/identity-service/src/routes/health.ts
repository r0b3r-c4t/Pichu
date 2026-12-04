import type { FastifyPluginAsync } from 'fastify';
import { checkDatabaseConnection } from '../database/connection.js';

export interface HealthRoutesOptions {
  /**
   * Additional readiness requirements (for example the TKT-023 migration and critical indexes).
   * Must throw when the service is not ready. Liveness never calls it.
   */
  readinessCheck?: () => Promise<void>;
}

export function createHealthRoutes({
  readinessCheck,
}: HealthRoutesOptions = {}): FastifyPluginAsync {
  return async (fastify) => {
    fastify.get('/health', async () => ({ status: 'ok' }));

    fastify.get('/health/ready', async (request, reply) => {
      if (!(await checkDatabaseConnection())) {
        return reply.code(503).send({ status: 'unready' });
      }
      if (readinessCheck) {
        try {
          await readinessCheck();
        } catch (error) {
          request.log.error(
            { errorType: error instanceof Error ? error.name : 'UnknownError' },
            'Readiness check failed',
          );
          return reply.code(503).send({ status: 'unready' });
        }
      }
      return { status: 'ready' };
    });

    fastify.get('/health/db', async (_request, reply) => {
      const connected = await checkDatabaseConnection();

      if (!connected) {
        return reply.code(503).send({ message: 'Database unavailable' });
      }

      return { status: 'ok', database: 'connected' };
    });
  };
}

export const healthRoutes: FastifyPluginAsync = createHealthRoutes();
