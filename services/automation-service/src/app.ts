import Fastify, { type FastifyInstance, type FastifyRequest } from 'fastify';
import type { ServerOptions } from 'node:https';
import type { Keyring } from '@pichu/internal-auth';
import { internalAuthPlugin } from '@pichu/internal-auth-adapters/fastify';
import type { NonceStore } from '@pichu/internal-auth-adapters/types';
import { assertAutomationDatabaseReady } from './database/bootstrap.js';
import { docsRoutes } from './routes/docs.js';
import type { ReportedStateCatalog } from './domain/reported-state-catalog.js';
import type { FreshnessPolicy } from './domain/reported-state-freshness.js';
import { moduleRoutes } from './routes/modules.js';
import { reportedStateRoutes } from './routes/reported-state.js';
import { ruleRoutes } from './routes/rules.js';
import type { AutomationDeviceClient } from './services/device-client.service.js';
import type { AutomationVehicleClient } from './services/vehicle-client.service.js';

export interface AutomationAppDependencies {
  internalAuth?: {
    environment: 'development' | 'test' | 'staging' | 'production';
    keyring: Keyring;
    nonces: NonceStore;
    bodyLimit?: number;
  };
  runtimeConfig?: {
    vehicleServiceUrl: string;
    deviceServiceUrl: string;
    tlsCaPath?: string;
    outboundKeyring: Keyring;
  };
  readinessCheck?: () => Promise<void>;
  moduleClients?: {
    vehicle: (request: FastifyRequest) => AutomationVehicleClient;
    device: (request: FastifyRequest) => AutomationDeviceClient;
  };
  /** Test seams; the closed production catalog and the default freshness policy otherwise. */
  reportedState?: {
    catalog?: ReportedStateCatalog;
    freshnessPolicy?: FreshnessPolicy;
    now?: () => Date;
  };
  logger?: boolean;
  https?: ServerOptions;
}

export function createApp(dependencies: AutomationAppDependencies = {}): FastifyInstance {
  const app = Fastify({
    logger:
      dependencies.logger === false
        ? false
        : { redact: ['req.headers.authorization', 'req.headers.cookie'] },
    ...(dependencies.https ? { https: dependencies.https } : {}),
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

  if (dependencies.internalAuth && dependencies.runtimeConfig) {
    void app.register(internalAuthPlugin, {
      environment: dependencies.internalAuth.environment,
      audience: 'automation-service',
      keyring: () => dependencies.internalAuth!.keyring,
      nonces: dependencies.internalAuth.nonces,
      bodyLimit: dependencies.internalAuth.bodyLimit,
      policies: {
        moduleCreate: {
          method: 'POST',
          route: '/vehicles/:vehicleId/modules',
          senders: ['api-gateway'],
        },
        moduleList: {
          method: 'GET',
          route: '/vehicles/:vehicleId/modules',
          senders: ['api-gateway'],
        },
        moduleGet: {
          method: 'GET',
          route: '/vehicles/:vehicleId/modules/:moduleId',
          senders: ['api-gateway'],
        },
        moduleMetadataUpdate: {
          method: 'PATCH',
          route: '/vehicles/:vehicleId/modules/:moduleId',
          senders: ['api-gateway'],
        },
        moduleEnable: {
          method: 'POST',
          route: '/vehicles/:vehicleId/modules/:moduleId/enable',
          senders: ['api-gateway'],
        },
        moduleDisable: {
          method: 'POST',
          route: '/vehicles/:vehicleId/modules/:moduleId/disable',
          senders: ['api-gateway'],
        },
        moduleRetire: {
          method: 'DELETE',
          route: '/vehicles/:vehicleId/modules/:moduleId',
          senders: ['api-gateway'],
        },
        moduleConfigurationCreate: {
          method: 'POST',
          route: '/vehicles/:vehicleId/modules/:moduleId/configurations',
          senders: ['api-gateway'],
        },
        moduleConfigurationList: {
          method: 'GET',
          route: '/vehicles/:vehicleId/modules/:moduleId/configurations',
          senders: ['api-gateway'],
        },
        moduleConfigurationGet: {
          method: 'GET',
          route: '/vehicles/:vehicleId/modules/:moduleId/configurations/:version',
          senders: ['api-gateway'],
        },
        ruleCreate: {
          method: 'POST',
          route: '/vehicles/:vehicleId/modules/:moduleId/rules',
          senders: ['api-gateway'],
        },
        ruleList: {
          method: 'GET',
          route: '/vehicles/:vehicleId/modules/:moduleId/rules',
          senders: ['api-gateway'],
        },
        ruleGet: {
          method: 'GET',
          route: '/vehicles/:vehicleId/modules/:moduleId/rules/:ruleId',
          senders: ['api-gateway'],
        },
        ruleHistory: {
          method: 'GET',
          route: '/vehicles/:vehicleId/modules/:moduleId/rules/families/:ruleFamilyId/history',
          senders: ['api-gateway'],
        },
        ruleSupersede: {
          method: 'POST',
          route: '/vehicles/:vehicleId/modules/:moduleId/rules/:ruleId/supersede',
          senders: ['api-gateway'],
        },
        ruleEnable: {
          method: 'POST',
          route: '/vehicles/:vehicleId/modules/:moduleId/rules/:ruleId/enable',
          senders: ['api-gateway'],
        },
        ruleDisable: {
          method: 'POST',
          route: '/vehicles/:vehicleId/modules/:moduleId/rules/:ruleId/disable',
          senders: ['api-gateway'],
        },
        ruleArchive: {
          method: 'DELETE',
          route: '/vehicles/:vehicleId/modules/:moduleId/rules/:ruleId',
          senders: ['api-gateway'],
        },
        reportedStateAccept: {
          method: 'POST',
          route: '/vehicles/:vehicleId/modules/:moduleId/reported-state',
          senders: ['api-gateway'],
        },
        reportedStateGet: {
          method: 'GET',
          route: '/vehicles/:vehicleId/modules/:moduleId/reported-state',
          senders: ['api-gateway'],
        },
      },
      routes: async (scope) => {
        const clientConfig = {
          environment: dependencies.internalAuth!.environment,
          keyring: dependencies.runtimeConfig!.outboundKeyring,
          sender: 'automation-service' as const,
          tlsCaPath: dependencies.runtimeConfig!.tlsCaPath,
        };
        const routeOptions = {
          clientConfig,
          vehicleServiceUrl: dependencies.runtimeConfig!.vehicleServiceUrl,
          deviceServiceUrl: dependencies.runtimeConfig!.deviceServiceUrl,
          vehicleClientFactory: dependencies.moduleClients?.vehicle,
          deviceClientFactory: dependencies.moduleClients?.device,
        };
        await scope.register(moduleRoutes, routeOptions);
        await scope.register(ruleRoutes, routeOptions);
        await scope.register(reportedStateRoutes, {
          ...routeOptions,
          ...(dependencies.reportedState?.catalog
            ? { reportedStateCatalog: dependencies.reportedState.catalog }
            : {}),
          ...(dependencies.reportedState?.freshnessPolicy
            ? { freshnessPolicy: dependencies.reportedState.freshnessPolicy }
            : {}),
          ...(dependencies.reportedState?.now ? { now: dependencies.reportedState.now } : {}),
        });
      },
    });
  }

  return app;
}
