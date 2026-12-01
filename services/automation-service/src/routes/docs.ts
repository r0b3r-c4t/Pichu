import type { FastifyPluginAsync } from 'fastify';
import swagger from '@fastify/swagger';
import swaggerUi from '@fastify/swagger-ui';
import type { OpenAPIV3 } from 'openapi-types';

const healthResponse: OpenAPIV3.ResponseObject = {
  description: 'Respuesta del servicio',
  content: {
    'application/json': {
      schema: {
        type: 'object',
        required: ['status', 'service'],
        properties: {
          status: { type: 'string', enum: ['ok'] },
          service: { type: 'string', enum: ['automation-service'] },
        },
      },
    },
  },
};

const readinessResponse = (status: 'ready' | 'unready', description: string) =>
  ({
    description,
    content: {
      'application/json': {
        schema: {
          type: 'object',
          required: ['status', 'service'],
          properties: {
            status: { type: 'string', enum: [status] },
            service: { type: 'string', enum: ['automation-service'] },
          },
        },
      },
    },
  }) satisfies OpenAPIV3.ResponseObject;

/** TKT-018 exposes no functional Automation routes; only liveness and readiness are public. */
export const automationOpenApiDocument: OpenAPIV3.Document = {
  openapi: '3.0.3',
  info: { title: 'PICHU Automation Service', version: '0.2.0' },
  tags: [{ name: 'Health', description: 'Estado del servicio' }],
  paths: {
    '/health': {
      get: {
        tags: ['Health'],
        summary: 'Estado del servicio (liveness, independiente de MongoDB)',
        responses: { '200': healthResponse },
      },
    },
    '/health/ready': {
      get: {
        tags: ['Health'],
        summary: 'Disponibilidad (replica set primario, índices críticos y migración TKT-018)',
        responses: {
          '200': readinessResponse('ready', 'Servicio listo'),
          '503': readinessResponse('unready', 'Servicio no disponible'),
        },
      },
    },
  },
};

export const docsRoutes: FastifyPluginAsync = async (fastify) => {
  await fastify.register(swagger, {
    mode: 'static',
    specification: { document: automationOpenApiDocument },
  });
  await fastify.register(swaggerUi, {
    routePrefix: '/docs',
    uiConfig: { docExpansion: 'list', deepLinking: true, tryItOutEnabled: true },
  });
};
