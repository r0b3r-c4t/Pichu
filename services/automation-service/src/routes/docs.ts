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

export const automationOpenApiDocument: OpenAPIV3.Document = {
  openapi: '3.0.3',
  info: { title: 'PICHU Automation Service', version: '0.3.0' },
  tags: [
    { name: 'Health', description: 'Estado del servicio' },
    { name: 'Modules', description: 'Módulos de automatización del vehículo' },
  ],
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
    '/vehicles/{vehicleId}/modules': {
      get: {
        tags: ['Modules'],
        summary: 'Lista módulos',
        responses: { '200': { description: 'Módulos' } },
      },
      post: {
        tags: ['Modules'],
        summary: 'Crea un módulo',
        responses: { '201': { description: 'Módulo creado' } },
      },
    },
    '/vehicles/{vehicleId}/modules/{moduleId}': {
      get: {
        tags: ['Modules'],
        summary: 'Obtiene un módulo',
        responses: { '200': { description: 'Módulo' } },
      },
      patch: {
        tags: ['Modules'],
        summary: 'Actualiza metadata',
        responses: { '200': { description: 'Módulo actualizado' } },
      },
      delete: {
        tags: ['Modules'],
        summary: 'Retira un módulo',
        responses: { '200': { description: 'Módulo retirado' } },
      },
    },
    '/vehicles/{vehicleId}/modules/{moduleId}/enable': {
      post: {
        tags: ['Modules'],
        summary: 'Habilita un módulo',
        responses: { '200': { description: 'Módulo habilitado' } },
      },
    },
    '/vehicles/{vehicleId}/modules/{moduleId}/disable': {
      post: {
        tags: ['Modules'],
        summary: 'Deshabilita un módulo',
        responses: { '200': { description: 'Módulo deshabilitado' } },
      },
    },
    '/vehicles/{vehicleId}/modules/{moduleId}/configurations': {
      get: {
        tags: ['Modules'],
        summary: 'Lista configuraciones',
        responses: { '200': { description: 'Configuraciones' } },
      },
      post: {
        tags: ['Modules'],
        summary: 'Crea configuración',
        responses: { '201': { description: 'Configuración creada' } },
      },
    },
    '/vehicles/{vehicleId}/modules/{moduleId}/configurations/{version}': {
      get: {
        tags: ['Modules'],
        summary: 'Obtiene configuración',
        responses: { '200': { description: 'Configuración' } },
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
