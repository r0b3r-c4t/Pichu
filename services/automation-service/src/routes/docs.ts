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
  info: { title: 'PICHU Automation Service', version: '0.4.0' },
  tags: [
    { name: 'Health', description: 'Estado del servicio' },
    { name: 'Modules', description: 'Módulos de automatización del vehículo' },
    {
      name: 'ReportedState',
      description: 'Estado operativo reportado por el dispositivo; no es confirmación física',
    },
    {
      name: 'Rules',
      description: 'Definiciones administrativas; no implican ejecución física',
    },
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
    '/vehicles/{vehicleId}/modules/{moduleId}/rules': {
      get: {
        tags: ['Rules'],
        summary: 'Lista reglas actuales del módulo',
        responses: { '200': { description: 'Reglas' } },
      },
      post: {
        tags: ['Rules'],
        summary: 'Crea una regla DRAFT idempotente',
        responses: { '201': { description: 'Regla creada' } },
      },
    },
    '/vehicles/{vehicleId}/modules/{moduleId}/rules/{ruleId}': {
      get: {
        tags: ['Rules'],
        summary: 'Obtiene una regla',
        responses: { '200': { description: 'Regla' } },
      },
      delete: {
        tags: ['Rules'],
        summary: 'Archiva una regla (OWNER)',
        responses: { '200': { description: 'Regla archivada' } },
      },
    },
    '/vehicles/{vehicleId}/modules/{moduleId}/rules/{ruleId}/supersede': {
      post: {
        tags: ['Rules'],
        summary: 'Crea una nueva versión inmutable',
        responses: { '201': { description: 'Regla sucesora' } },
      },
    },
    '/vehicles/{vehicleId}/modules/{moduleId}/rules/{ruleId}/enable': {
      post: {
        tags: ['Rules'],
        summary: 'Rechaza activación mientras no exista ejecutor',
        responses: { '422': { description: 'EXECUTION_UNAVAILABLE' } },
      },
    },
    '/vehicles/{vehicleId}/modules/{moduleId}/rules/{ruleId}/disable': {
      post: {
        tags: ['Rules'],
        summary: 'Deshabilita una regla (OWNER)',
        responses: { '200': { description: 'Regla deshabilitada' } },
      },
    },
    '/vehicles/{vehicleId}/modules/{moduleId}/rules/families/{ruleFamilyId}/history': {
      get: {
        tags: ['Rules'],
        summary: 'Lista el historial completo de una familia',
        responses: { '200': { description: 'Historial, incluidos archivados' } },
      },
    },
    '/vehicles/{vehicleId}/modules/{moduleId}/reported-state': {
      post: {
        tags: ['ReportedState'],
        operationId: 'reportedStateAccept',
        summary:
          'Acepta un reporte de estado pichu-device-state-report-v1 firmado por el dispositivo (OWNER o module:configure; api-gateway HMAC + Idempotency-Key)',
        description:
          'El teléfono solo retransmite: la firma Ed25519 cubre los campos del reporte y Device la ' +
          'verifica fuera de la transacción. Automation reconstruye el mensaje canónico, ordena por ' +
          '(bootCounter, sequence) con dedupe durable por reportId y mantiene una proyección por ' +
          'módulo. Resultados: ACCEPTED (201), REPLAY, NO_CHANGE y STALE_REPORT (200). ' +
          'MEASURED y observationTimeTrust TRUSTED no se aceptan en el catálogo de producción ' +
          '(SUNROOF_STATE v1: solo ESTIMATED con inferencia o UNKNOWN sin valor). ' +
          'No escribe appliedConfiguration y no actúa sobre el vehículo.',
        responses: {
          '200': { description: 'REPLAY, NO_CHANGE o STALE_REPORT (o repetición idempotente)' },
          '201': { description: 'ACCEPTED: nuevo último estado reportado' },
          '400': { description: 'Reporte inválido, identidades distintas o firma inválida' },
          '403': { description: 'Sin OWNER ni module:configure' },
          '404': { description: 'Módulo o vehículo no visible' },
          '409': {
            description:
              'Conflicto de boot, secuencia o reportId; módulo retirado; Device rechazó la credencial o la evidencia',
          },
          '422': { description: 'Esquema, calidad o confianza de hora no aprobados' },
          '503': { description: 'Device, Vehicle o base de datos no disponibles' },
        },
      },
      get: {
        tags: ['ReportedState'],
        operationId: 'reportedStateGet',
        summary:
          'Lee el último estado reportado con frescura y validez de evidencia derivadas (OWNER o module:read)',
        description:
          'Devuelve la proyección almacenada (última declaración aceptada), la frescura calculada ' +
          'al leer (nunca persistida) y el contexto de validez evaluado ahora, por separado. Solo una ' +
          'observación MEASURED vigente confirma el estado físico.',
        responses: {
          '200': { description: 'Estado reportado, frescura y validez' },
          '403': { description: 'Sin OWNER ni module:read' },
          '404': { description: 'Módulo o vehículo no visible' },
          '503': { description: 'Vehicle o base de datos no disponibles' },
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
