import type { FastifyPluginAsync } from 'fastify';
import swagger from '@fastify/swagger';
import swaggerUi from '@fastify/swagger-ui';
import type { OpenAPIV3 } from 'openapi-types';

const document = {
  openapi: '3.0.3',
  info: { title: 'PICHU Device Service', version: '0.3.0' },
  paths: {
    '/health': { get: { summary: 'Estado del servicio' } },
    '/health/ready': { get: { summary: 'Disponibilidad (MongoDB, índices, migración, nonces)' } },
    '/internal/devices/register': {
      post: {
        summary: 'Registrar dispositivo PENDING y credencial Ed25519 (vehicle-service HMAC)',
      },
    },
    '/internal/devices/{deviceId}': {
      get: { summary: 'Consultar estado interno de dispositivo (vehicle-service HMAC)' },
      patch: { summary: 'Actualizar metadatos descriptivos de dispositivo (vehicle-service HMAC)' },
    },
    '/internal/vehicles/{vehicleId}/devices': {
      get: { summary: 'Listar lote keyset de dispositivos por vehículo (vehicle-service HMAC)' },
    },
    '/internal/devices/{deviceId}/challenge': {
      post: { summary: 'Emitir desafío de enrolamiento de un solo uso (vehicle-service HMAC)' },
    },
    '/internal/devices/{deviceId}/link': {
      post: {
        summary: 'Completar vinculación mediante firma Ed25519 canónica (vehicle-service HMAC)',
      },
    },
    '/internal/devices/{deviceId}/revoke': {
      post: { summary: 'Revocar dispositivo y sus credenciales activas (vehicle-service HMAC)' },
    },
    '/internal/devices/{deviceId}/credentials/{credentialId}/revoke': {
      post: {
        summary:
          'Revocar credencial individual con recibo idempotente (vehicle-service HMAC + Idempotency-Key)',
      },
    },
    '/internal/devices/{deviceId}/credentials/rotate/challenge': {
      post: {
        summary:
          'Emitir desafío de rotación pichu-device-cred-rotate-v1 de un solo uso (vehicle-service HMAC)',
      },
    },
    '/internal/devices/{deviceId}/credentials/rotate': {
      post: {
        summary:
          'Confirmar rotación de credencial con doble firma Ed25519 y recibo idempotente (vehicle-service HMAC + Idempotency-Key)',
      },
    },
    '/internal/devices/{deviceId}/compromise': {
      post: {
        summary:
          'Declarar dispositivo COMPROMISED con recibo idempotente (vehicle-service HMAC + Idempotency-Key)',
      },
    },
    '/internal/devices/{deviceId}/revocations': {
      get: {
        summary:
          'Consultar historial keyset (revokedAt DESC, _id DESC) de revocaciones del dispositivo (vehicle-service HMAC)',
      },
    },
    '/internal/devices/{deviceId}/capabilities/challenge': {
      post: {
        summary:
          'Emitir desafío pichu-device-capabilities-v1 con manifestSequence asignado por el servidor (vehicle-service HMAC)',
      },
    },
    '/internal/devices/{deviceId}/capabilities': {
      post: {
        summary:
          'Confirmar manifiesto de capacidades firmado con Ed25519 y recibo idempotente (vehicle-service HMAC + Idempotency-Key)',
      },
    },
    '/internal/vehicles/{vehicleId}/devices/{deviceId}/capabilities': {
      get: {
        summary:
          'Consultar evidencia viva de capacidades acotada al vehículo (vehicle-service o automation-service HMAC, solo lectura)',
      },
    },
    '/internal/vehicles/{vehicleId}/devices/capabilities-batch': {
      post: {
        summary:
          'Consultar evidencia de capacidades de hasta 50 dispositivos del vehículo sin N+1 (automation-service HMAC, solo lectura)',
      },
    },
    '/internal/vehicles/{vehicleId}/devices/{deviceId}/state-reports/verify': {
      post: {
        summary:
          'Verificar un reporte de estado pichu-device-state-report-v1 firmado con Ed25519 (automation-service HMAC, solo lectura, resultado puntual sin TOCTOU garantizado)',
      },
    },
  },
};

const requestExamples: Array<{ path: string; method: 'post' | 'patch'; example: unknown }> = [
  {
    path: '/internal/devices/register',
    method: 'post',
    example: {
      identifier: 'esp32-mazda-3',
      publicKey:
        '-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA45MvtrOX7j8UVh74F4GxZAyeEGjeMtA4e/FfWGi+z6Y=\n-----END PUBLIC KEY-----',
      metadata: {
        name: 'Sunroof Controller',
        manufacturer: 'Espressif',
        hardwareModel: 'ESP32-S3',
      },
      vehicleId: '507f1f77bcf86cd799439011',
      userId: '507f1f77bcf86cd799439012',
      membershipId: '507f1f77bcf86cd799439013',
    },
  },
  {
    path: '/internal/devices/{deviceId}',
    method: 'patch',
    example: {
      vehicleId: '507f1f77bcf86cd799439011',
      userId: '507f1f77bcf86cd799439012',
      metadata: { firmwareVersion: '1.2.0', serialNumber: null },
    },
  },
  {
    path: '/internal/devices/{deviceId}/challenge',
    method: 'post',
    example: {
      vehicleId: '507f1f77bcf86cd799439011',
      userId: '507f1f77bcf86cd799439012',
      membershipId: '507f1f77bcf86cd799439013',
    },
  },
  {
    path: '/internal/devices/{deviceId}/link',
    method: 'post',
    example: {
      vehicleId: '507f1f77bcf86cd799439011',
      userId: '507f1f77bcf86cd799439012',
      membershipId: '507f1f77bcf86cd799439013',
      challengeId: '507f1f77bcf86cd799439014',
      challenge: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
      signature:
        'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
    },
  },
  {
    path: '/internal/devices/{deviceId}/revoke',
    method: 'post',
    example: {
      vehicleId: '507f1f77bcf86cd799439011',
      userId: '507f1f77bcf86cd799439012',
      reason: 'ADMINISTRATIVE',
    },
  },
  {
    path: '/internal/devices/{deviceId}/credentials/{credentialId}/revoke',
    method: 'post',
    example: {
      vehicleId: '507f1f77bcf86cd799439011',
      userId: '507f1f77bcf86cd799439012',
      membershipId: '507f1f77bcf86cd799439013',
      reason: 'SECURITY_COMPROMISE',
    },
  },
  {
    path: '/internal/devices/{deviceId}/credentials/rotate/challenge',
    method: 'post',
    example: {
      vehicleId: '507f1f77bcf86cd799439011',
      userId: '507f1f77bcf86cd799439012',
      membershipId: '507f1f77bcf86cd799439013',
      expectedPreviousCredentialId: '507f1f77bcf86cd799439017',
      newPublicKey:
        '-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA45MvtrOX7j8UVh74F4GxZAyeEGjeMtA4e/FfWGi+z6Y=\n-----END PUBLIC KEY-----',
    },
  },
  {
    path: '/internal/devices/{deviceId}/credentials/rotate',
    method: 'post',
    example: {
      vehicleId: '507f1f77bcf86cd799439011',
      userId: '507f1f77bcf86cd799439012',
      membershipId: '507f1f77bcf86cd799439013',
      challengeId: '507f1f77bcf86cd799439018',
      challenge: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
      newPublicKey:
        '-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA45MvtrOX7j8UVh74F4GxZAyeEGjeMtA4e/FfWGi+z6Y=\n-----END PUBLIC KEY-----',
      previousSignature:
        'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
      newSignature:
        'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
    },
  },
  {
    path: '/internal/devices/{deviceId}/compromise',
    method: 'post',
    example: {
      vehicleId: '507f1f77bcf86cd799439011',
      userId: '507f1f77bcf86cd799439012',
      membershipId: '507f1f77bcf86cd799439013',
    },
  },
  {
    path: '/internal/devices/{deviceId}/capabilities/challenge',
    method: 'post',
    example: {
      vehicleId: '507f1f77bcf86cd799439011',
      userId: '507f1f77bcf86cd799439012',
      membershipId: '507f1f77bcf86cd799439013',
      expectedCredentialId: '507f1f77bcf86cd799439017',
    },
  },
  {
    path: '/internal/devices/{deviceId}/capabilities',
    method: 'post',
    example: {
      vehicleId: '507f1f77bcf86cd799439011',
      userId: '507f1f77bcf86cd799439012',
      membershipId: '507f1f77bcf86cd799439013',
      challengeId: '507f1f77bcf86cd799439031',
      challenge: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
      manifest: {
        manifestSequence: 1,
        protocolVersion: 1,
        firmwareVersion: '1.0.0',
        capabilities: [
          {
            capabilityKey: 'sunroof.main',
            kind: 'SUNROOF',
            capabilityVersion: 1,
            supportedConfigSchemaVersions: [1],
            supportedActions: ['CLOSE', 'OPEN', 'STOP'],
          },
        ],
      },
      signature:
        'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
    },
  },
  {
    path: '/internal/vehicles/{vehicleId}/devices/capabilities-batch',
    method: 'post',
    example: { deviceIds: ['507f1f77bcf86cd799439015', '507f1f77bcf86cd799439016'] },
  },
  {
    path: '/internal/vehicles/{vehicleId}/devices/{deviceId}/state-reports/verify',
    method: 'post',
    example: {
      envelope: {
        deviceId: '507f1f77bcf86cd799439015',
        vehicleId: '507f1f77bcf86cd799439011',
        moduleId: '507f1f77bcf86cd799439021',
        credentialId: '507f1f77bcf86cd799439017',
        credentialFingerprint: `sha256:${'0'.repeat(64)}`,
        reportId: 'report-0001',
        bootId: 'boot-0001',
        bootCounter: 1,
        sequence: 0,
        schemaKind: 'SUNROOF_POSITION',
        schemaVersion: 1,
        quality: 'UNKNOWN',
        observationSource: 'NONE',
        observationTimeTrust: 'UNAVAILABLE',
        observedAt: null,
        appliedConfigurationVersion: null,
        commandId: null,
        value: null,
        signature:
          'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
      },
      expectedCapability: { capabilityKey: 'sunroof.main', kind: 'SUNROOF' },
    },
  },
];

const paths = document.paths as unknown as Record<string, Record<string, Record<string, unknown>>>;
const deviceTags = [
  { name: 'Health', description: 'Estado del servicio' },
  {
    name: 'Internal device operations',
    description:
      'Operaciones internas para vehicle-service autenticado por HMAC v2; automation-service ' +
      'solo puede leer evidencia de capacidades y verificar reportes de estado firmados',
  },
];
(document as unknown as { tags: typeof deviceTags }).tags = deviceTags;
for (const [path, operations] of Object.entries(paths)) {
  const tag = path.startsWith('/health') ? 'Health' : 'Internal device operations';
  for (const operation of Object.values(operations)) operation.tags = [tag];
}
for (const operations of Object.values(paths))
  for (const operation of Object.values(operations))
    operation.responses = { '200': { description: 'Respuesta del servicio' } };
for (const [path, operations] of Object.entries(paths)) {
  const names = [...path.matchAll(/\{([^}]+)\}/g)].map((match) => match[1]);
  for (const operation of Object.values(operations)) {
    operation.parameters = names.map((name) => ({
      name,
      in: 'path',
      required: true,
      schema: { type: 'string' },
    }));
  }
}
for (const { path, method, example } of requestExamples) {
  const operation = paths[path]?.[method];
  if (operation)
    operation.requestBody = {
      required: true,
      content: {
        'application/json': { schema: { type: 'object', additionalProperties: true }, example },
      },
    };
}

for (const [path, operations] of Object.entries(paths)) {
  if (!path.startsWith('/internal/')) continue;
  for (const operation of Object.values(operations)) {
    operation.responses = {
      ...(operation.responses as Record<string, unknown>),
      '400': { description: 'Solicitud, Idempotency-Key o prueba criptográfica inválida' },
      '401': { description: 'Autenticación interna HMAC v2 requerida o llamador no autorizado' },
      '403': { description: 'Contexto de enrolamiento o llamador no autorizado' },
      '404': { description: 'Dispositivo o credencial no encontrada' },
      '409': { description: 'Conflicto de estado, desafío, credencial, unicidad o idempotencia' },
      '503': { description: 'Base de datos o dependencia interna no disponible' },
    };
  }
}
const registerOperation = paths['/internal/devices/register']?.post;
if (registerOperation) {
  registerOperation.responses = {
    ...(registerOperation.responses as Record<string, unknown>),
    '201': { description: 'Dispositivo PENDING y credencial ACTIVE creados atómicamente' },
  };
}
const challengeOperation = paths['/internal/devices/{deviceId}/challenge']?.post;
if (challengeOperation) {
  challengeOperation.responses = {
    ...(challengeOperation.responses as Record<string, unknown>),
    '201': { description: 'Desafío de enrolamiento emitido' },
  };
}
const rotateChallengeOperation =
  paths['/internal/devices/{deviceId}/credentials/rotate/challenge']?.post;
if (rotateChallengeOperation) {
  rotateChallengeOperation.responses = {
    ...(rotateChallengeOperation.responses as Record<string, unknown>),
    '201': { description: 'Desafío de rotación de credencial emitido' },
  };
}
const capabilityChallengeOperation =
  paths['/internal/devices/{deviceId}/capabilities/challenge']?.post;
if (capabilityChallengeOperation) {
  capabilityChallengeOperation.responses = {
    ...(capabilityChallengeOperation.responses as Record<string, unknown>),
    '201': { description: 'Desafío de atestación de capacidades emitido' },
  };
}

export const docsRoutes: FastifyPluginAsync = async (fastify) => {
  await fastify.register(swagger, {
    mode: 'static',
    specification: { document: document as unknown as OpenAPIV3.Document },
  });
  await fastify.register(swaggerUi, {
    routePrefix: '/docs',
    uiConfig: { docExpansion: 'list', deepLinking: true, tryItOutEnabled: true },
  });
};
