import { z } from 'zod';
import { createConfigurationCatalog, createRuleCatalog } from '../../src/domain/catalogs.js';

/** Test-only catalogs. They live outside `src/`, so they are never compiled into the service. */
export const TEST_CAPABILITY_KEY = 'sunroof.main';

export const TEST_CONFIGURATION_CATALOG = createConfigurationCatalog([
  {
    capabilityKey: TEST_CAPABILITY_KEY,
    schemaVersion: 1,
    parameters: z.strictObject({
      ventPositionPercent: z.number().int().min(0).max(100),
      closeOnRain: z.boolean(),
    }),
  },
  {
    capabilityKey: TEST_CAPABILITY_KEY,
    schemaVersion: 2,
    parameters: z.strictObject({ notes: z.string().max(8192) }),
  },
]);

export const TEST_RULE_CATALOG = createRuleCatalog([
  {
    kind: 'NOTIFY_ON_STATE',
    schemaVersion: 1,
    executionSupported: true,
    spec: z.strictObject({
      state: z.enum(['OPEN', 'CLOSED']),
      channel: z.enum(['PUSH']),
      testCase: z.string().optional(),
    }),
  },
]);

export const VALID_PARAMETERS = { ventPositionPercent: 20, closeOnRain: true };
export const VALID_RULE_DEFINITION = {
  kind: 'NOTIFY_ON_STATE',
  schemaVersion: 1,
  spec: { state: 'OPEN', channel: 'PUSH' },
};
