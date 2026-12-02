import { z } from 'zod';
import {
  AUTOMATION_RULE_SPEC_MAX_BYTES,
  CAPABILITY_KEY_PATTERN,
  MODULE_CONFIGURATION_MAX_BYTES,
  RULE_KIND_PATTERN,
  VEHICLE_MODULE_KINDS,
  type VehicleModuleKind,
} from '../models/automation-constants.js';
import { AutomationServiceError } from '../services/automation-errors.js';
import { CanonicalJsonError, canonicalJson, domainHash, isPlainObject } from './canonical-json.js';

export const MODULE_CONFIGURATION_HASH_DOMAIN = 'pichu-module-configuration-v1';
export const AUTOMATION_RULE_HASH_DOMAIN = 'pichu-automation-rule-v1';

export type ConfigurationSchemaEntry =
  | {
      readonly kind: VehicleModuleKind;
      readonly capabilityKey?: never;
      readonly schemaVersion: number;
      readonly parameters: z.ZodType;
    }
  | {
      readonly kind?: never;
      readonly capabilityKey: string;
      readonly schemaVersion: number;
      readonly parameters: z.ZodType;
    };

export interface RuleDefinitionEntry {
  readonly kind: string;
  readonly schemaVersion: number;
  readonly spec: z.ZodType;
  readonly executionSupported: boolean;
}

export interface ConfigurationCatalog {
  readonly size: number;
  find(
    identity: { kind: VehicleModuleKind; capabilityKey: string },
    schemaVersion: number,
  ): ConfigurationSchemaEntry | undefined;
}

export interface RuleCatalog {
  readonly size: number;
  find(kind: string, schemaVersion: number): RuleDefinitionEntry | undefined;
}

const configurationCatalogs = new WeakSet<object>();
const ruleCatalogs = new WeakSet<object>();

function assertSchemaVersion(value: number): void {
  if (!Number.isSafeInteger(value) || value < 1) {
    throw new TypeError('Catalog schemaVersion must be a positive safe integer');
  }
}

function assertCatalogAllowedInEnvironment(
  kind: 'configuration' | 'rule',
  size: number,
  productionApproved: boolean,
): void {
  if (size > 0 && process.env.NODE_ENV === 'production' && !productionApproved) {
    throw new Error(`Non-empty automation ${kind} catalogs are not approved for production`);
  }
}

function buildConfigurationCatalog(
  entries: readonly ConfigurationSchemaEntry[],
  productionApproved: boolean,
): ConfigurationCatalog {
  assertCatalogAllowedInEnvironment('configuration', entries.length, productionApproved);
  const byKey = new Map<string, ConfigurationSchemaEntry>();
  for (const entry of entries) {
    const hasKind = entry.kind !== undefined;
    const hasCapabilityKey = entry.capabilityKey !== undefined;
    if (hasKind === hasCapabilityKey) {
      throw new TypeError('Catalog entry must select exactly one of kind or capabilityKey');
    }
    if (hasKind && !(VEHICLE_MODULE_KINDS as readonly string[]).includes(entry.kind as string)) {
      throw new TypeError('Catalog module kind is invalid');
    }
    if (hasCapabilityKey && !CAPABILITY_KEY_PATTERN.test(entry.capabilityKey as string)) {
      throw new TypeError('Catalog capabilityKey is invalid');
    }
    assertSchemaVersion(entry.schemaVersion);
    const key = hasKind
      ? `kind:${entry.kind}@${entry.schemaVersion}`
      : `capability:${entry.capabilityKey}@${entry.schemaVersion}`;
    if (byKey.has(key)) throw new TypeError('Duplicate configuration schema in catalog');
    byKey.set(key, Object.freeze({ ...entry }));
  }
  const catalog: ConfigurationCatalog = Object.freeze({
    size: byKey.size,
    find: (identity: { kind: VehicleModuleKind; capabilityKey: string }, schemaVersion: number) =>
      byKey.get(`capability:${identity.capabilityKey}@${schemaVersion}`) ??
      byKey.get(`kind:${identity.kind}@${schemaVersion}`),
  });
  configurationCatalogs.add(catalog);
  return catalog;
}

export function createConfigurationCatalog(
  entries: readonly ConfigurationSchemaEntry[],
): ConfigurationCatalog {
  return buildConfigurationCatalog(entries, false);
}

export function createRuleCatalog(
  entries: readonly RuleDefinitionEntry[],
  productionApproved = false,
): RuleCatalog {
  assertCatalogAllowedInEnvironment('rule', entries.length, productionApproved);
  const byKey = new Map<string, RuleDefinitionEntry>();
  for (const entry of entries) {
    if (!RULE_KIND_PATTERN.test(entry.kind)) throw new TypeError('Catalog rule kind is invalid');
    assertSchemaVersion(entry.schemaVersion);
    const key = `${entry.kind}@${entry.schemaVersion}`;
    if (byKey.has(key)) throw new TypeError('Duplicate rule definition in catalog');
    byKey.set(key, Object.freeze({ ...entry }));
  }
  const catalog: RuleCatalog = Object.freeze({
    size: byKey.size,
    find: (kind: string, schemaVersion: number) => byKey.get(`${kind}@${schemaVersion}`),
  });
  ruleCatalogs.add(catalog);
  return catalog;
}

export function isConfigurationCatalog(value: unknown): value is ConfigurationCatalog {
  return typeof value === 'object' && value !== null && configurationCatalogs.has(value);
}

export function isRuleCatalog(value: unknown): value is RuleCatalog {
  return typeof value === 'object' && value !== null && ruleCatalogs.has(value);
}

export const PRODUCTION_CONFIGURATION_CATALOG = buildConfigurationCatalog(
  [
    {
      kind: 'SUNROOF',
      schemaVersion: 1,
      parameters: z.strictObject({}),
    },
  ],
  true,
);
const IANA_TIME_ZONES = new Set(Intl.supportedValuesOf('timeZone'));

export const PRODUCTION_RULE_CATALOG = createRuleCatalog(
  [
    {
      kind: 'SUNROOF_SCHEDULED_ACTION',
      schemaVersion: 1,
      executionSupported: false,
      spec: z.strictObject({
        trigger: z.strictObject({
          kind: z.literal('DAILY_TIME'),
          localTime: z.string().regex(/^([01]\d|2[0-3]):[0-5]\d$/),
          // Exact membership intentionally rejects aliases instead of silently canonicalizing them.
          timeZone: z.string().refine((value) => IANA_TIME_ZONES.has(value)),
        }),
        action: z.strictObject({
          kind: z.literal('MODULE_ACTION'),
          action: z.literal('CLOSE'),
        }),
      }),
    },
  ],
  true,
);

/**
 * Defense in depth only: closed catalog schemas are the primary control. Firmware-owned physical
 * safety limits (motor current, travel time, obstruction/pinch detection, watchdogs, relay timing)
 * are never configurable from the application.
 */
const SAFETY_CRITICAL_KEY_TOKENS = [
  'current',
  'torque',
  'force',
  'stall',
  'pinch',
  'obstruction',
  'overcurrent',
  'limit',
  'timeout',
  'watchdog',
  'interlock',
  'relay',
  'duty',
  'pwm',
  'safety',
  'failsafe',
  'runtime',
  'travel',
  'endstop',
  'voltage',
] as const;

export function findSafetyCriticalKey(value: unknown): string | undefined {
  if (Array.isArray(value)) {
    for (const item of value) {
      const found = findSafetyCriticalKey(item);
      if (found) return found;
    }
    return undefined;
  }
  if (!isPlainObject(value)) return undefined;
  for (const [key, nested] of Object.entries(value)) {
    const normalized = key.toLowerCase().replace(/[^a-z0-9]/g, '');
    if (SAFETY_CRITICAL_KEY_TOKENS.some((token) => normalized.includes(token))) return key;
    const found = findSafetyCriticalKey(nested);
    if (found) return found;
  }
  return undefined;
}

export function moduleConfigurationHash(
  capabilityKey: string,
  schemaVersion: number,
  parameters: unknown,
): string {
  return domainHash(MODULE_CONFIGURATION_HASH_DOMAIN, [
    capabilityKey,
    schemaVersion,
    canonicalJson(parameters),
  ]);
}

export function automationRuleHash(kind: string, schemaVersion: number, spec: unknown): string {
  return domainHash(AUTOMATION_RULE_HASH_DOMAIN, [kind, schemaVersion, canonicalJson(spec)]);
}

function canonicalOrNull(value: unknown): string | null {
  try {
    return canonicalJson(value);
  } catch (error) {
    if (error instanceof CanonicalJsonError) return null;
    throw error;
  }
}

/** Validates against a closed schema; schemas that strip or transform input are rejected. */
export function validateModuleConfiguration(
  catalog: ConfigurationCatalog,
  input: {
    kind: VehicleModuleKind;
    capabilityKey: string;
    schemaVersion: number;
    parameters: unknown;
  },
): { parametersHash: string } {
  const invalid = (message: string) => new AutomationServiceError('INVALID_CONFIGURATION', message);
  if (!isPlainObject(input.parameters)) throw invalid('Configuration parameters must be an object');
  const canonical = canonicalOrNull(input.parameters);
  if (canonical === null) throw invalid('Configuration parameters are not canonical JSON');
  if (Buffer.byteLength(canonical, 'utf8') > MODULE_CONFIGURATION_MAX_BYTES) {
    throw invalid('Configuration parameters exceed the maximum size');
  }
  if (findSafetyCriticalKey(input.parameters) !== undefined) {
    throw invalid('Physical safety limits are not configurable');
  }
  const entry = catalog.find(
    { kind: input.kind, capabilityKey: input.capabilityKey },
    input.schemaVersion,
  );
  if (!entry) {
    throw new AutomationServiceError(
      'UNSUPPORTED_CONFIGURATION_SCHEMA',
      'No approved configuration schema for this capability',
    );
  }
  const parsed = entry.parameters.safeParse(input.parameters);
  if (!parsed.success || canonicalOrNull(parsed.data) !== canonical) {
    throw invalid('Configuration parameters do not match the approved schema');
  }
  return {
    parametersHash: moduleConfigurationHash(
      input.capabilityKey,
      input.schemaVersion,
      input.parameters,
    ),
  };
}

export function validateRuleDefinition(
  catalog: RuleCatalog,
  input: { kind: string; schemaVersion: number; spec: unknown },
): { definitionHash: string } {
  const invalid = (message: string) =>
    new AutomationServiceError('INVALID_RULE_DEFINITION', message);
  if (!isPlainObject(input.spec)) throw invalid('Rule spec must be an object');
  const canonical = canonicalOrNull(input.spec);
  if (canonical === null) throw invalid('Rule spec is not canonical JSON');
  if (Buffer.byteLength(canonical, 'utf8') > AUTOMATION_RULE_SPEC_MAX_BYTES) {
    throw invalid('Rule spec exceeds the maximum size');
  }
  const entry = catalog.find(input.kind, input.schemaVersion);
  if (!entry) {
    throw new AutomationServiceError(
      'UNSUPPORTED_RULE_DEFINITION',
      'No approved rule definition for this kind and version',
    );
  }
  const parsed = entry.spec.safeParse(input.spec);
  if (!parsed.success || canonicalOrNull(parsed.data) !== canonical) {
    throw invalid('Rule spec does not match the approved definition');
  }
  return { definitionHash: automationRuleHash(input.kind, input.schemaVersion, input.spec) };
}
