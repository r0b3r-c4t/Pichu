import { z } from 'zod';
import { canonicalDeviceStateReportValue } from '@pichu/contracts';
import {
  OBSERVATION_TIME_TRUST,
  REPORTED_STATE_QUALITIES,
  REPORTED_STATE_SCHEMA_KIND_PATTERN,
  VEHICLE_MODULE_KINDS,
  type ObservationTimeTrust,
  type ReportedStateQuality,
  type VehicleModuleKind,
} from '../models/automation-constants.js';
import { AutomationServiceError } from '../services/automation-errors.js';

/**
 * Closed catalog of the state schemas Automation accepts from devices. Device never interprets
 * `schemaKind`; the catalog decides which qualities, observation-time trust levels and value
 * shapes a module kind may report.
 */
export interface ReportedStateSchemaEntry {
  readonly moduleKind: VehicleModuleKind;
  readonly schemaKind: string;
  readonly schemaVersion: number;
  /** Qualities this schema accepts (`UNKNOWN` carries no value and is validated structurally). */
  readonly qualities: readonly ReportedStateQuality[];
  /** Observation-time trust levels this schema accepts. */
  readonly timeTrust: readonly ObservationTimeTrust[];
  /** Closed schema of the value of MEASURED and ESTIMATED reports. */
  readonly value: z.ZodType;
}

export interface ReportedStateCatalog {
  readonly size: number;
  find(
    moduleKind: VehicleModuleKind,
    schemaKind: string,
    schemaVersion: number,
  ): ReportedStateSchemaEntry | undefined;
}

const reportedStateCatalogs = new WeakSet<object>();

function isProduction(): boolean {
  return process.env.NODE_ENV === 'production';
}

function buildCatalog(
  entries: readonly ReportedStateSchemaEntry[],
  productionApproved: boolean,
): ReportedStateCatalog {
  if (entries.length > 0 && isProduction() && !productionApproved) {
    throw new Error('Non-empty reported state catalogs are not approved for production');
  }
  const byKey = new Map<string, ReportedStateSchemaEntry>();
  for (const entry of entries) {
    if (!(VEHICLE_MODULE_KINDS as readonly string[]).includes(entry.moduleKind)) {
      throw new TypeError('Reported state catalog module kind is invalid');
    }
    if (!REPORTED_STATE_SCHEMA_KIND_PATTERN.test(entry.schemaKind)) {
      throw new TypeError('Reported state catalog schemaKind is invalid');
    }
    if (!Number.isSafeInteger(entry.schemaVersion) || entry.schemaVersion < 1) {
      throw new TypeError('Reported state catalog schemaVersion must be a positive safe integer');
    }
    if (
      entry.qualities.length === 0 ||
      entry.qualities.some((quality) => !REPORTED_STATE_QUALITIES.includes(quality)) ||
      entry.timeTrust.length === 0 ||
      entry.timeTrust.some((trust) => !OBSERVATION_TIME_TRUST.includes(trust))
    ) {
      throw new TypeError('Reported state catalog policy is invalid');
    }
    // MEASURED observations and a TRUSTED device clock need a hardware-attested firmware that does
    // not exist yet: no catalog may admit them in production, whatever its approval flag says.
    if (
      isProduction() &&
      (entry.qualities.includes('MEASURED') || entry.timeTrust.includes('TRUSTED'))
    ) {
      throw new Error('MEASURED reports and TRUSTED observation time are blocked in production');
    }
    const key = `${entry.moduleKind}:${entry.schemaKind}@${entry.schemaVersion}`;
    if (byKey.has(key)) throw new TypeError('Duplicate reported state schema in catalog');
    byKey.set(
      key,
      Object.freeze({
        ...entry,
        qualities: Object.freeze([...entry.qualities]),
        timeTrust: Object.freeze([...entry.timeTrust]),
      }),
    );
  }
  const catalog: ReportedStateCatalog = Object.freeze({
    size: byKey.size,
    find: (moduleKind: VehicleModuleKind, schemaKind: string, schemaVersion: number) =>
      byKey.get(`${moduleKind}:${schemaKind}@${schemaVersion}`),
  });
  reportedStateCatalogs.add(catalog);
  return catalog;
}

/** Non-production catalogs only (tests): production rejects every non-approved non-empty catalog. */
export function createReportedStateCatalog(
  entries: readonly ReportedStateSchemaEntry[],
): ReportedStateCatalog {
  return buildCatalog(entries, false);
}

export function isReportedStateCatalog(value: unknown): value is ReportedStateCatalog {
  return typeof value === 'object' && value !== null && reportedStateCatalogs.has(value);
}

export const SUNROOF_STATE_SCHEMA_KIND = 'SUNROOF_STATE';
export const SUNROOF_MOTIONS = ['STOPPED', 'OPENING', 'CLOSING', 'FAULT'] as const;
export const SUNROOF_FAULT_CODES = [
  'NONE',
  'OBSTRUCTION_SUSPECTED',
  'MOTOR_TIMEOUT',
  'UNSPECIFIED',
] as const;

/**
 * `SUNROOF_STATE` v1 describes only what the firmware *infers* about movement and faults. The
 * physical position is deliberately never reported (`position` is always `UNKNOWN`): there is no
 * approved position sensor, so MEASURED reports and a TRUSTED device clock are not admitted.
 */
export const PRODUCTION_REPORTED_STATE_CATALOG = buildCatalog(
  [
    {
      moduleKind: 'SUNROOF',
      schemaKind: SUNROOF_STATE_SCHEMA_KIND,
      schemaVersion: 1,
      qualities: ['ESTIMATED', 'UNKNOWN'],
      timeTrust: ['UNTRUSTED', 'UNAVAILABLE'],
      value: z
        .strictObject({
          motion: z.enum(SUNROOF_MOTIONS),
          position: z.literal('UNKNOWN'),
          faultCode: z.enum(SUNROOF_FAULT_CODES),
        })
        // Coherence: a fault code exists exactly while the motion is FAULT (`UNSPECIFIED` is the
        // code for a fault whose cause the firmware does not know). `NONE` never accompanies FAULT
        // and a fault code never accompanies a healthy motion.
        .refine((state) => (state.motion === 'FAULT') === (state.faultCode !== 'NONE'), {
          message: 'faultCode must be NONE unless motion is FAULT, and never NONE when it is',
        }),
    },
  ],
  true,
);

export interface ReportedStateCandidate {
  moduleKind: VehicleModuleKind;
  schemaKind: string;
  schemaVersion: number;
  quality: ReportedStateQuality;
  observationTimeTrust: ObservationTimeTrust;
  value: unknown;
}

/**
 * Validates a (already structurally valid) report against the closed catalog. Unknown schemas and
 * blocked qualities or time-trust levels are `UNSUPPORTED_REPORTED_STATE`; a value that does not
 * match its closed schema, or that the schema would silently rewrite, is `INVALID_REPORTED_STATE`.
 */
export function validateReportedStateAgainstCatalog(
  catalog: ReportedStateCatalog,
  input: ReportedStateCandidate,
): void {
  const entry = catalog.find(input.moduleKind, input.schemaKind, input.schemaVersion);
  if (!entry) {
    throw new AutomationServiceError(
      'UNSUPPORTED_REPORTED_STATE',
      'No approved state schema for this module kind, schemaKind and schemaVersion',
    );
  }
  if (
    !entry.qualities.includes(input.quality) ||
    !entry.timeTrust.includes(input.observationTimeTrust) ||
    (isProduction() && (input.quality === 'MEASURED' || input.observationTimeTrust === 'TRUSTED'))
  ) {
    throw new AutomationServiceError(
      'UNSUPPORTED_REPORTED_STATE',
      'This report quality or observation time trust is not accepted for the state schema',
    );
  }
  if (input.quality === 'UNKNOWN') {
    if (input.value !== null) {
      throw new AutomationServiceError('INVALID_REPORTED_STATE', 'UNKNOWN reports carry no value');
    }
    return;
  }
  const invalid = () =>
    new AutomationServiceError(
      'INVALID_REPORTED_STATE',
      'Reported value does not match the approved state schema',
    );
  const parsed = entry.value.safeParse(input.value);
  if (!parsed.success) throw invalid();
  const canonical = canonicalDeviceStateReportValue(input.value);
  if (canonical === null || canonicalDeviceStateReportValue(parsed.data) !== canonical) {
    throw invalid();
  }
}
