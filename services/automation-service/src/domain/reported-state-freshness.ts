import type { ObservationTimeTrust, ReportedStateQuality } from '../models/automation-constants.js';

export interface FreshnessInput {
  quality: ReportedStateQuality;
  observedAt: Date | null;
  observationTimeTrust: ObservationTimeTrust;
  receivedAt: Date;
}

export interface FreshnessPolicy {
  /** Maximum age of a trusted observation for it to describe the current physical state. */
  maxObservationAgeMs: number;
  /** Tolerated device-clock lead over the server clock before an observation time is rejected. */
  maxClockSkewMs: number;
}

export interface ReportedStateFreshness {
  /** Age of the report at the server; says nothing about when the physical state was observed. */
  receptionAgeMs: number | null;
  /** Age of the observation, only when the device clock was trusted and the time is plausible. */
  observationAgeMs: number | null;
  observationTimeTrust: ObservationTimeTrust;
  /** Temporal freshness of the observation, independent of what was observed. */
  temporalFreshness: 'FRESH' | 'STALE' | 'UNKNOWN';
  quality: ReportedStateQuality;
  /** Only a fresh MEASURED observation confirms the physical state; ESTIMATED and UNKNOWN never do. */
  confirmsPhysicalState: boolean;
}

function isValidTime(value: unknown): value is Date {
  return value instanceof Date && Number.isFinite(value.getTime());
}

function assertNonNegativeFinite(value: number, label: string): void {
  if (!Number.isFinite(value) || value < 0) {
    throw new RangeError(`${label} must be a non-negative finite number`);
  }
}

/**
 * Derived at read time and never persisted. Temporal freshness is never inferred from
 * `receivedAt`: a report can be relayed late by the phone, so only a trusted, plausible observation
 * time can make it FRESH or STALE; anything else is UNKNOWN. Invalid stored times degrade to
 * UNKNOWN or null; an invalid `now` or policy is a programming error.
 */
export function assessReportedStateFreshness(
  state: FreshnessInput,
  now: Date,
  policy: FreshnessPolicy,
): ReportedStateFreshness {
  if (!isValidTime(now)) throw new RangeError('now must be a valid date');
  assertNonNegativeFinite(policy.maxObservationAgeMs, 'maxObservationAgeMs');
  assertNonNegativeFinite(policy.maxClockSkewMs, 'maxClockSkewMs');

  const nowMs = now.getTime();
  const receptionDelta = isValidTime(state.receivedAt) ? nowMs - state.receivedAt.getTime() : NaN;
  const receptionAgeMs = receptionDelta >= 0 ? receptionDelta : null;
  const unknown = {
    receptionAgeMs,
    observationAgeMs: null,
    observationTimeTrust: state.observationTimeTrust,
    temporalFreshness: 'UNKNOWN' as const,
    quality: state.quality,
    confirmsPhysicalState: false,
  };
  if (state.observationTimeTrust !== 'TRUSTED' || !isValidTime(state.observedAt)) return unknown;
  const observationDelta = nowMs - state.observedAt.getTime();
  if (observationDelta < -policy.maxClockSkewMs) return unknown;
  const observationAgeMs = Math.max(0, observationDelta);
  const temporalFreshness = observationAgeMs <= policy.maxObservationAgeMs ? 'FRESH' : 'STALE';
  return {
    ...unknown,
    observationAgeMs,
    temporalFreshness,
    confirmsPhysicalState: state.quality === 'MEASURED' && temporalFreshness === 'FRESH',
  };
}
