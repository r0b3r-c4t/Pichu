import { canonicalJson } from './canonical-json.js';

/**
 * Position of a report in a module's order. Reports are ordered by `(bootCounter, sequence)`
 * only: never by `observedAt`, `receivedAt` or any clock, and `bootId` is an opaque identifier
 * compared for equality alone (it can never break or decide an ordering).
 */
export interface ReportPosition {
  bootId: string;
  bootCounter: number;
  sequence: number;
}

/** Numeric order of two positions on `(bootCounter, sequence)`; `bootId` plays no part. */
export function compareReportOrder(
  left: Pick<ReportPosition, 'bootCounter' | 'sequence'>,
  right: Pick<ReportPosition, 'bootCounter' | 'sequence'>,
): -1 | 0 | 1 {
  if (left.bootCounter !== right.bootCounter) return left.bootCounter < right.bootCounter ? -1 : 1;
  if (left.sequence !== right.sequence) return left.sequence < right.sequence ? -1 : 1;
  return 0;
}

/** Highest of the known positions, or `null` when the module has none. */
export function highestReportPosition(
  positions: readonly (ReportPosition | null)[],
): ReportPosition | null {
  let highest: ReportPosition | null = null;
  for (const position of positions) {
    if (position && (highest === null || compareReportOrder(position, highest) > 0)) {
      highest = position;
    }
  }
  return highest;
}

export type ReportOrderVerdict = 'NEWER' | 'STALE' | 'BOOT_CONFLICT' | 'SEQUENCE_CONFLICT';

/** A boot of a device: `bootCounter` and `bootId` always name the same boot, one-to-one. */
export interface BootIdentity {
  bootId: string;
  bootCounter: number;
}

/**
 * What is already durably known when a report is ordered.
 *
 * - `deviceHighestBoot`: the highest boot recorded for the DEVICE, whatever module reported it
 *   (`null` when the device has never reported). Boot order is a device-wide fact.
 * - `moduleCursor`: the highest `ACCEPTED`/`NO_CHANGE` position of THIS module (`null` when the
 *   module has none). Sequence order is a per-module projection concern: the sequence counter is
 *   shared by the device, but each module may only compare against what it has itself applied.
 */
export interface ReportOrderContext {
  deviceHighestBoot: BootIdentity | null;
  moduleCursor: ReportPosition | null;
}

/**
 * Orders a report that is not an identical replay (replays are recognized by `reportId` before this
 * point) and whose boot binding and global position are not in conflict (the service checks both
 * device-wide before calling this):
 *
 * 1. device-wide: a lower `bootCounter` than the device's highest recorded boot is `STALE` in every
 *    module, however low the module's own cursor is; the same `bootCounter` under another `bootId`
 *    is `BOOT_CONFLICT` (a boot counter names one boot: two identifiers for it mean a cloned, reset
 *    or forged counter);
 * 2. per module: a higher `bootCounter` than the module's cursor is `NEWER`; within the module's
 *    boot, a lower `sequence` is `STALE`, the same `sequence` under another `reportId` is
 *    `SEQUENCE_CONFLICT` and a higher one is `NEWER`.
 *
 * A `sequence` lower than one observed in ANOTHER module is not stale by that alone: only the
 * module's own cursor (and the device's boot) decide.
 */
export function evaluateReportOrder(
  candidate: ReportPosition,
  context: ReportOrderContext,
): ReportOrderVerdict {
  const { deviceHighestBoot: boot, moduleCursor: cursor } = context;
  if (boot !== null) {
    if (candidate.bootCounter < boot.bootCounter) return 'STALE';
    if (candidate.bootCounter === boot.bootCounter && candidate.bootId !== boot.bootId) {
      return 'BOOT_CONFLICT';
    }
  }
  if (cursor === null) return 'NEWER';
  if (candidate.bootCounter < cursor.bootCounter) return 'STALE';
  if (candidate.bootCounter > cursor.bootCounter) return 'NEWER';
  if (candidate.bootId !== cursor.bootId) return 'BOOT_CONFLICT';
  if (candidate.sequence < cursor.sequence) return 'STALE';
  if (candidate.sequence === cursor.sequence) return 'SEQUENCE_CONFLICT';
  return 'NEWER';
}

/**
 * Checks a candidate boot against the bindings the device already has: the `bootCounter` may only
 * be bound to the `bootId` it was first recorded with, and the `bootId` only to its `bootCounter`.
 * Returns `true` when the candidate contradicts a binding (`BOOT_CONFLICT`).
 */
export function contradictsBootBinding(
  candidate: BootIdentity,
  bindings: { byCounter: BootIdentity | null; byId: BootIdentity | null },
): boolean {
  return (
    (bindings.byCounter !== null && bindings.byCounter.bootId !== candidate.bootId) ||
    (bindings.byId !== null && bindings.byId.bootCounter !== candidate.bootCounter)
  );
}

/** What a report says about the module, without the facts that only identify or locate it. */
export interface ObservationFacts {
  deviceId: string;
  schemaKind: string;
  schemaVersion: number;
  quality: string;
  observationSource: string;
  observationTimeTrust: string;
  observedAt: Date | null;
  value: unknown;
  commandId: string | null;
  appliedConfigurationVersion: number | null;
  credentialId: string;
  credentialFingerprint: string;
}

/**
 * A newer report is `NO_CHANGE` exactly when it re-declares the stored observation, including the
 * observation instant, the command it answers, the configuration it claims and the credential that
 * signed it. Anything else, even only a newer `observedAt`, must replace the projection.
 */
export function isSameObservation(stored: ObservationFacts, candidate: ObservationFacts): boolean {
  return (
    stored.deviceId === candidate.deviceId &&
    stored.schemaKind === candidate.schemaKind &&
    stored.schemaVersion === candidate.schemaVersion &&
    stored.quality === candidate.quality &&
    stored.observationSource === candidate.observationSource &&
    stored.observationTimeTrust === candidate.observationTimeTrust &&
    (stored.observedAt?.getTime() ?? null) === (candidate.observedAt?.getTime() ?? null) &&
    stored.commandId === candidate.commandId &&
    stored.appliedConfigurationVersion === candidate.appliedConfigurationVersion &&
    stored.credentialId === candidate.credentialId &&
    stored.credentialFingerprint === candidate.credentialFingerprint &&
    canonicalJson(stored.value) === canonicalJson(candidate.value)
  );
}
