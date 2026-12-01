import {
  CAPABILITY_EVIDENCE_SOURCES,
  type VehicleModuleStatus,
} from '../models/automation-constants.js';
import { AutomationServiceError } from '../services/automation-errors.js';

const ALLOWED_TRANSITIONS: Readonly<Record<VehicleModuleStatus, readonly VehicleModuleStatus[]>> = {
  DRAFT: ['ENABLED', 'RETIRED'],
  ENABLED: ['DISABLED', 'RETIRED'],
  DISABLED: ['ENABLED', 'RETIRED'],
  RETIRED: [],
};

export function assertVehicleModuleTransition(
  from: VehicleModuleStatus,
  to: VehicleModuleStatus,
): void {
  if (!ALLOWED_TRANSITIONS[from].includes(to)) {
    throw new AutomationServiceError(
      'INVALID_TRANSITION',
      `Module cannot move from ${from} to ${to}`,
    );
  }
}

export interface CapabilityEvidence {
  status: string;
  capabilityVersion: number | null;
  verifiedAt: Date | null;
  expiresAt: Date | null;
  source: string | null;
}

/**
 * Evidence is current only when VERIFIED by the authorized source, already in effect and not
 * expired. A reported firmware version alone is never evidence.
 */
export function isCapabilityEvidenceCurrent(evidence: CapabilityEvidence, now: Date): boolean {
  return (
    evidence.status === 'VERIFIED' &&
    evidence.capabilityVersion !== null &&
    (CAPABILITY_EVIDENCE_SOURCES as readonly (string | null)[]).includes(evidence.source) &&
    evidence.verifiedAt !== null &&
    evidence.verifiedAt.getTime() <= now.getTime() &&
    evidence.expiresAt !== null &&
    evidence.expiresAt.getTime() > now.getTime()
  );
}

/**
 * Gate for any future move to ENABLED. TKT-018 has no capability verification flow, so even
 * current evidence ends in MODULE_ENABLEMENT_UNAVAILABLE; the model guard rejects ENABLED writes
 * independently of this function.
 */
export function assertModuleEnablementAllowed(
  module: { status: VehicleModuleStatus; capabilityVerification: CapabilityEvidence },
  now: Date,
): never {
  assertVehicleModuleTransition(module.status, 'ENABLED');
  if (!isCapabilityEvidenceCurrent(module.capabilityVerification, now)) {
    throw new AutomationServiceError(
      'CAPABILITY_NOT_VERIFIED',
      'Enabling a module requires current verified capability evidence',
    );
  }
  throw new AutomationServiceError(
    'MODULE_ENABLEMENT_UNAVAILABLE',
    'Module enablement is not available in this release',
  );
}
