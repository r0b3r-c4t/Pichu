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

export interface ModuleLifecycleSnapshot {
  status: VehicleModuleStatus;
  capabilityVerification: CapabilityEvidence;
  desiredConfigurationVersion: number | null;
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

export function assertModuleEnablementAllowed(module: ModuleLifecycleSnapshot, now: Date): void {
  assertVehicleModuleTransition(module.status, 'ENABLED');
  if (!isCapabilityEvidenceCurrent(module.capabilityVerification, now)) {
    throw new AutomationServiceError(
      'CAPABILITY_NOT_VERIFIED',
      'Enabling a module requires current verified capability evidence',
    );
  }
  if (
    !Number.isSafeInteger(module.desiredConfigurationVersion) ||
    (module.desiredConfigurationVersion ?? 0) < 1
  ) {
    throw new AutomationServiceError(
      'CONFIGURATION_REQUIRED',
      'Enabling a module requires a desired configuration',
    );
  }
}

export function assertModuleDisableAllowed(module: { status: VehicleModuleStatus }): void {
  assertVehicleModuleTransition(module.status, 'DISABLED');
}

export function assertModuleRetireAllowed(module: { status: VehicleModuleStatus }): void {
  assertVehicleModuleTransition(module.status, 'RETIRED');
}

export type EffectiveAvailabilityStatus =
  | 'AVAILABLE'
  | 'ADMINISTRATIVELY_DISABLED'
  | 'RETIRED'
  | 'CAPABILITY_UNVERIFIED'
  | 'CAPABILITY_EXPIRED'
  | 'CAPABILITY_INVALIDATED'
  | 'CAPABILITY_WITHDRAWN'
  | 'DEVICE_NOT_OPERATIONAL'
  | 'CREDENTIAL_UNUSABLE'
  | 'CONFIGURATION_MISSING'
  | 'CONFIGURATION_INCOMPATIBLE'
  | 'PROTOCOL_INCOMPATIBLE'
  | 'UPSTREAM_UNAVAILABLE';

export interface LiveAvailabilityEvidence {
  kind: 'LIVE_EVIDENCE';
  capabilityStatus: 'VERIFIED' | 'UNVERIFIED' | 'INVALIDATED' | 'WITHDRAWN';
  capabilityExpired: boolean;
  deviceOperational: boolean;
  credentialUsable: boolean;
  configurationCompatible: boolean;
  protocolCompatible: boolean;
}

export interface AvailabilityUpstreamFailure {
  kind: 'UPSTREAM_FAILURE';
  reason?: string;
}

export interface EffectiveAvailability {
  status: EffectiveAvailabilityStatus;
  reason: string | null;
}

const unavailable = (
  status: Exclude<EffectiveAvailabilityStatus, 'AVAILABLE'>,
  reason: string,
): EffectiveAvailability => ({ status, reason });

/**
 * AVAILABLE means administrative eligibility plus current technical compatibility. It does not
 * assert connectivity, physical execution, applied configuration or command authorization.
 *
 * Precedence is: RETIRED, ADMINISTRATIVELY_DISABLED, CAPABILITY_UNVERIFIED (DRAFT),
 * CONFIGURATION_MISSING, UPSTREAM_UNAVAILABLE, live capability status/expiry, device state,
 * credential state, configuration compatibility and protocol compatibility. Persisted historical
 * verification is display/audit data only and is never treated as current technical evidence.
 */
export function evaluateEffectiveAvailability(
  module: ModuleLifecycleSnapshot,
  evidence: LiveAvailabilityEvidence | AvailabilityUpstreamFailure,
  now: Date,
): EffectiveAvailability {
  if (Number.isNaN(now.getTime())) throw new TypeError('Availability evaluation time is invalid');
  if (module.status === 'RETIRED') return unavailable('RETIRED', 'Module is retired');
  if (module.status === 'DISABLED') {
    return unavailable('ADMINISTRATIVELY_DISABLED', 'Module is administratively disabled');
  }
  if (module.status !== 'ENABLED') {
    return unavailable('CAPABILITY_UNVERIFIED', 'Module capability is not verified');
  }
  if (
    !Number.isSafeInteger(module.desiredConfigurationVersion) ||
    (module.desiredConfigurationVersion ?? 0) < 1
  ) {
    return unavailable('CONFIGURATION_MISSING', 'Module has no desired configuration');
  }
  if (evidence.kind === 'UPSTREAM_FAILURE') {
    return unavailable(
      'UPSTREAM_UNAVAILABLE',
      evidence.reason?.trim() || 'Live module evidence is unavailable',
    );
  }
  if (evidence.capabilityStatus === 'UNVERIFIED') {
    return unavailable('CAPABILITY_UNVERIFIED', 'Live capability evidence is unverified');
  }
  if (evidence.capabilityStatus === 'INVALIDATED') {
    return unavailable('CAPABILITY_INVALIDATED', 'Live capability evidence was invalidated');
  }
  if (evidence.capabilityStatus === 'WITHDRAWN') {
    return unavailable('CAPABILITY_WITHDRAWN', 'Required capability actions were withdrawn');
  }
  if (evidence.capabilityExpired) {
    return unavailable('CAPABILITY_EXPIRED', 'Live capability evidence has expired');
  }
  if (!evidence.deviceOperational) {
    return unavailable('DEVICE_NOT_OPERATIONAL', 'Device is not operational');
  }
  if (!evidence.credentialUsable) {
    return unavailable('CREDENTIAL_UNUSABLE', 'Device credential is unusable');
  }
  if (!evidence.configurationCompatible) {
    return unavailable(
      'CONFIGURATION_INCOMPATIBLE',
      'Desired configuration is incompatible with the device',
    );
  }
  if (!evidence.protocolCompatible) {
    return unavailable('PROTOCOL_INCOMPATIBLE', 'Device protocol is incompatible');
  }
  return { status: 'AVAILABLE', reason: null };
}
