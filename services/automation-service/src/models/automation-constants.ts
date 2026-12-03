/** Module kinds approved for the initial catalog (D3). */
export const VEHICLE_MODULE_KINDS = ['SUNROOF'] as const;
export type VehicleModuleKind = (typeof VEHICLE_MODULE_KINDS)[number];

export const VEHICLE_MODULE_STATUSES = ['DRAFT', 'ENABLED', 'DISABLED', 'RETIRED'] as const;
export type VehicleModuleStatus = (typeof VEHICLE_MODULE_STATUSES)[number];
/** Statuses covered by the one-current-module-per-device-capability partial unique index. */
export const CURRENT_VEHICLE_MODULE_STATUSES = ['DRAFT', 'ENABLED', 'DISABLED'] as const;

export const CAPABILITY_VERIFICATION_STATUSES = ['UNVERIFIED', 'VERIFIED', 'REJECTED'] as const;
export type CapabilityVerificationStatus = (typeof CAPABILITY_VERIFICATION_STATUSES)[number];
/** The only authority allowed to vouch for a module capability once that flow exists. */
export const CAPABILITY_EVIDENCE_SOURCES = ['device-service'] as const;

export const MODULE_RETIREMENT_REASONS = [
  'HARDWARE_REMOVED',
  'DEVICE_REPLACED',
  'DEVICE_REVOKED',
  'ADMINISTRATIVE',
] as const;
export type ModuleRetirementReason = (typeof MODULE_RETIREMENT_REASONS)[number];

export const AUTOMATION_RULE_STATUSES = ['DRAFT', 'ENABLED', 'DISABLED', 'ARCHIVED'] as const;
export type AutomationRuleStatus = (typeof AUTOMATION_RULE_STATUSES)[number];
export const CURRENT_AUTOMATION_RULE_STATUSES = ['DRAFT', 'ENABLED', 'DISABLED'] as const;
export const RULE_ARCHIVE_REASONS = ['SUPERSEDED', 'MODULE_RETIRED', 'ADMINISTRATIVE'] as const;
export type RuleArchiveReason = (typeof RULE_ARCHIVE_REASONS)[number];

/** Closed state-schema selector owned by Automation (never interpreted by Device). */
export const REPORTED_STATE_SCHEMA_KIND_PATTERN = /^[A-Z][A-Z0-9_]{0,63}$/;
/** Credential fingerprint as carried by signed reports: `sha256:<64 lowercase hex>`. */
export const CREDENTIAL_FINGERPRINT_PATTERN = /^sha256:[0-9a-f]{64}$/;

export const REPORTED_STATE_QUALITIES = ['MEASURED', 'ESTIMATED', 'UNKNOWN'] as const;
export type ReportedStateQuality = (typeof REPORTED_STATE_QUALITIES)[number];
/** What produced the observation, independent of who signed it and how it travelled. */
export const OBSERVATION_SOURCES = ['DEVICE_SENSOR', 'DEVICE_INFERENCE', 'NONE'] as const;
export type ObservationSource = (typeof OBSERVATION_SOURCES)[number];
/** Whether the device clock that stamped `observedAt` was trustworthy at observation time. */
export const OBSERVATION_TIME_TRUST = ['TRUSTED', 'UNTRUSTED', 'UNAVAILABLE'] as const;
export type ObservationTimeTrust = (typeof OBSERVATION_TIME_TRUST)[number];
export const REPORT_EMITTER_TYPES = ['DEVICE'] as const;
/** The phone only relays; it never becomes the source of a physical observation. */
export const REPORT_TRANSPORT_CHANNELS = ['PHONE_RELAY_BLE', 'PHONE_RELAY_LOCAL_WIFI'] as const;
export type ReportTransportChannel = (typeof REPORT_TRANSPORT_CHANNELS)[number];

export const CAPABILITY_KEY_PATTERN = /^[a-z][a-z0-9_.-]{0,63}$/;
export const RULE_KIND_PATTERN = /^[A-Z][A-Z0-9_]{0,63}$/;
/** Opaque client/device identifiers: never parsed, ordered or interpreted. */
export const OPAQUE_IDENTIFIER_PATTERN = /^[A-Za-z0-9_-]{1,128}$/;
export const FIRMWARE_VERSION_PATTERN = /^[0-9A-Za-z][0-9A-Za-z.+_-]{0,63}$/;

export const MODULE_CONFIGURATION_MAX_BYTES = 4096;
export const AUTOMATION_RULE_SPEC_MAX_BYTES = 4096;
export const REPORTED_STATE_VALUE_MAX_BYTES = 2048;
export const CANONICAL_JSON_MAX_DEPTH = 8;
export const DISPLAY_NAME_MAX_LENGTH = 80;
