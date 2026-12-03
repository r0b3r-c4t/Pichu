import type { DeviceCapabilitiesRecord, VehicleModule } from '@pichu/contracts';
import type { Types } from 'mongoose';
import { evaluateEffectiveAvailability } from '../domain/vehicle-module-lifecycle.js';
import type { VehicleModule as PersistedVehicleModule } from '../models/vehicle-module.model.js';

type ModuleDocument = PersistedVehicleModule & {
  _id: Types.ObjectId;
  createdAt: Date;
  updatedAt: Date;
};

export function findCompatibleCapability(
  record: DeviceCapabilitiesRecord,
  module: Pick<ModuleDocument, 'capabilityKey' | 'kind' | 'desiredConfigurationVersion'>,
) {
  const declaration = record.evidence.manifest?.capabilities.find(
    (item) => item.capabilityKey === module.capabilityKey,
  );
  return declaration?.kind === module.kind ? declaration : undefined;
}

export function hasRequiredSunroofActions(actions: readonly string[]): boolean {
  return ['OPEN', 'CLOSE', 'STOP'].every((action) => actions.includes(action));
}

export function toVehicleModuleResponse(
  module: ModuleDocument,
  live: DeviceCapabilitiesRecord | null | Error,
  now = new Date(),
): VehicleModule {
  const declaration =
    live && !(live instanceof Error) ? findCompatibleCapability(live, module) : undefined;
  const liveEvidence =
    live instanceof Error
      ? ({ kind: 'UPSTREAM_FAILURE' as const } satisfies Parameters<
          typeof evaluateEffectiveAvailability
        >[1])
      : {
          kind: 'LIVE_EVIDENCE' as const,
          capabilityStatus:
            !live || live.evidence.status === 'UNATTESTED'
              ? ('UNVERIFIED' as const)
              : live.evidence.status === 'INVALIDATED'
                ? ('INVALIDATED' as const)
                : !declaration
                  ? ('WITHDRAWN' as const)
                  : live.evidence.status === 'VERIFIED' || live.evidence.status === 'EXPIRED'
                    ? ('VERIFIED' as const)
                    : ('UNVERIFIED' as const),
          capabilityExpired:
            live?.evidence.status === 'EXPIRED' ||
            !live?.evidence.manifest ||
            new Date(live.evidence.manifest.expiresAt).getTime() <= now.getTime(),
          deviceOperational: live?.deviceOperational ?? false,
          credentialUsable: live?.credential.usable ?? false,
          configurationCompatible:
            declaration?.capabilityVersion === 1 &&
            declaration.supportedConfigSchemaVersions.includes(1),
          protocolCompatible: live?.evidence.manifest?.protocolVersion === 1,
        };
  const capabilityVerification = {
    status: module.capabilityVerification.status,
    capabilityVersion: module.capabilityVerification.capabilityVersion ?? null,
    verifiedAt: module.capabilityVerification.verifiedAt ?? null,
    expiresAt: module.capabilityVerification.expiresAt ?? null,
    source: module.capabilityVerification.source ?? null,
  };
  const availability = evaluateEffectiveAvailability(
    {
      status: module.status,
      capabilityVerification,
      desiredConfigurationVersion: module.desiredConfigurationVersion ?? null,
    },
    liveEvidence,
    now,
  );
  return {
    moduleId: String(module._id),
    vehicleId: String(module.vehicleId),
    deviceId: String(module.deviceId),
    kind: module.kind,
    capabilityKey: module.capabilityKey,
    administrativeStatus: module.status,
    revision: module.revision,
    metadata: { displayName: module.metadata.displayName ?? null },
    desiredConfigurationVersion: module.desiredConfigurationVersion ?? null,
    appliedConfiguration: null,
    desiredOperationalState: null,
    capabilityVerification: {
      status: module.capabilityVerification.status,
      capabilityVersion: module.capabilityVerification.capabilityVersion ?? null,
      firmwareVersion: module.capabilityVerification.firmwareVersion ?? null,
      verifiedAt: module.capabilityVerification.verifiedAt?.toISOString() ?? null,
      expiresAt: module.capabilityVerification.expiresAt?.toISOString() ?? null,
      source: module.capabilityVerification.source === 'device-service' ? 'device-service' : null,
    },
    effectiveAvailability: {
      ...availability,
      evaluatedAt: now.toISOString(),
    },
    createdAt: module.createdAt.toISOString(),
    updatedAt: module.updatedAt.toISOString(),
  };
}
