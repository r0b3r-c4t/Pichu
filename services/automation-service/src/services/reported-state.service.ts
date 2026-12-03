import { Types, type ClientSession } from 'mongoose';
import {
  reportedStateReadResponseSchema,
  reportedStateSchema,
  reportedStateSubmitResponseSchema,
  type DeviceCapabilitiesRecord,
  type DeviceStateReportEnvelope,
  type ReportedState as ReportedStateDto,
  type ReportedStateReadResponse,
  type ReportedStateSubmitOutcome,
  type ReportedStateSubmitResponse,
  type ReportedStateTransport,
} from '@pichu/contracts';
import { guardedAutomationRead } from '../database/transaction.js';
import {
  contradictsBootBinding,
  evaluateReportOrder,
  highestReportPosition,
  isSameObservation,
  type ObservationFacts,
  type ReportPosition,
} from '../domain/reported-state-ordering.js';
import {
  assessReportedStateFreshness,
  type FreshnessPolicy,
} from '../domain/reported-state-freshness.js';
import { AutomationBootBindingModel } from '../models/automation-boot-binding.model.js';
import {
  deviceReportedStateBarrierId,
  touchConcurrencyBarrier,
} from '../models/automation-concurrency-barrier.model.js';
import {
  AutomationReportDedupeModel,
  BOOT_BINDING_RECORD_KIND,
  CURSOR_DEDUPE_OUTCOMES,
  type ReportDedupeOutcome,
} from '../models/automation-report-dedupe.model.js';
import { ModuleConfigurationModel } from '../models/module-configuration.model.js';
import {
  REPORTED_STATE_PROJECTION_PATHS,
  ReportedStateModel,
  type ReportedState,
} from '../models/reported-state.model.js';
import { authorizeReportedStateIngestionWrite } from '../models/reported-state-write-authority.js';
import { VehicleModuleModel, type VehicleModule } from '../models/vehicle-module.model.js';
import { AutomationServiceError, isDuplicateKeyError } from './automation-errors.js';
import {
  findCompatibleCapability,
  toVehicleModuleResponse,
} from './module-http-mapping.service.js';
import { moduleCompareAndSwapFailure } from './vehicle-module.service.js';

type ModuleRecord = VehicleModule & { _id: Types.ObjectId; createdAt: Date; updatedAt: Date };
type ReportedStateRecord = ReportedState & { _id: Types.ObjectId };

/**
 * A fresh MEASURED observation of a trusted clock is the only thing that can confirm the physical
 * state. Observation older than this is `STALE`; a device clock ahead of the server by more than
 * the skew makes the freshness `UNKNOWN`.
 */
export const DEFAULT_REPORTED_STATE_FRESHNESS_POLICY: FreshnessPolicy = Object.freeze({
  maxObservationAgeMs: 30_000,
  maxClockSkewMs: 5_000,
});

function assertConsistent(condition: boolean): asserts condition {
  // A stored cursor without its projection means the ledger and the projection diverged; never
  // answer with a success-shaped response in that case.
  if (!condition) throw new Error('Reported state ledger and projection are inconsistent');
}

export function toReportedStateDto(state: ReportedStateRecord): ReportedStateDto {
  return reportedStateSchema.parse({
    moduleId: String(state.moduleId),
    vehicleId: String(state.vehicleId),
    deviceId: String(state.deviceId),
    schemaKind: state.schemaKind,
    schemaVersion: state.schemaVersion,
    quality: state.quality,
    value: state.value ?? null,
    observationSource: state.observationSource,
    observedAt: state.observedAt ? state.observedAt.toISOString() : null,
    observationTimeTrust: state.observationTimeTrust,
    receivedAt: state.receivedAt.toISOString(),
    emitter: {
      type: state.emitter.type,
      deviceId: String(state.emitter.deviceId),
      credentialId: String(state.emitter.credentialId),
      credentialFingerprint: state.emitter.credentialFingerprint,
    },
    // The relaying user and any other internal audit data never leave the projection.
    transport: { channel: state.transport.channel },
    reportId: state.reportId,
    bootId: state.bootId,
    bootCounter: state.bootCounter,
    sequence: state.sequence,
    commandId: state.commandId ?? null,
    appliedConfigurationVersion: state.appliedConfigurationVersion ?? null,
    revision: state.revision,
  });
}

function observationFacts(state: ReportedStateRecord): ObservationFacts {
  return {
    deviceId: String(state.deviceId),
    schemaKind: state.schemaKind,
    schemaVersion: state.schemaVersion,
    quality: state.quality,
    observationSource: state.observationSource,
    observationTimeTrust: state.observationTimeTrust,
    observedAt: state.observedAt ?? null,
    value: state.value ?? null,
    commandId: state.commandId ?? null,
    appliedConfigurationVersion: state.appliedConfigurationVersion ?? null,
    credentialId: String(state.emitter.credentialId),
    credentialFingerprint: state.emitter.credentialFingerprint,
  };
}

function reportFacts(envelope: DeviceStateReportEnvelope): ObservationFacts {
  return {
    deviceId: envelope.deviceId,
    schemaKind: envelope.schemaKind,
    schemaVersion: envelope.schemaVersion,
    quality: envelope.quality,
    observationSource: envelope.observationSource,
    observationTimeTrust: envelope.observationTimeTrust,
    observedAt: envelope.observedAt === null ? null : new Date(envelope.observedAt),
    value: envelope.value,
    commandId: envelope.commandId,
    appliedConfigurationVersion: envelope.appliedConfigurationVersion,
    credentialId: envelope.credentialId,
    credentialFingerprint: envelope.credentialFingerprint,
  };
}

function submitResponse(
  outcome: ReportedStateSubmitOutcome,
  reportId: string,
  state: ReportedStateRecord | null,
): ReportedStateSubmitResponse {
  return reportedStateSubmitResponseSchema.parse({
    outcome,
    reportId,
    reportedState: state === null ? null : toReportedStateDto(state),
  });
}

/** A module-scoped, immutable configuration version must exist before a device may claim it. */
export async function assertAppliedConfigurationVersionExists(
  moduleId: string,
  version: number | null,
): Promise<void> {
  if (version === null) return;
  const exists = await guardedAutomationRead(() =>
    ModuleConfigurationModel.exists({ moduleId, version }),
  );
  if (!exists) {
    throw new AutomationServiceError(
      'UNKNOWN_CONFIGURATION_VERSION',
      'appliedConfigurationVersion does not exist for this module',
    );
  }
}

export interface AcceptReportedStateInput {
  envelope: DeviceStateReportEnvelope;
  /** Digest Device verified; equals the digest Automation rebuilt from the envelope. */
  messageHash: string;
  transport: ReportedStateTransport;
  /** Relaying user, from the verified authentication context; audit only, never exposed. */
  relayUserId: string;
  now?: () => Date;
}

function duplicateKeyConflict(error: unknown): AutomationServiceError | null {
  if (!isDuplicateKeyError(error)) return null;
  const message = typeof error.message === 'string' ? error.message : '';
  const keys = Object.keys(error.keyPattern ?? {});
  if (
    message.includes('automation_report_dedupe_device_position_unique') ||
    keys.includes('sequence')
  ) {
    return new AutomationServiceError(
      'SEQUENCE_CONFLICT',
      'Another report already holds this position in the report order',
      { cause: error },
    );
  }
  if (
    message.includes('automation_report_dedupe_device_report_unique') ||
    keys.includes('reportId')
  ) {
    return new AutomationServiceError('REPORT_ID_CONFLICT', 'The reportId was already used', {
      cause: error,
    });
  }
  if (
    message.includes('automation_report_dedupe_boot_counter_unique') ||
    message.includes('automation_report_dedupe_boot_id_unique') ||
    keys.includes('bootCounter') ||
    keys.includes('bootId')
  ) {
    return new AutomationServiceError(
      'BOOT_CONFLICT',
      'bootId and bootCounter do not identify the same boot',
      { cause: error },
    );
  }
  return null;
}

/**
 * Applies one report that Device already verified (outside this transaction). Must run inside the
 * caller's transaction (`session`), which is the HTTP idempotency transaction.
 *
 * Identity and order are decided against the durable, DEVICE-scoped ledger
 * (`automation_report_dedupe`, report documents and boot bindings) plus the module projection,
 * never against time:
 *
 * 1. the same `reportId` with the same signed content is a `REPLAY` (different content, or another
 *    module: `REPORT_ID_CONFLICT`). A replay is read-only: it takes no barrier and writes nothing;
 * 2. a `bootId` bound to another `bootCounter`, or a `bootCounter` bound to another `bootId`, in
 *    ANY module of the device, is a `BOOT_CONFLICT`;
 * 3. the same `(bootCounter, sequence)` under another `reportId`, in any module of the device, is a
 *    `SEQUENCE_CONFLICT`;
 * 4. a `bootCounter` below the device's highest recorded boot, or a `sequence` below the module's
 *    own cursor in its boot, is `STALE_REPORT`: its identity and position are recorded, the
 *    projection is not touched;
 * 5. otherwise a report that re-declares the stored observation is `NO_CHANGE` (recorded, cursor
 *    advanced, projection untouched) and any other is `ACCEPTED`.
 *
 * Concurrency. Everything that is not a pure replay is serialized per device, because boot
 * identity and position uniqueness are device-wide: the transaction first takes the device
 * barrier (`device:<deviceId>:reported-state`, an `automation_concurrency_barriers` write), then
 * reads the ledger, then CASes the module revision, then writes ledger, binding and projection.
 * Acquisition order is always device barrier -> module CAS. Two concurrent reports of one device
 * therefore write-conflict on the barrier and the loser is retried by the transaction against a
 * fresh snapshot, so no find-then-insert race can bind two boots to one counter or overtake the
 * winner; the unique indexes remain the last, independent line of defense. The module CAS
 * serializes the report against the module retirement and administrative writes.
 */
export async function acceptReportedState(
  input: AcceptReportedStateInput,
  session: ClientSession,
): Promise<ReportedStateSubmitResponse> {
  const { envelope } = input;
  const moduleId = new Types.ObjectId(envelope.moduleId);
  const vehicleId = new Types.ObjectId(envelope.vehicleId);
  const deviceId = new Types.ObjectId(envelope.deviceId);

  const module = await VehicleModuleModel.findById(moduleId)
    .select({ revision: 1, status: 1, vehicleId: 1, deviceId: 1 })
    .session(session)
    .lean();
  if (!module || !module.vehicleId.equals(vehicleId) || !module.deviceId.equals(deviceId)) {
    throw new AutomationServiceError('MODULE_NOT_FOUND', 'Module not found');
  }
  if (module.status === 'RETIRED') {
    throw new AutomationServiceError('MODULE_RETIRED', 'Module is retired');
  }

  // 1. Pure replay: the ledger only grows, so a visible record is definitive and nothing is locked
  // or written: no barrier, module revision, projection or `receivedAt` is touched.
  const known = await AutomationReportDedupeModel.findOne({
    deviceId,
    reportId: envelope.reportId,
  })
    .session(session)
    .lean();
  const projection = await ReportedStateModel.findOne({ moduleId }).session(session).lean();
  if (known) {
    if (known.messageHash !== input.messageHash || !known.moduleId.equals(moduleId)) {
      throw new AutomationServiceError(
        'REPORT_ID_CONFLICT',
        'The reportId was already used with different signed content',
      );
    }
    // A recorded STALE_REPORT never produced a projection; any other recorded outcome did.
    if (known.outcome !== 'STALE_REPORT') assertConsistent(projection !== null);
    return submitResponse('REPLAY', envelope.reportId, projection);
  }

  // From here on the report is new evidence: serialize it with every other report of the device.
  await touchConcurrencyBarrier(deviceReportedStateBarrierId(deviceId), session);

  // 2. Device-wide boot identity: counter and boot id are bound one-to-one.
  const bootCandidate = { bootId: envelope.bootId, bootCounter: envelope.bootCounter };
  const bindingByCounter = await AutomationBootBindingModel.findOne({
    recordKind: BOOT_BINDING_RECORD_KIND,
    deviceId,
    bootCounter: envelope.bootCounter,
  })
    .session(session)
    .lean();
  const bindingById = await AutomationBootBindingModel.findOne({
    recordKind: BOOT_BINDING_RECORD_KIND,
    deviceId,
    bootId: envelope.bootId,
  })
    .session(session)
    .lean();
  if (contradictsBootBinding(bootCandidate, { byCounter: bindingByCounter, byId: bindingById })) {
    throw new AutomationServiceError(
      'BOOT_CONFLICT',
      'bootId and bootCounter do not identify the same boot',
    );
  }

  // 3. Device-wide position: one report per (bootCounter, sequence), whatever the module.
  const positionHeld = await AutomationReportDedupeModel.exists({
    deviceId,
    bootCounter: envelope.bootCounter,
    sequence: envelope.sequence,
  }).session(session);
  if (positionHeld) {
    throw new AutomationServiceError(
      'SEQUENCE_CONFLICT',
      'Another report already holds this position in the report order',
    );
  }

  // 4. Order: the device decides the boot, the module decides the sequence inside it.
  const deviceHighestBinding = await AutomationBootBindingModel.findOne({
    recordKind: BOOT_BINDING_RECORD_KIND,
    deviceId,
  })
    .sort({ bootCounter: -1 })
    .select({ bootId: 1, bootCounter: 1 })
    .session(session)
    .lean();
  const moduleLedgerTop = await AutomationReportDedupeModel.findOne({
    moduleId,
    outcome: { $in: [...CURSOR_DEDUPE_OUTCOMES] },
  })
    .sort({ bootCounter: -1, sequence: -1 })
    .select({ bootId: 1, bootCounter: 1, sequence: 1 })
    .session(session)
    .lean();
  const position: ReportPosition = { ...bootCandidate, sequence: envelope.sequence };
  const verdict = evaluateReportOrder(position, {
    deviceHighestBoot: deviceHighestBinding
      ? { bootId: deviceHighestBinding.bootId, bootCounter: deviceHighestBinding.bootCounter }
      : null,
    moduleCursor: highestReportPosition([moduleLedgerTop, projection]),
  });
  if (verdict === 'BOOT_CONFLICT') {
    throw new AutomationServiceError(
      'BOOT_CONFLICT',
      'This bootCounter was already recorded under a different bootId',
    );
  }
  if (verdict === 'SEQUENCE_CONFLICT') {
    throw new AutomationServiceError(
      'SEQUENCE_CONFLICT',
      'Another report already holds this position in the report order',
    );
  }

  const outcome: ReportDedupeOutcome =
    verdict === 'STALE'
      ? 'STALE_REPORT'
      : projection && isSameObservation(observationFacts(projection), reportFacts(envelope))
        ? 'NO_CHANGE'
        : 'ACCEPTED';

  // Module CAS (after the device barrier): serializes this evidence against retirement and
  // administrative writes of the module.
  const touched = await VehicleModuleModel.updateOne(
    { _id: module._id, revision: module.revision },
    { $inc: { revision: 1 } },
    { session },
  );
  if (touched.modifiedCount !== 1) throw await moduleCompareAndSwapFailure(module._id, session);

  const now = (input.now ?? (() => new Date()))();
  try {
    if (bindingByCounter === null && bindingById === null) {
      const binding = new AutomationBootBindingModel({
        deviceId,
        vehicleId,
        bootId: envelope.bootId,
        bootCounter: envelope.bootCounter,
        recordedAt: now,
      });
      await authorizeReportedStateIngestionWrite(binding).save({ session });
    }
    const dedupe = new AutomationReportDedupeModel({
      moduleId,
      vehicleId,
      deviceId,
      reportId: envelope.reportId,
      messageHash: input.messageHash,
      bootId: envelope.bootId,
      bootCounter: envelope.bootCounter,
      sequence: envelope.sequence,
      outcome,
      recordedAt: now,
    });
    await authorizeReportedStateIngestionWrite(dedupe).save({ session });
  } catch (error) {
    throw duplicateKeyConflict(error) ?? error;
  }
  if (outcome === 'STALE_REPORT') {
    // Recorded, never applied: the projection (possibly absent) is returned untouched.
    return submitResponse('STALE_REPORT', envelope.reportId, projection);
  }
  if (outcome === 'NO_CHANGE') {
    assertConsistent(projection !== null);
    return submitResponse('NO_CHANGE', envelope.reportId, projection);
  }

  const next = {
    schemaKind: envelope.schemaKind,
    schemaVersion: envelope.schemaVersion,
    quality: envelope.quality,
    value: envelope.value,
    observationSource: envelope.observationSource,
    observedAt: envelope.observedAt === null ? null : new Date(envelope.observedAt),
    observationTimeTrust: envelope.observationTimeTrust,
    receivedAt: now,
    emitter: {
      type: 'DEVICE' as const,
      deviceId,
      credentialId: new Types.ObjectId(envelope.credentialId),
      credentialFingerprint: envelope.credentialFingerprint,
    },
    transport: {
      channel: input.transport.channel,
      relayUserId: new Types.ObjectId(input.relayUserId),
    },
    reportId: envelope.reportId,
    bootId: envelope.bootId,
    bootCounter: envelope.bootCounter,
    sequence: envelope.sequence,
    commandId: envelope.commandId,
    appliedConfigurationVersion: envelope.appliedConfigurationVersion,
  } satisfies Record<(typeof REPORTED_STATE_PROJECTION_PATHS)[number], unknown>;

  let stored: ReportedStateRecord | null;
  if (projection) {
    stored = await authorizeReportedStateIngestionWrite(
      ReportedStateModel.findOneAndUpdate(
        { _id: projection._id, moduleId, vehicleId, deviceId, revision: projection.revision },
        { $set: next, $inc: { revision: 1 } },
        { session, returnDocument: 'after' },
      ),
    ).lean();
    if (!stored) {
      throw new AutomationServiceError('REVISION_CONFLICT', 'Reported state revision has changed');
    }
  } else {
    const created = new ReportedStateModel({ moduleId, vehicleId, deviceId, ...next });
    await authorizeReportedStateIngestionWrite(created).save({ session });
    stored = created.toObject() as ReportedStateRecord;
  }
  return submitResponse('ACCEPTED', envelope.reportId, stored);
}

export async function loadReportedStateProjection(
  moduleId: Types.ObjectId | string,
): Promise<ReportedStateRecord | null> {
  return guardedAutomationRead(() => ReportedStateModel.findOne({ moduleId }).lean());
}

/**
 * Builds the read model: the stored projection (last accepted declaration), freshness derived now
 * and never persisted, and the validity of the evidence evaluated now, all kept separate. A stored
 * report never becomes valid because the evidence of another credential is current.
 */
export function buildReportedStateReadResponse(input: {
  module: ModuleRecord;
  projection: ReportedStateRecord | null;
  live: DeviceCapabilitiesRecord | null | Error;
  now: Date;
  policy?: FreshnessPolicy;
}): ReportedStateReadResponse {
  const { module, projection, live, now } = input;
  const evaluatedAt = now.toISOString();
  const availability = toVehicleModuleResponse(module, live, now).effectiveAvailability;

  const freshness =
    projection === null
      ? null
      : {
          evaluatedAt,
          ...assessReportedStateFreshness(
            {
              quality: projection.quality,
              observedAt: projection.observedAt ?? null,
              observationTimeTrust: projection.observationTimeTrust,
              receivedAt: projection.receivedAt,
            },
            now,
            input.policy ?? DEFAULT_REPORTED_STATE_FRESHNESS_POLICY,
          ),
        };

  const base = {
    evaluatedAt,
    moduleStatus: module.status,
    effectiveAvailability: availability,
  };
  // A missing device record cannot assert evidence either: nothing current is claimed.
  const validity =
    live === null || live instanceof Error
      ? {
          ...base,
          upstreamStatus: 'UNAVAILABLE' as const,
          deviceStatus: null,
          credentialStatus: null,
          emitterCredentialCurrent: null,
          capabilityEvidenceStatus: null,
          validity: 'UNVERIFIABLE' as const,
        }
      : (() => {
          const emitterCredentialCurrent =
            projection !== null &&
            live.credential.credentialId === String(projection.emitter.credentialId) &&
            live.credential.fingerprint === projection.emitter.credentialFingerprint;
          // Current evidence also needs the manifest to still declare THIS module's capability
          // (a later manifest may withdraw it) and to be unexpired now, not only when Device
          // evaluated it. Withdrawal or expiry never leaves a stored report VALID.
          const manifest = live.evidence.manifest;
          const capabilityDeclaredNow =
            findCompatibleCapability(live, module) !== undefined &&
            manifest !== null &&
            Date.parse(manifest.expiresAt) > now.getTime();
          const valid =
            module.status !== 'RETIRED' &&
            live.deviceStatus === 'ACTIVE' &&
            live.credential.status === 'ACTIVE' &&
            live.credential.usable &&
            live.deviceOperational &&
            emitterCredentialCurrent &&
            live.evidence.status === 'VERIFIED' &&
            live.evidence.operational &&
            capabilityDeclaredNow;
          return {
            ...base,
            upstreamStatus: 'AVAILABLE' as const,
            deviceStatus: live.deviceStatus,
            credentialStatus: live.credential.status,
            emitterCredentialCurrent,
            capabilityEvidenceStatus: live.evidence.status,
            validity: valid ? ('VALID' as const) : ('EVIDENCE_NOT_CURRENT' as const),
          };
        })();

  return reportedStateReadResponseSchema.parse({
    moduleId: String(module._id),
    vehicleId: String(module.vehicleId),
    reportedState: projection === null ? null : toReportedStateDto(projection),
    freshness,
    validity,
  });
}
