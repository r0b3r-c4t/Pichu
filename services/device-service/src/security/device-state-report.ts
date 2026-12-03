import { createHash } from 'node:crypto';
import {
  DEVICE_STATE_REPORT_ABSENT,
  DEVICE_STATE_REPORT_LIMITS,
  DEVICE_STATE_REPORT_NULL_VALUE,
  DEVICE_STATE_REPORT_OBSERVED_AT_UNAVAILABLE,
  DEVICE_STATE_REPORT_PROTOCOL_VERSION,
  canonicalDeviceStateReportValue,
  deviceStateReportSignedFieldsSchema,
} from '@pichu/contracts';

export class DeviceStateReportError extends Error {
  constructor() {
    super('Invalid canonical device state report');
    this.name = 'DeviceStateReportError';
  }
}

function containsControlCharacter(value: string): boolean {
  for (const character of value) {
    const codePoint = character.codePointAt(0) ?? 0;
    if (codePoint <= 0x1f || codePoint === 0x7f) return true;
  }
  return false;
}

/**
 * Reconstructs the canonical UTF-8 domain-separated `pichu-device-state-report-v1` message from
 * the *parsed fields* of a report. Callers never supply message bytes; the server rebuilds them
 * so that the signature can only ever cover what the server itself understands:
 *
 *    1. pichu-device-state-report-v1
 *    2. deviceId
 *    3. vehicleId
 *    4. moduleId
 *    5. credentialId
 *    6. credentialFingerprint
 *    7. reportId
 *    8. bootId
 *    9. bootCounter                 positive safe integer, base-10, no leading zeros
 *   10. sequence                    non-negative safe integer, base-10, no leading zeros
 *   11. schemaKind
 *   12. schemaVersion               positive safe integer
 *   13. quality                     MEASURED | ESTIMATED | UNKNOWN
 *   14. observationSource           DEVICE_SENSOR | DEVICE_INFERENCE | NONE
 *   15. observationTimeTrust        TRUSTED | UNTRUSTED | UNAVAILABLE
 *   16. observedAt                  YYYY-MM-DDTHH:mm:ss.sssZ, or UNAVAILABLE
 *   17. appliedConfigurationVersion positive safe integer, or NONE
 *   18. commandId                   opaque identifier, or NONE (reserved, never a real id)
 *   19. valueCanonicalJson          deterministic JSON (<= 2048 bytes), or null for UNKNOWN
 *
 * Lines are joined with LF (`\n`, 0x0A) with no trailing newline; the whole message is at most
 * 8192 bytes. Control characters are rejected in every field. The input must be exactly the
 * signed fields (the `signature` is not part of it); every cross-field rule (`UNKNOWN` carries no
 * value and source `NONE`, `ESTIMATED` is `DEVICE_INFERENCE`, `observedAt` iff the time is
 * available, ...) is enforced through the shared contract schema.
 */
export function buildDeviceStateReportMessage(fields: unknown): Buffer {
  const parsed = deviceStateReportSignedFieldsSchema.safeParse(fields);
  if (!parsed.success) throw new DeviceStateReportError();
  const report = parsed.data;

  let valueCanonicalJson: string;
  if (report.value === null) {
    valueCanonicalJson = DEVICE_STATE_REPORT_NULL_VALUE;
  } else {
    const canonical = canonicalDeviceStateReportValue(report.value);
    if (canonical === null) throw new DeviceStateReportError();
    valueCanonicalJson = canonical;
  }

  const lines = [
    DEVICE_STATE_REPORT_PROTOCOL_VERSION,
    report.deviceId,
    report.vehicleId,
    report.moduleId,
    report.credentialId,
    report.credentialFingerprint,
    report.reportId,
    report.bootId,
    String(report.bootCounter),
    String(report.sequence),
    report.schemaKind,
    String(report.schemaVersion),
    report.quality,
    report.observationSource,
    report.observationTimeTrust,
    report.observedAt ?? DEVICE_STATE_REPORT_OBSERVED_AT_UNAVAILABLE,
    report.appliedConfigurationVersion === null
      ? DEVICE_STATE_REPORT_ABSENT
      : String(report.appliedConfigurationVersion),
    report.commandId ?? DEVICE_STATE_REPORT_ABSENT,
    valueCanonicalJson,
  ];
  if (lines.some((line) => line.length === 0 || containsControlCharacter(line))) {
    throw new DeviceStateReportError();
  }
  const message = Buffer.from(lines.join('\n'), 'utf8');
  if (message.length > DEVICE_STATE_REPORT_LIMITS.canonicalMessageBytes) {
    throw new DeviceStateReportError();
  }
  return message;
}

/** `sha256:<hex>` digest of the exact canonical message bytes. */
export function hashDeviceStateReportMessage(message: Buffer): string {
  return `sha256:${createHash('sha256').update(message).digest('hex')}`;
}
