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

export class StateReportMessageError extends Error {
  override readonly name = 'StateReportMessageError';

  constructor() {
    super('Invalid canonical device state report');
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
 * the *parsed fields* of a report. This is the same canonical construction Device uses
 * (`services/device-service/src/security/device-state-report.ts`; parity is covered by tests with
 * shared vectors): Automation never forwards, stores or trusts message bytes supplied by a
 * client, it rebuilds them so the digest it records is the digest Device verified.
 *
 *    1. pichu-device-state-report-v1   2. deviceId   3. vehicleId   4. moduleId
 *    5. credentialId   6. credentialFingerprint   7. reportId   8. bootId
 *    9. bootCounter   10. sequence   11. schemaKind   12. schemaVersion   13. quality
 *   14. observationSource   15. observationTimeTrust   16. observedAt | UNAVAILABLE
 *   17. appliedConfigurationVersion | NONE   18. commandId | NONE   19. valueCanonicalJson | null
 *
 * Lines are joined with LF with no trailing newline; the message is at most 8192 bytes and every
 * cross-field rule is enforced through the shared contract schema.
 */
export function buildStateReportMessage(fields: unknown): Buffer {
  const parsed = deviceStateReportSignedFieldsSchema.safeParse(fields);
  if (!parsed.success) throw new StateReportMessageError();
  const report = parsed.data;

  let valueCanonicalJson: string;
  if (report.value === null) {
    valueCanonicalJson = DEVICE_STATE_REPORT_NULL_VALUE;
  } else {
    const canonical = canonicalDeviceStateReportValue(report.value);
    if (canonical === null) throw new StateReportMessageError();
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
    throw new StateReportMessageError();
  }
  const message = Buffer.from(lines.join('\n'), 'utf8');
  if (message.length > DEVICE_STATE_REPORT_LIMITS.canonicalMessageBytes) {
    throw new StateReportMessageError();
  }
  return message;
}

/** `sha256:<hex>` digest of the exact canonical message bytes. */
export function hashStateReportMessage(message: Buffer): string {
  return `sha256:${createHash('sha256').update(message).digest('hex')}`;
}
