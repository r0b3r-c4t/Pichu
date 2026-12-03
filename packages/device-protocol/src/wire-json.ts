import { OfflineProtocolError } from './errors.js';
import { OFFLINE_PROTOCOL_LIMITS } from './limits.js';

/**
 * Untrusted JSON wire parsing is intentionally blocked in TKT-022.
 *
 * Zod validates already-parsed objects and cannot detect duplicate keys in JSON text.
 * Until a duplicate-key-safe parser is implemented and approved, refuse this frontier so
 * callers do not mistake object validation for safe wire ingestion.
 */
export function parseUntrustedJsonWire(_text: string): never {
  if (_text.length > OFFLINE_PROTOCOL_LIMITS.envelopeBytes) {
    throw new OfflineProtocolError('SIZE_LIMIT_EXCEEDED', 'JSON envelope exceeds size limit');
  }
  throw new OfflineProtocolError(
    'WIRE_JSON_PARSE_UNSUPPORTED',
    'Untrusted JSON wire parsing is not implemented; duplicate-key-safe parsing is required before this frontier may be opened',
  );
}
