import { createHash } from 'node:crypto';
import { MOBILE_IDEMPOTENCY_HASH_VERSION } from '@pichu/contracts';
import type { MobileIdempotencyOperation } from '../models/mobile-idempotency.model.js';

export const CHALLENGE_TTL_MS = 300_000;
export const MAX_NON_TERMINAL_DEVICES = 5;
export const MAX_PENDING_CHALLENGES = 3;
export { MOBILE_IDEMPOTENCY_TTL_MS as IDEMPOTENCY_TTL_MS } from '../models/mobile-idempotency.model.js';

type Canonical = string | number | boolean | null | Canonical[] | { [key: string]: Canonical };

function canonicalize(value: Canonical): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalize).join(',')}]`;
  const keys = Object.keys(value).sort();
  return `{${keys.map((key) => `${JSON.stringify(key)}:${canonicalize(value[key]!)}`).join(',')}}`;
}

/**
 * Deterministic request fingerprint for idempotency checks:
 * `sha256:` + hex over `version \n operation \n actorUserId \n canonical-json(fields)`.
 *
 * Never include passwords or other step-up secrets in `fields`: a stored hash of a password would
 * be an offline guessing oracle. Challenge nonces and signatures may be included because only their
 * digest is persisted.
 */
export function hashMobileRequest(
  operationId: MobileIdempotencyOperation,
  actorUserId: string,
  fields: { [key: string]: Canonical },
): string {
  const digest = createHash('sha256')
    .update(
      `${MOBILE_IDEMPOTENCY_HASH_VERSION}\n${operationId}\n${actorUserId}\n${canonicalize(fields)}`,
      'utf8',
    )
    .digest('hex');
  return `sha256:${digest}`;
}
