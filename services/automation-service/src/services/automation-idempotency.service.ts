import { createHash, timingSafeEqual } from 'node:crypto';
import { Types, type ClientSession } from 'mongoose';
import type { InternalPrincipal } from '@pichu/internal-auth-adapters/types';
import { automationIdempotencyKeySchema } from '@pichu/contracts';
import { canonicalJson } from '../domain/canonical-json.js';
import {
  AUTOMATION_IDEMPOTENCY_HASH_VERSION,
  AUTOMATION_IDEMPOTENCY_TTL_MS,
  AutomationIdempotencyRecordModel,
  type AutomationIdempotencyOperation,
} from '../models/automation-idempotency.model.js';
import { AutomationServiceError, isDuplicateKeyError } from './automation-errors.js';
import { runInAutomationTransaction } from '../database/transaction.js';

export function automationRequestHash(operationId: AutomationIdempotencyOperation, value: unknown) {
  return `sha256:${createHash('sha256')
    .update(canonicalJson([AUTOMATION_IDEMPOTENCY_HASH_VERSION, operationId, value]))
    .digest('hex')}`;
}

function equalHash(left: string, right: string): boolean {
  const a = Buffer.from(left);
  const b = Buffer.from(right);
  return a.length === b.length && timingSafeEqual(a, b);
}

export async function executeIdempotentAutomationMutation<T>(input: {
  principal: InternalPrincipal;
  actorUserId: string;
  operationId: AutomationIdempotencyOperation;
  requestHash: string;
  mutate: (session: ClientSession) => Promise<T>;
  validateReplay?: (receipt: T, session?: ClientSession) => Promise<void>;
}): Promise<{ replayed: boolean; receipt: T }> {
  if (input.principal.sender !== 'api-gateway') {
    throw new AutomationServiceError('FORBIDDEN', 'Untrusted internal caller');
  }
  const parsedKey = automationIdempotencyKeySchema.safeParse(input.principal.idempotencyKey);
  if (!parsedKey.success) {
    throw new AutomationServiceError('IDEMPOTENCY_KEY_REQUIRED', 'Idempotency-Key is required');
  }
  const filter = {
    environment: input.principal.environment,
    sender: 'api-gateway' as const,
    actorUserId: new Types.ObjectId(input.actorUserId),
    key: parsedKey.data,
  };
  const replay = async (session?: ClientSession) => {
    const query = AutomationIdempotencyRecordModel.findOne(filter);
    if (session) query.session(session);
    const existing = await query.lean();
    if (!existing) return null;
    if (
      existing.expiresAt.getTime() <= Date.now() ||
      existing.operationId !== input.operationId ||
      existing.requestHashVersion !== AUTOMATION_IDEMPOTENCY_HASH_VERSION ||
      !equalHash(existing.requestHash, input.requestHash)
    ) {
      throw new AutomationServiceError(
        'IDEMPOTENCY_CONFLICT',
        'Idempotency-Key was already used with a different request',
      );
    }
    const receipt = existing.receipt as T;
    await input.validateReplay?.(receipt, session);
    return { replayed: true, receipt };
  };
  try {
    return await runInAutomationTransaction(async (session) => {
      const existing = await replay(session);
      if (existing) return existing;
      const receipt = await input.mutate(session);
      const now = new Date();
      await AutomationIdempotencyRecordModel.create(
        [
          {
            ...filter,
            operationId: input.operationId,
            requestHashVersion: AUTOMATION_IDEMPOTENCY_HASH_VERSION,
            requestHash: input.requestHash,
            receipt,
            createdAt: now,
            expiresAt: new Date(now.getTime() + AUTOMATION_IDEMPOTENCY_TTL_MS),
          },
        ],
        { session },
      );
      return { replayed: false, receipt };
    });
  } catch (error) {
    if (isDuplicateKeyError(error)) {
      const raced = await replay();
      if (raced) return raced;
    }
    throw error;
  }
}
