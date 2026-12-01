import mongoose, { type ClientSession } from 'mongoose';
import { isPlainObject } from '../domain/canonical-json.js';

export class AutomationWriteProtectionError extends Error {
  override readonly name = 'AutomationWriteProtectionError';
}

export function isValidDate(value: unknown): value is Date {
  return value instanceof Date && !Number.isNaN(value.getTime());
}

export function isObjectId(value: unknown): boolean {
  return value instanceof mongoose.Types.ObjectId || mongoose.isObjectIdOrHexString(value);
}

export function isPositiveSafeInteger(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 1;
}

export function isNonNegativeSafeInteger(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
}

export interface GuardedUpdateQuery {
  getOptions(): { upsert?: unknown; session?: ClientSession | null };
  mongooseOptions(): { overwriteImmutable?: unknown };
  getUpdate(): unknown;
  getFilter(): Record<string, unknown>;
  and(conditions: Record<string, unknown>[]): unknown;
}

/** Every path an update document reads or writes, including both sides of `$rename`. */
function updatePaths(update: Record<string, unknown>, label: string): string[] {
  const paths: string[] = [];
  for (const [key, value] of Object.entries(update)) {
    if (!key.startsWith('$')) {
      paths.push(key);
      continue;
    }
    if (!isPlainObject(value)) {
      throw new AutomationWriteProtectionError(`Unsupported ${label} update operator shape`);
    }
    for (const [path, operand] of Object.entries(value)) {
      paths.push(path);
      if (key === '$rename' && typeof operand === 'string') paths.push(operand);
    }
  }
  return paths;
}

/** Rejects upserts, `overwriteImmutable`, pipelines and non-document updates; returns the update. */
export function assertGuardableUpdate(
  query: GuardedUpdateQuery,
  label: string,
): Record<string, unknown> {
  if (query.getOptions().upsert) {
    throw new AutomationWriteProtectionError(`${label} upserts are not allowed`);
  }
  if (query.mongooseOptions().overwriteImmutable) {
    throw new AutomationWriteProtectionError(`${label} immutable paths cannot be overwritten`);
  }
  const update = query.getUpdate();
  if (Array.isArray(update)) {
    throw new AutomationWriteProtectionError(`Update pipelines are not allowed on ${label}`);
  }
  if (!isPlainObject(update)) {
    throw new AutomationWriteProtectionError(`Unsupported ${label} update`);
  }
  updatePaths(update, label);
  return update;
}

/**
 * Returns the `$set` of an update made solely of `$set` with exactly `paths` (plus the timestamp
 * plugin's `updatedAt`) and `$inc: { revision: 1 }`, or `null` for any other shape.
 */
export function exactRevisionedSet(
  update: Record<string, unknown>,
  paths: readonly string[],
): Record<string, unknown> | null {
  const keys = Object.keys(update);
  if (keys.length !== 2 || !keys.includes('$set') || !keys.includes('$inc')) return null;
  const set = update.$set;
  const inc = update.$inc;
  if (!isPlainObject(set) || !isPlainObject(inc)) return null;
  if (Object.keys(inc).length !== 1 || inc.revision !== 1) return null;
  const setKeys = Object.keys(set).filter((key) => key !== 'updatedAt');
  return setKeys.length === paths.length && paths.every((path) => Object.hasOwn(set, path))
    ? set
    : null;
}

/** Compare-and-swap: the filter must pin `_id` and the exact `revision` the caller observed. */
export function assertCompareAndSwapFilter(query: GuardedUpdateQuery, label: string): void {
  const filter = query.getFilter();
  if (!isNonNegativeSafeInteger(filter.revision) || !isObjectId(filter._id)) {
    throw new AutomationWriteProtectionError(
      `${label} mutations must target one document by _id and expected revision`,
    );
  }
}
