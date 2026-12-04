import mongoose from 'mongoose';

/**
 * Shared ODM-level write-guard primitives for the mobile identity models.
 *
 * Mongoose limit: these guards apply to the ODM layer only. They do not stop writes issued through
 * the raw MongoDB driver, database administrators, or calls that explicitly bypass Mongoose hooks.
 */
export class MobileWriteProtectionError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'MobileWriteProtectionError';
  }
}

/** Minimal query surface used by the guards (keeps hook callbacks strictly typed). */
export interface GuardedUpdateQuery {
  getOptions(): { upsert?: unknown };
  mongooseOptions(): { overwriteImmutable?: unknown };
  getUpdate(): unknown;
  getFilter(): Record<string, unknown>;
  and(conditions: Record<string, unknown>[]): unknown;
}

export function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

export function isValidDate(value: unknown): value is Date {
  return value instanceof Date && !Number.isNaN(value.getTime());
}

export function isObjectId(value: unknown): boolean {
  return value instanceof mongoose.Types.ObjectId;
}

export function hasControlCharacter(value: string): boolean {
  return [...value].some((character) => {
    const codePoint = character.codePointAt(0) ?? 0;
    return codePoint <= 0x1f || codePoint === 0x7f;
  });
}

export function isPositiveSafeInteger(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 1;
}

export function isNonNegativeSafeInteger(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
}

export function assertNoUpsertOrImmutableOverride(query: GuardedUpdateQuery, label: string): void {
  if (query.getOptions().upsert) {
    throw new MobileWriteProtectionError(`${label} upserts are not allowed`);
  }
  if (query.mongooseOptions().overwriteImmutable) {
    throw new MobileWriteProtectionError(`${label} immutable paths cannot be overwritten`);
  }
}

export interface ParsedUpdate {
  readonly set: Record<string, unknown>;
  readonly inc: Record<string, unknown>;
}

/**
 * Accepts only plain `$set` / `$inc` updates. Pipelines, other operators and bare top-level
 * assignments are rejected so a guard never has to reason about unknown semantics.
 * `updatedAt` is ignored in `$set` because Mongoose timestamps may inject it.
 */
export function parseSetIncUpdate(update: unknown, label: string): ParsedUpdate {
  if (Array.isArray(update)) {
    throw new MobileWriteProtectionError(`Update pipelines are not allowed on ${label}`);
  }
  if (!isPlainObject(update)) {
    throw new MobileWriteProtectionError(`Unsupported ${label} update`);
  }
  let set: Record<string, unknown> = {};
  let inc: Record<string, unknown> = {};
  for (const [operator, operand] of Object.entries(update)) {
    if (operator === '$setOnInsert') {
      // Mongoose timestamps may add `createdAt`; it is inert because upserts are rejected.
      if (isPlainObject(operand) && Object.keys(operand).every((key) => key === 'createdAt')) {
        continue;
      }
      throw new MobileWriteProtectionError(`Unsupported ${label} update operator`);
    }
    if (operator !== '$set' && operator !== '$inc') {
      throw new MobileWriteProtectionError(`Unsupported ${label} update operator`);
    }
    if (!isPlainObject(operand)) {
      throw new MobileWriteProtectionError(`Unsupported ${label} update operand`);
    }
    if (operator === '$set') {
      set = Object.fromEntries(Object.entries(operand).filter(([key]) => key !== 'updatedAt'));
    } else {
      inc = operand;
    }
  }
  return { set, inc };
}

export function hasExactKeys(value: Record<string, unknown>, keys: readonly string[]): boolean {
  const actual = Object.keys(value);
  return actual.length === keys.length && keys.every((key) => Object.hasOwn(value, key));
}

export function rejectWrite(message: string): () => never {
  return (): never => {
    throw new MobileWriteProtectionError(message);
  };
}
