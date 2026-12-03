import mongoose, { Schema, type ClientSession, type InferSchemaType, type Model } from 'mongoose';

/**
 * Infrastructure collection (NOT a domain aggregate): one document per serialization scope.
 * It stores nothing but a monotonic revision. Each transaction that must observe a stable
 * aggregate (for example the vehicle-wide open-rule ceiling) increments the barrier document
 * BEFORE counting, so concurrent transactions on the same scope write-conflict and the loser is
 * retried by `withTransaction` against a fresh snapshot.
 *
 * The collection needs no secondary index (the `_id` index is enough), is created lazily by the
 * first upsert (and eagerly by the migrations / development bootstrap), carries no TTL and holds
 * no business data, so it is deliberately absent from `AUTOMATION_DOMAIN_MODELS`.
 */
export const AUTOMATION_CONCURRENCY_BARRIER_COLLECTION = 'automation_concurrency_barriers';

const automationConcurrencyBarrierSchema = new Schema(
  {
    _id: { type: String, required: true },
    revision: { type: Number, required: true, default: 0 },
  },
  {
    collection: AUTOMATION_CONCURRENCY_BARRIER_COLLECTION,
    timestamps: false,
    versionKey: false,
  },
);

export type AutomationConcurrencyBarrier = InferSchemaType<
  typeof automationConcurrencyBarrierSchema
>;

export const AutomationConcurrencyBarrierModel: Model<AutomationConcurrencyBarrier> =
  (mongoose.models.AutomationConcurrencyBarrier as
    Model<AutomationConcurrencyBarrier> | undefined) ??
  mongoose.model<AutomationConcurrencyBarrier>(
    'AutomationConcurrencyBarrier',
    automationConcurrencyBarrierSchema,
  );

/** Barrier id serializing every open-rule create/supersede of one vehicle. */
export function vehicleOpenRulesBarrierId(vehicleId: { toString(): string }): string {
  return `vehicle:${vehicleId.toString()}:open-rules`;
}

/**
 * Barrier id serializing every reported-state ingestion of one device (TKT-021). Boot identity and
 * report order are device-wide facts shared by all modules of the device, so the transactions that
 * record them must not interleave. Acquisition order is always: this device barrier first, then
 * the module revision CAS; nothing takes them in the opposite order.
 */
export function deviceReportedStateBarrierId(deviceId: { toString(): string }): string {
  return `device:${deviceId.toString()}:reported-state`;
}

/**
 * Takes the write barrier for `barrierId` inside the caller's transaction. The `$inc` is a real
 * write: a concurrent transaction touching the same barrier fails with a transient write
 * conflict and is retried by `runInAutomationTransaction`, never reading a stale count.
 */
export async function touchConcurrencyBarrier(
  barrierId: string,
  session: ClientSession,
): Promise<void> {
  await AutomationConcurrencyBarrierModel.updateOne(
    { _id: barrierId },
    { $inc: { revision: 1 } },
    { upsert: true, session },
  );
}
