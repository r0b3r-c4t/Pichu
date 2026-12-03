/**
 * Brands the only Mongoose write operations the reported-state ingestion service (TKT-021) may
 * issue: the creation of one `ReportedState` / `AutomationReportDedupe` document, and the single
 * compare-and-swap update of the module projection. Reproducing a document or an update shape
 * without the brand is rejected by the model guards, so `create`, `insertOne`, `insertMany`,
 * `bulkWrite`, upserts, replacements and arbitrary updates stay closed. Like the module enable
 * brand, this is defense in depth against accidental writes; it is not protection against the raw
 * driver or database administrators.
 */
const authorizedWrites = new WeakSet<object>();

export function authorizeReportedStateIngestionWrite<T extends object>(target: T): T {
  authorizedWrites.add(target);
  return target;
}

export function isAuthorizedReportedStateIngestionWrite(target: unknown): boolean {
  return typeof target === 'object' && target !== null && authorizedWrites.has(target);
}
