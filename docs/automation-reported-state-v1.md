# Automation reported state ingestion (TKT-021)

Automation stores the last operational state a device reports for a module. A reported state is a
**declaration of the device**, never a confirmation of the physical state and never an actuation.

## Endpoints (internal, api-gateway only, HMAC v2)

| Operation             | Route                                                               | Authorization                                           |
| --------------------- | ------------------------------------------------------------------- | ------------------------------------------------------- |
| `reportedStateAccept` | `POST /vehicles/:vehicleId/modules/:moduleId/reported-state`        | OWNER or `module:configure`; `Idempotency-Key` required |
| `reportedStateGet`    | `GET /vehicles/:vehicleId/modules/:moduleId/reported-state?userId=` | OWNER or `module:read`                                  |

`module:actuate` grants neither. The API Gateway exposes them publicly as `POST`/`GET /api/vehicles/:vehicleId/modules/:moduleId/reported-state` (see `docs/tickets/TKT-021.md`).

## Ingestion order

1. Parse, authorize with Vehicle, check the signed identity against the route and the module device.
2. Validate against the closed catalog (`SUNROOF_STATE` v1: `ESTIMATED` with `DEVICE_INFERENCE`, or
   `UNKNOWN` with `value: null` and source `NONE`; `observationTimeTrust` `UNTRUSTED`/`UNAVAILABLE`;
   `MEASURED`/`DEVICE_SENSOR` and `TRUSTED` are blocked, also at runtime when `NODE_ENV=production`
   and, as defense in depth, by the `reported_states` model invariants in production). The value of
   `ESTIMATED` is `{ motion, position: 'UNKNOWN', faultCode }` and must be coherent: `faultCode` is
   `NONE` unless `motion` is `FAULT`, and never `NONE` when it is (`UNSPECIFIED` covers an unknown
   cause). `position` is never `OPEN`/`CLOSED`/`PARTIAL` or any other string.
3. If `appliedConfigurationVersion` is set it must exist for the module (`appliedConfiguration` is
   never written by this flow).
4. Rebuild the canonical `pichu-device-state-report-v1` message (copy of the Device builder, parity
   vectors in `test/state-report-message.test.ts`) and ask Device to verify it **outside** the
   transaction. The answer is re-validated strictly (`assertStateReportVerificationMatches`): it must
   parse completely (no missing or extra field), state `verified: true` under the current protocol
   with ACTIVE device and credential and VERIFIED evidence, and carry exactly Automation's
   `messageHash`, vehicle, device, module, credential, fingerprint and capability. Anything else is
   an outage (503), never stored.
5. In one transaction: (pure replay check) -> device barrier -> device-wide ledger reads -> module
   revision CAS -> boot binding, ledger record and projection -> idempotency receipt.

Outcomes: `ACCEPTED` (201), `REPLAY`, `NO_CHANGE`, `STALE_REPORT` (200). Conflicts are 409:
`REPORT_ID_CONFLICT`, `BOOT_CONFLICT`, `SEQUENCE_CONFLICT`.

## Ordering and dedupe

Report identity, report position and boot identity are facts of the **device** and are enforced at
`deviceId` scope, whatever module reports. Order is `(bootCounter, sequence)` only (never a clock);
`bootId` is opaque and compared for equality.

Evaluation order (first match wins):

1. Same `reportId` already recorded for the device: same signed content and module -> `REPLAY`
   (read-only: no barrier, no write); otherwise `409 REPORT_ID_CONFLICT`.
2. Barrier `device:<deviceId>:reported-state` is taken (from here on the report is new evidence).
3. `bootCounter` bound to another `bootId`, or `bootId` bound to another `bootCounter`, anywhere in
   the device -> `409 BOOT_CONFLICT`.
4. `(bootCounter, sequence)` already held by another report of the device (any module, any outcome)
   -> `409 SEQUENCE_CONFLICT`.
5. Device boot order: `bootCounter` below the highest boot recorded for the device ->
   `STALE_REPORT` in every module (a module without projection stays without one).
6. Module sequence order: in the module's current boot, `sequence` below the module's own cursor
   (highest `ACCEPTED`/`NO_CHANGE` position of that module) -> `STALE_REPORT`. A `sequence` lower
   than one seen in another module is **not** stale for this one.
7. Otherwise newer for the module: re-declares the stored observation -> `NO_CHANGE`; anything else
   -> `ACCEPTED`.

What each outcome writes:

| Outcome        | Device barrier | Module CAS (`revision`+1) | Ledger record  | Boot binding | Projection / `receivedAt` | Module cursor |
| -------------- | -------------- | ------------------------- | -------------- | ------------ | ------------------------- | ------------- |
| `REPLAY`       | no             | no                        | no             | no           | untouched                 | no            |
| `STALE_REPORT` | yes            | yes                       | `STALE_REPORT` | if new boot  | untouched (may be absent) | no            |
| `NO_CHANGE`    | yes            | yes                       | `NO_CHANGE`    | if new boot  | untouched                 | advances      |
| `ACCEPTED`     | yes            | yes                       | `ACCEPTED`     | if new boot  | replaced, `revision`+1    | advances      |

`reportedState` in the response is the module's current projection; it is `null` only for a
`STALE_REPORT` (or a `REPLAY` of one) on a module that has no projection yet. Rejected reports
(409) leave nothing behind: the whole transaction, barrier included, rolls back.

Concurrency: barrier acquisition order is always device barrier -> module CAS. Two concurrent
reports of one device write-conflict on the barrier and the loser retries on a fresh snapshot. The
unique indexes below are an independent second line of defense.

## Collection `automation_report_dedupe` (no TTL, append-only)

One collection, two document kinds told apart by their fields (and `recordKind`), written only by
the ingestion service through the branded, in-transaction save.

Report document (`AutomationReportDedupeModel`, `recordKind: 'REPORT'`):
`moduleId`, `vehicleId`, `deviceId`, `reportId`, `messageHash`, `bootId`, `bootCounter` (>= 1),
`sequence` (>= 0), `outcome` (`ACCEPTED` | `NO_CHANGE` | `STALE_REPORT`), `recordedAt`.

Boot binding document (`AutomationBootBindingModel`, `recordKind: 'BOOT_BINDING'`): `deviceId`,
`vehicleId`, `bootId`, `bootCounter` (>= 1), `recordedAt`. Created by the first recorded report of a
boot; its highest `bootCounter` per device is the device's current boot.

Exact indexes:

| Name                                              | Key                                            | Options                                             |
| ------------------------------------------------- | ---------------------------------------------- | --------------------------------------------------- |
| `automation_report_dedupe_device_report_unique`   | `{ deviceId: 1, reportId: 1 }`                 | unique, partial `{ reportId: { $type: 'string' } }` |
| `automation_report_dedupe_device_position_unique` | `{ deviceId: 1, bootCounter: 1, sequence: 1 }` | unique, partial `{ sequence: { $type: 'number' } }` |
| `automation_report_dedupe_boot_counter_unique`    | `{ deviceId: 1, bootCounter: 1 }`              | unique, partial `{ recordKind: 'BOOT_BINDING' }`    |
| `automation_report_dedupe_boot_id_unique`         | `{ deviceId: 1, bootId: 1 }`                   | unique, partial `{ recordKind: 'BOOT_BINDING' }`    |
| `automation_report_dedupe_module_cursor_idx`      | `{ moduleId: 1, bootCounter: 1, sequence: 1 }` | non-unique (module order cursor)                    |

`reported_states` keeps one projection per module. Freshness and validity are derived at read time
and never persisted.

## Migration `tkt-021-reported-state-ingestion`

Idempotent. It creates `automation_report_dedupe` with the exact indexes above and records the
marker after verifying them. If the collection comes from the first, module-scoped iteration
(`automation_report_dedupe_report_unique`, `..._position_unique`, `..._boot_idx`), it creates the
device-scoped unique indexes, drops only the legacy indexes that keep their exact legacy shape,
backfills one boot binding per `(deviceId, bootCounter, bootId)` found in the ledger (reports are
never rewritten) and then creates `module_cursor_idx`. It blocks (never rewrites) on
`reported_states` documents in the TKT-018 shape, TTL indexes, same-key indexes under another name,
legacy indexes of unknown shape and ledger data that breaks device-wide uniqueness (the same
`reportId` or position in two modules of a device, a counter with two boot ids, a boot id with two
counters). Readiness fails until applied.

```text
pnpm --filter @pichu/automation-service migrate:automation-reported-state:preflight
pnpm --filter @pichu/automation-service migrate:automation-reported-state
pnpm --filter @pichu/automation-service migrate:automation-reported-state:postflight
```

## Read model: historical authenticity vs. current evidence

`GET` never re-verifies a signature (neither with the old nor with a newer credential) and never
writes. `reportedState` (including `emitter`, the credential verified when it was accepted) is the
historical declaration; `validity` is evidence evaluated now from Device's live capabilities:

- `VALID` only if the module is not `RETIRED`, the device and the credential are `ACTIVE` and
  usable, the credential that signed the stored report is still the device's current one
  (id and fingerprint), the capability evidence is `VERIFIED`, **and** the manifest still declares
  this module's capability key and kind and has not expired at the time of the read.
- `EVIDENCE_NOT_CURRENT` after credential revocation or rotation, device compromise or revocation,
  expired, invalidated or unattested capability evidence, a later manifest that withdraws the
  capability, or module retirement. The stored declaration stays readable.
- `UNVERIFIABLE` when Device cannot be consulted, answers malformed data, or has no record (no
  current evidence is asserted; the declaration is still returned, `200`).
- Vehicle (authorization) unavailable: `503 UPSTREAM_UNAVAILABLE`, no state is returned.
- A configuration change does not alter `reportedState` or `validity`: `appliedConfigurationVersion`
  stays a device claim and `appliedConfiguration` is never written.

## ODM guards and their native limits

`reported_states`, the report ledger and the boot bindings accept only the branded
(`authorizeReportedStateIngestionWrite`), in-transaction ingestion save and, for the projection,
the revision-pinned CAS update. Closed paths (tests in `reported-state.integration.test.ts` and
`models.test.ts`): `save` (also with `validateBeforeSave: false`: the invariants run again in
`pre('save')`), `create`, `insertOne`, `insertMany`, `bulkWrite`, `updateOne`/`updateMany`,
`findOneAndUpdate`, `replaceOne`/`findOneAndReplace`, upserts, `findByIdAndUpdate`, document
`updateOne`/`deleteOne` and every delete. Native limits: the guards are Mongoose middleware. They do
not exist for `Model.collection.*`, the raw MongoDB driver, `mongosh`, or administrators; they do
not protect against another process with database credentials. They are defense in depth against
accidental writes in this service, not an access-control mechanism.

## Known limits

- Device verification is point in time (TOCTOU by design): revocation after verification is caught
  on the next report and by the derived `validity` at read time.
- The ledger grows without TTL; a retention policy needs its own approved ticket.
- Each `ACCEPTED`/`NO_CHANGE`/`STALE_REPORT` (new evidence) increments the module `revision`, so a
  concurrent administrative write with a stale `expectedRevision` gets `REVISION_CONFLICT`. A pure
  `REPLAY` does not.
- All new reports of one device are serialized by the device barrier; high-frequency reporting of a
  device retries on write conflict.
- `STALE_REPORT` is recorded and occupies its global position, so the ledger also grows with them.
