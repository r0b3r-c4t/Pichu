# `@pichu/device-protocol`

Offline authorization protocol primitives for PICHU (TKT-022).

See `docs/offline-authorization-v1.md` for the normative specification and `vectors/` for
interoperable fixtures (test keys only).

## Reference admission APIs

Prefer the sealed-session flow for composition-safe admission:

1. `establishOfflineSession` — verifies authorization, device challenge, challenge consume, PoP;
   seals a runtime session (`WeakSet`). Transcript hash is reconstructed, never trusted as a
   caller-supplied independent input.
2. `verifyAndAdmitOfflineCommand` — revalidates temporal evidence, live local epoch/credential and
   module context, cryptographic command binding, then device-scoped command admission.

Low-level helpers (`verifyOfflineAuthorization`, `verifyDeviceChallenge`, `verifyProofOfPossession`,
`verifyOfflineCommand`, `admitChallengeOnce`, `admitCommand`) are cryptographic or transition
primitives. They are **not** complete mutual-authentication boundaries by themselves: a fabricated
challenge object can satisfy `verifyOfflineCommand` without device signature or PoP. TypeScript
types and casts are not runtime security boundaries.

## JSON wire frontier

`parseUntrustedJsonWire` is fail-closed with `WIRE_JSON_PARSE_UNSUPPORTED`. There is no silent
`JSON.parse` fallback for untrusted wire text. Object-level Zod schemas assume an already-parsed
object from a trusted boundary. Transport integration must supply a duplicate-key-safe parser with
size limits before this frontier may open.

## Scripts

```bash
pnpm --filter @pichu/device-protocol build
pnpm --filter @pichu/device-protocol test
pnpm --filter @pichu/device-protocol typecheck
node packages/device-protocol/scripts/crosscheck-vectors.mjs
```

Independent OpenSSL + reconstructed-message cross-checks live in `scripts/crosscheck-vectors.mjs`
(not a second call into the production verifier).
