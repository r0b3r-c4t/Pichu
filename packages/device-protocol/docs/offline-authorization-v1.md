# Offline Authorization Protocol v1 (TKT-022)

Language-independent normative specification for `@pichu/device-protocol`.

## Scope

This package defines pure construction and verification of:

- `pichu-offline-authz-v1` (authorization signed by the backend issuer)
- `pichu-offline-device-challenge-v1` (ESP32 challenge)
- `pichu-offline-session-transcript-v1` (transcript hash input)
- `pichu-offline-pop-v1` (phone proof-of-possession)
- `pichu-offline-command-v1` (per-command phone signature)

It does **not** implement phone registration, productive issuance, MongoDB, firmware, BLE/Wi-Fi,
revocation distribution, or physical actuation.

## Cryptographic profile (fixed, no negotiation)

| Role           | Algorithm                            | Public key                                | Signature wire                                     |
| -------------- | ------------------------------------ | ----------------------------------------- | -------------------------------------------------- |
| Backend issuer | Ed25519 (PureEdDSA, no prehash)      | SPKI DER 44 bytes, base64url              | 64 bytes, base64url                                |
| ESP32 device   | Ed25519                              | SPKI DER 44 bytes, base64url              | 64 bytes, base64url                                |
| Phone          | ECDSA P-256 with SHA-256 (hash once) | SPKI DER 91 bytes uncompressed, base64url | IEEE P1363 `r\|\|s` 64 bytes, **low-S**, base64url |

Fingerprint: `sha256:` + lowercase hex of SHA-256 over the canonical SPKI DER.

Reject private keys on verify paths, wrong curves, ambiguous encodings, malformed signatures,
unknown algorithms, and DER as P-256 wire signatures.

Phone platforms may produce DER ECDSA. TKT-023 adapters MUST normalize to IEEE P1363 low-S before
wire use (`normalizeP256SignatureToLowSIeeeP1363`). Do not double-hash.

JWT HS256, HMAC S2S, and Device private keys are never offline authorization authorities.

## Canonicalization

All signed messages are UTF-8, fields as separate lines joined by LF (`\n`), **no trailing LF**.
Integers are decimal without leading zeros (except `0`). Identifiers are exact strings already
validated. Control characters and embedded CR/LF are rejected before hashing/signing.

Messages are always **reconstructed** from validated fields. Never verify caller-supplied canonical
bytes.

### Authorization (`pichu-offline-authz-v1`)

```text
pichu-offline-authz-v1
<authorizationId>
<issuerId>
<issuerKeyId>
OFFLINE
<userId>
<membershipId>
<mobileDeviceId>
<phoneKeyId>
<phonePublicKey base64url SPKI>
<phoneKeyFingerprint>
<vehicleId>
<deviceId>
<deviceCredentialId>
<deviceCredentialFingerprint>
<securityEpoch>
<grantsCount>
# per grant, sorted uniquely by moduleId ascending:
<moduleId>
<moduleKind>
<capabilityKey>
<capabilityVersion>
<configurationVersion>
<actionsCount>
# actions sorted uniquely: CLOSE, OPEN, STOP
<action>...
<issuedAt>
<notBefore>
<expiresAt>
```

Signature (separate): Ed25519 over the canonical message bytes.

Limits: ≤ 8 modules; ≤ 8 actions/grant; canonical message ≤ 8192 bytes; lifetime
`expiresAt - issuedAt ≤ 86400`; `issuedAt ≤ notBefore < expiresAt`.

v1 catalog: `moduleKind=SUNROOF` only; actions `CLOSE|OPEN|STOP` only. No wildcards, scripts,
physical parameters, or administrative permissions.

### Device challenge (`pichu-offline-device-challenge-v1`)

Binds authorization hash, ids, device credential, phone key, phone nonce (32 B), challenge (32 B),
sessionId (16 B), securityEpoch, challengeIssuedAt, challengeNotAfter (≤ +30s), sessionNotAfter
(≤ +300s and ≤ authorization expiresAt). Signed by device Ed25519.

### Session transcript hash

`transcriptHash = sha256:` of canonical message:

```text
pichu-offline-session-transcript-v1
<authorizationHash>
...
<sessionNotAfter>
```

### PoP (`pichu-offline-pop-v1`)

Phone signs (P-256 SHA-256 low-S) a message binding transcriptHash and the same session fields.

### Command (`pichu-offline-command-v1`)

Each command is individually signed by the phone. Binds transcript/authorization/session, commandId,
sequence, moduleId, action, and capability/configuration versions. Signature is never execution
confirmation.

## Mutual authentication flow

1. Phone presents authorization + CSPRNG phoneNonce.
2. ESP32 creates challenge + sessionId; signs challenge.
3. Phone verifies device signature against previously authenticated device key.
4. Phone signs PoP over the transcript.
5. ESP32 verifies authorization (trusted issuer keys), challenge, PoP, epoch, time, and scope.
6. Later commands require fresh phone signatures; session auth alone grants no action.

Mutual authentication does **not** provide confidentiality or real-time relay resistance. v1 has no
ECDH, session encryption, or extra MAC.

## Trusted context (independent of envelope)

Verification requires verifier-supplied: trusted issuer keys, local device identity/credential,
local securityEpoch, linked phone identity, local module capability/config, temporal evidence, and
anti-replay state. An authorization must not update the trust store or epoch by itself. Issuer keys
carried only by the phone are untrusted.

Reject non-matching or unreconciled epochs.

## Time policy (pure)

Consumers pass `TemporalEvidence { earliestTrustedSeconds, latestTrustedSeconds }`.
Uncertainty > 5 seconds fails closed. The entire trusted interval must lie in
`[notBefore, expiresAt)`. Skew never extends expiry or permits early execution. No trusted
reference ⇒ reject. Reboot does not renew authz/challenge/session. RTC/NVS/anchors: TKT-025.

## Reference composition boundary

Complete admission uses `establishOfflineSession` then `verifyAndAdmitOfflineCommand`. Those APIs
bind issuer verification, device challenge signature against the local ESP32 public key, one-time
challenge consume, phone PoP over the reconstructed transcript, sealed session identity, and
command crypto+admission. Low-level verify helpers alone are insufficient: an unverified
authorization must not become an effective session, and a handcrafted session/challenge object must
not skip challenge+PoP. Grants and validity cannot be enlarged by mutating verified objects
(frozen + re-hash). Authorizations/sessions never update the trusted local context by themselves.

## Replay (reference transitions only)

Separates reusable authorization, one-time challenge, session, command sequence, commandId, and
idempotent retry. Do not reuse ReportedState bootCounter/sequence. In-memory Maps/Sets are not
durable protection. Firmware must record durable consumption before actuation; power loss may leave
physical outcome `UNCERTAIN`. No exactly-once / proven at-most-once physical promise.

| State                | Key / namespace                         | Scope                                 | Retention (future firmware)                                         |
| -------------------- | --------------------------------------- | ------------------------------------- | ------------------------------------------------------------------- |
| Challenge            | challenge nonce (32 B)                  | device-local                          | until `challengeNotAfter` (+ skew)                                  |
| SessionId            | binds transcript                        | session                               | until `sessionNotAfter`                                             |
| Sequence             | `nextExpectedSequence`                  | **per established session**           | session lifetime                                                    |
| CommandId            | `device:<deviceId>:command:<commandId>` | **device-wide** across sessions/authz | ≥ max authz lifetime (86400 s); preferably until epoch policy clear |
| AuthorizationId      | sealed in session                       | bind only                             | —                                                                   |
| Command content hash | value under command key                 | conflict detection                    | with commandId entry                                                |

Changing session or authorization **must not** clear the device command registry. Same `commandId`
with different content ⇒ reject. Exact replay ⇒ do not re-actuate.

## Authorization vs transport

`authorizationMode=OFFLINE` is independent of `localTransport` (`BLE` | `LOCAL_WIFI`).
This ticket does not modify `AccessGrant.channel` or ResourceAuthorizationService and does not
expand BLE_OFFLINE grants to Wi-Fi. HTTPS issuance request ≠ ONLINE permissions becoming OFFLINE.
OWNER offline policy: TKT-024. STOP is an ordinary authenticated action; automatic physical safety
stops are independent and must never be blocked by authz expiry. No unauthenticated remote STOP.

## JSON wire frontier

Zod validates already-parsed objects and cannot detect duplicate JSON keys. Untrusted JSON wire
parsing is **blocked** (`WIRE_JSON_PARSE_UNSUPPORTED`) until a duplicate-key-safe parser is
approved. Crypto verification always reconstructs canonical UTF-8 messages from typed fields.

## Vectors

See `vectors/`. Public keys, canonical hex, hashes, and signatures are reproducible from test keys.
P-256 signatures are verified for low-S interoperability; different signers need not match
byte-for-byte when nonces differ.
