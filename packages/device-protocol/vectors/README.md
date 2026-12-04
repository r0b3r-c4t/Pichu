# Cryptographic vectors (TKT-022)

Test keys only (`keys.json`). Never use in production.

| File                   | Content                                                 |
| ---------------------- | ------------------------------------------------------- |
| `keys.json`            | Issuer/device Ed25519 and phone P-256 test key material |
| `authz-valid.json`     | Canonical UTF-8 hex, hash, Ed25519 signature            |
| `challenge-valid.json` | Device challenge + Ed25519 signature                    |
| `pop-valid.json`       | PoP payload + P-256 IEEE P1363 low-S signature          |
| `command-valid.json`   | Command payload + P-256 signature                       |
| `negative-crypto.json` | Cross-language negative cases (tamper, LF, high-S, DER) |

Independent verification matrix (OpenSSL + reconstructed messages; not a second production call):

| Artifact            | Independent check                                                |
| ------------------- | ---------------------------------------------------------------- |
| Authz canonical     | hex bytes vs field join; SHA-256 once                            |
| Authz hash          | `sha256:` + hex digest of canonical bytes                        |
| Authz signature     | OpenSSL `pkeyutl -verify` Ed25519 + independent Node             |
| Challenge bytes/sig | Field-order rebuild + OpenSSL Ed25519                            |
| Transcript / hash   | Domain-separated rebuild; must match PoP transcriptHash          |
| PoP bytes/sig       | Rebuild + OpenSSL `dgst -sha256` after P1363→DER only in adapter |
| Command bytes/sig   | Rebuild + OpenSSL P-256 same adapter                             |

C/C++ or mobile consumers may load these fixtures; this package does not execute those verifiers.
