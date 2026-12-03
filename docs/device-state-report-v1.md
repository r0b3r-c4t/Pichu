# `pichu-device-state-report-v1` (TKT-021: contratos y verificación en Device)

Alcance de este documento: DTOs de `@pichu/contracts` y el endpoint interno de verificación de
Device Service. La ingesta, el orden/deduplicación y la lectura de `ReportedState` pertenecen a
Automation Service y no están implementados aquí.

## Mensaje canónico firmado

UTF-8, líneas unidas con LF (`\n`), sin salto final, máximo 8192 bytes. Device lo **reconstruye**
a partir de campos ya validados; nunca acepta bytes del cliente.

| #   | Línea                         | Formato                                                            |
| --- | ----------------------------- | ------------------------------------------------------------------ |
| 1   | dominio                       | `pichu-device-state-report-v1`                                     |
| 2   | `deviceId`                    | ObjectId hex minúsculas (24)                                       |
| 3   | `vehicleId`                   | ObjectId                                                           |
| 4   | `moduleId`                    | ObjectId                                                           |
| 5   | `credentialId`                | ObjectId                                                           |
| 6   | `credentialFingerprint`       | `sha256:<64 hex>`                                                  |
| 7   | `reportId`                    | opaco `[A-Za-z0-9_-]{1,128}`                                       |
| 8   | `bootId`                      | opaco, solo igualdad                                               |
| 9   | `bootCounter`                 | entero seguro positivo, base 10 sin ceros iniciales                |
| 10  | `sequence`                    | entero seguro no negativo                                          |
| 11  | `schemaKind`                  | `[A-Z][A-Z0-9_]{0,63}`                                             |
| 12  | `schemaVersion`               | entero seguro positivo                                             |
| 13  | `quality`                     | `MEASURED` \| `ESTIMATED` \| `UNKNOWN`                             |
| 14  | `observationSource`           | `DEVICE_SENSOR` \| `DEVICE_INFERENCE` \| `NONE`                    |
| 15  | `observationTimeTrust`        | `TRUSTED` \| `UNTRUSTED` \| `UNAVAILABLE`                          |
| 16  | `observedAt`                  | `YYYY-MM-DDTHH:mm:ss.sssZ` o literal `UNAVAILABLE`                 |
| 17  | `appliedConfigurationVersion` | entero seguro positivo o `NONE`                                    |
| 18  | `commandId`                   | opaco o `NONE` (reservado; nunca es un identificador real)         |
| 19  | `valueCanonicalJson`          | JSON determinista (≤ 2048 bytes) o literal `null` (solo `UNKNOWN`) |

Reglas: `UNKNOWN` ⇒ valor `null` y fuente `NONE`; `ESTIMATED` ⇒ `DEVICE_INFERENCE`; `MEASURED` ⇒
`DEVICE_SENSOR`; `observedAt` presente exactamente cuando la hora no es `UNAVAILABLE`; cualquier
carácter de control se rechaza. El canal de transporte y el usuario que retransmite **no** se
firman y nunca describen la fuente de la observación.

JSON canónico del valor (`canonicalDeviceStateReportValue`): raíz = objeto; claves
`[A-Za-z][A-Za-z0-9_]{0,63}` ordenadas por unidad de código; sin espacios; `null`, booleanos,
enteros seguros (sin fracciones, exponentes ni `-0`), cadenas ASCII imprimibles sin `"` ni `\`,
arreglos y objetos hasta profundidad 8. Está restringido a propósito para que el firmware lo
reproduzca byte a byte.

La firma es Ed25519 (`deviceEd25519SignatureSchema`, base64url sin relleno, 64 bytes) con la
credencial ACTIVE vigente del dispositivo.

## Endpoint de verificación (solo `automation-service`, HMAC v2)

`POST /internal/vehicles/:vehicleId/devices/:deviceId/state-reports/verify`

Cuerpo (`internalDeviceStateReportVerifyRequestSchema`):
`{ envelope: <campos firmados + signature>, expectedCapability: { capabilityKey, kind } }`.

Device comprueba, en una transacción `snapshot` de solo lectura: identidades de ruta = identidades
firmadas; dispositivo `ACTIVE` del vehículo; la credencial firmante es la CURRENT, `ACTIVE`, no
revocada ni expirada y su huella coincide; la firma Ed25519 sobre el mensaje reconstruido; y
evidencia de capacidades `VERIFIED` (no expirada, operativa, emitida por esa misma credencial) que
declara `expectedCapability`.

Respuesta 200 (`internalDeviceStateReportVerifyResponseSchema`): `verified: true`, `protocol`,
`messageHash` (`sha256:` del mensaje reconstruido), `deviceId`, `vehicleId`, `moduleId`,
`credentialId`, `fingerprint`, `credentialStatus`, `deviceStatus`, `capabilityEvidenceStatus`,
`capabilityKey/kind/version`, `capabilityManifestId`, `evaluatedAt`. No incluye PEM, firma ni
material de clave. Los fallos nunca son `verified:false`:

| Estado | `error`                                                            | Causa                                                   |
| ------ | ------------------------------------------------------------------ | ------------------------------------------------------- |
| 400    | `VALIDATION_ERROR`                                                 | DTO inválido (campos extra, formato, reglas de calidad) |
| 400    | `INVALID_STATE_REPORT`                                             | identidades de ruta ≠ firmadas                          |
| 400    | `INVALID_PROOF`                                                    | firma inválida (incluye dominio cruzado)                |
| 404    | `DEVICE_NOT_FOUND`                                                 | dispositivo inexistente o de otro vehículo              |
| 409    | `DEVICE_REVOKED` / `DEVICE_COMPROMISED` / `DEVICE_NOT_OPERATIONAL` | estado del dispositivo                                  |
| 409    | `CREDENTIAL_UNAVAILABLE`                                           | credencial no vigente, revocada, rotada o no coincide   |
| 409    | `CAPABILITY_EVIDENCE_UNAVAILABLE`                                  | evidencia ausente, expirada, invalidada o sin capacidad |

La operación **no escribe**: no modifica `lastSeenAt`, `updatedAt`, desafíos ni manifiestos, y no
deduplica reportes (replay y orden son de Automation).

## TOCTOU (aceptado por diseño)

El resultado es una afirmación puntual válida en `evaluatedAt`. Una revocación, rotación o
compromiso confirmado después de ese instante y antes de que Automation confirme su escritura no
puede observarse desde aquí (bases separadas, sin transacción compartida). Por tanto un reporte
aceptado solo prueba "auténtico al verificarse", no validez actual: Automation debe reevaluar
dispositivo, credencial y capacidades al leer (`reportedStateValidityContextSchema`), mantener esa
evidencia actual separada de la evidencia al aceptar (`reportedState.emitter`) y no tratar un
estado almacenado como prueba de que el dispositivo sigue siendo de confianza.

## Vectores

`services/device-service/test/device-state-report.test.ts` contiene tres vectores deterministas
(MEASURED, ESTIMATED, UNKNOWN) con la semilla pública de pruebas
`000102…1e1f`. Mensajes, hashes y firmas se generaron con una implementación independiente
(Ed25519 RFC 8032 en Python puro + constructor de líneas manual) y las pruebas comprueban que el
constructor de producción coincide byte a byte y que `node:crypto` verifica las firmas con una
clave pública armada desde bytes crudos.

```
pnpm --filter @pichu/contracts build
pnpm --filter @pichu/device-service exec tsx --test test/device-state-report.test.ts
```
