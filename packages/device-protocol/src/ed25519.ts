import { sign, verify, type KeyObject } from 'node:crypto';
import { decodeBase64Url64, encodeBase64Url } from './encoding.js';
import { OfflineProtocolError } from './errors.js';
import { OFFLINE_PROTOCOL_LIMITS } from './limits.js';

/**
 * Signs a message with PureEd25519 (no prehash). The message bytes are the canonical UTF-8
 * domain-separated buffer; callers must not SHA-256 them before this call.
 */
export function signEd25519(message: Buffer, privateKey: KeyObject): string {
  if (privateKey.type !== 'private' || privateKey.asymmetricKeyType !== 'ed25519') {
    throw new OfflineProtocolError('INVALID_KEY', 'Ed25519 private key required for signing');
  }
  if (message.length > OFFLINE_PROTOCOL_LIMITS.canonicalMessageBytes) {
    throw new OfflineProtocolError('SIZE_LIMIT_EXCEEDED', 'Message exceeds canonical size limit');
  }
  const signature = sign(null, message, privateKey);
  if (signature.length !== OFFLINE_PROTOCOL_LIMITS.ed25519SignatureBytes) {
    throw new OfflineProtocolError('INVALID_SIGNATURE', 'Unexpected Ed25519 signature length');
  }
  return encodeBase64Url(signature);
}

export function verifyEd25519(
  message: Buffer,
  signatureBase64Url: string,
  publicKey: KeyObject,
): void {
  if (publicKey.type !== 'public' || publicKey.asymmetricKeyType !== 'ed25519') {
    throw new OfflineProtocolError('INVALID_KEY', 'Ed25519 public key required for verification');
  }
  if (message.length > OFFLINE_PROTOCOL_LIMITS.canonicalMessageBytes) {
    throw new OfflineProtocolError('SIZE_LIMIT_EXCEEDED', 'Message exceeds canonical size limit');
  }
  const signature = decodeBase64Url64(signatureBase64Url, 'Ed25519 signature');
  try {
    if (!verify(null, message, publicKey, signature)) {
      throw new OfflineProtocolError('INVALID_SIGNATURE', 'Ed25519 signature verification failed');
    }
  } catch (error) {
    if (error instanceof OfflineProtocolError) throw error;
    throw new OfflineProtocolError('INVALID_SIGNATURE', 'Ed25519 signature verification failed');
  }
}
