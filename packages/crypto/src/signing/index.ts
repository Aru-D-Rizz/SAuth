import { ed25519 } from '@noble/curves/ed25519.js';
import { deriveOriginKeypair, deriveRootKeypair } from '../derivation';
import { base64UrlEncode, zeroize } from '../encoding';

export interface OriginSignatureResult {
  signature: Uint8Array;
  signatureBase64Url: string;
  publicKey: Uint8Array;
  publicKeyBase64Url: string;
  did: string;
  canonicalOrigin: string;
}

export function signMessage(message: Uint8Array, privateKey: Uint8Array): Uint8Array {
  if (privateKey.length !== 32) {
    throw new RangeError('Ed25519 private key must be 32 bytes');
  }
  return new Uint8Array(ed25519.sign(message, privateKey));
}

export function verifySignature(
  signature: Uint8Array,
  message: Uint8Array,
  publicKey: Uint8Array,
): boolean {
  if (signature.length !== 64 || publicKey.length !== 32) {
    return false;
  }
  return ed25519.verify(signature, message, publicKey, { zip215: false });
}

/**
 * Signs a message with the deterministic per-origin Ed25519 key inside the crypto boundary,
 * immediately zeroizing the ephemeral private key afterwards.
 */
export function signForOrigin(
  masterSeed: Uint8Array,
  profileIndex: number,
  origin: string,
  message: Uint8Array,
): OriginSignatureResult {
  const keypair = deriveOriginKeypair(masterSeed, profileIndex, origin);
  try {
    const signature = signMessage(message, keypair.privateKey);
    return {
      signature,
      signatureBase64Url: base64UrlEncode(signature),
      publicKey: keypair.publicKey,
      publicKeyBase64Url: keypair.publicKeyBase64Url,
      did: keypair.did,
      canonicalOrigin: keypair.canonicalOrigin,
    };
  } finally {
    zeroize(keypair.privateKey);
  }
}

/**
 * Signs an arbitrary payload (such as a serialized Solana transaction message) using
 * the root identity key (`m/44'/501'/0'/0'`) inside the crypto boundary, zeroizing the private key.
 */
export function signWithRootKey(
  masterSeed: Uint8Array,
  message: Uint8Array,
): { signature: Uint8Array; publicKey: Uint8Array } {
  const keypair = deriveRootKeypair(masterSeed);
  try {
    const signature = signMessage(message, keypair.privateKey);
    return {
      signature,
      publicKey: keypair.publicKey,
    };
  } finally {
    zeroize(keypair.privateKey);
  }
}
