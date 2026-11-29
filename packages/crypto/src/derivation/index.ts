import { sha256 } from '@noble/hashes/sha2.js';
import { HDKey } from 'micro-key-producer/slip10.js';
import { base64UrlEncode, utf8ToBytes, zeroize } from '../encoding';

const ROOT_PATH = "m/44'/501'/0'/0'";
const PROFILE_PATH_PREFIX = "m/44'/501'/1'";
const ORIGIN_DOMAIN_TAG = 'sauth-sap1-origin-v1:';
const LOCAL_HTTP_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]']);

export interface PublicIdentity {
  publicKey: Uint8Array;
  publicKeyBase64Url: string;
  did: string;
  path: string;
}

export interface OriginPublicIdentity extends PublicIdentity {
  canonicalOrigin: string;
}

export interface DerivedKeypair extends PublicIdentity {
  privateKey: Uint8Array;
}

export interface OriginKeypair extends OriginPublicIdentity {
  privateKey: Uint8Array;
}

export function formatDidFromPublicKey(publicKey: Uint8Array): string {
  if (publicKey.length !== 32) {
    throw new RangeError('Ed25519 public key must be 32 bytes');
  }
  return `did:sauth:${base64UrlEncode(publicKey)}`;
}

/**
 * Canonicalizes a relying-party origin to `scheme://hostname[:non-default-port]`.
 * Enforces HTTPS except for localhost loopback addresses during local development.
 */
export function canonicalizeOrigin(input: string): string {
  let url: URL;
  try {
    url = new URL(input);
  } catch {
    throw new Error(`Invalid origin URL: ${input}`);
  }

  if (url.username || url.password) {
    throw new Error('Origin must not contain credentials');
  }

  const protocol = url.protocol.toLowerCase();
  const hostname = url.hostname.toLowerCase();

  if (protocol === 'https:') {
    return url.origin;
  }

  if (protocol === 'http:' && LOCAL_HTTP_HOSTS.has(hostname)) {
    return url.origin;
  }

  throw new Error(`Insecure or unsupported origin scheme: ${url.protocol}`);
}

function assertValidSeed(masterSeed: Uint8Array): void {
  if (!(masterSeed instanceof Uint8Array) || masterSeed.length < 32) {
    throw new RangeError('Master seed must be at least 32 bytes');
  }
}

function assertValidProfileIndex(profileIndex: number): void {
  if (!Number.isInteger(profileIndex) || profileIndex < 0 || profileIndex > 0x7fff_ffff) {
    throw new RangeError('Profile index must be an integer between 0 and 2^31 - 1');
  }
}

function deriveAtPath(masterSeed: Uint8Array, path: string): DerivedKeypair {
  assertValidSeed(masterSeed);
  const child = HDKey.fromMasterSeed(masterSeed).derive(path);
  const publicKey = new Uint8Array(child.publicKeyRaw);
  const privateKey = new Uint8Array(child.privateKey);
  zeroize(child.chainCode);
  zeroize(child.privateKey);
  return {
    publicKey,
    privateKey,
    publicKeyBase64Url: base64UrlEncode(publicKey),
    did: formatDidFromPublicKey(publicKey),
    path,
  };
}

/**
 * Computes the deterministic SLIP-0010 Ed25519 path for a profile and canonical origin.
 * Uses 4 hardened 31-bit indices derived from SHA-256(domainTag || canonicalOrigin).
 */
export function getOriginDerivationPath(profileIndex: number, origin: string): {
  canonicalOrigin: string;
  path: string;
} {
  assertValidProfileIndex(profileIndex);
  const canonicalOrigin = canonicalizeOrigin(origin);
  const digest = sha256(utf8ToBytes(`${ORIGIN_DOMAIN_TAG}${canonicalOrigin}`));
  const view = new DataView(digest.buffer, digest.byteOffset, digest.byteLength);

  const segments: string[] = [];
  for (let i = 0; i < 4; i++) {
    const idx = view.getUint32(i * 4, false) & 0x7fff_ffff;
    segments.push(`${idx}'`);
  }

  return {
    canonicalOrigin,
    path: `${PROFILE_PATH_PREFIX}/${profileIndex}'/${segments.join('/')}`,
  };
}

export function deriveRootPublicIdentity(masterSeed: Uint8Array): PublicIdentity {
  const kp = deriveAtPath(masterSeed, ROOT_PATH);
  zeroize(kp.privateKey);
  return {
    publicKey: kp.publicKey,
    publicKeyBase64Url: kp.publicKeyBase64Url,
    did: kp.did,
    path: kp.path,
  };
}

export function deriveProfilePublicIdentity(
  masterSeed: Uint8Array,
  profileIndex: number,
): PublicIdentity {
  assertValidProfileIndex(profileIndex);
  const kp = deriveAtPath(masterSeed, `${PROFILE_PATH_PREFIX}/${profileIndex}'`);
  zeroize(kp.privateKey);
  return {
    publicKey: kp.publicKey,
    publicKeyBase64Url: kp.publicKeyBase64Url,
    did: kp.did,
    path: kp.path,
  };
}

export function deriveOriginPublicIdentity(
  masterSeed: Uint8Array,
  profileIndex: number,
  origin: string,
): OriginPublicIdentity {
  const kp = deriveOriginKeypair(masterSeed, profileIndex, origin);
  zeroize(kp.privateKey);
  return {
    publicKey: kp.publicKey,
    publicKeyBase64Url: kp.publicKeyBase64Url,
    did: kp.did,
    canonicalOrigin: kp.canonicalOrigin,
    path: kp.path,
  };
}

/**
 * Internal vault-boundary helper: derives the root keypair (`m/44'/501'/0'/0'`).
 * Callers MUST zeroize `privateKey` immediately after signing.
 */
export function deriveRootKeypair(masterSeed: Uint8Array): DerivedKeypair {
  return deriveAtPath(masterSeed, ROOT_PATH);
}

/**
 * Internal vault-boundary helper: derives the full keypair for a profile + canonical origin.
 * Callers MUST zeroize `privateKey` immediately after signing.
 */
export function deriveOriginKeypair(
  masterSeed: Uint8Array,
  profileIndex: number,
  origin: string,
): OriginKeypair {
  const { canonicalOrigin, path } = getOriginDerivationPath(profileIndex, origin);
  const kp = deriveAtPath(masterSeed, path);
  return {
    ...kp,
    canonicalOrigin,
  };
}
