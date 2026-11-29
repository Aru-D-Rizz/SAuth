export {
  base64UrlDecode,
  base64UrlEncode,
  bytesToUtf8,
  randomBytes,
  utf8ToBytes,
  zeroize,
} from './encoding';

export {
  createMnemonic,
  isValidMnemonic,
  mnemonicToMasterSeed,
  normalizeMnemonic,
  pickConfirmationIndices,
  verifyMnemonicConfirmation,
  type MnemonicStrength,
} from './mnemonic';

export {
  canonicalizeOrigin,
  deriveOriginPublicIdentity,
  deriveProfilePublicIdentity,
  deriveRootPublicIdentity,
  formatDidFromPublicKey,
  getOriginDerivationPath,
  type OriginPublicIdentity,
  type PublicIdentity,
} from './derivation';

export {
  Argon2ParamsSchema,
  DEFAULT_ARGON2_PARAMS,
  EncryptedVaultSchema,
  decryptVault,
  encryptVault,
  type Argon2Params,
  type EncryptedVault,
} from './encryption';

export {
  signForOrigin,
  signMessage,
  signWithRootKey,
  verifySignature,
  type OriginSignatureResult,
} from './signing';

export { generateStrongPassword } from './password';
